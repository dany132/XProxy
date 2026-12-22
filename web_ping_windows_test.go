//go:build windows

package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebPingUsesStatusWithoutRedirect(t *testing.T) {
	var hits atomic.Int32
	h := http.NewServeMux()
	h.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusNoContent) })
	h.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/generate_204", http.StatusFound) })
	clear := httptest.NewServer(h)
	defer clear.Close()
	encrypted := httptest.NewTLSServer(h)
	defer encrypted.Close()
	for i, server := range []*httptest.Server{clear, encrypted} {
		c := server.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if _, ok := pingResponse(c, server.URL+"/generate_204"); !ok {
			t.Errorf("valid sample %d failed", i)
		}
		if _, ok := pingResponse(c, server.URL+"/redirect"); ok {
			t.Errorf("redirect counted as sample %d", i)
		}
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("redirect reached measurement endpoint: %d", n)
	}
}

// The only destination is a loopback TLS fixture; the requested domain is
// deliberately unresolvable and is handed to the SOCKS server.
func TestManualGETDelayUsesOneSOCKSRequestAndVerified204(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("method=%s, want GET", r.Method)
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "https://probe.test/ok", http.StatusFound)
		case "/wrong":
			w.WriteHeader(http.StatusOK)
		case "/slow":
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		default:
			time.Sleep(25 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer origin.Close()
	target := strings.TrimPrefix(origin.URL, "https://")
	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	domains := make(chan string, 8)
	go func() {
		for {
			c, err := socks.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				var greeting [3]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [5]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 || req[3] != 3 {
					return
				}
				hostPort := make([]byte, int(req[4])+2)
				if _, err := io.ReadFull(c, hostPort); err != nil {
					return
				}
				domains <- string(hostPort[:len(hostPort)-2])
				peer, err := net.DialTimeout("tcp4", target, time.Second)
				if err != nil {
					return
				}
				defer peer.Close()
				_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				done := make(chan struct{})
				go func() { _, _ = io.Copy(peer, c); close(done) }()
				_, _ = io.Copy(c, peer)
				_ = c.Close()
				_ = peer.Close()
				<-done
			}(c)
		}
	}()
	port := socks.Addr().(*net.TCPAddr).Port
	transport := func(trusted bool) *http.Transport {
		t.Helper()
		x, err := newRouteProbeTransport(port)
		if err != nil {
			t.Fatal(err)
		}
		if trusted {
			x.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			x.TLSClientConfig.ServerName = "127.0.0.1"
		}
		t.Cleanup(x.CloseIdleConnections)
		return x
	}

	value, detail, err := measureProxyGETDelay(transport(true), "https://probe.test/ok")
	if err != nil || !strings.Contains(detail, "GET-пинг:") || !strings.Contains(detail, "HTTP 204") {
		t.Fatalf("valid sample: %q, %q, %v", value, detail, err)
	}
	ms, err := strconv.Atoi(strings.TrimSuffix(value, " мс"))
	if err != nil || ms < 20 {
		t.Fatalf("response time was not measured: %q", value)
	}
	if requests.Load() != 1 {
		t.Fatalf("one successful GET asked for %d responses", requests.Load())
	}

	for _, path := range []string{"/redirect", "/wrong"} {
		value, _, err := measureProxyGETDelay(transport(true), "https://probe.test"+path)
		if value != "" || classifyProbeError(err) != diagProbeUnexpectedStatus {
			t.Fatalf("%s wrongly passed: %q, %v", path, value, err)
		}
	}
	if requests.Load() != 3 {
		t.Fatalf("redirect followed or request repeated: %d responses", requests.Load())
	}

	x := transport(true)
	x.ResponseHeaderTimeout = 75 * time.Millisecond
	if value, _, err := measureProxyGETDelay(x, "https://probe.test/slow"); value != "" || classifyProbeError(err) != diagTimeout {
		t.Fatalf("timeout returned a measurement: %q, %v", value, err)
	}
	if value, _, err := measureProxyGETDelay(transport(false), "https://probe.test/ok"); value != "" || classifyProbeError(err) != diagTLS {
		t.Fatalf("untrusted TLS passed: %q, %v", value, err)
	}
	if requests.Load() != 4 || len(domains) != 5 {
		t.Fatalf("unexpected request totals: HTTPS=%d SOCKS=%d", requests.Load(), len(domains))
	}
	for len(domains) > 0 {
		if got := <-domains; got != "probe.test" {
			t.Fatalf("unexpected SOCKS domain: %q", got)
		}
	}
	_ = socks.Close()
	if value, _, err := measureProxyGETDelay(transport(true), origin.URL); value != "" || err == nil || requests.Load() != 4 {
		t.Fatalf("failed proxy leaked a direct GET: %q, %v", value, err)
	}
	x = transport(true)
	x.Proxy = nil
	if value, _, err := measureProxyGETDelay(x, origin.URL); value != "" || err == nil || requests.Load() != 4 {
		t.Fatalf("changed transport leaked a direct GET: %q, %v", value, err)
	}
}
