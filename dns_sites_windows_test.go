//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const siteDNSFixtureVersion = "26.11.9"
const siteDNSFixtureDomain = "domain-fixture.invalid"
const siteDNSFixtureCategoryDomain = "category-fixture.invalid"
const siteDNSFixtureMissing = "negative-fixture.invalid"
const siteDNSFixtureAnswer = "198.18.0.17"

// Never use the running/installed Xray. This optional fixture verifies the
// exact official ZIP that was already staged for the isolated tests.
func siteDNSFixtureXray(t *testing.T) string {
	t.Helper()
	p := os.Getenv("XPROXY_TEST_SITE_DOH_XRAY_ZIP")
	if p == "" {
		t.Skip("set XPROXY_TEST_SITE_DOH_XRAY_ZIP to the pinned Windows x64 Xray archive")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCoreArchiveBytes+1))
	if err != nil || len(b) > maxCoreArchiveBytes || fmt.Sprintf("%x", sha256.Sum256(b)) != appFullUninstallCoreArchiveSHA {
		t.Fatalf("not the pinned official Xray %s ZIP: %v", siteDNSFixtureVersion, err)
	}
	dir := t.TempDir()
	if err := unpackVerifiedXray(b, dir); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "xray.exe")
	body, err := os.ReadFile(exe)
	pin := appFullUninstallCorePins["xray.exe"]
	if err != nil || uint64(len(body)) != pin.size || fmt.Sprintf("%x", sha256.Sum256(body)) != pin.sha {
		t.Fatalf("not the pinned official Xray executable: %v", err)
	}
	if err := fixtureGeoSite(filepath.Join(dir, "geosite.dat")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), geoIPFixture("TEST-IP", []byte{127, 0, 0, 1}), 0600); err != nil {
		t.Fatal(err)
	}
	return exe
}

type siteDNSFixtureTraffic struct {
	mu           sync.Mutex
	sources      map[string]bool
	dials        map[string]int
	queries      map[string]int
	unproxied    int
	clientHellos int
	directHellos int
}

func (s *siteDNSFixtureTraffic) count(target string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials[target]
}

func (s *siteDNSFixtureTraffic) counters(host string) (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries[host], s.unproxied
}

func (s *siteDNSFixtureTraffic) helloCounts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clientHellos, s.directHellos
}

// Handle one bounded DNS wire query. Return A only for the two named
// fixtures, empty AAAA for both, and authoritative NXDOMAIN for the negative.
func siteDNSFixtureAnswerWire(wire []byte) (string, []byte, bool) {
	if len(wire) < 17 || len(wire) > 4096 || binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return "", nil, false
	}
	var labels []string
	i := 12
	for {
		if i >= len(wire) {
			return "", nil, false
		}
		n := int(wire[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(wire) {
			return "", nil, false
		}
		labels = append(labels, string(wire[i:i+n]))
		i += n
	}
	if i+4 > len(wire) {
		return "", nil, false
	}
	name := strings.ToLower(strings.Join(labels, "."))
	qt := binary.BigEndian.Uint16(wire[i : i+2])
	if binary.BigEndian.Uint16(wire[i+2:i+4]) != 1 {
		return "", nil, false
	}
	answer := append([]byte(nil), wire[:i+4]...)
	for n := 2; n < 12; n++ {
		answer[n] = 0
	}
	answer[2], answer[3], answer[5] = 0x85, 0x80, 1 // QR, AA, RD, RA, one question.
	switch name {
	case siteDNSFixtureDomain, siteDNSFixtureCategoryDomain:
		if qt == 1 {
			answer[7] = 1
			answer = append(answer, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
			answer = append(answer, net.ParseIP(siteDNSFixtureAnswer).To4()...)
		}
	case siteDNSFixtureMissing:
		answer[3] |= 3
	default:
		return "", nil, false
	}
	return name, answer, true
}

// A fresh endpoint certificate cannot coincide with any previously trusted
// Go fixture root or another test's trust anchor. Never install it anywhere.
func siteDNSFixtureUntrustedCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}
}

func siteDNSFixtureDoH(t *testing.T, trace *siteDNSFixtureTraffic, mode string) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace.mu.Lock()
		proxied := trace.sources[r.RemoteAddr]
		if !proxied {
			trace.unproxied++
		}
		trace.mu.Unlock()
		if !proxied || r.ProtoMajor != 2 || r.URL.Path != "/dns-query" {
			http.Error(w, "unexpected unproxied or non-HTTP/2 request", http.StatusBadGateway)
			return
		}
		var b []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			encoded := r.URL.Query().Get("dns")
			if len(encoded) > 8192 {
				http.Error(w, "oversize", http.StatusBadRequest)
				return
			}
			b, err = base64.RawURLEncoding.DecodeString(encoded)
		case http.MethodPost:
			b, err = io.ReadAll(io.LimitReader(r.Body, 4097))
		default:
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		name, answer, ok := siteDNSFixtureAnswerWire(b)
		if err != nil || !ok {
			http.Error(w, "invalid fixture query", http.StatusBadRequest)
			return
		}
		trace.mu.Lock()
		trace.queries[name]++
		trace.mu.Unlock()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer)
	}))
	if mode == "h2c" {
		p := new(http.Protocols)
		p.SetUnencryptedHTTP2(true)
		s.Config.Protocols = p
		s.Start()
	} else {
		s.EnableHTTP2 = true
		var pair tls.Certificate
		if mode == "trusted" {
			// Only a disposable VM supplies a locally trusted fixture cert.
			// This test never adds or removes roots or reads the real profile.
			var err error
			pair, err = tls.LoadX509KeyPair(os.Getenv("XPROXY_TEST_SITE_DOH_CERT_PEM"), os.Getenv("XPROXY_TEST_SITE_DOH_KEY_PEM"))
			if err != nil {
				s.Close()
				t.Fatal(err)
			}
		} else {
			pair = siteDNSFixtureUntrustedCertificate(t)
		}
		s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				trace.mu.Lock()
				defer trace.mu.Unlock()
				trace.clientHellos++
				if !trace.sources[hello.Conn.RemoteAddr().String()] {
					trace.directHellos++
				}
				return nil, nil
			},
		}
		s.StartTLS()
	}
	t.Cleanup(s.Close)
	return s
}

func siteDNSFixtureUpstream(t *testing.T, trace *siteDNSFixtureTraffic, resolverAddr, originAddr string, forwardNames bool) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		trace.mu.Lock()
		trace.dials[r.Host]++
		trace.mu.Unlock()
		var target string
		switch r.Host {
		case resolverAddr, originAddr:
			target = r.Host
		case siteDNSFixtureAnswer + ":443":
			target = originAddr // Synthetic answer is never dialled on a real network.
		case siteDNSFixtureDomain + ":443", siteDNSFixtureCategoryDomain + ":443", siteDNSFixtureMissing + ":443":
			if forwardNames {
				target = originAddr
			}
		}
		if target == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		// All targets above are addresses of listeners owned by this test.
		end, err := net.DialTimeout("tcp4", target, time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer end.Close()
		if target == resolverAddr {
			trace.mu.Lock()
			trace.sources[end.LocalAddr().String()] = true
			trace.mu.Unlock()
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		deadline := time.Now().Add(5 * time.Second)
		_ = c.SetDeadline(deadline)
		_ = end.SetDeadline(deadline)
		if _, err := rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil || rw.Flush() != nil {
			return
		}
		sent := make(chan struct{})
		go func() { _, _ = io.Copy(end, rw.Reader); close(sent) }()
		_, _ = io.Copy(c, end)
		_ = c.Close()
		_ = end.Close()
		<-sent
	}))
	t.Cleanup(s.Close)
	return s
}

func siteDNSFixtureCore(t *testing.T, exe string, s State, mode string) string {
	t.Helper()
	site, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	s.Sites.Port = site.Addr().(*net.TCPAddr).Port
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	cfg, f, err := configsWithActivity(s, map[string]int{s.SelectedProfileID: backend.Addr().(*net.TCPAddr).Port}, nil, "XProxy.exe")
	if err != nil {
		t.Fatal(err)
	}
	if f["dns"].(obj)["mode"] != "Direct" || len(f["proxies"].([]obj)) != 0 {
		t.Fatal("website-only policy modified Windows/app filter DNS")
	}
	dns, exists := cfg["dns"].(obj)
	if exists != s.DNS.SitesEnabled {
		t.Fatal("unexpected DNS configuration for website-only policy")
	}
	if exists {
		servers, ok := dns["servers"].([]string)
		if !ok || len(servers) != 1 || servers[0] != s.DNS.DoHURL {
			t.Fatal("configured website resolver was not used")
		}
		if mode == "h2c" {
			// Test-only trust-free substitution. Xray still sends RFC 8484
			// messages via HTTP/2 and the same selected routing machinery.
			// All production cases retain the exact HTTPS endpoint.
			dns["servers"] = []string{"h2c://" + strings.TrimPrefix(servers[0], "https://")}
		}
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "site-dns.json")
	if err := os.WriteFile(file, jsonBytes(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	buildCommand := func(args ...string) *exec.Cmd {
		cmd := hidden(ctx, exe, args...)
		cmd.Dir = filepath.Dir(exe)
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "TMP=" + dir, "TEMP=" + dir,
			"XRAY_LOCATION_ASSET=" + cmd.Dir}
		return cmd
	}
	check := buildCommand("run", "-test", "-c", file)
	if output, err := check.CombinedOutput(); err != nil {
		t.Fatalf("Xray rejected synthetic configuration: %v\n%s", err, output)
	}
	site.Close()
	backend.Close()
	cmd := buildCommand("run", "-c", file)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-exited:
		case <-time.After(4 * time.Second):
			t.Error("did not reap the isolated Xray child")
		}
	})
	start := time.Now()
	for time.Since(start) < 4*time.Second {
		if siteAutoHTTPReady(s.Sites.Port) {
			return fmt.Sprintf("http://127.0.0.1:%d", s.Sites.Port)
		}
		select {
		case err := <-exited:
			exited <- err // Leave completion for cleanup.
			t.Fatalf("isolated Xray did not start: %v\n%s", err, out.String())
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatal("isolated HTTP proxy did not become ready")
	return ""
}

func TestSiteDNSSelectedConnectionNative(t *testing.T) {
	exe := siteDNSFixtureXray(t)
	for _, tc := range []struct {
		name, mode string
		enabled    bool
	}{
		{"off-connect-preserves-hostname", "h2c", false},
		{"h2c-selected-connection", "h2c", true},
		{"https-untrusted-no-target-fallback", "untrusted", true},
		{"https-trusted-disposable", "trusted", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode == "trusted" && (os.Getenv("XPROXY_TEST_SITE_DOH_DISPOSABLE") != "1" ||
				os.Getenv("XPROXY_TEST_SITE_DOH_CERT_PEM") == "" || os.Getenv("XPROXY_TEST_SITE_DOH_KEY_PEM") == "") {
				t.Skip("positive TLS requires a pre-trusted ephemeral fixture certificate in an isolated VM")
			}
			trace := &siteDNSFixtureTraffic{sources: map[string]bool{}, dials: map[string]int{}, queries: map[string]int{}}
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				_, _ = fmt.Fprint(w, "origin:", req.Host)
			}))
			t.Cleanup(origin.Close)
			resolver := siteDNSFixtureDoH(t, trace, tc.mode)
			doh, _ := url.Parse(resolver.URL)
			originURL, _ := url.Parse(origin.URL)
			upstream := siteDNSFixtureUpstream(t, trace, doh.Host, originURL.Host, !tc.enabled)
			p, err := parseProfile(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			state := State{Profiles: []Profile{p}, SelectedProfileID: p.ID,
				Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{siteDNSFixtureDomain, siteDNSFixtureMissing},
					Categories: []string{"test-fixture"}, IPGroups: []string{"test-ip"}},
				DNS: DNSSettings{SitesEnabled: tc.enabled, DoHURL: "https://" + doh.Host + "/dns-query"}}
			proxy, err := url.Parse(siteDNSFixtureCore(t, exe, state, tc.mode))
			if err != nil {
				t.Fatal(err)
			}
			tr := origin.Client().Transport.(*http.Transport).Clone()
			tr.Proxy = http.ProxyURL(proxy)
			tr.DisableKeepAlives = true
			tr.TLSClientConfig.ServerName = "127.0.0.1"
			t.Cleanup(tr.CloseIdleConnections)
			c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			request := func(target, host string, success bool) {
				t.Helper()
				resp, err := c.Get(target)
				if err != nil {
					if !success {
						return
					}
					t.Fatalf("no response from local origin for %s: %v", host, err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
				realSuccess := err == nil && resp.StatusCode == http.StatusOK && string(body) == "origin:"+host
				if realSuccess != success {
					t.Fatalf("origin success=%v for %s, expected %v (status %d)", realSuccess, host, success, resp.StatusCode)
				}
			}

			directHost := net.JoinHostPort("localhost", originURL.Port())
			request("https://"+directHost, directHost, true)
			request(origin.URL, originURL.Host, true)
			if trace.count(directHost) != 0 || trace.count(originURL.Host) != 1 || trace.count(doh.Host) != 0 {
				t.Fatal("direct/GeoIP controls changed or used the website resolver")
			}
			request("https://"+siteDNSFixtureDomain, siteDNSFixtureDomain, tc.mode != "untrusted")
			if tc.mode != "untrusted" {
				request("https://"+siteDNSFixtureCategoryDomain, siteDNSFixtureCategoryDomain, true)
			}
			if !tc.enabled {
				if trace.count(siteDNSFixtureDomain+":443") != 1 || trace.count(siteDNSFixtureCategoryDomain+":443") != 1 ||
					trace.count(doh.Host) != 0 || trace.count(siteDNSFixtureAnswer+":443") != 0 {
					t.Fatal("disabled policy did not preserve the hostname at the selected upstream")
				}
				return
			}
			domainCount, directDNS := trace.counters(siteDNSFixtureDomain)
			categoryCount, _ := trace.counters(siteDNSFixtureCategoryDomain)
			if trace.count(doh.Host) == 0 || trace.count(siteDNSFixtureDomain+":443") != 0 ||
				trace.count(siteDNSFixtureCategoryDomain+":443") != 0 || directDNS != 0 {
				t.Fatal("website DNS transport bypassed the selected upstream or fell back to the original hostname")
			}
			if tc.mode == "untrusted" {
				hellos, direct := trace.helloCounts()
				if hellos == 0 || direct != 0 || domainCount != 0 || trace.count(siteDNSFixtureAnswer+":443") != 0 {
					t.Fatal("TLS did not fail before the target, or the resolver used an unexpected route")
				}
				return
			}
			if domainCount == 0 || categoryCount == 0 || trace.count(siteDNSFixtureAnswer+":443") != 2 {
				t.Fatalf("DoH answers did not change both website destinations: domain %d, category %d, IP dials %d",
					domainCount, categoryCount, trace.count(siteDNSFixtureAnswer+":443"))
			}
			before := trace.count(siteDNSFixtureAnswer + ":443")
			request("https://"+siteDNSFixtureMissing, siteDNSFixtureMissing, false)
			missingCount, directDNS := trace.counters(siteDNSFixtureMissing)
			if missingCount == 0 || directDNS != 0 || trace.count(siteDNSFixtureMissing+":443") != 0 ||
				trace.count(siteDNSFixtureAnswer+":443") != before {
				t.Fatal("NXDOMAIN caused an unapproved target/fallback connection")
			}
		})
	}
}
