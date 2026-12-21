//go:build windows

package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Model a browser HTTPS request: CONNECT to the automatic, unauthenticated
// loopback inbound, followed by end-to-end TLS to the origin. No real Windows
// settings, filter service, external server or browser profile are used.
func TestAutoGeoSiteHTTPSWithAppRules(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureXray(); err != nil {
		t.Fatal(err)
	}
	if err := fixtureGeoSite(filepath.Join(filepath.Dir(coreExe()), "geosite.dat")); err != nil {
		t.Fatal(err)
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.Host)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")
	var selected atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "category-fixture.invalid:443" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		selected.Add(1)
		end, err := net.DialTimeout("tcp4", originAddr, time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer end.Close()
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		deadline := time.Now().Add(5 * time.Second)
		_ = c.SetDeadline(deadline)
		_ = end.SetDeadline(deadline)
		if _, err = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		if err = rw.Flush(); err != nil {
			return
		}
		sent := make(chan struct{})
		go func() { _, _ = io.Copy(end, rw.Reader); close(sent) }()
		_, _ = io.Copy(c, end)
		_ = c.Close()
		_ = end.Close()
		<-sent
	}))
	defer upstream.Close()

	profile, err := parseProfile(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{profile}, SelectedProfileID: profile.ID,
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"test-fixture"}},
		Rules: []Rule{{Path: `C:\Fixture\AnotherApp.exe`, ProfileID: profile.ID}},
	}
	transfer := filepath.Join(t.TempDir(), "XProxy-transfer.xproxy")
	if err := exportFullSettingsFile(transfer, s); err != nil {
		t.Fatal(err)
	}
	imported := importSettingsFile(transfer, State{})
	if imported.err != nil || imported.newState == nil {
		t.Fatalf("full settings transfer failed: %v", imported.err)
	}
	s, err = loadState()
	if err != nil || !s.Sites.Enabled || !s.Sites.AutoBrowser || globalServer(s) == "" || len(s.Rules) != 1 {
		t.Fatalf("saved transfer cannot immediately route websites and applications: %v", err)
	}
	run, filter, err := startCore(s, []string{globalServer(s)})
	if err != nil {
		t.Fatal(err)
	}
	defer run.stop()
	if !run.siteAuto || !siteAutoHTTPReady(run.sitePort) || hasBrowserProxyJournal() || filter["bypassLan"] != true {
		t.Fatal("wrong listener, test changed system state, or LAN bypass missing")
	}
	tr := origin.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", run.sitePort)})
	tr.TLSClientConfig.ServerName = "127.0.0.1" // test certificate is for the local fixture
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	for _, test := range []struct {
		address, wantHost string
		upstreamCount     int32
	}{
		{"https://category-fixture.invalid/", "category-fixture.invalid", 1},
		{origin.URL, originAddr, 1},
	} {
		res, err := c.Get(test.address)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 1024))
		_ = res.Body.Close()
		if err != nil || string(b) != test.wantHost || res.StatusCode != 200 || selected.Load() != test.upstreamCount {
			t.Fatalf("HTTPS route incorrect: status=%d upstream=%d body=%q read=%v", res.StatusCode, selected.Load(), b, err)
		}
	}
}
