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
	"testing"
	"time"
)

type fakeBrowserProxy struct {
	state                 browserProxyState
	writes, notifications int
	failPartial           bool
}

func (f *fakeBrowserProxy) current() (browserProxyState, error) { return f.state, nil }
func (f *fakeBrowserProxy) change(flags uint32, server string) error {
	f.writes++
	f.state.Server = server
	if f.failPartial {
		f.failPartial = false
		return fmt.Errorf("simulated failure after first option")
	}
	f.state.Flags = flags
	return nil
}
func (f *fakeBrowserProxy) notify() { f.notifications++ }

type fakeBrowserJournal struct {
	saved    *browserProxyRecovery
	failSave bool
}

func (f *fakeBrowserJournal) load() (*browserProxyRecovery, error) { return f.saved, nil }
func (f *fakeBrowserJournal) save(j browserProxyRecovery) error {
	if f.failSave {
		return fmt.Errorf("cannot write journal")
	}
	f.saved = &j
	return nil
}
func (f *fakeBrowserJournal) remove() error { f.saved = nil; return nil }

func TestBrowserProxyTransactionRestoresWPAD(t *testing.T) {
	base := browserProxyState{Flags: browserProxyDirect | browserProxyDetect, Server: "old-inactive.example.invalid:8080", BypassHash: headerMask("<local>"), PACHash: headerMask("preserve-disabled-pac")}
	fake := &fakeBrowserProxy{state: base}
	disk := &fakeBrowserJournal{}
	if e := (browserProxyTxn{fake, disk}).start(19382); e != nil {
		t.Fatal(e)
	}
	if fake.state.Flags != browserProxyDirect|browserProxyExplicit || fake.state.Server != "127.0.0.1:19382" || disk.saved == nil || fake.notifications != 1 {
		t.Fatal("incorrect browser proxy activation")
	}
	// Independent transaction emulates next process startup after a crash.
	restored, e := (browserProxyTxn{fake, disk}).restore()
	if !restored || e != nil || fake.state != base || disk.saved != nil || fake.notifications != 2 {
		t.Fatalf("restoration failed: %v", e)
	}
}
func TestBrowserProxyDoesNotOverwriteExistingOrUnjournaledSettings(t *testing.T) {
	for _, flags := range []uint32{browserProxyExplicit, browserProxyDirect | browserProxyPAC} {
		b := &fakeBrowserProxy{state: browserProxyState{Flags: flags, Server: "other.example.invalid:80"}}
		j := &fakeBrowserJournal{}
		if e := (browserProxyTxn{b, j}).start(19382); e == nil || b.writes != 0 || j.saved != nil {
			t.Fatal("overrode a third-party proxy")
		}
	}
	b := &fakeBrowserProxy{state: browserProxyState{Flags: browserProxyDirect}}
	j := &fakeBrowserJournal{failSave: true}
	if e := (browserProxyTxn{b, j}).start(19382); e == nil || b.writes != 0 {
		t.Fatal("wrote an unjournaled proxy")
	}
}
func TestBrowserProxyLeavesThirdPartyChangesAndRecoversPartialFailure(t *testing.T) {
	base := browserProxyState{Flags: browserProxyDirect | browserProxyDetect}
	b := &fakeBrowserProxy{state: base, failPartial: true}
	j := &fakeBrowserJournal{}
	tx := browserProxyTxn{b, j}
	if e := tx.start(19382); e == nil || b.state != base || j.saved != nil {
		t.Fatal("partial failure was not recovered")
	}
	if e := tx.start(19382); e != nil {
		t.Fatal(e)
	}
	b.state.Server = "changed.by.user.invalid:123"
	changed := b.state
	writes := b.writes
	if restored, e := tx.restore(); restored || e != nil || b.state != changed || b.writes != writes || j.saved != nil {
		t.Fatal("rewrote new third-party settings")
	}
}
func TestBrowserProxyRetainsJournalWhenPACAndOwnedExplicitEndpointCoexist(t *testing.T) {
	b := &fakeBrowserProxy{state: browserProxyState{Flags: browserProxyDirect | browserProxyDetect}}
	j := &fakeBrowserJournal{}
	tx := browserProxyTxn{b, j}
	if e := tx.start(19382); e != nil {
		t.Fatal(e)
	}
	saved := *j.saved
	b.state.Flags |= browserProxyPAC
	b.state.PACHash = headerMask("new-pac")
	changed := b.state
	writes, notifications := b.writes, b.notifications
	if restored, e := tx.restore(); restored || e == nil || !strings.Contains(e.Error(), saved.Applied.Server) ||
		j.saved == nil || *j.saved != saved || b.state != changed || b.writes != writes || b.notifications != notifications {
		t.Fatalf("mixed proxy must not be overwritten or treated as released: %v", e)
	}

	// After the user disables only the explicit proxy, the same inactive
	// address may remain stored, but an independent PAC owns the route.
	b.state.Flags &^= browserProxyExplicit
	changed = b.state
	if restored, e := tx.restore(); restored || e != nil ||
		j.saved != nil || b.state != changed || b.writes != writes || b.notifications != notifications {
		t.Fatalf("confirmed release must keep the new PAC unchanged: %v", e)
	}
}

func TestBrowserProxyPreservesIndependentBypassEdit(t *testing.T) {
	b := &fakeBrowserProxy{state: browserProxyState{Flags: browserProxyDirect | browserProxyDetect, BypassHash: headerMask("<local>")}}
	j := &fakeBrowserJournal{}
	txn := browserProxyTxn{b, j}
	if e := txn.start(19382); e != nil {
		t.Fatal(e)
	}
	var newBypass = headerMask("new-exceptions")
	b.state.BypassHash = newBypass
	restored, e := txn.restore()
	if !restored || e != nil || b.state.Flags != browserProxyDirect|browserProxyDetect || b.state.Server != "" || b.state.BypassHash != newBypass || j.saved != nil {
		t.Fatalf("changed or stranded an independently edited proxy: %v", e)
	}
}

func TestBrowserProxyDiskJournalProtectsOpaqueData(t *testing.T) {
	p := filepath.Join(t.TempDir(), "proxy-recovery.dpapi")
	d := browserProxyDiskJournal{p}
	j := browserProxyRecovery{
		Before:  browserProxyState{Flags: browserProxyDirect, Server: "unused.local.secret.invalid:8888"},
		Applied: browserProxyState{Flags: browserProxyDirect | browserProxyExplicit, Server: "127.0.0.1:19382"},
	}
	if e := d.save(j); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(p)
	if e != nil || strings.Contains(string(b), j.Before.Server) {
		t.Fatal("journal was not protected")
	}
	got, e := d.load()
	if e != nil || got == nil || *got != j {
		t.Fatalf("round trip failed: %v", e)
	}
	if e = d.remove(); e != nil {
		t.Fatal(e)
	}
	if got, e = d.load(); got != nil || e != nil {
		t.Fatal("removed journal still present")
	}
}

func TestAutoBrowserSitesOverRealXrayNoSystemChanges(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if e := os.Mkdir(protectedDir(), 0700); e != nil {
		t.Fatal(e)
	}
	if e := ensureXray(); e != nil {
		t.Fatal(e)
	}
	if e := fixtureGeoSite(filepath.Join(filepath.Dir(coreExe()), "geosite.dat")); e != nil {
		t.Fatal(e)
	}
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "direct") }))
	defer direct.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "category-fixture.invalid:80" {
			w.WriteHeader(502)
			return
		}
		c, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = rw.Flush()
		got, e := http.ReadRequest(rw.Reader)
		if e != nil {
			return
		}
		got.Body.Close()
		_, _ = fmt.Fprint(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nselected")
	}))
	defer upstream.Close()
	proxy, e := parseProfile(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	a := SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"test-fixture"}}
	s := State{Profiles: []Profile{proxy}, SelectedProfileID: proxy.ID, Sites: a}
	run, _, e := startCore(s, []string{proxy.ID})
	if e != nil {
		t.Fatal(e)
	}
	defer run.stop()
	if !run.siteAuto || run.sitePort < 1024 || !siteAutoHTTPReady(run.sitePort) || hasBrowserProxyJournal() {
		t.Fatal("wrong readiness or unexpected real lease")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", run.sitePort)
	if _, e := net.ResolveTCPAddr("tcp4", addr); e != nil {
		t.Fatal(e)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, check := range []struct{ url, want string }{
		{"http://category-fixture.invalid/demo", "selected"},
		{direct.URL + "/demo", "direct"},
	} {
		r, e := c.Get(check.url)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(io.LimitReader(r.Body, 1024))
		_ = r.Body.Close()
		if e != nil || r.StatusCode != 200 || string(b) != check.want {
			t.Fatalf("unexpected route: %d %q %v", r.StatusCode, b, e)
		}
	}
}
