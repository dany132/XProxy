//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func geoIPFixture(tag string, rawIP ...[]byte) []byte {
	group := geoString(1, []byte(tag))
	for _, ip := range rawIP {
		cidr := append(geoString(1, ip), 0x10)
		cidr = binary.AppendUvarint(cidr, uint64(len(ip)*8))
		group = append(group, geoString(2, cidr)...)
	}
	return geoString(1, group)
}

func TestGeoIPCatalogUsesActualAsset(t *testing.T) {
	bundled, err := readBundledGeoIPCatalog()
	if err != nil || len(bundled) == 0 || !bundled["private"] {
		t.Fatalf("cannot read bundled GeoIP: tags %d, err %v", len(bundled), err)
	}
	t.Logf("available bundled GeoIP tags: %d", len(bundled))
	if _, err := readGeoIPCatalog(bytes.NewReader([]byte{0x0a, 0x20, 1})); err == nil {
		t.Fatal("accepted truncated data")
	}
	if tags := bundled.search("geoip:private"); len(tags) != 1 || tags[0] != "private" {
		t.Fatalf("invalid search: %v", tags)
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	dir := filepath.Dir(coreExe())
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), geoIPFixture("TEST-IP", []byte{127, 0, 0, 1}), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := loadGeoIPCatalog(nil)
	if err != nil || !got["test-ip"] || len(got) != 1 {
		t.Fatalf("using wrong geo asset: %v %v", got, err)
	}
}

func TestGeoIPRuleValidationAndBackup(t *testing.T) {
	for _, val := range []string{"!ru", "ru@a", "ext:fake:ru", "https://x", "ru,us", "ru\nalt"} {
		if _, err := (SiteRules{IPGroups: []string{val}}).normalized(); err == nil {
			t.Errorf("accepted unreconciled GeoIP config %q", val)
		}
	}
	s, err := (SiteRules{Enabled: true, AutoBrowser: true, IPGroups: []string{" GEOIP:RU ", "ru"}}).normalized()
	if err != nil || len(s.IPGroups) != 1 || s.IPGroups[0] != "ru" {
		t.Fatalf("GeoIP-only profile invalid: %v %v", s.IPGroups, err)
	}
	if err := (geoIPCatalog{"cn": true}).validate(s); err == nil {
		t.Fatal("enabled missing GeoIP group silently ignored")
	}
	p, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	s.Password = p
	b, e := sealBackup(State{Sites: s}, "test backup phrase")
	if e != nil {
		t.Fatal(e)
	}
	restored, e := openBackup(b, "test backup phrase")
	if e != nil {
		t.Fatal(e)
	}
	merged, _, e := mergeBackup(State{}, restored)
	if e != nil {
		t.Fatal(e)
	}
	for _, state := range []State{restored, merged} {
		if state.Sites.Enabled || state.Sites.Password != "" || len(state.Sites.IPGroups) != 1 || state.Sites.IPGroups[0] != "ru" {
			t.Fatal("GeoIP backup lost groups or restored a device-local opt-in")
		}
	}
}

func TestGeoIPUsesLiteralDestinationOnRealXray(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureXray(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(coreExe()), "geoip.dat")
	if err := os.WriteFile(path, geoIPFixture("TEST-IP", []byte{127, 0, 0, 1}, []byte{192, 0, 2, 42}), 0600); err != nil {
		t.Fatal(err)
	}
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct-local") }))
	defer direct.Close()
	literal := strings.TrimPrefix(direct.URL, "http://")
	directName := strings.Replace(direct.URL, "127.0.0.1", "localhost", 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || (r.Host != literal && r.Host != "192.0.2.42:80" && r.Host != "domain-fixture.invalid:80" && !strings.HasPrefix(r.Host, "localhost:")) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = rw.Flush()
		req, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		req.Body.Close()
		msg := "upstream:" + r.Host
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
	}))
	defer upstream.Close()
	p, e := parseProfile(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	pw, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	profile := State{Profiles: []Profile{p}, SelectedProfileID: p.ID, Sites: SiteRules{
		Enabled: true, IPGroups: []string{"test-ip"}, Port: availableTestPort(t), Password: pw,
	}}
	query := func(px *url.URL, target string, want string) {
		t.Helper()
		tr := &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		res, e := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Get(target)
		if e != nil {
			t.Fatalf("%s: %v", target, e)
		}
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		if e != nil || res.StatusCode != 200 || string(data) != want {
			t.Fatalf("%s got %d %q %v; want %q", target, res.StatusCode, data, e, want)
		}
	}
	// IP-only rules must start, without an empty domain rule stealing matches.
	run, _, e := startCore(profile, []string{p.ID})
	if e != nil {
		t.Fatal(e)
	}
	defer run.stop()
	px := &url.URL{Scheme: "http", Host: profile.Sites.address(), User: url.UserPassword(siteUser, pw)}
	query(px, "http://192.0.2.42/demo", "upstream:192.0.2.42:80")
	query(px, direct.URL+"/demo", "upstream:"+literal)
	// The same server falls through when named. No resolution for GeoIP.
	query(px, directName+"/demo", "direct-local")
	run.stop()
	profile.Sites.Domains = []string{"domain-fixture.invalid"}
	profile.Rules = []Rule{{Path: `C:\Test\GeoIPFixture.exe`, ProfileID: p.ID}}
	again, cfg, e := startCore(profile, []string{p.ID}) // no OS proxy or app filter
	if e != nil {
		t.Fatal(e)
	}
	defer again.stop()
	query(px, "http://domain-fixture.invalid/demo", "upstream:domain-fixture.invalid:80")
	query(px, directName+"/demo", "direct-local")
	socks := cfg["proxies"].([]obj)[0]["socks5ProxyEndpoint"].(string)
	query(&url.URL{Scheme: "socks5h", Host: socks}, directName+"/demo", "upstream:"+strings.TrimPrefix(directName, "http://"))
}

func TestSiteCatalogTabsShareOneEditorAndSaveBothDrafts(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old := state
	state = State{}
	defer func() { state = old }()
	dir := filepath.Dir(coreExe())
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := fixtureGeoSite(filepath.Join(dir, "geosite.dat")); err != nil {
		t.Fatal(err)
	}
	blob := append(geoIPFixture("RU", []byte{192, 0, 2, 1}), geoIPFixture("PRIVATE", []byte{127, 0, 0, 1})...)
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), blob, 0600); err != nil {
		t.Fatal(err)
	}
	if !makeSiteRulesWindow() {
		t.Fatal("could not create isolated editor")
	}
	defer func() {
		if siteWindow != 0 {
			call("DestroyWindow", siteWindow)
		}
	}()
	window, available, selected := siteWindow, siteAvailable, siteSelected
	if call("IsWindowVisible", window) != 0 || call("GetDlgItem", window, idTabGeoSite) == 0 || call("GetDlgItem", window, idTabGeoIP) == 0 {
		t.Fatal("expected a hidden editor with two catalog tabs")
	}
	command := func(id uintptr) { send(window, 0x111, id, call("GetDlgItem", window, id)) }
	add := func() {
		t.Helper()
		if send(available, 0x18b, 0, 0) != 1 {
			t.Fatalf("one available set expected in %v, got %v", activeSiteCatalog, visibleCatalogGroups)
		}
		send(available, 0x185, 1, 0) // LB_SETSEL
		command(idAddSiteGroups)
	}
	remove := func() {
		send(selected, 0x185, 1, 0)
		command(idRemoveSiteGroups)
	}
	wantDraft := func(sites, ips, domains []string) {
		t.Helper()
		draft := siteRulesDraft()
		if !slices.Equal(draft.Categories, sites) || !slices.Equal(draft.IPGroups, ips) || !slices.Equal(draft.Domains, domains) {
			t.Fatalf("unexpected draft: %+v", draft)
		}
	}
	sites, ips, domains := []string{"test-fixture"}, []string{"ru"}, []string{"manual.example"}
	if !siteTabIsActive(idTabGeoSite) || geoIPCatalogLoaded {
		t.Fatal("GeoSite should open first without loading GeoIP")
	}
	setText(siteSearch, "test-fixture")
	add()
	setText(siteDomains, "manual.example")
	command(idTabGeoIP)
	if siteWindow != window || siteAvailable != available || siteSelected != selected || !siteTabIsActive(idTabGeoIP) {
		t.Fatal("GeoIP must reuse the editor, search and lists")
	}
	if textOf(siteSearch) != "" || !strings.Contains(textOf(siteTabHint), "IP-адресов") || send(selected, 0x18b, 0, 0) != 0 {
		t.Fatal("GeoIP did not get its own view with matching guidance")
	}
	setText(siteSearch, "россия")
	add()
	wantDraft(sites, ips, domains)
	remove()
	wantDraft(sites, nil, domains)
	add()
	command(idTabGeoSite)
	if textOf(siteSearch) != "test-fixture" || send(selected, 0x18b, 0, 0) != 1 {
		t.Fatal("GeoSite lost its search or selected sets")
	}
	remove()
	wantDraft(nil, ips, domains)
	add()
	assertSiteControlGeometry(t, window)
	if dir := os.Getenv("XPROXY_SITE_DIALOG_RENDER_TEST_DIR"); dir != "" {
		renderSiteDialog(t, window, filepath.Join(dir, "XProxy-Tabs-GeoSite.png"))
	}

	command(idTabGeoIP)
	if textOf(siteSearch) != "россия" || send(selected, 0x18b, 0, 0) != 1 {
		t.Fatal("GeoIP lost its search or selected sets")
	}
	wantDraft(sites, ips, domains)
	if len(state.Sites.Categories) != 0 || len(state.Sites.IPGroups) != 0 || len(state.Sites.Domains) != 0 {
		t.Fatal("changing tabs or lists wrote live state before Save")
	}
	assertSiteControlGeometry(t, window)
	if dir := os.Getenv("XPROXY_SITE_DIALOG_RENDER_TEST_DIR"); dir != "" {
		renderSiteDialog(t, window, filepath.Join(dir, "XProxy-Tabs-GeoIP.png"))
	}
	initial := siteEditor.last
	beforeList := dashboardChildRect(window, siteAvailable)
	call("SetWindowPos", window, 0, 0, 0, uintptr(initial.Width+120), uintptr(initial.Height+90), 0x16) // NOMOVE | NOZORDER | NOACTIVATE
	afterList := dashboardChildRect(window, siteAvailable)
	if afterList.right <= beforeList.right || afterList.bottom <= beforeList.bottom {
		t.Fatal("the shared GeoIP list did not expand")
	}
	command(idSaveSites)
	if siteWindow != 0 {
		t.Fatal("Save did not close the editor")
	}
	persisted, err := loadState()
	if err != nil || !slices.Equal(persisted.Sites.Categories, sites) || !slices.Equal(persisted.Sites.IPGroups, ips) || !slices.Equal(persisted.Sites.Domains, domains) {
		t.Fatalf("Save must persist both tabs and custom domains: %+v, %v", persisted.Sites, err)
	}
	size := readSiteEditorSize(siteEditorLayoutPath())
	if size.Width <= initial.Width || size.Height <= initial.Height {
		t.Fatalf("size did not persist on Save: %v, original %v", size, initial)
	}
	if !makeSiteRulesWindow() {
		t.Fatal("failed to reopen editor after Save")
	}
	window = siteWindow
	work := currentWorkArea(siteWindow)
	w, h := fitSiteEditorSize(size, siteEditor.dpi, siteEditor.minW, siteEditor.minH, int(work.right-work.left), int(work.bottom-work.top))
	if got := siteEditor.last; got.Width != w || got.Height != h {
		t.Fatalf("restored size %v, expected %dx%d", got, w, h)
	}
	wantDraft(sites, ips, domains)
	assertSiteControlGeometry(t, window)
	command(idTabGeoIP)
	selected = siteSelected
	remove()
	wantDraft(sites, nil, domains)
	command(idCancelSites)
	persisted, err = loadState()
	if err != nil || !slices.Equal(persisted.Sites.IPGroups, ips) {
		t.Fatal("closing the editor committed the unsaved GeoIP selection")
	}
}
