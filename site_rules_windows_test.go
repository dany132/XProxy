//go:build windows

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func geoString(field byte, b []byte) []byte {
	s := []byte{(field << 3) | 2}
	s = binary.AppendUvarint(s, uint64(len(b)))
	return append(s, b...)
}

// Minimal GeoSiteList with one full-domain entry. This avoids
// touching external names or the geodata distributed with the running app.
func fixtureGeoSite(tempDataPath string) error {
	domain := append([]byte{0x08, 0x03}, geoString(2, []byte("category-fixture.invalid"))...)
	group := append(geoString(1, []byte("TEST-FIXTURE")), geoString(2, domain)...)
	return os.WriteFile(tempDataPath, geoString(1, group), 0600)
}
func availableTestPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSiteRulesValidation(t *testing.T) {
	p, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	s, e := (SiteRules{Enabled: true, Categories: []string{"YouTube", "geosite:youtube"}, Domains: []string{"Example.Test.", "example.test"}, Password: p}).normalized()
	if e != nil {
		t.Fatal(e)
	}
	if s.Port != defaultSitePort || len(s.Categories) != 1 || s.Categories[0] != "youtube" || len(s.Domains) != 1 || s.Domains[0] != "example.test" {
		t.Fatalf("incorrect canonicalization: %v %v", s.Categories, s.Domains)
	}
	for _, domain := range strings.Fields("127.0.0.1 example.test:80 *.example.test https://example.test/a a..test regex:.+") {
		if _, e := (SiteRules{Domains: []string{domain}}).normalized(); e == nil {
			t.Errorf("%q accepted", domain)
		}
	}
	if _, e := (SiteRules{Enabled: true, Categories: []string{"youtube"}}).normalized(); e == nil {
		t.Fatal("enabled without authentication")
	}
	if _, e := (SiteRules{Enabled: true, Password: p}).normalized(); e == nil {
		t.Fatal("enabled without policy")
	}
}

func TestSiteRulesOverRealXrayHTTP(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureXray(); err != nil {
		t.Fatal(err)
	}

	p, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct-local") }))
	defer direct.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(400)
			return
		}
		switch r.Host {
		case "category-fixture.invalid:80", "manual-fixture.invalid:80", strings.TrimPrefix(direct.URL, "http://"):
		default:
			w.WriteHeader(502)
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
		got, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		got.Body.Close()
		msg := "upstream:" + r.Host
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
	}))
	defer upstream.Close()
	proxy, e := parseProfile(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	sites := SiteRules{Enabled: true, Categories: []string{"youtube"}, Domains: []string{"manual-fixture.invalid"}, Port: availableTestPort(t), Password: p}
	base := State{Profiles: []Profile{proxy}, SelectedProfileID: proxy.ID, Sites: sites}

	// Verify the actual packaged GeoSite recognizes "youtube", but never send
	// any traffic for that public category from a test.
	r, _, e := startCore(base, []string{proxy.ID})
	if e != nil {
		t.Fatal(e)
	}
	r.stop()
	if e := fixtureGeoSite(filepath.Join(filepath.Dir(coreExe()), "geosite.dat")); e != nil {
		t.Fatal(e)
	}
	base.Sites.Categories = []string{"test-fixture"}
	got := startConnections(base, false)
	if got.err != nil {
		t.Fatal(got.err)
	}
	defer got.run.stop()
	if hasJournal() {
		t.Fatal("site-only mode touched the application filter journal")
	}
	if got.run.sitePort != base.Sites.Port {
		t.Fatal("unexpected site port")
	}
	v := func(a *url.Userinfo) *url.URL { return &url.URL{Scheme: "http", Host: base.Sites.address(), User: a} }
	query := func(px *url.URL, target string) (string, int, error) {
		tr := &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		res, e := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Get(target)
		if e != nil {
			return "", 0, e
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		return string(b), res.StatusCode, e
	}
	// No auth and incorrect password both reject without returning origin data.
	for _, cred := range []*url.Userinfo{nil, url.UserPassword(siteUser, "wrong")} {
		_, status, e := query(v(cred), direct.URL)
		if e != nil || status != 407 {
			t.Fatalf("unauthorized proxy: status %d, error %v", status, e)
		}
	}
	local := v(url.UserPassword(siteUser, p))
	for _, tc := range []struct{ url, want string }{
		{"http://category-fixture.invalid/demo", "upstream:category-fixture.invalid:80"},
		{"http://manual-fixture.invalid/demo", "upstream:manual-fixture.invalid:80"},
		{direct.URL + "/demo", "direct-local"},
	} {
		body, status, e := query(local, tc.url)
		if e != nil || status != 200 || body != tc.want {
			t.Fatalf("%s: got %d %q %v; want %q", tc.url, status, body, e, tc.want)
		}
	}
	// CONNECT follows the same routing table HTTPS clients use, while TLS
	// remains end-to-end. Use a reserved .invalid hostname, no external traffic.
	c, e := net.DialTimeout("tcp4", base.Sites.address(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	fake := &http.Request{Header: make(http.Header)}
	fake.SetBasicAuth(siteUser, p)
	_, e = fmt.Fprintf(c, "CONNECT category-fixture.invalid:80 HTTP/1.1\r\nHost: category-fixture.invalid:80\r\nProxy-Authorization: %s\r\n\r\n", fake.Header.Get("Authorization"))
	if e != nil {
		t.Fatal(e)
	}
	br := bufio.NewReader(c)
	res, e := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if e != nil || res.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v", e)
	}
	_, _ = io.WriteString(c, "GET /demo HTTP/1.1\r\nHost: category-fixture.invalid\r\nConnection: close\r\n\r\n")
	res, e = http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(b) != "upstream:category-fixture.invalid:80" {
		t.Fatal("CONNECT did not reach routed fixture")
	}
	got.run.stop()

	// With an app filter config constructed alongside the site listener, an
	// app's nonmatching destination still uses the selected profile, not direct.
	base.Rules = []Rule{{Path: "C:\\Test\\Browser.exe", ProfileID: proxy.ID}}
	run, f, e := startCore(base, []string{proxy.ID}) // deliberately do not start ProxiFyre
	if e != nil {
		t.Fatal(e)
	}
	defer run.stop()
	mapped := f["proxies"].([]obj)
	addr := mapped[0]["socks5ProxyEndpoint"].(string)
	u := &url.URL{Scheme: "socks5", Host: addr}
	if _, port, e := net.SplitHostPort(addr); e != nil || port == strconv.Itoa(base.Sites.Port) {
		t.Fatal("app inlet collided with site inlet")
	}
	body, status, e := query(u, direct.URL+"/demo")
	if e != nil || status != 200 || body != "upstream:"+strings.TrimPrefix(direct.URL, "http://") {
		t.Fatalf("app rule was not independently proxied: status %d body %q error %v", status, body, e)
	}
}

func TestSiteRulesRejectOccupiedPort(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	p, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := parseProfile("socks5://127.0.0.1:1")
	if e != nil {
		t.Fatal(e)
	}
	s := State{Sites: SiteRules{Enabled: true, Domains: []string{"test.invalid"}, Port: l.Addr().(*net.TCPAddr).Port, Password: p}, SelectedProfileID: cfg.ID, Profiles: []Profile{cfg}}
	result, _, e := startCore(s, []string{cfg.ID})
	if result != nil {
		defer result.stop()
	}
	if e == nil || !strings.Contains(e.Error(), "HTTP-порт") {
		t.Fatalf("port conflict not detected: %v", e)
	}
}

func TestSiteRulesModalLayout(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	// Isolate the browser recovery journal and the saved editor dimensions.
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old := state
	state = State{}
	defer func() { state = old }()
	if !makeSiteRulesWindow() {
		t.Fatal("failed to create isolated rules dialog")
	}
	defer call("DestroyWindow", siteWindow)
	if call("IsWindowVisible", siteWindow) != 0 {
		t.Fatal("test should not show a window")
	}
	var client windowRect
	if call("GetClientRect", siteWindow, uintptr(unsafe.Pointer(&client))) == 0 {
		t.Fatal("no dialog dimensions")
	}
	for child := call("GetWindow", siteWindow, 5); child != 0; child = call("GetWindow", child, 2) {
		var rect windowRect
		if call("GetWindowRect", child, uintptr(unsafe.Pointer(&rect))) == 0 {
			t.Fatal("missing dialog child")
		}
		lo, hi := point{X: rect.left, Y: rect.top}, point{X: rect.right, Y: rect.bottom}
		call("ScreenToClient", siteWindow, uintptr(unsafe.Pointer(&lo)))
		call("ScreenToClient", siteWindow, uintptr(unsafe.Pointer(&hi)))
		if lo.X < 0 || lo.Y < 0 || hi.X > client.right || hi.Y > client.bottom {
			t.Fatalf("dialog child out of bounds: %v %v %v", lo, hi, client)
		}
	}
	if siteRulesDraft().Enabled {
		t.Fatal("site routing default is not disabled")
	}
	setText(siteSearch, "youtube")
	updateAvailableSiteGroups()
	if len(visibleCatalogGroups) < 1 || visibleCatalogGroups[0] != "youtube" {
		t.Fatal("available sites not filtered")
	}
	send(siteAvailable, 0x185, 1, 0)
	send(siteWindow, 0x111, idAddSiteGroups, 0)
	send(siteWindow, 0x111, idAddSiteGroups, 0)
	if len(chosenSiteGroups) != 1 || chosenSiteGroups[0] != "youtube" {
		t.Fatalf("available selection failed: %v", chosenSiteGroups)
	}
	setText(siteSearch, "github")
	updateAvailableSiteGroups()
	send(siteAvailable, 0x185, 1, 0)
	send(siteWindow, 0x111, idAddSiteGroups, 0)
	if len(chosenSiteGroups) != 2 || chosenSiteGroups[1] != "github" {
		t.Fatalf("selection does not survive searching: %v", chosenSiteGroups)
	}
	send(siteSelected, 0x185, 1, 0)
	send(siteWindow, 0x111, idRemoveSiteGroups, 0)
	if len(chosenSiteGroups) != 1 || chosenSiteGroups[0] != "github" {
		t.Fatalf("remove failed: %v", chosenSiteGroups)
	}
	if draft := siteRulesDraft(); !draft.AutoBrowser || !draft.Enabled || draft.Port != 0 || draft.Password != "" {
		t.Fatal("a nonempty draft must enable automatic site routing without manual connection details")
	}
}

func TestSiteRulesBackupKeepsRulesButNotAuth(t *testing.T) {
	p, e := sitePassword()
	if e != nil {
		t.Fatal(e)
	}
	data, e := encodeBackup(State{Sites: SiteRules{Enabled: true, Categories: []string{"youtube"}, Port: defaultSitePort, Password: p}})
	if e != nil {
		t.Fatal(e)
	}
	s, e := openBackup(data)
	if e != nil {
		t.Fatal(e)
	}
	if s.Sites.Enabled || s.Sites.Password != "" || len(s.Sites.Categories) != 1 || s.Sites.Categories[0] != "youtube" {
		t.Fatal("backup should carry categories with site routing disabled and no device-local password")
	}
}

func TestPortableSettingsFileAcrossWindowsRoots(t *testing.T) {
	// Exercise the exact file helpers used after the native picker, with only
	// synthetic data and separate source and destination Windows app roots.
	testDir := t.TempDir()
	oldRoot := filepath.Join(testDir, "Source")
	newRoot := filepath.Join(testDir, "Destination")
	t.Setenv("LOCALAPPDATA", oldRoot)
	p, err := parseProfile("socks5://synthetic-user:synthetic-proxy-secret@example.test:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := newSubscription("Synthetic", "https://example.invalid/feed?token=synthetic-subscription-key")
	if err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(oldRoot, "Example", "Example.exe")
	s := State{Profiles: []Profile{p}, Rules: []Rule{{Path: oldPath, ProfileID: p.ID}}, SelectedProfileID: p.ID, Subscriptions: []Subscription{sub}}
	path := filepath.Join(testDir, "XProxy-settings-portable.xproxy")
	// Write a fixture in the old credential-bearing format to exercise the
	// existing importer independently of the current export command.
	if err := writeLegacySettingsFixture(path, s); err != nil {
		t.Fatal(err)
	}
	exported, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(exported, []byte("%LOCALAPPDATA%")) || bytes.Contains(exported, []byte("Source")) || s.Rules[0].Path != oldPath {
		t.Fatal("portable backup failed to normalize the rule path without changing source state")
	}

	t.Setenv("LOCALAPPDATA", newRoot)
	r := importSettingsFile(path, State{})
	if r.err != nil || r.newState == nil {
		t.Fatal("portable import failed", r.err)
	}
	saved, err := loadState()
	if err != nil || len(saved.Rules) != 1 || saved.Rules[0].Path != filepath.Join(newRoot, "Example", "Example.exe") ||
		len(saved.Profiles) != 1 || saved.SelectedProfileID == "" || saved.SelectedProfileID != saved.Rules[0].ProfileID ||
		saved.SelectedProfileID != saved.Profiles[0].ID || len(saved.Subscriptions) != 1 || saved.Subscriptions[0].URL != sub.URL ||
		!bytes.Contains(jsonBytes(saved.Profiles[0].Outbound), []byte("synthetic-proxy-secret")) {
		t.Fatal("portable import did not restore executable, chosen server, and credentials", err)
	}
	onDisk, err := os.ReadFile(filepath.Join(localDir(), "profiles.dpapi"))
	if err != nil || bytes.Contains(onDisk, []byte("synthetic-proxy-secret")) || bytes.Contains(onDisk, []byte("synthetic-subscription-key")) {
		t.Fatal("application state on the destination must still use DPAPI")
	}
	second := importSettingsFile(path, saved)
	if second.err != nil || second.newState == nil || len(second.newState.Rules) != 1 || len(second.newState.Profiles) != 1 || len(second.newState.Subscriptions) != 1 {
		t.Fatal("importing again should keep already configured rules and not duplicate settings", second.err)
	}
	finished, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(finished, exported) {
		t.Fatal("import modified the export", err)
	}
}

func TestRejectedSettingsFileDoesNotChangeLocalState(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	p, err := parseProfile("socks5://example.test:1080#Keep")
	if err != nil {
		t.Fatal(err)
	}
	current := State{Profiles: []Profile{p}, SelectedProfileID: p.ID}
	if err := saveState(current); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(localDir(), "profiles.dpapi")
	before, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	badPath, err := encodeBackup(State{Rules: []Rule{{Path: "%LOCALAPPDATA%\\..\\Windows\\cmd.exe"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{[]byte(legacyBackupHeader + "older encrypted file"), []byte(backupHeader + "{"), badPath} {
		path := filepath.Join(t.TempDir(), "bad.xproxy")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		result := importSettingsFile(path, current)
		if result.err == nil || result.newState != nil {
			t.Fatal("invalid import accepted")
		}
		after, err := os.ReadFile(profilePath)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("invalid or encrypted file modified the local app profile", err)
		}
		unchanged, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, unchanged) {
			t.Fatal("import modified the input file", err)
		}
	}
}

func TestSavingSitesEnablesAutomaticRoutingWithoutPrompt(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old, oldActive := state, active
	defer func() { state, active = old, oldActive }()
	profile, err := parseProfile("socks5://127.0.0.1:18888")
	if err != nil {
		t.Fatal(err)
	}
	state = State{Profiles: []Profile{profile}, SelectedProfileID: profile.ID, Sites: SiteRules{Domains: []string{"old.example"}}}
	active = nil
	if !makeSiteRulesWindow() {
		t.Fatal("cannot create site editor")
	}
	defer func() {
		if siteWindow != 0 {
			call("DestroyWindow", siteWindow)
		}
	}()
	if state.Sites.Enabled {
		t.Fatal("opening the editor enabled old inactive rules")
	}
	if call("GetDlgItem", siteWindow, 273) != 0 {
		t.Fatal("obsolete confirmation checkbox exists")
	}
	cases := []struct {
		domains, category string
		enabled           bool
	}{
		{"Example.Test.", "", true},
		{"", "youtube", true},
		{"", "", false},
	}
	for i, tc := range cases {
		if i > 0 && !makeSiteRulesWindow() {
			t.Fatal("cannot reopen site editor")
		}
		setText(siteDomains, tc.domains)
		chosenSiteGroups = nil
		if tc.category != "" {
			chosenSiteGroups = []string{tc.category}
		}
		dialogSiteCatalog = siteCatalog{"youtube": true}
		send(siteWindow, 0x111, idSaveSites, 0)
		if siteWindow != 0 {
			t.Fatal("save did not close the editor")
		}
		saved, err := loadState()
		if err != nil || saved.Sites.Enabled != tc.enabled || saved.hasRoutes() != tc.enabled || !saved.Sites.AutoBrowser || saved.Sites.Password != "" {
			t.Fatalf("case %d: unexpected site settings after native Save: %+v, %v", i, saved.Sites, err)
		}
		if tc.enabled {
			x, _, err := configs(saved, map[string]int{profile.ID: 18887}, "")
			if err != nil {
				t.Fatal(err)
			}
			tagged := map[string]bool{}
			for _, r := range x["routing"].(obj)["rules"].([]obj) {
				if tag, ok := r["ruleTag"].(string); ok {
					tagged[tag] = true
				}
			}
			if !tagged[siteAutoCheckTag] || !tagged[siteDomainProxyRuleTag] || !tagged[siteDirectTag] {
				t.Fatalf("case %d: no automatic split routing: %v", i, tagged)
			}
		}
		if active != nil || hasBrowserProxyJournal() {
			t.Fatal("saving rules while disconnected changed the network session")
		}
	}
}

func writeLegacySettingsFixture(path string, s State) error {
	if !strings.EqualFold(filepath.Ext(path), ".xproxy") {
		return fmt.Errorf("Для файла настроек используйте расширение .xproxy")
	}
	s.Rules = append([]Rule(nil), s.Rules...)
	for i := range s.Rules {
		s.Rules[i].Path = portablePath(s.Rules[i].Path, true)
	}
	b, err := encodeBackup(s)
	if err != nil {
		return err
	}
	defer clear(b)
	return atomicWrite(path, b)
}

func TestSettingsFileExportsOnlyFullBackup(t *testing.T) {
	p, err := parseProfile("socks5://synthetic-user:synthetic-test-secret@example.test:1080#Demo")
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{p}, SelectedProfileID: p.ID}
	path := filepath.Join(t.TempDir(), "XProxy-settings.xproxy")
	if err := exportSettingsFile(path, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(raw, []byte(fullBackupHeader)) || !bytes.Contains(raw, []byte("synthetic-test-secret")) {
		t.Fatal("the Windows export entry point did not preserve the full credentials-bearing backup", err)
	}
	jsonFile := filepath.Join(t.TempDir(), "XProxy-list.json")
	if err := exportSettingsFile(jsonFile, s); err == nil {
		t.Fatal("the Windows export entry point still accepts JSON")
	}
	if _, err := os.Lstat(jsonFile); !os.IsNotExist(err) {
		t.Fatal("the rejected file was created", err)
	}
}
