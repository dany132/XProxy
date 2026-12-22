//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const update0725PeerEnv = "XPROXY_TEST_0725_PROFILE_PEER"
const update0725ExpectedRoot = "XPROXY_TEST_0725_PROFILE_ROOT"

// Frozen from 0.7.25 (6fce6f99), deliberately not produced by the current
// State/saveState implementation. The fixture models the user's populated
// profile, plus a subscription, authenticated outbounds, opt-in program DNS,
// and an IP group. All names, URLs, credentials and executable paths are synthetic.
func update0725LegacyJSON(firstRule, secondRule string) []byte {
	return []byte(fmt.Sprintf(`{
 "Profiles":[
  {"ID":"111111111111111111111111","Name":"Legacy SOCKS5 fixture","Kind":"SOCKS5","Host":"proxy.example.invalid","Port":1080,
   "Outbound":{"protocol":"socks","settings":{"servers":[{"address":"proxy.example.invalid","port":1080,"users":[{"user":"fixture-user","pass":"fixture-only-password"}]}]}}},
  {"ID":"222222222222222222222222","Name":"Legacy VLESS fixture","Kind":"VLESS","Host":"vless.example.invalid","Port":443,
   "Outbound":{"protocol":"vless","settings":{"vnext":[{"address":"vless.example.invalid","port":443,"users":[{"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}]}]},
   "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"vless.example.invalid"}}},"SubscriptionID":"333333333333333333333333"}
 ],
 "Rules":[{"Path":%q,"ProfileID":"222222222222222222222222"},{"Path":%q,"ProfileID":"222222222222222222222222"}],
 "SelectedProfileID":"222222222222222222222222",
 "DNS":{"Enabled":true,"DoHURL":"https://dns.example.invalid/dns-query"},
 "Subscriptions":[{"ID":"333333333333333333333333","Name":"Legacy feed fixture","URL":"https://feed.example.invalid/fixture?key=fixture","UpdatedAt":"2025-01-02T03:04:05Z"}],
 "Sites":{"Enabled":true,"AutoBrowser":true,"Categories":["youtube","google","telegram","openai","discord","github","facebook","instagram","twitter"],"Domains":["site.example.invalid"],"IPGroups":["private"],"Port":18088,"Password":"ZmFrZXNpdGVwYXNzd29yZDEyMzQ1Njc4"}
}`, firstRule, secondRule))
}

const update0725PrefsJSON = `{"StartInTray":false,"AutoConnect":false,"CheckRoute":true}`

func TestAppUpdate0725PortableProfileCompatibility(t *testing.T) {
	root := finalBootstrapFixturePath(t, t.TempDir())
	dataRoot := filepath.Join(root, "profile")
	t.Setenv("LOCALAPPDATA", dataRoot)
	t.Setenv("ProgramFiles", filepath.Join(root, "program-files"))
	t.Setenv(update0725ExpectedRoot, dataRoot)
	if !strings.EqualFold(localDir(), filepath.Join(dataRoot, "XProxy")) {
		t.Fatal("refusing to exercise profile persistence outside the isolated fixture")
	}

	dirs := []string{
		filepath.Join(root, "old desktop location"),
		filepath.Join(root, "\u0420\u0430\u0431\u043e\u0447\u0438\u0439 \u0441\u0442\u043e\u043b", "new location"),
		filepath.Join(root, "unrelated cwd"),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	rulePaths := []string{filepath.Join(dirs[0], "fixture-a.exe"), filepath.Join(dirs[0], "fixture-b.exe")}
	for _, path := range rulePaths {
		if err := os.WriteFile(path, []byte("synthetic program rule (not executed)"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw := update0725LegacyJSON(rulePaths[0], rulePaths[1])
	encrypted, err := dpapi(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte("fixture-only-password")) {
		t.Fatal("legacy fixture unexpectedly stores credentials in clear text")
	}
	statePath := filepath.Join(dataRoot, "XProxy", "profiles.dpapi")
	prefsPath := filepath.Join(dataRoot, "XProxy", "preferences.json")
	if err := os.MkdirAll(filepath.Dir(statePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prefsPath, []byte(update0725PrefsJSON), 0600); err != nil {
		t.Fatal(err)
	}
	// The production binary must never be run against the real host in this
	// test. A relocated copy of the current native Go test process exercises
	// dpapi/loadState/readPreferences and hidden HWND controls. This does not
	// claim to run the signed shipping EXEs or an actual driver/session.
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(testExe)
	if err != nil {
		t.Fatal(err)
	}
	for i, path := range []string{
		filepath.Join(dirs[0], "XProxy.exe"),
		filepath.Join(dirs[1], "XProxy-new.exe"),
	} {
		if err := os.WriteFile(path, binary, 0700); err != nil {
			t.Fatal(err)
		}
		t.Run(fmt.Sprintf("relocated_process_%d", i+1), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, path, "-test.run=^TestAppUpdate0725PortableProfilePeer$", "-test.count=1", "-test.v")
			cmd.Dir = dirs[2]
			cmd.Env = append(os.Environ(), update0725PeerEnv+"=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("isolated native profile peer: %v\n%s", err, out)
			}
			for _, item := range []struct {
				path string
				want []byte
			}{
				{statePath, encrypted}, {prefsPath, []byte(update0725PrefsJSON)},
			} {
				got, err := os.ReadFile(item.path)
				if err != nil || !bytes.Equal(got, item.want) {
					t.Fatalf("profile peer rewrote saved %s on launch: %v", filepath.Base(item.path), err)
				}
			}
		})
	}
}

func TestAppUpdate0725PortableProfilePeer(t *testing.T) {
	if os.Getenv(update0725PeerEnv) != "1" {
		t.Skip("only run as an isolated child of the compatibility test")
	}
	root := os.Getenv(update0725ExpectedRoot)
	if root == "" || !strings.EqualFold(localDir(), filepath.Join(root, "XProxy")) ||
		!strings.EqualFold(os.Getenv("LOCALAPPDATA"), root) {
		t.Fatal("isolated profile fixture root not confirmed")
	}
	// Windows may populate ProgramFiles based on process architecture. Never
	// let the hidden dashboard inspect its real machine-side journal paths.
	t.Setenv("ProgramFiles", filepath.Join(filepath.Dir(root), "program-files"))
	if !strings.EqualFold(protectedDir(), filepath.Join(filepath.Dir(root), "program-files", "XProxy")) {
		t.Fatal("isolated machine fixture root not confirmed")
	}
	// Activate the actual production settings guard with a synthetic known
	// folder and matching account identity. DPAPI and owner checks still use
	// the current real process token, but no real profile folder is consulted.
	sid, err := localSettingsSID()
	if err != nil {
		t.Fatal("cannot read peer account SID")
	}
	canonicalRoot := finalBootstrapFixturePath(t, root)
	if !strings.EqualFold(root, canonicalRoot) {
		t.Fatal("fixture root not canonical")
	}
	identity, release, err := confirmProfileIdentity(
		func() (string, string, error) { return sid, sid, nil },
		func() (string, error) { return canonicalRoot, nil },
		root, pinProfileRoot)
	if err != nil {
		t.Fatal("synthetic verified profile identity failed", err)
	}
	confirmedProfileIdentity = identity
	defer release()
	digestBefore, err := captureAppUpdateProfileIntegrity()
	if err != nil {
		t.Fatal("cannot fingerprint protected synthetic primary files", err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal("legacy profile failed production settings guard", err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal("legacy profile failed production update checkpoint", err)
	}
	if err := validateAppUpdateProfileIntegrity(digestBefore); err != nil {
		t.Fatal("profile checkpoint changed the primary files or identity", err)
	}
	// Recover the frozen old-schema bytes independently of the current decoder.
	encrypted, err := os.ReadFile(filepath.Join(root, "XProxy", "profiles.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, exists, err := readSettingsSnapshot(localDir(), sid)
	if err != nil || !exists || snapshot.NextVersion != appVersion ||
		!snapshot.Files.Profiles.Present || !bytes.Equal(snapshot.Files.Profiles.Data, encrypted) ||
		!snapshot.Files.Preferences.Present || !bytes.Equal(snapshot.Files.Preferences.Data, []byte(update0725PrefsJSON)) {
		t.Fatal("guarded checkpoint did not preserve the exact legacy settings pair", err)
	}
	marker, exists, err := readSettingsVersion(localDir(), sid)
	if err != nil || !exists || marker.Version != appVersion || !marker.HadProfiles || !marker.HadPreferences {
		t.Fatal("checkpoint did not record both settings files for this version", err)
	}
	oldRaw, err := dpapi(encrypted, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	nextRaw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	if err := json.Unmarshal(oldRaw, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(nextRaw, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("0.7.25 saved profile lost or changed fields after current decoding")
	}
	if len(got.Profiles) != 2 || len(got.Rules) != 2 || len(got.Subscriptions) != 1 ||
		len(got.Sites.Categories) != 9 || len(got.Sites.Domains) != 1 || len(got.Sites.IPGroups) != 1 ||
		!got.Sites.Enabled || !got.Sites.AutoBrowser || !got.DNS.Enabled || got.DNS.SitesEnabled ||
		got.DNS.DoHURL != "https://dns.example.invalid/dns-query" ||
		globalServer(got) != "222222222222222222222222" {
		t.Fatal("legacy state or new DNS default not preserved")
	}
	if err := readPreferences(); err != nil || prefs.StartInTray || prefs.AutoConnect || !prefs.CheckRoute {
		t.Fatal("old preferences not loaded")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	class := utf("XProxy0725ProfilePeer")
	instance := moduleHandle()
	proc := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		// The hidden test is not the application lifecycle. Never post WM_QUIT.
		if m == 2 {
			return 0
		}
		return wnd(h, m, w, l)
	})
	wc := wndClass{WndProc: proc, Instance: instance, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("cannot register isolated profile peer window")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance)
	x, y, w, h := mainWindowBounds()
	win = call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(class)),
		uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, instance, 0)
	if win == 0 {
		t.Fatal("cannot create isolated profile peer window")
	}
	defer call("DestroyWindow", win)
	makeUI()
	state = withGlobalServer(got, globalServer(got))
	refresh()
	if title := textOf(win); title != "XProxy "+appVersion {
		t.Fatal("wrong native application title")
	}
	for id, want := range map[int]int{idProfiles: 2, idRules: 2, idSiteRuleList: 11} {
		if int(send(controls[id], 0x18b, 0, 0)) != want { // LB_GETCOUNT
			t.Fatalf("saved rows missing in native control %d", id)
		}
	}
	if sel(idProfiles) != 1 || textOf(dashboardServerName) != "Legacy VLESS fixture" {
		t.Fatal("the previously selected server was not restored in the dashboard")
	}
	if call("IsWindowEnabled", controls[idStart]) == 0 {
		t.Fatal("connect button disabled for the loaded known-good rule/profile state")
	}
	for id, texts := range map[int][]string{
		idProfiles:     {"Legacy SOCKS5 fixture", "Legacy VLESS fixture"},
		idRules:        {"fixture-a.exe", "fixture-b.exe"},
		idSiteRuleList: {"GeoSite", "site.example.invalid"},
	} {
		n := int(send(controls[id], 0x18b, 0, 0))
		for _, want := range texts {
			found := false
			for i := 0; i < n; i++ {
				found = found || strings.Contains(siteCatalogRowLabel(controls[id], uint32(i)), want)
			}
			if !found {
				t.Fatalf("expected synthetic item missing in native control %d", id)
			}
		}
	}
	if !state.DNS.Enabled || state.DNS.SitesEnabled || prefs.AutoConnect {
		t.Fatal("native dashboard loading changed old feature preferences")
	}
	if err := validateAppUpdateProfileIntegrity(digestBefore); err != nil {
		t.Fatal("loading the guarded profile into the native dashboard modified the saved settings", err)
	}
}
