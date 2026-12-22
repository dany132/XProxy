//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestAppUpdateSettingsFingerprintBindsIdentityExistenceAndBytes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "XProxy")
	root2 := filepath.Join(t.TempDir(), "XProxy")
	for _, p := range []string{root, root2} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	sid := "S-1-5-21-1-2-3-1000"
	capture := func(sid, path string) appUpdateProfileIntegrity {
		t.Helper()
		d, err := appUpdateProfileIntegrityAt(sid, path)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	empty := capture(sid, root)
	if empty == (appUpdateProfileIntegrity{}) || capture(sid, root) != empty ||
		capture(sid+"1", root) == empty || capture(sid, root2) == empty {
		t.Fatal("account or directory not bound to fingerprint")
	}

	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("profiles.dpapi", nil)
	presentEmpty := capture(sid, root)
	if empty == presentEmpty {
		t.Fatal("absent and present-empty profile not distinguished")
	}
	write("profiles.dpapi", []byte("synthetic encrypted bytes"))
	profile := capture(sid, root)
	if profile == presentEmpty {
		t.Fatal("profile bytes not bound")
	}
	write("preferences.json", nil)
	emptyPrefs := capture(sid, root)
	if emptyPrefs == profile {
		t.Fatal("absent and present-empty preferences not distinguished")
	}
	write("preferences.json", []byte("synthetic preferences"))
	all := capture(sid, root)
	if all == emptyPrefs || all != capture(sid, root) {
		t.Fatal("preferences bytes not bound, or identical state unstable")
	}
	write("preferences.json", []byte("modified preferences!"))
	if all == capture(sid, root) {
		t.Fatal("preferences edit missed")
	}
	write("preferences.json", []byte("synthetic preferences"))
	write("profiles.previous.dpapi", []byte("unrelated previous backup"))
	if all != capture(sid, root) {
		t.Fatal("backup history incorrectly changed live settings digest")
	}
	if err := os.Remove(filepath.Join(root, "profiles.dpapi")); err != nil {
		t.Fatal(err)
	}
	if all == capture(sid, root) {
		t.Fatal("missing profile was treated as unchanged")
	}
}

func TestAppUpdateSettingsFingerprintRejectsInvalidLeafAndBoundedRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "XProxy")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	sid := "S-1-5-21-1-2-3-1000"
	p := filepath.Join(root, "profiles.dpapi")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := appUpdateProfileIntegrityAt(sid, root); err == nil {
		t.Fatal("directory accepted as profile")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := appUpdateProfileFileFingerprint(p, 1); err == nil {
		t.Fatal("oversized file accepted")
	}
	alias := filepath.Join(root, "another-settings-file")
	if err := os.Link(p, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := appUpdateProfileIntegrityAt(sid, root); err == nil {
		t.Fatal("multiply linked settings file accepted")
	}
	if _, err := appUpdateProfileIntegrityAt("unknown", root); err == nil {
		t.Fatal("invalid SID accepted")
	}
	if _, err := appUpdateProfileIntegrityAt(sid, "XProxy"); err == nil {
		t.Fatal("relative settings directory accepted")
	}
}

func TestAppUpdateSettingsFingerprintPipeFailsClosedAndIsOneShot(t *testing.T) {
	if h, err := appUpdateProfileIntegrityPipe(appUpdateProfileIntegrity{}); err == nil || h != 0 {
		t.Fatal("all-zero digest accepted")
	}
	v := appUpdateProfileIntegrity{1, 2, 3}
	h, err := appUpdateProfileIntegrityPipe(v)
	if err != nil {
		t.Fatal(err)
	}
	raw := strconv.FormatUint(uint64(h), 10)
	if _, err := consumeAppUpdateProfileIntegrity(raw, h); err == nil {
		t.Fatal("reserved event or resume handle accepted")
	}
	if got, err := consumeAppUpdateProfileIntegrity(raw); err != nil || got != v {
		t.Fatal("fingerprint pipe failed after alias check")
	}
	if _, err := consumeAppUpdateProfileIntegrity(raw); err == nil {
		t.Fatal("reused pipe accepted")
	}
	var r, w syscall.Handle
	if err := syscall.CreatePipe(&r, &w, nil, 4096); err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(w) // no bytes available; reader must not wait
	if _, err := consumeAppUpdateProfileIntegrity(strconv.FormatUint(uint64(r), 10)); err == nil {
		t.Fatal("empty pipe accepted")
	}
}

func TestAppUpdateOriginRejectsSettingsFingerprintChange(t *testing.T) {
	a := appUpdateOrigin{config: appUpdateResume{1}, integrity: appUpdateProfileIntegrity{2}}
	b := a
	b.integrity[0]++
	if !appUpdateSameOrigin(a, a) || appUpdateSameOrigin(a, b) {
		t.Fatal("settings digest change did not invalidate captured update origin")
	}
}

func TestAppUpdateRecoveryGuardBlocksUnresolvedTransactions(t *testing.T) {
	for _, tt := range []struct {
		name                                 string
		connected, journal, componentPending bool
		want                                 error
	}{
		{"disconnected clean", false, false, false, nil},
		{"connected live journal", true, true, false, nil},
		{"disconnected stale session or browser journal", false, true, false, errAppUpdateInactive},
		{"disconnected pending filter transaction", false, false, true, errAppUpdateComponentRecovery},
		{"connected pending filter transaction", true, true, true, errAppUpdateComponentRecovery},
		{"disconnected both", false, true, true, errAppUpdateComponentRecovery},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := appUpdateRecoveryGuard(tt.connected, tt.journal, tt.componentPending); got != tt.want {
				t.Fatalf("recovery eligibility = %v, want %v", got, tt.want)
			}
		})
	}
}
