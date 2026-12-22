//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAppLegacyCleanupProfileNativeWindowsAliasesAndNoRestoration(t *testing.T) {
	root := finalBootstrapFixturePath(t, t.TempDir())
	local := filepath.Join(root, "Local App Data")
	t.Setenv("LOCALAPPDATA", local)
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	paths := appFullUninstallCorePaths{root: filepath.Join(root, "System-fixture-only"), local: localDir(), sid: sid}
	p, err := parseProfile("socks5://fixture-user:fixture-pass@example.invalid:1080#synthetic")
	if err != nil {
		t.Fatal(err)
	}
	if err = saveState(State{Profiles: []Profile{p}, SelectedProfileID: p.ID}); err != nil {
		t.Fatal(err)
	}
	orig := filepath.Join(localDir(), "profiles.dpapi")
	inter := filepath.Join(localDir(), "fixture-case-rename.tmp")
	alias := filepath.Join(localDir(), "Profiles.DPAPI")
	if err = os.Rename(orig, inter); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(inter, alias); err != nil {
		t.Fatal(err)
	}
	// Demonstrate that this is precisely the DPAPI file the real app reloads.
	before, err := loadState()
	if err != nil || len(before.Profiles) != 1 || before.SelectedProfileID != p.ID {
		t.Fatalf("ordinary native filesystem must load its case alias: %d %v", len(before.Profiles), err)
	}
	prefs := filepath.Join(localDir(), "Preferences.JSON")
	automatic := []string{
		filepath.Join(localDir(), "Profiles.PREVIOUS.DPAPI"),
		filepath.Join(localDir(), "preferences.previous.dpapi"),
		filepath.Join(localDir(), "settings.pre-update.dpapi"),
		filepath.Join(localDir(), "settings.version.dpapi"),
		filepath.Join(localDir(), "profiles.rejected.dpapi"),
		filepath.Join(localDir(), "preferences.rejected.dpapi"),
	}
	backup := filepath.Join(localDir(), "manual-backup.xproxy")
	manual := filepath.Join(localDir(), "profiles.dpapi.recovery-20261222-132200")
	other := filepath.Join(root, "other-account", "profiles.dpapi")
	otherAutomatic := filepath.Join(root, "other-account", "settings.pre-update.dpapi")
	if err = os.MkdirAll(filepath.Dir(other), 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]string{prefs, backup, manual, other, otherAutomatic}, automatic...) {
		if err = os.WriteFile(f, []byte("fixture, not user data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rec := filepath.Join(localDir(), "browser-proxy-recovery.dpapi")
	guard := func() error { return appFullUninstallCoreBlockJournal(rec, filepath.Join(paths.root, "session.json")) }
	startupCalls := 0
	machineCalls := 0
	ops := appLegacyProfileOps{guard: guard,
		disarmStartup: func() error { startupCalls++; return nil },
		scan:          func() (appLegacyProfileInventory, error) { return appLegacyProfileScan(paths) },
		remove:        appLegacyCleanupCoreOps().remove,
	}
	// A recovery marker stops before startup or file operations, without
	// touching its contents or invoking Windows proxy settings.
	if err = os.WriteFile(rec, []byte("synthetic unresolved marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if status, err := appLegacyProfileExecute(ops); err == nil || status != appLegacyProfileUnknown || startupCalls != 0 {
		t.Fatalf("recovery marker ignored: %q %v", status, err)
	}
	if err = os.Remove(rec); err != nil {
		t.Fatal(err)
	}
	vendorErr := errors.New("synthetic vendor download unavailable")
	status, _, err := appLegacyCleanupRunProfileThenMachine(
		func() (appLegacyProfileOutcome, error) { return appLegacyProfileExecute(ops) },
		func() (string, error) { machineCalls++; return "", vendorErr },
	)
	if status != appLegacyProfileRemoved || !errors.Is(err, vendorErr) || startupCalls != 1 || machineCalls != 1 {
		t.Fatalf("profile result lost to independent machine failure: %q %v, startup=%d machine=%d", status, err, startupCalls, machineCalls)
	}
	after, err := loadState()
	if err != nil || len(after.Profiles) != 0 || after.SelectedProfileID != "" {
		t.Fatalf("main entry state was not cleared: %d %v", len(after.Profiles), err)
	}
	for _, f := range append([]string{alias, prefs}, automatic...) {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Fatalf("known local settings remain: %v", err)
		}
	}
	for _, f := range []string{backup, manual, other, otherAutomatic} {
		if b, err := os.ReadFile(f); err != nil || string(b) != "fixture, not user data" {
			t.Fatalf("unrelated or manual archive modified: %v", err)
		}
	}
	status, err = appLegacyProfileExecute(ops)
	if status != appLegacyProfileAbsent || err != nil || startupCalls != 1 {
		t.Fatalf("already clean: %q, %v", status, err)
	}

	// A crash or interrupted cleanup can leave only an automatic snapshot.
	// In that case never claim the profile is absent or removed until the
	// snapshot itself has been removed. The manually copied file remains.
	left := filepath.Join(localDir(), "settings.pre-update.dpapi")
	if err = os.WriteFile(left, []byte("fixture automatic snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	failOps := ops
	failOps.remove = func(item appFullUninstallCoreItem) error { return errors.New("synthetic sharing violation") }
	status, err = appLegacyProfileExecute(failOps)
	if status != appLegacyProfileRetained || !errors.Is(err, errLegacyCleanupProfileRemaining) {
		t.Fatalf("retained automatic snapshot not reported: %q, %v", status, err)
	}
	status, err = appLegacyProfileExecute(ops)
	if status != appLegacyProfileRemoved || err != nil {
		t.Fatalf("snapshot-only profile was not removed: %q, %v", status, err)
	}
	if _, err = os.Lstat(left); !os.IsNotExist(err) {
		t.Fatalf("automatic snapshot remains: %v", err)
	}
	if got, err := os.ReadFile(manual); err != nil || string(got) != "fixture, not user data" {
		t.Fatalf("manual recovery copy modified: %v", err)
	}
}

func TestAppLegacyCleanupProfileFailureCannotFallThroughOrClaimSuccess(t *testing.T) {
	disk := appLegacyProfileInventory{known: 1, primary: true, items: []appFullUninstallCoreItem{{path: "synthetic-profile"}}}
	for _, fail := range []string{"identity", "autostart", "post-autostart", "locked", "left-after-delete"} {
		t.Run(fail, func(t *testing.T) {
			boom := errors.New("synthetic failure")
			calls, removes, starts := 0, 0, 0
			ops := appLegacyProfileOps{
				guard: func() error {
					calls++
					if fail == "identity" || fail == "post-autostart" && starts != 0 {
						return boom
					}
					return nil
				},
				disarmStartup: func() error {
					starts++
					if fail == "autostart" {
						return boom
					}
					return nil
				},
				scan: func() (appLegacyProfileInventory, error) { return disk, nil },
				remove: func(appFullUninstallCoreItem) error {
					removes++
					if fail == "locked" {
						return boom
					}
					return nil
				},
			}
			status, _, err := appLegacyCleanupRunProfileThenMachine(
				func() (appLegacyProfileOutcome, error) { return appLegacyProfileExecute(ops) },
				func() (string, error) {
					t.Fatal("machine cleanup started after profile precondition failure")
					return "", nil
				},
			)
			if err == nil || status == appLegacyProfileRemoved || status == appLegacyProfileAbsent {
				t.Fatalf("false success: %q %v", status, err)
			}
			if (fail == "identity" || strings.Contains(fail, "autostart")) && removes != 0 {
				t.Fatal("profile accessed for deletion after safety guard failed")
			}
			if fail == "left-after-delete" && !errors.Is(err, errLegacyCleanupProfileRemaining) {
				t.Fatal("missing postcondition failure")
			}
		})
	}
}

func TestAppLegacyCleanupProfileOnlyAcceptsExactASCIIAllowedAliases(t *testing.T) {
	for name, want := range map[string]string{
		"Profiles.DPAPI": "profiles.dpapi", "PREFERENCES.JSON": "preferences.json", "site-EDITOR-layout.json": "site-editor-layout.json",
		"profİles.dpapi": "", "profiles.dpapi.bak": "", "profiles.dpapi ": "", "profiles.dpapi:alternate": "",
		"Profiles.Previous.DPAPI": "profiles.previous.dpapi", "preferences.previous.dpapi": "preferences.previous.dpapi",
		"settings.pre-update.dpapi": "settings.pre-update.dpapi", "settings.version.dpapi": "settings.version.dpapi",
		"profiles.rejected.dpapi": "profiles.rejected.dpapi", "preferences.rejected.dpapi": "preferences.rejected.dpapi",
		"browser-proxy-recovery.dpapi": "", "XProxy-settings.xproxy": "", "legacy-profiles.json": "", ".xproxy-0123456789": "",
		"profiles.dpapi.recovery-20261222-132200": "", "profiles.previous.dpapi.bak": "", "settings.pre-update.dpapi:alternate": "",
	} {
		if canonical := appLegacyProfileCanonicalLeaf(name); canonical != want {
			t.Fatalf("name %q: got %q want %q", name, canonical, want)
		}
	}
}

func TestAppLegacyCleanupProfileCreatorOwnerIsNeverAnEffectiveWriter(t *testing.T) {
	current := []byte{1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}
	creator := []byte{1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0}
	foreign := []byte{1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0}
	check := func(sid []byte, flags byte) bool {
		a := make([]byte, 16+len(sid))
		a[0], a[9] = 2, flags
		binary.LittleEndian.PutUint16(a[2:4], uint16(len(a)))
		binary.LittleEndian.PutUint16(a[4:6], 1)
		binary.LittleEndian.PutUint16(a[10:12], uint16(len(a)-8))
		binary.LittleEndian.PutUint32(a[12:16], 0x001f01ff)
		copy(a[16:], sid)
		return appLegacyCleanupProfileACL(a, current)
	}
	if !check(creator, 0x0b) || !check(creator, 0x1a) ||
		check(creator, 0x13) || check(creator, 0x08) || check(creator, 0) || check(foreign, 0x0b) {
		t.Fatal("a foreign or effective writer was accepted, or a stock inherit-only Creator Owner ACE was rejected")
	}
}
