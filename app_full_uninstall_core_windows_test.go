//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestFullUninstallCorePlanUsesOnlyConfirmedScope(t *testing.T) {
	core := appFullUninstallCoreItem{path: "xray"}
	profile := appFullUninstallCoreItem{path: "profile"}
	var actions []string
	i := appFullUninstallCoreInventory{
		startup:  appFullUninstallCoreStartup{on: true, other: true},
		launcher: true,
		core:     []appFullUninstallCoreItem{core},
		runtime:  true,
		local:    []appFullUninstallCoreItem{profile},
	}
	ops := appFullUninstallCoreOps{
		scan:    func(appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) { return i, nil },
		disable: func(sid string) error { actions = append(actions, sid); i.startup.on = false; return nil },
		remove:  func(x appFullUninstallCoreItem) error { actions = append(actions, x.path); return nil },
	}
	p, err := appFullUninstallCorePlanWith(appFullUninstallCorePaths{sid: "S-1-5-21-99"}, ops)
	if err != nil || len(actions) != 0 || !p.sharedMachine || len(p.items) != 0 {
		t.Fatalf("planning mutated state or mishandled shared launcher/privacy: %+v, %v, %v", p, err, actions)
	}
	if err := appFullUninstallCoreExecuteWith(p, ops); err != nil || !reflect.DeepEqual(actions, []string{"S-1-5-21-99"}) {
		t.Fatalf("wrong execution order or scope: %v, %v", err, actions)
	}
	actions = nil
	i.startup = appFullUninstallCoreStartup{unknown: true}
	p, err = appFullUninstallCorePlanWith(appFullUninstallCorePaths{purgeProfiles: true}, ops)
	if err != nil || p.stopStartup || !reflect.DeepEqual(p.items, []appFullUninstallCoreItem{profile}) {
		t.Fatalf("unconfirmed task or explicit data deletion was mishandled: %+v, %v", p, err)
	}
	i.startup = appFullUninstallCoreStartup{on: true}
	if err := appFullUninstallCoreExecuteWith(p, ops); err == nil || len(actions) != 0 {
		t.Fatalf("stale plan executed: %v, %v", err, actions)
	}
	p, err = appFullUninstallCorePlanWith(appFullUninstallCorePaths{purgeProfiles: true}, ops)
	if err != nil || !reflect.DeepEqual(p.items, []appFullUninstallCoreItem{core, profile}) {
		t.Fatalf("unverified legacy launcher or runtime entered the deletion plan: %+v, %v", p, err)
	}
	denied := errors.New("scheduler denied")
	ops.disable = func(string) error { return denied }
	if err := appFullUninstallCoreExecuteWith(p, ops); !errors.Is(err, denied) || len(actions) != 0 {
		t.Fatalf("files removed despite scheduler failure: %v, %v", err, actions)
	}
	ops.disable = func(string) error {
		i.startup = appFullUninstallCoreStartup{other: true}
		return nil
	}
	if err := appFullUninstallCoreExecuteWith(p, ops); err == nil || len(actions) != 0 {
		t.Fatalf("shared files removed despite a new foreign task appearing immediately after disable: %v, %v", err, actions)
	}
}

func TestFullUninstallCoreFixtureLeavesUnknownAndDifferentPaths(t *testing.T) {
	// Exercise the real path enumeration and handle-based deletion ONLY
	// under a disposable temp directory. No task/registry/service calls.
	dir := finalBootstrapFixturePath(t, t.TempDir())
	p := appFullUninstallCorePaths{root: filepath.Join(dir, "Protected"), local: filepath.Join(dir, "Current"), purgeProfiles: true}
	write := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, n := range coreComponentFiles {
		write(filepath.Join("Protected", "core-v"+embeddedXrayVersion, n))
	}
	runCfg := write(filepath.Join("Protected", "runtime", "run-123", "config.json"))
	ownedLocal := write(filepath.Join("Current", "profiles.dpapi"))
	automatic := make([]string, 0, 6)
	for _, n := range []string{"profiles.previous.dpapi", "preferences.previous.dpapi", "settings.pre-update.dpapi", "settings.version.dpapi", "profiles.rejected.dpapi", "preferences.rejected.dpapi"} {
		automatic = append(automatic, write(filepath.Join("Current", n)))
	}
	manualLocal := write(filepath.Join("Current", "profiles.dpapi.recovery-20261222-132200"))
	otherLocal := write(filepath.Join("Current", "backup-compartir.xproxy"))
	unknownRun := write(filepath.Join("Protected", "runtime", "run-external", "config.json"))
	unknownCore := write(filepath.Join("Protected", "core-vcustom", "xray.exe"))
	startup := write(filepath.Join("Protected", "startup", "XProxy.exe"))
	other := write(filepath.Join("Different", "profiles.dpapi"))
	otherAutomatic := write(filepath.Join("Different", "settings.pre-update.dpapi"))
	browserJournal := write(filepath.Join("Current", "browser-proxy-recovery.dpapi"))
	readStartup := func(string) appFullUninstallCoreStartup { return appFullUninstallCoreStartup{} }
	owner := func(path string, _ bool, _ string) error {
		if path == otherLocal {
			return errors.New("owner mismatch")
		}
		return nil
	}
	verify := func(items []appFullUninstallCoreItem) bool {
		// Product hash/ACL reads are independently covered; these are synthetic bytes, not a shipping package.
		return filepath.Base(items[len(items)-1].path) == "core-v"+embeddedXrayVersion
	}
	rootACL := func(string) error { return nil } // this is not Program Files
	ops := appFullUninstallCoreOps{
		scan: func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
			return appFullUninstallCoreScan(p, readStartup, rootACL, owner, verify)
		},
		disable: func(string) error { t.Fatal("fixture called actual Task Scheduler"); return nil },
		remove:  appFullUninstallCoreRemove,
	}
	if _, err := appFullUninstallCorePlanWith(p, ops); err == nil {
		t.Fatal("browser recovery journal was not respected")
	}
	if err := os.Remove(browserJournal); err != nil {
		t.Fatal(err)
	}
	protectedPlan, err := appFullUninstallCorePlanWith(p, appFullUninstallCoreOps{
		scan: func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
			return appFullUninstallCoreScan(p, readStartup, func(string) error { return errors.New("ACL unconfirmed") }, owner, verify)
		},
	})
	if err != nil || len(protectedPlan.items) != 1+len(automatic) {
		t.Fatalf("unconfirmed system directory was targeted: %+v, %v", protectedPlan, err)
	}
	for _, item := range protectedPlan.items {
		if filepath.Dir(item.path) != p.local {
			t.Fatalf("non-local item was planned: %v", item)
		}
	}
	keep := p
	keep.purgeProfiles = false
	keepPlan, err := appFullUninstallCorePlanWith(keep, ops)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range keepPlan.items {
		if filepath.Dir(item.path) == p.local || item.path == p.local {
			t.Fatalf("automatic backup planned without explicit profile purge: %v", item)
		}
	}
	foreignBackup := automatic[0]
	partialPlan, err := appFullUninstallCorePlanWith(p, appFullUninstallCoreOps{
		scan: func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
			return appFullUninstallCoreScan(p, readStartup, rootACL,
				func(path string, _ bool, _ string) error {
					if path == foreignBackup {
						return errors.New("foreign backup owner")
					}
					return nil
				}, verify)
		},
	})
	if err != nil || !partialPlan.keptKnown {
		t.Fatalf("unverified automatic backup not marked retained: %+v %v", partialPlan, err)
	}
	for _, item := range partialPlan.items {
		if item.path == foreignBackup {
			t.Fatal("foreign backup planned for deletion")
		}
	}
	ownerPlan, err := appFullUninstallCorePlanWith(p, appFullUninstallCoreOps{
		scan: func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
			return appFullUninstallCoreScan(p, func(string) appFullUninstallCoreStartup { return appFullUninstallCoreStartup{unknown: true} },
				rootACL, func(string, bool, string) error { return errors.New("owner mismatch") }, verify)
		},
	})
	if err != nil || len(ownerPlan.items) != 0 || !ownerPlan.sharedMachine {
		t.Fatalf("unconfirmed user ownership allowed purge or unknown scheduler allowed shared data deletion: %+v, %v", ownerPlan, err)
	}
	plan, err := appFullUninstallCorePlanWith(p, ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := appFullUninstallCoreExecuteWith(plan, ops); err != nil {
		t.Fatal(err)
	}
	for _, x := range append([]string{ownedLocal, filepath.Join(p.root, "core-v"+embeddedXrayVersion)}, automatic...) {
		if _, err := os.Lstat(x); !os.IsNotExist(err) {
			t.Fatalf("managed item was not removed: %q, %v", x, err)
		}
	}
	for _, x := range []string{otherLocal, manualLocal, runCfg, unknownRun, unknownCore, startup, other, otherAutomatic} {
		if got, err := os.ReadFile(x); err != nil || string(got) != "fixture" {
			t.Fatalf("unrelated item changed: %q, %v", x, err)
		}
	}
}

func TestFullUninstallCoreHandleRejectsAliasHardLinkAndReplacement(t *testing.T) {
	dir := finalBootstrapFixturePath(t, t.TempDir())
	p := filepath.Join(dir, "confirmed.json")
	if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	x, err := appFullUninstallCoreCapture(p, false)
	if err != nil {
		t.Fatal(err)
	}
	alias := dir + `\.\confirmed.json`
	if _, err := appFullUninstallCoreCapture(alias, false); err == nil {
		t.Fatal("noncanonical alias was accepted")
	}
	saved := filepath.Join(dir, "saved.json")
	if err := os.Rename(p, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appFullUninstallCoreRemove(x); err == nil {
		t.Fatal("replacement was removed")
	}
	if got, _ := os.ReadFile(p); string(got) != "replacement" {
		t.Fatal("replacement was modified")
	}
	linked := filepath.Join(dir, "another.json")
	if err := os.Link(saved, linked); err != nil {
		t.Logf("filesystem did not allow fixture hard link: %v", err)
	} else if _, err := appFullUninstallCoreCapture(linked, false); err == nil {
		t.Fatal("hard link was accepted")
	}
}

func TestFullUninstallCoreXrayPackagePolicy(t *testing.T) {
	digest := strings.Repeat("a", 64)
	if !appFullUninstallCorePackageLeaf("core-update-v26.11.9-"+digest) ||
		appFullUninstallCorePackageLeaf("core-update-v../../outside-"+digest) ||
		appFullUninstallCorePackageLeaf("core-update-v26.11.9-"+strings.ToUpper(digest)) ||
		appFullUninstallCorePackageLeaf("core-stage-123") ||
		appFullUninstallCoreLocalFile("browser-proxy-recovery.dpapi") ||
		appFullUninstallCoreLocalFile("backup.xproxy") ||
		appFullUninstallCoreLocalFile("profiles.dpapi.recovery-20261222-132200") ||
		appFullUninstallCoreLocalFile("profiles.previous.dpapi.bak") ||
		appFullUninstallCoreLocalFile("settings.pre-update.dpapi:other") {
		t.Fatal("manifest, journal or export scope was not confined")
	}
}

func TestFullUninstallCoreRejectsRedirectedProfilePath(t *testing.T) {
	profile := `C:\Users\fixture`
	known := `C:\Users\fixture\AppData\Local`
	if got, err := appFullUninstallCoreStrictLocal(profile, known, known); got != filepath.Join(known, "XProxy") || err != nil {
		t.Fatalf("valid known folder refused: %q, %v", got, err)
	}
	for _, pair := range [][2]string{
		{`C:\Elsewhere`, `C:\Elsewhere`},
		{known, `C:\Elsewhere`},
		{`C:\Elsewhere`, known},
		{`\\host\share`, `\\host\share`},
		{`C:\Users\fixture\AppData\Local\..\Local`, `C:\Users\fixture\AppData\Local\..\Local`},
	} {
		if _, err := appFullUninstallCoreStrictLocal(profile, pair[0], pair[1]); err == nil {
			t.Fatalf("redirect or alternate spelling passed: %q", pair)
		}
	}
	dir := finalBootstrapFixturePath(t, t.TempDir())
	h, _, closeFile, err := appFullUninstallCoreOpenAccess(dir, true, false, true, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFile()
	var owner, sd uintptr
	// Read only the identity of this disposable fixture.
	code, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(h), 1, 1,
		uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if code != 0 || owner == 0 || sd == 0 {
		t.Fatalf("cannot inspect fixture ownership: Windows %d", code)
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	sid, err := (*syscall.SID)(unsafe.Pointer(owner)).String()
	if err != nil || appFullUninstallCoreOwner(h, sid) != nil || appFullUninstallCoreOwner(h, "S-1-5-7") == nil {
		t.Fatalf("same owner not distinguished from another Windows SID: %v", err)
	}
}

func TestFullUninstallCorePinnedArchiveFixture(t *testing.T) {
	if !appFullUninstallCorePinnedDir("core-v26.11.9") ||
		!appFullUninstallCorePinnedDir("core-update-v26.11.9-"+appFullUninstallCoreArchiveSHA) ||
		appFullUninstallCorePinnedDir("core-update-v26.11.9-"+strings.Repeat("a", 64)) {
		t.Fatal("package name not bound to known version and archive evidence")
	}
	cache := os.Getenv("XPROXY_TEST_UNINSTALL_PINNED_XRAY")
	if cache == "" {
		t.Skip("pinned official archive required")
	}
	archive, err := os.ReadFile(cache)
	if err != nil || hash(archive) != appFullUninstallCoreArchiveSHA {
		t.Fatalf("cache is not the pinned archive: %v", err)
	}
	dir := filepath.Join(finalBootstrapFixturePath(t, t.TempDir()), "core-v26.11.9")
	elevated := admin()
	if elevated {
		if err := filterUpdatePrivateDir(dir, true); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := unpackVerifiedXray(archive, dir); err != nil {
		t.Fatal(err)
	}
	items, clean := appFullUninstallCoreLeaves(dir, appFullUninstallCoreKnownPackageFile, true)
	if !clean || (elevated && !appFullUninstallCoreVerifyPackage(items)) {
		t.Fatal("official fixture did not pass hash / ACL verification")
	}
	if !elevated {
		t.Log("protected SYSTEM/Administrators combination not executed without elevation; file hashes exercised below")
	}
	match := func(path string) bool {
		t.Helper()
		h, info, closeFile, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
		if err != nil {
			t.Fatal(err)
		}
		defer closeFile()
		pin := appFullUninstallCorePins[filepath.Base(path)]
		return (uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)) == pin.size && appFullUninstallCoreMatchBytes(h, pin)
	}
	for name := range appFullUninstallCorePins {
		if !match(filepath.Join(dir, name)) {
			t.Fatalf("bad pin for official file %q", name)
		}
	}
	geo := filepath.Join(dir, "geosite.dat")
	f, err := os.OpenFile(geo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := []byte{0}
	if existing, err := os.Open(geo); err == nil {
		_, err = existing.Read(first)
		existing.Close()
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
	} else {
		f.Close()
		t.Fatal(err)
	}
	first[0] ^= 0x80
	if _, err := f.WriteAt(first, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	items, clean = appFullUninstallCoreLeaves(dir, appFullUninstallCoreKnownPackageFile, true)
	if !clean || match(geo) || appFullUninstallCoreVerifyPackage(items) {
		t.Fatal("same-size changed geodata unexpectedly passed verification")
	}
}
