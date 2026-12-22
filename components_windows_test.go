//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestFilterCheckSeparatesDisabledAndStopped(t *testing.T) {
	c := filterCheck{
		filterPresent: true, driverPresent: true,
		filter: service{State: "Stopped", StartMode: "Disabled"},
		driver: service{State: "Stopped", StartMode: "System"},
	}
	if names := c.disabledNames(); len(names) != 1 || !strings.Contains(names[0], "ProxiFyre") {
		t.Fatalf("disabled: %v", names)
	}
	c.filter = service{State: "Running", StartMode: "Manual"}
	if problem := c.loadProblem(); !strings.Contains(problem, "драйвер") && !strings.Contains(problem, "Драйвер") {
		t.Fatalf("expected a driver problem, got %q", problem)
	}
	c.driver.State = "Running"
	if problem := c.loadProblem(); problem != "" {
		t.Fatal(problem)
	}
}

func TestSCMReportsMissingServiceWithoutError(t *testing.T) {
	_, exists, err := inspectService("XProxy.NotInstalled.SmokeTest")
	if exists || err != nil {
		t.Fatalf("exists=%t, err=%v", exists, err)
	}
}

func TestFilterServiceRecordDoesNotProveExecutableExists(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramFiles", root)
	path := filepath.Join(root, "XProxy", managedFilterDirName, "ProxiFyre.exe")
	s := service{State: "Stopped", StartMode: "Manual", PathName: "\"" + path + "\"", DisplayName: "XProxy Network Filter"}
	if got, err := serviceExecutablePath(s); err != nil || got != path {
		t.Fatalf("inspect logical service path before repair: %q, %v", got, err)
	}
	_, problem := serviceConfig(s)
	if !errors.Is(problem, errFilterServiceImageMissing) {
		t.Fatalf("service record was mistaken for a usable executable: %v", problem)
	}
	c := filterCheck{filterPresent: true, driverPresent: true, filter: s,
		driver: service{State: "Running", StartMode: "System"}, filterImageProblem: problem}
	if got := c.loadProblem(); !strings.Contains(got, "Файл службы ProxiFyre не найден") {
		t.Fatalf("health hid the missing executable: %q", got)
	}
	fake := s
	fake.DisplayName = "ProxiFyre"
	if ownsBootstrapFilter(filepath.Join(root, "XProxy"), fake) {
		t.Fatal("foreign SCM registration was mistaken for a managed one")
	}
	fake = s
	fake.PathName = "\"" + filepath.Join(root, "Other", "ProxiFyre.exe") + "\""
	if ownsBootstrapFilter(filepath.Join(root, "XProxy"), fake) {
		t.Fatal("foreign executable was mistaken for a managed one")
	}
}

func TestFilterSCMErrorRetainsWindowsAndServiceCodes(t *testing.T) {
	err := filterSCMError("start", syscall.Errno(2))
	if !errors.Is(err, syscall.Errno(2)) || !strings.Contains(err.Error(), "код Windows 2") {
		t.Fatalf("missing image SCM status was lost: %v", err)
	}
	err = filterStoppedError(service{Win32ExitCode: 1066, ServiceExitCode: 42})
	if !errors.Is(err, syscall.Errno(1066)) || !strings.Contains(err.Error(), "код самой службы 42") {
		t.Fatalf("service specific status was lost: %v", err)
	}
}

func TestFilterBootstrapReplacePreservesOwnedBackup(t *testing.T) {
	for _, plan := range []struct {
		name      string
		live      bool
		failFinal bool
		busy      bool
	}{
		{name: "lost whole folder, create verified ready image"},
		{name: "preserve foreign modifications in backup", live: true},
		{name: "failed activation restores prior", live: true, failFinal: true},
		{name: "scope changed before replacement", live: true, busy: true},
	} {
		t.Run(plan.name, func(t *testing.T) {
			root := t.TempDir()
			live := filepath.Join(root, managedFilterDirName)
			stage := filepath.Join(root, filterBootstrapReadyDir)
			prior := filepath.Join(root, "filter-bootstrap-repair-previous-fixture")
			mkdirConfig := func(dir, contents string) {
				t.Helper()
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, filterConfigFile), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			config := func(dir string) string {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(dir, filterConfigFile))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			if plan.live {
				mkdirConfig(live, "original")
			}
			mkdirConfig(stage, "verified fixture")
			guard := func() error {
				if plan.busy {
					return errors.New("SCM owner changed")
				}
				return nil
			}
			move := func(a, b string) error {
				if plan.failFinal && a == stage {
					return errors.New("activation interrupted")
				}
				return os.Rename(a, b)
			}
			err := replaceBootstrapFilter(root, stage, prior, guard, move)
			if plan.busy || plan.failFinal {
				if err == nil || config(live) != "original" || config(stage) != "verified fixture" {
					t.Fatalf("failed repair did not retain both copies: %v", err)
				}
			} else if err != nil || config(live) != "verified fixture" || plan.live && config(prior) != "original" {
				t.Fatalf("successful replacement failed to preserve the right directories: %v", err)
			}
		})
	}
}

func TestBootstrapACLAllowsOnlyConfirmedLegacyMigration(t *testing.T) {
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	admins := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0}
	user := []byte{1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 42, 0, 0, 0}
	other := append([]byte(nil), user...)
	other[12]++
	type entry struct {
		sid  []byte
		mask uint32
	}
	build := func(entries ...entry) []byte {
		b := make([]byte, 8)
		b[0] = 2
		binary.LittleEndian.PutUint16(b[4:6], uint16(len(entries)))
		for _, e := range entries {
			ace := make([]byte, 8, 8+len(e.sid))
			ace[1] = 3
			binary.LittleEndian.PutUint16(ace[2:4], uint16(len(ace)+len(e.sid)))
			binary.LittleEndian.PutUint32(ace[4:8], e.mask)
			b = append(b, ace...)
			b = append(b, e.sid...)
		}
		binary.LittleEndian.PutUint16(b[2:4], uint16(len(b)))
		return b
	}
	const full, read = 0x001f01ff, 0x001200a9
	sys, adm := entry{system, full}, entry{admins, full}
	if !bootstrapACLIsPrivate(build(sys, adm, entry{user, read})) {
		t.Fatal("read-only access was mistaken for a write grant")
	}
	legacy := build(sys, adm, entry{user, full})
	if bootstrapACLIsPrivate(legacy) || !legacyBootstrapACL(legacy, user) || legacyBootstrapACL(legacy, other) {
		t.Fatal("legacy write access must be tightened only for the confirmed current user")
	}
	if legacyBootstrapACL(build(sys, adm, entry{user, full}, entry{other, read}), user) ||
		legacyBootstrapACL(build(sys, adm, entry{other, full}), user) {
		t.Fatal("migration would erase a foreign ACE")
	}
}

// The hosted runner's TEMP can contain an 8.3 profile segment (for
// example RUNNER~1). GetFinalPathNameByHandleW returns the normalized
// long path, while the production guard intentionally refuses aliases.
func finalBootstrapFixturePath(t *testing.T, dir string) string {
	t.Helper()
	const readAttributes, backupSemantics, openReparsePoint = 0x80, 0x02000000, 0x00200000
	h, err := syscall.CreateFile(utf(dir), readAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, backupSemantics|openReparsePoint, 0)
	if err != nil {
		t.Fatalf("open fixture %q: %v", dir, err)
	}
	defer syscall.CloseHandle(h)
	path := make([]uint16, 32768)
	n, _, callErr := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0)
	if n == 0 || n >= uintptr(len(path)) {
		t.Fatalf("resolve fixture %q: length %d, Windows %v", dir, n, callErr)
	}
	final := strings.TrimPrefix(syscall.UTF16ToString(path[:n]), `\\?\`)
	if !filepath.IsAbs(final) {
		t.Fatalf("fixture %q did not resolve to an absolute DOS path: %q", dir, final)
	}
	return final
}

func TestBootstrapACLDirectoryHandleHasExactPath(t *testing.T) {
	raw := t.TempDir()
	dir := finalBootstrapFixturePath(t, raw)
	t.Logf("fixture path: %q -> %q", raw, dir)
	h, err := openBootstrapRootForACL(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.CloseHandle(h); err != nil {
		t.Fatal(err)
	}

	// This noncanonical spelling resolves to the same existing directory,
	// but must not be accepted by the exact production path guard.
	alias := dir + `\.`
	if final := finalBootstrapFixturePath(t, alias); !strings.EqualFold(final, dir) {
		t.Fatalf("alias %q resolved to unexpected directory %q", alias, final)
	}
	if h, err := openBootstrapRootForACL(alias); err == nil {
		_ = syscall.CloseHandle(h)
		t.Fatalf("noncanonical alias %q passed the exact-directory guard", alias)
	}
}

func TestBootstrapACLNativeMigrationOnlyTouchesConfirmedFixture(t *testing.T) {
	if !admin() {
		t.Skip("creating a fixture owned by built-in Administrators requires elevation")
	}
	dir := filepath.Join(t.TempDir(), "filter-acl-fixture")
	if err := filterUpdatePrivateDir(dir, true); err != nil {
		t.Fatal(err)
	}
	dir = finalBootstrapFixturePath(t, dir)
	h, err := openBootstrapRootForACL(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	id, err := u.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	rawID, err := currentBootstrapUserSID()
	if err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(dir, "unrelated-fixture.txt")
	payload := []byte{1, 0, 0x7f, 4}
	if err := os.WriteFile(sentinel, payload, 0600); err != nil {
		t.Fatal(err)
	}
	setFixtureACL := func(suffix string) {
		t.Helper()
		var sd uintptr
		ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
			uintptr(unsafe.Pointer(utf(filterUpdatePrivateSD+suffix))), 1, uintptr(unsafe.Pointer(&sd)), 0)
		if ok == 0 || sd == 0 {
			t.Fatal(err)
		}
		defer kernel.NewProc("LocalFree").Call(sd)
		_, acl, _ := appUpdateACLParts(sd)
		if len(acl) == 0 {
			t.Fatal("cannot read the fixture legacy ACL")
		}
		code, _, _ := appUpdateSecurity.NewProc("SetSecurityInfo").Call(uintptr(h), 1, 0x80000004,
			0, 0, uintptr(unsafe.Pointer(&acl[0])), 0)
		if code != 0 {
			t.Fatalf("cannot set temporary fixture ACL: Windows %d", code)
		}
	}
	readFixtureACL := func() []byte {
		t.Helper()
		sd, err := bootstrapRootSecurity(h)
		if err != nil {
			t.Fatal(err)
		}
		defer kernel.NewProc("LocalFree").Call(sd)
		_, acl, _ := appUpdateACLParts(sd)
		return append([]byte(nil), acl...)
	}
	setFixtureACL("(A;OICI;FR;;;BU)")
	if err := verifyBootstrapFilterRoot(dir); err != nil {
		t.Fatalf("read-only access on temporary fixture should remain allowed: %v", err)
	}
	setFixtureACL("(A;OICI;FA;;;BU)")
	before := readFixtureACL()
	if verifyBootstrapFilterRoot(dir) == nil || tightenLegacyBootstrapACL(h, rawID) == nil || !bytes.Equal(before, readFixtureACL()) {
		t.Fatal("a foreign writer is not migrated and its original ACL must not change")
	}
	setFixtureACL("(A;OICI;FA;;;" + id + ")")
	if verifyBootstrapFilterRoot(dir) == nil {
		t.Fatal("legacy access was mistaken for a private ACL")
	}
	if err := tightenLegacyBootstrapACL(h, rawID); err != nil {
		t.Fatal(err)
	}
	if err := filterUpdatePrivateDir(dir, false); err != nil {
		t.Fatalf("migration did not return the fixture to the exact protected ACL: %v", err)
	}
	actual, err := os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("migration changed existing fixture content: %v", err)
	}
}
