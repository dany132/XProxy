//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestProfileIdentityEvidence(t *testing.T) {
	const current = "S-1-5-21-120-340-560-1001"
	const other = "S-1-5-21-120-340-560-1002"
	const known = `C:\Users\Alice\AppData\Local`
	const root = known + `\XProxy`
	unknown := errors.New("private account details")
	for _, tc := range []struct {
		name, current, desktop    string
		sidErr                    error
		known, env                string
		knownErr, pinErr, wantErr error
		wantCalls                 []string
	}{
		{"same account", current, current, nil, known, known, nil, nil, nil, []string{"sid", "known", "pin"}},
		{"case folded env", current, current, nil, known, `c:\users\alice\appdata\local`, nil, nil, nil, []string{"sid", "known", "pin"}},
		{"different administrator", current, other, nil, known, known, nil, nil, errProfileIdentityMismatch, []string{"sid"}},
		{"no desktop", current, "", nil, known, known, nil, nil, errProfileIdentityUnknown, []string{"sid"}},
		{"SID lookup failed", current, current, unknown, known, known, nil, nil, errProfileIdentityUnknown, []string{"sid"}},
		{"bad SID", "not a SID", "not a SID", nil, known, known, nil, nil, errProfileIdentityUnknown, []string{"sid"}},
		{"known unavailable", current, current, nil, known, known, unknown, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"empty known", current, current, nil, "", "", nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"empty env", current, current, nil, known, "", nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"relative env", current, current, nil, known, `XProxy`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"drive relative", current, current, nil, known, `C:Users\Alice\AppData\Local`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"stale env", current, current, nil, known, `C:\Users\Bob\AppData\Local`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"root volume", current, current, nil, `C:\`, `C:\`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"relative known", current, current, nil, `Alice\Local`, `Alice\Local`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"UNC known", current, current, nil, `\\server\share\Alice`, `\\server\share\Alice`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"device prefix", current, current, nil, `\\?\C:\Users\Alice\Local`, `\\?\C:\Users\Alice\Local`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"traversal", current, current, nil, known, known + `\..\Local`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"stream", current, current, nil, known + `:alternate`, known + `:alternate`, nil, nil, errProfileLocalRoot, []string{"sid", "known"}},
		{"directory not confirmed", current, current, nil, known, known, nil, unknown, errProfileLocalRoot, []string{"sid", "known", "pin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			closed := false
			identity, release, err := confirmProfileIdentity(
				func() (string, string, error) {
					calls = append(calls, "sid")
					return tc.current, tc.desktop, tc.sidErr
				},
				func() (string, error) {
					calls = append(calls, "known")
					return tc.known, tc.knownErr
				}, tc.env,
				func(k, r string) (func(), error) {
					calls = append(calls, "pin")
					if k != known || r != root {
						t.Fatalf("unexpected root evidence")
					}
					return func() { closed = true }, tc.pinErr
				})
			if !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Fatalf("unexpected evidence access order: %v", calls)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error %v, want %v", err, tc.wantErr)
			}
			if err != nil {
				if identity != (profileIdentitySession{}) || release != nil {
					t.Fatal("invalid evidence produced a usable identity")
				}
				if tc.pinErr != nil && !closed {
					t.Fatal("failed pin leaked its handle")
				}
				return
			}
			if identity != (profileIdentitySession{current, root}) || release == nil {
				t.Fatal("confirmed evidence was not retained")
			}
			if closed {
				t.Fatal("valid root released too early")
			}
			release()
			if !closed {
				t.Fatal("valid root was not released")
			}
		})
	}
}

func TestProfileNativePinIsolatedDirectory(t *testing.T) {
	known := t.TempDir()
	root := filepath.Join(known, "XProxy")
	release, err := pinProfileRoot(known, root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { release() }()
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		t.Fatal("verified first-run folder was not created")
	}
	// A second update helper can hold the same verified directory, and regular
	// profile child file writes and replacements still work under the lock.
	concurrent, err := pinProfileRoot(known, root)
	if err != nil {
		t.Fatal("second holder cannot access confirmed root:", err)
	}
	concurrent()
	fixture := filepath.Join(root, "file.fixture")
	if err := atomicWrite(fixture, []byte("old")); err != nil {
		t.Fatal("profile directory lock blocks child creation:", err)
	}
	if err := atomicWrite(fixture, []byte("new")); err != nil {
		t.Fatal("profile directory lock blocks child replacement:", err)
	}
	b, err := os.ReadFile(fixture)
	if err != nil || string(b) != "new" {
		t.Fatal("child replacement did not persist")
	}
	if err := os.Rename(root, filepath.Join(known, "other")); err == nil {
		t.Fatal("profile directory was not held against rename")
	}
	release()
	// The production release closure is called just once. Repeating it here
	// would close handles that could have been reused; the guard's lifetime
	// is checked by acquiring again instead.
	release = func() {}
	pin, err := pinProfileRoot(known, root)
	if err != nil {
		t.Fatal(err)
	}
	pin()
	if err := os.Rename(root, filepath.Join(known, "renamed")); err != nil {
		t.Fatal("root remains locked after release:", err)
	}
}

func TestProfileNativePinRejectsFileAndRedirect(t *testing.T) {
	known := t.TempDir()
	root := filepath.Join(known, "XProxy")
	if err := os.WriteFile(root, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if release, err := pinProfileRoot(known, root); err == nil || release != nil {
		if release != nil {
			release()
		}
		t.Fatal("ordinary file accepted as profile root")
	}
	b, err := os.ReadFile(root)
	if err != nil || string(b) != "fixture" {
		t.Fatal("unconfirmed root modified")
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, root); err != nil {
		t.Skip("directory symlink requires Windows privilege")
	}
	if release, err := pinProfileRoot(known, root); err == nil || release != nil {
		if release != nil {
			release()
		}
		t.Fatal("redirected profile root accepted")
	}
	items, err := os.ReadDir(outside)
	if err != nil || len(items) != 0 {
		t.Fatal("redirected target changed")
	}
}

func TestProfileKnownFolderLookupReadOnly(t *testing.T) {
	known, err := profileKnownLocalAppData()
	if err != nil {
		t.Fatal("Windows known-folder lookup failed")
	}
	if !appFullUninstallCorePathValid(known) || filepath.Dir(known) == known {
		t.Fatal("Windows returned an invalid known-folder location")
	}
	// Deliberately do not inspect or create the actual XProxy directory.
}

func TestProfileStartupWaitUnknown(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		startup                       bool
		errs                          []error
		attempts, wantCalls, wantWait int
		wantErr                       error
	}{
		{"shell appears", true, []error{errProfileIdentityUnknown, nil}, 4, 2, 1, nil},
		{"manual unknown", false, []error{errProfileIdentityUnknown}, 4, 1, 0, errProfileIdentityUnknown},
		{"not same account", true, []error{errProfileIdentityMismatch}, 4, 1, 0, errProfileIdentityMismatch},
		{"not the same root", true, []error{errProfileLocalRoot}, 4, 1, 0, errProfileLocalRoot},
		{"bounded unknown", true, []error{errProfileIdentityUnknown, errProfileIdentityUnknown, errProfileIdentityUnknown}, 3, 3, 2, errProfileIdentityUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, waits := 0, 0
			release, err := waitForProfileStartupIdentity(tc.startup, func() (func(), error) {
				got := tc.errs[calls]
				calls++
				if got != nil {
					return nil, got
				}
				return func() {}, nil
			}, func() { waits++ }, tc.attempts)
			if !errors.Is(err, tc.wantErr) || calls != tc.wantCalls || waits != tc.wantWait {
				t.Fatalf("wrong retry result: calls=%d wait=%d error=%v", calls, waits, err)
			}
			if release != nil {
				release()
			}
		})
	}
}

// A mount-point reparse point needs only write access to this temporary
// directory, unlike symbolic links which often need Developer Mode.
func makeProfileTestJunction(root, target string) error {
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	sub, err := syscall.UTF16FromString(`\??\` + target)
	if err != nil {
		return err
	}
	printName, err := syscall.UTF16FromString(target)
	if err != nil {
		return err
	}
	pathBytes := (len(sub) + len(printName)) * 2
	b := make([]byte, 16+pathBytes)
	binary.LittleEndian.PutUint32(b, 0xA0000003)
	binary.LittleEndian.PutUint16(b[4:], uint16(8+pathBytes))
	binary.LittleEndian.PutUint16(b[10:], uint16((len(sub)-1)*2))
	binary.LittleEndian.PutUint16(b[12:], uint16(len(sub)*2))
	binary.LittleEndian.PutUint16(b[14:], uint16((len(printName)-1)*2))
	for i, v := range append(sub, printName...) {
		binary.LittleEndian.PutUint16(b[16+i*2:], v)
	}
	h, err := syscall.CreateFile(utf(root), syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0x02000000|0x00200000, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var returned uint32
	return syscall.DeviceIoControl(h, 0x000900A4, &b[0], uint32(len(b)), nil, 0, &returned, nil)
}

func TestProfileNativePinRejectsJunction(t *testing.T) {
	known := t.TempDir()
	root := filepath.Join(known, "XProxy")
	outside := t.TempDir()
	if err := makeProfileTestJunction(root, outside); err != nil {
		// If a non-NTFS or restricted test host cannot create the fixture,
		// do not silently pretend the reparse-point test executed.
		t.Skip("cannot create isolated junction:", err)
	}
	defer os.Remove(root)
	if release, err := pinProfileRoot(known, root); err == nil || release != nil {
		if release != nil {
			release()
		}
		t.Fatal("redirected profile root accepted")
	}
	items, err := os.ReadDir(outside)
	if err != nil || len(items) != 0 {
		t.Fatal("redirected target changed")
	}
}
