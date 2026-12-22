//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func appLegacyStartupTestProductionTrust(t *testing.T) appUpdateTrust {
	t.Helper()
	// Public production verifier key, also configured in the official publisher.
	key, err := hex.DecodeString("3819f52d9a46188144c70db20ed439cfaa4abafb678c6fcd56685ae8d50d2a91")
	if err != nil {
		t.Fatal(err)
	}
	return appUpdateTrust{repo: "dany132/XProxy", key: key}
}

func TestAppLegacyCleanupStartupCopyHistoricalReceipts(t *testing.T) {
	trust := appLegacyStartupTestProductionTrust(t)
	proofs := appLegacyCleanupHistoricalStartupProofs()
	want := []string{"0.7.21", "0.7.22", "0.7.23", "0.7.24", "0.7.25", "0.7.26", "0.7.27", "0.7.28"}
	if len(proofs) != len(want) {
		t.Fatalf("unexpected fixed set of release receipts: %d", len(proofs))
	}
	for i, p := range proofs {
		t.Run(want[i], func(t *testing.T) {
			m, err := verifyAppRelease(trust, p.manifest, p.signature)
			if err != nil || m.Version != want[i] {
				t.Fatalf("official release signature failed: %#v %v", m, err)
			}
			if i == 4 && (m.Size != 9998848 || m.SHA256 != "37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1") {
				t.Fatalf("published release 0.7.25 identity is not exact: %#v", m)
			}
			tampered := bytes.Replace(p.manifest, []byte(m.Version), []byte("9.9.99"), 1)
			if _, err := verifyAppRelease(trust, tampered, p.signature); err == nil {
				t.Fatal("edited manifest was accepted")
			}
			foreign, other := trust, append([]byte(nil), trust.key...)
			other[0] ^= 0x80
			foreign.key = other
			if _, err := verifyAppRelease(foreign, p.manifest, p.signature); err == nil {
				t.Fatal("foreign release key was accepted")
			}
		})
	}
}

func TestAppLegacyCleanupStartupCopyTaskStates(t *testing.T) {
	proof := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, output, proof string
		err                 error
		want                bool
	}{
		{"absent", "absent\r\n", "", nil, true},
		{"known-own-only-in-plan", "known-own\r\n", proof, nil, true},
		{"known-own-cannot-delete", "known-own", "", nil, false},
		{"not-a-proof", "known-own", "not-a-proof", nil, false},
		{"unknown-or-foreign", "retained", proof, nil, false},
		{"unconfirmed-absence", "off", proof, nil, false},
		{"extra-output", "absent\r\nretained", "", nil, false},
		{"provider-error-not-absence", "absent", "", errors.New("provider refused"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := appLegacyCleanupStartupTaskResult([]byte(tc.output), tc.err, tc.proof); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A native disposable fixture, never the desktop or actual startup copy.
func appLegacyStartupTestPath(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	h, err := syscall.CreateFile(utf(tmp), 0x80, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	b := make([]uint16, 32768)
	n, _, e := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if n == 0 || n >= uintptr(len(b)) {
		t.Fatalf("native fixture path: %v", e)
	}
	root := strings.TrimPrefix(syscall.UTF16ToString(b[:n]), `\\?\`)
	path := filepath.Join(root, "XProxy", "startup", "XProxy.exe")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func appLegacyStartupTestOpen(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	// Test the real Windows handle/share/disposition semantics in TEMP.
	// Only the ACL test input is synthetic: TEMP is not Program Files.
	return appLegacyCleanupOpenStartupCopyWith(path, deleting, func(_ syscall.Handle) bool { return true })
}

func TestAppLegacyCleanupStartupCopyNativeBoundRemoval(t *testing.T) {
	for _, tc := range []struct {
		name                                             string
		knownAbsent, matching, replaced, link, untrusted bool
	}{
		{"known-copy-without-task", true, true, false, false, false},
		{"surviving-task", false, true, false, false, false},
		{"different-digest", true, false, false, false, false},
		{"replacement", true, true, true, false, false},
		{"hard-linked", true, true, false, true, false},
		{"untrusted-acl", true, true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := appLegacyStartupTestPath(t)
			body := bytes.Repeat([]byte{0x18}, 2048)
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			_, want, closeFile, err := appLegacyStartupTestOpen(path, false)
			if err != nil {
				t.Fatal(err)
			}
			closeFile()
			digest := sha256.Sum256(body)
			if !tc.matching {
				digest[0] ^= 1
			}
			if tc.replaced {
				// Keep the initial object present at another name so its file ID
				// cannot be reused by an immediate creation.
				if err := os.Rename(path, path+".sentinel"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link {
				if err := os.Link(path, path+".sentinel"); err != nil {
					t.Fatal(err)
				}
			}
			open := appLegacyStartupTestOpen
			if tc.untrusted {
				open = func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					return appLegacyCleanupOpenStartupCopyWith(path, deleting, func(_ syscall.Handle) bool { return false })
				}
			}
			m := appReleaseManifest{Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}
			calls := 0
			err = appLegacyCleanupDeleteStartupCopy(path, want, m, open, func() bool {
				calls++
				return tc.knownAbsent
			})
			remove := tc.knownAbsent && tc.matching && !tc.replaced && !tc.link && !tc.untrusted
			if (err == nil) != remove {
				t.Fatalf("remove=%v but got %v", remove, err)
			}
			if (calls == 1) != (tc.matching && !tc.replaced && !tc.link && !tc.untrusted) {
				t.Fatalf("scheduler callback called %d times", calls)
			}
			got, readErr := os.ReadFile(path)
			if remove {
				if !os.IsNotExist(readErr) {
					t.Fatalf("native disposition did not remove the exact file: %v", readErr)
				}
			} else if readErr != nil || !bytes.Equal(got, body) {
				t.Fatalf("unproven copy was changed: %v", readErr)
			}
		})
	}
}

func TestAppLegacyCleanupStartupCopyOfficial025Fixture(t *testing.T) {
	src := os.Getenv("XPROXY_TEST_OFFICIAL_STARTUP_0725")
	if src == "" {
		t.Skip("pass the SHA-pinned official portable EXE as a read-only fixture")
	}
	p := appLegacyCleanupHistoricalStartupProofs()[4]
	m, err := verifyAppRelease(appLegacyStartupTestProductionTrust(t), p.manifest, p.signature)
	if err != nil {
		t.Fatal(err)
	}
	path := appLegacyStartupTestPath(t)
	body, err := os.ReadFile(src)
	if err != nil || int64(len(body)) != m.Size {
		t.Fatalf("cannot read official .25 fixture: %v", err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	_, id, closeFile, err := appLegacyStartupTestOpen(path, false)
	if err != nil {
		t.Fatal(err)
	}
	closeFile()
	if err := appLegacyCleanupDeleteStartupCopy(path, id, m, appLegacyStartupTestOpen, func() bool { return true }); err != nil {
		t.Fatalf("verified published .25 copy was retained: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected fixture postcondition: %v", err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("the read-only official asset was changed:", err)
	}
}
