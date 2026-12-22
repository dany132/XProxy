//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func appLegacyCleanupSetupFixture(t *testing.T, body []byte, leaf string) (string, string, appLegacyCleanupSetupOpen) {
	t.Helper()
	root := filepath.Dir(filepath.Dir(filepath.Dir(appLegacyStartupTestPath(t))))
	base := filepath.Join(root, appUpdateInstalledDir)
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, leaf)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	return base, path, func(p string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
		// Native file identity, no-share/delete semantics and physical path
		// are exercised in TEMP, substituting only the stock-system ACL.
		h, i, closeFile, err := appFullUninstallCoreOpenAccess(p, false, deleting, true, true)
		return h, appFullUninstallCoreIdentity(i, false), closeFile, err
	}
}

func TestAppLegacyCleanupSetupCanonicalFilesRequireExactSignedIdentity(t *testing.T) {
	body := bytes.Repeat([]byte{0x42}, 2048)
	trust, _, _, raw, sig := appUpdateTestSigned(t, body)
	proof := appSetupProof{raw, sig}
	for _, tc := range []struct {
		name, leaf, kind string
	}{
		{"signed-orphan", appUpdateInstalledName, "signed"},
		{"signed-prior", appUpdatePreviousName, "signed"},
		{"identical-non-owned-name", "unrelated.exe", "wrong-leaf"},
		{"exact-name-but-no-proof", appUpdateInstalledName, "no-proof"},
		{"exact-name-but-modified-digest", appUpdatePreviousName, "bad-proof"},
		{"hard-linked", appUpdateInstalledName, "hardlink"},
		{"missing", appUpdatePreviousName, "absent"},
		{"unsafe-access", appUpdatePreviousName, "denied"},
		{"identity-race", appUpdateInstalledName, "race"},
		{"same-object-modification", appUpdatePreviousName, "modify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, path, open := appLegacyCleanupSetupFixture(t, body, tc.leaf)
			proofs := []appSetupProof{proof}
			switch tc.kind {
			case "wrong-leaf":
				open = func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					t.Fatal("foreign filename opened")
					return 0, syscall.ByHandleFileInformation{}, nil, errors.New("unreachable")
				}
			case "no-proof":
				proofs = nil
			case "bad-proof":
				if err := os.WriteFile(path, bytes.Repeat([]byte{0x43}, len(body)), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".sentinel"); err != nil {
					t.Skipf("hard links unavailable in fixture: %v", err)
				}
			case "absent":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "denied":
				open = func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					return 0, syscall.ByHandleFileInformation{}, nil, syscall.ERROR_ACCESS_DENIED
				}
			}
			f, retained := appLegacyCleanupScanSetupReleaseFile(base, tc.leaf, trust, proofs, open)
			if tc.kind == "absent" {
				if f.leaf != "" || retained {
					t.Fatalf("absent file reported retained: result=%+v retained=%v", f, retained)
				}
				return
			}
			if tc.kind != "signed" && tc.kind != "race" && tc.kind != "modify" {
				if f.leaf != "" || !retained {
					t.Fatalf("unowned filename or bytes planned for removal: result=%+v retained=%v", f, retained)
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatal(err)
				}
				return
			}
			if f.leaf != tc.leaf || retained {
				t.Fatalf("signed file not planned: result=%+v retained=%v", f, retained)
			}
			switch tc.kind {
			case "race":
				if err := os.Rename(path, path+".sentinel"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			case "modify":
				if err := os.WriteFile(path, bytes.Repeat([]byte{0x43}, len(body)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := appLegacyCleanupRemoveSetupReleaseFile(base, f, trust, open)
			_, exists := os.Stat(path)
			if tc.kind == "signed" {
				if err != nil || !os.IsNotExist(exists) {
					t.Fatalf("signed exact file not removed: remove=%v stat=%v", err, exists)
				}
			} else if err == nil || exists != nil {
				t.Fatalf("changed file not preserved: remove=%v stat=%v", err, exists)
			}
		})
	}
}
