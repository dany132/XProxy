//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func startupOriginTestFixture(t *testing.T) (target, base, origin string) {
	t.Helper()
	target = appLegacyStartupTestPath(t)
	root := filepath.Dir(filepath.Dir(filepath.Dir(target)))
	return target, filepath.Join(root, appUpdateInstalledDir), filepath.Join(root, "Portable", "XProxy executable.exe")
}

func TestPortableStartupReceiptBindsSIDOriginVersionAndPublisher(t *testing.T) {
	_, base, origin := startupOriginTestFixture(t)
	trust, _, m, manifest, signature := appUpdateTestSigned(t, bytes.Repeat([]byte{9}, 2048))
	sid := "S-1-5-21-99-100-101-102"
	valid := portableStartupReceipt{1, sid, origin, manifest, signature}
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	r, got, err := decodePortableStartupReceipt(raw, base, sid, m.Version, trust)
	if err != nil || r.Origin != origin || got != m {
		t.Fatalf("valid encrypted-receipt body rejected: %v", err)
	}
	for i, edit := range []func(*portableStartupReceipt){
		func(r *portableStartupReceipt) { r.Schema = 2 },
		func(r *portableStartupReceipt) { r.SID = "S-1-5-21-123-456-789-102" },
		func(r *portableStartupReceipt) { r.Origin = appUpdateScheduledCopy(base) },
		func(r *portableStartupReceipt) { r.Origin = filepath.Join(base, appUpdateInstalledName) },
		func(r *portableStartupReceipt) {
			r.Origin = filepath.Join(appUpdatePortableBase(base), "stage-00000000000000000000000000000000", appUpdateInstalledName)
		},
		func(r *portableStartupReceipt) { r.Origin = "relative.exe" },
		func(r *portableStartupReceipt) { r.Origin = "\\\\server\\share\\XProxy.exe" },
		func(r *portableStartupReceipt) { r.Origin = origin + ":alternate.exe" },
		func(r *portableStartupReceipt) { r.Signature = bytes.Repeat([]byte("0"), 128) },
		func(r *portableStartupReceipt) { r.Manifest = []byte("{\"unexpected\":true}") },
	} {
		c := valid
		edit(&c)
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := decodePortableStartupReceipt(b, base, sid, m.Version, trust); err == nil {
			t.Fatalf("rejected mutation %d accepted", i)
		}
	}
	if _, _, err := decodePortableStartupReceipt(raw, base, sid, "9.9.9", trust); err == nil {
		t.Fatal("wrong version of running startup copy accepted")
	}
	if _, _, err := decodePortableStartupReceipt(append(raw, []byte("{}")...), base, sid, m.Version, trust); err == nil {
		t.Fatal("trailing receipt JSON accepted")
	}
	foreign := trust
	foreign.key = append([]byte(nil), trust.key...)
	foreign.key[0] ^= 0x80
	if _, _, err := decodePortableStartupReceipt(raw, base, sid, m.Version, foreign); err == nil {
		t.Fatal("foreign publisher accepted")
	}
}

func TestPortableStartupReceiptNativeScopedRemoval(t *testing.T) {
	for _, name := range []string{"confirmed", "task-present", "foreign-sid", "replacement", "hardlink", "untrusted-acl", "mutated"} {
		t.Run(name, func(t *testing.T) {
			target, base, origin := startupOriginTestFixture(t)
			path := filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf)
			trust, _, _, manifest, sig := appUpdateTestSigned(t, bytes.Repeat([]byte{9}, 2048))
			sid := "S-1-5-21-99-100-101-102"
			raw, err := json.Marshal(portableStartupReceipt{1, sid, origin, manifest, sig})
			if err != nil {
				t.Fatal(err)
			}
			encrypted, err := dpapi(raw, true)
			clear(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, encrypted, 0600); err != nil {
				t.Fatal(err)
			}
			_, id, closeFile, err := appLegacyStartupTestOpen(path, false)
			if err != nil {
				t.Fatal(err)
			}
			closeFile()
			plan := startupPortableReceiptRemoval{path: path, identity: id, digest: sha256.Sum256(encrypted)}
			switch name {
			case "foreign-sid":
				sid = "S-1-5-21-99-100-101-999"
			case "replacement":
				if err := os.Rename(path, path+".sentinel"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, encrypted, 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".sentinel"); err != nil {
					t.Fatal(err)
				}
			case "mutated":
				encrypted = append(encrypted, 0)
				if err := os.WriteFile(path, encrypted, 0600); err != nil {
					t.Fatal(err)
				}
			}
			open := appLegacyStartupTestOpen
			if name == "untrusted-acl" {
				open = func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					return appLegacyCleanupOpenStartupCopyWith(path, deleting, func(_ syscall.Handle) bool { return false })
				}
			}
			calls := 0
			err = startupPortableReceiptDeleteWith(plan, base, sid, trust, open, func() bool {
				calls++
				return name != "task-present"
			})
			remove := name == "confirmed"
			if (err == nil) != remove {
				t.Fatalf("remove=%v but err %v", remove, err)
			}
			if (calls == 1) != (name == "confirmed" || name == "task-present") {
				t.Fatalf("wrong mutation order: task check count %d", calls)
			}
			got, readErr := os.ReadFile(path)
			if remove {
				if !os.IsNotExist(readErr) {
					t.Fatalf("receipt remains: %v", readErr)
				}
			} else if readErr != nil || !bytes.Equal(got, encrypted) {
				t.Fatalf("unproven receipt modified: %v", readErr)
			}
			// The receipt's origin is intentionally nonexistent. Neither the
			// cleanup nor the decode helper may attempt to inspect or launch it.
			if _, err := os.Lstat(origin); !os.IsNotExist(err) {
				t.Fatalf("portable origin touched: %v", err)
			}
		})
	}
}

func TestPortableStartupReadVerifiedBinaryLocksAndChecksExactBytes(t *testing.T) {
	// The Go test image itself is a Windows x64 PE; neither that image nor
	// any installed/desktop executable is changed. Only disposable copies.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	target, _, _ := startupOriginTestFixture(t)
	_, _, m, _, _ := appUpdateTestSigned(t, body)
	if err := os.WriteFile(target, body, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := startupReadVerifiedBinary(target, m)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("verified fixture rejected: len=%d %v", len(got), err)
	}
	body[0] ^= 1
	if err := os.WriteFile(target, body, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := startupReadVerifiedBinary(target, m); err == nil {
		t.Fatal("tampered fixture bytes accepted")
	}
	_, _, nonPE, _, _ := appUpdateTestSigned(t, body)
	if _, err := startupReadVerifiedBinary(target, nonPE); err == nil {
		t.Fatal("signed but invalid executable accepted")
	}
	// The opener rejects hard links and a path outside the canonical chain.
	linked := target + ".link"
	if err := os.Link(target, linked); err != nil {
		t.Fatal(fmt.Errorf("fixture hardlink: %w", err))
	}
	if _, err := startupReadVerifiedBinary(linked, nonPE); err == nil {
		t.Fatal("linked source accepted")
	}
}

func TestPortableStartupPairCommitReceiptBeforeExecutable(t *testing.T) {
	for _, name := range []string{"receipt-fails", "copy-fails", "success"} {
		t.Run(name, func(t *testing.T) {
			var calls []string
			err := startupCommitPortablePair("new-receipt", "receipt", true, "new-exe", "exe", true,
				func(src, dst string, replace bool) error {
					if !replace {
						t.Fatal("wrong replacement mode")
					}
					calls = append(calls, src+"->"+dst)
					if (src == "new-receipt" && name == "receipt-fails") || (src == "new-exe" && name == "copy-fails") {
						return fmt.Errorf("injected %s", name)
					}
					return nil
				}, func() { calls = append(calls, "rollback-receipt") })
			want := []string{"new-receipt->receipt"}
			if name != "receipt-fails" {
				want = append(want, "new-exe->exe")
			}
			if name == "copy-fails" {
				want = append(want, "rollback-receipt")
			}
			if (err == nil) != (name == "success") || fmt.Sprint(calls) != fmt.Sprint(want) {
				t.Fatalf("order/result %v %v, want %v", calls, err, want)
			}
		})
	}
}
