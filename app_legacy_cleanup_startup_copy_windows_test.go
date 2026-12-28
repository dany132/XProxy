//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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
	want := []string{"0.7.14", "0.7.15", "0.7.16", "0.7.17", "0.7.18", "0.7.19", "0.7.20", "0.7.21", "0.7.22", "0.7.23", "0.7.24", "0.7.25", "0.7.26", "0.7.27", "0.7.28", "0.7.29", "0.7.30", "0.7.31", "0.7.32", "0.7.33"}
	if len(proofs) != len(want) {
		t.Fatalf("unexpected fixed set of release receipts: %d", len(proofs))
	}
	for i, p := range proofs {
		t.Run(want[i], func(t *testing.T) {
			m, err := verifyAppRelease(trust, p.manifest, p.signature)
			if err != nil || m.Version != want[i] {
				t.Fatalf("official release signature failed: %#v %v", m, err)
			}
			if m.Version == "0.7.25" && (m.Size != 9998848 || m.SHA256 != "37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1") {
				t.Fatalf("published release 0.7.25 identity is not exact: %#v", m)
			}
			if m.Version == "0.7.29" && (m.Size != 10376704 || m.SHA256 != "ef995e7bb62c90dd9b0adfa21388f9bfb4ff5d7bff704a4ca53ae16e239b7a47") {
				t.Fatalf("published release 0.7.29 identity is not exact: %#v", m)
			}
			if m.Version == "0.7.30" && (m.Size != 10483200 || m.SHA256 != "ca8ed6b00eb764ef6d35404ed47de8788ce187d5928c935421a74ca57ceefba7") {
				t.Fatalf("published release 0.7.30 identity is not exact: %#v", m)
			}
			if m.Version == "0.7.31" && (m.Size != 9776640 || m.SHA256 != "bbba9875d555d340832edcaf4b019892530baf2a38ffda874ea16a31ee0073b3") {
				t.Fatalf("published release 0.7.31 identity is not exact: %#v", m)
			}
			if m.Version == "0.7.32" && (m.Size != 9804288 || m.SHA256 != "c9a58bb2236a9e0891666e1a8aee8f8c2ccc43457a30f229c195e3a9d41f3a51") {
				t.Fatalf("published release 0.7.32 identity is not exact: %#v", m)
			}
			if m.Version == "0.7.33" && (m.Size != 9805312 || m.SHA256 != "b531ef8525d7f064ea09a3283150f105e0d336967a3c62aad711679b84272e14") {
				t.Fatalf("published release 0.7.33 identity is not exact: %#v", m)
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
	trust := appLegacyStartupTestProductionTrust(t)
	var m appReleaseManifest
	for _, p := range appLegacyCleanupHistoricalStartupProofs() {
		verified, err := verifyAppRelease(trust, p.manifest, p.signature)
		if err != nil {
			t.Fatal(err)
		}
		if verified.Version == "0.7.25" {
			m = verified
			break
		}
	}
	if m.Version != "0.7.25" {
		t.Fatal("missing signed official .25 receipt")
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

func TestAppLegacyCleanupPlansOnlyTheTwoFixedStartupCopies(t *testing.T) {
	base := `D:\Program Files\XProxyApp`
	legacyPath := `D:\Program Files\XProxy\startup\XProxy.exe`
	protectedPath := `D:\Program Files\XProxyStartup\startup\XProxy.exe`
	stage, sid, task := "expected stage", "expected SID", "expected scheduler proof"
	proof := appSetupProof{[]byte("expected manifest"), []byte("expected signature")}
	var checked []string
	legacy, protected := appLegacyCleanupPlanStartupCopies(base, stage, sid, task, proof,
		func(gotBase, target, gotStage, gotSID, gotTask string, gotProof appSetupProof) appLegacyCleanupStartupCopyPlan {
			if gotBase != base || gotStage != stage || gotSID != sid || gotTask != task || !reflect.DeepEqual(gotProof, proof) {
				t.Fatalf("plan lost runtime scope: %q, %q, %q, %q, %#v", gotBase, gotStage, gotSID, gotTask, gotProof)
			}
			checked = append(checked, target)
			p := appLegacyCleanupStartupCopyPlan{path: target}
			if target == legacyPath {
				p.Remove = []string{"Подписанная копия"}
				p.proof = proof
			} else {
				p.Retain = []string{"Неподтверждённая квитанция"}
				p.keptKnown = true
			}
			return p
		})
	if !reflect.DeepEqual(checked, []string{legacyPath, protectedPath}) ||
		legacy.path != legacyPath || !legacy.Ready() || !reflect.DeepEqual(legacy.Remove, []string{"Подписанная копия"}) ||
		protected.path != protectedPath || protected.Ready() || !protected.keptKnown ||
		!reflect.DeepEqual(protected.Retain, []string{"Защищённая папка автозапуска: Неподтверждённая квитанция"}) {
		t.Fatalf("unbound or mixed startup copy plans: %q %#v %#v", checked, legacy, protected)
	}
	outside := `D:\Users\Other\XProxy.exe`
	for _, path := range []string{outside, filepath.Join(filepath.Dir(protectedPath), "different.exe"), filepath.Join(filepath.Dir(legacyPath), "other", "XProxy.exe")} {
		got := appLegacyCleanupPlanStartupCopyAt(base, path, stage, sid, task, proof)
		if got.Ready() || !got.keptKnown {
			t.Fatalf("unowned filename was considered eligible for cleanup: %q", path)
		}
	}
}

func TestAppLegacyCleanupExecuteDualStartupCopiesStopsOnLostProof(t *testing.T) {
	loose := appLegacyCleanupStartupCopyPlan{path: "absent or unverified"}
	old := appLegacyCleanupStartupCopyPlan{path: "legacy", proof: appSetupProof{manifest: []byte("signed")}}
	next := appLegacyCleanupStartupCopyPlan{path: "protected", receipt: startupPortableReceiptRemoval{path: "receipt"}}
	lost := errors.New("owner, signed file, or scheduler changed")
	for _, tc := range []struct {
		name, fail string
		want       []string
	}{
		{"both-owned", "", []string{"legacy", "protected"}},
		{"old-proof-lost", "legacy", []string{"legacy"}},
		{"protected-proof-lost", "protected", []string{"legacy", "protected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			err := appLegacyCleanupExecuteStartupCopies(func(p appLegacyCleanupStartupCopyPlan) error {
				calls = append(calls, p.path)
				if p.path == tc.fail {
					return lost
				}
				return nil
			}, loose, old, next)
			if !reflect.DeepEqual(calls, tc.want) || (tc.fail == "" && err != nil) || (tc.fail != "" && !errors.Is(err, lost)) {
				t.Fatalf("cleanup did not preserve its proof boundary: calls=%q err=%v", calls, err)
			}
		})
	}
}

func TestAppLegacyCleanupLimitedStartupCopyNeverOpensOutsideFixedLegacyLeaf(t *testing.T) {
	base := `C:\Program Files\XProxyApp`
	legacy := appUpdateScheduledCopy(base)
	const sid = "S-1-5-21-1234-42-42-1010"
	outside := `C:\Users\Me\Desktop\XProxy.exe`
	for _, tc := range []struct {
		name, target, request, linked string
		wantToken, wantOpen           bool
	}{
		{"legacy-only", legacy, legacy, sid, true, true},
		{"unrelated-portable", outside, outside, sid, false, false},
		{"new-protected-copy", protectedStartupCopy(base), protectedStartupCopy(base), sid, false, false},
		{"linked-other-user", legacy, legacy, "S-1-5-21-1234-42-42-999", true, false},
		{"receipt-not-allowed", legacy, filepath.Join(filepath.Dir(legacy), startupPortableReceiptLeaf), sid, true, false},
		{"request-changed", legacy, outside, sid, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var token, inToken, opened bool
			err := appLegacyCleanupWithLimitedStartupCopyUsing(base, tc.target, sid, func(want string, cb func(string) error) error {
				if want != sid {
					t.Fatalf("wrong expected SID: %q", want)
				}
				token, inToken = true, true
				defer func() { inToken = false }()
				return cb(tc.linked)
			}, func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
				if path != legacy || !deleting || !inToken {
					t.Fatal("mutation attempted outside authorized file and token")
				}
				opened = true
				return 0, syscall.ByHandleFileInformation{}, func() {}, nil
			}, func(open appLegacyCleanupStartupOpen) error {
				_, _, closeFile, err := open(tc.request, true)
				if err == nil {
					closeFile()
				}
				return err
			})
			if token != tc.wantToken || opened != tc.wantOpen || (err == nil) != tc.wantOpen {
				t.Fatalf("unexpected token/open decision: token=%t open=%t err=%v", token, opened, err)
			}
		})
	}
}

func TestAppLegacyCleanupLimitedStartupCopyNativeBoundRemoval(t *testing.T) {
	for _, tasksAbsent := range []bool{false, true} {
		name := "foreign-or-surviving-task"
		if tasksAbsent {
			name = "no-tasks"
		}
		t.Run(name, func(t *testing.T) {
			p := appLegacyStartupTestPath(t)
			// Fixture p is root\XProxy\startup\XProxy.exe, so an installed
			// base is root\XProxy\App, not root\App. Also ensure the
			// .44 portable anchor produces the exact same legacy leaf.
			base := filepath.Join(filepath.Dir(filepath.Dir(p)), appUpdateInstalledDir)
			portableBase := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(p))), appUpdatePortableAnchor)
			if appUpdateScheduledCopy(base) != p || appUpdateScheduledCopy(portableBase) != p {
				t.Fatal("fixture does not match the fixed legacy startup leaf")
			}
			body := bytes.Repeat([]byte{0x71}, 2048)
			if err := os.WriteFile(p, body, 0600); err != nil {
				t.Fatal(err)
			}
			const sid = "S-1-5-21-1234-42-42-1010"
			var inScope bool
			scopeCalls, openCalls, taskCalls := 0, 0, 0
			err := appLegacyCleanupWithLimitedStartupCopyUsing(base, p, sid, func(expected string, cb func(string) error) error {
				scopeCalls++
				if expected != sid {
					t.Fatalf("wrong expected SID: %q", expected)
				}
				inScope = true
				defer func() { inScope = false }()
				return cb(sid)
			}, func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
				openCalls++
				if !inScope || path != p || deleting != (openCalls == 2) {
					t.Fatal("filesystem access escaped the path, token scope, or read/delete order")
				}
				return appLegacyStartupTestOpen(path, deleting)
			}, func(open appLegacyCleanupStartupOpen) error {
				_, id, closeFile, err := open(p, false)
				if err != nil {
					return err
				}
				closeFile()
				digest := sha256.Sum256(body)
				return appLegacyCleanupDeleteStartupCopy(p, id,
					appReleaseManifest{Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}, open, func() bool {
						taskCalls++
						if !inScope {
							t.Fatal("final task check escaped the held handle scope")
						}
						return tasksAbsent
					})
			})
			_, remaining := os.Stat(p)
			if scopeCalls != 1 || openCalls != 2 || taskCalls != 1 {
				t.Fatalf("fixture never reached final task guard: scope=%d opens=%d checks=%d err=%v", scopeCalls, openCalls, taskCalls, err)
			}
			if tasksAbsent && (err != nil || !os.IsNotExist(remaining)) ||
				!tasksAbsent && (err == nil || remaining != nil) {
				t.Fatalf("unsafe or incomplete native result: remove=%v stat=%v", err, remaining)
			}
		})
	}
}
