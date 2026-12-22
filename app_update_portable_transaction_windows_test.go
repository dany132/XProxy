//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAppUpdatePortablePathSyntax(t *testing.T) {
	good := []string{"C:\\Users\\A B\\Desktop\\Икс Proxy.exe", "D:\\X.exe"}
	bad := []string{"\\\\server\\share\\XProxy.exe", "C:\\folder\\XProxy.exe:other", "C:\\folder.\\XProxy.exe", "C:\\folder\\..\\XProxy.exe", "C:\\folder\\XProxy.exe ", "relative.exe", "C:\\" + strings.Repeat("a", 220) + ".exe"}
	for _, p := range good {
		if !appUpdatePortablePathSyntax(p) {
			t.Errorf("valid portable path rejected: %q", p)
		}
	}
	for _, p := range bad {
		if appUpdatePortablePathSyntax(p) {
			t.Errorf("unsafe path accepted: %q", p)
		}
	}
}

func portableTxnFixture(t *testing.T) (appUpdatePortablePlan, string, appReleaseManifest, []byte, []byte) {
	t.Helper()
	root := t.TempDir()
	dest := filepath.Join(root, "Икс Proxy.exe")
	prior := []byte("previous portable binary")
	if err := os.WriteFile(dest, prior, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := appUpdatePortableOpenOriginal(dest, true)
	if err != nil {
		t.Fatal(err)
	}
	id, err := appUpdatePortableIdentity(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	_, _, manifest, _, _ := appUpdateTestSigned(t, payload)
	src := filepath.Join(root, "verified-payload.exe")
	if err = os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	return appUpdatePortablePlan{Target: dest, Parent: dest, SID: "fixture", Identity: id}, src, manifest, prior, payload
}
func portableTxnRead(t *testing.T, p string, wanted []byte) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(b, wanted) {
		t.Fatalf("file mismatch: %v", err)
	}
}

func TestAppUpdatePortableNativeTransaction(t *testing.T) {
	for _, commit := range []bool{false, true} {
		plan, src, m, old, next := portableTxnFixture(t)
		txn, err := appUpdatePortablePrepareTransaction(plan, src, m)
		if err != nil {
			t.Fatal(err)
		}
		backup := txn.backup
		if commit {
			err = txn.commit()
		} else {
			err = txn.rollback()
		}
		txn.close()
		if err != nil {
			t.Fatal(err)
		}
		if commit {
			portableTxnRead(t, plan.Target, next)
		} else {
			portableTxnRead(t, plan.Target, old)
		}
		if _, err = os.Stat(backup); !os.IsNotExist(err) {
			t.Fatalf("unexpected backup status: %v", err)
		}
	}
}

func TestAppUpdatePortableNativeIdentityMismatch(t *testing.T) {
	plan, src, m, _, _ := portableTxnFixture(t)
	mutated := []byte("some other data")
	if err := os.WriteFile(plan.Target, mutated, 0600); err != nil {
		t.Fatal(err)
	}
	if txn, err := appUpdatePortablePrepareTransaction(plan, src, m); err == nil {
		txn.close()
		t.Fatal("identity mismatch replaced")
	}
	portableTxnRead(t, plan.Target, mutated)
}

func TestAppUpdatePortableNativeHardlinkRejected(t *testing.T) {
	plan, _, _, _, _ := portableTxnFixture(t)
	peer := filepath.Join(filepath.Dir(plan.Target), "other.exe")
	if err := os.Link(plan.Target, peer); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	if f, err := appUpdatePortableOpenOriginal(plan.Target, true); err == nil {
		f.Close()
		t.Fatal("hardlink accepted")
	}
}

func TestAppUpdatePortableNativeParentRenamePinned(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "Origin")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pinned, err := appUpdatePortablePinParents(filepath.Join(dir, "XProxy.exe"))
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(root, "Renamed")
	if err := os.Rename(dir, renamed); err == nil {
		appUpdatePortableCloseParents(pinned)
		_ = os.Rename(renamed, dir)
		t.Fatal("pinned directory could be renamed")
	}
	appUpdatePortableCloseParents(pinned)
	if err := os.Rename(dir, renamed); err != nil {
		t.Fatalf("rename should work after releasing pins: %v", err)
	}
}

func TestAppUpdatePortableNativeJunctionRejected(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "Junction")
	if err := makeProfileTestJunction(link, outside); err != nil {
		t.Skipf("cannot create isolated junction: %v", err)
	}
	defer os.Remove(link)
	if pinned, err := appUpdatePortablePinParents(filepath.Join(link, "XProxy.exe")); err == nil {
		appUpdatePortableCloseParents(pinned)
		t.Fatal("junction accepted")
	}
}

func TestAppUpdatePortableOldProofBindsBytes(t *testing.T) {
	oldRepo, oldKey := appUpdateRepo, appUpdatePublicKey
	defer func() { appUpdateRepo, appUpdatePublicKey = oldRepo, oldKey }()
	payload := bytes.Repeat([]byte{7}, 2048)
	tr, _, m, raw, sig := appUpdateTestSigned(t, payload)
	appUpdateRepo, appUpdatePublicKey = tr.repo, hex.EncodeToString(tr.key)
	proof := appUpdatePortableProof{raw, sig}
	id := appUpdatePortableFileIdentity{Size: int64(len(payload)), SHA: sha256.Sum256(payload)}
	if err := appUpdatePortableVerifyProof(proof, m.Version, id); err != nil {
		t.Fatal(err)
	}
	bad := id
	bad.SHA[0] ^= 1
	if appUpdatePortableVerifyProof(proof, m.Version, bad) == nil {
		t.Fatal("different bytes accepted")
	}
	bad = id
	bad.Size++
	if appUpdatePortableVerifyProof(proof, m.Version, bad) == nil {
		t.Fatal("different length accepted")
	}
	if appUpdatePortableVerifyProof(proof, "99.1.1", id) == nil {
		t.Fatal("different version accepted")
	}
	sig[0] ^= 1
	if appUpdatePortableVerifyProof(proof, m.Version, id) == nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestAppUpdatePortableContextPrivatePipe(t *testing.T) {
	v := appUpdatePortableContext{Plan: appUpdatePortablePlan{Target: "C:\\Users\\A\\Desktop\\Test.exe", Parent: "C:\\Users\\A\\Desktop\\Test.exe", SID: "fixture"}, Integrity: appUpdateProfileIntegrity{1}, Resume: appUpdateResume{2}}
	p, err := appUpdatePortableContextPipe(v)
	if err != nil {
		t.Fatal(err)
	}
	have, err := consumeAppUpdatePortableContext(strconv.FormatUint(uint64(p), 10), 0)
	if err != nil || !appUpdatePortablePlanEqual(have.Plan, v.Plan) || have.Integrity != v.Integrity || have.Resume != v.Resume {
		t.Fatalf("private handoff did not round-trip: %v", err)
	}
	v.Integrity = appUpdateProfileIntegrity{}
	if p, e := appUpdatePortableContextPipe(v); e == nil {
		syscall.CloseHandle(p)
		t.Fatal("missing digest accepted")
	}
}

func TestAppUpdatePortableNativeCollisionRejected(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "A.exe")
	b := filepath.Join(root, "B.exe")
	if err := os.WriteFile(a, []byte("A"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("B"), 0600); err != nil {
		t.Fatal(err)
	}
	pins, err := appUpdatePortablePinParents(a)
	if err != nil {
		t.Fatal(err)
	}
	defer appUpdatePortableCloseParents(pins)
	physical, err := appUpdatePortablePhysicalParent(pins)
	if err != nil {
		t.Fatal(err)
	}
	f, err := appUpdatePortableOpenOriginal(physical+"\\A.exe", true)
	if err != nil {
		t.Fatal(err)
	}
	if err = appUpdatePortableRename(f, physical+"\\B.exe"); err == nil {
		f.Close()
		t.Fatal("foreign existing destination overwritten")
	}
	f.Close()
	portableTxnRead(t, a, []byte("A"))
	portableTxnRead(t, b, []byte("B"))
}

func TestAppUpdatePortableNativePinnedLaunch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	_, _, m, _, _ := appUpdateTestSigned(t, payload)
	p := filepath.Join(t.TempDir(), "TestPeer.exe")
	if err = os.WriteFile(p, payload, 0600); err != nil {
		t.Fatal(err)
	}
	release, err := appUpdateGuardManifestExecutable(p, m)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p, "-test.run=^TestAppUpdatePortableLaunchPeer$")
	cmd.Env = append(os.Environ(), "XPROXY_TEST_PORTABLE_PEER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if err = cmd.Start(); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	// A currently mapped executable must permit the preflight DELETE open
	// (actual rename occurs only once the old GUI has exited).
	f, err := appUpdatePortableOpenOriginal(p, true)
	if err == nil {
		f.Close()
	}
	waitErr := cmd.Wait()
	if err != nil {
		t.Fatalf("mapped EXE preflight: %v", err)
	}
	if waitErr != nil {
		t.Fatal(waitErr)
	}
}
func TestAppUpdatePortableLaunchPeer(t *testing.T) {
	if os.Getenv("XPROXY_TEST_PORTABLE_PEER") != "1" {
		return
	}
	time.Sleep(500 * time.Millisecond)
}

func TestPortableShellTokenNativeSplitUAC(t *testing.T) {
	if os.Getenv("XPROXY_TEST_NATIVE_PORTABLE_UAC") != "1" {
		t.Skip("only run on an isolated interactive Windows PC with same-user split-UAC elevation")
	}
	if !admin() {
		t.Fatal("this opt-in test must be started as the same interactive user's elevated test process")
	}
	sid, err := startupUser()
	if err != nil {
		t.Fatal(err)
	}
	shell, err := appUpdatePortableShellToken(sid)
	if err != nil {
		t.Fatal(err)
	}
	defer shell.Close()
	session, err := portableTokenDWORD(shell, syscall.TokenSessionId)
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	entered, err := appUpdateRunWithPortableToken(shell, sid, func(actual string) error {
		called++
		if !portableEffectiveShellTokenAllowed(actual, session) {
			return errPortableShellToken
		}
		return nil
	})
	if err != nil || !entered || called != 1 {
		t.Fatalf("ordinary shell token did not become the same-user medium thread token: entered=%v calls=%d err=%v", entered, called, err)
	}
}

func TestAppUpdateGitHubPortableNoPreviousPublishedReleaseRequired(t *testing.T) {
	oldRepo, oldKey := appUpdateRepo, appUpdatePublicKey
	defer func() { appUpdateRepo, appUpdatePublicKey = oldRepo, oldKey }()
	appUpdateRepo, appUpdatePublicKey = "dany132/XProxy", ""
	payload := bytes.Repeat([]byte{4}, 2048)
	id := appUpdatePortableFileIdentity{Size: int64(len(payload)), SHA: sha256.Sum256(payload)}
	plan := appUpdatePortablePlan{Target: "C:\\Users\\A\\Desktop\\XProxy.exe", Identity: id}
	// A new portable origin may outlive its published release. Actual
	// replacement must still pass the captured identity/limited-token
	// transaction. Historical origins still require an authenticated proof.
	if appUpdateNeedsCurrentOriginProof("0.7.34") || !appUpdateNeedsCurrentOriginProof("0.7.33") {
		t.Fatal("current release lookup must not need the removed previous tag")
	}
	if err := appUpdatePortableVerifyOriginProof(plan, "0.7.34"); err != nil {
		t.Fatal(err)
	}
	if err := appUpdatePortableVerifyOriginProof(plan, "0.7.33"); err == nil {
		t.Fatal("legacy proof unexpectedly optional")
	}
	m := appReleaseManifest{Repo: "dany132/XProxy", Version: "0.7.34", OS: "windows", Arch: "amd64",
		Asset: appReleaseAssetName("0.7.34"), SHA256: hex.EncodeToString(id.SHA[:]), Size: id.Size}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	plan.Proof = appUpdatePortableProof{Manifest: raw}
	if err := appUpdatePortableVerifyOriginProof(plan, "0.7.34"); err != nil {
		t.Fatal(err)
	}
	plan.Identity.SHA[0] ^= 0xff
	if err := appUpdatePortableVerifyOriginProof(plan, "0.7.34"); err == nil {
		t.Fatal("present origin proof does not match but was accepted")
	}
}

func TestAppUpdateGitHubPortableContextDigestBindsPrivateHandoff(t *testing.T) {
	v := appUpdatePortableContext{
		Plan: appUpdatePortablePlan{
			Target: "C:\\Users\\A\\Desktop\\XProxy.exe", Parent: "C:\\Users\\A\\Desktop\\XProxy.exe",
			SID: "test-SID", Identity: appUpdatePortableFileIdentity{Volume: 4, High: 3, Low: 2, Size: 1024, SHA: [32]byte{7}},
		},
		Integrity: appUpdateProfileIntegrity{1}, Resume: appUpdateResume{2},
	}
	want, err := appUpdatePortableContextDigest(v)
	if err != nil || len(want) != 64 || appUpdateCheckPortableContextDigest(v, want) != nil {
		t.Fatalf("protected context not reproduced: %v", err)
	}
	for _, mutate := range []func(*appUpdatePortableContext){
		func(x *appUpdatePortableContext) { x.Plan.Target += ".exe" },
		func(x *appUpdatePortableContext) { x.Plan.Parent += ".exe" },
		func(x *appUpdatePortableContext) { x.Plan.SID += "other" },
		func(x *appUpdatePortableContext) { x.Plan.Identity.Low++ },
		func(x *appUpdatePortableContext) { x.Plan.Identity.SHA[0]++ },
		func(x *appUpdatePortableContext) { x.Plan.Proof.Manifest = []byte("different") },
		func(x *appUpdatePortableContext) { x.Integrity[0]++ },
		func(x *appUpdatePortableContext) { x.Resume[0]++ },
	} {
		bad := v
		mutate(&bad)
		if appUpdateCheckPortableContextDigest(bad, want) == nil {
			t.Fatal("forged context accepted")
		}
	}
	if appUpdateCheckPortableContextDigest(v, nil) == nil {
		t.Fatal("missing protected context accepted")
	}
}
