//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppUpdatePortableDoesNotMigrateOrDisturbSession(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, appUpdateInstalledDir)
	installed := filepath.Join(base, appUpdateInstalledName)
	portable := filepath.Join(root, "Моя папка", "XProxy.exe")
	if appUpdateModeForExecutable(portable, base) != appUpdatePortableMode ||
		appUpdateModeForExecutable(strings.ToUpper(installed), base) != appUpdateReplaceMode ||
		appUpdateModeForExecutable(appUpdateScheduledCopy(base), base) != appUpdatePortableMode {
		t.Fatal("only the exact installed EXE should use automatic replacement")
	}
	if err := os.Mkdir(filepath.Dir(portable), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(portable, []byte("old portable"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installed, []byte("an independent installation"), 0600); err != nil {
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
	trust, _, m, manifest, signature := appUpdateTestSigned(t, payload)

	// The same production staging/copy/verification code used when an old
	// updater requests its "install" mode. No live SCM, UI or Program Files.
	stage, err := appUpdatePreparePortableWithStorage(base, trust, manifest, signature, func(dst *os.File, signed appReleaseManifest) error {
		if signed != m || filepath.Base(dst.Name()) != appUpdatePortablePartial {
			return errors.New("unsigned package identity or unverified file named .exe")
		}
		return appUpdateCopyLegacyPortablePayload(exe, dst, signed)
	}, testPortableUpdateStorage)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(stage) != appUpdatePortableBase(base) ||
		!appUpdateStagePattern.MatchString(filepath.Base(stage)) {
		t.Fatalf("unexpected handoff destination %q", stage)
	}
	p := filepath.Join(stage, appUpdateInstalledName)
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(payload, got) {
		t.Fatalf("signed package not available for a manual copy: %v", err)
	}
	if got, err := os.ReadFile(portable); err != nil || string(got) != "old portable" {
		t.Fatal("the current portable EXE was modified")
	}
	if got, err := os.ReadFile(installed); err != nil || string(got) != "an independent installation" {
		t.Fatal("the independently installed EXE was modified")
	}
	r := appUpdateResult{
		stage: stage, mode: appUpdatePortableMode, release: &appRelease{appReleaseManifest: appReleaseManifest{Version: "999.0.0"}},
	}
	if got := chooseAppUpdateNextStep(r, appUpdateOrigin{run: &coreRun{}}, appUpdateOrigin{}, errors.New("session changed"), false); got != appUpdateDeliverPortable {
		t.Fatalf("portable delivery must not stop or validate a running session: %v", got)
	}
	if got := chooseAppUpdateNextStep(r, appUpdateOrigin{}, appUpdateOrigin{}, nil, true); got != appUpdateAbort {
		t.Fatalf("quit must win over the delivery: %v", got)
	}
	if err := startAppUpdateInstaller(stage, appUpdatePortableMode, appUpdateResume{}); err == nil {
		t.Fatal("portable package passed into elevated updater")
	}
}

var testPortableUpdateStorage = appUpdatePortableStorage{
	protectDir: testPortableUpdateDirectory,
	makeStage:  makeAppUpdateStageDir,
	createFile: func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	},
	verifyFile: func(path string) error { return appUpdatePathCheck(path, false) },
}

func testPortableUpdateDirectory(path string, create bool) error {
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return appUpdatePathCheck(path, true)
}

func TestAppUpdatePortableRejectsInvalidSignatureAndBinary(t *testing.T) {
	base := filepath.Join(t.TempDir(), appUpdateInstalledDir)
	trust, _, _, manifest, signature := appUpdateTestSigned(t, []byte(strings.Repeat("x", 2048)))
	cache := appUpdatePortableBase(base)
	signature[0] ^= 0x7f
	calls := 0
	if path, err := appUpdatePreparePortableWithStorage(base, trust, manifest, signature, func(*os.File, appReleaseManifest) error {
		calls++
		return nil
	}, testPortableUpdateStorage); err == nil || path != "" || calls != 0 {
		t.Fatal("modified signature was not rejected before creating a delivery")
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("invalid signature unexpectedly created a cache: %v", err)
	}

	trust, _, _, manifest, signature = appUpdateTestSigned(t, []byte(strings.Repeat("x", 2048)))
	if path, err := appUpdatePreparePortableWithStorage(base, trust, manifest, signature, func(f *os.File, _ appReleaseManifest) error {
		_, err := f.WriteString(strings.Repeat("x", 2048))
		return err
	}, testPortableUpdateStorage); err == nil || path != "" {
		t.Fatal("signed but non-x64 binary became available")
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid candidate left a file behind: %v %v", entries, err)
	}
}

// This thread can test the actual ACL against a disposable temp directory when
// running elevated. It does not derive or touch the machine's Program Files.
func TestAppUpdatePortableCacheProductionACL(t *testing.T) {
	if !admin() {
		t.Skip("protected directory ACL requires an administrator token")
	}
	base := filepath.Join(t.TempDir(), appUpdateInstalledDir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	trust, _, _, manifest, signature := appUpdateTestSigned(t, payload)
	dir, err := appUpdatePreparePortable(base, trust, manifest, signature, func(dst *os.File, m appReleaseManifest) error {
		return appUpdateCopyLegacyPortablePayload(exe, dst, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appUpdateProtectedDir(appUpdatePortableBase(base), false); err != nil {
		t.Fatal(err)
	}
	if err := appUpdateProtectedDir(dir, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{appUpdateInstalledName, appUpdateManifestAsset, appUpdateSignatureAsset} {
		if err := appUpdateVerifyPortableFile(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	preexisting := filepath.Join(dir, appUpdateInstalledName)
	if f, err := appUpdateCreatePortableFile(preexisting); err == nil {
		f.Close()
		t.Fatal("protected file creation overwrote a verified EXE")
	}
}

func TestAppUpdatePortableCleanupRequiresExactCache(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, appUpdatePortableDir)
	lookalike := filepath.Join(root, "unrelated", appUpdatePortableDir)
	mk := func(base string) string {
		t.Helper()
		stage := filepath.Join(base, "stage-0123456789abcdef0123456789abcdef")
		if err := os.MkdirAll(stage, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage, appUpdateInstalledName), []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		return stage
	}
	outside := mk(lookalike)
	appUpdateRemovePortableStageIn(cache, outside, testPortableUpdateDirectory)
	if got, err := os.ReadFile(filepath.Join(outside, appUpdateInstalledName)); err != nil || string(got) != "keep" {
		t.Fatalf("cleanup touched a matching name outside the exact cache: %v", err)
	}
	inside := mk(cache)
	appUpdateRemovePortableStageIn(cache, inside, testPortableUpdateDirectory)
	if _, err := os.Stat(inside); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove the verified stage: %v", err)
	}
}

func TestAppUpdatePortableRejectsDefaultFileACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), appUpdateInstalledName)
	if err := os.WriteFile(path, []byte("untrusted owner or inherited ACL"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appUpdateVerifyPortableFile(path); err == nil {
		t.Fatal("normal user-owned file was accepted for verified portable delivery")
	}
}

func TestAppUpdateRejectsUnknownInstallerModeBeforeStopping(t *testing.T) {
	run := &coreRun{}
	origin := appUpdateOrigin{run: run}
	r := appUpdateResult{stage: "test-stage", release: &appRelease{appReleaseManifest: appReleaseManifest{Version: "999.0.0"}}}
	for _, mode := range []string{"", "bogus", appUpdateLegacyInstallMode} {
		r.mode = mode
		if got := chooseAppUpdateNextStep(r, origin, origin, nil, false); got != appUpdateAbort {
			t.Fatalf("unexpected %q installer mode reached step %v", mode, got)
		}
	}
}
