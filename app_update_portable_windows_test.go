//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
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
	if appUpdateModeForVersion("0.7.33", portable, base) != appUpdatePortableMode ||
		appUpdateModeForVersion("0.7.33", strings.ToUpper(installed), base) != appUpdateReplaceMode ||
		appUpdateModeForVersion("0.7.33", appUpdateScheduledCopy(base), base) != appUpdatePortableMode {
		t.Fatal("only the exact legacy installed EXE should use installation replacement")
	}
	for _, path := range []string{portable, installed, appUpdateScheduledCopy(base)} {
		if appUpdateModeForVersion("0.7.34", path, base) != appUpdatePortableMode {
			t.Fatalf("new portable release attempted installation: %s", path)
		}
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

func TestAppUpdateGitHubPortableStagesRawExecutableWithoutSignature(t *testing.T) {
	base := filepath.Join(t.TempDir(), appUpdateInstalledDir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := appReleaseManifest{Repo: "dany132/XProxy", Version: "0.7.34", OS: "windows", Arch: "amd64",
		Asset: appReleaseAssetName("0.7.34"), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload))}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	// The production HTTPS exact-tag authority has already been checked
	// at the caller boundary; exercise byte verification, stage naming and
	// cleanup through the same staging entry with isolated temp storage.
	stage, err := appUpdatePreparePortableVerified(base, m, raw, nil, func(dst *os.File, want appReleaseManifest) error {
		if want != m {
			return errors.New("wrong metadata")
		}
		_, err := dst.Write(payload)
		return err
	}, testPortableUpdateStorage)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(stage, appUpdateInstalledName)); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("new portable EXE missing/wrong: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(stage, appUpdateManifestAsset)); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("protected metadata missing/wrong: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage, appUpdateSignatureAsset)); !os.IsNotExist(err) {
		t.Fatalf("unexpected signature: %v", err)
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatalf("legacy installation directory created: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stage, appUpdatePortableContextDigestLeaf), bytes.Repeat([]byte{'a'}, 64), 0600); err != nil {
		t.Fatal(err)
	}
	cache := appUpdatePortableBase(base)
	appUpdateRemovePortableStageIn(cache, stage, testPortableUpdateDirectory)
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("verified stage was not cleaned: %v", err)
	}
	// A mismatched raw payload must not acquire the executable filename.
	stage, err = appUpdatePreparePortableVerified(base, m, raw, nil, func(dst *os.File, _ appReleaseManifest) error {
		_, err := dst.Write(bytes.Repeat([]byte{7}, len(payload)))
		return err
	}, testPortableUpdateStorage)
	if err == nil || stage != "" {
		t.Fatal("tampered raw payload accepted")
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed raw download left a staged file: %v %v", entries, err)
	}
}

func TestAppUpdateGitHubPortableStageRechecksOfficialTagBeforeAnyWrite(t *testing.T) {
	pf := t.TempDir()
	base := filepath.Join(pf, appUpdatePortableAnchor)
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	payload := appUpdateSetupFixturePE(t, 84)
	// Intentionally list the next release but not the previous tag; the
	// production stage must make only the exact *incoming* tag request.
	const version = "0.7.44"
	official := appTestGitHubPortableRelease(trust, version, payload)
	exact := "https://api.github.com/repos/" + trust.repo + "/releases/tags/v" + version
	m, err := appGitHubPortableManifest(trust, official, version)
	if err != nil {
		t.Fatal(err)
	}
	forged := m
	forged.SHA256 = strings.Repeat("a", 64)
	var requests []string
	c := appTestGitHubPortableHTTP(t, map[string][]byte{exact: appTestGitHubPortableJSON(t, official)}, &requests)
	holds, writes := 0, 0
	hold := func(path string) (func(), error) {
		if path != base {
			t.Fatalf("unexpected stage parent: %s", path)
		}
		holds++
		return func() {}, nil
	}
	write := func(f *os.File, _ appReleaseManifest) error {
		writes++
		_, err := f.Write(payload)
		return err
	}
	r := appRelease{appReleaseManifest: forged, tag: "v" + version, manifest: appTestGitHubPortableJSON(t, forged)}
	if stage, err := preparePortableFromVersion(context.Background(), c, base, trust, r, write, testPortableUpdateStorage, hold, "0.7.42"); err == nil || stage != "" || holds != 0 || writes != 0 {
		t.Fatal("forged incoming manifest reached protected storage")
	}
	if len(requests) != 1 || requests[0] != exact {
		t.Fatalf("did not authenticate exact incoming tag: %v", requests)
	}
	if _, err := os.Stat(appUpdatePortableBase(base)); !os.IsNotExist(err) {
		t.Fatalf("forged metadata created a cache: %v", err)
	}
	r = appRelease{appReleaseManifest: m, tag: "v" + version, manifest: appTestGitHubPortableJSON(t, m)}
	stage, err := preparePortableFromVersion(context.Background(), c, base, trust, r, write, testPortableUpdateStorage, hold, "0.7.42")
	if err != nil || stage == "" || holds != 1 || writes != 1 {
		t.Fatalf("official stage not created: %v %d %d", err, holds, writes)
	}
	// Literal paths here document the receiver contract of the already deployed
	// 0.7.42 parent, not an expectation derived from the new implementation.
	if filepath.Dir(stage) != filepath.Join(pf, "XProxyPortableDownloads") ||
		appUpdateScheduledCopy(base) != filepath.Join(pf, "XProxy", "startup", "XProxy.exe") {
		t.Fatal("0.7.42 handoff locations changed")
	}
	if len(requests) != 2 || requests[1] != exact {
		t.Fatalf("unexpected extra request to previous version: %v", requests)
	}
}

func TestAppUpdateGitHubPortableStageRejectsPreviewAndReportsRateLimit(t *testing.T) {
	base := filepath.Join(t.TempDir(), appUpdateInstalledDir)
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	payload := appUpdateSetupFixturePE(t, 84)
	requests := 0
	client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 403, Header: http.Header{"X-Ratelimit-Remaining": []string{"0"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	hold := func(string) (func(), error) { t.Fatal("bad metadata reached protected storage"); return nil, nil }
	write := func(*os.File, appReleaseManifest) error { t.Fatal("bad metadata reached download"); return nil }
	for _, version := range []string{"0.7.42-preview.1", "0.7.42"} {
		official := appTestGitHubPortableRelease(trust, version, payload)
		m, err := appGitHubPortableManifest(trust, official, version)
		if err != nil {
			t.Fatal(err)
		}
		r := appRelease{appReleaseManifest: m, tag: "v" + version, manifest: appTestGitHubPortableJSON(t, m)}
		stage, err := preparePortableFromVersion(context.Background(), client, base, trust, r, write, testPortableUpdateStorage, hold, "0.7.38")
		if err == nil || stage != "" {
			t.Fatal("bad release accepted")
		}
		if version == "0.7.42-preview.1" && requests != 0 {
			t.Fatal("stable app requested preview")
		}
		if version == "0.7.42" && (!errors.Is(err, errAppUpdateRateLimited) || requests != 1) {
			t.Fatalf("rate-limit lost: %v requests=%d", err, requests)
		}
	}
}

func TestPortableReleaseRejectsInstallerActionsAndManagedEXE(t *testing.T) {
	if !appReleaseIsGitHubPortable(appVersion) {
		t.Skip("portable distribution only")
	}
	if appSetupDispatch(nil) || appSetupDispatch([]string{"--startup"}) ||
		appSetupRecoverRemovalLaunch(filepath.Join("X:", "Example", "App", "XProxy.exe")) {
		t.Fatal("normal portable launch entered legacy installer")
	}
	for _, flag := range []string{appSetupRemoveFlag, appSetupChooseRemovalFlag, appSetupRemoveWorker} {
		if !appSetupDispatch([]string{flag}) {
			t.Fatalf("portable executable did not stop retired command %q", flag)
		}
	}
	pf := filepath.Join("C:\\", "Program Files")
	custom := filepath.Join("D:\\", "Store", "XProxy", "App")
	lookup := func(s string) func() (string, error) { return func() (string, error) { return s, nil } }
	for _, tc := range []struct {
		path     string
		reserved bool
	}{
		{filepath.Join(pf, "XProxyApp", "XProxy.exe"), true},
		{filepath.Join(pf, "XProxy", "App", "xproxy.EXE"), true},
		{filepath.Join(custom, "XProxy.exe"), true},
		{filepath.Join("D:\\", "my-tools", "App", "XProxy.exe"), false},
		{filepath.Join("C:\\", "Desktop", "XProxy.exe"), false},
		{filepath.Join("C:\\", "Desktop", "XProxy-0.7.44-x64.exe"), false},
	} {
		if got := appUpdateIsManagedTarget(tc.path, lookup(pf), lookup(custom)); got != tc.reserved {
			t.Errorf("reserved(%q) = %v, want %v", tc.path, got, tc.reserved)
		}
	}
	fail := func() (string, error) { return "", errors.New("registry unavailable") }
	if !appUpdateIsManagedTarget(filepath.Join(custom, "XProxy.exe"), lookup(pf), fail) {
		t.Fatal("ambiguous legacy install location accepted")
	}
	noLookup := func() (string, error) { t.Fatal("ordinary portable filename queried installer state"); return "", nil }
	if appUpdateIsManagedTarget(filepath.Join(custom, "MyProxy.exe"), noLookup, noLookup) {
		t.Fatal("unrelated name treated as owned by Setup")
	}
}
