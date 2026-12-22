//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func appUpdateResumeFixture(rules, sites bool) (State, *browserProxyState, *appUpdateFilterBaseline) {
	s := State{Profiles: []Profile{{ID: "first", Name: "Test", Host: "example.invalid", Port: 443, Outbound: obj{"protocol": "vless"}}, {ID: "other"}}, SelectedProfileID: "first"}
	var browser *browserProxyState
	var filter *appUpdateFilterBaseline
	if rules {
		s.Rules = []Rule{{Path: "C:\\Example\\Demo.exe", ProfileID: "first"}}
		f := appUpdateFilterDigest("C:\\Filter\\app-config.json", true, []byte("prior test configuration"))
		filter = &f
	}
	if sites {
		s.Sites = SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"example.org"}}
		browser = &browserProxyState{Flags: browserProxyDirect | browserProxyDetect}
	}
	return s, browser, filter
}

func TestAppUpdateResumeBindsVersionRouteAndWindowsBaseline(t *testing.T) {
	for _, tt := range []struct {
		name         string
		rules, sites bool
	}{
		{"EXE", true, false}, {"sites", false, true}, {"mixed", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, before, filter := appUpdateResumeFixture(tt.rules, tt.sites)
			d, err := appUpdateRouteDigest("0.7.2-preview.42", s, before, filter)
			if err != nil {
				t.Fatal(err)
			}
			check := func(want bool, digest appUpdateResume, v string, s State, b *browserProxyState, f *appUpdateFilterBaseline) {
				t.Helper()
				if got := appUpdateReadyToResume(s, digest, v, b, f); got != want {
					t.Fatalf("resume eligibility = %v, want %v", got, want)
				}
			}
			check(true, d, "0.7.2-preview.42", s, before, filter)
			check(false, appUpdateResume{}, "0.7.2-preview.42", s, before, filter)
			check(false, d, "0.7.2-preview.43", s, before, filter)
			stale := s
			stale.SelectedProfileID = "other"
			check(false, d, "0.7.2-preview.42", stale, before, filter)
			stale = s
			stale.Profiles = append([]Profile(nil), s.Profiles...)
			stale.Profiles[0].Port++
			check(false, d, "0.7.2-preview.42", stale, before, filter)
			if before != nil {
				b := *before
				b.Flags = browserProxyDirect
				check(false, d, "0.7.2-preview.42", s, &b, filter)
				check(false, d, "0.7.2-preview.42", s, nil, filter)
			}
			if filter != nil {
				f := appUpdateFilterDigest(filter.Path, true, []byte("changed"))
				check(false, d, "0.7.2-preview.42", s, before, &f)
				check(false, d, "0.7.2-preview.42", s, before, nil)
			}
		})
	}
}

func TestAppUpdateResumeRejectsManuallyChangedSession(t *testing.T) {
	old := appUpdateOrigin{run: &coreRun{}, config: appUpdateResume{8}, resume: appUpdateResume{4}}
	if !appUpdateSameOrigin(old, old) {
		t.Fatal("identical session was rejected")
	}
	for _, changed := range []appUpdateOrigin{
		{config: old.config}, {run: &coreRun{}, config: old.config, resume: old.resume},
		{run: old.run, config: appUpdateResume{2}, resume: old.resume},
		{run: old.run, config: old.config, resume: appUpdateResume{2}},
	} {
		if appUpdateSameOrigin(old, changed) {
			t.Fatal("different or disconnected session accepted")
		}
	}
}

func TestAppUpdateResumePipeIsBoundedAndOneShot(t *testing.T) {
	d := appUpdateResume{7, 29, 53}
	h, err := appUpdateResumePipe(d)
	if err != nil {
		t.Fatal(err)
	}
	raw := strconv.FormatUint(uint64(h), 10)
	if got := consumeAppUpdateResume(raw, 0); got != d {
		t.Fatalf("resume record not transferred: %x", got)
	}
	if got := consumeAppUpdateResume(raw, 0); got != (appUpdateResume{}) {
		t.Fatal("resume handle reused")
	}
	var r, w syscall.Handle
	if err := syscall.CreatePipe(&r, &w, nil, 4096); err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(w) // A supplied empty pipe with open writer must not block.
	raw = strconv.FormatUint(uint64(r), 10)
	if got := consumeAppUpdateResume(raw, 0); got != (appUpdateResume{}) {
		t.Fatal("empty pipe accepted")
	}
}

func TestAppUpdateRestartPeerWithResume(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-3] != appUpdateReadyMode {
		return
	}
	h, err := parseAppUpdateHandle(os.Args[len(os.Args)-2])
	if err != nil {
		t.Fatal(err)
	}
	got := consumeAppUpdateResume(os.Args[len(os.Args)-1], h)
	if got != (appUpdateResume{7, 29, 53}) {
		t.Fatal("new process did not inherit expected resume request")
	}
	if consumeAppUpdateResume(os.Args[len(os.Args)-1], h) != (appUpdateResume{}) {
		t.Fatal("new process reused one-shot resume")
	}
	signalAppUpdateReady(h)
}

func TestAppUpdateNativeRestartTransfersResume(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	factory := func(_ string, args ...string) *exec.Cmd {
		if len(args) != 3 {
			t.Fatal("incorrect native restart arguments")
		}
		// The arguments are only the readiness and resume pipe handles.
		if _, err := strconv.ParseUint(args[2], 10, 64); err != nil {
			t.Fatal("resume request exposed in command arguments")
		}
		return exec.Command(exe, append([]string{"-test.run=^TestAppUpdateRestartPeerWithResume$", "--"}, args...)...)
	}
	ready, exited, err := appUpdateRestartWithResumeCmd(filepath.Join(t.TempDir(), "fake.exe"), 4*time.Second, factory, appUpdateResume{7, 29, 53})
	if !ready || exited || err != nil {
		t.Fatalf("resume restart ready=%v exited=%v error=%v", ready, exited, err)
	}
}

func TestAppUpdateVerifiedPackageMayStopOnlyOriginalSession(t *testing.T) {
	active := appUpdateOrigin{run: &coreRun{}, config: appUpdateResume{1}, resume: appUpdateResume{2}}
	inactive := appUpdateOrigin{config: appUpdateResume{1}}
	current, ok := parseAppReleaseVersion(appVersion)
	if !ok {
		t.Fatalf("invalid appVersion in test build: %s", appVersion)
	}
	nextStable := fmt.Sprintf("%d.%d.%d", current[0], current[1], current[2]+1)
	ready := appUpdateResult{stage: "test-stage", mode: appUpdateReplaceMode, release: &appRelease{appReleaseManifest: appReleaseManifest{Version: nextStable}}}
	failed := ready
	failed.err = errors.New("validation failed")
	noStage := ready
	noStage.stage = ""
	sameVersion := ready
	sameVersion.release = &appRelease{appReleaseManifest: appReleaseManifest{Version: appVersion}}
	for _, c := range []struct {
		name         string
		result       appUpdateResult
		old, current appUpdateOrigin
		stateErr     error
		exiting      bool
		want         appUpdateNextStep
	}{
		{"active ready", ready, active, active, nil, false, appUpdateStopThenInstall},
		{"disconnected ready", ready, inactive, inactive, nil, false, appUpdateInstallDisconnected},
		{"bad signature or payload", failed, active, active, nil, false, appUpdateAbort},
		{"no stage", noStage, active, active, nil, false, appUpdateAbort},
		{"not newer", sameVersion, active, active, nil, false, appUpdateAbort},
		{"manual disconnect", ready, active, inactive, nil, false, appUpdateAbort},
		{"user exit", ready, active, active, nil, true, appUpdateAbort},
		{"external recovery", ready, active, active, errors.New("pending recovery"), false, appUpdateAbort},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := chooseAppUpdateNextStep(c.result, c.old, c.current, c.stateErr, c.exiting); got != c.want {
				t.Fatalf("next update step = %v, want %v", got, c.want)
			}
		})
	}
}

func TestBrowserProxyAppUpdateDoesNotReplaceChangedBaseline(t *testing.T) {
	before := browserProxyState{Flags: browserProxyDirect | browserProxyDetect}
	changed := before
	changed.BypassHash = headerMask("new-exceptions")
	fake := &fakeBrowserProxy{state: changed}
	store := &fakeBrowserJournal{}
	txn := browserProxyTxn{fake, store}
	if err := txn.startExpected(19382, &before); err == nil || fake.writes != 0 || store.saved != nil {
		t.Fatal("auto resume overwrote a changed Windows proxy baseline")
	}
	if err := txn.startExpected(19382, &changed); err != nil || fake.writes != 1 || store.saved == nil {
		t.Fatal("unchanged baseline should allow a fresh browser lease")
	}
}

func TestAppUpdateFilterBaselineDistinguishesAbsentFromEmptyAndChangedPath(t *testing.T) {
	a := appUpdateFilterDigest("C:\\Program Files\\ProxiFyre\\app-config.json", false, nil)
	b := appUpdateFilterDigest("c:\\program files\\proxifyre\\APP-CONFIG.JSON", false, nil)
	c := appUpdateFilterDigest(a.Path, true, nil)
	d := appUpdateFilterDigest("C:\\Other\\app-config.json", false, nil)
	if a != b || a == c || a == d || c == d {
		t.Fatal("filter baseline failed to bind path, existence, and content")
	}
}

func TestAppUpdateCancelMenuWaitsForWorkerAndCleansLateStage(t *testing.T) {
	oldCancel, oldRequested, oldVerifying := appUpdateDownloadCancel, appUpdateDownloadCancelRequested, appUpdateDownloadVerifying
	oldBytes, oldTotal, oldOrigin := appUpdateDownloadBytes, appUpdateDownloadTotal, appUpdateDownloadOrigin
	oldExit := exitRequested
	defer func() {
		appUpdateDownloadCancel, appUpdateDownloadCancelRequested, appUpdateDownloadVerifying = oldCancel, oldRequested, oldVerifying
		appUpdateDownloadBytes, appUpdateDownloadTotal, appUpdateDownloadOrigin = oldBytes, oldTotal, oldOrigin
		exitRequested = oldExit
	}()
	calls := 0
	appUpdateDownloadCancel = func() { calls++ }
	appUpdateDownloadCancelRequested, appUpdateDownloadVerifying, exitRequested = false, false, false
	appUpdateDownloadBytes, appUpdateDownloadTotal = 25, 100
	if item := appUpdateMenuItem(); item.flags&3 != 0 || item.label != "Отменить загрузку XProxy (25%)" {
		t.Fatalf("cancel menu must remain enabled during transfer: %+v", item)
	}
	handleAppUpdateMenu()
	handleAppUpdateMenu()
	if calls != 1 || appUpdateDownloadCancel == nil || !appUpdateDownloadCancelRequested || appUpdateMenuItem().flags&3 == 0 {
		t.Fatalf("cancellation did not keep the worker pending: calls=%d", calls)
	}
	stage := filepath.Join(t.TempDir(), "isolated-stage")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, appUpdateStagedName), []byte("fixture, not an EXE"), 0600); err != nil {
		t.Fatal(err)
	}
	// The click came before the UI consumed an already queued success.
	applyDownloadedAppUpdate(0, appUpdateResult{stage: stage, mode: appUpdateReplaceMode})
	if _, err := os.Stat(stage); !os.IsNotExist(err) || appUpdateDownloadCancel != nil || appUpdateDownloadCancelRequested {
		t.Fatalf("late stage or pending state remained after cancellation: %v", err)
	}
}
