//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAppUpdateInstalledStageExtractsOnlyVerifiedSetupPayload(t *testing.T) {
	payload := appUpdateSetupFixturePE(t, 51)
	trust, r, setup, _ := appUpdateSetupFixture(t, payload)
	for _, mode := range []string{"success", "tampered setup", "cancel before extraction", "short setup"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			staged := filepath.Join(dir, appUpdateStagedName)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var last int64
			verificationCalls := 0
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != appDownloadURL(trust, r.tag, appUpdateSetupAssetName(r.Version)) {
					t.Fatal("attempt to download raw or a different setup asset")
				}
				body := bytes.Clone(setup)
				if mode == "tampered setup" {
					body[0] ^= 1
				} else if mode == "short setup" {
					body = body[:len(body)-1]
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Header: make(http.Header)}, nil
			})}
			err := stageAppUpdateFromSetup(ctx, client, staged, trust, r, func(n int64) { last = n }, func() {
				verificationCalls++
				if mode == "cancel before extraction" {
					cancel()
				}
			})
			if _, e := os.Lstat(filepath.Join(dir, appUpdateSetupPartial)); !os.IsNotExist(e) {
				t.Fatal("outer executable escaped its protected temporary file", e)
			}
			if mode != "success" {
				if _, e := os.Stat(staged); err == nil || !os.IsNotExist(e) {
					t.Fatal("unapproved Setup produced a staged payload", err, e)
				}
				return
			}
			got, readErr := os.ReadFile(staged)
			if err != nil || readErr != nil || !bytes.Equal(got, payload) || last != int64(len(setup)) || verificationCalls != 1 {
				t.Fatal("staged image or progress does not match the verified Setup", err, readErr)
			}
		})
	}
	if err := receiveAppUpdatePayload(context.Background(), nil, trust, r, nil, nil); !errors.Is(err, errAppUpdateSetupRequired) {
		t.Fatal("Setup-only release entered the historical portable download path", err)
	}
}

func TestAppUpdateAtomicReplacementAndRollback(t *testing.T) {
	dir := t.TempDir()
	dest, next, prior := filepath.Join(dir, "XProxy.exe"), filepath.Join(dir, "next.exe"), filepath.Join(dir, "XProxy.previous.exe")
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p, s string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil || string(b) != s {
			t.Fatalf("expected %q in %s, got %q: %v", s, p, b, err)
		}
	}
	write(next, "first")
	if err := appUpdateReplace(dest, next, prior, false); err != nil {
		t.Fatal(err)
	}
	read(dest, "first")
	write(next, "second")
	if err := appUpdateReplace(dest, next, prior, false); err == nil {
		t.Fatal("first install overwrote a file")
	}
	read(dest, "first")
	if err := appUpdateReplace(dest, next, prior, true); err != nil {
		t.Fatal(err)
	}
	read(dest, "second")
	read(prior, "first")
	write(next, "third")
	if err := appUpdateReplace(dest, next, prior, true); err != nil {
		t.Fatal(err)
	}
	read(dest, "third")
	read(prior, "second")
	if err := appUpdateMove(prior, dest, true); err != nil {
		t.Fatal(err)
	}
	read(dest, "second")
}

func TestAppUpdateNoReparsePathAndInstallerRequiresProtectedFolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(path, []byte("not an updater"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appUpdatePathCheck(path, true); err == nil {
		t.Fatal("ordinary file accepted as protected directory")
	}
	dir := filepath.Dir(path)
	if err := appUpdateProtectedDir(dir, false); err == nil {
		t.Fatal("user writable dir accepted")
	}
	if err := appUpdatePathCheck(dir, false); err == nil {
		t.Fatal("directory accepted as executable")
	}
}

func TestAppUpdateRestartPeer(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-2] != appUpdateReadyMode {
		return
	}
	h, err := parseAppUpdateHandle(os.Args[len(os.Args)-1])
	if err != nil {
		t.Fatal(err)
	}
	switch os.Args[len(os.Args)-3] {
	case "ready":
		signalAppUpdateReady(h)
	case "failed":
	case "slow":
		time.Sleep(900 * time.Millisecond)
	default:
		t.Fatal("unknown test peer")
	}
}

func TestAppUpdateNativeRestartWaitAndFailureModes(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "fake.exe")
	for _, tt := range []struct {
		name          string
		delay         time.Duration
		ready, exited bool
	}{
		{"ready", 5 * time.Second, true, false},
		{"failed", 5 * time.Second, false, true},
		{"slow", 260 * time.Millisecond, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			create := func(_ string, args ...string) *exec.Cmd {
				return exec.Command(exe, append([]string{"-test.run=^TestAppUpdateRestartPeer$", "--", tt.name}, args...)...)
			}
			ready, exited, err := appUpdateRestartWithCmd(dest, tt.delay, create)
			if ready != tt.ready || exited != tt.exited || (err == nil) != tt.ready {
				t.Fatalf("got ready=%v exited=%v err=%v", ready, exited, err)
			}
		})
	}
}

func TestAppUpdateScheduledCopyUsesKnownParent(t *testing.T) {
	pf := filepath.Join(t.TempDir(), "Program Files")
	base := filepath.Join(pf, appUpdateInstalledDir)
	want := filepath.Join(pf, "XProxy", "startup", "XProxy.exe")
	if got := appUpdateScheduledCopy(base); got != want {
		t.Fatalf("unexpected scheduled source %q, wanted %q", got, want)
	}
}

func TestAppUpdateOriginalProcessHandle(t *testing.T) {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	h, err := inheritedAppUpdateHandle(self, appUpdateSynchronize|0x1000)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(h)
	pid, _, _ := kernel.NewProc("GetProcessId").Call(uintptr(h))
	if pid != uintptr(os.Getpid()) {
		t.Fatalf("inheritable updater handle refers to %d, want %d", pid, os.Getpid())
	}
}

func TestAppUpdateRestoreOnlyAfterExitAndCleanOldStages(t *testing.T) {
	dir := t.TempDir()
	dest, prior := filepath.Join(dir, appUpdateInstalledName), filepath.Join(dir, appUpdatePreviousName)
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p, s string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil || string(b) != s {
			t.Fatalf("expected %q in %s, got %q: %v", s, p, b, err)
		}
	}
	write(dest, "new")
	write(prior, "old")
	wrapped := errors.New("mock readiness failure")
	called := false
	restart := func(path string) error {
		called = true
		if path != dest {
			t.Fatal("wrong fallback path")
		}
		return nil
	}
	if err := finishAppUpdateRestart(dest, prior, true, false, false, wrapped, restart); !errors.Is(err, wrapped) || called {
		t.Fatal("alive process must not be changed")
	}
	read(dest, "new")
	read(prior, "old")
	if err := finishAppUpdateRestart(dest, prior, true, false, true, wrapped, restart); !errors.Is(err, wrapped) || !called {
		t.Fatal("dead process must restore and restart previous version")
	}
	read(dest, "old")
	defer os.Remove(dest)
	stage := filepath.Join(dir, "stage-"+strings.Repeat("a", 32))
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(stage, appUpdateStagedName), "fake")
	write(filepath.Join(stage, appUpdateManifestAsset), "fake manifest")
	write(filepath.Join(stage, appUpdateSignatureAsset), "fake signature")
	unrelated := filepath.Join(stage, "private.txt")
	write(unrelated, "leave me alone")
	ago := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stage, ago, ago); err != nil {
		t.Fatal(err)
	}
	appUpdateCleanStages(dir)
	read(unrelated, "leave me alone")
	if _, err := os.Stat(filepath.Join(stage, appUpdateStagedName)); !os.IsNotExist(err) {
		t.Fatal("stale owned payload not removed")
	}
}

// These tests exercise the real x64/SHA verification and Windows replacement
// functions but never run a shipping EXE, resolve Program Files, start a
// service, or load the real owner's settings.
func TestAppUpdateNonAdjacentPreservesLocalState(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, _, raw, sig := appUpdateTestSigned(t, data)
	m, err := verifyAppRelease(tr, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	testAppUpdateNonAdjacentReplacement(t, []byte("XProxy preview.14 fixture"), data, m)
}

func TestAppUpdateNonAdjacentPublicArtifacts(t *testing.T) {
	oldDir, newDir := os.Getenv("XPROXY_TEST_UPGRADE_FROM_DIR"), os.Getenv("XPROXY_TEST_UPGRADE_TO_DIR")
	oldVersion, newVersion := os.Getenv("XPROXY_TEST_UPGRADE_FROM_VERSION"), os.Getenv("XPROXY_TEST_UPGRADE_TO_VERSION")
	if oldDir == "" && newDir == "" && oldVersion == "" && newVersion == "" {
		oldDir, newDir = os.Getenv("XPROXY_TEST_UPGRADE_FROM14"), os.Getenv("XPROXY_TEST_UPGRADE_TO16")
		if oldDir == "" && newDir == "" {
			t.Skip("set signed artifact directories and expected versions using XPROXY_TEST_UPGRADE_FROM_DIR/TO_DIR and XPROXY_TEST_UPGRADE_FROM_VERSION/TO_VERSION")
		}
		oldVersion, newVersion = "0.7.2-preview.14", "0.7.2-preview.16"
	}
	if oldDir == "" || newDir == "" || !appIsNewer(newVersion, oldVersion) {
		t.Fatal("both signed artifact directories and an increasing pair of expected versions are required")
	}
	key, err := hex.DecodeString("3819f52d9a46188144c70db20ed439cfaa4abafb678c6fcd56685ae8d50d2a91")
	if err != nil {
		t.Fatal(err)
	}
	tr := appUpdateTrust{"dany132/XProxy", key}
	readRelease := func(dir, version string) (appReleaseManifest, []byte) {
		t.Helper()
		read := func(name string) []byte {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		m, err := verifyAppRelease(tr, read(appUpdateManifestAsset), read(appUpdateSignatureAsset))
		if err != nil || m.Version != version {
			t.Fatalf("release manifest for %s did not verify: %v", version, err)
		}
		f, err := os.Open(filepath.Join(dir, m.Asset))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := validateAppUpdateFile(f, m); err != nil {
			t.Fatal(err)
		}
		return m, read(m.Asset)
	}
	before, priorEXE := readRelease(oldDir, oldVersion)
	after, newEXE := readRelease(newDir, newVersion)
	if before.SHA256 == after.SHA256 {
		t.Fatal("expected two distinct signed versions")
	}
	testAppUpdateNonAdjacentReplacement(t, priorEXE, newEXE, after)
}

func testAppUpdateNonAdjacentReplacement(t *testing.T, previous, payload []byte, m appReleaseManifest) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "profile"))
	old := t.TempDir()
	app := filepath.Join(old, "sample.exe")
	src := Subscription{ID: "demo-feed", Name: "Demo", URL: "https://feed.example.invalid/fixture", UpdatedAt: time.Unix(1_700_000_000, 0).UTC()}
	p, err := parseProfile("vless://11111111-2222-4333-8444-555555555555@proxy.example.invalid:443?type=tcp&security=tls#Demo")
	if err != nil {
		t.Fatal(err)
	}
	p.SubscriptionID = src.ID
	backup, err := parseProfile("socks5://backup.example.invalid:1080#Backup")
	if err != nil {
		t.Fatal(err)
	}
	want := State{
		Profiles: []Profile{p, backup}, SelectedProfileID: p.ID, Rules: []Rule{{Path: app, ProfileID: p.ID}},
		Subscriptions: []Subscription{src}, DNS: DNSSettings{Enabled: true, DoHURL: "https://dns.example.invalid/dns-query"},
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"youtube"}, Domains: []string{"demo.example.invalid"}, IPGroups: []string{"private"}, Port: defaultSitePort},
	}
	if err := saveState(want); err != nil {
		t.Fatal(err)
	}
	pref := []byte("{\"StartInTray\":false,\"AutoConnect\":true}\n")
	if err := atomicWrite(preferencesPath(), pref); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	statePath := filepath.Join(localDir(), "profiles.dpapi")
	encrypted := read(statePath)
	if bytes.Contains(encrypted, []byte(src.URL)) {
		t.Fatal("fixture subscription URL unexpectedly stored in clear text")
	}
	checkState := func() {
		t.Helper()
		if !bytes.Equal(read(statePath), encrypted) || !bytes.Equal(read(preferencesPath()), pref) {
			t.Fatal("update or rollback changed saved state/preferences")
		}
		have, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		// JSON preserves the normalized shape without comparing Go's numeric
		// representations in dynamic outbound fields.
		want.DNS = DNSSettings{}
		if globalServer(have) != p.ID || !bytes.Equal(jsonBytes(have), jsonBytes(want)) {
			t.Fatal("servers, subscription, rules, DNS or selection did not round-trip")
		}
	}
	install := filepath.Join(root, "test-install")
	if err := os.Mkdir(install, 0700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(install, appUpdateInstalledName)
	prior := filepath.Join(install, appUpdatePreviousName)
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(dest, previous)
	stage := filepath.Join(root, "test-stage")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	staged, next := filepath.Join(stage, appUpdateStagedName), filepath.Join(stage, "next.exe")
	bad := bytes.Clone(payload)
	bad[len(bad)-1] ^= 1
	write(staged, bad)
	if err := makeAppUpdateReplacement(staged, next, m); err == nil {
		t.Fatal("invalid download reached executable replacement")
	}
	if !bytes.Equal(read(dest), previous) {
		t.Fatal("invalid download changed installed executable")
	}
	checkState()
	write(staged, payload)
	if err := makeAppUpdateReplacement(staged, next, m); err != nil {
		t.Fatal(err)
	}
	if err := appUpdateReplace(dest, next, prior, true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(dest), payload) || !bytes.Equal(read(prior), previous) {
		t.Fatal("successful Windows replacement did not preserve the old executable as backup")
	}
	checkState()
	// Use a native inherited readiness handle, but run the test binary peer,
	// not either of the shipping releases from the isolated fixture.
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ready", "failed"} {
		launch := func(_ string, args ...string) *exec.Cmd {
			return exec.Command(testExe, append([]string{"-test.run=^TestAppUpdateNonAdjacentPeer$", "--", mode}, args...)...)
		}
		ready, exited, cause := appUpdateRestartWithCmd(dest, 5*time.Second, launch)
		wantReady := mode == "ready"
		if ready != wantReady || (cause == nil) != wantReady || (!wantReady && !exited) {
			t.Fatalf("readiness for %s: %t %t %v", mode, ready, exited, cause)
		}
		restored := false
		err := finishAppUpdateRestart(dest, prior, true, ready, exited, cause, func(path string) error {
			restored = true
			if path != dest || !bytes.Equal(read(path), previous) {
				t.Fatal("rollback did not restore the direct predecessor")
			}
			return nil
		})
		if (err == nil) != wantReady || restored == wantReady {
			t.Fatalf("rollback behavior for %s: %t %v", mode, restored, err)
		}
		checkState()
	}
}

func TestAppUpdateNonAdjacentPeer(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-2] != appUpdateReadyMode {
		return
	}
	if os.Args[len(os.Args)-3] != "ready" {
		return
	}
	h, err := parseAppUpdateHandle(os.Args[len(os.Args)-1])
	if err != nil {
		t.Fatal(err)
	}
	s, err := loadState()
	if err != nil || len(s.Profiles) != 2 || len(s.Subscriptions) != 1 || len(s.Rules) != 1 ||
		globalServer(s) == "" || !s.Sites.Enabled || s.DNS.Enabled {
		t.Fatal("new process could not read configured fixtures")
	}
	if err := readPreferences(); err != nil || prefs.StartInTray || !prefs.AutoConnect {
		t.Fatal("new process could not read local preferences")
	}
	signalAppUpdateReady(h)
}

func TestAppUpdateStartupPortableRestorePrecedesLegacyForward(t *testing.T) {
	base := filepath.Join(t.TempDir(), "XProxyApp")
	for _, tc := range []struct {
		name      string
		scheduled bool
		receipt   bool
		legacy    bool
	}{
		{"ordinary-manual-launch", false, false, false},
		{"verified-portable-receipt", true, true, false},
		{"rejected-portable-receipt", true, true, false},
		{"no-receipt-legacy-forward", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := filepath.Join(base, appUpdateInstalledName)
			if tc.scheduled {
				source = appUpdateScheduledCopy(base)
			}
			checks, launches := 0, 0
			forwarded := forwardAppUpdateStartupWith(base, source, func() bool {
				checks++
				return tc.receipt
			}, func() bool {
				launches++
				if checks != 1 {
					t.Fatal("legacy launch before receipt check")
				}
				return true
			})
			if (checks == 1) != tc.scheduled || (launches == 1) != tc.legacy || forwarded != tc.legacy {
				t.Fatalf("checks=%d legacy=%d forwarded=%v", checks, launches, forwarded)
			}
		})
	}
}

func TestAppUpdateNewScheduledPathNeverForwardsLegacyWithoutReceipt(t *testing.T) {
	base := filepath.Join(t.TempDir(), "XProxyApp")
	source := protectedStartupCopy(base)
	for _, receipt := range []bool{false, true} {
		checks := 0
		if forwardAppUpdateStartupWith(base, source, func() bool {
			checks++
			return receipt
		}, func() bool {
			t.Fatal("new scheduled copy reached legacy installed executable")
			return true
		}) || checks != 1 {
			t.Fatal("new scheduled copy failed to check its portable receipt")
		}
	}
}

func TestAppUpdateLegacyStartupRequiresIdenticalProtectedSignedBytes(t *testing.T) {
	for _, name := range []string{"confirmed", "stale-same-length", "missing-proof", "wrong-version", "untrusted-source", "untrusted-target", "hard-linked-target"} {
		t.Run(name, func(t *testing.T) {
			source := appLegacyStartupTestPath(t)
			base := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(source))), appUpdateInstalledDir)
			target := filepath.Join(base, appUpdateInstalledName)
			if err := os.Mkdir(base, 0700); err != nil {
				t.Fatal(err)
			}
			body := bytes.Repeat([]byte{7}, 2048)
			trust, _, m, raw, sig := appUpdateTestSigned(t, body)
			if err := os.WriteFile(source, body, 0600); err != nil {
				t.Fatal(err)
			}
			if name == "stale-same-length" {
				body[0] ^= 1
			}
			if err := os.WriteFile(target, body, 0600); err != nil {
				t.Fatal(err)
			}
			version := m.Version
			proofs := []appSetupProof{{raw, sig}}
			openSource, openTarget := appLegacyStartupTestOpen, appLegacyStartupTestOpen
			switch name {
			case "missing-proof":
				proofs = nil
			case "wrong-version":
				version = "9.9.9"
			case "untrusted-source":
				openSource = func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					return appLegacyCleanupOpenStartupCopyWith(path, deleting, func(_ syscall.Handle) bool { return false })
				}
			case "untrusted-target":
				openTarget = func(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
					return appLegacyCleanupOpenStartupCopyWith(path, deleting, func(_ syscall.Handle) bool { return false })
				}
			case "hard-linked-target":
				if err := os.Link(target, target+".sentinel"); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			forwarded := forwardVerifiedLegacyStartup(base, version, trust, proofs, openSource, openTarget, func(path string) bool {
				calls++
				if path != target {
					t.Fatalf("arbitrary launch path: %q", path)
				}
				// Neither verified object may be swapped before the native
				// process creation callback uses the canonical path.
				if os.Rename(source, source+".swapped") == nil || os.Rename(target, target+".swapped") == nil {
					t.Fatal("startup source/target not held against rename during forwarding")
				}
				// Do not actually launch any process in the fixture.
				return true
			})
			want := name == "confirmed"
			if forwarded != want || (calls == 1) != want {
				t.Fatalf("forward=%v calls=%d want=%v", forwarded, calls, want)
			}
		})
	}
}
