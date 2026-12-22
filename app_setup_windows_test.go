//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Native shell-link entry in a temp dir: no real Start menu, registry,
// Program Files, services or profiles are read or changed.
func TestAppSetupNativeShellLink(temp *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		temp.Fatal(err)
	}
	exe = finalBootstrapFixturePath(temp, exe)
	link := filepath.Join(finalBootstrapFixturePath(temp, temp.TempDir()), "XProxy.lnk")
	if proof, err := appSetupLinkProof(link); err != nil || proof != "" {
		temp.Fatalf("missing shortcut: %q, %v", proof, err)
	}
	if ok, err := appSetupShellLink(link, exe, true); !ok || err != nil {
		temp.Fatalf("create: %t, %v", ok, err)
	}
	proof, err := appSetupLinkProof(link)
	if err != nil || proof == "" {
		temp.Fatalf("proof: %q, %v", proof, err)
	}
	if ok, err := appSetupShellLink(link, exe, false); !ok || err != nil {
		temp.Fatalf("verify: %t, %v", ok, err)
	}
	if ok, _ := appSetupShellLink(link, filepath.Join(filepath.Dir(exe), "other.exe"), false); ok {
		temp.Fatal("foreign target accepted")
	}
	copyPath := filepath.Join(filepath.Dir(link), "foreign.lnk")
	b, err := os.ReadFile(link)
	if err != nil {
		temp.Fatal(err)
	}
	if err := os.WriteFile(copyPath, b, 0600); err != nil {
		temp.Fatal(err)
	}
	if other, err := appSetupLinkProof(copyPath); err != nil || other == proof {
		temp.Fatalf("different file reused ownership: %q, %v", other, err)
	}
}

func TestAppSetupUninstallRegistrationCommand(t *testing.T) {
	const base = `C:\Program Files\XProxyApp`
	command := appSetupUninstallString(base)
	if !strings.HasPrefix(command, `"C:\Program Files\XProxyApp\XProxy.exe" --xproxy-uninstall`) {
		t.Fatal(command)
	}
	if appSetupRemovePattern.MatchString("setup-remove-..") {
		t.Fatal("untrusted path accepted")
	}
	if !appSetupRemovePattern.MatchString("setup-remove-" + strings.Repeat("a", 32)) {
		t.Fatal("valid staging path rejected")
	}
}

func TestAppSetupIntentStore(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if s, err := appSetupReadIntent(base); s != nil || err != nil {
		t.Fatalf("missing journal: %+v %v", s, err)
	}
	want := appSetupIntent{Format: 1, Version: "0.7.21", Digest: strings.Repeat("e", 64), HadRegistration: true, LinkProof: "proof fixture"}
	if err := appSetupWriteIntent(base, &want); err != nil {
		t.Fatal(err)
	}
	if state, err := appSetupReadIntent(base); err != nil || state == nil || *state != want {
		t.Fatalf("unexpected journal: %+v %v", state, err)
	}
	if err := os.WriteFile(filepath.Join(base, appSetupIntentFile), []byte(`{"format":1,"version":"0.7.21","sha256":"../unknown-path"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := appSetupReadIntent(base); err == nil {
		t.Fatal("corrupt journal accepted")
	}
	if err := appSetupClearIntent(base); err != nil {
		t.Fatal(err)
	}
	if s, err := appSetupReadIntent(base); s != nil || err != nil {
		t.Fatalf("journal not gone: %+v %v", s, err)
	}
}

func TestAppSetupRemovalIntentStore(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if _, ok, err := appSetupReadRemovalIntent(base); ok || err != nil {
		t.Fatalf("missing journal: %t %v", ok, err)
	}
	want := appSetupProof{[]byte("manifest fixture"), []byte("signature fixture")}
	if err := appSetupWriteRemovalIntent(base, want); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := appSetupReadRemovalIntent(base); !ok || err != nil || string(p.manifest) != string(want.manifest) || string(p.signature) != string(want.signature) {
		t.Fatalf("unexpected journal: %+v %t %v", p, ok, err)
	}
	if err := appSetupClearRemovalIntent(base); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := appSetupReadRemovalIntent(base); ok || err != nil {
		t.Fatalf("journal still present: %t %v", ok, err)
	}
}

func TestAppSetupRegistrationClassUsesPreparedIntent(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if _, err := appSetupRegistrationClass(base); err == nil {
		t.Fatal("registration creation without authenticated intent allowed")
	}
	state := &appSetupIntent{Format: 1, Version: "0.7.21", Digest: strings.Repeat("a", 64), RegistrationID: strings.Repeat("e", 32)}
	if err := appSetupWriteIntent(base, state); err != nil {
		t.Fatal(err)
	}
	got, err := appSetupRegistrationClass(base)
	if err != nil || !appSetupRegistrationClassMatches(got, got) {
		t.Fatalf("journal-bound class rejected: %q, %v", got, err)
	}
	for _, foreign := range []string{"", appSetupRegistrationClassPrefix, appSetupRegistrationClassPrefix + strings.Repeat("b", 32)} {
		if appSetupRegistrationClassMatches(got, foreign) {
			t.Fatalf("adopted mismatched empty/foreign registration %q", foreign)
		}
	}
}

func TestAppSetupRemovalImageAliasRequiresSameFile(t *testing.T) {
	root := finalBootstrapFixturePath(t, t.TempDir())
	path := filepath.Join(root, "XProxy fixture long.exe")
	other := filepath.Join(root, "foreign duplicate.exe")
	for _, p := range []string{path, other} {
		if err := os.WriteFile(p, []byte("identical fixture bytes"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !appSetupSameRemovalImage("\\\\?\\"+path, path) {
		t.Fatal("verified alias of the same file rejected")
	}
	if appSetupSameRemovalImage(other, path) {
		t.Fatal("different file with the same bytes accepted")
	}
}

const testSetupRemovalRole = "XPROXY_TEST_SETUP_REMOVE_ROLE"
const testSetupRemovalMode = "XPROXY_TEST_SETUP_REMOVE_MODE"
const testSetupRemovalDir = "XPROXY_TEST_SETUP_REMOVE_DIR"

// Run the same queries and two-event channel as Setup, with only private
// test executables and a sentinel under TempDir. Neither peer invokes an
// installer/uninstaller, changes system settings, or queries actual XProxy.
func TestAppSetupNativeRemovalHandoff(t *testing.T) {
	role, mode, dir := os.Getenv(testSetupRemovalRole), os.Getenv(testSetupRemovalMode), os.Getenv(testSetupRemovalDir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe = finalBootstrapFixturePath(t, exe)
	const arg = "-test.run=^TestAppSetupNativeRemovalHandoff$"
	sentinel := filepath.Join(dir, "fixture-only")
	result := filepath.Join(dir, "worker-result")
	writeResult := func(s string) {
		t.Helper()
		if e := os.WriteFile(result, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	switch role {
	case "worker":
		getHandle := func(name string) syscall.Handle {
			t.Helper()
			h, e := parseAppUpdateHandle(os.Getenv(name))
			if e != nil {
				t.Fatal(e)
			}
			return h
		}
		parent := getHandle("XPROXY_TEST_SETUP_PARENT")
		ready := getHandle("XPROXY_TEST_SETUP_READY")
		proceed := getHandle("XPROXY_TEST_SETUP_PROCEED")
		defer syscall.CloseHandle(parent)
		defer syscall.CloseHandle(ready)
		defer syscall.CloseHandle(proceed)
		pid, err := strconv.ParseUint(os.Getenv("XPROXY_TEST_SETUP_PID"), 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		expected := exe
		if mode == "wrong-parent" {
			expected = filepath.Join(dir, "not-the-parent.exe")
		}
		if mode == "wrong-pid" {
			pid++
		}
		// Model scheduling the helper after the old code would have
		// exited. The acknowledged parent must still be alive here.
		time.Sleep(50 * time.Millisecond)
		if e := appSetupProveRemovalParent(parent, pid, expected); e != nil {
			writeResult("refused")
			return
		}
		if e := appSetupAcceptRemovalHandoff(ready, proceed, 1_000); e != nil {
			if mode == "no-commit" && errors.Is(e, errAppSetupRemovalHandoff) {
				writeResult("not-committed")
				return
			}
			t.Fatal(e)
		}
		if wait, e := syscall.WaitForSingleObject(parent, 5_000); e != nil || wait != 0 {
			t.Fatalf("parent did not exit: %v / %d", e, wait)
		}
		if e := os.Remove(sentinel); e != nil {
			t.Fatal(e)
		}
		writeResult("confirmed-after-exit")
		return
	case "parent":
		self, e := syscall.GetCurrentProcess()
		if e != nil {
			t.Fatal(e)
		}
		parent, e := inheritedAppUpdateHandle(self, appUpdateSynchronize|0x1000)
		if e != nil {
			t.Fatal(e)
		}
		defer syscall.CloseHandle(parent)
		ready, send, e := appSetupCreateRemovalEvent(2)
		if e != nil {
			t.Fatal(e)
		}
		defer syscall.CloseHandle(ready)
		defer syscall.CloseHandle(send)
		proceed, receive, e := appSetupCreateRemovalEvent(appUpdateSynchronize)
		if e != nil {
			t.Fatal(e)
		}
		defer syscall.CloseHandle(proceed)
		defer syscall.CloseHandle(receive)
		cmd := exec.Command(exe, arg)
		cmd.Env = append(os.Environ(), testSetupRemovalRole+"=worker",
			"XPROXY_TEST_SETUP_PARENT="+strconv.FormatUint(uint64(parent), 10),
			"XPROXY_TEST_SETUP_READY="+strconv.FormatUint(uint64(send), 10),
			"XPROXY_TEST_SETUP_PROCEED="+strconv.FormatUint(uint64(receive), 10),
			"XPROXY_TEST_SETUP_PID="+strconv.Itoa(os.Getpid()))
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, AdditionalInheritedHandles: []syscall.Handle{parent, send, receive}}
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer cmd.Process.Release()
		switch mode {
		case "no-commit":
			if e := appSetupWaitRemovalEvent(ready, 5_000); e != nil {
				t.Fatal(e)
			}
			// Leave without granting commit even though the child was ready.
		case "wrong-parent", "wrong-pid":
			if e := appSetupConfirmRemovalHandoff(ready, proceed, 1_000); !errors.Is(e, errAppSetupRemovalHandoff) {
				t.Fatalf("wrong process accepted: %v", e)
			}
		default:
			if e := appSetupConfirmRemovalHandoff(ready, proceed, 5_000); e != nil {
				t.Fatal(e)
			}
			if _, e := os.Stat(sentinel); e != nil {
				t.Fatalf("helper acted while original process was still alive: %v", e)
			}
		}
		return
	}
	for _, tc := range []struct{ mode, want string }{
		{"allowed", "confirmed-after-exit"}, {"no-commit", "not-committed"}, {"wrong-parent", "refused"}, {"wrong-pid", "refused"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := finalBootstrapFixturePath(t, t.TempDir())
			sentinel := filepath.Join(dir, "fixture-only")
			if e := os.WriteFile(sentinel, []byte("test data only"), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(exe, arg)
			cmd.Env = append(os.Environ(), testSetupRemovalRole+"=parent", testSetupRemovalMode+"="+tc.mode, testSetupRemovalDir+"="+dir)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
			if output, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("parent: %v: %s", e, output)
			}
			var got []byte
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				var readErr error
				got, readErr = os.ReadFile(filepath.Join(dir, "worker-result"))
				if readErr == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if string(got) != tc.want {
				t.Fatalf("worker result %q; expected %q", got, tc.want)
			}
			_, e := os.Stat(sentinel)
			if tc.mode == "allowed" {
				if !os.IsNotExist(e) {
					t.Fatalf("worker did not remove temporary sentinel: %v", e)
				}
			} else if e != nil {
				t.Fatalf("unconfirmed request removed the sentinel: %v", e)
			}
		})
	}
}

func TestAppSetupPriorWaitUsesOnlyStopAndExplicitExit(t *testing.T) {
	failure := errors.New("fixture operation still running")
	for _, tt := range []struct {
		name                 string
		idleAfter, exitAfter time.Duration
		stop                 bool
		want                 error
	}{
		{"already-exited", 0, 1, false, nil},
		{"ready-but-tray-exit-required", 0, 0, false, errAppSetupPriorOpen},
		{"stop-then-manual-exit", 2 * time.Second, 3 * time.Second, true, nil},
		{"incomplete-recovery-bounded", 40 * time.Second, 0, true, failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(1, 0)
			var elapsed time.Duration
			stops := 0
			err := appSetupWaitVerifiedPriorExit(appSetupPriorWaitOps{
				stop:   func() { stops++ },
				exited: func() bool { return tt.exitAfter > 0 && elapsed+1 >= tt.exitAfter },
				ready: func() error {
					if elapsed < tt.idleAfter {
						return failure
					}
					return nil
				},
				now:  func() time.Time { return now.Add(elapsed) },
				wait: func(d time.Duration) { elapsed += d },
			})
			if !errors.Is(err, tt.want) || (stops > 0) != tt.stop || stops > 1 || elapsed > 27*time.Second {
				t.Fatalf("stop=%d elapsed=%s err=%v", stops, elapsed, err)
			}
		})
	}
}
