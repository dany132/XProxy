//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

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
