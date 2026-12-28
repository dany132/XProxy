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

func TestStartupFollowsMovedLaunchImageNotAReplacement(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "Program Files", "XProxyApp")
	old := filepath.Join(root, "XProxy.exe")
	dir := filepath.Join(root, "Programs")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	newPath := filepath.Join(dir, "XProxy.exe")
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(self)
	if e != nil {
		t.Fatal(e)
	}
	_, _, m, _, _ := appUpdateTestSigned(t, body)
	if e = os.WriteFile(old, body, 0600); e != nil {
		t.Fatal(e)
	}
	img, e := openStartupLaunchImage(old)
	if e != nil {
		t.Fatal(e)
	}
	defer img.file.Close()
	if e = os.Rename(old, newPath); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(old, body, 0600); e != nil {
		t.Fatal(e)
	}
	path, id, e := checkedStartupLaunchSource(base, old, img)
	if e != nil || !strings.EqualFold(path, newPath) || id == nil {
		t.Fatalf("move not resolved: %q, %v", path, e)
	}
	got, e := startupReadVerifiedLaunchBinary(path, m, id)
	if e != nil || !bytes.Equal(body, got) {
		t.Fatalf("real moved image refused: %v", e)
	}
	// Same name, same official bytes: still a different file identity.
	if _, e := startupReadVerifiedLaunchBinary(old, m, id); !errors.Is(e, errStartupLaunchMoved) {
		t.Fatalf("different file accepted: %v", e)
	}
	if e := os.WriteFile(path, bytes.Repeat([]byte{1}, len(body)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := startupReadVerifiedLaunchBinary(path, m, id); e == nil {
		t.Fatal("ID was accepted without the official digest")
	}
	invalid := protectedStartupCopy(base)
	if e := os.MkdirAll(filepath.Dir(invalid), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(path, invalid); e != nil {
		t.Fatal(e)
	}
	if _, _, e := checkedStartupLaunchSource(base, old, img); !errors.Is(e, errStartupLaunchMoved) {
		t.Fatalf("accepted reserved destination: %v", e)
	}
}

func TestStartupMissingImageGivesRestartInstructions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "moved.exe")
	for _, fn := range []func() error{
		func() error { _, e := startupReadVerifiedBinary(path, appReleaseManifest{}); return e },
		func() error {
			_, _, e := checkedStartupLaunchSource(filepath.Join(filepath.Dir(path), "Program Files", "XProxyApp"), path, nil)
			return e
		},
	} {
		e := fn()
		if !errors.Is(e, errStartupLaunchMoved) || !strings.Contains(e.Error(), "текущей папки") || strings.Contains(e.Error(), path) {
			t.Fatalf("unhelpful move status: %v", e)
		}
	}
}

func TestStartupTaskParentPathKeepsHistoricalInstalledGuard(t *testing.T) {
	pf := `C:\Program Files`
	historical := filepath.Join(pf, "XProxy", "App")
	// The same base shape occurs in legacy receipts and installed mode,
	// but their different elevated targets require different ACL leaves.
	if got := startupTaskParentPath(historical, true); got != filepath.Dir(historical) {
		t.Fatalf("installed parent was skipped: %s", got)
	}
	if got := startupTaskParentPath(historical, false); got != pf {
		t.Fatalf("portable parent changed: %s", got)
	}
	custom := `D:\MyApps\XProxy\App`
	if got := startupTaskParentPath(custom, true); got != filepath.Dir(custom) {
		t.Fatalf("custom installed parent was skipped: %s", got)
	}
}

func TestStartupLegacyEnableNeverReachesTaskOrWritesCopy(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, appUpdatePortableAnchor)
	old := appUpdateScheduledCopy(base)
	if e := os.MkdirAll(filepath.Dir(old), 0700); e != nil {
		t.Fatal(e)
	}
	sentinel := []byte("legacy runner: preserve but never re-enable")
	if e := os.WriteFile(old, sentinel, 0600); e != nil {
		t.Fatal(e)
	}
	prev := ownExe
	ownExe = old
	t.Cleanup(func() { ownExe = prev })
	// These calls deliberately cannot reach the real Task Scheduler: a
	// legacy source/target must fail at the very first Go policy check.
	for _, invoke := range []func() error{
		func() error { _, e := startupEnableAction(base, old); return e },
		func() error { return copyStartupExecutableFor(base, "legacy") },
		func() error { return copyStartupExecutableFor(base, "portable") },
		func() error { return startupWritePortableCopy(base, old, "", appUpdateTrust{}) },
		func() error { return startupWritePortableCopy(base, protectedStartupCopy(base), "", appUpdateTrust{}) },
	} {
		if e := invoke(); !errors.Is(e, errStartupLegacyTarget) {
			t.Fatalf("legacy source/target must fail before Scheduler or copy access: %v", e)
		}
	}
	got, e := os.ReadFile(old)
	if e != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("legacy file changed: %v", e)
	}
	if _, e := os.Stat(filepath.Dir(protectedStartupCopy(base))); !os.IsNotExist(e) {
		t.Fatalf("protected path should not be created by legacy source: %v", e)
	}
	for _, source := range []string{
		old,
		`\\?\` + old,
		filepath.Join(root, "XProxy", "Portable", "startup", "XProxy.exe"),
		filepath.Join(root, "XProxy", "App", appUpdateInstalledName),
		filepath.Join(base, appUpdateInstalledName),
	} {
		if _, e := startupEnableAction(base, source); !errors.Is(e, errStartupLegacyTarget) {
			t.Fatalf("historical path wrongly enabled: %s (%v)", source, e)
		}
	}
	if kind, e := startupEnableAction(base, protectedStartupCopy(base)); e != nil || kind != "portable" {
		t.Fatalf("current protected path should advance to receipt verification: %s %v", kind, e)
	}
}

func TestStartupPortableTaskPathStableAcross042043044(t *testing.T) {
	pf := `C:\Program Files`
	want := filepath.Join(pf, "XProxyStartup", "startup", "XProxy.exe")
	for _, base := range []string{filepath.Join(pf, "XProxyApp"), filepath.Join(pf, "XProxy", "App")} {
		if got := protectedStartupCopy(base); got != want {
			t.Fatalf("%s -> %s; want %s", base, got, want)
		}
		if startupProgramFiles(base) != pf || portableStartupOriginShape(base, want) {
			t.Fatalf("unprotected or accepted privileged origin: %s", base)
		}
	}
	base := filepath.Join(pf, "XProxyApp")
	for _, source := range []string{want, `C:\Users\fixture\XProxy.exe`} {
		if got := startupRequestedActionFor(base, source); got != "portable" {
			t.Fatalf("wrong runtime mode: %s => %s", source, got)
		}
	}
}
