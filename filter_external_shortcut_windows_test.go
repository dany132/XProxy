//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func vendorShortcutFixture(t *testing.T, desktop, target, appDir, args string) {
	t.Helper()
	sys, err := externalFilterSystemDir()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const script = " $ErrorActionPreference='Stop'; $w=New-Object -ComObject WScript.Shell; $l=$w.CreateShortcut($env:XPROXY_FIX_LINK); $l.TargetPath=$env:XPROXY_FIX_TARGET; $l.Description='Configure and manage ProxiFyre'; $l.WorkingDirectory=$env:XPROXY_FIX_APP; $l.Arguments=$env:XPROXY_FIX_ARGS; $l.IconLocation=$env:XPROXY_FIX_TARGET+',0'; $l.Save()"
	c := hidden(ctx, filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	c.Env = append(os.Environ(),
		"XPROXY_FIX_LINK="+filepath.Join(desktop, vendorDesktopShortcutName),
		"XPROXY_FIX_TARGET="+target,
		"XPROXY_FIX_APP="+appDir,
		"XPROXY_FIX_ARGS="+args,
	)
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("failed to create a temporary shell link: %v %s", err, b)
	}
}

func vendorShortcutDirs(t *testing.T) (desktop, app, exe string) {
	t.Helper()
	root := t.TempDir()
	desktop, app = filepath.Join(root, "Desktop"), filepath.Join(root, "ProxiFyre")
	for _, d := range []string{desktop, app} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	exe = filepath.Join(app, "ProxiFyreUI.exe")
	if err := os.WriteFile(exe, []byte{1, 2, 3}, 0600); err != nil {
		t.Fatal(err)
	}
	return desktop, app, exe
}

func TestVendorDesktopShortcutNewAndForeignFiles(t *testing.T) {
	desktop, app, exe := vendorShortcutDirs(t)
	neighbor := filepath.Join(desktop, "another shortcut.lnk")
	if err := os.WriteFile(neighbor, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	guard := captureVendorDesktopShortcutAt(desktop)
	if guard.dir != desktop {
		t.Fatal("could not capture the temporary desktop")
	}
	vendorShortcutFixture(t, desktop, exe, app, "")
	p := filepath.Join(desktop, vendorDesktopShortcutName)
	b, err := os.ReadFile(p)
	if err != nil || !matchesVendorDesktopLink(b, desktop, app) {
		t.Fatalf("real Windows shell link was not recognized: %v", err)
	}
	for i := 0; i < len(b); i++ {
		_ = matchesVendorDesktopLink(b[:i], desktop, app)
	}
	if !guard.removeNewAt(desktop, app) {
		t.Fatal("new verified link was left in temporary desktop")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("link still exists: %v", err)
	}
	if got, err := os.ReadFile(neighbor); err != nil || string(got) != "unrelated" {
		t.Fatalf("unrelated shortcut was touched: %v", err)
	}
}

func TestVendorDesktopShortcutPreservesPreexistingThroughRollback(t *testing.T) {
	desktop, app, exe := vendorShortcutDirs(t)
	vendorShortcutFixture(t, desktop, exe, app, "")
	guard := captureVendorDesktopShortcutAt(desktop)
	p := filepath.Join(desktop, vendorDesktopShortcutName)
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if guard.removeNewAt(desktop, app) {
		t.Fatal("pre-existing link was deleted")
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(old, got) {
		t.Fatal("pre-existing link changed")
	}
	// The uninstall leg of a vendor rollback may remove the original file.
	// Recreating it when the old bundle is restored does not give XProxy
	// permission to classify it as a new unwanted shortcut.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	vendorShortcutFixture(t, desktop, exe, app, "")
	if guard.removeNewAt(desktop, app) {
		t.Fatal("pre-existing shortcut was removed after vendor rollback")
	}
}

func TestVendorDesktopShortcutRejectsDifferentArgumentsAndHardLinks(t *testing.T) {
	t.Run("arguments", func(t *testing.T) {
		desktop, app, exe := vendorShortcutDirs(t)
		guard := captureVendorDesktopShortcutAt(desktop)
		vendorShortcutFixture(t, desktop, exe, app, "--custom")
		if guard.removeNewAt(desktop, app) {
			t.Fatal("modified shortcut with arguments was removed")
		}
	})
	t.Run("hardlink", func(t *testing.T) {
		desktop, app, exe := vendorShortcutDirs(t)
		guard := captureVendorDesktopShortcutAt(desktop)
		vendorShortcutFixture(t, desktop, exe, app, "")
		p := filepath.Join(desktop, vendorDesktopShortcutName)
		alias := filepath.Join(filepath.Dir(desktop), "alias.lnk")
		if err := os.Link(p, alias); err != nil {
			t.Skipf("hardlinks not available on the test volume: %v", err)
		}
		if guard.removeNewAt(desktop, app) {
			t.Fatal("shortcut with a second filesystem link was removed")
		}
	})
	t.Run("directory identity", func(t *testing.T) {
		desktop, app, exe := vendorShortcutDirs(t)
		guard := captureVendorDesktopShortcutAt(desktop)
		if err := os.Rename(desktop, desktop+"-original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(desktop, 0700); err != nil {
			t.Fatal(err)
		}
		vendorShortcutFixture(t, desktop, exe, app, "")
		if guard.removeNewAt(desktop, app) {
			t.Fatal("shortcut in a replaced directory was removed")
		}
	})
}

func TestExternalFilterCleansOnlyFreshShortcutWhenVendorReturns(t *testing.T) {
	for _, tt := range []struct {
		name, action              string
		preexisting, exited, keep bool
	}{
		{"new after install", "/package", false, true, false},
		{"old after install", "/package", true, true, true},
		{"no confirmed vendor exit", "/package", false, false, true},
		{"never clean on uninstall", "/uninstall", false, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			desktop, app, exe := vendorShortcutDirs(t)
			if tt.preexisting {
				vendorShortcutFixture(t, desktop, exe, app, "")
			}
			guard := captureVendorDesktopShortcutAt(desktop)
			if !tt.preexisting {
				vendorShortcutFixture(t, desktop, exe, app, "")
			}
			file := filepath.Join(desktop, vendorDesktopShortcutName)
			old, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			tx := &externalFilterComponentUpdate{}
			if err := tx.finishBundleRun(tt.action, errors.New("fixture failure before reconnect"), tt.exited,
				externalFilterRecord{}, func() { guard.removeNewAt(desktop, app) }); err == nil {
				t.Fatal("shortcut handling swallowed vendor failure")
			}
			now, err := os.ReadFile(file)
			if tt.keep && (err != nil || !bytes.Equal(old, now)) || !tt.keep && !os.IsNotExist(err) {
				t.Fatalf("shortcut preservation=%v, got %v", tt.keep, err)
			}
		})
	}
}
