//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFilterCheckSeparatesDisabledAndStopped(t *testing.T) {
	c := filterCheck{
		filterPresent: true, driverPresent: true,
		filter: service{State: "Stopped", StartMode: "Disabled"},
		driver: service{State: "Stopped", StartMode: "System"},
	}
	if names := c.disabledNames(); len(names) != 1 || !strings.Contains(names[0], "ProxiFyre") {
		t.Fatalf("disabled: %v", names)
	}
	c.filter = service{State: "Running", StartMode: "Manual"}
	if problem := c.loadProblem(); !strings.Contains(problem, "драйвер") && !strings.Contains(problem, "Драйвер") {
		t.Fatalf("expected a driver problem, got %q", problem)
	}
	c.driver.State = "Running"
	if problem := c.loadProblem(); problem != "" {
		t.Fatal(problem)
	}
}

func TestSCMReportsMissingServiceWithoutError(t *testing.T) {
	_, exists, err := inspectService("XProxy.NotInstalled.SmokeTest")
	if exists || err != nil {
		t.Fatalf("exists=%t, err=%v", exists, err)
	}
}

func TestFilterServiceRecordDoesNotProveExecutableExists(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramFiles", root)
	path := filepath.Join(root, "XProxy", managedFilterDirName, "ProxiFyre.exe")
	s := service{State: "Stopped", StartMode: "Manual", PathName: "\"" + path + "\"", DisplayName: "XProxy Network Filter"}
	if got, err := serviceExecutablePath(s); err != nil || got != path {
		t.Fatalf("inspect logical service path before repair: %q, %v", got, err)
	}
	_, problem := serviceConfig(s)
	if !errors.Is(problem, errFilterServiceImageMissing) {
		t.Fatalf("service record was mistaken for a usable executable: %v", problem)
	}
	c := filterCheck{filterPresent: true, driverPresent: true, filter: s,
		driver: service{State: "Running", StartMode: "System"}, filterImageProblem: problem}
	if got := c.loadProblem(); !strings.Contains(got, "Файл службы ProxiFyre не найден") {
		t.Fatalf("health hid the missing executable: %q", got)
	}
	fake := s
	fake.DisplayName = "ProxiFyre"
	if ownsBootstrapFilter(filepath.Join(root, "XProxy"), fake) {
		t.Fatal("foreign SCM registration was mistaken for a managed one")
	}
	fake = s
	fake.PathName = "\"" + filepath.Join(root, "Other", "ProxiFyre.exe") + "\""
	if ownsBootstrapFilter(filepath.Join(root, "XProxy"), fake) {
		t.Fatal("foreign executable was mistaken for a managed one")
	}
}

func TestFilterSCMErrorRetainsWindowsAndServiceCodes(t *testing.T) {
	err := filterSCMError("start", syscall.Errno(2))
	if !errors.Is(err, syscall.Errno(2)) || !strings.Contains(err.Error(), "код Windows 2") {
		t.Fatalf("missing image SCM status was lost: %v", err)
	}
	err = filterStoppedError(service{Win32ExitCode: 1066, ServiceExitCode: 42})
	if !errors.Is(err, syscall.Errno(1066)) || !strings.Contains(err.Error(), "код самой службы 42") {
		t.Fatalf("service specific status was lost: %v", err)
	}
}

func TestFilterBootstrapReplacePreservesOwnedBackup(t *testing.T) {
	for _, plan := range []struct {
		name      string
		live      bool
		failFinal bool
		busy      bool
	}{
		{name: "lost whole folder, create verified ready image"},
		{name: "preserve foreign modifications in backup", live: true},
		{name: "failed activation restores prior", live: true, failFinal: true},
		{name: "scope changed before replacement", live: true, busy: true},
	} {
		t.Run(plan.name, func(t *testing.T) {
			root := t.TempDir()
			live := filepath.Join(root, managedFilterDirName)
			stage := filepath.Join(root, filterBootstrapReadyDir)
			prior := filepath.Join(root, "filter-bootstrap-repair-previous-fixture")
			mkdirConfig := func(dir, contents string) {
				t.Helper()
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, filterConfigFile), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			config := func(dir string) string {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(dir, filterConfigFile))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			if plan.live {
				mkdirConfig(live, "original")
			}
			mkdirConfig(stage, "verified fixture")
			guard := func() error {
				if plan.busy {
					return errors.New("SCM owner changed")
				}
				return nil
			}
			move := func(a, b string) error {
				if plan.failFinal && a == stage {
					return errors.New("activation interrupted")
				}
				return os.Rename(a, b)
			}
			err := replaceBootstrapFilter(root, stage, prior, guard, move)
			if plan.busy || plan.failFinal {
				if err == nil || config(live) != "original" || config(stage) != "verified fixture" {
					t.Fatalf("failed repair did not retain both copies: %v", err)
				}
			} else if err != nil || config(live) != "verified fixture" || plan.live && config(prior) != "original" {
				t.Fatalf("successful replacement failed to preserve the right directories: %v", err)
			}
		})
	}
}
