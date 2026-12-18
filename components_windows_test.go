//go:build windows

package main

import (
	"strings"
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
