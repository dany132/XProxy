//go:build windows

package main

import (
	"testing"
	"time"
)

func TestAppUpdateMetadataPeriodDoesNotBurstOrBlockStartup(t *testing.T) {
	var p appUpdatePeriodicCheck
	start := time.Unix(1_700_000_000, 0)
	count := 0
	check := func() { count++ }
	if p.step(start, true, check) || p.step(start.Add(appUpdateMetadataInterval-time.Second), true, check) || count != 0 {
		t.Fatal("periodic path performed a duplicate startup or early check")
	}
	due := start.Add(appUpdateMetadataInterval)
	if p.step(due, false, check) || p.step(due.Add(time.Hour), false, check) || count != 0 {
		t.Fatal("check ran while UI was busy")
	}
	now := due.Add(time.Hour + time.Second)
	if !p.step(now, true, check) || p.step(now, true, check) || count != 1 {
		t.Fatal("late eligible tick did not perform exactly one check")
	}
	if p.step(now.Add(appUpdateMetadataInterval-time.Second), true, check) ||
		!p.step(now.Add(appUpdateMetadataInterval), true, check) || count != 2 {
		t.Fatal("periodic check did not re-arm for fifteen minutes")
	}
}
