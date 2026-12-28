//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Exercise the same fresh-core path that speed uses, with an old live core
// carrying the same ID and a synthetic meter in place of a network download.
func TestSelectedDashboardIsolatedSpeedPath(t *testing.T) {
	prev := active
	defer func() { active = prev }()
	live := &coreRun{ports: map[string]int{"b": 10001}}
	active = live
	profile := Profile{ID: "b", Name: "B", Host: "new.invalid", Port: 443}
	dir := filepath.Join(t.TempDir(), "temporary-core")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	starts, measurements := 0, 0
	start := func(s State, ids []string) (*coreRun, obj, error) {
		starts++
		if len(s.Profiles) != 1 || s.Profiles[0].ID != "b" || s.Profiles[0].Host != "new.invalid" || len(ids) != 1 || ids[0] != "b" {
			return nil, nil, fmt.Errorf("wrong profile for generated speed session")
		}
		return &coreRun{ports: map[string]int{"b": 10002}, dir: dir}, nil, nil
	}
	value, _, err := probeServerIsolated(profile, start, func(port int) (string, string, error) {
		measurements++
		if port != 10002 {
			return "", "", fmt.Errorf("meter used active or wrong profile")
		}
		return "77 Mbps", "synthetic", nil
	})
	if err != nil || value != "77 Mbps" || starts != 1 || measurements != 1 || active != live || live.ports["b"] != 10001 {
		t.Fatalf("speed=%q starts=%d measurements=%d err=%v", value, starts, measurements, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("temporary metering core not cleaned")
	}
}
