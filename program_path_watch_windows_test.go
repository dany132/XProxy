//go:build windows

package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAppliedProgramPathWatchRequiresStableDifference(t *testing.T) {
	anchor := `C:\\Apps\\app-1.0.0\\Client.exe`
	oldPath := `C:\\Apps\\app-1.1.0\\Client.exe`
	newPath := `C:\\Apps\\app-1.2.0\\Client.exe`
	now := time.Unix(1, 0)
	applied := programRulePaths{activityKey(anchor): {path: oldPath}}
	w := newProgramPathWatch(&coreRun{}, []Rule{{Path: anchor}, {Path: anchor}}, applied, now)
	if w == nil || len(w.probes) != 1 || w.probes[0].applied != oldPath || !w.next.Equal(now.Add(programPathWatchInterval)) {
		t.Fatalf("incorrect applied snapshot: %+v", w)
	}
	p := w.probes[0]
	stable := detectProgramPathChange(p, func(string) rulePathResult { return rulePathResult{path: `c:\\apps\\app-1.1.0\\client.exe`} }, func(string) bool { return false })
	if stable != (programPathWatchObservation{}) {
		t.Fatal("case-only change flagged")
	}
	uncertain := detectProgramPathChange(p, func(string) rulePathResult { return rulePathResult{ambiguous: true} }, func(string) bool { return false })
	if uncertain != (programPathWatchObservation{}) {
		t.Fatal("failed resolver alone flagged")
	}
	obs := detectProgramPathChange(p, func(string) rulePathResult { return rulePathResult{path: newPath} }, func(string) bool { return false })
	independent := newProgramPathWatch(&coreRun{}, []Rule{{Path: anchor}}, applied, now)
	if w.accept(programPathWatchResult{watch: independent, observations: []programPathWatchObservation{obs}}) || w.accept(programPathWatchResult{watch: w, observations: []programPathWatchObservation{obs}}) {
		t.Fatal("one observation or stale session alerted")
	}
	if w.accept(programPathWatchResult{watch: w, observations: []programPathWatchObservation{stable}}) || w.accept(programPathWatchResult{watch: w, observations: []programPathWatchObservation{obs}}) {
		t.Fatal("a transient change alerted")
	}
	if !w.accept(programPathWatchResult{watch: w, observations: []programPathWatchObservation{obs}}) || w.accept(programPathWatchResult{watch: w, observations: []programPathWatchObservation{obs}}) {
		t.Fatal("did not warn exactly once on stable change")
	}
}

func TestAppliedProgramPathWatchBatchesAndMissingEvidence(t *testing.T) {
	rules := []Rule{{Path: "first"}, {Path: "second"}}
	applied := programRulePaths{"first": {path: "a"}, "second": {path: "b"}}
	w := newProgramPathWatch(&coreRun{}, rules, applied, time.Time{})
	missing := detectProgramPathChange(w.probes[1], func(string) rulePathResult { return rulePathResult{} }, func(path string) bool { return path == "b" })
	if !missing.missing || missing.next != "" {
		t.Fatal("confirmed absence not recognized")
	}
	if w.accept(programPathWatchResult{watch: w, offset: 1, observations: []programPathWatchObservation{missing}}) {
		t.Fatal("out-of-order result accepted")
	}
	for i := 0; i < 2; i++ {
		if w.accept(programPathWatchResult{watch: w, offset: 0, observations: []programPathWatchObservation{{}}}) {
			t.Fatal("unchanged first batch alerted")
		}
		if got := w.accept(programPathWatchResult{watch: w, offset: 1, observations: []programPathWatchObservation{missing}}); got != (i == 1) {
			t.Fatalf("wrong alert on check %d: %v", i, got)
		}
	}
}

func TestAppliedProgramPathWatchPollHandoff(t *testing.T) {
	oldWatch, oldPending := activeProgramPathWatch, programPathWatchPending
	defer func() { activeProgramPathWatch, programPathWatchPending = oldWatch, oldPending }()
	run := &coreRun{}
	now := time.Unix(1, 0)
	w := newProgramPathWatch(run, []Rule{{Path: "app"}}, programRulePaths{"app": {path: "a"}}, now)
	activeProgramPathWatch = w
	programPathWatchPending = true
	changed := []programPathWatchObservation{{missing: true}}
	programPathWatchResults <- programPathWatchResult{watch: w, observations: changed}
	pollProgramPathWatch(now, run, true)
	if w.warned || !w.seen["app"].missing || programPathWatchPending {
		t.Fatal("first observation was lost or alerted")
	}
	programPathWatchResults <- programPathWatchResult{watch: w, observations: changed}
	pollProgramPathWatch(now, run, false)
	if w.warned || len(w.seen) != 0 {
		t.Fatal("busy operation must discard observations")
	}
	for i := 0; i < 2; i++ {
		programPathWatchResults <- programPathWatchResult{watch: w, observations: changed}
		pollProgramPathWatch(now, run, true)
		if w.warned || (i == 1 && (!w.next.After(now) || len(w.seen) != 0)) {
			t.Fatalf("unexpected alert on check %d", i)
		}
	}
}

func TestProgramWatchLocalPathRejectsUNCAndClassifiesRealFixedDrive(t *testing.T) {
	for _, name := range []string{`\\server\share\app.exe`, `\\?\C:\app.exe`, `relative.exe`} {
		if exists, missing := programWatchLocalPath(name); exists || missing {
			t.Fatalf("nonlocal path accepted: %q", name)
		}
	}
	root := t.TempDir()
	if exists, missing := programWatchLocalPath(root); !exists || missing {
		t.Fatalf("local fixture not recognized: %v %v", exists, missing)
	}
	if exists, missing := programWatchLocalPath(filepath.Join(root, "xm-test-missing.exe")); exists || !missing {
		t.Fatalf("missing file not recognized: %v %v", exists, missing)
	}
}
