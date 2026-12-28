package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAuditLive(t *testing.T) {
	for _, size := range []int{1, 40} {
		t.Run(map[int]string{1: "short", 40: "wrapped"}[size], func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			before := journalTable
			h, cleanup := nativeJournalFixture(t, 1000)
			defer func() { cleanup(); journalTable = before }()
			call("SetWindowPos", h, 0, 0, 0, 900, 230, 0x14)
			resizeJournalInset()
			journalLine(strings.Repeat("сообщение ", size), false)
			var r journalLiveRow
			r.update(appUpdateProgressPrefix+"10%", false)
			r.update(appUpdateProgressPrefix+"90%", false)
			t.Logf("native lines=%d external=%v updated=%v", send(h, 0xba, 0, 0), journalTable.external, strings.Contains(textOf(h), "90%"))
			if !strings.Contains(textOf(h), "90%") {
				t.Error("progress lost after message")
			}
		})
	}
}
func TestAuditMove(t *testing.T) {
	d := t.TempDir()
	a := filepath.Join(d, "old", "client.exe")
	b := filepath.Join(d, "new", "client.exe")
	z := filepath.Join(d, "missing.exe")
	os.Mkdir(filepath.Dir(b), 0700)
	os.WriteFile(b, []byte("fixture"), 0600)
	for _, missing := range []bool{false, true} {
		s := State{Rules: []Rule{{Path: a, ProfileID: "keep"}}}
		if missing {
			s.Rules = append(s.Rules, Rule{Path: z, ProfileID: "keep"})
		}
		probes := []programPathWatchProbe{{anchor: a, applied: a, expected: b}}
		paths := programRulePaths{activityKey(a): rulePathResult{path: b}}
		ok := refreshMovedRules(&s, probes, paths)
		t.Logf("unrelated missing=%v moved=%v", missing, ok)
		if !ok {
			t.Error("confirmed move blocked")
		}
	}
}
