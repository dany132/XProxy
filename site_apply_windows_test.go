//go:build windows

package main

import (
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestSiteDomainEditorSeparatorsAndSelection(t *testing.T) {
	value := "one.example; two.example,\r\nTHREE.EXAMPLE.\n\nfour.example"
	if issue := checkSiteDomainInput(value); issue != nil {
		t.Fatalf("valid list rejected: %+v", issue)
	}
	rules, err := (SiteRules{Domains: splitSiteInput(value)}).normalized()
	if err != nil || !reflect.DeepEqual(rules.Domains, []string{"one.example", "two.example", "three.example", "four.example"}) {
		t.Fatalf("format not accepted: %+v, %v", rules.Domains, err)
	}
	prefix := "one.example; two.example,\r\n"
	raw := "https://example.test/🔒-private"
	issue := checkSiteDomainInput(prefix + raw + "\r\nlast.example")
	if issue == nil || issue.first != len(prefix) || issue.last != len(prefix)+len([]rune(raw))+1 ||
		!strings.Contains(issue.message, "№3") || strings.Contains(issue.message, "private") {
		t.Fatalf("incorrect selection or hint: %+v", issue)
	}
	if issue := checkSiteDomainInput(strings.Repeat("one.example;", 128) + "last.example"); issue == nil ||
		issue.first != len(strings.Repeat("one.example;", 128)) {
		t.Fatalf("input limit did not mark the first extra item: %+v", issue)
	}
}

func TestSiteDomainEditorEditableDuringExistingConnection(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	old, oldActive := state, active
	defer func() { state, active = old, oldActive }()
	state = State{Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"keep.example"}}}
	active = &coreRun{done: make(chan struct{})}
	if !makeSiteRulesWindow() {
		t.Fatal("editor did not open")
	}
	defer call("DestroyWindow", siteWindow)
	if !siteEditable || call("IsWindowEnabled", siteDomains) == 0 || call("IsWindowEnabled", call("GetDlgItem", siteWindow, idSaveSites)) == 0 {
		t.Fatal("the current healthy connection prevented editing or saving")
	}
	hasHint := false
	for c := call("GetWindow", siteWindow, 5); c != 0; c = call("GetWindow", c, 2) {
		if caption := textOf(c); strings.Contains(caption, "точку с запятой") && strings.Contains(caption, "новой строки") {
			hasHint = true
		}
	}
	if !hasHint {
		t.Fatal("no visible list-format hint")
	}
	setText(siteDomains, "one.example; two.example\r\nthree.example")
	if draft := siteRulesDraft(); !draft.Enabled || !draft.AutoBrowser || len(draft.Domains) != 3 {
		t.Fatalf("could not enter multiple domains in active editor: %+v", draft.Domains)
	}
	if !reflect.DeepEqual(state.Sites.Domains, []string{"keep.example"}) {
		t.Fatal("editing mutated the connected configuration before Save")
	}
	assertSiteControlGeometry(t, siteWindow)
}

func TestConnectedSiteApplyTransaction(t *testing.T) {
	old := State{Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"old.example"}}, SelectedProfileID: "same-server"}
	want := State{Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"new.example"}}, SelectedProfileID: "same-server"}
	running, newRun, restored := &coreRun{}, &coreRun{}, &coreRun{}
	errStart := errors.New("не удалось запустить Xray")
	errCleanup := errors.New("повреждён журнал")
	errStorage := errors.New("нет доступа к файлу")
	for _, tc := range []struct {
		name      string
		before    error
		firstStop error
		newStart  taskResult
		oldStart  taskResult
		cleanup   error
		storage   error
		pending   bool
		cancelOn  string
		disable   bool
		calls     []string
		changed   bool
		stopped   bool
		run       *coreRun
		recovery  bool
		errorHas  string
	}{
		{name: "success", calls: []string{"check", "stop-old", "start-new", "save"}, changed: true, stopped: true, run: newRun},
		{name: "preflight conflict leaves active alone", before: errors.New("другой прокси"), calls: []string{"check"}, errorHas: "другой прокси"},
		{name: "stop failure requires cleanup badge", firstStop: errCleanup, calls: []string{"check", "stop-old"}, recovery: true, errorHas: "повреждён журнал"},
		{name: "new launch fails then rollback", newStart: taskResult{err: errStart}, calls: []string{"check", "stop-old", "start-new", "start-old"}, stopped: true, run: restored, errorHas: "восстановлено"},
		{name: "partial launch cleaned before rollback", newStart: taskResult{run: newRun, err: errStart}, calls: []string{"check", "stop-old", "start-new", "clean-new", "start-old"}, stopped: true, run: restored, errorHas: "восстановлено"},
		{name: "journal only partial start cleaned", newStart: taskResult{err: errStart}, pending: true, calls: []string{"check", "stop-old", "start-new", "clean-pending", "start-old"}, stopped: true, run: restored, errorHas: "восстановлено"},
		{name: "no rollback over broken recovery", newStart: taskResult{run: newRun, err: errStart}, cleanup: errCleanup, calls: []string{"check", "stop-old", "start-new", "clean-new"}, stopped: true, run: newRun, errorHas: "Нажмите «Отключить»"},
		{name: "failed rollback keeps previous on disk", newStart: taskResult{err: errStart}, oldStart: taskResult{err: errors.New("фильтр недоступен")}, calls: []string{"check", "stop-old", "start-new", "start-old"}, stopped: true, errorHas: "прежние правила остались в настройках"},
		{name: "failed save cleans candidate and restores old", storage: errStorage, calls: []string{"check", "stop-old", "start-new", "save", "clean-new", "start-old"}, stopped: true, run: restored, errorHas: "нет доступа к файлу"},
		{name: "stop requested before teardown", cancelOn: "check", calls: []string{"check"}},
		{name: "stop requested during teardown", cancelOn: "stop-old", calls: []string{"check", "stop-old"}, stopped: true},
		{name: "stop during successful new launch", cancelOn: "start-new", calls: []string{"check", "stop-old", "start-new", "clean-new"}, stopped: true},
		{name: "stop during rollback", cancelOn: "start-old", newStart: taskResult{err: errStart}, calls: []string{"check", "stop-old", "start-new", "start-old", "clean-old-restart"}, stopped: true},
		{name: "disabling only route saves without reconnect", disable: true, calls: []string{"check", "stop-old", "save"}, changed: true, stopped: true},
		{name: "failed save disabling only route restores old", disable: true, storage: errStorage, calls: []string{"check", "stop-old", "save", "start-old"}, stopped: true, run: restored, errorHas: "восстановлено"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newRun.updateResumeFailed, restored.updateResumeFailed = false, false
			desired := want
			if tc.disable {
				desired.Sites.Enabled = false
			}
			disk := old
			var calls []string
			cancel := false
			observe := func(call string) {
				calls = append(calls, call)
				cancel = cancel || tc.cancelOn == call
			}
			op := siteRuleApplyOps{
				preflight: func() error { observe("check"); return tc.before },
				stop: func(r *coreRun) taskResult {
					var err error
					switch r {
					case running:
						observe("stop-old")
						err = tc.firstStop
					case restored:
						observe("clean-old-restart")
						err = tc.cleanup
					case newRun:
						observe("clean-new")
						err = tc.cleanup
					case nil:
						observe("clean-pending")
						err = tc.cleanup
					default:
						t.Fatal("unknown run")
					}
					return taskResult{stopped: err == nil, err: err}
				},
				start: func(s State) taskResult {
					if s.SelectedProfileID != old.SelectedProfileID {
						t.Fatal("selected server changed")
					}
					if equalSiteRules(s.Sites, old.Sites) {
						observe("start-old")
						if tc.oldStart.err != nil {
							return tc.oldStart
						}
						return taskResult{run: restored}
					}
					if !equalSiteRules(s.Sites, desired.Sites) {
						t.Fatal("wrong draft applied")
					}
					observe("start-new")
					if tc.newStart.err != nil {
						return tc.newStart
					}
					return taskResult{run: newRun}
				},
				persist: func(s State) error {
					observe("save")
					if tc.storage == nil {
						disk = s
					}
					return tc.storage
				},
				cancelled: func() bool { return cancel },
				pending:   func() bool { return tc.pending },
				ready:     func(*coreRun) bool { return true },
			}
			got := applyConnectedSiteRules(running, old, desired, op)
			if !reflect.DeepEqual(calls, tc.calls) || got.stopped != tc.stopped || got.run != tc.run ||
				(got.newState != nil) != tc.changed || got.siteRecoveryNeeded != tc.recovery {
				t.Fatalf("wrong result: calls %v; result %+v", calls, got)
			}
			if !tc.changed && !equalSiteRules(disk.Sites, old.Sites) || tc.changed && !equalSiteRules(disk.Sites, desired.Sites) {
				t.Fatalf("wrong value on disk: %+v", disk.Sites)
			}
			if tc.errorHas == "" && got.err != nil || tc.errorHas != "" && (got.err == nil || !strings.Contains(strings.ToLower(got.err.Error()), strings.ToLower(tc.errorHas))) {
				t.Fatalf("wrong error: %v; expect substring %q", got.err, tc.errorHas)
			}
		})
	}
}
