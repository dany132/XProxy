//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
		{name: "new launch fails then rollback", newStart: taskResult{err: errStart}, calls: []string{"check", "stop-old", "start-new", "start-old"}, stopped: true, run: restored, errorHas: "восстановлен локально"},
		{name: "partial launch cleaned before rollback", newStart: taskResult{run: newRun, err: errStart}, calls: []string{"check", "stop-old", "start-new", "clean-new", "start-old"}, stopped: true, run: restored, errorHas: "восстановлен локально"},
		{name: "journal only partial start cleaned", newStart: taskResult{err: errStart}, pending: true, calls: []string{"check", "stop-old", "start-new", "clean-pending", "start-old"}, stopped: true, run: restored, errorHas: "восстановлен локально"},
		{name: "no rollback over broken recovery", newStart: taskResult{run: newRun, err: errStart}, cleanup: errCleanup, calls: []string{"check", "stop-old", "start-new", "clean-new"}, stopped: true, run: newRun, errorHas: "Нажмите «Отключить»"},
		{name: "failed rollback keeps previous on disk", newStart: taskResult{err: errStart}, oldStart: taskResult{err: errors.New("фильтр недоступен")}, calls: []string{"check", "stop-old", "start-new", "start-old"}, stopped: true, errorHas: "прежние правила остались в настройках"},
		{name: "failed save cleans candidate and restores old", storage: errStorage, calls: []string{"check", "stop-old", "start-new", "save", "clean-new", "start-old"}, stopped: true, run: restored, errorHas: "нет доступа к файлу"},
		{name: "stop requested before teardown", cancelOn: "check", calls: []string{"check"}},
		{name: "stop requested during teardown", cancelOn: "stop-old", calls: []string{"check", "stop-old"}, stopped: true},
		{name: "stop during successful new launch", cancelOn: "start-new", calls: []string{"check", "stop-old", "start-new", "clean-new"}, stopped: true},
		{name: "stop during rollback", cancelOn: "start-old", newStart: taskResult{err: errStart}, calls: []string{"check", "stop-old", "start-new", "start-old", "clean-old-restart"}, stopped: true},
		{name: "disabling only route saves without reconnect", disable: true, calls: []string{"check", "stop-old", "save"}, changed: true, stopped: true},
		{name: "failed save disabling only route restores old", disable: true, storage: errStorage, calls: []string{"check", "stop-old", "save", "start-old"}, stopped: true, run: restored, errorHas: "восстановлен локально"},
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

func TestProgramServerChangeTransaction(t *testing.T) {
	old := State{Profiles: []Profile{{ID: "old"}, {ID: "new"}}, SelectedProfileID: "old", Rules: []Rule{{Path: "app.exe", ProfileID: "old"}}}
	next := withGlobalServer(old, "new")
	stopErr := errors.New("недоступно восстановление")
	failure := errors.New("маршрут не подтвердился")
	for _, c := range []struct {
		name, abortAt     string
		errAt             string
		calls             []string
		wantDisk, wantRun string
		cleanupBlocked    bool
	}{
		{name: "success", calls: []string{"preflight", "stop-old", "start-new", "verify-new", "save-new"}, wantDisk: "new", wantRun: "new"},
		{name: "preflight rejects bad new profile", errAt: "preflight", calls: []string{"preflight"}, wantDisk: "old", wantRun: ""},
		{name: "manual stop during preflight", abortAt: "preflight", errAt: "preflight", calls: []string{"preflight"}, wantDisk: "old", wantRun: ""},
		{name: "start failure restores old server", errAt: "start-new", calls: []string{"preflight", "stop-old", "start-new", "start-old"}, wantDisk: "old", wantRun: "old"},
		{name: "route verification failure cleans new server before rollback", errAt: "verify-new", calls: []string{"preflight", "stop-old", "start-new", "verify-new", "stop-new", "start-old"}, wantDisk: "old", wantRun: "old"},
		{name: "manual stop during route check never restarts old", abortAt: "verify-new", calls: []string{"preflight", "stop-old", "start-new", "verify-new", "stop-new"}, wantDisk: "old", wantRun: ""},
		{name: "persist error restores old server", errAt: "save-new", calls: []string{"preflight", "stop-old", "start-new", "verify-new", "save-new", "stop-new", "start-old"}, wantDisk: "old", wantRun: "old"},
		{name: "unsuccessful cleanup leaves pending journal and no rollback", errAt: "verify-new", calls: []string{"preflight", "stop-old", "start-new", "verify-new", "stop-new"}, wantDisk: "old", wantRun: "new", cleanupBlocked: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			current, candidate, restored := &coreRun{}, &coreRun{}, &coreRun{}
			names := map[*coreRun]string{nil: "", current: "old", candidate: "new", restored: "old"}
			disk := old
			cancelled := false
			var calls []string
			step := func(name string) error {
				calls = append(calls, name)
				cancelled = cancelled || c.abortAt == name
				if c.errAt == name {
					return failure
				}
				return nil
			}
			ops := siteRuleApplyOps{
				preflight: func() error { return step("preflight") },
				stop: func(r *coreRun) taskResult {
					_ = step("stop-" + names[r])
					if c.cleanupBlocked && r == candidate {
						return taskResult{err: stopErr}
					}
					return taskResult{stopped: true}
				},
				start: func(s State) taskResult {
					id := s.SelectedProfileID
					if len(s.Rules) != 1 || s.Rules[0].ProfileID != id {
						t.Fatal("selected profile and EXE route diverged")
					}
					if e := step("start-" + id); e != nil {
						return taskResult{err: e}
					}
					if id == "new" {
						return taskResult{run: candidate}
					}
					return taskResult{run: restored}
				},
				verify: func(s State, r *coreRun) error {
					if s.SelectedProfileID != "new" || r != candidate {
						t.Fatal("verification was not for selected candidate")
					}
					return step("verify-new")
				},
				persist: func(s State) error {
					if e := step("save-" + s.SelectedProfileID); e != nil {
						return e
					}
					disk = s
					return nil
				},
				ready:     func(*coreRun) bool { return true },
				pending:   func() bool { return c.cleanupBlocked },
				cancelled: func() bool { return cancelled },
			}
			got := applyConnectedRouteRules(current, old, next, ops, ruleChangeLabels{committed: "saved", cancelled: "cancelled"})
			if !reflect.DeepEqual(calls, c.calls) || disk.SelectedProfileID != c.wantDisk || names[got.run] != c.wantRun ||
				(got.newState != nil) != (c.wantDisk == "new") || (c.cleanupBlocked && !candidate.updateResumeFailed) {
				t.Fatalf("calls=%v saved=%s run=%s result=%+v", calls, disk.SelectedProfileID, names[got.run], got)
			}
			if c.abortAt != "" && (got.err != nil || got.msg != "cancelled") {
				t.Fatalf("manual stop treated as failure: %+v", got)
			}
			if c.errAt != "" && c.abortAt == "" && got.err == nil {
				t.Fatalf("did not report operation failure: %+v", got)
			}
		})
	}
}

func TestProgramRulePreflightRunsIsolatedCandidate(t *testing.T) {
	if len(xrayArchive) == 0 {
		t.Skip("requires the verified native Xray test fixture")
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureXray(); err != nil {
		t.Fatal(err)
	}
	old, err := parseProfile("socks5://127.0.0.1:19091")
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseProfile("socks5://127.0.0.1:19092")
	if err != nil {
		t.Fatal(err)
	}
	original, _, err := startCore(State{Profiles: []Profile{old}}, []string{old.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer original.stop()
	testExe := filepath.Join(t.TempDir(), "AuditSample.exe")
	if err := os.WriteFile(testExe, []byte("only used as a rule path; never executed"), 0600); err != nil {
		t.Fatal(err)
	}
	preview := State{Profiles: []Profile{old, next}, SelectedProfileID: next.ID, Rules: []Rule{{Path: testExe, ProfileID: next.ID}}}
	calls := 0
	check := func(_ context.Context, port int) bool {
		calls++
		if port == 0 || port == original.ports[old.ID] || !socksReady(port) || !original.alive() {
			t.Fatalf("candidate did not have its own ready port or old Xray stopped: %d", port)
		}
		return false
	}
	err = preflightProgramRuleCandidate(context.Background(), preview, check)
	if calls != 1 || err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("optional probe did not reject unsuccessful candidate: calls=%d err=%v", calls, err)
	}
	if err := preflightProgramRuleCandidate(context.Background(), preview, nil); err != nil {
		t.Fatal(err)
	}
	if hasJournal() || !original.alive() || !socksReady(original.ports[old.ID]) {
		t.Fatal("preflight changed active routes")
	}
	onDisk, err := os.ReadDir(filepath.Join(protectedDir(), "runtime"))
	if err != nil || len(onDisk) != 1 || onDisk[0].Name() != filepath.Base(original.dir) {
		t.Fatalf("candidate runtime was not removed: %v, %v", onDisk, err)
	}
}

func TestReconnectPreflightRefusesForeignFilterConfig(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	p := filepath.Join(protectedDir(), "app-config.json")
	owned := []byte(`{"dns":{"mode":"Direct"},"proxies":[{"socks5ProxyEndpoint":"127.0.0.1:1234","includeChildren":false}]}`)
	normalized := []byte(`{"proxies":[{"socks5ProxyEndpoint":"127.0.0.1:1234","tlsAllowInvalidCertificate":false}],"dns":{"mode":"Direct","proxyId":null,"serverOverride":null}}`)
	original := []byte(`{"other":"pre-existing"}`)
	j := journal{ConfigPath: p, OldExists: true, Old: original, NewHash: hash(owned), NormalizedHash: hash(comparableFilterConfig(owned))}
	if err := atomicWrite(journalPath(), jsonBytes(j)); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{owned, normalized} {
		if err := atomicWrite(p, data); err != nil {
			t.Fatal(err)
		}
		got, err := activeRuleFilterBaseline(p)
		if err != nil || got != appUpdateFilterDigest(p, true, original) {
			t.Fatalf("owned config rejected: %v", err)
		}
	}
	foreign := []byte(strings.ReplaceAll(string(normalized), ":1234", ":4321"))
	if err := atomicWrite(p, foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := activeRuleFilterBaseline(p); err == nil {
		t.Fatal("preflight accepted another tool's settings")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(foreign) {
		t.Fatal("preflight rewrote external configuration")
	}
	if _, err := os.Stat(journalPath()); err != nil {
		t.Fatal("preflight removed the recovery record")
	}
}
