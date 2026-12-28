//go:build windows

package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPortableResetArgs(t *testing.T) {
	for _, c := range []struct {
		args                    []string
		recognized, plan, valid bool
	}{
		{nil, false, false, false}, {[]string{"--startup"}, false, false, false},
		{[]string{appPortableResetPlanFlag}, true, true, true}, {[]string{appPortableResetFlag}, true, false, true},
		{[]string{appPortableResetFlag, "--yes"}, true, false, false},
		{[]string{"--startup", appPortableResetPlanFlag}, true, true, false},
		{[]string{"--xproxy-portable-reset-all-users"}, true, false, false},
		{[]string{"--XPROXY-PORTABLE-RESET"}, true, false, false},
	} {
		r, p, v := appPortableResetArgs(c.args)
		if r != c.recognized || p != c.plan || v != c.valid {
			t.Fatalf("%v: %v %v %v", c.args, r, p, v)
		}
	}
}

func TestPortableResetConfirmationBoundary(t *testing.T) {
	sentinel := errors.New("mock")
	cases := []struct {
		name                                             string
		plan, admin, choose, purge, confirm, drift, fail bool
		want                                             int
		rescan, writes                                   int
	}{
		{"plan without admin", true, false, false, false, false, false, false, 0, 1, 0},
		{"admin unavailable", false, false, false, false, false, false, false, 1, 0, 0},
		{"cancel before profile choice", false, true, false, false, false, false, false, 3, 1, 0},
		{"decline irreversible step", false, true, true, true, false, false, false, 3, 1, 0},
		{"capture changed", false, true, true, true, true, true, false, 1, 2, 0},
		{"confirmed preserve profiles", false, true, true, false, true, false, false, 0, 2, 1},
		{"confirmed purge profiles", false, true, true, true, true, false, false, 0, 2, 1},
		{"partial failure", false, true, true, true, true, false, true, 1, 2, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, w, choices, confirm, elevated := 0, 0, 0, 0, 0
			held, acquired, released := false, 0, 0
			ui := func() {
				if held {
					t.Fatal("modal UI while idle locks are held")
				}
			}
			var messages []string
			o := appPortableResetOps{lock: func() (func(), error) {
				if held || acquired > 0 && (confirm != 1 || !c.confirm || elevated != 2) {
					t.Fatal("unapproved execution lock")
				}
				held = true
				acquired++
				return func() {
					if !held {
						t.Fatal("lock twice released")
					}
					held = false
					released++
				}, nil
			}, observe: func() (appPortableResetSnapshot, error) {
				if !held {
					t.Fatal("snapshot outside lock")
				}
				n++
				p := appPortableResetSnapshot{base: "base", machine: appLegacyCleanupPlanState{sid: "verified", remove: []string{"owned files"}}}
				if n == 2 && c.drift {
					p.machine.sid = "other"
				}
				return p, nil
			},
				elevated: func() bool { ui(); elevated++; return c.admin }, chooseProfiles: func() (bool, bool) { ui(); choices++; return c.purge, c.choose },
				confirm: func(details string) bool {
					ui()
					confirm++
					if !strings.Contains(details, "owned files") {
						t.Fatal("missing bounded inventory")
					}
					if c.purge != strings.Contains(details, "Будут удалены только подтверждённые файлы этой учётной записи") {
						t.Fatal("profile scope not explicit")
					}
					return c.confirm
				},
				execute: func(p appPortableResetSnapshot, purge bool) (string, error) {
					w++
					if !held || acquired != 2 || n != 2 || confirm != 1 || p.machine.sid != "verified" || purge != c.purge {
						t.Fatal("execution escaped confirmation")
					}
					if c.fail {
						return "partial", sentinel
					}
					return "completed", nil
				},
				show: func(s string) { ui(); messages = append(messages, s) },
			}
			code, err := appPortableResetRun(c.plan, o)
			if held || acquired != released || acquired != c.rescan || code != c.want || n != c.rescan || w != c.writes || (err != nil) != (code == 1) {
				t.Fatalf("code=%d err=%v observes=%d effects=%d", code, err, n, w)
			}
			if c.plan && (elevated != 0 || confirm != 0 || choices != 0 || len(messages) != 1 || !strings.Contains(messages[0], "ТОЛЬКО ПРОСМОТР")) {
				t.Fatal("preview was not strictly read-only")
			}
			if c.drift && !errors.Is(err, errPortableResetChanged) {
				t.Fatal(err)
			}
			if c.fail && (!errors.Is(err, sentinel) || !reflect.DeepEqual(messages, []string{"partial"})) {
				t.Fatal("partial failure presented as success")
			}
		})
	}
}

func TestPortableResetReadFailureNeverFallsBack(t *testing.T) {
	for at := 1; at <= 2; at++ {
		n := 0
		held := false
		ops := appPortableResetOps{lock: func() (func(), error) {
			if held {
				t.Fatal("reentrant lock")
			}
			held = true
			return func() { held = false }, nil
		}, observe: func() (appPortableResetSnapshot, error) {
			if !held {
				t.Fatal("snapshot outside lock")
			}
			n++
			if n == at {
				return appPortableResetSnapshot{}, errors.New("inaccessible")
			}
			return appPortableResetSnapshot{}, nil
		}, elevated: func() bool { return true }, chooseProfiles: func() (bool, bool) { return true, true }, confirm: func(string) bool { return true }, execute: func(appPortableResetSnapshot, bool) (string, error) {
			t.Fatal("effect after read failure")
			return "", nil
		}, show: func(string) {}}
		code, e := appPortableResetRun(false, ops)
		if code != 1 || e == nil || held {
			t.Fatal("failed observation did not halt")
		}
	}
}

func TestPortableResetPreviewPreservesUnknownAndSource(t *testing.T) {
	p := appPortableResetSnapshot{previousHelper: true, machine: appLegacyCleanupPlanState{retain: []string{"unknown-file"}}}
	for _, purge := range []bool{false, true} {
		d := p.description(purge)
		for _, s := range []string{"unknown-file", "0.7.43", "вручную", "другие аккаунты"} {
			if !strings.Contains(d, s) {
				t.Fatalf("missing %q", s)
			}
		}
	}
}

func TestPortableResetPairOwnOrPreserve(t *testing.T) {
	type C struct {
		name                                                                                                  string
		foreign, changedReceipt, changedImage, missingProof, task, taskAfter, orphan, failHelper, failReceipt bool
		calls                                                                                                 string
		succeed                                                                                               bool
	}
	for _, c := range []C{
		{name: "owned protected pair", calls: "EXE,receipt", succeed: true},
		{name: "other SID", foreign: true},
		{name: "changed receipt", changedReceipt: true},
		{name: "different image identity", changedImage: true},
		{name: "missing or unsafe ACL", missingProof: true},
		{name: "foreign or active task", task: true},
		{name: "task recreated after helper", taskAfter: true, calls: "EXE"},
		{name: "receipt-only retry", orphan: true, calls: "receipt", succeed: true},
		{name: "locked helper", failHelper: true, calls: "EXE"},
		{name: "locked receipt reports incomplete", failReceipt: true, calls: "EXE,receipt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := appPortableResetPair{sid: "owner", base: "fixed", target: "fixed-protected-helper", present: !c.orphan}
			p.receipt.identity.FileIndexLow = 3
			p.receipt.digest[0] = 4
			p.exe.FileIndexLow = 5
			n := 0
			var calls []string
			o := appPortableResetPairOps{sid: func() (string, error) {
				if c.foreign {
					return "other", nil
				}
				return "owner", nil
			}, read: func(sid string) (*appPortableResetPair, error) {
				if c.missingProof {
					return nil, errors.New("cannot establish ownership")
				}
				q := p
				if c.changedReceipt {
					q.receipt.digest[0]++
				}
				if c.changedImage {
					q.exe.FileIndexLow++
				}
				return &q, nil
			},
				absent: func(sid string) bool { n++; return sid == "owner" && !c.task && !(c.taskAfter && n >= 2) },
				removeHelper: func(x appPortableResetPair, _ func() bool) error {
					calls = append(calls, "EXE")
					if !reflect.DeepEqual(x, p) {
						t.Fatal("wrong helper")
					}
					if c.failHelper {
						return errors.New("locked")
					}
					return nil
				},
				removeReceipt: func(x appPortableResetPair, _ func() bool) error {
					calls = append(calls, "receipt")
					if !reflect.DeepEqual(x, p) {
						t.Fatal("wrong receipt")
					}
					if c.failReceipt {
						return errors.New("locked")
					}
					return nil
				},
			}
			err := appPortableResetDeletePairWith(p, o)
			if (err == nil) != c.succeed || strings.Join(calls, ",") != c.calls {
				t.Fatalf("err=%v calls=%v", err, calls)
			}
		})
	}
}

func TestPortableResetProfilePreviewNotContradictory(t *testing.T) {
	note := "Профили, пароли и настройки текущей учётной записи"
	retained := appLegacyCleanupCoreDisplayRetain([]string{note, "Чужие файлы"}, appLegacyCleanupStartupCopyPlan{})
	s := appPortableResetSnapshot{machine: appLegacyCleanupPlanState{retain: retained}}
	d := s.description(true)
	if strings.Contains(d, note) || !strings.Contains(d, "Чужие файлы") || !strings.Contains(d, "Будут удалены только подтверждённые файлы этой учётной записи") {
		t.Fatal(d)
	}
}

func TestPortableResetCustomLegacyRootDoesNotHideCanonicalHelper(t *testing.T) {
	for _, c := range []struct {
		name                       string
		known, task, pair, missing bool
		wanted, retained           bool
	}{
		{"custom plus owned canonical helper", true, true, true, false, true, false},
		{"custom plus foreign helper", true, false, true, false, false, true},
		{"custom plus wrong pair", true, true, false, false, false, true},
		{"no canonical leftovers", true, false, false, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := appPortableResetSnapshot{machine: appLegacyCleanupPlanState{startupCopyProtected: appLegacyCleanupStartupCopyPlan{path: "old-install-drive", keptKnown: c.known, Retain: []string{"legacy"}}, retain: []string{"legacy"}}}
			s.observeCanonicalPair("canonical", func() bool { return c.task }, func() (*appPortableResetPair, error) {
				target := "other"
				if c.pair {
					target = "canonical"
				}
				return &appPortableResetPair{target: target}, nil
			}, func() bool { return !c.missing })
			if (s.pair != nil) != c.wanted || s.separateUnverified != c.retained || s.machine.startupCopyProtected.path != "old-install-drive" || s.machine.retain[0] != "legacy" {
				t.Fatal("mixed independent cleanup scopes")
			}
		})
	}
}

func TestPortableResetBusyAfterUserInteractionNeverMutates(t *testing.T) {
	for _, c := range []struct {
		name            string
		failLock        int
		loseAdmin       bool
		want            error
		locks, observes int
	}{
		{"snapshot unavailable", 1, false, errPortableResetBusy, 1, 0},
		{"app launched while confirming", 2, false, errPortableResetBusy, 2, 1},
		{"token changed before execution", 0, true, errPortableResetAdmin, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, observed, admins := 0, 0, 0
			held := false
			o := appPortableResetOps{
				lock: func() (func(), error) {
					n++
					if n == c.failLock {
						return nil, errPortableResetBusy
					}
					if held {
						t.Fatal("already locked")
					}
					held = true
					return func() { held = false }, nil
				},
				elevated: func() bool { admins++; return !c.loseAdmin || admins == 1 },
				observe: func() (appPortableResetSnapshot, error) {
					if !held {
						t.Fatal("unlocked observation")
					}
					observed++
					return appPortableResetSnapshot{}, nil
				},
				chooseProfiles: func() (bool, bool) {
					if held {
						t.Fatal("held while deciding")
					}
					return true, true
				},
				confirm: func(string) bool {
					if held {
						t.Fatal("held while confirming")
					}
					return true
				},
				execute: func(appPortableResetSnapshot, bool) (string, error) {
					t.Fatal("mutated without fresh locked consent")
					return "", nil
				},
				show: func(string) {
					if held {
						t.Fatal("held while reporting")
					}
				},
			}
			code, e := appPortableResetRun(false, o)
			if code != 1 || !errors.Is(e, c.want) || held || n != c.locks || observed != c.observes {
				t.Fatalf("code=%d error=%v locks=%d observations=%d", code, e, n, observed)
			}
		})
	}
}

func TestPortableResetPartialMachineReportShowsActualStepsNotProposalOrRawError(t *testing.T) {
	rawErr := errors.New("secret-private-value C:\\Users\\Personal\\credentials")
	done, err := appLegacyCleanupRunSteps(appLegacyCleanupSteps{
		identity:     func() error { return nil },
		machineScope: func() error { return nil },
		filter:       func() error { return nil },
		core:         func() error { return rawErr },
		startup:      func() error { t.Fatal("ran a later step after failure"); return nil },
	}, appLegacyCleanupVendorStep{})
	if !errors.Is(err, rawErr) {
		t.Fatal("partial failure lost")
	}
	text, e := appLegacyCleanupMachineResult(appLegacyCleanupPlanState{startupRetained: true}, "ПЛАН: только предполагаемое удаление\nРезультат:\n"+done, err)
	report := appPortableResetMachineReport(text, e)
	for _, want := range []string{"Встроенный сетевой фильтр: проверенная часть обработана.", "Этап, на котором очистка остановлена: Локальные данные и компоненты XProxy.", "Удаление задачи автозапуска текущей учётной записи не подтверждено.", "Личные профили не удалены.", "Часть файлов могла быть удалена до ошибки."} {
		if !strings.Contains(report, want) {
			t.Fatalf("missing %q in %s", want, report)
		}
	}
	for _, forbidden := range []string{"ПЛАН:", "secret-private-value", "credentials", "Задача автозапуска текущей учётной записи: проверенная часть обработана.", "Личные профили: удалены."} {
		if strings.Contains(report, forbidden) {
			t.Fatalf("unsafe or misleading %q", forbidden)
		}
	}
	report = appPortableResetMachineReport("план без результата", rawErr)
	if !strings.Contains(report, "Завершение ни одного этапа не подтверждено.") || strings.Contains(report, rawErr.Error()) {
		t.Fatal(report)
	}
}
