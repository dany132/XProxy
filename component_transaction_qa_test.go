package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

type componentTransactionQAScenario struct {
	name     string
	active   bool
	empty    bool
	fail     map[string]string
	cancelAt string
	want     []string
	errText  []string
}

type componentTransactionQAFixture struct {
	trace         []string
	scenario      componentTransactionQAScenario
	cancelled     bool
	recovering    bool
	stops, starts int
}

func (f *componentTransactionQAFixture) record(name string) error {
	f.trace = append(f.trace, name)
	if strings.HasPrefix(name, "restore-") {
		f.recovering = true
	}
	if name == f.scenario.cancelAt {
		f.cancelled = true
	}
	if message := f.scenario.fail[name]; message != "" {
		return errors.New(message)
	}
	return nil
}

func (f *componentTransactionQAFixture) step(name string) componentUpdateStep {
	return componentUpdateStep{
		name:     name,
		activate: func() error { return f.record("install-" + name) },
		verify:   func() error { return f.record("verify-" + name) },
		rollback: func() error { return f.record("restore-" + name) },
		commit:   func() error { return f.record("commit-" + name) },
	}
}

func (f *componentTransactionQAFixture) hooks() componentTransactionHooks {
	return componentTransactionHooks{
		preflight: func() error { return f.record("ownership") },
		stop: func() error {
			f.stops++
			if f.stops == 1 {
				return f.record("stop-original")
			}
			if f.stops == 2 {
				return f.record("stop-after-start")
			}
			return f.record("stop-again")
		},
		start: func() error {
			f.starts++
			if f.starts == 1 {
				return f.record("start-first")
			}
			return f.record("start-second")
		},
		verify: func() error {
			if f.recovering {
				return f.record("verify-recovery")
			}
			return f.record("verify-route")
		},
		cancelled: func() bool { return f.cancelled },
	}
}

// Unit tests exercise the production transaction with fault injection, without
// touching SCM, WinINet, the network, or any real component packages.
func TestComponentUpdateTransactionFailureMatrix(t *testing.T) {
	run := []componentTransactionQAScenario{
		{
			name:   "no component needs updating",
			active: true, empty: true,
		},
		{
			name: "offline installation must not connect",
			want: []string{"ownership", "install-xray", "install-geodata", "commit-xray", "commit-geodata"},
		},
		{
			name:   "active success restarts and checks ownership before commit",
			active: true,
			want:   []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "commit-xray", "commit-geodata"},
		},
		{
			name:   "ownership changed after staging",
			active: true, fail: map[string]string{"ownership": "foreign lease"},
			want: []string{"ownership"}, errText: []string{"foreign lease"},
		},
		{
			name:   "original stop left an unresolved journal",
			active: true, fail: map[string]string{"stop-original": "proxy restore failed"},
			want: []string{"ownership", "stop-original"}, errText: []string{"proxy restore failed"},
		},
		{
			name:   "first install could have made partial writes",
			active: true, fail: map[string]string{"install-xray": "partial core write"},
			want:    []string{"ownership", "stop-original", "install-xray", "restore-xray", "start-first", "verify-recovery"},
			errText: []string{"partial core write"},
		},
		{
			name:   "second install failure rolls back in reverse",
			active: true, fail: map[string]string{"install-geodata": "partial catalog write"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "restore-geodata", "restore-xray", "start-first", "verify-recovery"},
			errText: []string{"partial catalog write"},
		},
		{
			name:    "offline second install failure stays offline",
			fail:    map[string]string{"install-geodata": "partial catalog write"},
			want:    []string{"ownership", "install-xray", "install-geodata", "restore-geodata", "restore-xray"},
			errText: []string{"partial catalog write"},
		},
		{
			name:   "new start may have acquired proxy and failed afterward",
			active: true, fail: map[string]string{"start-first": "candidate start failed"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"candidate start failed"},
		},
		{
			name:   "active proxy lease is lost after candidate launch",
			active: true, fail: map[string]string{"verify-route": "proxy changed before commit"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"proxy changed before commit"},
		},
		{
			name:   "candidate used fallback instead of the installed version",
			active: true, fail: map[string]string{"verify-xray": "unexpected Xray fallback"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"unexpected Xray fallback"},
		},
		{
			name:   "bad post-activation catalog rolls back",
			active: true, fail: map[string]string{"verify-geodata": "catalog read failed"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"catalog read failed"},
		},
		{
			name:   "failed trial cleanup blocks file rollback and second launch",
			active: true, fail: map[string]string{"start-first": "candidate start failed", "stop-after-start": "candidate still holds external settings"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "stop-after-start"},
			errText: []string{"candidate start failed", "candidate still holds external settings"},
		},
		{
			name:   "file rollback failure prevents reconnect",
			active: true, fail: map[string]string{"install-geodata": "partial catalog write", "restore-geodata": "cannot restore old catalog"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "restore-geodata", "restore-xray"},
			errText: []string{"partial catalog write", "cannot restore old catalog"},
		},
		{
			name:   "commit failed while release was still reversible",
			active: true, fail: map[string]string{"commit-xray": "cannot persist candidate"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "commit-xray", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"cannot persist candidate"},
		},
		{
			name:    "old reconnect also fails and must be cleaned up",
			active:  true,
			fail:    map[string]string{"verify-route": "new route not ready", "start-second": "old route not ready"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "stop-again"},
			errText: []string{"new route not ready", "old route not ready"},
		},
		{
			name:    "failed old ownership check avoids keeping a misleading active state",
			active:  true,
			fail:    map[string]string{"install-geodata": "partial catalog write", "verify-recovery": "old WinINet lease not acquired", "stop-after-start": "old proxy settings undeclared"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "restore-geodata", "restore-xray", "start-first", "verify-recovery", "stop-after-start"},
			errText: []string{"partial catalog write", "old WinINet lease not acquired", "old proxy settings undeclared"},
		},
		{
			name:    "earlier reversible commit rolled back when later commit fails",
			active:  true,
			fail:    map[string]string{"commit-geodata": "second commit failed"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "commit-xray", "commit-geodata", "stop-after-start", "restore-geodata", "restore-xray", "start-second", "verify-recovery"},
			errText: []string{"second commit failed"},
		},
	}
	for _, tc := range run {
		t.Run(tc.name, func(t *testing.T) {
			f := componentTransactionQAFixture{scenario: tc}
			var steps []componentUpdateStep
			if !tc.empty {
				steps = []componentUpdateStep{f.step("xray"), f.step("geodata")}
			}
			err := applyComponentTransaction(steps, tc.active, f.hooks())
			if len(tc.errText) == 0 && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, msg := range tc.errText {
				if err == nil || !strings.Contains(err.Error(), msg) {
					t.Errorf("error %v should include %q", err, msg)
				}
			}
			if !reflect.DeepEqual(f.trace, tc.want) {
				t.Errorf("stages = %v; want %v", f.trace, tc.want)
			}
		})
	}
}

func TestComponentUpdateTransactionStopWins(t *testing.T) {
	run := []componentTransactionQAScenario{
		{
			name:   "cancel immediately after checking ownership",
			active: true, cancelAt: "ownership",
			want: []string{"ownership"},
		},
		{
			name:   "cancel after original stopped",
			active: true, cancelAt: "stop-original",
			want: []string{"ownership", "stop-original"},
		},
		{
			name:   "cancel after first install",
			active: true, cancelAt: "install-xray",
			want: []string{"ownership", "stop-original", "install-xray", "restore-xray"},
		},
		{
			name:   "cancel while new session starts",
			active: true, cancelAt: "start-first",
			want: []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "stop-after-start", "restore-geodata", "restore-xray"},
		},
		{
			name:   "cancel during last precommit check",
			active: true, cancelAt: "verify-geodata",
			want: []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "stop-after-start", "restore-geodata", "restore-xray"},
		},
		{
			name:   "cancel while restoring original session",
			active: true, fail: map[string]string{"install-geodata": "partial catalog write"}, cancelAt: "start-first",
			want: []string{"ownership", "stop-original", "install-xray", "install-geodata", "restore-geodata", "restore-xray", "start-first", "stop-after-start"},
		},
		{
			name:   "cancel after partial commit while still reversible",
			active: true, cancelAt: "commit-xray",
			want: []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "verify-route", "verify-xray", "verify-geodata", "commit-xray", "stop-after-start", "restore-geodata", "restore-xray"},
		},
		{
			name:   "cancel with lingering candidate leaves files untouched",
			active: true, cancelAt: "start-first", fail: map[string]string{"stop-after-start": "candidate still held"},
			want:    []string{"ownership", "stop-original", "install-xray", "install-geodata", "start-first", "stop-after-start"},
			errText: []string{"candidate still held"},
		},
	}
	for _, tc := range run {
		t.Run(tc.name, func(t *testing.T) {
			f := componentTransactionQAFixture{scenario: tc}
			steps := []componentUpdateStep{f.step("xray"), f.step("geodata")}
			err := applyComponentTransaction(steps, tc.active, f.hooks())
			if !errors.Is(err, errComponentUpdateCancelled) {
				t.Errorf("error = %v; want cancellation", err)
			}
			for _, msg := range tc.errText {
				if err == nil || !strings.Contains(err.Error(), msg) {
					t.Errorf("error %v should include %q", err, msg)
				}
			}
			if !reflect.DeepEqual(f.trace, tc.want) {
				t.Errorf("stages = %v; want %v", f.trace, tc.want)
			}
		})
	}
}

func TestComponentUpdateTransactionRejectsUnusablePlanBeforeStop(t *testing.T) {
	f := componentTransactionQAFixture{}
	h := f.hooks()
	step := f.step("not reversible")
	step.rollback = nil
	if err := applyComponentTransaction([]componentUpdateStep{step}, true, h); err == nil || len(f.trace) != 0 {
		t.Fatalf("plan without rollback: stages = %v, error = %v", f.trace, err)
	}
	h.start = nil
	if err := applyComponentTransaction([]componentUpdateStep{f.step("xray")}, true, h); err == nil || len(f.trace) != 0 {
		t.Fatalf("active plan without restart: stages = %v, error = %v", f.trace, err)
	}
	f.cancelled = true
	if err := applyComponentTransaction([]componentUpdateStep{f.step("xray")}, true, f.hooks()); !errors.Is(err, errComponentUpdateCancelled) || len(f.trace) != 0 {
		t.Fatalf("cancelled plan: stages = %v, error = %v", f.trace, err)
	}
}

func TestComponentPreparationGateOnlyCancelsBeforeSwitch(t *testing.T) {
	var cancelled, switched componentPreparationGate
	if !cancelled.cancelPreparation() || cancelled.beginSwitch() {
		t.Fatal("a cancelled download could still proceed to switching")
	}
	if !switched.beginSwitch() || switched.cancelPreparation() {
		t.Fatal("the preparation cancel button could interrupt the active switch")
	}
	for i := 0; i < 50; i++ {
		var racing componentPreparationGate
		outcomes := make(chan bool, 2)
		go func() { outcomes <- racing.beginSwitch() }()
		go func() { outcomes <- racing.cancelPreparation() }()
		if (<-outcomes) == (<-outcomes) {
			t.Fatal("switch and download cancel were not mutually exclusive")
		}
	}
}
