package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestAppLegacyVendorOnlyVerifiedOrderedTransactions(t *testing.T) {
	proxi := appLegacyVendorObservation{eligible: true, key: "proxifyre-key"}
	ndis := appLegacyVendorObservation{eligible: true, key: "ndis-key"}
	ndisWithDependents := appLegacyVendorObservation{key: "ndis-key", reason: "Зависимая служба"}
	unknown := appLegacyVendorObservation{reason: "Чужой пакет"}
	absent := appLegacyVendorObservation{absent: true}
	failed := errors.New("fixture failure")
	for _, tt := range []struct {
		name                                     string
		proxi, driver                            []appLegacyVendorObservation
		proxiErr, driverErr                      error
		proxiReboot, driverReboot, driverRemoved bool
		wantError, wantReboot                    bool
		wantTrace, wantRemoved                   []string
	}{
		{"both exact in order", []appLegacyVendorObservation{proxi, proxi, absent}, []appLegacyVendorObservation{ndisWithDependents, ndis, absent}, nil, nil, false, false, true, false, false, []string{"guard", "check-proxi", "remove-proxi", "check-proxi", "guard", "check-driver", "remove-driver", "check-driver"}, []string{appLegacyProxiLabel, appLegacyNDISLabel}},
		{"only exact NDIS", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndis, ndis, absent}, nil, nil, false, false, true, false, false, []string{"guard", "check-proxi", "guard", "check-driver", "remove-driver", "check-driver"}, []string{appLegacyNDISLabel}},
		{"unknown Proxi blocks driver", []appLegacyVendorObservation{unknown, unknown}, []appLegacyVendorObservation{ndis}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi"}, nil},
		{"unknown initial Proxi not reclassified concurrently", []appLegacyVendorObservation{unknown, absent}, []appLegacyVendorObservation{ndis}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi"}, nil},
		{"uncertain vendor postcheck blocks driver", []appLegacyVendorObservation{proxi, proxi, unknown}, []appLegacyVendorObservation{ndis}, nil, nil, false, false, false, true, false, []string{"guard", "check-proxi", "remove-proxi", "check-proxi"}, nil},
		{"vendor error blocks driver", []appLegacyVendorObservation{proxi, proxi}, []appLegacyVendorObservation{ndis}, failed, nil, false, false, false, true, false, []string{"guard", "check-proxi", "remove-proxi"}, nil},
		{"vendor reboot blocks driver", []appLegacyVendorObservation{proxi, proxi}, []appLegacyVendorObservation{ndis}, nil, nil, true, false, false, false, true, []string{"guard", "check-proxi", "remove-proxi"}, nil},
		{"driver dependents remain", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndisWithDependents, ndisWithDependents}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi", "guard", "check-driver"}, nil},
		{"different driver installed", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndis, {key: "other-driver", eligible: true}}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi", "guard", "check-driver"}, nil},
		{"no matching driver in original plan", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{unknown, ndis}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi", "guard", "check-driver"}, nil},
		{"OS installer asks for reboot", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndis, ndis}, nil, nil, false, true, false, false, true, []string{"guard", "check-proxi", "guard", "check-driver", "remove-driver"}, nil},
		{"driver uninstall opts out", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndis, ndis}, nil, nil, false, false, false, false, false, []string{"guard", "check-proxi", "guard", "check-driver", "remove-driver"}, nil},
		{"uninstaller may not claim postcheck residue removed", []appLegacyVendorObservation{absent, absent}, []appLegacyVendorObservation{ndis, ndis, ndis}, nil, nil, false, false, true, true, false, []string{"guard", "check-proxi", "guard", "check-driver", "remove-driver", "check-driver"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var trace []string
			pi, di := 0, 0
			ops := appLegacyVendorOperations{
				guard: func() error { trace = append(trace, "guard"); return nil },
				proxi: func() (appLegacyVendorObservation, error) {
					trace = append(trace, "check-proxi")
					if pi >= len(tt.proxi) {
						t.Fatal("unexpected ProxiFyre check")
					}
					o := tt.proxi[pi]
					pi++
					return o, nil
				},
				driver: func() (appLegacyVendorObservation, error) {
					trace = append(trace, "check-driver")
					if di >= len(tt.driver) {
						t.Fatal("unexpected driver check")
					}
					o := tt.driver[di]
					di++
					return o, nil
				},
				sameDriver: func(a, b appLegacyVendorObservation) bool { return a.key != "" && a.key == b.key },
				removeProxi: func(_ context.Context, s string) (bool, []string, error) {
					trace = append(trace, "remove-proxi")
					if s != proxi.key {
						t.Fatal("wrong ProxiFyre target")
					}
					return tt.proxiReboot, nil, tt.proxiErr
				},
				removeDriver: func(_ context.Context, s appLegacyVendorObservation) (bool, bool, []string, error) {
					trace = append(trace, "remove-driver")
					if s.key != ndis.key {
						t.Fatal("wrong NDISRD target")
					}
					return tt.driverRemoved, tt.driverReboot, nil, tt.driverErr
				},
			}
			plan, err := appLegacyVendorPlanWith(ops)
			if err != nil || !reflect.DeepEqual(trace, []string{"check-proxi", "check-driver"}) {
				t.Fatalf("plan not read-only: %v %v", trace, err)
			}
			trace = nil
			got, err := appLegacyVendorExecuteWith(context.Background(), plan, ops)
			if (err != nil) != tt.wantError || got.Reboot != tt.wantReboot || !reflect.DeepEqual(got.Removed, tt.wantRemoved) || !reflect.DeepEqual(trace, tt.wantTrace) {
				t.Fatalf("outcome=%+v err=%v trace=%v want trace=%v", got, err, trace, tt.wantTrace)
			}
		})
	}
}

func TestAppLegacyVendorCleanupStopsBeforeMutationIfJournalNotRestored(t *testing.T) {
	blocked := errors.New("unsafe WinINet restoration")
	ops := appLegacyVendorOperations{
		guard: func() error { return blocked },
		proxi: func() (appLegacyVendorObservation, error) {
			t.Fatal("queried ProxiFyre after guard failed")
			return appLegacyVendorObservation{}, nil
		},
		driver: func() (appLegacyVendorObservation, error) {
			t.Fatal("queried NDISRD after guard failed")
			return appLegacyVendorObservation{}, nil
		},
		sameDriver: func(a, b appLegacyVendorObservation) bool {
			t.Fatal("compared driver after guard failed")
			return false
		},
		removeProxi: func(context.Context, string) (bool, []string, error) {
			t.Fatal("ran ProxiFyre")
			return false, nil, nil
		},
		removeDriver: func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error) {
			t.Fatal("ran NDISRD")
			return false, false, nil, nil
		},
	}
	if got, err := appLegacyVendorExecuteWith(context.Background(), appLegacyCleanupVendorPlanState{}, ops); !errors.Is(err, blocked) || len(got.Removed) != 0 {
		t.Fatalf("unexpected result %+v %v", got, err)
	}
}

func TestAppLegacyVendorStagesBothBeforeConnectionCanChange(t *testing.T) {
	proxi := appLegacyVendorObservation{eligible: true, key: "proxifyre-key"}
	ndis := appLegacyVendorObservation{eligible: true, key: "ndis-key"}
	absent := appLegacyVendorObservation{absent: true}
	var trace []string
	var offline, proxiRemoved, ndisRemoved bool
	ops := appLegacyVendorOperations{
		guard: func() error { return nil },
		proxi: func() (appLegacyVendorObservation, error) {
			if proxiRemoved {
				return absent, nil
			}
			return proxi, nil
		},
		driver: func() (appLegacyVendorObservation, error) {
			if ndisRemoved {
				return absent, nil
			}
			return ndis, nil
		},
		sameDriver: func(a, b appLegacyVendorObservation) bool { return a.key != "" && a.key == b.key },
		removeProxi: func(context.Context, string) (bool, []string, error) {
			t.Fatal("late ProxiFyre download/execution fallback")
			return false, nil, nil
		},
		removeDriver: func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error) {
			t.Fatal("late NDISRD download/execution fallback")
			return false, false, nil, nil
		},
	}
	stager := appLegacyVendorPrepareOperations{
		proxi: func(_ context.Context, key string) (func(context.Context, string) (bool, []string, error), func(), error) {
			if offline || key != proxi.key {
				t.Fatal("ProxiFyre staging after connectivity changed or wrong key")
			}
			trace = append(trace, "fetch+verify-proxi")
			return func(_ context.Context, key string) (bool, []string, error) {
				if !offline || key != proxi.key {
					t.Fatal("ran ProxiFyre while staging or wrong key")
				}
				proxiRemoved = true
				trace = append(trace, "run-staged-proxi")
				return false, nil, nil
			}, func() { trace = append(trace, "close-proxi") }, nil
		},
		driver: func(_ context.Context, o appLegacyVendorObservation) (func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error), func(), error) {
			if offline || o.key != ndis.key {
				t.Fatal("driver staging after connectivity changed or wrong key")
			}
			trace = append(trace, "fetch+verify-ndis")
			return func(_ context.Context, o appLegacyVendorObservation) (bool, bool, []string, error) {
				if !offline || !proxiRemoved || o.key != ndis.key {
					t.Fatal("NDISRD ran before ProxiFyre was gone or wrong key")
				}
				ndisRemoved = true
				trace = append(trace, "run-staged-ndis")
				return true, false, nil, nil
			}, func() { trace = append(trace, "close-ndis") }, nil
		},
	}
	p, err := appLegacyVendorPlanWith(ops)
	if err != nil || len(trace) != 0 {
		t.Fatalf("dry run staged a package: %v %v", trace, err)
	}
	run, close, err := appLegacyVendorPrepareWith(context.Background(), p, ops, stager)
	if err != nil || !reflect.DeepEqual(trace, []string{"fetch+verify-proxi", "fetch+verify-ndis"}) {
		t.Fatalf("unsafe preparation order: %v %v", trace, err)
	}
	offline = true
	trace = append(trace, "own-cleanup-makes-network-unavailable")
	result, err := run()
	if err != nil || !reflect.DeepEqual(result.Removed, []string{appLegacyProxiLabel, appLegacyNDISLabel}) {
		t.Fatalf("offline execution failed: %+v %v", result, err)
	}
	if _, err := run(); err == nil {
		t.Fatal("prepared execution ran twice")
	}
	close()
	close()
	want := []string{"fetch+verify-proxi", "fetch+verify-ndis", "own-cleanup-makes-network-unavailable", "run-staged-proxi", "run-staged-ndis", "close-ndis", "close-proxi"}
	if !reflect.DeepEqual(trace, want) {
		t.Fatalf("got %v, want %v", trace, want)
	}
}

func TestAppLegacyVendorCannotApplyIfRequiredAssetUnreachable(t *testing.T) {
	var trace []string
	proxi := appLegacyVendorObservation{eligible: true, key: "proxifyre-key"}
	driver := appLegacyVendorObservation{key: "provisional-driver-bytes", reason: "Зависимости будут повторно проверены"}
	cannotDownload := errors.New("fixture: offline")
	ops := appLegacyVendorOperations{
		guard:  func() error { return nil },
		proxi:  func() (appLegacyVendorObservation, error) { return proxi, nil },
		driver: func() (appLegacyVendorObservation, error) { return driver, nil },
	}
	stager := appLegacyVendorPrepareOperations{
		proxi: func(context.Context, string) (func(context.Context, string) (bool, []string, error), func(), error) {
			trace = append(trace, "fetch+verify-proxi")
			return func(context.Context, string) (bool, []string, error) {
					t.Fatal("partial vendor delete before all assets verified")
					return false, nil, nil
				},
				func() { trace = append(trace, "close-proxi") }, nil
		},
		driver: func(_ context.Context, o appLegacyVendorObservation) (func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error), func(), error) {
			if o.key != driver.key || o.eligible {
				t.Fatal("provisional exact identity lost")
			}
			trace = append(trace, "ndis-offline")
			return nil, func() { trace = append(trace, "close-partial-ndis") }, cannotDownload
		},
	}
	p, err := appLegacyVendorPlanWith(ops)
	if err != nil {
		t.Fatal(err)
	}
	run, close, err := appLegacyVendorPrepareWith(context.Background(), p, ops, stager)
	if run != nil || close != nil || !errors.Is(err, cannotDownload) ||
		!reflect.DeepEqual(trace, []string{"fetch+verify-proxi", "ndis-offline", "close-partial-ndis", "close-proxi"}) {
		t.Fatalf("partial preparation did not fail closed: %v %v", trace, err)
	}
}

func TestAppLegacyVendorOnlyBlocksCompletionForProvenRetainedItems(t *testing.T) {
	absent := appLegacyVendorObservation{absent: true}
	knownProxi := appLegacyVendorObservation{key: "exact published", eligible: true}
	busyProxi := appLegacyVendorObservation{key: "exact published", reason: "still busy"}
	knownNDIS := appLegacyVendorObservation{key: "pinned driver", eligible: true}
	foreign := appLegacyVendorObservation{reason: "an unrelated product"}
	for _, tc := range []struct {
		name                      string
		proxi, driver             appLegacyVendorObservation
		reboot, residual, partial bool
	}{
		{"foreign untouched", foreign, foreign, false, false, false},
		{"proven vendor installer still busy", busyProxi, absent, false, false, true},
		{"unrelated vendor blocks a proved driver", foreign, knownNDIS, false, false, true},
		{"vendor requires reboot", knownProxi, absent, true, false, true},
		{"proved driver retains binding", absent, knownNDIS, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var removeProxi, removeDriver int
			ops := appLegacyVendorOperations{
				guard:       func() error { return nil },
				proxi:       func() (appLegacyVendorObservation, error) { return tc.proxi, nil },
				driver:      func() (appLegacyVendorObservation, error) { return tc.driver, nil },
				sameDriver:  func(a, b appLegacyVendorObservation) bool { return a.key != "" && a.key == b.key },
				removeProxi: func(context.Context, string) (bool, []string, error) { removeProxi++; return tc.reboot, nil, nil },
				removeDriver: func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error) {
					removeDriver++
					return !tc.residual, false, []string{"binding retained"}, nil
				},
			}
			plan, err := appLegacyVendorPlanWith(ops)
			if err != nil {
				t.Fatal(err)
			}
			out, err := appLegacyVendorExecuteWith(context.Background(), plan, ops)
			if err != nil || out.Partial != tc.partial {
				t.Fatalf("unexpected result %+v; err=%v", out, err)
			}
			if !tc.proxi.eligible && removeProxi != 0 || !tc.driver.eligible && removeDriver != 0 ||
				tc.proxi.reason == foreign.reason && removeDriver != 0 {
				t.Fatal("partial status changed the deletion allowlist")
			}
		})
	}
}

func TestAppLegacyVendorSamePackageDifferentProofIsNotRemoved(t *testing.T) {
	before := appLegacyVendorObservation{eligible: true, key: "proxifyre-key", proof: "protected-old-location"}
	after := before
	after.proof = "changed-location"
	driver := appLegacyVendorObservation{key: "ndis-key", eligible: true}
	obs := before
	var ops = appLegacyVendorOperations{
		guard:      func() error { return nil },
		proxi:      func() (appLegacyVendorObservation, error) { return obs, nil },
		driver:     func() (appLegacyVendorObservation, error) { return driver, nil },
		sameProxi:  func(a, b appLegacyVendorObservation) bool { return a.proof == b.proof },
		sameDriver: func(a, b appLegacyVendorObservation) bool { return a.key == b.key },
		removeProxi: func(context.Context, string) (bool, []string, error) {
			t.Fatal("cannot remove a different observation of the same ProxiFyre version")
			return false, nil, nil
		},
		removeDriver: func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error) {
			t.Fatal("cannot remove NDISRD while ProxiFyre is ambiguous")
			return false, false, nil, nil
		},
	}
	p, err := appLegacyVendorPlanWith(ops)
	if err != nil {
		t.Fatal(err)
	}
	obs = after
	out, err := appLegacyVendorExecuteWith(context.Background(), p, ops)
	if err != nil || !out.Partial || len(out.Removed) != 0 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}

func TestAppLegacyVendorStartTypeAndProcessReadiness(t *testing.T) {
	for _, tt := range []struct {
		start, delay uint32
		want         bool
	}{
		{2, 0, true}, {2, 1, true}, {3, 0, true}, {4, 0, true},
		{0, 0, false}, {1, 0, false}, {2, 2, false}, {4, 1, false}, {5, 0, false},
	} {
		if got := legacyProxiStartMatches(tt.start, tt.delay); got != tt.want {
			t.Errorf("start %d delay %d: ready=%v want %v", tt.start, tt.delay, got, tt.want)
		}
	}
	for _, tt := range []struct {
		pid     uint32
		engines []uint32
		want    bool
	}{
		{0, nil, true}, {0, []uint32{7}, false},
		{7, []uint32{7}, true}, {7, nil, false}, {7, []uint32{42}, false},
		{7, []uint32{7, 42}, false},
	} {
		if got := legacyProxiProcessesMatch(tt.pid, tt.engines); got != tt.want {
			t.Errorf("service PID %d engine PIDs %v: ready=%v want %v", tt.pid, tt.engines, got, tt.want)
		}
	}
}
