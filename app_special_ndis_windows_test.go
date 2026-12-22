//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func appSpecialNDISFixture() appSpecialNDISObservation {
	return appSpecialNDISObservation{
		product: &appSpecialNDISReceipt{
			identity:     appSpecialNDISMsiIdentity{appSpecialNDISProduct, appSpecialNDISPackage, appSpecialNDISManufacturer, appSpecialNDISVersion, appSpecialNDISMsiTitle, "x64;1033", "1", appSpecialNDISUpgrade},
			localPackage: "fixture-cached.msi", localSHA: strings.Repeat("a", 64),
		},
		driver:     &appSpecialNDISDriver{image: "fixture/canonical/ndisrd.sys", fingerprint: "8623a9c34531cf73de4286ad518b84af03a331c78959769a1ca38723e3258984", kind: 1, start: 1, state: 4},
		driverFile: true,
		binding:    &appSpecialNDISBinding{instance: appSpecialNDISInstance, class: appSpecialNDISClass},
	}
}

func TestSpecialNDISDriverModesGuardExactOwnership(t *testing.T) {
	d := appSpecialNDISFixture()
	msi := appSpecialNDISPlanFrom(d, nil)
	if msi.proof == nil || msi.proof.mode != appSpecialNDISMsi || len(msi.Remove) != 1 || msi.Absent {
		t.Fatalf("exact registered loaded driver: %+v", msi)
	}
	d.product = nil
	orphan := appSpecialNDISPlanFrom(d, nil)
	if orphan.proof == nil || orphan.proof.mode != appSpecialNDISOrphan || len(orphan.Remove) != 1 || appSpecialNDISSameCandidate(msi, orphan) {
		t.Fatalf("orphan should be eligible only as a distinct exact mode: %+v", orphan)
	}
	for name, mutate := range map[string]func(*appSpecialNDISObservation){
		"wrong instance":      func(o *appSpecialNDISObservation) { o.binding.instance.Data1++ },
		"wrong class":         func(o *appSpecialNDISObservation) { o.binding.class.Data1++ },
		"missing binding":     func(o *appSpecialNDISObservation) { o.binding = nil },
		"wrong driver":        func(o *appSpecialNDISObservation) { o.driver.fingerprint = strings.Repeat("0", 64) },
		"wrong kernel layout": func(o *appSpecialNDISObservation) { o.driver.start = 3 },
		"foreign product":     func(o *appSpecialNDISObservation) { o.alternate = true },
		"known client":        func(o *appSpecialNDISObservation) { o.activeClient = true },
		"dependents":          func(o *appSpecialNDISObservation) { o.driver.dependents = true },
		"pending recovery":    func(o *appSpecialNDISObservation) { o.recoveryPending = true },
		"unknown state":       func(o *appSpecialNDISObservation) { o.driver.state = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			o := appSpecialNDISFixture()
			o.product = nil
			mutate(&o)
			blocked := appSpecialNDISPlanFrom(o, nil)
			if blocked.Absent || len(blocked.Remove) != 0 || len(blocked.Retain) == 0 {
				t.Fatalf("unsafe scope accepted: %+v", blocked)
			}
		})
	}
	d = appSpecialNDISFixture()
	d.driver.dependents, d.activeClient = true, true
	before := appSpecialNDISPlanFrom(d, nil)
	if len(before.Remove) != 0 || !appSpecialNDISSameCandidate(before, msi) {
		t.Fatalf("preliminary candidate changed identity with expected dependencies: %+v", before)
	}
	absent := appSpecialNDISPlanFrom(appSpecialNDISObservation{}, nil)
	if !absent.Absent || appSpecialNDISSameCandidate(absent, absent) {
		t.Fatal("absence was treated as a removal candidate")
	}
	unknown := appSpecialNDISPlanFrom(appSpecialNDISObservation{}, errors.New("fixture NetCfg not confirmed"))
	if unknown.Absent || unknown.proof != nil {
		t.Fatal("unknown was treated as absence or ownership")
	}
}

func TestSpecialNDISActionsExactlyScopedAndRechecked(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                              string
		orphan, mismatch, blocked, reboot bool
	}{
		{"official MSI", false, false, false, false},
		{"vendor orphan", true, false, false, false},
		{"identity changes before MSI", false, true, false, false},
		{"new client before NetCfg", true, true, false, false},
		{"missing NDIS identity refuses all effects", true, false, true, false},
		{"official MSI 3010 reports remnants", false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			makeObs := func() appSpecialNDISObservation {
				o := appSpecialNDISFixture()
				if tc.orphan {
					o.product = nil
				}
				if tc.blocked {
					o.binding = nil
				}
				return o
			}
			before := appSpecialNDISPlanFrom(makeObs(), nil)
			var calls []string
			pass := 0
			b := appSpecialNDISBackend{
				scan: func(context.Context) (appSpecialNDISObservation, error) {
					pass++
					if pass == 3 {
						if tc.reboot {
							o := makeObs()
							o.product = nil
							return o, nil
						}
						return appSpecialNDISObservation{}, nil
					}
					o := makeObs()
					if tc.mismatch && pass == 2 {
						if tc.orphan {
							o.activeClient = true
						} else {
							o.product.localSHA = strings.Repeat("b", 64)
						}
					}
					return o, nil
				},
				stageMSI: func(context.Context) (string, func(), error) {
					calls = append(calls, "stage pinned package")
					return "fixture-verified.msi", func() { calls = append(calls, "close source") }, nil
				},
				removeMSI: func(path string) (int, error) {
					if path != "fixture-verified.msi" {
						t.Fatal("unverified fixture source")
					}
					calls = append(calls, "package")
					if tc.reboot {
						return 3010, nil
					}
					return 0, nil
				},
				removeOrphan: func() (int, error) { calls = append(calls, "orphan"); return 0, nil },
			}
			got, err := appSpecialNDISExecuteWith(ctx, before, b)
			switch {
			case tc.blocked:
				if err != nil || pass != 0 || len(calls) != 0 || got.Removed || len(got.Remnants) == 0 {
					t.Fatalf("unverified plan executed: %+v %v %v", got, err, calls)
				}
			case tc.mismatch:
				want := []string{"stage pinned package", "close source"}
				if tc.orphan {
					want = nil
				}
				if err == nil || !reflect.DeepEqual(calls, want) || got.Removed {
					t.Fatalf("changed proof executed an effect: %+v %v %v", got, err, calls)
				}
			case tc.reboot:
				if err != nil || !got.RestartRequired || !got.PackageRemoved || got.Removed || len(got.Remnants) != 3 {
					t.Fatalf("3010/remnants misreported: %+v %v", got, err)
				}
			default:
				want := []string{"stage pinned package", "package", "close source"}
				if tc.orphan {
					want = []string{"orphan"}
				}
				if err != nil || !got.Removed || got.RestartRequired || !reflect.DeepEqual(calls, want) {
					t.Fatalf("wrong actions or report: %+v %v %v", got, err, calls)
				}
			}
		})
	}
}

// Optional exact vendor archive fixture. Opens only the supplied file
// read-only, never Windows Installer's installed product state or mutations.
func TestSpecialNDISOfficialMsiReadOnly(t *testing.T) {
	p := os.Getenv("XPROXY_TEST_NDIS_OFFICIAL_MSI")
	if p == "" {
		t.Skip("no exact official read-only fixture")
	}
	p, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil || int64(len(raw)) != appSpecialNDISSize || hash(raw) != appSpecialNDISSHA {
		t.Fatal("not the exact pinned official package")
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		t.Fatal(err)
	}
	id, err := appSpecialNDISMsiSource(sys, p)
	if err != nil || !id.valid() {
		t.Fatalf("official read-only MSI metadata mismatch: %+v %v", id, err)
	}
}

func TestSpecialNDISPrepareStagesBeforeExpectedDependencyIsRemoved(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"MSI stages early and applies once", "NETCFG needs no download", "changed provenance refuses removal", "new client refuses removal", "stage failure never applies"} {
		t.Run(name, func(t *testing.T) {
			o := appSpecialNDISFixture()
			orphan := name == "NETCFG needs no download"
			if orphan {
				o.product = nil
			}
			o.activeClient, o.driver.dependents = true, true
			initial := appSpecialNDISPlanFrom(o, nil)
			var steps []string
			backend := appSpecialNDISBackend{
				scan: func(context.Context) (appSpecialNDISObservation, error) { return o, nil },
				stageMSI: func(context.Context) (string, func(), error) {
					steps = append(steps, "stage")
					if name == "stage failure never applies" {
						return "", nil, errors.New("fixture download failed")
					}
					return "official.msi", func() { steps = append(steps, "close") }, nil
				},
				removeMSI: func(path string) (int, error) {
					if path != "official.msi" {
						t.Fatal("wrong package")
					}
					steps = append(steps, "MSI")
					o = appSpecialNDISObservation{}
					return 0, nil
				},
				removeOrphan: func() (int, error) {
					steps = append(steps, "NETCFG")
					o = appSpecialNDISObservation{}
					return 0, nil
				},
			}
			apply, cleanup, err := appSpecialNDISPrepareWith(ctx, initial, backend)
			if name == "stage failure never applies" {
				if err == nil || apply != nil || cleanup != nil || !reflect.DeepEqual(steps, []string{"stage"}) {
					t.Fatalf("stage failure proceeded: %v %v", err, steps)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if (orphan && len(steps) != 0) || (!orphan && !reflect.DeepEqual(steps, []string{"stage"})) {
				t.Fatalf("unexpected effects during preparation: %v", steps)
			}
			o.activeClient, o.driver.dependents = false, false
			if name == "changed provenance refuses removal" {
				o.driver.fingerprint = strings.Repeat("b", 64)
			}
			if name == "new client refuses removal" {
				o.activeClient = true
			}
			got, err := apply(ctx)
			switch name {
			case "changed provenance refuses removal", "new client refuses removal":
				if (err == nil && name == "changed provenance refuses removal") || got.Removed || len(got.Remnants) == 0 || !reflect.DeepEqual(steps, []string{"stage"}) {
					t.Fatalf("unsafe state attempted removal: %+v %v %v", got, err, steps)
				}
			default:
				want := []string{"stage", "MSI"}
				if orphan {
					want = []string{"NETCFG"}
				}
				if err != nil || !got.Removed || !reflect.DeepEqual(steps, want) {
					t.Fatalf("prepared result: %+v %v %v", got, err, steps)
				}
			}
			if _, err := apply(ctx); err == nil {
				t.Fatal("prepared removal replay allowed")
			}
			cleanup()
		})
	}
}
