//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func fullFilterFixturePlan() appFullUninstallFilterPlanState {
	root := `C:\Program Files\XProxy`
	var s = fullFilterServiceProof{
		Image: `"` + fullFilterExecutable(root) + `"`, Display: "XProxy Network Filter", Account: "LocalSystem",
		Description: fullFilterDescriptionPrefix + "0123456789abcdef01234567", Dependency: "NDISRD",
		Kind: 0x10, Start: 3, State: 1,
	}
	digest := fullFilterLegacyPackage.Files["ProxiFyre.exe"]
	rule := fullFilterFirewallNames[0]
	return appFullUninstallFilterPlanState{
		Remove: []string{"managed service", "verified files", rule}, Retain: []string{"external service", "shared driver", "Visual C++"},
		proof: &fullFilterUninstallProof{
			Root: root, Service: &s, Receipt: &fullFilterReceipt{Token: "0123456789abcdef01234567", Rules: map[string]string{rule: digest}},
			Package: fullFilterPackageProof{Identity: fullFilterLegacyPackage, Marked: true},
			Rules:   map[string]string{rule: digest},
		},
	}
}

func TestFullUninstallFilterExecutesOnlyConfirmedOwnership(t *testing.T) {
	plan := fullFilterFixturePlan()
	var got []string
	err := fullFilterExecute(plan, fullFilterUninstallStore{
		observe: func() (appFullUninstallFilterPlanState, error) {
			got = append(got, "verify")
			return fullFilterFixturePlan(), nil
		},
		deleteSCM: func(p fullFilterUninstallProof) error {
			if p.Service.Image != plan.proof.Service.Image || !fullFilterServiceLayout(p.Root, *p.Service) {
				t.Fatal("foreign SCM target")
			}
			got = append(got, "service")
			return nil
		},
		deleteRule: func(name, digest, token, exe string) error {
			if name != fullFilterFirewallNames[0] || digest != plan.proof.Rules[name] ||
				token != plan.proof.Receipt.Token || exe != fullFilterExecutable(plan.proof.Root) {
				t.Fatal("foreign firewall rule")
			}
			got = append(got, "rule")
			return nil
		},
		deleteData: func(p fullFilterUninstallProof) error {
			if p.Root != plan.proof.Root || !p.Package.Identity.matches(fullFilterLegacyPackage) {
				t.Fatal("resource escaped the confirmed plan")
			}
			got = append(got, "resources")
			return nil
		},
	})
	if err != nil || !reflect.DeepEqual(got, []string{"verify", "service", "rule", "resources"}) {
		t.Fatalf("unexpected teardown sequence %v: %v", got, err)
	}
}

func TestFullUninstallFilterDoesNotMutateExcludedOrChangedOwnership(t *testing.T) {
	for _, name := range []string{"excluded", "foreign-service", "dependent", "running", "firewall-changed", "marker-changed", "home-was-shared"} {
		t.Run(name, func(t *testing.T) {
			plan, current := fullFilterFixturePlan(), fullFilterFixturePlan()
			switch name {
			case "excluded":
				plan.proof = nil
			case "foreign-service":
				current.proof.Service.Image = `"C:\Program Files\ProxiFyre\ProxiFyre.exe"`
			case "dependent":
				current.proof.Service.Dependents = true
			case "running":
				current.proof.Service.State = 4
			case "firewall-changed":
				current.proof.Rules = nil
			case "marker-changed":
				current.proof.Package.Marked = false
			case "home-was-shared":
				current.Retain = append(current.Retain, "new foreign data")
			}
			err := fullFilterExecute(plan, fullFilterUninstallStore{
				observe: func() (appFullUninstallFilterPlanState, error) { return current, nil },
				deleteSCM: func(fullFilterUninstallProof) error {
					t.Fatal("SCM mutation after loss of approved ownership")
					return nil
				},
			})
			if (plan.proof == nil) != (err == nil) {
				t.Fatalf("wrong no-op/changed-plan result: %v", err)
			}
		})
	}
}

func TestFullUninstallFilterAvoidsDataRemovalAfterStopOrFirewallFailure(t *testing.T) {
	for _, fail := range []string{"service", "rule"} {
		t.Run(fail, func(t *testing.T) {
			failure := errors.New("already busy or changed")
			err := fullFilterExecute(fullFilterFixturePlan(), fullFilterUninstallStore{
				observe: func() (appFullUninstallFilterPlanState, error) { return fullFilterFixturePlan(), nil },
				deleteSCM: func(fullFilterUninstallProof) error {
					if fail == "service" {
						return failure
					}
					return nil
				},
				deleteRule: func(string, string, string, string) error {
					if fail == "service" {
						t.Fatal("firewall operation continued after failed service deletion")
					}
					return failure
				},
				deleteData: func(fullFilterUninstallProof) error {
					t.Fatal("data removal continued after a failed dependency")
					return nil
				},
			})
			if !errors.Is(err, failure) {
				t.Fatalf("original failure lost: %v", err)
			}
		})
	}
}

func TestFullUninstallFilterServiceLayout(t *testing.T) {
	p := fullFilterFixturePlan().proof
	for _, name := range []string{"stock", "argument", "unquoted", "display", "driver", "account", "automatic", "different-service"} {
		t.Run(name, func(t *testing.T) {
			s := *p.Service
			switch name {
			case "argument":
				s.Image += " install"
			case "unquoted":
				s.Image = fullFilterExecutable(p.Root)
			case "display":
				s.Display = "ProxiFyre Service"
			case "driver":
				s.Dependency = "NDISRD,not-owned"
			case "account":
				s.Account = "Other User"
			case "automatic":
				s.Start = 2
			case "different-service":
				s.Kind = 1
			}
			if fullFilterServiceLayout(p.Root, s) != (name == "stock") {
				t.Fatalf("incorrect layout decision for %s", name)
			}
		})
	}
}

func TestFullUninstallFilterLegacyPinnedPackage(t *testing.T) {
	path := os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_2101_ZIP")
	if path == "" {
		t.Skip("official pinned v2.10.1 ZIP fixture not supplied")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	files, err := readManagedFilterZIP(b)
	if err != nil || !identifyFilterPackage("2.10.1", b, files).matches(fullFilterLegacyPackage) {
		t.Fatalf("legacy removal identity is not exact v2.10.1: %v", err)
	}
}

func TestFullUninstallFilterNativeProtectedPackageFixture(t *testing.T) {
	if !admin() {
		t.Skip("production ACL requires an administrator token")
	}
	path := os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_2101_ZIP")
	if path == "" {
		t.Skip("official pinned v2.10.1 ZIP fixture not supplied")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	files, err := readManagedFilterZIP(b)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, managedFilterDirName)
	if err := filterUpdatePrivateDir(dir, true); err != nil {
		t.Fatal(err)
	}
	for name, payload := range files {
		f, err := appUpdateCreatePortableFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(payload)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal(errors.Join(writeErr, closeErr))
		}
	}
	p, err := fullFilterPackage(root)
	if err != nil || p.Marked || p.HasOtherFiles || !p.Identity.matches(fullFilterLegacyPackage) {
		t.Fatalf("native package ownership rejected: %+v %v", p, err)
	}
	// The package check must deny a separately named hardlink to an owned file.
	exe := filepath.Join(dir, "ProxiFyre.exe")
	other := filepath.Join(dir, "another.exe")
	if err := os.Link(exe, other); err != nil {
		t.Fatal(err)
	}
	if _, err := fullFilterPackage(root); err == nil {
		t.Fatal("a hard-linked ProxiFyre payload was treated as independently owned")
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	noProof := errors.New("already verified handle did not match bytes")
	if err := fullFilterRemoveMember(exe, false, func(*os.File) error { return noProof }); !errors.Is(err, noProof) {
		t.Fatalf("refusal did not survive the handle-bound deletion path: %v", err)
	}
	if _, err := os.Stat(exe); err != nil {
		t.Fatal("verification failure removed the temporary file")
	}
	if err := fullFilterRemoveMember(exe, false, func(f *os.File) error {
		return fullFilterVerifyRemovedBytes(f, "ProxiFyre.exe", p)
	}); err != nil {
		t.Fatalf("could not delete the verified temporary fixture by handle: %v", err)
	}
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Fatalf("verified temporary file still exists: %v", err)
	}
}

func TestFullUninstallFilterRejectsRunningPlanWithoutAStopCall(t *testing.T) {
	plan := fullFilterFixturePlan()
	plan.proof.Service.State = 4
	err := fullFilterExecute(plan, fullFilterUninstallStore{
		observe: func() (appFullUninstallFilterPlanState, error) {
			t.Fatal("an unsafe acknowledged plan should be refused before touching SCM")
			return plan, nil
		},
	})
	if err == nil {
		t.Fatal("a running service was accepted for full removal")
	}
}

func TestFullUninstallFilterRetainsReceiptForAnyUnconfirmedRule(t *testing.T) {
	receipt := fullFilterFixturePlan().proof.Receipt
	name := fullFilterFirewallNames[0]
	providerErr := errors.New("provider unavailable")
	for _, tc := range []struct {
		name  string
		rules map[string]fullFilterFirewallProof
		err   error
		want  bool
	}{
		{name: "provider unavailable", err: providerErr},
		{name: "provider says no state"},
		{name: "original still exists", rules: map[string]fullFilterFirewallProof{name: {Digest: receipt.Rules[name]}}},
		{name: "mutated still exists", rules: map[string]fullFilterFirewallProof{name: {Digest: "changed"}}},
		{name: "provider confirms all owned rules absent", rules: map[string]fullFilterFirewallProof{}, want: true},
		{name: "only unrelated record exists", rules: map[string]fullFilterFirewallProof{fullFilterFirewallNames[1]: {}}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fullFilterReceiptRulesMissing(receipt, tc.rules, tc.err); got != tc.want {
				t.Fatalf("receipt cleared on uncertain firewall state: got %t, want %t", got, tc.want)
			}
		})
	}
}
