//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAppSetupLauncherReceiptUsesSignedReleases(t *testing.T) {
	tr, _, _, raw, sig := appUpdateTestSigned(t, bytes.Repeat([]byte{9}, 2048))
	ok := appSetupEncodeProof(appSetupProof{raw, sig})
	bad := appSetupEncodeProof(appSetupProof{raw, bytes.Repeat([]byte{'a'}, 128)})
	for _, c := range []struct {
		name    string
		format  int
		encoded []string
		valid   bool
	}{
		{"initial", 1, []string{ok}, true},
		{"atomic old/new window", 1, []string{ok, ok}, true},
		{"missing", 1, nil, false},
		{"invalid signature", 1, []string{bad}, false},
		{"mixed signed and invalid", 1, []string{ok, bad}, false},
		{"too many", 1, []string{ok, ok, ok}, false},
		{"unknown receipt format", 2, []string{ok}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := jsonBytes(appSetupLauncherReceipt{Format: c.format, Proofs: c.encoded})
			p, err := appSetupParseLauncherReceipt(r, tr)
			if c.valid && (err != nil || len(p) != len(c.encoded)) || !c.valid && err == nil {
				t.Fatalf("unexpected launcher receipt result: %+v / %v", p, err)
			}
		})
	}
}

func TestAppSetupFullUninstallConfirmationAndPartialFailure(t *testing.T) {
	blocked := errors.New("fixture blocked")
	for _, c := range []struct {
		name                  string
		prepare, filter, core error
		consent, complete     bool
		want                  []string
	}{
		{name: "plan blocked", prepare: blocked, want: []string{"plan"}},
		{name: "cancelled", want: []string{"plan", "confirm"}},
		{name: "filter blocked", filter: blocked, consent: true, want: []string{"plan", "confirm", "filter"}},
		{name: "core blocked", core: blocked, consent: true, want: []string{"plan", "confirm", "filter", "core"}},
		{name: "done", consent: true, complete: true, want: []string{"plan", "confirm", "filter", "core"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			done, err := appSetupRunFullUninstall(func() (appSetupFullUninstallPlan, error) {
				calls = append(calls, "plan")
				return appSetupFullUninstallPlan{
					remove: []string{"profiles"}, retain: []string{"shared driver"},
					removeFilter: func() error { calls = append(calls, "filter"); return c.filter },
					removeCore:   func() error { calls = append(calls, "core"); return c.core },
				}, c.prepare
			}, func(p appSetupFullUninstallPlan) bool {
				calls = append(calls, "confirm")
				if len(p.remove) != 1 || p.remove[0] != "profiles" || len(p.retain) != 1 || p.retain[0] != "shared driver" {
					t.Fatalf("wrong plan shown to the user: %v / %v", p.remove, p.retain)
				}
				return c.consent
			})
			if done != c.complete || !reflect.DeepEqual(calls, c.want) ||
				(errors.Is(err, blocked) != (c.prepare != nil || c.filter != nil || c.core != nil)) {
				t.Fatalf("done=%t error=%v calls=%v", done, err, calls)
			}
		})
	}
}

func TestAppSetupRemoveOnlyOwnedLauncherAndReceipt(t *testing.T) {
	for _, name := range []string{"verified", "foreign", "failed before deregistration"} {
		t.Run(name, func(t *testing.T) {
			x := appSetupFixtureStoreNew(t)
			if err := os.Mkdir(x.base, 0700); err != nil {
				t.Fatal(err)
			}
			x.version = appVersion
			ops := x.ops()
			dest := filepath.Join(x.base, appUpdateInstalledName)
			launcher := filepath.Join(x.base, appSetupUninstallLauncherName)
			receipt := filepath.Join(x.base, appSetupUninstallLauncherProof)
			marker := filepath.Join(x.root, "external driver marker")
			for _, p := range []string{dest, launcher, receipt, marker} {
				if err := os.WriteFile(p, []byte(p), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ops.ownedLauncherPaths = func(string) (string, string) {
				if name == "foreign" {
					return "", ""
				}
				return launcher, receipt
			}
			if name == "failed before deregistration" {
				x.removeErr = errors.New("fixture could not remove ARP")
			}
			detached, err := appSetupRemoveOwned(x.base, x.stage, ops)
			wantOrdinary := name != "failed before deregistration"
			if detached != wantOrdinary || (err == nil) != wantOrdinary {
				t.Fatalf("unexpected detach outcome: %t / %v", detached, err)
			}
			for _, p := range []string{dest, launcher, receipt, marker} {
				wantAbsent := (p == dest && wantOrdinary) || ((p == launcher || p == receipt) && name == "verified")
				b, e := os.ReadFile(p)
				if wantAbsent {
					if !os.IsNotExist(e) {
						t.Fatalf("expected removed path %s, error: %v", filepath.Base(p), e)
					}
				} else if e != nil || string(b) != p {
					t.Fatalf("kept fixture changed: %s (%v)", filepath.Base(p), e)
				}
			}
		})
	}
}
