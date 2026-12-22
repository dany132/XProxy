//go:build windows

package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAppLegacyCleanupOnlyAcceptsExplicitFixedModes(t *testing.T) {
	for _, tc := range []struct {
		args []string
		plan bool
		ok   bool
	}{
		{nil, false, true}, {[]string{"--plan"}, true, true},
		{[]string{"--force"}, false, false}, {[]string{"--plan", "C:\\Users"}, false, false},
		{[]string{"C:\\Program Files\\ProxiFyre"}, false, false},
	} {
		got, err := appLegacyCleanupOnlyPlan(tc.args)
		if got != tc.plan || (err == nil) != tc.ok {
			t.Fatalf("unexpected parser decision for %v: %v, %v", tc.args, got, err)
		}
	}
	base := filepath.Join(t.TempDir(), appUpdateInstalledDir)
	if _, err := appLegacyCleanupVerifyOrigin(base, filepath.Join(t.TempDir(), appLegacyCleanupExeName)); err == nil {
		t.Fatal("an arbitrary writable path was considered a verified cleanup stage")
	}
}

func TestAppLegacyCleanupOrderAndFailure(t *testing.T) {
	for _, fail := range []string{"", "identity", "filter", "core", "setup", "vendor"} {
		t.Run(fail, func(t *testing.T) {
			var got []string
			abort := errors.New("operation could not proceed")
			record := func(name string) func() error {
				return func() error {
					got = append(got, name)
					if fail == name {
						return abort
					}
					return nil
				}
			}
			steps := appLegacyCleanupSteps{
				identity: record("identity"), filter: record("filter"),
				core: record("core"), setup: record("setup"),
			}
			vendor := appLegacyCleanupVendorStep{Execute: func() ([]string, []string, bool, error) {
				return nil, nil, false, record("vendor")()
			}}
			_, err := appLegacyCleanupRunSteps(steps, vendor)
			want := []string{"identity", "filter", "identity", "core", "identity", "setup", "identity", "vendor"}
			if fail != "" {
				if !errors.Is(err, abort) {
					t.Fatalf("original failure lost: %v", err)
				}
				for i, name := range want {
					if name == fail {
						want = want[:i+1]
						break
					}
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("operations continued across an unsafe boundary: got %v, want %v", got, want)
			}
		})
	}
}

func TestAppLegacyCleanupProfileACLAllowsCurrentUserBAAndSystemOnly(t *testing.T) {
	current := []byte{1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}
	foreign := []byte{1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0}
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	admin := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0}
	makeACL := func(sid []byte, mask uint32) []byte {
		n := len(sid) + 8
		acl := make([]byte, n+8)
		acl[0] = 2
		binary.LittleEndian.PutUint16(acl[2:4], uint16(len(acl)))
		binary.LittleEndian.PutUint16(acl[4:6], 1)
		binary.LittleEndian.PutUint16(acl[10:12], uint16(n))
		binary.LittleEndian.PutUint32(acl[12:16], mask)
		copy(acl[16:], sid)
		return acl
	}
	for _, sid := range [][]byte{current, admin, system} {
		if !appLegacyCleanupProfileACL(makeACL(sid, 0x001f01ff), current) {
			t.Fatal("valid current-user/SYSTEM/Administrators writer rejected")
		}
	}
	if appLegacyCleanupProfileACL(makeACL(foreign, 0x00040000), current) ||
		appLegacyCleanupProfileACL(makeACL(foreign, 0x00000002), current) ||
		!appLegacyCleanupProfileACL(makeACL(foreign, 0x1200a9), current) {
		t.Fatal("unexpected write/ownership grant to a different account")
	}
	if !appLegacyCleanupRegistryACL(makeACL(admin, 0x001f003f)) ||
		appLegacyCleanupRegistryACL(makeACL(current, 0x00000020)) {
		t.Fatal("registry ACL allowed a different account to create a registry link")
	}
}

func TestAppLegacyCleanupRoleMustIndependentlyAuthorizeExactlyThisPayload(t *testing.T) {
	trust, key, manifest, _, _ := appUpdateTestSigned(t, []byte(strings.Repeat("x", 2048)))
	role := appLegacyCleanupRole{Format: 1, Repo: manifest.Repo, Version: manifest.Version,
		Role: "xproxy-legacy-cleanup", Exe: appLegacyCleanupExeName, SHA256: manifest.SHA256, Size: manifest.Size}
	makeProof := func(r appLegacyCleanupRole) ([]byte, []byte) {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw, []byte(hex.EncodeToString(ed25519.Sign(key, raw)) + "\n")
	}
	raw, sig := makeProof(role)
	if err := appLegacyCleanupVerifyRole(trust, manifest, raw, sig); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*appLegacyCleanupRole){
		"wrong role":    func(r *appLegacyCleanupRole) { r.Role = "plain-updater" },
		"wrong exe":     func(r *appLegacyCleanupRole) { r.Exe = "XProxy.exe" },
		"wrong version": func(r *appLegacyCleanupRole) { r.Version = "999.8.7" },
		"wrong bundle":  func(r *appLegacyCleanupRole) { r.SHA256 = strings.Repeat("0", 64) },
		"wrong size":    func(r *appLegacyCleanupRole) { r.Size++ },
		"wrong repo":    func(r *appLegacyCleanupRole) { r.Repo = "somebody/else" },
	} {
		t.Run(name, func(t *testing.T) {
			r := role
			edit(&r)
			b, s := makeProof(r)
			if err := appLegacyCleanupVerifyRole(trust, manifest, b, s); err == nil {
				t.Fatal("valid signer alone authorized different role or payload")
			}
		})
	}
	if err := appLegacyCleanupVerifyRole(trust, manifest, raw, nil); err == nil {
		t.Fatal("ordinary XProxy without a role signature was authorized")
	}
	raw = append(raw, 'x')
	if err := appLegacyCleanupVerifyRole(trust, manifest, raw, sig); err == nil {
		t.Fatal("modified role was authorized")
	}
}

func TestAppLegacyCleanupDoesNotRunMachineActionsAfterScopeDrift(t *testing.T) {
	for _, test := range []struct {
		name      string
		withSetup bool
	}{{"before-setup", true}, {"before-vendor", false}} {
		t.Run(test.name, func(t *testing.T) {
			changed := errors.New("another account appeared")
			drift := false
			steps := appLegacyCleanupSteps{
				identity: func() error { return nil },
				machineScope: func() error {
					if drift {
						return changed
					}
					return nil
				},
				core: func() error { drift = true; return nil },
			}
			if test.withSetup {
				steps.setup = func() error { t.Fatal("setup touched after scope drift"); return nil }
			}
			_, err := appLegacyCleanupRunSteps(steps, appLegacyCleanupVendorStep{Execute: func() ([]string, []string, bool, error) {
				t.Fatal("vendor touched after scope drift")
				return nil, nil, false, nil
			}})
			if !errors.Is(err, changed) {
				t.Fatalf("scope error lost: %v", err)
			}
		})
	}
}

func TestAppLegacyCleanupVendorPreparationBlocksUnsafeOrUnstagedEffects(t *testing.T) {
	notAuthorized := errors.New("unknown scope")
	unavailable := errors.New("network offline")
	touched := false
	known := appLegacyCleanupSteps{identity: func() error { return nil }, machineScope: func() error { return nil }}
	denied := known
	denied.machineScope = func() error { return notAuthorized }
	stage := appLegacyCleanupVendorStep{Prepare: func() (func() ([]string, []string, bool, error), func(), error) {
		touched = true
		return nil, func() {}, unavailable
	}}
	if _, _, err := appLegacyCleanupPrepareVendorForApply(denied, stage); !errors.Is(err, notAuthorized) || touched {
		t.Fatal("staging reached outside confirmed machine scope")
	}
	if _, cleanup, err := appLegacyCleanupPrepareVendorForApply(known, stage); !errors.Is(err, unavailable) || !touched || cleanup == nil {
		t.Fatal("failed staging lost its state or stage cleanup")
	}
	if _, _, err := appLegacyCleanupPrepareVendorForApply(known, appLegacyCleanupVendorStep{Execute: func() ([]string, []string, bool, error) {
		t.Fatal("unprepared vendor callback ran")
		return nil, nil, false, nil
	}}); err == nil {
		t.Fatal("vendor execution was allowed without first preparing")
	}
}

func TestAppLegacyCleanupReportKeepsRawErrorsAndPathsOut(t *testing.T) {
	for _, raw := range []string{
		"C:\\Users\\Secret Person\\private.profile",
		"https://u:p@somewhere.invalid",
		"msiexec.exe --oops private",
		"password=test", "multi\nline",
	} {
		if appLegacyCleanupSafeReportLine(raw) == raw {
			t.Fatalf("raw path or secret escaped: %q", raw)
		}
		if strings.Contains(appLegacyCleanupSafeFailure(errors.New(raw)), raw) {
			t.Fatal("raw error written unredacted")
		}
	}
}
