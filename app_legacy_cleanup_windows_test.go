//go:build windows

package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	for _, fail := range []string{"", "identity", "filter", "core", "startup", "startup-copy", "setup", "vendor"} {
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
				core: record("core"), startup: record("startup"),
				startupCopy: record("startup-copy"), setup: record("setup"),
			}
			vendor := appLegacyCleanupVendorStep{Execute: func() ([]string, []string, bool, error) {
				return nil, nil, false, record("vendor")()
			}}
			_, err := appLegacyCleanupRunSteps(steps, vendor)
			want := []string{"identity", "filter", "identity", "core", "identity", "startup",
				"identity", "startup-copy", "identity", "setup", "identity", "vendor"}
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

func TestAppLegacyCleanupStartupCopyStopsOnScopeDriftAfterTask(t *testing.T) {
	changed := errors.New("another account appeared")
	taskDeleted := false
	steps := appLegacyCleanupSteps{
		identity: func() error { return nil },
		machineScope: func() error {
			if taskDeleted {
				return changed
			}
			return nil
		},
		startup:     func() error { taskDeleted = true; return nil },
		startupCopy: func() error { t.Fatal("startup copy touched after scope drift"); return nil },
		setup:       func() error { t.Fatal("setup touched after scope drift"); return nil },
	}
	report, err := appLegacyCleanupRunSteps(steps, appLegacyCleanupVendorStep{})
	if !taskDeleted || !errors.Is(err, changed) ||
		!strings.Contains(report, "Задача автозапуска текущей учётной записи: проверенная часть обработана.") ||
		strings.Contains(report, "Штатная копия XProxy для автозапуска: проверенная часть обработана.") {
		t.Fatalf("incorrect partial report or error: %q, %v", report, err)
	}
}

func TestAppLegacyCleanupStartupCopyRetainedLabelsDoNotClaimRemoval(t *testing.T) {
	const generic = "Копия XProxy для автозапуска: подлинность файла не подтверждена"
	const details = "Копия XProxy для автозапуска сохранена: официальная подпись не подтверждена."
	const unrelated = "Другие данные сохранены."
	core := []string{generic, unrelated, "Профили, пароли и настройки текущей учётной записи"}
	for _, tc := range []struct {
		name string
		copy appLegacyCleanupStartupCopyPlan
		want []string
	}{
		{"shared-or-unexamined-keeps-core-warning", appLegacyCleanupStartupCopyPlan{}, []string{generic, unrelated}},
		{"empty-startup-directory-is-not-a-copy", appLegacyCleanupStartupCopyPlan{checkedAbsent: true}, []string{unrelated}},
		{"copy-retained-with-reason", appLegacyCleanupStartupCopyPlan{Retain: []string{details}}, []string{unrelated, details}},
		{"copy-only-planned", appLegacyCleanupStartupCopyPlan{Remove: []string{"Копия запланирована к удалению"}}, []string{unrelated}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := appLegacyCleanupCoreDisplayRetain(core, tc.copy); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if core[0] != generic || core[1] != unrelated {
				t.Fatal("presentation must not change the original reference inventory")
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

func TestAppLegacyCleanupRegistryACLRejectsOnlyEffectiveWrites(t *testing.T) {
	creator := []byte{1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0}
	terminal := []byte{1, 1, 0, 0, 0, 0, 0, 5, 13, 0, 0, 0}
	for _, tc := range []struct {
		name        string
		sid         []byte
		flag        byte
		mask        uint32
		ok          bool
		parentOK    bool
		installedOK bool
	}{
		{"creator owner inherit-only all", creator, 0x0a, 0x10000000, true, true, true},
		{"terminal services inherit-only write", terminal, 0x0a, 0x40000000, true, true, true},
		{"terminal services direct write", terminal, 0, 0x00000002, false, false, false},
		{"exact stock namespace ACE", terminal, 0, 0x0003001f, false, true, false},
		{"stock namespace ACE for wrong SID", creator, 0, 0x0003001f, false, false, false},
		{"stock namespace ACE with inheritance", terminal, 0x02, 0x0003001f, false, false, false},
		{"terminal services inherited effective write", terminal, 0x10, 0x00000002, false, false, false},
		{"stock legacy installed effective ACE", terminal, 0x10, 0x0003001f, false, false, true},
		{"stock legacy installed ACE with change owner", terminal, 0x10, 0x000b001f, false, false, false},
		{"stock legacy installed ACE with create link", terminal, 0x10, 0x0003003f, false, false, false},
		{"terminal services direct read", terminal, 0, 0x00020019, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acl := make([]byte, 16+len(tc.sid))
			acl[0], acl[9] = 2, tc.flag
			binary.LittleEndian.PutUint16(acl[2:4], uint16(len(acl)))
			binary.LittleEndian.PutUint16(acl[4:6], 1)
			binary.LittleEndian.PutUint16(acl[10:12], uint16(len(acl)-8))
			binary.LittleEndian.PutUint32(acl[12:16], tc.mask)
			copy(acl[16:], tc.sid)
			if got := appLegacyCleanupRegistryACL(acl); got != tc.ok {
				t.Fatalf("effective registry access: got %v, want %v", got, tc.ok)
			}
			if got := appLegacyCleanupRegistryNamespaceACL(acl, bootstrapTrustedSID, appLegacyCleanupRegistryWindowsParent); got != tc.parentOK {
				t.Fatalf("stock Windows container registry access: got %v, want %v", got, tc.parentOK)
			}
			if got := appLegacyCleanupRegistryNamespaceACL(acl, bootstrapTrustedSID, appLegacyCleanupRegistryProvedInstalledLeaf); got != tc.installedOK {
				t.Fatalf("independently proven installed legacy registry access: got %v, want %v", got, tc.installedOK)
			}
		})
	}
}

func TestAppLegacyCleanupStockInstalledRecordRequiresLiveSignedCanonicalAnchor(t *testing.T) {
	for _, v := range []string{"0.7.21", "0.7.22", "0.7.23", "0.7.24", "0.7.25", "0.7.26", "0.7.27", "0.7.28", "0.7.29", "0.7.30", "0.7.31", "0.7.32", "0.7.33", "0.7.43"} {
		if !appLegacyCleanupKnownStockRegistryVersion(v) {
			t.Fatalf("known Setup version %s excluded", v)
		}
	}
	for _, v := range []string{"", "0.7.20", "0.7.34", "0.7.24-beta", "0.7.25-beta", "0.7.26-preview.1", "0.7.26.0", "0.7.42", "0.7.44", "0.7.43-preview.1", "0.7.43.0", "0.7.143"} {
		if appLegacyCleanupKnownStockRegistryVersion(v) {
			t.Fatalf("unknown version %q eligible for the stock ACL case", v)
		}
	}
	for _, version := range []string{"0.7.26", "0.7.43"} {
		p := appLegacyCleanupRegistration{version: version, stockInherited: true}
		unrelated := filepath.Join(t.TempDir(), "XProxyApp")
		if err := appLegacyCleanupRemoveRegistration(unrelated, p, false); !errors.Is(err, errLegacyCleanupRegistryACL) {
			t.Fatalf("%s: an orphan key could use the exception: %v", version, err)
		}
		if err := appLegacyCleanupRemoveRegistration(unrelated, p, true); !errors.Is(err, errLegacyCleanupRegistryACL) {
			t.Fatalf("%s: an unrelated directory could use the exception: %v", version, err)
		}
	}
}

func TestAppLegacyCleanupReportClassifiesRegistryRejection(t *testing.T) {
	for _, tc := range []struct {
		cause error
		word  string
	}{
		{errLegacyCleanupRegistryPath, "путь записи"},
		{errLegacyCleanupRegistryParent, "защита раздела"},
		{errLegacyCleanupRegistryACL, "владелец или права"},
		{errLegacyCleanupRegistryProof, "подписанные данные"},
	} {
		const private = "C:\\Users\\Secret\\xproxy"
		got := appLegacyCleanupSafeFailure(fmt.Errorf("untrusted detail %s: %w", private, tc.cause))
		if !strings.Contains(got, tc.word) || strings.Contains(got, private) {
			t.Fatalf("incorrect safe registry report category: %q", got)
		}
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

func TestAppLegacyCleanupKnownRetainedSeparatesPartialFromIntentionalKeeps(t *testing.T) {
	for _, tc := range []struct {
		name    string
		plan    appLegacyCleanupPlanState
		partial bool
		want    string
	}{
		{"own startup task", appLegacyCleanupPlanState{startupRetained: true}, true, "Задачи"},
		{"own canonical startup copy", appLegacyCleanupPlanState{startupCopy: appLegacyCleanupStartupCopyPlan{keptKnown: true}}, true, "прежней папке"},
		{"own protected startup copy", appLegacyCleanupPlanState{startupCopyProtected: appLegacyCleanupStartupCopyPlan{keptKnown: true}}, true, "защищённой папке"},
		{"unconfirmed canonical ARP", appLegacyCleanupPlanState{setup: appLegacyCleanupSetupPlan{unsafeKey: true}}, true, "записи установки"},
		{"unsigned canonical XProxy executable", appLegacyCleanupPlanState{setup: appLegacyCleanupSetupPlan{unsafeApp: true}}, true, "Program Files"},
		{"unsigned previous build", appLegacyCleanupPlanState{setup: appLegacyCleanupSetupPlan{unsafePrior: true}}, true, "Program Files"},
		{"known core", appLegacyCleanupPlanState{core: appFullUninstallCorePlanState{keptKnown: true}}, true, "системной папке"},
		{"known filter", appLegacyCleanupPlanState{filter: appFullUninstallFilterPlanState{keptKnown: true}}, true, "ProxiFyre"},
		{"foreign or manually copied files", appLegacyCleanupPlanState{retain: []string{"Другая учётная запись", "Отдельный portable EXE"}, vendor: appLegacyCleanupVendorStep{Retain: []string{"Иная установка"}}}, false, ""},
		{"other-user protected scope", appLegacyCleanupPlanState{core: appFullUninstallCorePlanState{sharedMachine: true}}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text, err := appLegacyCleanupMachineResult(tc.plan, "Профили XProxy: удалены.", nil)
			if errors.Is(err, errLegacyCleanupComponentsRemaining) != tc.partial || !strings.Contains(text, "Профили XProxy: удалены.") ||
				tc.partial && !strings.Contains(strings.ToLower(text), strings.ToLower(tc.want)) {
				t.Fatalf("wrong partial cleanup report: %q, err=%v", text, err)
			}
		})
	}
}

func TestCleanupProgramDataStageScope(t *testing.T) {
	const data = `C:\ProgramData`
	for _, tc := range []struct {
		path string
		want bool
	}{
		{data + `\XProxyCleanup-stage-0123456789abcdef0123456789abcdef`, true},
		{`C:\Program Files\XProxyCleanup\stage-0123456789abcdef0123456789abcdef`, false},
		{data + `\XProxyCleanup-stage-0123456789abcdef0123456789abcdef:stream`, false},
		{data + `\elsewhere\XProxyCleanup-stage-0123456789abcdef0123456789abcdef`, false},
		{data + `\XProxyCleanup-stage-0123456789abcdef0123456789abcdef\..`, false},
	} {
		if got := appLegacyCleanupStagePath(data, tc.path); got != tc.want {
			t.Errorf("%s: allowed = %v; want %v", tc.path, got, tc.want)
		}
	}
}

func TestCleanupProgramDataACLOnlyAllowsStockCreate(t *testing.T) {
	users := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0}
	for _, tc := range []struct {
		mask  uint32
		flags byte
		want  bool
	}{
		{0x1200a9, 0, true}, {0x116, 2, true}, {0x116, 0, false},
		{0x40, 2, false}, {0x10000, 2, false}, {0x40000, 2, false}, {0x80000, 2, false},
	} {
		acl := make([]byte, 16+len(users))
		acl[0], acl[4], acl[9], acl[10] = 2, 1, tc.flags, byte(8+len(users))
		binary.LittleEndian.PutUint16(acl[2:4], uint16(len(acl)))
		binary.LittleEndian.PutUint32(acl[12:16], tc.mask)
		copy(acl[16:], users)
		if got := appLegacyCleanupProgramDataACL(acl); got != tc.want {
			t.Errorf("%x/%x: allowed = %v; want %v", tc.mask, tc.flags, got, tc.want)
		}
	}
}
