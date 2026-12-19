//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVersionedPackageRuleRoutesToRegisteredUpgrade(t *testing.T) {
	const root = "C:\\Program Files\\WindowsApps\\"
	const oldName = "OpenAI.Codex_26.9.100.0_x64__2p2nqsd0c76g0"
	const newName = "OpenAI.Codex_26.10.1.0_x64__2p2nqsd0c76g0"
	const otherPublisher = "OpenAI.Codex_27.0.0.0_x64__0p0abcdef1111"
	const otherArch = "OpenAI.Codex_27.0.0.0_arm64__2p2nqsd0c76g0"
	const otherResource = "OpenAI.Codex_27.0.0.0_x64_r01_2p2nqsd0c76g0"
	const relocated = "OpenAI.Codex_28.0.0.0_x64__2p2nqsd0c76g0"
	const exe = "\\app\\ChatGPT.exe"
	const oldPath, newPath = root + oldName + exe, root + newName + exe
	resolver := programRuleResolver{
		regular: func(string) bool { return true }, // Old EXE remains on disk.
		packages: func(name string) []registeredAppPackage {
			if name != oldName {
				t.Fatalf("unexpected package query %q", name)
			}
			return []registeredAppPackage{
				{oldName, root + oldName}, {otherPublisher, root + otherPublisher},
				{otherArch, root + otherArch}, {otherResource, root + otherResource},
				{relocated, "D:\\Other\\WindowsApps\\" + relocated}, {newName, root + newName},
			}
		},
	}
	profile, err := parseProfile("socks5://127.0.0.1:8080#Demo")
	if err != nil {
		t.Fatal(err)
	}
	s := State{
		Profiles: []Profile{profile}, SelectedProfileID: profile.ID,
		Rules: []Rule{{Path: oldPath, ProfileID: profile.ID}},
	}
	resolved := resolveProgramRules(s.Rules, resolver)
	if got := resolved.lookup(oldPath).path; got != newPath {
		t.Fatalf("looked up %q, want upgraded EXE %q", got, newPath)
	}
	effective, err := resolved.effectiveState(s)
	if err != nil || len(effective.Rules) != 1 || effective.Rules[0].Path != newPath {
		t.Fatalf("did not update effective rules: %v, %v", effective.Rules, err)
	}
	if s.Rules[0].Path != oldPath {
		t.Fatal("resolution overwrote the user's saved path")
	}
	activity := map[string]activityRoute{activityKey(newPath): {port: 10802, tag: "xproxy-app-1", label: "ChatGPT.exe"}}
	_, filter, err := configsWithActivity(effective, map[string]int{profile.ID: 10801}, activity, "")
	if err != nil {
		t.Fatal(err)
	}
	routes := filter["proxies"].([]obj)
	if len(routes) != 1 || !reflect.DeepEqual(routes[0]["appNames"], []string{newPath}) || routes[0]["socks5ProxyEndpoint"] != "127.0.0.1:10802" {
		t.Fatalf("unexpected ProxiFyre routing: %v", routes)
	}
	if got := matchingProgramRulesWithPaths(s.Rules, "26.10.1.0", resolved); !reflect.DeepEqual(got, []int{0}) {
		t.Fatalf("search does not include the effective version: %v", got)
	}
}

func createRuleFixtureExe(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture, never executed"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConventionalRuleUpdatesOnlyInUnambiguousScope(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "Demo")
	old := filepath.Join(root, "app-1.9.4", "bin", "demo.exe")
	newExe := filepath.Join(root, "app-1.10.1", "bin", "demo.exe")
	createRuleFixtureExe(t, newExe)
	createRuleFixtureExe(t, filepath.Join(root, "app-1.7.20", "bin", "demo.exe"))         // older
	createRuleFixtureExe(t, filepath.Join(root, "app-1.11.0", "outside", "demo.exe"))     // different relative location
	createRuleFixtureExe(t, filepath.Join(root, "v2.0.0", "bin", "demo.exe"))             // different updater layout
	createRuleFixtureExe(t, filepath.Join(base, "Other", "app-9.0.0", "bin", "demo.exe")) // different install root

	resolver := windowsProgramRuleResolver()
	if got := resolver.resolve(old); got.path != newExe || got.ambiguous {
		t.Fatalf("did not choose the sole scoped upgrade: %+v", got)
	}
	createRuleFixtureExe(t, filepath.Join(root, "app-1.12.0", "bin", "demo.exe"))
	if got := resolver.resolve(old); got.path != "" || !got.ambiguous {
		t.Fatalf("multiple matching versions must not silently reroute: %+v", got)
	}
	s := State{Rules: []Rule{{Path: old}}}
	if _, err := resolveProgramRules(s.Rules, resolver).effectiveState(s); err == nil || !strings.Contains(err.Error(), "несколько") {
		t.Fatalf("ambiguous migration not surfaced to user: %v", err)
	}
	createRuleFixtureExe(t, old)
	if got := resolver.resolve(old); got.path != old || got.ambiguous {
		t.Fatalf("an existing ordinary executable rule must stay exact: %+v", got)
	}
}

func TestMissingRuleCannotMatchArbitraryExeBasename(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "One", "program.exe")
	createRuleFixtureExe(t, filepath.Join(base, "Two", "program.exe"))
	if got := windowsProgramRuleResolver().resolve(missing); got != (rulePathResult{}) {
		t.Fatalf("a same-named unrelated program became a rule: %+v", got)
	}
}

func TestEffectiveRulesDeduplicateOldAndNewAnchors(t *testing.T) {
	r := Rule{Path: "C:\\Demo\\old.exe", ProfileID: "selected"}
	s := State{Rules: []Rule{r, {Path: "c:\\Demo\\NEW.exe", ProfileID: r.ProfileID}}}
	p := programRulePaths{
		activityKey(s.Rules[0].Path): {path: "C:\\Demo\\new.exe"},
		activityKey(s.Rules[1].Path): {path: "c:\\Demo\\NEW.exe"},
	}
	effective, err := p.effectiveState(s)
	if err != nil || len(effective.Rules) != 1 || effective.Rules[0].Path != "C:\\Demo\\new.exe" || s.Rules[0] != r {
		t.Fatalf("upgrade created a duplicate route or changed the input: %+v; %v", effective.Rules, err)
	}
}

func TestRunningConventionalUpgradeCanSupersedeOldFile(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "app-1.0.0", "demo.exe")
	current := filepath.Join(root, "app-1.1.0", "demo.exe")
	other := filepath.Join(root, "app-1.2.0", "demo.exe")
	for _, path := range []string{old, current, other} {
		createRuleFixtureExe(t, path)
	}
	isRunning := map[string]bool{current: true}
	resolver := windowsProgramRuleResolver()
	resolver.running = func(path string) bool { return isRunning[path] }
	if got := resolver.resolve(old); got.path != current {
		t.Fatalf("the running upgrade should win over the remaining old file: %+v", got)
	}
	isRunning[old] = true
	if got := resolver.resolve(old); got.path != old {
		t.Fatalf("a running original rule must keep its exact path: %+v", got)
	}
	delete(isRunning, old)
	isRunning[other] = true
	if got := resolver.resolve(old); got.path != old {
		t.Fatalf("two running upgrades are ambiguous; preserve the original: %+v", got)
	}
}

func TestMissingExeInCurrentRegisteredPackageDoesNotUseStaleVersion(t *testing.T) {
	const root = "C:\\Program Files\\WindowsApps\\"
	const oldName = "OpenAI.Codex_26.9.100.0_x64__2p2nqsd0c76g0"
	const newName = "OpenAI.Codex_26.10.1.0_x64__2p2nqsd0c76g0"
	const oldPath = root + oldName + "\\app\\ChatGPT.exe"
	resolver := programRuleResolver{
		regular: func(path string) bool { return path == oldPath },
		packages: func(string) []registeredAppPackage {
			return []registeredAppPackage{{oldName, root + oldName}, {newName, root + newName}}
		},
	}
	if got := resolver.resolve(oldPath); got.path != "" || got.ambiguous {
		t.Fatalf("must not route to a stale app if the registered update moved its executable: %+v", got)
	}
	resolver.packages = func(string) []registeredAppPackage {
		return []registeredAppPackage{{oldName, root + oldName}, {newName, ""}}
	}
	if got := resolver.resolve(oldPath); got.path != "" {
		t.Fatalf("must not use a stale version when registration cannot resolve the current package path: %+v", got)
	}
	resolver.packages = func(string) []registeredAppPackage { return nil }
	if got := resolver.resolve(oldPath); got.path != oldPath {
		t.Fatalf("without registration evidence preserve the exact existing rule: %+v", got)
	}
}

func TestEffectiveProgramRulesRejectFilterExclusion(t *testing.T) {
	good := `C:\Apps\Editor.exe`
	blocked := `C:\Apps\Example-Assistant-Client.exe`
	for _, paths := range [][2]string{{blocked, ""}, {good, blocked}} {
		state := State{Rules: []Rule{{Path: paths[0], ProfileID: "one"}}}
		resolved := programRulePaths{activityKey(paths[0]): {path: paths[1]}}
		if _, err := resolved.effectiveState(state); err == nil || !strings.Contains(err.Error(), "служебным исключением") {
			t.Fatalf("expected an explicit exclusion conflict, got %v", err)
		}
	}
}

func TestConfirmedPackageIdentitySurvivesUpgradeWithoutOldEXE(t *testing.T) {
	const root = `C:\Program Files\WindowsApps\`
	const oldName = "Demo.Editor_1.2.3.4_x64__examplepubid0"
	const nextName = "Demo.Editor_1.2.3.5_x64__examplepubid0"
	const sameNameOtherPublisher = "Demo.Editor_9.9.9.9_x64__otherpublicid"
	const sameNameOtherArch = "Demo.Editor_9.9.9.9_arm64__examplepubid0"
	const family = "Demo.Editor_examplepubid0"
	const relative = `tools\Editor.exe`
	const oldExe, newExe = root + oldName + `\` + relative, root + nextName + `\` + relative
	const ordinaryExe = `C:\Other\Editor.exe`
	registered := []registeredAppPackage{{oldName, root + oldName}}
	files := map[string]bool{oldExe: true, ordinaryExe: true}
	resolver := programRuleResolver{
		regular: func(path string) bool { return files[path] },
		familyOf: func(fullName string) string {
			if fullName != oldName {
				t.Fatalf("unexpected full identity %q", fullName)
			}
			return family
		},
		registeredByFamily: func(f string) []registeredAppPackage {
			if f != family {
				t.Fatalf("unexpected family %q", f)
			}
			return registered
		},
		scopedFile: func(root, path string) bool {
			return files[path] && strings.HasPrefix(path, root+`\`)
		},
	}
	s := State{Rules: []Rule{{Path: oldExe, ProfileID: "global"}, {Path: ordinaryExe, ProfileID: "global"}}}
	known, changed := resolver.withConfirmedPackageIdentities(s)
	key := activityKey(oldExe)
	if !changed || len(known.ProgramPackages) != 1 || known.ProgramPackages[key] != (programPackageIdentity{family, relative}) ||
		s.ProgramPackages != nil || len(known.Rules) != 2 {
		t.Fatalf("did not preserve anchors and capture just the registered package: %+v", known.ProgramPackages)
	}
	if _, changed := resolver.withConfirmedPackageIdentities(known); changed {
		t.Fatal("repeated capture would unnecessarily rewrite the working configuration")
	}

	delete(files, oldExe)
	files[newExe] = true
	registered = []registeredAppPackage{
		{nextName, root + nextName},
		{sameNameOtherPublisher, root + sameNameOtherPublisher},
		{sameNameOtherArch, root + sameNameOtherArch},
	}
	resolved := resolveStateProgramRules(known, resolver)
	effective, err := resolved.effectiveState(known)
	if err != nil || len(effective.Rules) != 2 || effective.Rules[0] != (Rule{Path: newExe, ProfileID: "global"}) ||
		effective.Rules[1].Path != ordinaryExe || known.Rules[0].Path != oldExe {
		t.Fatalf("selection was not preserved on the same rule: %+v; %v", effective.Rules, err)
	}

	// On update, a missing or unconfirmed current EXE stays pending.
	// An unrelated EXE never wins, even if an old on-disk copy remains.
	delete(files, newExe)
	files[oldExe] = true
	registered = append(registered, registeredAppPackage{oldName, root + oldName})
	resolved = resolveStateProgramRules(known, resolver)
	if got := resolved.lookup(oldExe); got.path != "" || !got.waiting {
		t.Fatalf("fell back to a stale instead of waiting for a confirmed EXE: %+v", got)
	}
	if _, err := resolved.effectiveState(known); err == nil || !strings.Contains(err.Error(), "ожидает запуска") {
		t.Fatalf("pending package error missing: %v", err)
	}
	registered = nil
	if got := resolveStateProgramRules(known, resolver).lookup(oldExe); got.path != "" || !got.waiting {
		t.Fatalf("a missing registration should not clear or reactivate the rule: %+v", got)
	}
	known.Rules = known.Rules[1:]
	if pruned, changed := resolver.withConfirmedPackageIdentities(known); !changed || len(pruned.ProgramPackages) != 0 {
		t.Fatal("identities of deleted rules were not pruned")
	}
}

func TestPackageIdentityRequiresExactRegistrationAndCanonicalFile(t *testing.T) {
	const root = `C:\Program Files\WindowsApps\`
	const oldName = "Demo.Editor_1.2.3.4_x64__examplepubid0"
	const nextName = "Demo.Editor_1.2.3.5_x64__examplepubid0"
	const oldExe = root + oldName + `\Editor.exe`
	const family = "Demo.Editor_examplepubid0"
	s := State{Rules: []Rule{{Path: oldExe}}}
	for _, tc := range []struct {
		name       string
		registered []registeredAppPackage
		scoped     bool
	}{
		{"new version only", []registeredAppPackage{{nextName, root + nextName}}, true},
		{"matching name, different root", []registeredAppPackage{{oldName, `D:\WindowsApps\` + oldName}}, true},
		{"matching registration, noncanonical executable", []registeredAppPackage{{oldName, root + oldName}}, false},
		{"missing registration", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := programRuleResolver{
				regular:            func(string) bool { return true },
				familyOf:           func(string) string { return family },
				registeredByFamily: func(string) []registeredAppPackage { return tc.registered },
				scopedFile:         func(string, string) bool { return tc.scoped },
			}
			if got, changed := resolver.withConfirmedPackageIdentities(s); changed || len(got.ProgramPackages) != 0 {
				t.Fatalf("unproven identity was persisted: %+v", got.ProgramPackages)
			}
		})
	}
}

func TestPackageIdentityStaysInDPAPINotPortableExport(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	p, err := parseProfile("socks5://127.0.0.1:1080#Demo")
	if err != nil {
		t.Fatal(err)
	}
	const anchor = `C:\Program Files\WindowsApps\Demo.Editor_1.2.3.4_x64__examplepubid0\Editor.exe`
	s := State{Profiles: []Profile{p}, SelectedProfileID: p.ID, Rules: []Rule{{Path: anchor, ProfileID: p.ID}}}
	// The zero-valued optional field is omitted, as in the previous format.
	if err := saveState(s); err != nil {
		t.Fatal(err)
	}
	legacy, err := loadState()
	if err != nil || len(legacy.Rules) != 1 || legacy.Rules[0] != s.Rules[0] || len(legacy.ProgramPackages) != 0 {
		t.Fatalf("legacy DPAPI state not compatible: %v", err)
	}
	// The synthetic family isn't registered on the test host. Use the same
	// DPAPI writer that persists identities confirmed by the AppModel API.
	s.ProgramPackages = map[string]programPackageIdentity{activityKey(anchor): {"Demo.Editor_examplepubid0", "Editor.exe"}}
	if err := saveState(s); err != nil {
		t.Fatal(err)
	}
	saved, err := loadState()
	if err != nil || !reflect.DeepEqual(saved.ProgramPackages, s.ProgramPackages) {
		t.Fatalf("machine-local identity was not retained: %v", err)
	}
	backup, err := encodeBackup(saved)
	if err != nil {
		t.Fatal(err)
	}
	inventory, _, err := encodeSettingsInventory(saved)
	if err != nil {
		t.Fatal(err)
	}
	var listed settingsInventory
	if json.Unmarshal(inventory, &listed) != nil || len(listed.ProgramRules) != 1 || listed.ProgramRules[0].Path != anchor {
		t.Fatal("inventory lost the program rule")
	}
	for _, contents := range [][]byte{backup, inventory} {
		if strings.Contains(string(contents), "ProgramPackages") || strings.Contains(string(contents), "RelativeExe") {
			t.Fatal("machine-local package identity escaped into a portable file")
		}
	}
	restored, err := openBackup(backup)
	if err != nil || len(restored.Rules) != 1 || restored.Rules[0] != s.Rules[0] || len(restored.ProgramPackages) != 0 {
		t.Fatalf("portable backup lost the original rule: %v", err)
	}
}

func TestProgramRulePathIssuesAreDistinctAndNeverApplied(t *testing.T) {
	path := `C:\SyntheticUser\Program.exe`
	s := State{Rules: []Rule{{Path: path}}}
	for _, tt := range []struct {
		pathResult rulePathResult
		kind       diagKind
	}{
		{rulePathResult{}, diagRuleMissing},
		{rulePathResult{ambiguous: true}, diagRuleAmbiguous},
		{rulePathResult{accessDenied: true}, diagRuleAccessDenied},
		{rulePathResult{unconfirmed: true}, diagRuleRejected},
	} {
		paths := programRulePaths{activityKey(path): tt.pathResult}
		got, err := paths.effectiveState(s)
		if err == nil || programRuleDiagnosticKind(err) != tt.kind || got.Rules[0].Path != path {
			t.Fatalf("rule issue not classified or preserved: result=%+v err=%v", got, err)
		}
		if strings.Contains(err.Error(), "SyntheticUser") {
			t.Fatalf("local diagnostic exposes full path instead of the affected EXE: %v", err)
		}
	}
	r := programRuleResolver{
		regular:    func(string) bool { return false },
		unresolved: func(string) rulePathResult { return rulePathResult{accessDenied: true} },
		dirNames: func(string) []string {
			t.Fatal("cannot infer an alternate EXE when Windows rejected access")
			return nil
		},
	}
	if got := r.resolve(`C:\SyntheticApp\app-1.0.0\Program.exe`); !got.accessDenied || got.path != "" {
		t.Fatalf("access denied is not a resolved path: %+v", got)
	}
}
