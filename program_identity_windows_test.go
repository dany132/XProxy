//go:build windows

package main

import (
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
