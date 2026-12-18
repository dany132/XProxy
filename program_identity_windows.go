//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// A rule keeps its original path as the user-selected anchor. Resolve only the
// exact full paths sent to the filter; neither a bare EXE name nor a wildcard
// belongs in the filter config.
type rulePathResult struct {
	path      string
	ambiguous bool
}

type programRulePaths map[string]rulePathResult

func (p programRulePaths) lookup(path string) rulePathResult {
	return p[activityKey(path)]
}

type registeredAppPackage struct {
	name string
	path string
}

type programRuleResolver struct {
	regular    func(string) bool
	packages   func(oldFullName string) []registeredAppPackage
	dirNames   func(string) []string
	scopedFile func(root, path string) bool
	running    func(string) bool
}

func windowsProgramRuleResolver() programRuleResolver {
	// Only take a process snapshot when an ordinary older EXE and a safe
	// newer candidate coexist. Reuse it for all rules in this refresh.
	var running map[string]bool
	return programRuleResolver{
		regular: installedRulePath, packages: registeredRulePackages,
		dirNames: boundedVersionDirs, scopedFile: scopedVersionFile,
		running: func(path string) bool {
			if running == nil {
				running = make(map[string]bool)
				paths, err := runningExecutables()
				if err == nil {
					for _, executable := range paths {
						running[activityKey(executable)] = true
					}
				}
			}
			return running[activityKey(path)]
		},
	}
}

func resolveProgramRules(rules []Rule, resolver programRuleResolver) programRulePaths {
	paths := make(programRulePaths, len(rules))
	for _, rule := range rules {
		key := activityKey(rule.Path)
		if _, ok := paths[key]; !ok {
			paths[key] = resolver.resolve(rule.Path)
		}
	}
	return paths
}

func (p programRulePaths) effectiveState(s State) (State, error) {
	out := make([]Rule, 0, len(s.Rules))
	seen := make(map[string]string, len(s.Rules))
	for _, rule := range s.Rules {
		if err := validateProgramRuleExecutable(rule.Path, ownExe); err != nil {
			return s, err
		}
		found := p.lookup(rule.Path)
		if found.path == "" {
			if found.ambiguous {
				return s, fmt.Errorf("Для %s найдено несколько подходящих версий. Выберите нужный EXE в правиле", filepath.Base(rule.Path))
			}
			return s, fmt.Errorf("Файл %s не найден. Выберите его правило и укажите EXE на этом компьютере", filepath.Base(rule.Path))
		}
		if err := validateProgramRuleExecutable(found.path, ownExe); err != nil {
			return s, err
		}
		rule.Path = found.path
		key := activityKey(rule.Path)
		if profile, exists := seen[key]; exists {
			if profile != rule.ProfileID {
				return s, fmt.Errorf("Для %s найдены конфликтующие правила", filepath.Base(rule.Path))
			}
			continue
		}
		seen[key] = rule.ProfileID
		out = append(out, rule)
	}
	s.Rules = out
	return s, nil
}

func (r programRuleResolver) resolve(path string) rulePathResult {
	if !validExe(path) || strings.EqualFold(path, ownExe) {
		return rulePathResult{}
	}
	if strings.Contains(path, "/") || !strings.EqualFold(filepath.Clean(path), path) {
		return rulePathResult{}
	}
	if parts, ok := versionedPackagePath(path); ok {
		// In WindowsApps an older package may still be on disk during an
		// update. The current user's registered package wins in that case.
		if candidate, registered := r.resolvePackage(parts); registered {
			return candidate
		}
		if r.regular(path) {
			return rulePathResult{path: path}
		}
		return rulePathResult{}
	}
	// In an ordinary versioned installation, keep an existing exact rule
	// unless only one safe newer candidate is actually running and the saved
	// version is not. A leftover old EXE alone does not win over its upgrade.
	if r.regular(path) {
		if newer := r.resolveVersionSibling(path, true); newer.path != "" && !r.running(path) {
			return newer
		}
		return rulePathResult{path: path}
	}
	return r.resolveVersionSibling(path, false)
}

type numericVersion [4]uint32

func parseNumericVersion(s string) (numericVersion, bool) {
	var v numericVersion
	parts := strings.Split(s, ".")
	if len(parts) < 3 || len(parts) > len(v) {
		return v, false
	}
	for i, part := range parts {
		if part == "" {
			return v, false
		}
		for _, x := range part {
			if x < '0' || x > '9' {
				return v, false
			}
		}
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return v, false
		}
		v[i] = uint32(n)
	}
	return v, true
}

func (v numericVersion) cmp(other numericVersion) int {
	for i := range v {
		if v[i] > other[i] {
			return 1
		}
		if v[i] < other[i] {
			return -1
		}
	}
	return 0
}

type rulePackagePath struct {
	root, fullName, relative string
	identity                 []string
}

func packageIdentity(fullName string) ([]string, numericVersion, bool) {
	parts := strings.Split(fullName, "_")
	if len(parts) != 5 || parts[0] == "" || parts[2] == "" || parts[4] == "" || strings.Count(parts[1], ".") != 3 {
		return nil, numericVersion{}, false
	}
	v, ok := parseNumericVersion(parts[1])
	return parts, v, ok
}

func versionedPackagePath(path string) (rulePackagePath, bool) {
	parts := strings.Split(path, string(filepath.Separator))
	for i := 1; i+2 < len(parts); i++ {
		if !strings.EqualFold(parts[i], "WindowsApps") {
			continue
		}
		id, _, ok := packageIdentity(parts[i+1])
		if !ok {
			return rulePackagePath{}, false
		}
		return rulePackagePath{
			root: strings.Join(parts[:i+1], string(filepath.Separator)), fullName: parts[i+1],
			relative: strings.Join(parts[i+2:], string(filepath.Separator)), identity: id,
		}, true
	}
	return rulePackagePath{}, false
}

func (r programRuleResolver) resolvePackage(original rulePackagePath) (rulePathResult, bool) {
	var (
		best        registeredAppPackage
		bestVersion numericVersion
		ambiguous   bool
	)
	for _, p := range r.packages(original.fullName) {
		parts, version, ok := packageIdentity(p.name)
		if !ok {
			continue
		}
		for _, i := range []int{0, 2, 3, 4} {
			ok = ok && strings.EqualFold(original.identity[i], parts[i])
		}
		if !ok || p.path != "" && !strings.EqualFold(filepath.Join(original.root, p.name), p.path) {
			continue
		}
		if best.name == "" || version.cmp(bestVersion) > 0 {
			best, bestVersion, ambiguous = p, version, false
		} else if version.cmp(bestVersion) == 0 && !strings.EqualFold(best.name, p.name) {
			ambiguous = true
		}
	}
	if best.name == "" {
		return rulePathResult{}, false
	}
	if ambiguous {
		return rulePathResult{ambiguous: true}, true
	}
	// Once Windows identifies a registered version, do not fall back to
	// an older on-disk executable if the current version moved its EXE.
	if best.path == "" {
		return rulePathResult{}, true
	}
	path := filepath.Join(best.path, original.relative)
	if !validExe(path) || strings.EqualFold(path, ownExe) || !r.regular(path) {
		return rulePathResult{}, true
	}
	return rulePathResult{path: path}, true
}

// Known conventional updater directory shapes, never a loose substring or a
// recursive search. The same relative path must remain below the same install
// root, with an unambiguous single newer version.
var ruleVersionDir = regexp.MustCompile("(?i)^(app-|v)?([0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?)$")

func parseVersionDir(path string) (string, numericVersion, bool) {
	match := ruleVersionDir.FindStringSubmatch(path)
	if match == nil {
		return "", numericVersion{}, false
	}
	v, ok := parseNumericVersion(match[2])
	return strings.ToLower(match[1]), v, ok
}

func (r programRuleResolver) resolveVersionSibling(path string, mustBeRunning bool) rulePathResult {
	var oldDir, prefix string
	var oldVersion numericVersion
	for child := filepath.Dir(path); ; child = filepath.Dir(child) {
		root := filepath.Dir(child)
		if root == child || filepath.Dir(root) == root {
			break // not directly under a drive root
		}
		if p, v, ok := parseVersionDir(filepath.Base(child)); ok {
			if oldDir != "" {
				return rulePathResult{} // multiple possible version levels
			}
			oldDir, prefix, oldVersion = child, p, v
		}
	}
	if oldDir == "" {
		return rulePathResult{}
	}
	root := filepath.Dir(oldDir)
	relative, err := filepath.Rel(oldDir, path)
	if err != nil || relative == "." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return rulePathResult{}
	}
	var picked string
	for _, name := range r.dirNames(root) {
		if p, version, ok := parseVersionDir(name); !ok || p != prefix || version.cmp(oldVersion) <= 0 {
			continue
		}
		full := filepath.Join(root, name, relative)
		if !validExe(full) || strings.EqualFold(full, ownExe) || !r.scopedFile(root, full) {
			continue
		}
		if mustBeRunning && (r.running == nil || !r.running(full)) {
			continue
		}
		if picked != "" && !strings.EqualFold(full, picked) {
			return rulePathResult{ambiguous: true}
		}
		picked = full
	}
	return rulePathResult{path: picked}
}

func boundedVersionDirs(root string) []string {
	dir, err := os.Open(root)
	if err != nil {
		return nil
	}
	defer dir.Close()
	const limit = 256
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && err != io.EOF || len(entries) > limit {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func scopedVersionFile(root, path string) bool {
	// EvalSymlinks catches junctions as well as symlinks. Do not silently
	// attach a rule to a same-named executable outside the saved install root.
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return false
	}
	for p := path; !strings.EqualFold(p, root); p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || p == path && !info.Mode().IsRegular() {
			return false
		}
	}
	canonical, err := filepath.EvalSymlinks(path)
	return err == nil && strings.EqualFold(filepath.Clean(canonical), path)
}
