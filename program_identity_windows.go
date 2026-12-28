//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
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
	path         string
	ambiguous    bool
	waiting      bool
	identity     programPackageIdentity
	accessDenied bool
	unconfirmed  bool
}

type programRulePathError struct {
	kind diagKind
	text string
}

func (e programRulePathError) Error() string { return e.text }

func programRuleDiagnosticKind(err error) diagKind {
	var pathError programRulePathError
	if errors.As(err, &pathError) {
		return pathError.kind
	}
	return diagRuleRejected
}

func inspectUnresolvedProgramPath(path string) rulePathResult {
	_, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrPermission):
		return rulePathResult{accessDenied: true}
	case errors.Is(err, os.ErrNotExist):
		return rulePathResult{}
	default:
		return rulePathResult{unconfirmed: true}
	}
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
	regular            func(string) bool
	packages           func(oldFullName string) []registeredAppPackage
	familyOf           func(fullName string) string
	registeredByFamily func(family string) []registeredAppPackage
	dirNames           func(string) []string
	scopedFile         func(root, path string) bool
	running            func(string) bool
	unresolved         func(string) rulePathResult
}

func windowsProgramRuleResolver() programRuleResolver {
	// Only take a process snapshot when an ordinary older EXE and a safe
	// newer candidate coexist. Reuse it for all rules in this refresh.
	var running map[string]bool
	packageFamilies := make(map[string][]registeredAppPackage)
	registeredByFamily := func(family string) []registeredAppPackage {
		if family == "" {
			return nil
		}
		key := strings.ToLower(family)
		if known, ok := packageFamilies[key]; ok {
			return known
		}
		known := registeredRulePackageFamily(family)
		packageFamilies[key] = known
		return known
	}
	return programRuleResolver{
		regular:  installedRulePath,
		packages: func(fullName string) []registeredAppPackage { return registeredByFamily(rulePackageFamily(fullName)) },
		familyOf: rulePackageFamily, registeredByFamily: registeredByFamily,
		unresolved: inspectUnresolvedProgramPath,
		dirNames:   boundedVersionDirs, scopedFile: scopedVersionFile,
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
	return resolveStateProgramRules(State{Rules: rules}, resolver)
}

func resolveStateProgramRules(s State, resolver programRuleResolver) programRulePaths {
	paths := make(programRulePaths, len(s.Rules))
	for _, rule := range s.Rules {
		key := activityKey(rule.Path)
		if _, ok := paths[key]; !ok {
			paths[key] = resolver.resolveWithIdentity(rule.Path, s.ProgramPackages[key])
		}
	}
	return paths
}

func (original rulePackagePath) matchesIdentity(known programPackageIdentity) bool {
	// Bind machine-local metadata back to the exact saved rule, so it
	// cannot expand that rule to another family or an EXE elsewhere.
	return known.Family != "" && strings.EqualFold(known.Family, original.identity[0]+"_"+original.identity[4]) &&
		strings.EqualFold(known.RelativeExe, original.relative)
}

func (r programRuleResolver) confirmRulePackage(path string, original rulePackagePath) programPackageIdentity {
	if r.familyOf == nil || r.registeredByFamily == nil || r.scopedFile == nil {
		return programPackageIdentity{}
	}
	known := programPackageIdentity{Family: r.familyOf(original.fullName), RelativeExe: original.relative}
	if !original.matchesIdentity(known) {
		return programPackageIdentity{}
	}
	// A lookalike path alone is not evidence that the original file
	// belonged to this package. Require the exact registered version
	// and install directory and an existing, canonical relative EXE.
	for _, p := range r.registeredByFamily(known.Family) {
		if strings.EqualFold(original.fullName, p.name) && strings.EqualFold(filepath.Join(original.root, original.fullName), p.path) &&
			r.scopedFile(p.path, path) && r.regular(path) {
			return known
		}
	}
	return programPackageIdentity{}
}

func (r programRuleResolver) withConfirmedPackageIdentities(s State) (State, bool) {
	var next map[string]programPackageIdentity
	for _, rule := range s.Rules {
		if !validExe(rule.Path) || strings.EqualFold(rule.Path, ownExe) || !strings.EqualFold(filepath.Clean(rule.Path), rule.Path) {
			continue
		}
		original, ok := versionedPackagePath(rule.Path)
		if !ok {
			continue
		}
		key := activityKey(rule.Path)
		if _, ok := next[key]; ok {
			continue
		}
		known := s.ProgramPackages[key]
		if !original.matchesIdentity(known) {
			known = r.confirmRulePackage(rule.Path, original)
		}
		if known.Family != "" {
			if next == nil {
				next = make(map[string]programPackageIdentity)
			}
			next[key] = known
		}
	}
	changed := !maps.Equal(s.ProgramPackages, next)
	s.ProgramPackages = next
	return s, changed
}

func (r programRuleResolver) resolveWithIdentity(path string, known programPackageIdentity) rulePathResult {
	if known.Family == "" || !validExe(path) || strings.EqualFold(path, ownExe) || !strings.EqualFold(filepath.Clean(path), path) {
		return r.resolve(path)
	}
	original, ok := versionedPackagePath(path)
	if !ok || !original.matchesIdentity(known) {
		return r.resolve(path)
	}
	// Unlike a legacy rule, a confirmed package stays pending if
	// registration is temporarily gone; never pick an unregistered copy.
	resolved := rulePathResult{}
	if r.registeredByFamily != nil {
		resolved, _ = r.resolvePackageCandidates(original, r.registeredByFamily(known.Family), true)
	}
	resolved.identity = known
	resolved.waiting = resolved.path == "" && !resolved.ambiguous
	return resolved
}

func (p programRulePaths) effectiveState(s State) (State, error) { return p.resolveAvailable(s, false) }
func absentRuleFile(path string) bool                            { _, absent := programWatchLocalPath(path); return absent }
func (p programRulePaths) effectiveAvailable(s State) (State, error) {
	return p.resolveAvailable(s, true)
}
func (p programRulePaths) resolveAvailable(s State, partial bool) (State, error) {
	missing := 0
	out := make([]Rule, 0, len(s.Rules))
	seen := make(map[string]string, len(s.Rules))
	for _, rule := range s.Rules {
		if err := validateProgramRuleExecutable(rule.Path, ownExe); err != nil {
			return s, err
		}
		found := p.lookup(rule.Path)
		if found.path == "" {
			if partial && !found.ambiguous && !found.accessDenied && !found.unconfirmed && (found.waiting || absentRuleFile(rule.Path)) && missing+1 < len(s.Rules) {
				missing++
				continue
			}
			name := filepath.Base(rule.Path)
			switch {
			case found.ambiguous:
				return s, programRulePathError{diagRuleAmbiguous, fmt.Sprintf("Для %s найдено несколько подходящих версий. Выберите нужный EXE в правиле", name)}
			case found.accessDenied:
				return s, programRulePathError{diagRuleAccessDenied, fmt.Sprintf("Windows отказала в доступе к %s. Проверьте доступ к файлу в этом правиле", name)}
			case found.unconfirmed:
				return s, programRulePathError{diagRuleRejected, fmt.Sprintf("Не удалось проверить файл %s. Правило не применено", name)}
			case found.waiting:
				return s, programRulePathError{diagRuleMissing, fmt.Sprintf("%s ожидает запуска: текущая версия пакета Windows или её EXE не подтверждены. Правило сохранено", name)}
			default:
				return s, programRulePathError{diagRuleMissing, fmt.Sprintf("Файл %s не найден. Выберите его правило и укажите EXE на этом компьютере", name)}
			}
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

func (r programRuleResolver) unresolvedPath(path string) rulePathResult {
	if r.unresolved == nil {
		return rulePathResult{}
	}
	return r.unresolved(path)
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
		return r.unresolvedPath(path)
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
	unresolved := r.unresolvedPath(path)
	if unresolved.accessDenied {
		return unresolved
	}
	if next := r.resolveVersionSibling(path, false); next.path != "" || next.ambiguous {
		return next
	}
	return unresolved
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
	if r.packages == nil {
		return rulePathResult{}, false
	}
	return r.resolvePackageCandidates(original, r.packages(original.fullName), false)
}

func (r programRuleResolver) resolvePackageCandidates(original rulePackagePath, candidates []registeredAppPackage, confirmed bool) (rulePathResult, bool) {
	var (
		best        registeredAppPackage
		bestVersion numericVersion
		ambiguous   bool
	)
	for _, p := range candidates {
		parts, version, ok := packageIdentity(p.name)
		if !ok {
			continue
		}
		for _, i := range []int{0, 2, 3, 4} {
			ok = ok && strings.EqualFold(original.identity[i], parts[i])
		}
		if !ok || !confirmed && p.path != "" && !strings.EqualFold(filepath.Join(original.root, p.name), p.path) {
			continue
		}
		if best.name == "" || version.cmp(bestVersion) > 0 {
			best, bestVersion, ambiguous = p, version, false
		} else if version.cmp(bestVersion) == 0 &&
			(!strings.EqualFold(best.name, p.name) || confirmed && !strings.EqualFold(best.path, p.path)) {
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
	if best.path == "" || confirmed && !strings.EqualFold(filepath.Join(original.root, best.name), best.path) {
		return rulePathResult{unconfirmed: true}, true
	}
	path := filepath.Join(best.path, original.relative)
	if !validExe(path) || strings.EqualFold(path, ownExe) {
		return rulePathResult{unconfirmed: true}, true
	}
	if !r.regular(path) {
		return r.unresolvedPath(path), true
	}
	if confirmed && (r.scopedFile == nil || !r.scopedFile(best.path, path)) {
		return rulePathResult{unconfirmed: true}, true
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
				return rulePathResult{ambiguous: true} // multiple possible version levels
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
