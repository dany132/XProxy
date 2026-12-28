//go:build windows

package main

import (
	"path/filepath"
	"strings"
	"unsafe"
)

const idProgramSearch = 305
const idSitesInMain = 272

var sitesOverview, programCount uintptr
var displayedRuleIndices []int
var displayedRulePaths programRulePaths

func matchingProgramRules(rules []Rule, query string) []int {
	return matchingProgramRulesWithPaths(rules, query, nil)
}

func matchingProgramRulesWithPaths(rules []Rule, query string, resolved programRulePaths) []int {
	key := func(value string) string { return strings.ToLower(strings.ReplaceAll(value, "/", "\\")) }
	needle := key(strings.TrimSpace(query))
	indices := make([]int, 0, len(rules))
	for i, r := range rules {
		found, known := resolved[activityKey(r.Path)]
		match := true
		for _, term := range strings.Fields(needle) {
			switch term {
			case ":нет":
				match = known && found.path == ""
			case ":есть":
				match = found.path != ""
			case ":обновлено":
				match = found.path != "" && !strings.EqualFold(found.path, r.Path)
			default:
				negative := strings.HasPrefix(term, "-") && len(term) > 1
				if negative {
					term = term[1:]
				}
				match = (strings.Contains(key(r.Path), term) || strings.Contains(key(found.path), term)) != negative
			}
			if !match {
				break
			}
		}
		if match {
			indices = append(indices, i)
		}
	}
	return indices
}
func visibleRuleIndex(row int) int {
	if row < 0 || row >= len(displayedRuleIndices) {
		return -1
	}
	idx := displayedRuleIndices[row]
	if idx < 0 || idx >= len(state.Rules) {
		return -1
	}
	return idx
}
func selectedRuleIndex() int { return visibleRuleIndex(sel(idRules)) }

func previousVisibleRulePath() string {
	row := sel(idRules)
	if row < 0 || row >= len(displayedPrograms) {
		return ""
	}
	return displayedPrograms[row].rulePath
}
func rebuildProgramList(keep string, defaultFirst bool) {
	h := controls[idRules]
	if h == 0 {
		return
	}
	query := textOf(controls[idProgramSearch])
	oldTopPath := ""
	top := int(send(h, 0x18e, 0, 0)) // LB_GETTOPINDEX
	if top >= 0 && top < len(displayedPrograms) {
		oldTopPath = displayedPrograms[top].rulePath
	}
	displayedRuleIndices = matchingProgramRulesWithPaths(state.Rules, query, displayedRulePaths)
	displayedPrograms = make([]programDisplayRow, 0, len(displayedRuleIndices))
	rows := make([]string, 0, len(displayedRuleIndices))
	selected, newTop := -1, -1
	for view, i := range displayedRuleIndices {
		r := state.Rules[i]
		savedPath := r.Path
		resolution := displayedRulePaths.lookup(savedPath)
		exists := resolution.path != ""
		if exists {
			r.Path = resolution.path
		}
		name, path := programRowText(r, exists)
		switch {
		case resolution.ambiguous:
			name = filepath.Base(savedPath) + " · выберите версию"
		case resolution.accessDenied:
			name = filepath.Base(savedPath) + " · доступ запрещён"
		case resolution.unconfirmed:
			name = filepath.Base(savedPath) + " · не проверен"
		case resolution.waiting:
			name = filepath.Base(savedPath) + " · ожидает запуска"
		}
		if strings.EqualFold(savedPath, keep) || strings.EqualFold(path, keep) {
			selected = view
		}
		if strings.EqualFold(savedPath, oldTopPath) {
			newTop = view
		}
		displayedPrograms = append(displayedPrograms, programDisplayRow{name: name, path: path, missing: !exists, rulePath: savedPath})
		rows = append(rows, name+"    |    "+path)
	}
	if selected < 0 && defaultFirst && strings.TrimSpace(query) == "" && keep == "" && len(rows) > 0 {
		selected = 0
	}
	send(h, 0xb, 0, 0)
	fill(idRules, rows, selected)
	if newTop >= 0 && (selected < 0 || newTop <= selected) {
		send(h, 0x197, uintptr(newTop), 0) // LB_SETTOPINDEX
	}
	send(h, 0xb, 1, 0)
	call("InvalidateRect", h, 0, 1)
	updateDashboardProgramHeadings()
}
func setupProgramSearch() {
	h := controls[idProgramSearch]
	send(h, 0xc5, 256, 0) // EM_SETLIMITTEXT
	watermark := utf("Найти по имени программы или пути")
	send(h, 0x1501, 0, uintptr(unsafe.Pointer(watermark))) // EM_SETCUEBANNER
}
