//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestPlacementClampsDisconnectedMonitorAndShrinksForSmallDisplays(t *testing.T) {
	p := savedMainPlacement{X: -4200, Y: -120, Width: 1550, Height: 1010, DPI: 96, Maximized: true}
	work := windowRect{left: 100, top: 50, right: 1300, bottom: 750}
	got := fitMainPlacement(p, work, 954, 809, 96)
	if got.X != 100 || got.Y != 50 || got.Width != 1200 || got.Height != 700 || !got.Maximized {
		t.Fatalf("detached monitor did not clamp: %+v", got)
	}
	work = windowRect{left: -1600, top: 100, right: 500, bottom: 1600}
	p = savedMainPlacement{X: -1400, Y: 200, Width: 1000, Height: 900, DPI: 96}
	got = fitMainPlacement(p, work, 1100, 1000, 120)
	if got.X != -1400 || got.Y != 200 || got.Width != 1250 || got.Height != 1125 {
		t.Fatalf("DPI relocation failed: %+v", got)
	}
}

func TestPlacementPersistenceRetainsNormalBoundsWhenMaximized(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	p := savedMainPlacement{X: 34, Y: 50, Width: 1037, Height: 900, DPI: 96}
	mainPlacement = p
	lastSavedPlacement = savedMainPlacement{}
	placementReady = true
	t.Cleanup(func() {
		placementReady = false
		mainPlacement = savedMainPlacement{}
		lastSavedPlacement = savedMainPlacement{}
	})
	rememberMainPlacement(windowRect{right: 1920, bottom: 1080}, true, 96)
	flushMainPlacement(0)
	p.Maximized = true
	if got := loadMainPlacement(placementPath()); got != p {
		t.Fatalf("restored placement: %+v expected %+v", got, p)
	}
	if err := os.WriteFile(placementPath(), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := loadMainPlacement(placementPath()); got.valid() {
		t.Fatalf("a corrupted file produced a valid placement: %+v", got)
	}
}

func TestProgramSearchUsesVisibleToRealIndex(t *testing.T) {
	rules := []Rule{{Path: `C:\Games\one.exe`}, {Path: `D:\Программы\Тестовая\Demo-App.exe`}, {Path: `C:\Work\two.exe`}, {Path: `E:\Demo\Test\another.exe`}}
	tests := []struct {
		needle       string
		count, first int
	}{
		{"", 4, 0}, {"ПРОГРАММЫ/тестовая", 1, 1}, {"demo", 2, 1}, {"missing", 0, -1}, {"ANOTHER.exe", 1, 3},
	}
	for _, test := range tests {
		match := matchingProgramRules(rules, test.needle)
		first := -1
		if len(match) > 0 {
			first = match[0]
		}
		if len(match) != test.count || first != test.first {
			t.Errorf("%q: got %v", test.needle, match)
		}
	}
}

func checkExpandedProgramWindow(t *testing.T, h uintptr, scale int) {
	t.Helper()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	state = State{}
	t.Cleanup(func() {
		state = State{}
		displayedPrograms = nil
		displayedRuleIndices = nil
		sitesOverview = 0
		programCount = 0
	})
	for i := 0; i < 80; i++ {
		state.Rules = append(state.Rules, Rule{Path: filepath.Join(`C:\Demo`, fmt.Sprintf("Program-%02d", i), "tool.exe")})
	}
	refresh()
	list := controls[idRules]
	send(list, 0x197, 65, 0) // LB_SETTOPINDEX
	top := send(list, 0x18e, 0, 0)
	if top < 60 {
		t.Fatalf("program list did not scroll: top=%d", top)
	}
	setText(controls[idProgramSearch], "program-73")
	if status := int(send(list, 0x18b, 0, 0)); status != 1 {
		t.Fatalf("search did not update native list: %d", status)
	}
	send(list, 0x186, 0, 0)
	if i := selectedRuleIndex(); i != 73 {
		t.Fatalf("filtered row 0 maps to rule %d, not 73", i)
	}
	if got := textOf(programCount); !strings.Contains(got, "1 из 80") {
		t.Fatalf("wrong result count: %q", got)
	}
	setText(controls[idProgramSearch], "__no_results__")
	if i := selectedRuleIndex(); i >= 0 {
		t.Fatalf("hidden rule still selected: %d", i)
	}
	selectRule(state.Rules[12].Path)
	if i := selectedRuleIndex(); i != 12 || textOf(controls[idProgramSearch]) != "" {
		t.Fatalf("selected rule not revealed: %d", i)
	}
	var oldOuter windowRect
	call("GetWindowRect", h, uintptr(unsafe.Pointer(&oldOuter)))
	oldPrograms := controlClientRect(h, list)
	oldJournal := controlClientRect(h, controls[idLog])
	if call("SetWindowPos", h, 0, 0, 0, uintptr(oldOuter.right-oldOuter.left+240), uintptr(oldOuter.bottom-oldOuter.top+230), 0x16) == 0 {
		t.Fatal("failed to enlarge test window")
	}
	var expanded windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&expanded)))
	layoutMainWindow(h)
	newPrograms := controlClientRect(h, list)
	newJournal := controlClientRect(h, controls[idLog])
	if newPrograms.bottom-newPrograms.top <= oldPrograms.bottom-oldPrograms.top || newJournal.bottom-newJournal.top <= oldJournal.bottom-oldJournal.top {
		t.Errorf("lists did not grow: programs %v -> %v, journal %v -> %v", oldPrograms, newPrograms, oldJournal, newJournal)
	}
	for id, control := range controls {
		item := controlClientRect(h, control)
		if item.right > expanded.right || item.bottom > expanded.bottom || item.left < 0 || item.top < 0 {
			t.Errorf("resized control %d escaped the client area: %v vs %v", id, item, expanded)
		}
	}
}
