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

func TestResizablePlacementRestoresSizeAndClampsToMinimum(t *testing.T) {
	work := windowRect{left: -1600, top: 100, right: 500, bottom: 1600}
	saved := savedMainPlacement{X: -1400, Y: 200, Width: 1100, Height: 900, DPI: 96, Maximized: true}
	got := fitMainPlacement(saved, work, 1145, 809, 120)
	if want := (savedMainPlacement{X: -1400, Y: 200, Width: 1375, Height: 1125, DPI: 120, Maximized: true}); got != want {
		t.Fatalf("size/position not restored from the saved DPI: %+v; want %+v", got, want)
	}
	saved.Width, saved.Height, saved.Maximized = 954, 809, false
	if got := fitMainPlacement(saved, work, 1145, 809, 96); got.Width != 1145 || got.Height != 809 {
		t.Fatalf("0.7.13 placement must open at least at the new minimum: %+v", got)
	}
	saved.X, saved.Y, saved.Width, saved.Height = 300, 1490, -1, 0
	if got := fitMainPlacement(saved, work, 1145, 809, 96); got.X != -645 || got.Y != 791 || got.Width != 1145 || got.Height != 809 || got.Maximized {
		t.Fatalf("valid origin or work-area clamp lost because old size is invalid: %+v", got)
	}
	saved = savedMainPlacement{X: -4200, Y: -120, Width: 1550, Height: 1010, DPI: 96}
	work = windowRect{left: 100, top: 50, right: 1300, bottom: 750}
	got = fitMainPlacement(saved, work, 1145, 809, 96)
	if want := (savedMainPlacement{X: 100, Y: 50, Width: 1200, Height: 700, DPI: 96}); got != want {
		t.Fatalf("detached monitor did not recenter within the work area: %+v; want %+v", got, want)
	}
}

func TestResizableMinimumFitsWorkAreaAtSeveralDPI(t *testing.T) {
	if mainClientWidth != 954 || mainMinClientWidth != 1145 || mainClientHeight != 809 {
		t.Fatalf("the minimum must be 191 DIP wider than 0.7.13 with the same height")
	}
	for _, dpi := range []int{96, 120, 144, 192} {
		frame := mainFrame(dpi)
		fw, fh := int(frame.right-frame.left), int(frame.bottom-frame.top)
		for _, work := range []windowRect{{left: -1700, top: 60, right: 1800, bottom: 2200}, {left: 100, top: 45, right: 825, bottom: 600}} {
			width, height := int(work.right-work.left), int(work.bottom-work.top)
			scale, w, h := mainResizableInWork(work, dpi)
			if scale < 1 || scale > dpi*1000/96 || w > width || h > height ||
				w-fw != mainMinClientWidth*scale/1000 || h-fh != mainClientHeight*scale/1000 {
				t.Fatalf("minimum %dx%d (scale %d) does not fit %v at DPI %d", w, h, scale, work, dpi)
			}
			if width > 3000 && scale != dpi*1000/96 {
				t.Fatalf("normal display did not get the requested DPI %d: %d", dpi, scale)
			}
			if width < 1000 && scale >= 1000 {
				t.Fatalf("small work area failed to reduce the layout scale: %d", scale)
			}
		}
	}
}

func TestPlacementPersistenceWritesNormalPosition(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	p := savedMainPlacement{X: 34, Y: 50, Width: 1037, Height: 900, DPI: 96}
	placementReady = true
	t.Cleanup(func() {
		placementReady = false
		mainPlacement = savedMainPlacement{}
		lastSavedPlacement = savedMainPlacement{}
	})
	mainPlacement = savedMainPlacement{X: -300, Y: 52, Width: 1520, Height: 1000, DPI: 96, Maximized: true}
	lastSavedPlacement = savedMainPlacement{}
	rememberMainPlacement(windowRect{left: 34, top: 50, right: 1071, bottom: 950}, 96)
	flushMainPlacement(0)
	if got := loadMainPlacement(placementPath()); got != p {
		t.Fatalf("saved normal placement: %+v expected %+v", got, p)
	}
	if err := os.WriteFile(placementPath(), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := loadMainPlacement(placementPath()); got.hasPosition() {
		t.Fatalf("a corrupted file produced a valid position: %+v", got)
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

func checkResizableProgramWindow(t *testing.T, h uintptr) {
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
	var client windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	for id, control := range controls {
		item := controlClientRect(h, control)
		if item.right > client.right || item.bottom > client.bottom || item.left < 0 || item.top < 0 {
			t.Errorf("resizable control %d escaped the client area: %v vs %v", id, item, client)
		}
	}
}
