//go:build windows

package main

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"
)

func TestMainListRowsUseSolidGrayAndSlateBlueWithoutFrame(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldState, oldPrograms, oldSites, oldScale := state, displayedPrograms, dashboardSiteRows, mainUIScale
	defer func() {
		state, displayedPrograms, dashboardSiteRows, mainUIScale = oldState, oldPrograms, oldSites, oldScale
	}()
	state = State{SelectedProfileID: "saved", Profiles: []Profile{{ID: "saved", Name: "Saved"}, {ID: "other", Name: "Other"}}}
	displayedPrograms = []programDisplayRow{{name: "Example.exe"}, {name: "Other.exe"}}
	dashboardSiteRows = [][2]string{{"GeoSite", "youtube"}}
	type sample struct {
		name      string
		draw      func(*drawItem)
		item      uint32
		flags     uint32
		fill      uintptr
		serverBar bool
		caretMark bool
	}
	samples := []sample{
		{"plain program", drawProgramRow, 0, 0, mainListBaseFill, false, false},
		{"odd program", drawProgramRow, 1, 0, mainListBaseFill, false, false},
		{"program selection", drawProgramRow, 0, dPressed, mainListSelectedFill, false, false},
		{"program caret only", drawProgramRow, 0, dFocus, mainListBaseFill, false, true},
		{"selected site with hidden caret", drawDashboardSiteRow, 0, dPressed | dFocus | dNoFocus, mainListSelectedFill, false, false},
		{"site caret only", drawDashboardSiteRow, 0, dFocus, mainListBaseFill, false, true},
		{"other server selection", drawServerRow, 1, dPressed, mainListSelectedFill, false, false},
		{"saved server while other selected", drawServerRow, 0, 0, mainListBaseFill, true, false},
		{"saved and selected server", drawServerRow, 0, dPressed | dFocus, mainListSelectedFill, true, false},
		{"empty list focus", drawProgramRow, ^uint32(0), dPressed | dFocus, mainListBaseFill, false, false},
	}
	read := gdi.NewProc("GetPixel")
	for _, scale := range []int{1000, 1250, 1500, 2000} {
		mainUIScale = scale
		sz := windowRect{right: int32(scaleMain(360)), bottom: int32(scaleMain(46))}
		s := makeTestSurface(t, int(sz.right), int(sz.bottom))
		for _, tc := range samples {
			drawButtonBuffered(&drawItem{item: tc.item, state: tc.flags, dc: s.dc, rect: sz}, tc.draw)
			inset := int32(max(2, scaleMain(2)))
			for _, xy := range [][2]int32{
				{sz.right - 1, 0}, {sz.right - 1, sz.bottom / 2}, {sz.right - 1 - inset, sz.bottom / 2},
				{sz.right / 2, sz.bottom - 1}, {sz.right * 3 / 4, sz.bottom / 2},
				{sz.right * 3 / 4, inset}, {sz.right * 3 / 4, sz.bottom - inset - 1},
			} {
				if got, _, _ := read.Call(s.dc, uintptr(xy[0]), uintptr(xy[1])); got != tc.fill {
					t.Errorf("%d%% %s: pixel %v = %#x, want solid fill %#x (no frame)", scale/10, tc.name, xy, got, tc.fill)
				}
			}
			caret := tc.fill
			if tc.caretMark {
				caret = mainListCaretMark
			}
			if got, _, _ := read.Call(s.dc, uintptr(scaleMain(5)), uintptr(sz.bottom/2)); got != caret {
				t.Errorf("%d%% %s: caret pixel = %#x, want %#x", scale/10, tc.name, got, caret)
			}
			left := tc.fill
			if tc.serverBar {
				left = focusColor
			}
			if got, _, _ := read.Call(s.dc, 0, uintptr(sz.bottom/2)); got != left {
				t.Errorf("%d%% %s: left pixel = %#x, want %#x", scale/10, tc.name, got, left)
			}
		}
		s.close()
	}
}

func TestMainListEmptyAreaMatchesNormalRow(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldControls, oldBrush := controls, mainListBrush
	controls = map[int]uintptr{idProfiles: 21, idRules: 22, idSiteRuleList: 23}
	mainListBrush = 0
	defer func() {
		if mainListBrush != 0 {
			gdi.NewProc("DeleteObject").Call(mainListBrush)
		}
		controls, mainListBrush = oldControls, oldBrush
	}()
	s := makeTestSurface(t, 12, 12)
	defer s.close()
	r := windowRect{right: 12, bottom: 12}
	for _, h := range controls {
		brush := controlColors(0x134, s.dc, h) // WM_CTLCOLORLISTBOX
		if brush == 0 || call("FillRect", s.dc, uintptr(unsafe.Pointer(&r)), brush) == 0 {
			t.Fatal("cannot paint an empty list background")
		}
		if color, _, _ := gdi.NewProc("GetPixel").Call(s.dc, 6, 6); color != mainListBaseFill {
			t.Fatalf("empty list background = %#x, want row background %#x", color, mainListBaseFill)
		}
	}
}

func TestSiteCatalogOwnerDrawKeepsNativeStringsAndSelections(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old := state
	state = State{}
	defer func() { state = old }()
	if !makeSiteRulesWindow() {
		t.Fatal("cannot create isolated catalog")
	}
	defer call("DestroyWindow", siteWindow)
	for _, tab := range []siteCatalogKind{tabGeoSite, tabGeoIP} {
		switchSiteCatalog(tab)
		tags := []string{"youtube", "openai"}
		if tab == tabGeoIP {
			tags = []string{"ru", "us"}
		}
		for _, list := range []uintptr{siteAvailable, siteSelected} {
			context := fmt.Sprintf("%s owned list %d", tab.name(), call("GetDlgCtrlID", list))
			style := call("GetWindowLongPtrW", list, ^uintptr(15)) // GWL_STYLE
			if style&0x0850 != 0x0850 {                            // EXTENDEDSEL, OWNERDRAWFIXED, HASSTRINGS
				t.Fatalf("%s: wrong style %#x", context, style)
			}
			wantHeight := max(1, siteDialogSurface.px(22))
			if got := int(send(list, 0x1a1, 0, 0)); got != wantHeight {
				t.Fatalf("%s: owner-measured row height = %d, want %d", context, got, wantHeight)
			}
			chosen := list == siteSelected
			setSiteList(list, tags, chosen)
			for i := range tags {
				send(list, 0x185, 1, uintptr(i)) // LB_SETSEL
				if got, want := siteCatalogRowLabel(list, uint32(i)), tab.label(tags[i], chosen); got != want {
					t.Fatalf("%s: row string %q, want %q", context, got, want)
				}
			}
			if got := selectedSiteIndices(list, len(tags)); len(got) != 2 || got[0] != 0 || got[1] != 1 {
				t.Fatalf("%s: native multi-selection changed: %v", context, got)
			}
			s := makeTestSurface(t, 180, wantHeight)
			d := drawItem{id: uint32(call("GetDlgCtrlID", list)), item: 0, state: dPressed | dFocus,
				window: list, dc: s.dc, rect: windowRect{right: 180, bottom: int32(wantHeight)}}
			got := send(siteWindow, 0x2b, uintptr(d.id), uintptr(unsafe.Pointer(&d))) // WM_DRAWITEM
			pixel, _, _ := gdi.NewProc("GetPixel").Call(s.dc, 179, 0)
			s.close()
			if got != 1 || pixel != listCaretFill {
				t.Errorf("%s: catalog draw callback returned %d and fill %#x", context, got, pixel)
			}
		}
	}
}
