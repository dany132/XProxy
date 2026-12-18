//go:build windows

package main

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"
)

func TestServerTableUsesNativeRowWidthWithAndWithoutScrollbar(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldWin, oldControls, oldScale := win, controls, mainUIScale
	oldWidth, oldHeight, oldRatios := mainLayoutWidth, mainLayoutHeight, dashboardPanels
	defer func() {
		win, controls, mainUIScale = oldWin, oldControls, oldScale
		mainLayoutWidth, mainLayoutHeight, dashboardPanels = oldWidth, oldHeight, oldRatios
	}()
	win = call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("STATIC"))), 0, 0x80000000,
		0, 0, 1700, 1000, 0, 0, moduleHandle(), 0)
	if win == 0 {
		t.Fatal("cannot create hidden native listbox test window")
	}
	defer call("DestroyWindow", win)
	controls = map[int]uintptr{}

	for _, scale := range []int{775, 1000, 1250, 1500, 2000} {
		mainUIScale = scale
		mainLayoutWidth, mainLayoutHeight = scaleMain(mainClientWidth), scaleMain(mainClientHeight)
		for _, ratio := range []int{0, 1, dashboardRatioUnit - 1} {
			dashboardPanels = dashboardRatios{Servers: ratio}
			r := dashboardPosition(mainLayoutItem{id: idProfiles, x: serverListX, y: serverListY, w: serverListWidth, h: serverListHeight})
			profiles := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("LISTBOX"))), 0, 0x50210151,
				uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), win, idProfiles, moduleHandle(), 0)
			if profiles == 0 {
				t.Fatal("cannot create native profile list")
			}
			controls[idProfiles] = profiles
			send(profiles, 0x1a0, 0, uintptr(scaleMain(dashboardServerRowHeight))) // LB_SETITEMHEIGHT

			prevWidth := int32(0)
			for _, count := range []int{1, 25} {
				items := make([]string, count)
				for i := range items {
					items[i] = fmt.Sprintf("profile %d", i)
				}
				fill(idProfiles, items, 0)
				var row windowRect
				if send(profiles, 0x198, 0, uintptr(unsafe.Pointer(&row))) == ^uintptr(0) { // LB_GETITEMRECT
					t.Fatal("cannot measure native list row")
				}
				if got := row.bottom - row.top; got != int32(scaleMain(dashboardServerRowHeight)) {
					t.Fatalf("scale=%d: native row height %d", scale, got)
				}
				header := serverTableHeaderRect(profiles)
				width := header.right - header.left
				if count > 1 && width >= prevWidth {
					t.Fatalf("scale=%d: expected native scrollbar to reduce client width %d -> %d", scale, prevWidth, width)
				}
				prevWidth = width
				row.left, row.right = row.left+r.left, row.right+r.left
				headerCells, rowCells := serverTableCells(header), serverTableCells(row)
				if headerCells[0].left != int32(scaleMain(serverTitleX)) {
					t.Fatalf("scale=%d: heading begins at %d, want the title x=%d", scale, headerCells[0].left, scaleMain(serverTitleX))
				}
				for i, cell := range headerCells {
					if cell.right <= cell.left || cell.left != rowCells[i].left || cell.right != rowCells[i].right {
						t.Fatalf("scale=%d ratio=%d profiles=%d col=%d: header %+v row %+v", scale, ratio, count, i, cell, rowCells[i])
					}
				}
			}
			call("DestroyWindow", profiles)
		}
	}
}

func TestServerMetricTableTextLeavesUntestedCellsBlank(t *testing.T) {
	for _, tt := range []struct {
		got, want string
		color     uintptr
	}{
		{"", "", 0},
		{"17 мс", "17 мс", serverMetricSuccess},
		{"42 мс · 3/3", "42 мс", serverMetricSuccess},
		{"142.6 Мбит/с", "142.6 Мбит/с", serverMetricSuccess},
		{"Ошибка", "Ошибка", errorText},
		{"В очереди", "ожидание", mutedText},
		{"…", "…", mutedText},
	} {
		got, color := serverMetricText(tt.got)
		if got != tt.want || color != tt.color {
			t.Errorf("value %q: got %q with %#x; want %q with %#x", tt.got, got, color, tt.want, tt.color)
		}
	}
}

func TestServerMetricAxesKeepGapAndFitAtMinimumWidth(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	originalScale := mainUIScale
	defer func() { mainUIScale = originalScale }()
	for _, scale := range []int{775, 1000, 1250, 1500, 2000} {
		t.Run(fmt.Sprint(scale), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			mainUIScale = scale
			// Include the maximum expected scrollbar width at this DPI.
			minWidth, normal, wide := int32(scaleMain(301)), int32(scaleMain(378)), int32(scaleMain(600))
			prev := serverTableCells(windowRect{right: minWidth, bottom: 60})
			for width := minWidth + 1; width <= wide; width++ {
				cells := serverTableCells(windowRect{right: width, bottom: 60})
				for i := 1; i < len(cells); i++ {
					delta2 := cells[i].left + cells[i].right - prev[i].left - prev[i].right
					if delta2 < 0 || delta2 > 2 {
						t.Fatalf("width=%d col=%d: center jumps %+v -> %+v", width, i, prev[i], cells[i])
					}
				}
				prev = cells
			}
			gap := func(cells [1 + serverMetricCount]windowRect, i int) int32 {
				return cells[i+1].left + cells[i+1].right - cells[i].left - cells[i].right
			}
			standard := serverTableCells(windowRect{right: normal, bottom: 60})
			for i := 1; i < serverMetricCount; i++ {
				if gap(prev, i) < gap(standard, i)+int32(scaleMain(30)) {
					t.Fatalf("metric columns did not open up at greater width: %+v -> %+v", standard, prev)
				}
			}
			surface := makeTestSurface(t, 20, 20)
			defer surface.close()
			f := uiFont(uintptr(scale*14/1000), 400)
			if f == 0 {
				t.Fatal("cannot create server table font")
			}
			defer gdi.NewProc("DeleteObject").Call(f)
			sel := gdi.NewProc("SelectObject")
			old, _, _ := sel.Call(surface.dc, f)
			defer sel.Call(surface.dc, old)
			row := windowRect{right: minWidth, bottom: 60}
			for i, txt := range []string{"4999 мс", "6999 мс", "999.9 Мбит/с"} {
				var size point
				gdi.NewProc("GetTextExtentPoint32W").Call(surface.dc, uintptr(unsafe.Pointer(utf(txt))), uintptr(len([]rune(txt))), uintptr(unsafe.Pointer(&size)))
				cell := serverMetricCell(row, i)
				if size.X <= 0 || size.X > cell.right-cell.left {
					t.Errorf("measurement %q (%d px) clips at minimum width in %d px cell", txt, size.X, cell.right-cell.left)
				}
			}
		})
	}
}
