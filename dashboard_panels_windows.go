//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"unsafe"
)

// Splits are relative to the pair of panels, in ten-thousandths. Zero keeps
// the previous default dashboard distribution, separately for either axis.
type dashboardRatios struct {
	Servers int `json:"servers,omitempty"`
	Work    int `json:"work,omitempty"`
}

const (
	dashboardRatioUnit  = 10000
	dashboardMinServers = 492
	dashboardMinRules   = 369
	dashboardMinWork    = 306
	dashboardMinJournal = 169 // Preserve the minimum text area with the taller title and gap.
)
const (
	dashboardNoSplit = iota
	dashboardVertical
	dashboardHorizontal
)

var dashboardPanels, savedDashboardPanels dashboardRatios
var dashboardSplitHover int

const dashboardDragTimerID = 13

var dashboardSplitDrag struct {
	axis, grab, x, y int
	pending, timer   bool
}

func dashboardPanelFile() string {
	if os.Getenv("LOCALAPPDATA") == "" {
		return ""
	}
	return filepath.Join(localDir(), "dashboard-panels.json")
}
func loadDashboardPanels(path string) (p dashboardRatios) {
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(b) > 1024 || json.Unmarshal(b, &p) != nil {
		return dashboardRatios{}
	}
	if p.Servers < 0 || p.Servers >= dashboardRatioUnit {
		p.Servers = 0
	}
	if p.Work < 0 || p.Work >= dashboardRatioUnit {
		p.Work = 0
	}
	return
}
func initDashboardPanels() {
	dashboardPanels = loadDashboardPanels(dashboardPanelFile())
	savedDashboardPanels = dashboardPanels
}
func flushDashboardPanels() error {
	if settingsCheckpointBlocked {
		return nil
	}
	path := dashboardPanelFile()
	if path == "" || dashboardPanels == savedDashboardPanels {
		return nil
	}
	b, err := json.Marshal(dashboardPanels)
	if err != nil {
		return err
	}
	if err = atomicWrite(path, b); err != nil {
		return err
	}
	savedDashboardPanels = dashboardPanels
	return nil
}

// Both layout and mouse handling use the same available units and minima.
func dashboardPanelExtents(width, height int) (totalX, totalY, baseX, baseY, availX, availY int) {
	baseX = scaleMain(dashboardServerEdge) - scaleMain(dashboardLeftEdge)
	baseY = scaleMain(dashboardPaneBottom) - scaleMain(dashboardPaneY)
	availX = max(0, width-scaleMain(mainClientWidth))
	availY = max(0, height-scaleMain(mainClientHeight))
	totalX = baseX + scaleMain(dashboardEndX) - scaleMain(dashboardRuleEdge) + availX
	totalY = baseY + scaleMain(791) - scaleMain(dashboardJournalY) + availY
	return
}
func fitPanelSize(desired, total, firstMin, secondMin int) int {
	if total < 1 {
		return 0
	}
	// Because mainUIScale also shrinks when the work area is small, this branch
	// is defensive against a transient WM_SIZE during window creation.
	if total < firstMin+secondMin {
		if firstMin+secondMin == 0 {
			return min(max(0, desired), total)
		}
		return (total * firstMin) / (firstMin + secondMin)
	}
	return min(max(desired, firstMin), total-secondMin)
}
func savedPanelSize(ratio, total, defaultSize, firstMin, secondMin int) int {
	if ratio > 0 && ratio < dashboardRatioUnit {
		defaultSize = (ratio*total + dashboardRatioUnit/2) / dashboardRatioUnit
	}
	return fitPanelSize(defaultSize, total, firstMin, secondMin)
}
func dashboardPanelDeltas(width, height int, p dashboardRatios) (left, right, pane, journal int) {
	tx, ty, bx, by, dx, dy := dashboardPanelExtents(width, height)
	left = savedPanelSize(p.Servers, tx, bx+dx*56/100, scaleMain(dashboardMinServers), scaleMain(dashboardMinRules)) - bx
	pane = savedPanelSize(p.Work, ty, by+dy*3/5, scaleMain(dashboardMinWork), scaleMain(dashboardMinJournal)) - by
	return left, dx - left, pane, dy - pane
}
func dashboardRatioAt(axis, x, y, grab int) int {
	tx, ty, _, _, _, _ := dashboardPanelExtents(mainLayoutWidth, mainLayoutHeight)
	size, total := 0, tx
	if axis == dashboardVertical {
		size = fitPanelSize(x-grab-scaleMain(dashboardLeftEdge), tx, scaleMain(dashboardMinServers), scaleMain(dashboardMinRules))
	} else {
		size = fitPanelSize(y-grab-scaleMain(dashboardPaneY), ty, scaleMain(dashboardMinWork), scaleMain(dashboardMinJournal))
		total = ty
	}
	return min(dashboardRatioUnit-1, max(1, (size*dashboardRatioUnit+total/2)/max(1, total)))
}

func dashboardSplitRects() (vertical, horizontal windowRect) {
	left, right, pane, _ := dashboardExtra()
	sc := func(n int) int32 { return int32(scaleMain(n)) }
	vertical = windowRect{
		left: sc(dashboardServerEdge) + int32(left), top: sc(dashboardPaneY),
		right: sc(dashboardRuleEdge) + int32(left), bottom: sc(dashboardPaneBottom) + int32(pane),
	}
	horizontal = windowRect{
		left: sc(dashboardLeftEdge), top: sc(dashboardPaneBottom) + int32(pane),
		right: sc(dashboardEndX) + int32(left+right), bottom: sc(dashboardJournalY) + int32(pane),
	}
	return
}
func insideDashboardRect(r windowRect, x, y int) bool {
	return x >= int(r.left) && x < int(r.right) && y >= int(r.top) && y < int(r.bottom)
}
func dashboardSplitHit(x, y int) int {
	if mainLayoutWidth == 0 || mainLayoutHeight == 0 {
		return dashboardNoSplit
	}
	v, h := dashboardSplitRects()
	if insideDashboardRect(v, x, y) {
		return dashboardVertical
	}
	if insideDashboardRect(h, x, y) {
		return dashboardHorizontal
	}
	return dashboardNoSplit
}
func drawDashboardGrips(dc uintptr) {
	v, h := dashboardSplitRects()
	mark := func(r windowRect, axis int) {
		thickness := int32(max(2, scaleMain(2)))
		length := int32(max(20, scaleMain(28)))
		cx, cy := (r.left+r.right)/2, (r.top+r.bottom)/2
		color := uintptr(outlineColor)
		if dashboardSplitHover == axis || dashboardSplitDrag.axis == axis {
			color = secondaryText
		}
		if axis == dashboardVertical {
			r = windowRect{cx - thickness/2, cy - length/2, cx - thickness/2 + thickness, cy - length/2 + length}
		} else {
			r = windowRect{cx - length/2, cy - thickness/2, cx - length/2 + length, cy - thickness/2 + thickness}
		}
		outlineFill(dc, r, color)
	}
	mark(v, dashboardVertical)
	mark(h, dashboardHorizontal)
}
func cursorForDashboardSplit(axis int) {
	id := uintptr(32644) // IDC_SIZEWE
	if axis == dashboardHorizontal {
		id = 32645
	} // IDC_SIZENS
	call("SetCursor", call("LoadCursorW", 0, id))
}
func dashboardSetHover(h uintptr, axis int) {
	if axis == dashboardSplitHover {
		return
	}
	v, bar := dashboardSplitRects()
	for _, a := range []int{dashboardSplitHover, axis} {
		switch a {
		case dashboardVertical:
			call("InvalidateRect", h, uintptr(unsafe.Pointer(&v)), 0)
		case dashboardHorizontal:
			call("InvalidateRect", h, uintptr(unsafe.Pointer(&bar)), 0)
		}
	}
	dashboardSplitHover = axis
}
func dashboardMousePoint(l uintptr) (x, y int) {
	return int(int16(l & 0xffff)), int(int16((l >> 16) & 0xffff))
}
func updateDashboardSplit(h uintptr, axis, x, y int) {
	ratio := dashboardRatioAt(axis, x, y, dashboardSplitDrag.grab)
	p := dashboardPanels
	if axis == dashboardVertical {
		p.Servers = ratio
	} else {
		p.Work = ratio
	}
	if p == dashboardPanels {
		return
	}
	dashboardPanels = p
	layoutDashboardWindow(h, true)
}

func queueDashboardSplit(h uintptr, x, y int) {
	dashboardSplitDrag.x, dashboardSplitDrag.y = x, y
	dashboardSplitDrag.pending = true
	if !dashboardSplitDrag.timer {
		dashboardSplitDrag.timer = call("SetTimer", h, dashboardDragTimerID, 16, 0) != 0
		if !dashboardSplitDrag.timer {
			commitDashboardSplit(h)
		}
	}
}

func commitDashboardSplit(h uintptr) {
	axis := dashboardSplitDrag.axis
	if axis == dashboardNoSplit || !dashboardSplitDrag.pending {
		return
	}
	dashboardSplitDrag.pending = false
	x, y := dashboardSplitDrag.x, dashboardSplitDrag.y
	v, bar := dashboardSplitRects()
	if (axis == dashboardVertical && x-dashboardSplitDrag.grab != int(v.left)) ||
		(axis == dashboardHorizontal && y-dashboardSplitDrag.grab != int(bar.top)) {
		updateDashboardSplit(h, axis, x, y)
	}
}

func endDashboardSplit(h uintptr, release bool) {
	if dashboardSplitDrag.axis == dashboardNoSplit {
		return
	}
	commitDashboardSplit(h)
	if dashboardSplitDrag.timer {
		call("KillTimer", h, dashboardDragTimerID)
		dashboardSplitDrag.timer = false
	}
	dashboardSplitDrag.axis = dashboardNoSplit
	dashboardSetHover(h, dashboardNoSplit)
	if release && call("GetCapture") == h {
		call("ReleaseCapture")
	}
	if err := flushDashboardPanels(); err != nil && controls[idLog] != 0 {
		journalLine("Не удалось сохранить размеры панелей.", true)
	}
}
func resetDashboardSplit(h uintptr, axis int) {
	if axis == dashboardVertical {
		dashboardPanels.Servers = 0
	} else {
		dashboardPanels.Work = 0
	}
	layoutDashboardWindow(h, true)
	if err := flushDashboardPanels(); err != nil && controls[idLog] != 0 {
		journalLine("Не удалось сохранить размеры панелей.", true)
	}
}
func handleDashboardSplit(h, m, w, l uintptr) bool {
	if win == 0 || h != win || len(mainLayoutItems) == 0 {
		return false
	}
	switch m {
	case 0x113: // WM_TIMER: consume only the latest pointer position per frame.
		if w == dashboardDragTimerID {
			commitDashboardSplit(h)
			return true
		}
	case 0x20: // WM_SETCURSOR
		axis := dashboardSplitDrag.axis
		if axis == dashboardNoSplit && w == h && l&0xffff == 1 { // HTCLIENT
			var pt point
			if call("GetCursorPos", uintptr(unsafe.Pointer(&pt))) != 0 &&
				call("ScreenToClient", h, uintptr(unsafe.Pointer(&pt))) != 0 {
				axis = dashboardSplitHit(int(pt.X), int(pt.Y))
			}
		}
		if axis != dashboardNoSplit {
			cursorForDashboardSplit(axis)
			return true
		}
	case 0x200: // WM_MOUSEMOVE
		x, y := dashboardMousePoint(l)
		if axis := dashboardSplitDrag.axis; axis != dashboardNoSplit {
			cursorForDashboardSplit(axis)
			queueDashboardSplit(h, x, y)
			return true
		}
		axis := dashboardSplitHit(x, y)
		dashboardSetHover(h, axis)
		if axis != dashboardNoSplit {
			cursorForDashboardSplit(axis)
			// Track a departure from the parent (including a move into a child).
			ti := struct {
				size, flags uint32
				wnd         uintptr
				time        uint32
			}{flags: 2, wnd: h}
			ti.size = uint32(unsafe.Sizeof(ti))
			call("TrackMouseEvent", uintptr(unsafe.Pointer(&ti)))
			return true
		}
	case 0x2a3: // WM_MOUSELEAVE
		if dashboardSplitDrag.axis == dashboardNoSplit {
			dashboardSetHover(h, dashboardNoSplit)
		}
	case 0x201: // WM_LBUTTONDOWN
		x, y := dashboardMousePoint(l)
		axis := dashboardSplitHit(x, y)
		if axis != dashboardNoSplit {
			v, horiz := dashboardSplitRects()
			dashboardSplitDrag.axis = axis
			if axis == dashboardVertical {
				dashboardSplitDrag.grab = x - int(v.left)
			} else {
				dashboardSplitDrag.grab = y - int(horiz.top)
			}
			call("SetCapture", h)
			dashboardSetHover(h, axis)
			cursorForDashboardSplit(axis)
			return true
		}
	case 0x202: // WM_LBUTTONUP
		if axis := dashboardSplitDrag.axis; axis != dashboardNoSplit {
			x, y := dashboardMousePoint(l)
			// The button-up location wins even before the next timer message.
			dashboardSplitDrag.x, dashboardSplitDrag.y = x, y
			dashboardSplitDrag.pending = true
			endDashboardSplit(h, true)
			return true
		}
	case 0x203: // WM_LBUTTONDBLCLK
		x, y := dashboardMousePoint(l)
		if axis := dashboardSplitHit(x, y); axis != dashboardNoSplit {
			resetDashboardSplit(h, axis)
			return true
		}
	case 0x1f, 0x215: // WM_CANCELMODE, WM_CAPTURECHANGED
		endDashboardSplit(h, m == 0x1f)
	}
	return false
}
