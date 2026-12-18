//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"unsafe"
)

type savedMainPlacement struct {
	X, Y, Width, Height, DPI int
	Maximized                bool
}

type monitorInfo struct {
	size          uint32
	monitor, work windowRect
	flags         uint32
}

type windowMinMax struct {
	reserved, maxSize, maxPosition, minTrack, maxTrack point
}

const placementTimerID = 12

var mainPlacement, lastSavedPlacement savedMainPlacement
var placementReady, placementMoving, firstMainShow bool
var mainLayoutItems []mainLayoutItem
var mainLayoutCollecting bool
var mainLayoutWidth, mainLayoutHeight, mainColumnExtra, mainDesignScale int
var mainFonts [6]uintptr
var mainFontCache map[int][6]uintptr
var mainLogo uintptr

func makeMainFonts(scale int) [6]uintptr {
	return [6]uintptr{uiFont(uintptr(scale*15/1000), 400), uiFont(uintptr(scale*15/1000), 500), uiFont(uintptr(scale*13/1000), 400), uiFont(uintptr(scale*18/1000), 600), uiFont(uintptr(scale*25/1000), 600), uiFont(uintptr(scale*15/1000), 600)}
}
func initMainFonts() {
	mainDesignScale = mainUIScale
	mainFonts = makeMainFonts(mainUIScale)
	mainFontCache = map[int][6]uintptr{mainUIScale: mainFonts}
	font, actionFont, headerButtonFont = mainFonts[0], mainFonts[1], mainFonts[1]
}
func scaleMainFonts(scale int) {
	if scale == mainUIScale {
		return
	}
	prev := mainFonts
	next, ok := mainFontCache[scale]
	if !ok {
		next = makeMainFonts(scale)
		mainFontCache[scale] = next
	}
	mainUIScale = scale
	mainFonts = next
	font, actionFont, headerButtonFont = next[0], next[1], next[1]
	for _, e := range mainLayoutItems {
		current := send(e.hwnd, 0x31, 0, 0)
		for i, old := range prev {
			if current == old {
				send(e.hwnd, 0x30, next[i], 0)
				break
			}
		}
	}
	send(controls[idProfiles], 0x1a0, 0, uintptr(max(1, scaleMain(dashboardServerRowHeight))))
	send(controls[idRules], 0x1a0, 0, uintptr(max(1, scaleMain(dashboardProgramRowHeight))))
	send(controls[idSiteRuleList], 0x1a0, 0, uintptr(max(1, scaleMain(dashboardProgramRowHeight))))
	if mainLogo != 0 {
		resizeDashboardLogo()
	}
}

type mainLayoutItem struct {
	hwnd           uintptr
	id, x, y, w, h int
}

func mainWorkArea(monitor uintptr) (work windowRect) {
	if monitor != 0 {
		m := monitorInfo{size: uint32(unsafe.Sizeof(monitorInfo{}))}
		if call("GetMonitorInfoW", monitor, uintptr(unsafe.Pointer(&m))) != 0 {
			return m.work
		}
	}
	if call("SystemParametersInfoW", 0x30, 0, uintptr(unsafe.Pointer(&work)), 0) == 0 {
		work.right = int32(call("GetSystemMetrics", 0))
		work.bottom = int32(call("GetSystemMetrics", 1))
	}
	return
}

func currentWorkArea(h uintptr) windowRect {
	return mainWorkArea(call("MonitorFromWindow", h, 2)) // nearest, including minimized
}

func mainMinInWork(work windowRect, dpi int) (scale, w, h int) {
	frame := mainFrame(dpi)
	fw, fh := int(frame.right-frame.left), int(frame.bottom-frame.top)
	availW, availH := int(work.right-work.left), int(work.bottom-work.top)
	scale = mainScaleForDPI(availW-fw, availH-fh, dpi)
	w = max(1, min(availW, mainClientWidth*scale/1000+fw))
	h = max(1, min(availH, mainClientHeight*scale/1000+fh))
	return
}

func (p savedMainPlacement) valid() bool {
	return p.DPI >= 48 && p.DPI <= 768 && p.Width >= 100 && p.Width <= 32768 && p.Height >= 100 && p.Height <= 32768 &&
		p.X >= -65536 && p.X <= 65536 && p.Y >= -65536 && p.Y <= 65536
}

func fitMainPlacement(p savedMainPlacement, work windowRect, minWidth, minHeight, dpi int) savedMainPlacement {
	left, top, right, bottom := int(work.left), int(work.top), int(work.right), int(work.bottom)
	width, height := max(1, right-left), max(1, bottom-top)
	minWidth, minHeight = min(width, max(1, minWidth)), min(height, max(1, minHeight))
	if !p.valid() {
		return savedMainPlacement{X: left + (width-minWidth)/2, Y: top + (height-minHeight)/2, Width: minWidth, Height: minHeight, DPI: dpi}
	}
	// Preserve the saved size in logical units across system DPI changes.
	p.Width = max(minWidth, min(width, (p.Width*dpi+p.DPI/2)/p.DPI))
	p.Height = max(minHeight, min(height, (p.Height*dpi+p.DPI/2)/p.DPI))
	p.DPI = dpi
	if p.X+p.Width <= left || p.X >= right || p.Y+p.Height <= top || p.Y >= bottom {
		p.X, p.Y = left+(width-p.Width)/2, top+(height-p.Height)/2
	} else {
		p.X, p.Y = max(left, min(right-p.Width, p.X)), max(top, min(bottom-p.Height, p.Y))
	}
	return p
}

func placementPath() string {
	if os.Getenv("LOCALAPPDATA") == "" {
		return ""
	}
	return filepath.Join(localDir(), "window-layout.json")
}
func loadMainPlacement(path string) (p savedMainPlacement) {
	if path == "" {
		return p
	}
	f, err := os.Open(path)
	if err != nil {
		return p
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &p) != nil || !p.valid() {
		return savedMainPlacement{}
	}
	return p
}
func rememberMainPlacement(rect windowRect, maximized bool, dpi int) {
	if !maximized {
		next := savedMainPlacement{X: int(rect.left), Y: int(rect.top), Width: int(rect.right - rect.left), Height: int(rect.bottom - rect.top), DPI: dpi}
		if next.valid() {
			mainPlacement = next
		}
	}
	mainPlacement.Maximized = maximized
}
func observeMainPlacement(h uintptr) {
	if !placementReady || firstMainShow || call("IsIconic", h) != 0 {
		return
	}
	zoomed := call("IsZoomed", h) != 0
	var r windowRect
	if zoomed || call("GetWindowRect", h, uintptr(unsafe.Pointer(&r))) != 0 {
		rememberMainPlacement(r, zoomed, systemDPI())
	}
	if !placementMoving && mainPlacement != lastSavedPlacement {
		call("SetTimer", h, placementTimerID, 700, 0)
	}
}
func flushMainPlacement(h uintptr) {
	if !placementReady {
		return
	}
	call("KillTimer", h, placementTimerID)
	path := placementPath()
	if path == "" || !mainPlacement.valid() || mainPlacement == lastSavedPlacement {
		return
	}
	b, e := json.Marshal(mainPlacement)
	if e == nil {
		e = atomicWrite(path, b)
	}
	if e == nil {
		lastSavedPlacement = mainPlacement
	}
}
func applyMainMinimum(h, l uintptr) {
	if l == 0 {
		return
	}
	m := (*windowMinMax)(unsafe.Pointer(l))
	_, w, hgt := mainMinInWork(currentWorkArea(h), systemDPI())
	m.minTrack = point{int32(w), int32(hgt)}
	// Windows sets the maximum workspace including theme-dependent invisible borders.
}

func showRememberedMainWindow(h uintptr) {
	// Not all ShowWindow modes notify children with WM_SHOWWINDOW.
	defer func() { restoreJournalBackground(controls[idLog]) }()
	if firstMainShow {
		firstMainShow = false
		if mainPlacement.Maximized {
			call("ShowWindow", h, 3)
		} else {
			call("ShowWindow", h, 1)
		}
		return
	}
	if call("IsIconic", h) != 0 {
		if mainPlacement.Maximized {
			call("ShowWindow", h, 3)
		} else {
			call("ShowWindow", h, 9)
		}
	} else {
		call("ShowWindow", h, 5)
	}
}

func layoutMainWindow(h uintptr) { layoutDashboardWindow(h, false) }

func layoutDashboardWindow(h uintptr, force bool) {
	if win == 0 || win != h || len(mainLayoutItems) == 0 {
		return
	}
	var rc windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
	width, height := int(rc.right), int(rc.bottom)
	if width < 1 || height < 1 || (!force && width == mainLayoutWidth && height == mainLayoutHeight) {
		return
	}
	fullClient := width != mainLayoutWidth || height != mainLayoutHeight
	mainLayoutWidth, mainLayoutHeight = width, height
	// Windows system-aware DPI remains consistent; shrink the layout if a very
	// small work area becomes available while the application is open.
	scale := mainDesignScale
	if width < mainClientWidth*scale/1000 || height < mainClientHeight*scale/1000 {
		scale = max(1, min(scale, width*1000/mainClientWidth, height*1000/mainClientHeight)/5*5)
	}
	scaleMainFonts(scale)
	_, right, _, _ := dashboardExtra()
	mainColumnExtra = right
	var moves [48]dashboardChildMove
	changed := moves[:0]
	var journalView journalResizeState
	journalMoved := false
	for _, e := range mainLayoutItems {
		want := dashboardPosition(e)
		old := dashboardChildRect(h, e.hwnd)
		if old == want {
			continue
		}
		if e.id == idLog {
			journalMoved = true
			if old.right-old.left != want.right-want.left || old.bottom-old.top != want.bottom-want.top {
				journalView = captureJournalResize(e.hwnd)
			}
		}
		changed = append(changed, dashboardChildMove{e.hwnd, want})
	}
	moveDashboardChildren(changed)
	if journalView.h != 0 {
		resizeJournalInset()
		restoreJournalResize(journalView)
	}

	// Update the exposed parent and children together. Splitter drags leave
	// the entire fixed status strip outside the update region.
	if !fullClient {
		if len(changed) == 0 {
			return
		}
		rc.top = int32(scaleMain(dashboardPaneY))
		if !journalMoved {
			// A left/right split doesn't change the journal's position or size.
			// Leave its RichEdit child outside this frame's invalidation, too.
			_, horizontal := dashboardSplitRects()
			rc.bottom = horizontal.bottom
		}
	}
	const flags = 0x01 | 0x04 | 0x80 // RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN
	call("RedrawWindow", h, uintptr(unsafe.Pointer(&rc)), 0, flags)
}

type dashboardChildMove struct {
	hwnd uintptr
	rect windowRect
}

func dashboardChildRect(parent, child uintptr) (r windowRect) {
	if call("GetWindowRect", child, uintptr(unsafe.Pointer(&r))) != 0 {
		call("MapWindowPoints", 0, parent, uintptr(unsafe.Pointer(&r)), 2)
	}
	return
}

func moveDashboardChildren(changed []dashboardChildMove) {
	if len(changed) == 0 {
		return
	}
	// NOCOPYBITS discards stale glyphs from the previous geometry; NOREDRAW
	// skips the intermediate erases while the batch is being applied.
	const flags = 0x0004 | 0x0008 | 0x0010 | 0x0100 // NOZORDER | NOREDRAW | NOACTIVATE | NOCOPYBITS
	batch := call("BeginDeferWindowPos", uintptr(len(changed)))
	for _, e := range changed {
		if batch == 0 {
			break
		}
		r := e.rect
		batch = call("DeferWindowPos", batch, e.hwnd, 0, uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), flags)
	}
	if batch == 0 || call("EndDeferWindowPos", batch) == 0 {
		for _, e := range changed {
			r := e.rect
			call("SetWindowPos", e.hwnd, 0, uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), flags)
		}
	}
}
