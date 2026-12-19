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
var placementReady, placementMoving, firstMainShow, refittingMainWindow bool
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

func mainFixedInWork(work windowRect, dpi int) (scale, w, h int) {
	frame := mainFrame(dpi)
	fw, fh := int(frame.right-frame.left), int(frame.bottom-frame.top)
	availW, availH := int(work.right-work.left), int(work.bottom-work.top)
	scale = mainScaleForDPI(availW-fw, availH-fh, dpi)
	w = max(1, min(availW, mainClientWidth*scale/1000+fw))
	h = max(1, min(availH, mainClientHeight*scale/1000+fh))
	return
}

func (p savedMainPlacement) hasPosition() bool {
	// DPI is a presence marker from the existing on-disk format. Size and
	// maximized state from that format must not influence the fixed window.
	return p.DPI >= 48 && p.DPI <= 768 && p.X >= -65536 && p.X <= 65536 && p.Y >= -65536 && p.Y <= 65536
}

func (p savedMainPlacement) valid() bool {
	return p.hasPosition() && p.Width >= 100 && p.Width <= 32768 && p.Height >= 100 && p.Height <= 32768
}

func fitMainPlacement(saved savedMainPlacement, work windowRect, fixedWidth, fixedHeight, dpi int) savedMainPlacement {
	left, top, right, bottom := int(work.left), int(work.top), int(work.right), int(work.bottom)
	width, height := max(1, right-left), max(1, bottom-top)
	p := savedMainPlacement{Width: min(width, max(1, fixedWidth)), Height: min(height, max(1, fixedHeight)), DPI: dpi}
	if !saved.hasPosition() || saved.X+p.Width <= left || saved.X >= right || saved.Y+p.Height <= top || saved.Y >= bottom {
		p.X, p.Y = left+(width-p.Width)/2, top+(height-p.Height)/2
	} else {
		p.X, p.Y = max(left, min(right-p.Width, saved.X)), max(top, min(bottom-p.Height, saved.Y))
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
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &p) != nil || !p.hasPosition() {
		return savedMainPlacement{}
	}
	return p
}
func rememberMainPlacement(rect windowRect, dpi int) {
	next := savedMainPlacement{X: int(rect.left), Y: int(rect.top), Width: int(rect.right - rect.left), Height: int(rect.bottom - rect.top), DPI: dpi}
	if next.valid() {
		mainPlacement = next
	}
}
func observeMainPlacement(h uintptr) {
	if !placementReady || firstMainShow || call("IsIconic", h) != 0 || call("IsZoomed", h) != 0 {
		return
	}
	var r windowRect
	if call("GetWindowRect", h, uintptr(unsafe.Pointer(&r))) != 0 {
		rememberMainPlacement(r, mainWindowDPI(h))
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
func applyMainFixedTrack(h, l uintptr) {
	if l == 0 {
		return
	}
	m := (*windowMinMax)(unsafe.Pointer(l))
	_, width, height := mainFixedInWork(currentWorkArea(h), mainWindowDPI(h))
	m.minTrack = point{int32(width), int32(height)}
	m.maxTrack = m.minTrack
}

// Refit at an environment change or at the end of a move, not on every
// pointer event. Moving the fixed window onto a small monitor and restoring
// it from the tray must not leave the bottom controls off-screen.
func refitFixedMainWindow(h uintptr, suggested *windowRect, dpi int) {
	if !placementReady || h == 0 || h != win || refittingMainWindow ||
		call("IsIconic", h) != 0 || call("IsZoomed", h) != 0 {
		return
	}
	refittingMainWindow = true
	defer func() { refittingMainWindow = false }()
	if dpi == 0 {
		dpi = mainWindowDPI(h)
	}
	var current windowRect
	if call("GetWindowRect", h, uintptr(unsafe.Pointer(&current))) == 0 {
		return
	}
	origin, work := current, currentWorkArea(h)
	if suggested != nil {
		origin = *suggested
		work = mainWorkArea(call("MonitorFromRect", uintptr(unsafe.Pointer(&origin)), 2))
	}
	scale, width, height := mainFixedInWork(work, dpi)
	p := fitMainPlacement(savedMainPlacement{X: int(origin.left), Y: int(origin.top), DPI: dpi}, work, width, height, dpi)
	scaleChanged := scale != mainDesignScale
	mainDesignScale = scale
	if p.X != int(current.left) || p.Y != int(current.top) ||
		p.Width != int(current.right-current.left) || p.Height != int(current.bottom-current.top) {
		const flags = 0x0004 | 0x0010 // SWP_NOZORDER | SWP_NOACTIVATE
		call("SetWindowPos", h, 0, uintptr(p.X), uintptr(p.Y), uintptr(p.Width), uintptr(p.Height), flags)
	}
	layoutDashboardWindow(h, scaleChanged)
	observeMainPlacement(h)
}

func showRememberedMainWindow(h uintptr) {
	// Not all ShowWindow modes notify children with WM_SHOWWINDOW.
	defer func() { repaintJournalAfterShow(controls[idLog]) }()
	switch {
	case firstMainShow:
		firstMainShow = false
		call("ShowWindow", h, 1)
	case call("IsIconic", h) != 0 || call("IsZoomed", h) != 0:
		call("ShowWindow", h, 9)
	default:
		call("ShowWindow", h, 5)
	}
	refitFixedMainWindow(h, nil, 0)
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
	for _, e := range mainLayoutItems {
		want := dashboardPosition(e)
		old := dashboardChildRect(h, e.hwnd)
		if old == want {
			continue
		}
		if e.id == idLog {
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

	// Update the exposed parent and children together. Keep the saved list
	// and journal scroll positions when DPI or the work area changes.
	if !fullClient && len(changed) == 0 {
		return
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
