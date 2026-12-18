//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// Win32 COLORREF uses BGR order. Surfaces are muted graphite; status errors and keyboard focus retain contrast.
const (
	backgroundColor    = 0x1b1918 // #18191B
	panelColor         = 0x242221 // #212224
	dashboardListColor = 0x1b1918 // #18191B
	dashboardAltColor  = 0x232120 // #202123
	textColorLight     = 0xf0efee // #EEEFF0
	secondaryText      = 0xcac7c5 // #C5C7CA
	mutedText          = 0xa39f9c // #9C9FA3
	accentColor        = 0x555351 // #515355
	outlineColor       = 0x3b3937 // #37393B
	focusColor         = 0xc4b9af // #AFB9C4
	activeRowColor     = 0x343230 // #303234
	focusRowColor      = 0x2d2b29 // #292B2D
	siteCardColor      = 0x292726 // #262729
	siteBorderColor    = 0x3c3937 // #37393C
	successText        = 0xcecbc8 // #C8CBCE
	warningText        = 0x8bc4e7 // #E7C48B
	errorText          = 0x9ea0ef // #EFA09E

	graphiteAccent    = focusColor
	graphiteTableHead = siteCardColor
	dFocus            = 0x0010
	dHot              = 0x0040
	dDisabled         = 0x0004
	dPressed          = 0x0001
	dNoFocus          = 0x0200
)

func moduleHandle() uintptr {
	h, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	return h
}

func applyDarkTitle(h uintptr) {
	dwm := syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
	flag := uint32(1)
	if dwm.Find() == nil {
		if hr, _, _ := dwm.Call(h, 20, uintptr(unsafe.Pointer(&flag)), 4); hr != 0 {
			dwm.Call(h, 19, uintptr(unsafe.Pointer(&flag)), 4)
		}
		color := uint32(backgroundColor)
		dwm.Call(h, 35, uintptr(unsafe.Pointer(&color)), 4) // DWMWA_CAPTION_COLOR (Windows 11; ignored by older versions)
	}
}

func styleNativeControl(h uintptr, class string) {
	if class == "EDIT" || class == "LISTBOX" || class == "RICHEDIT50W" {
		theme := syscall.NewLazyDLL("uxtheme.dll").NewProc("SetWindowTheme")
		if theme.Find() == nil {
			theme.Call(h, uintptr(unsafe.Pointer(utf("DarkMode_Explorer"))), 0)
		}
	}
}

func controlColors(message int, dc, control uintptr) uintptr {
	brush, color := windowBrush, uintptr(backgroundColor)
	fg := uintptr(textColorLight)
	if control != 0 && control == controls[idLog] && !hasRichJournal {
		gdi.NewProc("SetTextColor").Call(dc, textColorLight)
		gdi.NewProc("SetBkMode").Call(dc, 2)
		gdi.NewProc("SetBkColor").Call(dc, journalBackground)
		return journalBrush
	}
	if message != 0x138 || control == controls[idLog] && control != 0 {
		brush, color = panelBrush, panelColor
	}
	if control != 0 && mainSurfaceLabels[control] {
		brush, color = panelBrush, panelColor
	}
	if control != 0 && mainSiteLabels[control] {
		brush, color = mainSiteBrush, siteCardColor
	}
	if control != 0 && (control == controls[idProfiles] || control == controls[idRules] || control == controls[idSiteRuleList]) {
		if mainListBrush == 0 {
			mainListBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(dashboardListColor)
		}
		brush, color = mainListBrush, dashboardListColor
	}
	if control != 0 && mainMutedLabels[control] {
		fg = secondaryText
	}
	gdi.NewProc("SetTextColor").Call(dc, fg)
	gdi.NewProc("SetBkMode").Call(dc, 2)
	gdi.NewProc("SetBkColor").Call(dc, color)
	return brush
}

func outlineFill(dc uintptr, r windowRect, color uintptr) {
	brush, _, _ := gdi.NewProc("CreateSolidBrush").Call(color)
	call("FillRect", dc, uintptr(unsafe.Pointer(&r)), brush)
	gdi.NewProc("DeleteObject").Call(brush)
}

func roundedShape(dc uintptr, r windowRect, color, border, radius uintptr) {
	brush, _, _ := gdi.NewProc("CreateSolidBrush").Call(color)
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, 1, border)
	selectObject := gdi.NewProc("SelectObject")
	oldBrush, _, _ := selectObject.Call(dc, brush)
	oldPen, _, _ := selectObject.Call(dc, pen)
	gdi.NewProc("RoundRect").Call(dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), radius, radius)
	selectObject.Call(dc, oldBrush)
	selectObject.Call(dc, oldPen)
	gdi.NewProc("DeleteObject").Call(brush)
	gdi.NewProc("DeleteObject").Call(pen)
}

type buttonColors struct{ fill, border, text uintptr }

func actionColors(id, state uint32, connected, mainHeader bool) buttonColors {
	c := buttonColors{siteCardColor, siteBorderColor, textColorLight}
	primary := id == idStart && !connected
	switch {
	case state&dDisabled != 0:
		return buttonColors{panelColor, outlineColor, mutedText}
	case primary:
		c = buttonColors{0xc3c1bf, 0xcfcdcb, backgroundColor}
	case connected:
		c = buttonColors{activeRowColor, 0x5b5754, textColorLight}
	case mainHeader && id == idAdd:
		c = buttonColors{siteCardColor, siteBorderColor, textColorLight}
	}
	if state&dPressed != 0 {
		if primary {
			c.fill = 0xb5b3b1
		} else {
			c.fill = 0x302e2c
		}
	} else if state&dHot != 0 {
		if primary {
			c.fill = 0xceccca
		} else {
			c.fill = 0x302f2e
		}
	}
	if state&dFocus != 0 && state&dNoFocus == 0 {
		c.border = focusColor
	}
	return c
}

func drawGraphiteSettingsIcon(dc uintptr, centerX, centerY int32, color uintptr) {
	s := func(px int) int32 { return int32(scaleMain(px)) }
	// Rotate one quarter of the silhouette so the eight teeth stay symmetric.
	quarter := [...]point{{-2, -10}, {2, -10}, {2, -7}, {3, -7}, {4, -6},
		{6, -8}, {8, -6}, {6, -4}, {7, -3}, {7, -2}}
	var outline [4 * len(quarter)]point
	for side := 0; side < 4; side++ {
		for i, corner := range quarter {
			x, y := corner.X, corner.Y
			for turn := 0; turn < side; turn++ {
				x, y = -y, x
			}
			outline[side*len(quarter)+i] = point{centerX + s(int(x)), centerY + s(int(y))}
		}
	}
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, uintptr(max(1, scaleMain(1))), color)
	if pen == 0 {
		return
	}
	defer gdi.NewProc("DeleteObject").Call(pen)
	brush, _, _ := gdi.NewProc("GetStockObject").Call(5) // NULL_BRUSH: preserve the button fill.
	selectObject := gdi.NewProc("SelectObject")
	oldPen, _, _ := selectObject.Call(dc, pen)
	defer selectObject.Call(dc, oldPen)
	oldBrush, _, _ := selectObject.Call(dc, brush)
	defer selectObject.Call(dc, oldBrush)
	gdi.NewProc("Polygon").Call(dc, uintptr(unsafe.Pointer(&outline[0])), uintptr(len(outline)))
	radius := max(int32(2), s(3))
	gdi.NewProc("Ellipse").Call(dc, uintptr(centerX-radius), uintptr(centerY-radius),
		uintptr(centerX+radius+1), uintptr(centerY+radius+1))
}

func drawGraphiteTab(d *drawItem, caption string) {
	outlineFill(d.dc, d.rect, panelColor)
	chosen := (d.id == idSitesTab) == dashboardShowSites
	color := uintptr(secondaryText)
	r := d.rect
	r.left += int32(scaleMain(4))
	r.right -= int32(scaleMain(7))
	r.bottom -= 2
	if chosen {
		color = graphiteAccent
		line := r
		line.top = line.bottom - int32(max(2, scaleMain(2)))
		outlineFill(d.dc, line, graphiteAccent)
	}
	drawServerCell(d.dc, caption, r, color, 0x8824)
	if d.state&dFocus != 0 && d.state&dNoFocus == 0 {
		r.bottom -= 3
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&r)))
	}
}

// All states redraw a full off-screen button before one blit. The perimeter is
// placed a pixel inside the child bounds, never on a clipped lower/right edge.
func drawButtonBuffered(d *drawItem, paint func(*drawItem)) {
	width, height := d.rect.right-d.rect.left, d.rect.bottom-d.rect.top
	if width <= 0 || height <= 0 {
		return
	}
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(d.dc)
	if dc == 0 {
		paint(d)
		return
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	bmp, _, _ := gdi.NewProc("CreateCompatibleBitmap").Call(d.dc, uintptr(width), uintptr(height))
	if bmp == 0 {
		paint(d)
		return
	}
	defer gdi.NewProc("DeleteObject").Call(bmp)
	sel := gdi.NewProc("SelectObject")
	old, _, _ := sel.Call(dc, bmp)
	if old == 0 || old == ^uintptr(0) {
		paint(d)
		return
	}
	defer sel.Call(dc, old)
	copy := *d
	copy.dc, copy.rect = dc, windowRect{right: width, bottom: height}
	paint(&copy)
	gdi.NewProc("BitBlt").Call(d.dc, uintptr(d.rect.left), uintptr(d.rect.top), uintptr(width), uintptr(height), dc, 0, 0, 0x00CC0020)
}

func buttonFrame(d *drawItem, c buttonColors, scale func(int) int32) {
	bg := uintptr(backgroundColor)
	if d.window == controls[int(d.id)] && d.window != 0 {
		bg = panelColor
	}
	outlineFill(d.dc, d.rect, bg)
	r := d.rect
	r.left++
	r.top++
	r.right--
	r.bottom--
	if r.right > r.left && r.bottom > r.top {
		roundedShape(d.dc, r, c.fill, c.border, uintptr(max(4, scale(8))))
	}
}

func drawLineSegments(dc, color uintptr, lines ...[4]int32) {
	drawLineSegmentsWithWidth(dc, color, 2, lines...)
}
func drawLineSegmentsWithWidth(dc, color, width uintptr, lines ...[4]int32) {
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, width, color)
	sel := gdi.NewProc("SelectObject")
	old, _, _ := sel.Call(dc, pen)
	move, line := gdi.NewProc("MoveToEx"), gdi.NewProc("LineTo")
	for _, l := range lines {
		move.Call(dc, uintptr(l[0]), uintptr(l[1]), 0)
		line.Call(dc, uintptr(l[2]), uintptr(l[3]))
	}
	sel.Call(dc, old)
	gdi.NewProc("DeleteObject").Call(pen)
}
