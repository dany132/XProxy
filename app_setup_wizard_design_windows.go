//go:build windows

package main

import (
	"unsafe"
)

const (
	appSetupWizardCompactW = 612
	appSetupWizardRailW    = 206

	appSetupWizardBrandName   = 8220
	appSetupWizardBrandMeta   = 8221
	appSetupWizardRailTitle   = 8222
	appSetupWizardRailStart   = 8223
	appSetupWizardRailOptions = 8224
	appSetupWizardRailReview  = 8225
	appSetupWizardRailInstall = 8226
	appSetupWizardRailFinish  = 8227
	appSetupWizardRailVersion = 8228
)

type appSetupWizardGeometry struct {
	scale, active                                                       int
	compact                                                             bool
	boxes                                                               map[int]windowRect
	paper, footer, sidebar, logo, railSelection, leading, card, divider windowRect
	markers                                                             [5]windowRect
}

func appSetupWizardFitFor(w, h, dpi, baseW int) int {
	return max(1, min(max(96, dpi)*1000/96, w*1000/baseW, h*1000/appSetupWizardClientH))
}

func appSetupWizardClientSize(w, h, dpi int) (int, int) {
	baseW := appSetupWizardClientW
	scale := appSetupWizardFitFor(w, h, dpi, baseW)
	// Don't squeeze a decorative rail into the text column. Older small
	// displays and high scaling use the same content in a single column.
	if baseW*scale/1000*96 < 700*max(96, dpi) {
		baseW = appSetupWizardCompactW
		scale = appSetupWizardFitFor(w, h, dpi, baseW)
	}
	return baseW * scale / 1000, appSetupWizardClientH * scale / 1000
}

func appSetupWizardPageIndex(page appSetupWizardPage) int {
	switch page {
	case appSetupWizardLocation:
		return 1
	case appSetupWizardReview:
		return 2
	case appSetupWizardInstalling:
		return 3
	case appSetupWizardDone, appSetupWizardFailed:
		return 4
	default:
		return 0
	}
}

func appSetupWizardLayoutFor(w, h, dpi int, page appSetupWizardPage, warning bool) appSetupWizardGeometry {
	compact := w*96 < 700*max(96, dpi)
	baseW, pad, left := appSetupWizardClientW, 32, appSetupWizardRailW+32
	if compact {
		baseW, pad, left = appSetupWizardCompactW, 28, 28
	}
	scale := appSetupWizardFitFor(w, h, dpi, baseW)
	s := func(n int) int { return n * scale / 1000 }
	dx, dy := (w-s(baseW))/2, (h-s(appSetupWizardClientH))/2
	box := func(x, y, cw, ch int) windowRect {
		return windowRect{left: int32(dx + s(x)), top: int32(dy + s(y)), right: int32(dx + s(x+cw)), bottom: int32(dy + s(y+ch))}
	}
	g := appSetupWizardGeometry{
		scale: scale, active: appSetupWizardPageIndex(page), compact: compact,
		boxes: make(map[int]windowRect, 28), paper: windowRect{right: int32(w), bottom: int32(h)},
	}
	xr := baseW - pad
	g.footer = windowRect{left: int32(dx + s(left-pad)), top: int32(dy + s(420)), right: int32(w), bottom: int32(h)}
	g.divider = windowRect{left: g.footer.left, top: g.footer.top, right: int32(w), bottom: g.footer.top + 1}
	if compact {
		g.leading = windowRect{right: int32(w), bottom: int32(max(2, s(5)))}
	} else {
		g.sidebar = windowRect{right: int32(dx + s(appSetupWizardRailW)), bottom: int32(h)}
		g.logo = box(24, 30, 44, 44)
		g.boxes[appSetupWizardBrandName] = box(81, 24, 105, 40)
		g.boxes[appSetupWizardBrandMeta] = box(82, 68, 105, 19)
		g.boxes[appSetupWizardRailTitle] = box(25, 112, 161, 20)
		g.boxes[appSetupWizardRailVersion] = box(26, 451, 159, 22)
		for j, id := range []int{appSetupWizardRailStart, appSetupWizardRailOptions, appSetupWizardRailReview, appSetupWizardRailInstall, appSetupWizardRailFinish} {
			y := 147 + 47*j
			g.boxes[id] = box(56, y+8, 124, 23)
			g.markers[j] = box(30, y+14, 11, 11)
			if j == g.active {
				g.railSelection = box(17, y, 171, 40)
			}
		}
	}
	full := xr - left
	add := func(id, x, y, cw, ch int) { g.boxes[id] = box(x, y, cw, ch) }
	add(appSetupWizardStep, left, 32, full, 20)
	add(appSetupWizardHeading, left, 59, full, 50)
	add(appSetupWizardBody, left, 120, full, 92)
	add(appSetupWizardPathLabel, left+16, 240, full-32, 19)
	add(appSetupWizardPath, left+16, 265, full-32, 35)
	add(appSetupWizardShortcut, left+15, 318, full-30, 29)
	add(appSetupWizardStageText, left+16, 244, full-32, 26)
	add(appSetupWizardProgress, left+16, 280, full-32, 17)
	add(appSetupWizardDetails, left, 228, full, 158)
	switch page {
	case appSetupWizardLocation:
		g.card = box(left, 224, full, 140)
	case appSetupWizardReview:
		g.card = box(left, 224, full, 97)
	case appSetupWizardInstalling:
		g.card = box(left, 224, full, 99)
	case appSetupWizardDone:
		g.card = box(left, 224, full, 97)
		if warning {
			add(appSetupWizardBody, left, 119, full, 89)
			add(appSetupWizardPathLabel, left+16, 230, full-32, 19)
			add(appSetupWizardPath, left+16, 254, full-32, 32)
			add(appSetupWizardDetails, left, 309, full, 94)
			g.card = box(left, 219, full, 79)
		}
	}
	const buttonW, gap, by, bh = 113, 12, 439, 37
	add(appSetupWizardCancel, xr-buttonW, by, buttonW, bh)
	add(appSetupWizardNext, xr-2*buttonW-gap, by, buttonW, bh)
	add(appSetupWizardBack, xr-3*buttonW-2*gap, by, buttonW, bh)
	// Keep the Install hit area away from the previous page's Next, even
	// with a fast mouse double-click. Review defaults to Back, not Install.
	add(appSetupWizardCommit, xr-3*buttonW-2*gap, by, buttonW, bh)
	if page == appSetupWizardReview {
		add(appSetupWizardBack, xr-4*buttonW-3*gap, by, buttonW, bh)
	}
	add(appSetupWizardFinish, xr-buttonW, by, buttonW, bh)
	add(appSetupWizardFolder, left, by, 152, bh)
	return g
}

type appSetupWizardPalette struct {
	action, actionText, pressedAction, secondary, pressedSecondary, secondaryText, buttonBorder uintptr
	focusRing, inactiveButton, inactiveText, inactiveBorder                                     uintptr
	paper, text, muted, accent, divider, footer, card, fieldBorder                              uintptr
	side, selected, selectedText, sideText, sideMuted, sideAccent, sideRule, brand, logo        uintptr
}

func appSetupWizardRGB(rgb uint32) uintptr {
	return uintptr((rgb>>16)&255 | rgb&0xff00 | (rgb&255)<<16)
}

func appSetupWizardColorMode(contrast bool, system func(int) uintptr) appSetupWizardPalette {
	if contrast {
		paper, text, selected, selectedText := system(5), system(8), system(13), system(14)
		return appSetupWizardPalette{
			paper: paper, text: text, muted: text, accent: text, divider: text, footer: paper, card: paper, fieldBorder: text,
			action: selected, actionText: selectedText, pressedAction: selected,
			secondary: system(15), pressedSecondary: system(15), secondaryText: system(18), buttonBorder: text,
			focusRing: selected, inactiveButton: system(15), inactiveText: system(17), inactiveBorder: system(17),
			side: paper, selected: selected, selectedText: selectedText, sideText: text, sideMuted: text, sideAccent: selectedText, sideRule: text, brand: selected, logo: selectedText,
		}
	}
	c := appSetupWizardRGB
	return appSetupWizardPalette{
		paper: c(0xffffff), text: c(0x161f2e), muted: c(0x46546a), accent: c(0x2d56a2),
		divider: c(0xdce3ec), footer: c(0xf6f8fb), card: c(0xf4f7fc), fieldBorder: c(0xd6e0ef),
		action: c(0x285bc1), actionText: c(0xffffff), pressedAction: c(0x21499c),
		secondary: c(0xffffff), pressedSecondary: c(0xe9effb), secondaryText: c(0x1e2b40), buttonBorder: c(0x778ba9),
		focusRing: c(0x254f9f), inactiveButton: c(0xe9edf3), inactiveText: c(0x637185), inactiveBorder: c(0xd4dce8),
		side: c(0x152338), selected: c(0x263e65), selectedText: c(0xf5f8ff), sideText: c(0xf5f8ff), sideMuted: c(0xb9c9e2),
		sideAccent: c(0x9dc3ff), sideRule: c(0x354968), brand: c(0x285bc1), logo: c(0xffffff),
	}
}

func appSetupWizardGetPalette() appSetupWizardPalette {
	type highContrast struct {
		size, flags uint32
		scheme      uintptr
	}
	var state highContrast
	state.size = uint32(unsafe.Sizeof(state))
	ok := call("SystemParametersInfoW", 0x0042, uintptr(state.size), uintptr(unsafe.Pointer(&state)), 0) // SPI_GETHIGHCONTRAST
	return appSetupWizardColorMode(ok == 0 || state.flags&1 != 0, func(i int) uintptr { return call("GetSysColor", uintptr(i)) })
}

func (w *appSetupWizard) designBrush(color uintptr) uintptr {
	if w.designBrushes == nil {
		w.designBrushes = make(map[uintptr]uintptr, 16)
	}
	if b := w.designBrushes[color]; b != 0 {
		return b
	}
	b, _, _ := gdi.NewProc("CreateSolidBrush").Call(color)
	if b != 0 {
		w.designBrushes[color] = b
		return b
	}
	return call("GetSysColorBrush", 5)
}

func (w *appSetupWizard) freeDesignBrushes() {
	for _, b := range w.designBrushes {
		gdi.NewProc("DeleteObject").Call(b)
	}
	w.designBrushes = nil
}

func (w *appSetupWizard) refreshDesign() {
	next := appSetupWizardGetPalette()
	if w.designBrushes == nil || next != w.designPalette {
		w.freeDesignBrushes()
		w.designPalette = next
		call("RedrawWindow", w.hwnd, 0, 0, 0x0081) // RDW_INVALIDATE | RDW_ALLCHILDREN
	}
}

func (w *appSetupWizard) designFill(dc uintptr, rect windowRect, color uintptr) {
	if rect.right <= rect.left || rect.bottom <= rect.top {
		return
	}
	call("FillRect", dc, uintptr(unsafe.Pointer(&rect)), w.designBrush(color))
}

func (w *appSetupWizard) designRound(dc uintptr, r windowRect, radius int, color uintptr) {
	if r.right <= r.left || r.bottom <= r.top {
		return
	}
	nullPen, _, _ := gdi.NewProc("GetStockObject").Call(8)
	selectObj := gdi.NewProc("SelectObject")
	oldPen, _, _ := selectObj.Call(dc, nullPen)
	oldBrush, _, _ := selectObj.Call(dc, w.designBrush(color))
	gdi.NewProc("RoundRect").Call(dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), uintptr(radius), uintptr(radius))
	if oldBrush != 0 {
		selectObj.Call(dc, oldBrush)
	}
	if oldPen != 0 {
		selectObj.Call(dc, oldPen)
	}
}

func (w *appSetupWizard) designDraw(dc uintptr) {
	p, l := w.designPalette, w.designLayout
	w.designFill(dc, l.paper, p.paper)
	w.designFill(dc, l.footer, p.footer)
	w.designFill(dc, l.divider, p.divider)
	w.designFill(dc, l.leading, p.brand)
	s := func(n int) int { return max(1, n*l.scale/1000) }
	if l.card.right > l.card.left {
		w.designRound(dc, l.card, s(15), p.fieldBorder)
		inside := l.card
		inside.left++
		inside.top++
		inside.right--
		inside.bottom--
		w.designRound(dc, inside, s(14), p.card)
	}
	if l.compact || l.sidebar.right == 0 {
		return
	}
	w.designFill(dc, l.sidebar, p.side)
	w.designRound(dc, l.railSelection, s(14), p.selected)
	w.designRound(dc, l.logo, s(13), p.brand)
	brand := l.logo
	// The X is native geometry, not an image pasted into the wizard.
	midX, midY := (brand.left+brand.right)/2, (brand.top+brand.bottom)/2
	dx, wide := int32(s(11)), int32(s(3))
	parts := [2][4]point{
		{{midX - dx - wide, midY - dx}, {midX - dx + wide, midY - dx}, {midX + dx + wide, midY + dx}, {midX + dx - wide, midY + dx}},
		{{midX + dx - wide, midY - dx}, {midX + dx + wide, midY - dx}, {midX - dx + wide, midY + dx}, {midX - dx - wide, midY + dx}},
	}
	selectObj := gdi.NewProc("SelectObject")
	nullPen, _, _ := gdi.NewProc("GetStockObject").Call(8)
	oldPen, _, _ := selectObj.Call(dc, nullPen)
	oldBrush, _, _ := selectObj.Call(dc, w.designBrush(p.logo))
	for j := range parts {
		gdi.NewProc("Polygon").Call(dc, uintptr(unsafe.Pointer(&parts[j][0])), 4)
	}
	if oldBrush != 0 {
		selectObj.Call(dc, oldBrush)
	}
	if oldPen != 0 {
		selectObj.Call(dc, oldPen)
	}
	first, last := l.markers[0], l.markers[len(l.markers)-1]
	markerX := (first.left + first.right) / 2
	w.designFill(dc, windowRect{left: markerX, top: (first.top + first.bottom) / 2, right: markerX + 1, bottom: (last.top + last.bottom) / 2}, p.sideRule)
	for j, r := range l.markers {
		color := p.sideRule
		if j < l.active {
			color = p.sideMuted
		}
		if j == l.active {
			color = p.sideAccent
		}
		w.designRound(dc, r, s(11), color)
	}
}

func (w *appSetupWizard) designTextColor(dc, hwnd uintptr, button bool) uintptr {
	id := int(call("GetDlgCtrlID", hwnd))
	p, l := w.designPalette, w.designLayout
	text, bg := p.text, p.paper
	switch id {
	case appSetupWizardStep:
		text = p.accent
	case appSetupWizardBody:
		text = p.muted
	case appSetupWizardBrandName:
		text, bg = p.sideText, p.side
	case appSetupWizardBrandMeta, appSetupWizardRailTitle, appSetupWizardRailVersion:
		text, bg = p.sideMuted, p.side
	case appSetupWizardPathLabel, appSetupWizardStageText, appSetupWizardShortcut:
		bg = p.card
	case appSetupWizardRailStart, appSetupWizardRailOptions, appSetupWizardRailReview, appSetupWizardRailInstall, appSetupWizardRailFinish:
		text, bg = p.sideMuted, p.side
		if id-appSetupWizardRailStart == l.active {
			text, bg = p.selectedText, p.selected
		}
	default:
		if button {
			bg = p.footer
		}
	}
	gdi.NewProc("SetBkColor").Call(dc, bg)
	gdi.NewProc("SetTextColor").Call(dc, text)
	return w.designBrush(bg)
}

func (w *appSetupWizard) designShowBrand() {
	l := w.designLayout
	for _, id := range []int{appSetupWizardBrandName, appSetupWizardBrandMeta, appSetupWizardRailTitle, appSetupWizardRailStart, appSetupWizardRailOptions,
		appSetupWizardRailReview, appSetupWizardRailInstall, appSetupWizardRailFinish, appSetupWizardRailVersion} {
		w.show(id, !l.compact)
	}

}
