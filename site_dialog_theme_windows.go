//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	siteBase = iota
	siteCard
	siteField
)
const (
	siteText = iota
	siteMuted
	siteWarm
)

// The approved Graphite colours in Win32's BGR order. Keep the dialog
// colours local: both it and the main window have distinct surface layers.
const (
	siteGraphiteBase    = backgroundColor
	siteGraphiteCard    = panelColor
	siteGraphiteField   = backgroundColor
	siteGraphiteBorder  = outlineColor
	siteGraphiteControl = siteCardColor
	siteGraphiteText    = textColorLight
	siteGraphiteMuted   = mutedText
	siteGraphiteAccent  = focusColor
	siteGraphiteHover   = 0xcfcdcb
	siteGraphiteDown    = 0xb5b3b1
	siteGraphiteInk     = backgroundColor
)

type sitePaintLabel struct{ layer, tone int }
type sitePaintBox struct {
	left, top, right, bottom int
	field                    bool
}
type sitePaintDivider struct {
	left, y, right int
	footer         bool
}
type siteDialogPaint struct {
	scale                                                   int
	bodyFont, headingFont, titleFont, smallFont, actionFont uintptr
	brushes                                                 [3]uintptr
	labels                                                  map[uintptr]sitePaintLabel
	buttons                                                 map[uintptr]int
	boxes                                                   []sitePaintBox
	dividers                                                []sitePaintDivider
}

var siteDialogSurface *siteDialogPaint

func newSiteDialogPaint(scale int, body uintptr) *siteDialogPaint {
	p := &siteDialogPaint{scale: scale, bodyFont: body, labels: make(map[uintptr]sitePaintLabel), buttons: make(map[uintptr]int)}
	p.headingFont = uiFont(uintptr(max(1, p.px(17))), 650)
	p.titleFont = uiFont(uintptr(max(1, p.px(26))), 700)
	p.smallFont = uiFont(uintptr(max(1, p.px(14))), 400)
	p.actionFont = uiFont(uintptr(max(1, p.px(15))), 600)
	for i := range p.brushes {
		p.brushes[i], _, _ = gdi.NewProc("CreateSolidBrush").Call(p.background(i))
	}
	return p
}
func (p *siteDialogPaint) px(v int) int { return v * p.scale / 1000 }
func (p *siteDialogPaint) background(layer int) uintptr {
	switch layer {
	case siteCard:
		return siteGraphiteCard
	case siteField:
		return siteGraphiteField
	default:
		return siteGraphiteBase
	}
}
func (p *siteDialogPaint) release() {
	if p == nil {
		return
	}
	for _, f := range []uintptr{p.headingFont, p.titleFont, p.smallFont, p.actionFont} {
		if f != 0 {
			gdi.NewProc("DeleteObject").Call(f)
		}
	}
	for _, b := range p.brushes {
		if b != 0 {
			gdi.NewProc("DeleteObject").Call(b)
		}
	}
}
func (p *siteDialogPaint) erased(h, dc uintptr) uintptr {
	if p == nil {
		return 0
	}
	var r windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&r)))
	call("FillRect", dc, uintptr(unsafe.Pointer(&r)), p.brushes[siteBase])
	for _, b := range p.boxes {
		r = siteEditorPaintBox(p, b)
		layer, radius := siteCard, 9
		if b.field {
			layer, radius = siteField, 7
		}
		roundedShape(dc, r, p.background(layer), siteGraphiteBorder, uintptr(max(3, p.px(radius))))
	}
	for _, d := range p.dividers {
		left, y, right := p.px(d.left), p.px(d.y), p.px(d.right)
		if siteEditor != nil && p == siteDialogSurface {
			right += siteEditor.extraW
			if d.footer {
				y += siteEditor.extraH
			}
		}
		outlineFill(dc, windowRect{int32(left), int32(y), int32(right), int32(y + max(1, p.px(1)))}, siteGraphiteBorder)
	}
	if d := siteEditor; d != nil && p == siteDialogSurface && call("IsZoomed", h) == 0 {
		call("GetClientRect", h, uintptr(unsafe.Pointer(&r)))
		d.drawGrip(dc, r)
	}
	return 1
}
func (p *siteDialogPaint) tint(m int, dc, control uintptr) uintptr {
	if p == nil {
		return controlColors(m, dc, control)
	}
	l, ok := p.labels[control]
	if !ok {
		return controlColors(m, dc, control)
	}
	fg := uintptr(siteGraphiteText)
	switch l.tone {
	case siteMuted:
		fg = siteGraphiteMuted
	case siteWarm:
		fg = siteGraphiteAccent
	}
	if call("IsWindowEnabled", control) == 0 {
		fg = siteGraphiteMuted
	}
	gdi.NewProc("SetTextColor").Call(dc, fg)
	gdi.NewProc("SetBkMode").Call(dc, 2)
	gdi.NewProc("SetBkColor").Call(dc, p.background(l.layer))
	return p.brushes[l.layer]
}

func isSiteCatalogList(id uint32) bool {
	return id == idSiteAvailableList || id == idSiteSelectedList
}

func siteCatalogRowLabel(list uintptr, item uint32) string {
	n := int(int32(send(list, 0x18a, uintptr(item), 0))) // LB_GETTEXTLEN
	if n <= 0 {
		return ""
	}
	text := make([]uint16, n+1)
	if int32(send(list, 0x189, uintptr(item), uintptr(unsafe.Pointer(&text[0])))) < 0 { // LB_GETTEXT
		return ""
	}
	return syscall.UTF16ToString(text)
}

func (p *siteDialogPaint) drawCatalogRow(d *drawItem) {
	outlineFill(d.dc, d.rect, listRowFill(d.item, d.state, false))
	if d.item == ^uint32(0) {
		return
	}
	r := d.rect
	r.left += int32(p.px(5))
	r.right -= int32(p.px(5))
	selectFont := gdi.NewProc("SelectObject")
	old, _, _ := selectFont.Call(d.dc, p.bodyFont)
	defer selectFont.Call(d.dc, old)
	gdi.NewProc("SetBkMode").Call(d.dc, 1)
	color := uintptr(siteGraphiteText)
	if d.state&dDisabled != 0 {
		color = siteGraphiteMuted
	}
	drawServerCell(d.dc, siteCatalogRowLabel(d.window, d.item), r, color, 0x8824)
}

func (p *siteDialogPaint) draw(d *drawItem) {
	if p == nil {
		drawAction(d)
		return
	}
	drawButtonBuffered(d, func(d *drawItem) {
		base := p.background(p.buttons[d.window])
		tab := d.id == idTabGeoSite || d.id == idTabGeoIP
		selected := tab && siteTabIsActive(d.id)
		focused := listShowsCaret(d.state)
		fill, border, fg := uintptr(siteGraphiteControl), uintptr(siteGraphiteBorder), uintptr(siteGraphiteText)
		if tab {
			fill, border, fg = base, base, siteGraphiteMuted
			if selected {
				fg = siteGraphiteAccent
			}
		}
		if d.state&dDisabled != 0 {
			fill, border, fg = base, siteGraphiteBorder, siteGraphiteMuted
		} else if d.id == idSaveSites {
			fill = siteGraphiteAccent
			if d.state&dPressed != 0 {
				fill = siteGraphiteDown
			} else if d.state&dHot != 0 {
				fill = siteGraphiteHover
			}
			border, fg = fill, siteGraphiteInk
		} else if d.state&(dPressed|dHot) != 0 {
			fill = activeRowColor
			if tab {
				border = fill
			}
		}
		outlineFill(d.dc, d.rect, base)
		r := d.rect
		r.left++
		r.top++
		r.right--
		r.bottom--
		if r.right <= r.left || r.bottom <= r.top {
			return
		}
		if focused && tab {
			fill, border = listSelectionFill, listSelectionFill
		} else if focused {
			border = siteGraphiteAccent
		}
		if !tab || fill != base || focused {
			roundedShape(d.dc, r, fill, border, uintptr(max(3, p.px(7))))
		}
		if selected && d.state&dDisabled == 0 {
			margin := int32(p.px(12))
			line := windowRect{r.left + margin, r.bottom - int32(max(2, p.px(2))), r.right - margin, r.bottom}
			outlineFill(d.dc, line, siteGraphiteAccent)
		}
		// Draw a dark inner focus ring on the warm primary button.
		if focused && d.id == idSaveSites && d.state&dDisabled == 0 {
			inset := int32(max(2, p.px(3)))
			ring := windowRect{r.left + inset, r.top + inset, r.right - inset, r.bottom - inset}
			roundedShape(d.dc, ring, fill, siteGraphiteInk, uintptr(max(2, p.px(5))))
		}
		r.left += int32(p.px(7))
		r.right -= int32(p.px(7))
		sel := gdi.NewProc("SelectObject")
		font := send(d.window, 0x31, 0, 0) // WM_GETFONT
		if font == 0 {
			font = p.bodyFont
		}
		old, _, _ := sel.Call(d.dc, font)
		defer sel.Call(d.dc, old)
		gdi.NewProc("SetBkMode").Call(d.dc, 1)
		gdi.NewProc("SetTextColor").Call(d.dc, fg)
		call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(textOf(d.window)))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8825)
	})
}

type siteChildFactory func(string, string, uintptr, uintptr, int, int, int, int, int) uintptr

func (p *siteDialogPaint) labelAligned(add siteChildFactory, s string, layer, tone int, font uintptr, x, y, w, h int, style uintptr) uintptr {
	a := add("STATIC", s, style, 0, x, y, w, h, 0)
	p.labels[a] = sitePaintLabel{layer, tone}
	if font != 0 {
		send(a, 0x30, font, 1)
	}
	return a
}
func (p *siteDialogPaint) label(add siteChildFactory, s string, layer, tone int, font uintptr, x, y, w, h int) uintptr {
	return p.labelAligned(add, s, layer, tone, font, x, y, w, h, 0)
}
func (p *siteDialogPaint) labelRight(add siteChildFactory, s string, layer, tone int, font uintptr, x, y, w, h int) uintptr {
	return p.labelAligned(add, s, layer, tone, font, x, y, w, h, 2)
}
func (p *siteDialogPaint) button(add siteChildFactory, s string, layer, x, y, w, h, id int) uintptr {
	a := add("BUTTON", s, 0x1000b, 0, x, y, w, h, id)
	p.buttons[a] = layer
	font := p.smallFont
	if id == idSaveSites || id == idTabGeoSite || id == idTabGeoIP {
		font = p.actionFont
	}
	send(a, 0x30, font, 1)
	return a
}
func (p *siteDialogPaint) input(add siteChildFactory, class, s string, style uintptr, x, y, w, h, id int) uintptr {
	p.boxes = append(p.boxes, sitePaintBox{x, y, x + w, y + h, true})
	a := add(class, s, style, 0, x+6, y+3, w-12, h-6, id)
	p.labels[a] = sitePaintLabel{siteField, siteText}
	return a
}
