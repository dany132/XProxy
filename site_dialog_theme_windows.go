//go:build windows

package main

import "unsafe"

const (
	siteBase = iota
	siteCard
	siteField
)
const (
	siteText = iota
	siteMuted
)

type sitePaintLabel struct{ layer, tone int }
type sitePaintBox struct {
	left, top, right, bottom int
	field                    bool
}
type siteDialogPaint struct {
	scale                                                   int
	bodyFont, headingFont, titleFont, smallFont, actionFont uintptr
	brushes                                                 [3]uintptr
	labels                                                  map[uintptr]sitePaintLabel
	buttons                                                 map[uintptr]int
	boxes                                                   []sitePaintBox
}

var siteDialogSurface *siteDialogPaint

func newSiteDialogPaint(scale int, body uintptr) *siteDialogPaint {
	p := &siteDialogPaint{scale: scale, bodyFont: body, labels: make(map[uintptr]sitePaintLabel), buttons: make(map[uintptr]int)}
	p.headingFont = uiFont(uintptr(p.px(18)), 600)
	p.titleFont = uiFont(uintptr(p.px(27)), 650)
	p.smallFont = uiFont(uintptr(p.px(14)), 400)
	p.actionFont = uiFont(uintptr(p.px(15)), 600)
	for i := range p.brushes {
		p.brushes[i], _, _ = gdi.NewProc("CreateSolidBrush").Call(p.background(i))
	}
	return p
}
func (p *siteDialogPaint) px(v int) int { return v * p.scale / 1000 }
func (p *siteDialogPaint) background(layer int) uintptr {
	switch layer {
	case siteCard:
		return panelColor
	case siteField:
		return backgroundColor
	default:
		return backgroundColor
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
		if b.field {
			roundedShape(dc, r, backgroundColor, outlineColor, uintptr(max(4, p.px(7))))
		} else {
			roundedShape(dc, r, panelColor, outlineColor, uintptr(max(6, p.px(15))))
		}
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
	fg := uintptr(textColorLight)
	switch l.tone {
	case siteMuted:
		fg = secondaryText
	}
	gdi.NewProc("SetTextColor").Call(dc, fg)
	gdi.NewProc("SetBkMode").Call(dc, 2)
	gdi.NewProc("SetBkColor").Call(dc, p.background(l.layer))
	return p.brushes[l.layer]
}
func (p *siteDialogPaint) draw(d *drawItem) {
	if p == nil {
		drawAction(d)
		return
	}
	drawButtonBuffered(d, func(d *drawItem) {
		base := p.background(p.buttons[d.window])
		fill, border, fg := uintptr(panelColor), uintptr(outlineColor), uintptr(textColorLight)
		if p.buttons[d.window] == siteCard {
			fill = backgroundColor
		}
		if d.id == idSaveSites || d.id == idAddSiteGroups {
			fill, border, fg = accentColor, accentColor, 0xffffff
		}
		if siteTabIsActive(d.id) {
			fill, border = activeRowColor, accentColor
		}
		if d.state&dDisabled != 0 {
			fill, border, fg = base, outlineColor, mutedText
		} else {
			if d.state&dPressed != 0 {
				fill = activeRowColor
			}
			if d.state&dHot != 0 || (d.state&dFocus != 0 && d.state&dNoFocus == 0) {
				border = focusColor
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
		roundedShape(d.dc, r, fill, border, uintptr(max(5, p.px(11))))
		r.left += int32(p.px(8))
		r.right -= int32(p.px(8))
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

func (p *siteDialogPaint) label(add siteChildFactory, s string, layer, tone int, font uintptr, x, y, w, h int) uintptr {
	a := add("STATIC", s, 0, 0, x, y, w, h, 0)
	p.labels[a] = sitePaintLabel{layer, tone}
	if font != 0 {
		send(a, 0x30, font, 1)
	}
	return a
}
func (p *siteDialogPaint) button(add siteChildFactory, s string, layer, x, y, w, h, id int) uintptr {
	a := add("BUTTON", s, 0x1000b, 0, x, y, w, h, id)
	p.buttons[a] = layer
	font := p.bodyFont
	if id == idSaveSites || id == idAddSiteGroups {
		font = p.actionFont
	}
	send(a, 0x30, font, 1)
	return a
}
func (p *siteDialogPaint) input(add siteChildFactory, class, s string, style uintptr, x, y, w, h, id int) uintptr {
	p.boxes = append(p.boxes, sitePaintBox{x, y, x + w, y + h, true})
	a := add(class, s, style, 0, x+5, y+3, w-10, h-6, id)
	p.labels[a] = sitePaintLabel{siteField, siteText}
	return a
}
