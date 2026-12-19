//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"unsafe"
)

const (
	siteEditorResizeTimer = 171
	siteCatalogTop        = 153
	siteCardContentTop    = 231
	siteListTop           = 287
	siteCardActionsTop    = 385
	siteCatalogSplit      = 386
	siteDomainsTop        = 432
	siteDomainHintTop     = 543
	siteFooterTop         = 579
)

type siteEditorChild struct {
	h               uintptr
	class           string
	x, y, w, height int
}
type siteEditorLayoutState struct {
	scale, dpi, baseW, baseH, minW, minH int
	extraW, extraH                       int
	ready, sizing, timer                 bool
	last                                 siteEditorSize
	children                             []siteEditorChild
}

var siteEditor *siteEditorLayoutState

func siteEditorLayoutPath() string {
	if os.Getenv("LOCALAPPDATA") == "" {
		return ""
	}
	return filepath.Join(localDir(), "site-editor-layout.json")
}
func readSiteEditorSize(path string) (s siteEditorSize) {
	if path == "" {
		return
	}
	f, e := os.Open(path)
	if e != nil {
		return
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1025))
	if e != nil || len(b) > 1024 || json.Unmarshal(b, &s) != nil || !s.valid() {
		return siteEditorSize{}
	}
	return s
}
func (d *siteEditorLayoutState) px(n int) int { return n * d.scale / 1000 }

// Keep the resize affordance inside the empty bottom-right margin, clear of
// the footer controls, including when the base layout is scaled down.
func (d *siteEditorLayoutState) gripRect(client windowRect) windowRect {
	size := int32(d.px(15))
	if size < 6 {
		return windowRect{}
	}
	return windowRect{client.right - size, client.bottom - size, client.right, client.bottom}
}

func siteEditorResizeHit(h, packedPoint uintptr) bool {
	d := siteEditor
	if d == nil || !d.ready || h != siteWindow || call("IsZoomed", h) != 0 {
		return false
	}
	pt := point{int32(int16(packedPoint)), int32(int16(packedPoint >> 16))}
	var client windowRect
	if call("ScreenToClient", h, uintptr(unsafe.Pointer(&pt))) == 0 ||
		call("GetClientRect", h, uintptr(unsafe.Pointer(&client))) == 0 {
		return false
	}
	grip := d.gripRect(client)
	return pt.X >= grip.left && pt.X < grip.right && pt.Y >= grip.top && pt.Y < grip.bottom
}

func (d *siteEditorLayoutState) drawGrip(dc uintptr, client windowRect) {
	grip := d.gripRect(client)
	if grip == (windowRect{}) {
		return
	}
	step, dot := int32(max(2, d.px(3))), int32(max(1, d.px(2)))
	for row := int32(1); row <= 3; row++ {
		for col := int32(1); col <= 4-row; col++ {
			x, y := grip.right-col*step, grip.bottom-row*step
			outlineFill(dc, windowRect{x, y, x + dot, y + dot}, siteGraphiteMuted)
		}
	}
}
func (d *siteEditorLayoutState) verticalExtra() (catalog, domains int) {
	catalog = d.extraH * 2 / 3
	return catalog, d.extraH - catalog
}
func (d *siteEditorLayoutState) childRect(c siteEditorChild) windowRect {
	x, y := d.px(c.x), d.px(c.y)
	w, h := d.px(c.w), d.px(c.height)
	catalog, domains := d.verticalExtra()
	left := d.extraW / 2
	right := d.extraW - left
	switch {
	case c.y >= siteFooterTop:
		y += d.extraH
		if c.class == "BUTTON" {
			x += d.extraW
		} else if c.x >= 40 {
			w += d.extraW
		}
	case c.y >= siteDomainHintTop:
		y += d.extraH
		w += d.extraW
	case c.y >= siteDomainsTop:
		y += catalog
		w += d.extraW
		if c.class == "EDIT" {
			h += domains
		}
	case c.y >= siteCardActionsTop:
		y += catalog
		if c.x >= siteCatalogSplit {
			x += left
		} else if c.class == "STATIC" {
			w += left
		}
	case c.y >= siteCardContentTop:
		if c.x >= siteCatalogSplit {
			x += left
			w += right
		} else {
			w += left
		}
		if c.class == "LISTBOX" {
			h += catalog
		}
	default:
		if c.h == siteChosenCount {
			x += d.extraW
		} else if c.class == "STATIC" {
			w += d.extraW
		}
	}
	return windowRect{int32(x), int32(y), int32(x + w), int32(y + h)}
}

func siteEditorPaintBox(p *siteDialogPaint, b sitePaintBox) windowRect {
	r := windowRect{int32(p.px(b.left)), int32(p.px(b.top)), int32(p.px(b.right)), int32(p.px(b.bottom))}
	d := siteEditor
	if d == nil || p != siteDialogSurface {
		return r
	}
	cat, dom := d.verticalExtra()
	if b.field {
		// Field frames use exactly the same dispatch as their inset child.
		switch {
		case b.top >= siteDomainsTop:
			r.top += int32(cat)
			r.bottom += int32(cat + dom)
			r.right += int32(d.extraW)
		case b.left >= siteCatalogSplit:
			r.left += int32(d.extraW / 2)
			r.right += int32(d.extraW)
			r.bottom += int32(cat)
		default:
			r.right += int32(d.extraW / 2)
			if b.top >= siteListTop {
				r.bottom += int32(cat)
			}
		}
		return r
	}
	r.right += int32(d.extraW)
	if b.top >= siteDomainsTop {
		r.top += int32(cat)
		r.bottom += int32(d.extraH)
	} else if b.top >= siteCatalogTop {
		r.bottom += int32(cat)
	}
	return r
}

func siteEditorAdd(add siteChildFactory) siteChildFactory {
	return func(class, caption string, style, ex uintptr, x, y, w, h, id int) uintptr {
		child := add(class, caption, style, ex, x, y, w, h, id)
		if siteEditor != nil && child != 0 {
			siteEditor.children = append(siteEditor.children, siteEditorChild{child, class, x, y, w, h})
		}
		return child
	}
}
func layoutSiteEditor(h uintptr) {
	d := siteEditor
	if d == nil || !d.ready || h != siteWindow {
		return
	}
	var rc windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
	if rc.right < 1 || rc.bottom < 1 {
		return
	}
	w, hgt := max(0, int(rc.right)-d.baseW), max(0, int(rc.bottom)-d.baseH)
	if w == d.extraW && hgt == d.extraH {
		return
	}
	d.extraW, d.extraH = w, hgt
	var moveBuf [32]dashboardChildMove
	changed := moveBuf[:0]
	type scrollMark struct {
		h, line uintptr
		list    bool
	}
	var keepBuf [3]scrollMark
	keep := keepBuf[:0]
	for _, c := range d.children {
		want := d.childRect(c)
		if dashboardChildRect(h, c.h) == want {
			continue
		}
		changed = append(changed, dashboardChildMove{c.h, want})
		if c.class == "LISTBOX" {
			keep = append(keep, scrollMark{c.h, send(c.h, 0x18e, 0, 0), true})
		} else if c.h == siteDomains {
			keep = append(keep, scrollMark{c.h, send(c.h, 0xce, 0, 0), false})
		}
	}
	moveDashboardChildren(changed)
	for _, s := range keep {
		if s.list {
			if s.line != ^uintptr(0) && s.line != send(s.h, 0x18e, 0, 0) {
				send(s.h, 0x197, s.line, 0)
			}
		} else if current := send(s.h, 0xce, 0, 0); current != s.line {
			send(s.h, 0xb6, 0, s.line-current) // EM_LINESCROLL, signed vertical delta.
		}
	}
	call("RedrawWindow", h, 0, 0, 0x85) // RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN
}
func loadSiteEditorClientBounds(d *siteEditorLayoutState, h uintptr) {
	if d == nil || h == 0 {
		return
	}
	var r windowRect
	if call("GetWindowRect", h, uintptr(unsafe.Pointer(&r))) != 0 {
		d.last = siteEditorSize{int(r.right - r.left), int(r.bottom - r.top), d.dpi}
	}
}
func saveSiteEditorClientBounds(h uintptr) {
	d := siteEditor
	if d == nil || !d.ready || call("IsIconic", h) != 0 || call("IsZoomed", h) != 0 {
		return
	}
	old := d.last
	loadSiteEditorClientBounds(d, h)
	if old == d.last || !d.last.valid() {
		return
	}
	path := siteEditorLayoutPath()
	if path == "" {
		return
	}
	b, e := json.Marshal(d.last)
	if e == nil {
		e = atomicWrite(path, b)
	}
	if e != nil {
		d.last = old
	}
}

// Own only physical window/layout messages; rule commands stay in siteWnd.
func handleSiteEditorResize(h, m, w, l uintptr) bool {
	d := siteEditor
	if d == nil {
		return false
	}
	switch m {
	case 0x24: // WM_GETMINMAXINFO
		if l == 0 {
			return false
		}
		mm := (*windowMinMax)(unsafe.Pointer(l))
		mm.minTrack = point{int32(d.minW), int32(d.minH)}
		return true
	case 0x231:
		d.sizing = true
		return true
	case 0x232:
		d.sizing = false
		if d.timer {
			call("KillTimer", h, siteEditorResizeTimer)
			d.timer = false
		}
		layoutSiteEditor(h)
		saveSiteEditorClientBounds(h)
		return true
	case 0x5:
		if w == 1 {
			return true
		}
		if d.sizing {
			if !d.timer {
				d.timer = call("SetTimer", h, siteEditorResizeTimer, 16, 0) != 0
			}
			if d.timer {
				return true
			}
		}
		layoutSiteEditor(h)
		return true
	case 0x113:
		if w == siteEditorResizeTimer {
			layoutSiteEditor(h)
			return true
		}
	}
	return false
}

func paintSiteEditor(h uintptr) {
	var p dashboardPaintInfo
	dc := call("BeginPaint", h, uintptr(unsafe.Pointer(&p)))
	if dc == 0 {
		return
	}
	defer call("EndPaint", h, uintptr(unsafe.Pointer(&p)))
	surface := siteDialogSurface
	if surface == nil {
		return
	}
	d := p.dirty
	w, hgt := d.right-d.left, d.bottom-d.top
	if w <= 0 || hgt <= 0 {
		return
	}
	buffer, _, _ := gdi.NewProc("CreateCompatibleDC").Call(dc)
	if buffer == 0 {
		surface.erased(h, dc)
		return
	}
	defer gdi.NewProc("DeleteDC").Call(buffer)
	bmp, _, _ := gdi.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(w), uintptr(hgt))
	if bmp == 0 {
		surface.erased(h, dc)
		return
	}
	defer gdi.NewProc("DeleteObject").Call(bmp)
	sel := gdi.NewProc("SelectObject")
	old, _, _ := sel.Call(buffer, bmp)
	if old == 0 || old == ^uintptr(0) {
		surface.erased(h, dc)
		return
	}
	defer sel.Call(buffer, old)
	gdi.NewProc("SetViewportOrgEx").Call(buffer, uintptr(-d.left), uintptr(-d.top), 0)
	surface.erased(h, buffer)
	gdi.NewProc("BitBlt").Call(dc, uintptr(d.left), uintptr(d.top), uintptr(w), uintptr(hgt), buffer, uintptr(d.left), uintptr(d.top), 0x00cc0020)
}
