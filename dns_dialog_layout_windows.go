//go:build windows

package main

import "unsafe"

const (
	addEditorStyle        = 0x80C80000
	addEditorExStyle      = 0x10001
	dnsEditorClientWidth  = 652
	dnsEditorClientHeight = 304
	dnsEditorMinWidth     = 540
	dnsEditorMinHeight    = 282
	dnsEditorPad          = 20
)

const (
	dnsProgramsControl = iota
	dnsSitesControl
	dnsResolverLabel
	dnsResolverInput
	dnsSitesNote
	dnsProgramsNote
	dnsFooterNote
	dnsSaveControl
	dnsCancelControl
	dnsControlCount
)

func addEditorWindowStyle(dns bool) uintptr {
	if dns {
		return addEditorStyle | 0x00040000 | 0x02000000 // WS_THICKFRAME | WS_CLIPCHILDREN.
	}
	return addEditorStyle
}

type dnsEditorChild func(kind, caption string, style, ex uintptr, x, y, width, height, id int) uintptr

type dnsEditorLayoutState struct {
	hwnd                  uintptr
	child                 [dnsControlCount]uintptr
	note                  string
	scale                 int
	minW, minH            int
	noteWidth, noteHeight int
}

var dnsEditorLayout dnsEditorLayoutState

func dnsPixels(scale, n int) int {
	return max(1, n*max(1, scale)/1000)
}

func dnsEditorOuterSize(clientW, clientH, dpi int) (int, int) {
	frame := windowRect{right: int32(clientW), bottom: int32(clientH)}
	style := addEditorWindowStyle(true)
	if adjust := user.NewProc("AdjustWindowRectExForDpi"); adjust.Find() == nil {
		if ok, _, _ := adjust.Call(uintptr(unsafe.Pointer(&frame)), style, 0, addEditorExStyle, uintptr(dpi)); ok != 0 {
			return int(frame.right - frame.left), int(frame.bottom - frame.top)
		}
	}
	frame = windowRect{right: int32(clientW), bottom: int32(clientH)}
	call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), style, 0, addEditorExStyle)
	return int(frame.right - frame.left), int(frame.bottom - frame.top)
}

func dnsEditorGeometry(width, height, scale, noteHeight int) (out [dnsControlCount]windowRect) {
	p := func(n int) int { return dnsPixels(scale, n) }
	pad, gap := p(dnsEditorPad), p(10)
	inner := max(1, width-2*pad)
	add := func(id, x, y, w, h int) {
		out[id] = windowRect{left: int32(x), top: int32(y), right: int32(x + max(1, w)), bottom: int32(y + max(1, h))}
	}
	add(dnsProgramsControl, pad, p(14), inner, p(27))
	add(dnsSitesControl, pad, p(46), inner, p(27))
	add(dnsResolverLabel, pad, p(83), inner, p(20))
	add(dnsResolverInput, pad, p(108), inner, p(30))
	noteHeight = max(p(22), noteHeight)
	add(dnsSitesNote, pad, p(152), inner, noteHeight)
	add(dnsProgramsNote, pad, p(152)+noteHeight+p(6), inner, p(22))

	right := width - pad
	buttonH, saveW, cancelW := p(34), p(119), p(112)
	footerY := height - p(14) - buttonH
	saveX := right - saveW
	cancelX := saveX - gap - cancelW
	add(dnsFooterNote, pad, footerY+p(7), cancelX-pad-gap, p(26))
	add(dnsSaveControl, saveX, footerY, saveW, buttonH)
	add(dnsCancelControl, cancelX, footerY, cancelW, buttonH)
	return out
}

func dnsEditorMinimumClient(scale, noteHeight int) (int, int) {
	p := func(n int) int { return dnsPixels(scale, n) }
	height := max(p(dnsEditorMinHeight), p(152)+max(p(22), noteHeight)+p(6)+p(22)+p(8)+p(34)+p(14))
	return p(dnsEditorMinWidth), height
}

func newDNSDialogLayout(h uintptr, add dnsEditorChild, state State, scale int) dnsEditorLayoutState {
	d := dnsEditorLayoutState{hwnd: h, scale: scale}
	put := func(id int, kind, text string, style, ex uintptr, command int) {
		// The parent stays hidden until layout positions all native children.
		d.child[id] = add(kind, text, style, ex, 0, 0, 1, 1, command)
	}
	put(dnsProgramsControl, "BUTTON", "DNS через выбранное соединение для программ", 0x10003, 0, idDNSMode)
	put(dnsSitesControl, "BUTTON", "DNS через выбранное соединение для сайтов", 0x10003, 0, idDNSSitesMode)
	if state.DNS.Enabled {
		send(d.child[dnsProgramsControl], 0xf1, 1, 0)
	}
	if state.DNS.SitesEnabled {
		send(d.child[dnsSitesControl], 0xf1, 1, 0)
	}
	put(dnsResolverLabel, "STATIC", "HTTPS-адрес DNS (по умолчанию Cloudflare)", 0, 0, 0)
	put(dnsResolverInput, "EDIT", state.DNS.endpoint(), 0x10080, 0x200, idLink)
	send(d.child[dnsResolverInput], 0xc5, 2048, 0)
	d.note = "Для сайтов: только домены, совпавшие с правилами сайтов по имени. Прямые подключения и системный DNS Windows не меняются."
	if !state.Sites.Enabled || len(state.Sites.Domains)+len(state.Sites.Categories) == 0 {
		d.note += "\r\nСейчас нет включённых правил сайтов по имени."
	}
	put(dnsSitesNote, "STATIC", d.note, 0, 0, 0)
	put(dnsProgramsNote, "STATIC", "Для программ: только когда имя разрешает сам XProxy.", 0, 0, 0)
	put(dnsFooterNote, "STATIC", "При следующем подключении", 0, 0, 0)
	// Preserve the existing tab order and button notifications.
	put(dnsSaveControl, "BUTTON", "Сохранить", 0x1000b, 0, idAdd)
	put(dnsCancelControl, "BUTTON", "Отмена", 0x1000b, 0, pickerCancel)
	minNote := d.measureNote(dnsPixels(scale, dnsEditorMinWidth) - 2*dnsPixels(scale, dnsEditorPad))
	mw, mh := dnsEditorMinimumClient(scale, minNote)
	d.minW, d.minH = dnsEditorOuterSize(mw, mh, mainWindowDPI(h))
	return d
}

func (d *dnsEditorLayoutState) measureNote(width int) int {
	p := func(n int) int { return dnsPixels(d.scale, n) }
	dc := call("GetDC", d.hwnd)
	if dc == 0 {
		return p(58)
	}
	defer call("ReleaseDC", d.hwnd, dc)
	if f := send(d.child[dnsSitesNote], 0x31, 0, 0); f != 0 { // WM_GETFONT.
		sel := gdi.NewProc("SelectObject")
		old, _, _ := sel.Call(dc, f)
		if old != 0 && old != ^uintptr(0) {
			defer sel.Call(dc, old)
		}
	}
	r := windowRect{right: int32(max(1, width))}
	const flags = 0x0400 | 0x0800 | 0x0010 // DT_CALCRECT | DT_NOPREFIX | DT_WORDBREAK.
	if call("DrawTextW", dc, uintptr(unsafe.Pointer(utf(d.note))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags) == 0 {
		return p(58)
	}
	return int(r.bottom-r.top) + p(3)
}

func (d *dnsEditorLayoutState) layout() {
	if d.hwnd == 0 {
		return
	}
	var client windowRect
	if call("GetClientRect", d.hwnd, uintptr(unsafe.Pointer(&client))) == 0 || client.right == 0 || client.bottom == 0 {
		return
	}
	w, h := int(client.right), int(client.bottom)
	noteWidth := w - 2*dnsPixels(d.scale, dnsEditorPad)
	if noteWidth != d.noteWidth || d.noteHeight == 0 {
		d.noteWidth, d.noteHeight = noteWidth, d.measureNote(noteWidth)
	}
	want := dnsEditorGeometry(w, h, d.scale, d.noteHeight)
	var moved [dnsControlCount]dashboardChildMove
	var old [dnsControlCount]windowRect
	n := 0
	for i, child := range d.child {
		if child == 0 {
			continue
		}
		was := dashboardChildRect(d.hwnd, child)
		if was == want[i] {
			continue
		}
		moved[n] = dashboardChildMove{hwnd: child, rect: want[i]}
		old[n] = was
		n++
	}
	moveDashboardChildren(moved[:n])
	for i, item := range moved[:n] {
		// After the batch, repaint only uncovered parent areas and the
		// changed child. WS_CLIPCHILDREN avoids erasing child contents.
		call("InvalidateRect", d.hwnd, uintptr(unsafe.Pointer(&old[i])), 1)
		call("RedrawWindow", item.hwnd, 0, 0, 0x1|0x4|0x400) // INVALIDATE | ERASE | FRAME.
	}
}

func handleDNSDialogResize(h, m, w, l uintptr) bool {
	d := &dnsEditorLayout
	if !editingDNS || h == 0 || h != d.hwnd {
		return false
	}
	switch m {
	case 0x24: // WM_GETMINMAXINFO
		if l == 0 {
			return false
		}
		(*windowMinMax)(unsafe.Pointer(l)).minTrack = point{int32(d.minW), int32(d.minH)}
		return true
	case 0x5: // WM_SIZE
		if w != 1 {
			d.layout()
		} // SIZE_MINIMIZED
		return true
	}
	return false
}
