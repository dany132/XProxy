//go:build windows

package main

import (
	"net"
	"strconv"
	"strings"
	"unsafe"
)

const (
	serverListX        = dashboardLeftEdge + 1
	serverListY        = 198
	serverListWidth    = dashboardServerEdge - serverListX - 1
	serverListHeight   = 432 - serverListY
	serverHeaderY      = 170
	serverHeaderHeight = serverListY - serverHeaderY
	serverTitleX       = dashboardLeftEdge + 19
)

var serverTableHeadings = [1 + serverMetricCount]string{"Название", "TCP", "HTTPS", "Скорость"}

// The header and the list's owner-drawn rows get the same geometry. Reserve
// space for measurements even if they are blank, and give any extra width to
// the name and endpoint. Derive boundaries once so DPI rounding has no gaps
// or overlap other than the explicit gutters.
func serverTableCells(row windowRect) (cells [1 + serverMetricCount]windowRect) {
	nameInset := int32(scaleMain(serverTitleX) - scaleMain(serverListX))
	left := min(row.right, row.left+nameInset)
	right := max(left, row.right-int32(scaleMain(10)))
	width := right - left
	sc := func(n int) int32 { return int32(scaleMain(n)) }
	// Keep the measurement block compact and fixed at narrow/default widths.
	// Grow it gradually into spare panel width instead of bunching the values
	// at the right edge of a wide window. The name gets the rest.
	extra := min(sc(118), max(0, width-sc(358))*2/5)
	measureWidth := min(max(0, width-sc(62)), sc(216)+extra)
	measureLeft := right - measureWidth
	bounds := [...]int32{left, measureLeft, measureLeft + measureWidth*28/100, measureLeft + measureWidth*57/100, right}
	for i := range cells {
		start, end := bounds[i], bounds[i+1]
		gap := min(sc(3)+min(sc(3), extra/10), (end-start)/4)
		end -= gap
		if i > 0 {
			start += gap
		}
		cells[i] = windowRect{start, row.top, end, row.bottom}
	}
	return
}

func serverMetricCell(row windowRect, i int) windowRect {
	return serverTableCells(row)[i+1]
}

// Prefixes already appear in the table header. Keep the abbreviated
// successful value; the journal still has the full HTTPS sample details.
func serverMetricText(value string) (string, uintptr) {
	v, _, _ := strings.Cut(value, " · ")
	switch v {
	case "":
		return "", 0
	case "Ошибка":
		return v, errorText
	case "В очереди":
		return "ожидание", mutedText
	case "…":
		return v, mutedText
	default:
		return v, serverMetricSuccess
	}
}

// DRAWITEM supplies a row rectangle, not permission to draw anywhere in the
// list. Keep the existing dirty region and intersect with the current row or
// cell so antialiased overhang and focus paint stay local.
func clipServerDraw(dc uintptr, r windowRect) func() {
	saved, _, _ := gdi.NewProc("SaveDC").Call(dc)
	if saved == 0 {
		return func() {}
	}
	gdi.NewProc("IntersectClipRect").Call(dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom))
	return func() { gdi.NewProc("RestoreDC").Call(dc, saved) }
}

func drawServerCell(dc uintptr, txt string, r windowRect, color uintptr, flags uintptr) {
	if txt == "" || r.right <= r.left || r.bottom <= r.top {
		return
	}
	defer clipServerDraw(dc, r)()
	gdi.NewProc("SetTextColor").Call(dc, color)
	call("DrawTextW", dc, uintptr(unsafe.Pointer(utf(txt))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags)
}

func serverTableHeaderRect(profiles uintptr) windowRect {
	left, _, _, _ := dashboardExtra()
	x, y := int32(scaleMain(serverListX)), int32(scaleMain(serverHeaderY))
	width := int32(scaleMain(serverListWidth) + left)
	// The Win32 scrollbar is non-client area. The actual row width changes
	// when it becomes visible, so the headings use the list's client width.
	var client windowRect
	if profiles != 0 && call("GetClientRect", profiles, uintptr(unsafe.Pointer(&client))) != 0 && client.right > 0 {
		width = client.right
	}
	return windowRect{x, y, x + max(0, width), y + int32(scaleMain(serverHeaderHeight))}
}

func drawServerTableHeader(dc uintptr) {
	header := serverTableHeaderRect(controls[idProfiles])
	cells := serverTableCells(header)
	restore := clipServerDraw(dc, header)
	defer restore()
	gdi.NewProc("SetBkMode").Call(dc, 1)
	selectObject := gdi.NewProc("SelectObject")
	prev, _, _ := selectObject.Call(dc, mainFonts[2])
	defer selectObject.Call(dc, prev)
	const flags = 0x8824 // single line, ellipsis, no prefix; top aligned like the Rules labels
	for i, txt := range serverTableHeadings {
		align := uintptr(0)
		if i > 0 {
			align = 1 // DT_CENTER: use the same axis as measured values.
		}
		drawServerCell(dc, txt, cells[i], secondaryText, flags|align)
	}
}

func invalidateServerTableHeader() {
	if win == 0 {
		return
	}
	r := serverTableHeaderRect(controls[idProfiles])
	// Clear the old position as well if refreshing the rows added a scrollbar.
	left, _, _, _ := dashboardExtra()
	r.right = r.left + int32(scaleMain(serverListWidth)+left)
	call("InvalidateRect", win, uintptr(unsafe.Pointer(&r)), 0)
}

func drawServerRow(d *drawItem) {
	restore := clipServerDraw(d.dc, d.rect)
	defer restore()
	color := uintptr(dashboardListColor)
	switch {
	case int(d.item) < len(state.Profiles) && state.Profiles[d.item].ID == globalServer(state):
		color = activeRowColor
	case d.state&dPressed != 0:
		color = focusRowColor
	case d.item%2 == 1:
		color = dashboardAltColor
	}
	// Always repaint the background, including empty/short metric cells.
	outlineFill(d.dc, d.rect, color)
	if int(d.item) >= len(state.Profiles) {
		return
	}
	p := state.Profiles[d.item]
	sc := func(v int) int32 { return int32(scaleMain(v)) }
	if color == activeRowColor {
		bar := d.rect
		bar.right = bar.left + max(2, sc(3))
		outlineFill(d.dc, bar, focusColor)
	}
	gdi.NewProc("SetBkMode").Call(d.dc, 1)
	sel := gdi.NewProc("SelectObject")
	prev, _, _ := sel.Call(d.dc, actionFont)
	defer sel.Call(d.dc, prev)
	cells := serverTableCells(d.rect)
	label, endpoint := cells[0], cells[0]
	label.top += sc(3)
	label.bottom = min(d.rect.bottom, d.rect.top+sc(26))
	endpoint.top += sc(22)
	endpoint.bottom -= sc(4)
	const singleLine = 0x8824 // same ellipsis rules as the old row
	ink := uintptr(textColorLight)
	if color == activeRowColor {
		ink = graphiteAccent
	}
	drawServerCell(d.dc, p.Name, label, ink, singleLine)
	sel.Call(d.dc, mainFonts[2])
	drawServerCell(d.dc, p.Kind+"  ·  "+net.JoinHostPort(p.Host, strconv.Itoa(p.Port)), endpoint, secondaryText, singleLine)
	for i, v := range metrics[p.ID] {
		txt, color := serverMetricText(v)
		drawServerCell(d.dc, txt, cells[i+1], color, singleLine|1)
	}
	if d.state&dFocus != 0 && d.state&dNoFocus == 0 {
		r := d.rect
		r.left += sc(5)
		r.top++
		r.right--
		r.bottom--
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&r)))
	}
}
