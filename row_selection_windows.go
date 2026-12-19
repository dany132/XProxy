//go:build windows

package main

// These COLORREFs distinguish native list selection and keyboard focus
// without painting a dotted outline or changing the native list behavior.
const (
	listSelectionFill   = 0x443a32 // #323A44
	listCaretFill       = 0x54463b // #3B4654
	activeSelectionFill = 0x443d36 // #363D44
	activeCaretFill     = 0x554b41 // #414B55
)

func listShowsCaret(state uint32) bool {
	return state&dFocus != 0 && state&dNoFocus == 0
}

func listRowFill(item, state uint32, active bool) uintptr {
	// Win32 may request a focus repaint of an empty list (itemID = -1).
	if item == ^uint32(0) {
		return dashboardListColor
	}
	switch {
	case active && listShowsCaret(state):
		return activeCaretFill
	case active && state&dPressed != 0: // ODS_SELECTED in a list.
		return activeSelectionFill
	case active:
		return activeRowColor
	case listShowsCaret(state):
		return listCaretFill
	case state&dPressed != 0:
		return listSelectionFill
	case item%2 != 0:
		return dashboardAltColor
	default:
		return dashboardListColor
	}
}

// Keep the entire row the same graphite as the empty list. A muted inset
// outline identifies selection/focus without making another background stripe.
const (
	mainListSelectionOutline = 0x74685b // #5B6874
	mainListCaretOutline     = 0x8c8173 // #73818C
)

func drawUniformMainListRow(d *drawItem, hasRow bool) {
	outlineFill(d.dc, d.rect, dashboardListColor)
	if !hasRow {
		return
	}
	color := uintptr(0)
	if listShowsCaret(d.state) {
		color = mainListCaretOutline
	} else if d.state&dPressed != 0 { // ODS_SELECTED
		color = mainListSelectionOutline
	}
	if color == 0 {
		return
	}
	inset, stroke := int32(max(2, scaleMain(2))), int32(max(1, scaleMain(1)))
	r := windowRect{d.rect.left + inset, d.rect.top + inset, d.rect.right - inset, d.rect.bottom - inset}
	if r.right-r.left < 2*stroke || r.bottom-r.top < 2*stroke {
		return
	}
	outlineFill(d.dc, windowRect{r.left, r.top, r.right, r.top + stroke}, color)
	outlineFill(d.dc, windowRect{r.left, r.bottom - stroke, r.right, r.bottom}, color)
	outlineFill(d.dc, windowRect{r.left, r.top + stroke, r.left + stroke, r.bottom - stroke}, color)
	outlineFill(d.dc, windowRect{r.right - stroke, r.top + stroke, r.right, r.bottom - stroke}, color)
}
