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

// Main dashboard lists use one neutral background. A selected row has a
// solid muted-blue fill; focus alone is a short marker, never a full outline.
const (
	mainListBaseFill     = 0x282625 // #252628
	mainListSelectedFill = 0x544234 // #344254
	mainListCaretMark    = 0x9c8875 // #75889C
)

func drawMainListRowBackground(d *drawItem, hasRow bool) {
	fill := uintptr(mainListBaseFill)
	selected := hasRow && d.state&dPressed != 0 // ODS_SELECTED
	if selected {
		fill = mainListSelectedFill
	}
	outlineFill(d.dc, d.rect, fill)
	if !hasRow || selected || !listShowsCaret(d.state) {
		return
	}
	// Leave room for the active-server stripe at the very left.
	r := d.rect
	r.left += int32(scaleMain(5))
	r.right = min(r.left+int32(max(2, scaleMain(2))), d.rect.right)
	r.top += int32(scaleMain(5))
	r.bottom -= int32(scaleMain(5))
	if r.right > r.left && r.bottom > r.top {
		outlineFill(d.dc, r, mainListCaretMark)
	}
}
