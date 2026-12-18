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
