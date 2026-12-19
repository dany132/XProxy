//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const journalSurfaceSubclassID = 1

var (
	journalCommonControls  = loadSystemUIDLL("comctl32.dll")
	journalInstallSubclass = systemUIProc(journalCommonControls, "SetWindowSubclass")
	journalRemoveSubclass  = systemUIProc(journalCommonControls, "RemoveWindowSubclass")
	journalDefaultSubclass = systemUIProc(journalCommonControls, "DefSubclassProc")
	journalSurfaceCallback uintptr
)

func installJournalSurface(h uintptr) {
	if journalInstallSubclass == 0 || journalRemoveSubclass == 0 || journalDefaultSubclass == 0 {
		return
	}
	if journalSurfaceCallback == 0 {
		journalSurfaceCallback = syscall.NewCallback(journalSurfaceProc)
	}
	syscall.SyscallN(journalInstallSubclass, h, journalSurfaceCallback, journalSurfaceSubclassID, 0)
}

func invalidateJournalBackground(h uintptr) {
	if h != 0 {
		call("InvalidateRect", h, 0, 1)
	}
}

func restoreJournalBackground(h uintptr) {
	if h == 0 {
		return
	}
	if hasRichJournal {
		send(h, 0x443, 0, journalBackground) // EM_SETBKGNDCOLOR; also used by RichEdit's text paint.
	}
	invalidateJournalBackground(h)
}

func repaintJournalAfterShow(h uintptr) {
	restoreJournalBackground(h)
	if h != 0 {
		// Paint this child now, not only its parent's background on the
		// next message. This does not rebuild or move the native text.
		const invalidateEraseNow = 0x0001 | 0x0004 | 0x0100 // RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW
		call("RedrawWindow", h, 0, 0, invalidateEraseNow)
	}
}

func eraseJournalClient(h, dc uintptr) bool {
	var client windowRect
	if dc == 0 || call("GetClientRect", h, uintptr(unsafe.Pointer(&client))) == 0 {
		return false
	}
	brush := journalBrush
	if brush == 0 {
		brush, _, _ = gdi.NewProc("CreateSolidBrush").Call(journalBackground)
		if brush == 0 {
			return false
		}
		defer gdi.NewProc("DeleteObject").Call(brush)
	}
	// The paint DC retains its dirty-region clip. Cover the entire client,
	// not just the RichEdit text formatting rectangle or the visible rows.
	return call("FillRect", dc, uintptr(unsafe.Pointer(&client)), brush) != 0
}

func journalSurfaceProc(h, m, w, l, id, _ uintptr) uintptr {
	switch m {
	case 0x14: // WM_ERASEBKGND
		// RichEdit may return 1 here without painting any background.
		// If its following paint only covers an appended line, the rest
		// of the viewport stays unchanged, potentially white on opening.
		if eraseJournalClient(h, w) {
			return 1
		}
	case 0x15, 0x31a: // WM_SYSCOLORCHANGE, WM_THEMECHANGED
		result, _, _ := syscall.SyscallN(journalDefaultSubclass, h, m, w, l)
		restoreJournalBackground(h)
		return result
	case 0x82: // WM_NCDESTROY
		syscall.SyscallN(journalRemoveSubclass, h, journalSurfaceCallback, id)
	}
	result, _, _ := syscall.SyscallN(journalDefaultSubclass, h, m, w, l)
	return result
}
