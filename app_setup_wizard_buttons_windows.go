//go:build windows

package main

import (
	"sync"
	"syscall"
	"unsafe"
)

const appSetupWizardButtonSubclassID = 0x58 // Scoped to the wizard's own BUTTON children.

var (
	appSetupWizardButtonLibrary   = loadSystemUIDLL("comctl32.dll")
	appSetupWizardSetSubclass     = systemUIProc(appSetupWizardButtonLibrary, "SetWindowSubclass")
	appSetupWizardRemoveSubclass  = systemUIProc(appSetupWizardButtonLibrary, "RemoveWindowSubclass")
	appSetupWizardDefaultSubclass = systemUIProc(appSetupWizardButtonLibrary, "DefSubclassProc")
	appSetupWizardButtonOnce      sync.Once
	appSetupWizardButtonProc      uintptr
)

func appSetupWizardActionButton(id int) bool {
	switch id {
	case appSetupWizardBack, appSetupWizardNext, appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish, appSetupWizardFolder:
		return true
	}
	return false
}

func (w *appSetupWizard) styleNativeButton(id int, h uintptr) {
	if !appSetupWizardActionButton(id) || appSetupWizardSetSubclass == 0 || appSetupWizardRemoveSubclass == 0 || appSetupWizardDefaultSubclass == 0 {
		return
	}
	appSetupWizardButtonOnce.Do(func() { appSetupWizardButtonProc = syscall.NewCallback(appSetupWizardButtonSubclass) })
	ok, _, _ := syscall.SyscallN(appSetupWizardSetSubclass, h, appSetupWizardButtonProc, appSetupWizardButtonSubclassID, uintptr(id))
	if ok == 0 {
		return
	}
	// Keep the Win32 BUTTON window, its caption, focus/mnemonics, native
	// notifications and default accessibility provider. Only paint changes.
	call("SendMessageW", h, 0x00F4, 0x0B, 1) // BM_SETSTYLE, BS_OWNERDRAW.
	if call("GetWindowLongW", h, ^uintptr(15))&0x0F != 0x0B {
		syscall.SyscallN(appSetupWizardRemoveSubclass, h, appSetupWizardButtonProc, appSetupWizardButtonSubclassID)
		return // Fall back to an ordinary native push button.
	}
	if w.designButtons == nil {
		w.designButtons = make(map[int]bool, 6)
	}
	w.designButtons[id] = true
}

func appSetupWizardButtonSubclass(h, m, wp, lp, tag, control uintptr) uintptr {
	def := func() uintptr { r, _, _ := syscall.SyscallN(appSetupWizardDefaultSubclass, h, m, wp, lp); return r }
	if m == 0x0082 { // WM_NCDESTROY
		syscall.SyscallN(appSetupWizardRemoveSubclass, h, appSetupWizardButtonProc, tag)
		return def()
	}
	value, live := appSetupWizardInstances.Load(call("GetParent", h))
	if !live {
		return def()
	}
	w := value.(*appSetupWizard)
	id := int(control)
	switch m {
	case 0x00F4: // BM_SETSTYLE: dialog navigation must not remove BS_OWNERDRAW.
		if w.designButtons[id] && (wp&0x0F == 0 || wp&0x0F == 1) {
			call("InvalidateRect", h, 0, 0)
			return 0
		}
	case 0x0087: // WM_GETDLGCODE: preserve native BUTTON dialog semantics.
		if w.designButtons[id] {
			code := def() &^ 0x30
			if w.defaultID == id && call("IsWindowEnabled", h) != 0 {
				return code | 0x2010 // DLGC_BUTTON | DLGC_DEFPUSHBUTTON.
			}
			return code | 0x2020 // DLGC_BUTTON | DLGC_UNDEFPUSHBUTTON.
		}
	case 0x0007, 0x0008, 0x000A: // focus gained/lost, enabled change.
		r := def()
		call("InvalidateRect", h, 0, 0)
		return r
	}
	return def()
}

func appSetupWizardVisualPrimary(page appSetupWizardPage, id int) bool {
	switch page {
	case appSetupWizardWelcome, appSetupWizardLocation:
		return id == appSetupWizardNext
	case appSetupWizardReview:
		return id == appSetupWizardCommit
	case appSetupWizardDone, appSetupWizardFailed:
		return id == appSetupWizardFinish
	}
	return false
}

type appSetupWizardButtonColors struct{ fill, text, outline uintptr }

func appSetupWizardButtonLook(p appSetupWizardPalette, page appSetupWizardPage, id int, disabled, pressed bool) appSetupWizardButtonColors {
	switch {
	case disabled:
		return appSetupWizardButtonColors{p.inactiveButton, p.inactiveText, p.inactiveBorder}
	case appSetupWizardVisualPrimary(page, id):
		fill := p.action
		if pressed {
			fill = p.pressedAction
		}
		return appSetupWizardButtonColors{fill, p.actionText, fill}
	default:
		fill := p.secondary
		if pressed {
			fill = p.pressedSecondary
		}
		return appSetupWizardButtonColors{fill, p.secondaryText, p.buttonBorder}
	}
}

func wizardDesignInset(r windowRect, n int32) windowRect {
	r.left += n
	r.top += n
	r.right -= n
	r.bottom -= n
	return r
}

func (w *appSetupWizard) designDrawButton(d *drawItem, id int) bool {
	if d == nil || !w.designButtons[id] || d.window != w.controls[id] || d.dc == 0 {
		return false
	}
	p := w.designPalette
	disabled := d.state&0x0004 != 0 || call("IsWindowEnabled", d.window) == 0     // ODS_DISABLED
	focus := !disabled && (d.state&0x0010 != 0 || call("GetFocus") == d.window)   // ODS_FOCUS
	look := appSetupWizardButtonLook(p, w.nav.page, id, disabled, d.state&1 != 0) // ODS_SELECTED
	// Always repaint the complete owned BUTTON area. The two-tone keyboard
	// ring has a gap from the blue action and remains visible on both types.
	w.designFill(d.dc, d.rect, p.footer)
	scale := w.designLayout.scale
	s := func(n int) int { return max(1, n*scale/1000) }
	base := wizardDesignInset(d.rect, int32(s(1)))
	if focus {
		w.designRound(d.dc, base, s(11), p.focusRing)
		w.designRound(d.dc, wizardDesignInset(base, int32(s(2))), s(8), p.footer)
	}
	surface := wizardDesignInset(base, int32(s(3)))
	w.designRound(d.dc, surface, s(9), look.outline)
	inner := wizardDesignInset(surface, int32(s(1)))
	w.designRound(d.dc, inner, s(7), look.fill)
	font := call("SendMessageW", d.window, 0x0031, 0, 0) // WM_GETFONT.
	old, _, _ := gdi.NewProc("SelectObject").Call(d.dc, font)
	defer func() {
		if old != 0 && old != ^uintptr(0) {
			gdi.NewProc("SelectObject").Call(d.dc, old)
		}
	}()
	oldColor, _, _ := gdi.NewProc("SetTextColor").Call(d.dc, look.text)
	oldMode, _, _ := gdi.NewProc("SetBkMode").Call(d.dc, 1) // TRANSPARENT
	caption := textOf(d.window)
	call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(caption))), ^uintptr(0), uintptr(unsafe.Pointer(&inner)),
		0x0025|0x0800) // DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
	gdi.NewProc("SetBkMode").Call(d.dc, oldMode)
	gdi.NewProc("SetTextColor").Call(d.dc, oldColor)
	return true
}
