//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	mainWindowStyle = 0x02CA0000 // WS_CLIPCHILDREN | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
	// With the iconless main class, this native frame has a compact caption.
	// Shell icon queries remain separate from non-client layout.
	mainWindowExStyle = 0x00000001 // WS_EX_DLGMODALFRAME
	mainClientWidth   = 954
	mainClientHeight  = 809
)

var mainUIScale = 1000

// Use system DPI for crisp owner-drawn text and strokes instead of bitmap
// scaling by Windows. On a differently scaled monitor Windows still handles
// scaling this system-aware window; we don't install a new session hook.
func enableMainDPI() {
	fn := user.NewProc("SetProcessDpiAwarenessContext")
	if fn.Find() == nil {
		if ok, _, _ := fn.Call(^uintptr(1)); ok != 0 {
			return
		} // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE = -2
	}
	if fn := user.NewProc("SetProcessDPIAware"); fn.Find() == nil {
		fn.Call()
	}
}

func mainScaleForWorkArea(width, height int) int { return mainScaleForDPI(width, height, 96) }

func mainScaleForDPI(width, height, dpi int) int {
	return max(1, min(max(96, dpi)*1000/96, width*1000/mainClientWidth, height*1000/mainClientHeight))
}

func scaleMain(value int) int { return value * mainUIScale / 1000 }

func mainFrame(dpi int) (frame windowRect) {
	if fn := user.NewProc("AdjustWindowRectExForDpi"); fn.Find() == nil {
		if ok, _, _ := fn.Call(uintptr(unsafe.Pointer(&frame)), mainWindowStyle, 0, mainWindowExStyle, uintptr(dpi)); ok != 0 {
			return
		}
	}
	call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), mainWindowStyle, 0, mainWindowExStyle)
	return
}

func systemDPI() int {
	if fn := user.NewProc("GetDpiForSystem"); fn.Find() == nil {
		if dpi, _, _ := fn.Call(); dpi > 0 {
			return int(dpi)
		}
	}
	h := call("GetDC", 0)
	if h != 0 {
		fn := syscall.NewLazyDLL("gdi32.dll").NewProc("GetDeviceCaps")
		dpi, _, _ := fn.Call(h, 88) // LOGPIXELSX
		call("ReleaseDC", 0, h)
		if dpi > 0 {
			return int(dpi)
		}
	}
	return 96
}

func mainWindowDPI(h uintptr) int {
	if h != 0 {
		if fn := user.NewProc("GetDpiForWindow"); fn.Find() == nil {
			if dpi, _, _ := fn.Call(h); dpi > 0 {
				return int(dpi)
			}
		}
	}
	return systemDPI()
}

func removeMainSizingCommands(h uintptr) {
	if menu := call("GetSystemMenu", h, 0); menu != 0 {
		call("DeleteMenu", menu, 0xf000, 0) // SC_SIZE, MF_BYCOMMAND
		call("DeleteMenu", menu, 0xf030, 0) // SC_MAXIMIZE
	}
}

func mainWindowBounds() (x, y, width, height int) {
	dpi := systemDPI()
	saved := loadMainPlacement(placementPath())
	var monitor uintptr
	if saved.hasPosition() {
		// Choose the monitor using only the remembered origin, not the
		// dimensions of an old resizable or maximized window.
		r := windowRect{left: int32(saved.X), top: int32(saved.Y), right: int32(saved.X + 1), bottom: int32(saved.Y + 1)}
		monitor = call("MonitorFromRect", uintptr(unsafe.Pointer(&r)), 2)
	}
	work := mainWorkArea(monitor)
	scale, fixedW, fixedH := mainFixedInWork(work, dpi)
	mainUIScale = scale
	mainPlacement = fitMainPlacement(saved, work, fixedW, fixedH, dpi)
	lastSavedPlacement = saved
	p := mainPlacement
	return p.X, p.Y, p.Width, p.Height
}
