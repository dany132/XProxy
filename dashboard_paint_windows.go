//go:build windows

package main

import "unsafe"

type dashboardPaintInfo struct {
	dc                   uintptr
	erase                int32
	dirty                windowRect
	restore, incremental int32
	reserved             [32]byte
}

func paintDashboard(h uintptr) {
	var p dashboardPaintInfo
	dc := call("BeginPaint", h, uintptr(unsafe.Pointer(&p)))
	if dc == 0 {
		return
	}
	defer call("EndPaint", h, uintptr(unsafe.Pointer(&p)))
	var client windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	paintDashboardBuffer(dc, p.dirty, client)
}

func paintDashboardBuffer(dc uintptr, dirty, client windowRect) {
	width, height := dirty.right-dirty.left, dirty.bottom-dirty.top
	if width <= 0 || height <= 0 {
		return
	}
	buffer, _, _ := gdi.NewProc("CreateCompatibleDC").Call(dc)
	if buffer == 0 {
		drawDashboard(dc, client)
		return
	}
	defer gdi.NewProc("DeleteDC").Call(buffer)
	bitmap, _, _ := gdi.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(width), uintptr(height))
	if bitmap == 0 {
		drawDashboard(dc, client)
		return
	}
	defer gdi.NewProc("DeleteObject").Call(bitmap)
	selectObject := gdi.NewProc("SelectObject")
	old, _, _ := selectObject.Call(buffer, bitmap)
	if old == 0 || old == ^uintptr(0) {
		drawDashboard(dc, client)
		return
	}
	defer selectObject.Call(buffer, old)
	// Keep the dashboard's client coordinates in the dirty-rect-sized bitmap.
	gdi.NewProc("SetViewportOrgEx").Call(buffer, uintptr(-dirty.left), uintptr(-dirty.top), 0)
	drawDashboard(buffer, client)
	gdi.NewProc("BitBlt").Call(dc, uintptr(dirty.left), uintptr(dirty.top), uintptr(width), uintptr(height), buffer, uintptr(dirty.left), uintptr(dirty.top), 0x00cc0020)
}
