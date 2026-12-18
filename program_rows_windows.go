//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	programTableX     = dashboardRuleBody - 10
	programPathColumn = 145 // Relative to the panel title.
)

// Scale the absolute origins before subtracting so the title, header and
// row start on the same pixel even when the design scale is fractional.
func programNameOffset() int { return scaleMain(dashboardRuleBody) - scaleMain(programTableX) }
func programPathOffset() int {
	return scaleMain(dashboardRuleBody+programPathColumn) - scaleMain(programTableX)
}

type programDisplayRow struct {
	name, path string
	rulePath   string
	missing    bool
}

var displayedPrograms []programDisplayRow

func programRowText(rule Rule, exists bool) (string, string) {
	name := filepath.Base(rule.Path)
	if !exists {
		name += " · файл не найден"
	}
	return name, rule.Path
}

func drawProgramRow(d *drawItem) {
	fill := uintptr(dashboardListColor)
	if d.item%2 == 1 {
		fill = dashboardAltColor
	}
	if d.state&1 != 0 {
		fill = focusRowColor
	}
	outlineFill(d.dc, d.rect, fill)
	if int(d.item) >= len(displayedPrograms) {
		return
	}
	row := displayedPrograms[d.item]
	pathColumn := programPathOffset()
	col := d.rect
	col.left += int32(programNameOffset())
	col.right = d.rect.left + int32(pathColumn-scaleMain(8))
	old, _, _ := gdi.NewProc("SelectObject").Call(d.dc, font)
	defer gdi.NewProc("SelectObject").Call(d.dc, old)
	gdi.NewProc("SetBkMode").Call(d.dc, 1)
	color := uintptr(textColorLight)
	if row.missing {
		color = warningText
	}
	gdi.NewProc("SetTextColor").Call(d.dc, color)
	call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(row.name))), ^uintptr(0), uintptr(unsafe.Pointer(&col)), 0x8824)
	col.left = d.rect.left + int32(pathColumn)
	col.right = d.rect.right - int32(scaleMain(10))
	gdi.NewProc("SetTextColor").Call(d.dc, secondaryText)
	call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(row.path))), ^uintptr(0), uintptr(unsafe.Pointer(&col)), 0x4824)
	if d.state&0x10 != 0 {
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&d.rect)))
	}
}

// Clipboard data is assigned only in response to the explicit "Copy path" action.
func copyProgramPath(path string) error {
	utfPath, err := syscall.UTF16FromString(path)
	if err != nil {
		return err
	}
	handle, _, _ := kernel.NewProc("GlobalAlloc").Call(0x0002, uintptr(len(utfPath)*2)) // GMEM_MOVEABLE
	if handle == 0 {
		return fmt.Errorf("не удалось выделить память")
	}
	defer func() {
		if handle != 0 {
			kernel.NewProc("GlobalFree").Call(handle)
		}
	}()
	dst, _, _ := kernel.NewProc("GlobalLock").Call(handle)
	if dst == 0 {
		return fmt.Errorf("не удалось подготовить текст")
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(dst)), len(utfPath)), utfPath)
	runtime.KeepAlive(utfPath)
	kernel.NewProc("GlobalUnlock").Call(handle)
	if call("OpenClipboard", win) == 0 {
		return fmt.Errorf("буфер обмена занят")
	}
	defer call("CloseClipboard")
	if call("EmptyClipboard") == 0 || call("SetClipboardData", 13, handle) == 0 { // CF_UNICODETEXT
		return fmt.Errorf("не удалось записать путь в буфер обмена")
	}
	handle = 0 // The clipboard owns the accepted handle.
	return nil
}

func drawDashboardSiteRow(d *drawItem) {
	fill := uintptr(dashboardListColor)
	if d.item%2 == 1 {
		fill = dashboardAltColor
	}
	if d.state&dPressed != 0 {
		fill = focusRowColor
	}
	outlineFill(d.dc, d.rect, fill)
	if int(d.item) >= len(dashboardSiteRows) {
		return
	}
	row := dashboardSiteRows[d.item]
	gdi.NewProc("SetBkMode").Call(d.dc, 1)
	selectFont := gdi.NewProc("SelectObject")
	old, _, _ := selectFont.Call(d.dc, font)
	defer selectFont.Call(d.dc, old)
	left, right := d.rect, d.rect
	left.left += int32(programNameOffset())
	left.right = d.rect.left + int32(programPathOffset()-scaleMain(8))
	right.left = d.rect.left + int32(programPathOffset())
	right.right -= int32(scaleMain(8))
	if row[0] == "" { // Empty state: use the whole row.
		left.right = right.right
		drawServerCell(d.dc, row[1], left, secondaryText, 0x8824)
	} else {
		drawServerCell(d.dc, row[0], left, secondaryText, 0x8824)
		drawServerCell(d.dc, row[1], right, textColorLight, 0x8824)
	}
	if d.state&dFocus != 0 && d.state&dNoFocus == 0 {
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&d.rect)))
	}
}
