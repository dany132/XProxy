//go:build windows

package main

import (
	"testing"
	"unsafe"
)

func checkDashboardPanelAlignment(t *testing.T, h uintptr) {
	t.Helper()
	var ruleTitle, journalTitle uintptr
	for child := call("GetWindow", h, 5); child != 0; child = call("GetWindow", child, 2) {
		switch textOf(child) {
		case "Правила":
			ruleTitle = child
		case "Журнал":
			journalTitle = child
		}
	}
	if ruleTitle == 0 || journalTitle == 0 {
		t.Fatal("panel titles are missing")
	}
	old := dashboardPanels
	defer func() {
		dashboardPanels = old
		layoutDashboardWindow(h, true)
	}()
	for _, split := range []dashboardRatios{{}, {Servers: 1, Work: 1}, {Servers: 9999, Work: 9999}} {
		dashboardPanels = split
		layoutDashboardWindow(h, true)
		table := controlClientRect(h, controls[idRules])
		name := controlClientRect(h, programCount)
		path := controlClientRect(h, mainRuleLabel)
		title := controlClientRect(h, ruleTitle)
		if name.left != title.left || table.left+int32(programNameOffset()) != title.left {
			t.Errorf("rule title, column and row misaligned for split %v: title=%v name=%v table=%v", split, title, name, table)
		}
		if table.left+int32(programPathOffset()) != path.left || name.right >= path.left {
			t.Errorf("path header not aligned with row or overlaps name for split %v: name=%v path=%v table=%v", split, name, path, table)
		}

		viewport := controlClientRect(h, controls[idLog])
		title = controlClientRect(h, journalTitle)
		var textRect, client windowRect
		send(controls[idLog], 0xb2, 0, uintptr(unsafe.Pointer(&textRect))) // EM_GETRECT
		call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
		if viewport.left+textRect.left != title.left {
			t.Errorf("journal title and first glyph origins differ for split %v: title=%v viewport=%v text=%v", split, title, viewport, textRect)
		}
		if viewport.top-title.bottom < int32(scaleMain(journalTitleGap)-1) || client.bottom-int32(scaleMain(18))-viewport.bottom < int32(scaleMain(19)) {
			t.Errorf("journal top or bottom clearance compressed for split %v: title=%v viewport=%v client=%v", split, title, viewport, client)
		}
		if textRect.bottom-textRect.top < int32(scaleMain(72)-1) {
			t.Errorf("journal text area below the minimum for split %v: %v", split, textRect)
		}
		checkJournalNativeHeading(t, h, journalTitle, title)
	}
}

func checkJournalNativeHeading(t *testing.T, parent, hwnd uintptr, rect windowRect) {
	t.Helper()
	height, sampleWidth := int(rect.bottom-rect.top), scaleMain(144)
	font := send(hwnd, 0x31, 0, 0) // WM_GETFONT
	if height < scaleMain(journalTitleH) || font != mainFonts[3] || font == 0 {
		t.Fatalf("journal native title has the wrong section font/height: font=%#x height=%d", font, height)
	}

	// Print the real STATIC control and a taller native reference with the
	// same text/font. Any clipped pixels in the final glyphs are detectable
	// even on a hidden test window and independently of the preview painter.
	tall := height + scaleMain(16)
	ref := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("STATIC"))), uintptr(unsafe.Pointer(utf(textOf(hwnd)))),
		0x50004000, 0, 0, uintptr(sampleWidth), uintptr(tall), parent, 0, moduleHandle(), 0)
	if ref == 0 {
		t.Fatal("cannot create tall reference STATIC control")
	}
	defer call("DestroyWindow", ref)
	mainSurfaceLabels[ref] = true
	defer delete(mainSurfaceLabels, ref)
	send(ref, 0x30, font, 0) // WM_SETFONT

	actual, full := makeTestSurface(t, sampleWidth, height), makeTestSurface(t, sampleWidth, tall)
	defer actual.close()
	defer full.close()
	for _, capture := range []struct {
		wnd uintptr
		s   testSurface
	}{{hwnd, actual}, {ref, full}} {
		outlineFill(capture.s.dc, windowRect{right: int32(sampleWidth), bottom: int32(capture.s.height)}, panelColor)
		send(capture.wnd, 0x317, capture.s.dc, 0xc) // WM_PRINT, PRF_CLIENT | PRF_ERASEBKGND
	}
	gdi.NewProc("GdiFlush").Call()
	pixels := unsafe.Slice((*uint32)(actual.bits), sampleWidth*height)
	uncut := unsafe.Slice((*uint32)(full.bits), sampleWidth*tall)
	ink := 0
	empty := uncut[sampleWidth-1] & 0xffffff
	for y := 0; y < tall; y++ {
		for x := 0; x < sampleWidth; x++ {
			i := y*sampleWidth + x
			if uncut[i]&0xffffff == empty {
				continue
			}
			ink++
			if y >= height || pixels[i]&0xffffff == empty {
				t.Fatalf("native journal heading clipped at x=%d y=%d (height=%d)", x, y, height)
			}
		}
	}
	if ink < scaleMain(70) {
		t.Fatalf("native STATIC print contained too little text ink: %d pixels", ink)
	}
}
