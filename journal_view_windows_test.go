//go:build windows

package main

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"
)

func nativeJournalFixture(t *testing.T, scale int) (uintptr, func()) {
	t.Helper()
	oldWin, oldFont, oldScale, oldRich, oldControls := win, font, mainUIScale, hasRichJournal, controls
	oldMetric := journalLineMetric
	win = call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("STATIC"))), 0, 0x80000000,
		0, 0, 1900, 1300, 0, 0, moduleHandle(), 0)
	if win == 0 {
		t.Fatal("cannot create hidden native journal host")
	}
	mainUIScale = scale
	font = uiFont(uintptr(scale*15/1000), 400)
	controls = map[int]uintptr{}
	createJournal()
	h := controls[idLog]
	if !hasRichJournal {
		t.Fatal("native rich edit unavailable")
	}
	return h, func() {
		call("DestroyWindow", win)
		gdi.NewProc("DeleteObject").Call(font)
		win, font, mainUIScale, hasRichJournal, controls = oldWin, oldFont, oldScale, oldRich, oldControls
		journalLineMetric = oldMetric
	}
}

func journalLinePosTest(h, line uintptr) (pos point) {
	index := send(h, 0xbb, line, 0) // EM_LINEINDEX
	if index == ^uintptr(0) {
		return point{-999999, -999999}
	}
	send(h, 0xd6, uintptr(unsafe.Pointer(&pos)), index) // EM_POSFROMCHAR
	return pos
}

func TestJournalViewportNative(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, scale := range []int{775, 1000, 1250, 1500, 2000} {
		t.Run(fmt.Sprint(scale), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			h, cleanup := nativeJournalFixture(t, scale)
			defer cleanup()
			for i := 0; i < 35; i++ {
				journalLine(fmt.Sprintf("TCP sample %02d: 55 мс", i), i%3 == 0)
			}
			for _, height := range []int{222, 211, 170, 143, 111} {
				saved := captureJournalResize(h)
				call("SetWindowPos", h, 0, 0, 0, uintptr(scaleMain(587)), uintptr(scaleMain(height)), 0x14) // SWP_NOZORDER|SWP_NOACTIVATE
				resizeJournalInset()
				restoreJournalResize(saved)
				journalLine("latest complete row", false)
				first := send(h, 0xce, 0, 0)
				count := send(h, 0xba, 0, 0)
				var fmtRect windowRect
				send(h, 0xb2, 0, uintptr(unsafe.Pointer(&fmtRect)))
				step := journalLinePosTest(h, first+1).Y - journalLinePosTest(h, first).Y
				start, last := journalLinePosTest(h, first), journalLinePosTest(h, count-1)
				if !journalAtBottom(h) || step <= 0 || start.Y != fmtRect.top || last.Y+step != fmtRect.bottom {
					t.Fatalf("height %d: partial journal row: format=%+v first=%+v last=%+v line height=%d", height, fmtRect, start, last, step)
				}
				if start.X != int32(scaleMain(journalTextX)-scaleMain(journalViewportX)) {
					t.Fatalf("journal column lost its shared text inset: %+v", start)
				}
			}
		})
	}
}
