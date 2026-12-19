//go:build windows

package main

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"
)

func TestJournalErasePaintsEntireClientAfterLifecycleChanges(t *testing.T) {
	for _, scale := range []int{1000, 1500, 2000} {
		t.Run(fmt.Sprint(scale), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			old := journalTable
			h, cleanup := nativeJournalFixture(t, scale)
			defer func() { cleanup(); journalTable = old }()
			resize := func(pos uintptr, width, height int) {
				saved := captureJournalResize(h)
				call("SetWindowPos", h, 0, pos, 0, uintptr(scaleMain(width)), uintptr(scaleMain(height)), 0x14)
				resizeJournalInset()
				restoreJournalResize(saved)
			}
			resize(0, 570, 190)
			check := func(stage string, wantText bool) {
				t.Helper()
				var r windowRect
				call("GetClientRect", h, uintptr(unsafe.Pointer(&r)))
				s := makeTestSurface(t, int(r.right), int(r.bottom))
				defer s.close()
				pixel := func(x, y int32) uintptr {
					got, _, _ := gdi.NewProc("GetPixel").Call(s.dc, uintptr(x), uintptr(y))
					return got
				}
				points := []point{{0, 0}, {0, r.bottom / 2}, {r.right / 2, r.bottom / 2}, {r.right - 1, r.bottom - 1}}
				for _, message := range []uintptr{0x14, 0x318} { // WM_ERASEBKGND, WM_PRINTCLIENT
					outlineFill(s.dc, r, 0xffffff)
					send(h, message, s.dc, 4)
					for _, at := range points {
						if got := pixel(at.X, at.Y); got != journalBackground {
							t.Errorf("%s: message %#x left pixel %+v at %#x, want %#x", stage, message, at, got, journalBackground)
						}
					}
				}
				gdi.NewProc("GdiFlush").Call()
				bits := unsafe.Slice((*uint32)(s.bits), s.width*s.height)
				base := bits[0] & 0x00ffffff
				rowInk := false
				for y := 0; y < scaleMain(42) && !rowInk; y++ {
					for x := 2; x < min(s.width-2, scaleMain(290)); x++ {
						if bits[y*s.width+x]&0x00ffffff != base {
							rowInk = true
							break
						}
					}
				}
				if rowInk != wantText {
					t.Errorf("%s: visible native text = %v, want %v", stage, rowInk, wantText)
				}
			}
			check("empty on opening", true)
			if textOf(h) != "Пока нет событий" || len(journalTable.entries) != 0 {
				t.Fatal("empty viewport should show only a hint, not a recorded row")
			}
			journalLine("Готово к настройке.", false)
			check("one live row plus empty area", true)
			show := textOf(h)
			send(h, 0xb1, 0, 7) // EM_SETSEL; repaint must preserve selection.
			call("ShowWindow", h, 0)
			call("ShowWindow", h, 5) // Parent stays hidden; emulate child redisplay.
			repaintJournalAfterShow(h)
			check("reopened", true)
			var start, end uint32
			send(h, 0xb0, uintptr(unsafe.Pointer(&start)), uintptr(unsafe.Pointer(&end)))
			if textOf(h) != show || start != 0 || end != 7 {
				t.Fatal("background reset changed the native journal or its selection")
			}
			resize(1, 680, 208)
			for _, m := range []uintptr{0x15, 0x31a} { // WM_SYSCOLORCHANGE, WM_THEMECHANGED
				send(h, 0x443, 0, 0xffffff) // Emulate displacement of the native drawing color.
				send(h, m, 0, 0)
				check(fmt.Sprintf("after native theme message %#x", m), true)
			}
			setJournalErrorsOnly(true)
			check("zero visible rows after filter", true)
			if textOf(h) != "Пока нет ошибок" || len(journalTable.entries) != 1 {
				t.Fatal("empty error filter should show only a hint and keep original history")
			}
			setJournalErrorsOnly(false)
			check("restored history", true)
		})
	}
}

func TestJournalEraseHonorsDirtyClip(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	old := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = old }()
	s := makeTestSurface(t, 80, 60)
	defer s.close()
	outlineFill(s.dc, windowRect{right: 80, bottom: 60}, 0xffffff)
	gdi.NewProc("IntersectClipRect").Call(s.dc, 19, 21, 28, 27)
	send(h, 0x14, s.dc, 0)
	gdi.NewProc("SelectClipRgn").Call(s.dc, 0)
	for _, tc := range []struct {
		x, y, color uintptr
	}{{19, 21, journalBackground}, {27, 26, journalBackground}, {18, 21, 0xffffff}, {28, 27, 0xffffff}, {0, 0, 0xffffff}} {
		if got, _, _ := gdi.NewProc("GetPixel").Call(s.dc, tc.x, tc.y); got != tc.color {
			t.Errorf("dirty region pixel (%d,%d) = %#x, want %#x", tc.x, tc.y, got, tc.color)
		}
	}
}
