//go:build windows

package main

import (
	"testing"
	"unsafe"
)

func TestButtonHoverHasNoWhiteFlash(t *testing.T) {
	chan0 := func(c uintptr) int { return int(c & 255) }
	for _, id := range []uint32{idStart, idStop, idSettings, idAdd} {
		connected := id == idStop
		normal := actionColors(id, 0, connected, true)
		for _, state := range []uint32{dHot, dPressed, dFocus} {
			c := actionColors(id, state, connected, true)
			if (id != idStart && chan0(c.fill) > 215) || chan0(c.fill)-chan0(normal.fill) > 16 || chan0(normal.fill)-chan0(c.fill) > 16 {
				t.Errorf("control %d jumps from %#x to %#x in state %#x", id, normal.fill, c.fill, state)
			}
		}
	}
}

func TestButtonTypographyHasSeparateWeights(t *testing.T) {
	fonts := makeMainFonts(1000)
	weight := func(handle uintptr) int32 {
		var logfont [92]byte
		n, _, _ := gdi.NewProc("GetObjectW").Call(handle, uintptr(len(logfont)), uintptr(unsafe.Pointer(&logfont[0])))
		if n != uintptr(len(logfont)) {
			t.Fatal("Win32 font unavailable")
		}
		return *(*int32)(unsafe.Pointer(&logfont[16]))
	}
	for _, h := range fonts {
		if h != 0 {
			defer gdi.NewProc("DeleteObject").Call(h)
		}
	}
	if light, bold := weight(fonts[1]), weight(fonts[5]); light != 500 || bold != 600 {
		t.Fatalf("button weights %d and %d", light, bold)
	}
}
