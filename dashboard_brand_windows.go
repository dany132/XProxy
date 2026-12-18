//go:build windows

package main

import (
	"encoding/base64"
	"syscall"
	"unsafe"
)

var dashboardBrandIcon uintptr
var dashboardConnected bool

// loadSystemUIDLL restricts the DLL and its dependencies to System32.
func loadSystemUIDLL(name string) syscall.Handle {
	h, _, _ := kernel.NewProc("LoadLibraryExW").Call(uintptr(unsafe.Pointer(utf(name))), 0, 0x800)
	return syscall.Handle(h)
}

func systemUIProc(module syscall.Handle, name string) uintptr {
	if module == 0 {
		return 0
	}
	p, _ := syscall.GetProcAddress(module, name)
	return p
}

var dashboardSetThemeAttr = systemUIProc(loadSystemUIDLL("uxtheme.dll"), "SetWindowThemeAttribute")

// Keep the app's registered icon for the shell/tray; suppress only the caption copy.
func hideDashboardCaptionIcon(h uintptr) bool {
	opt := [2]uint32{2, 2} // WTNCA_NODRAWICON, flag and mask
	if dashboardSetThemeAttr != 0 {
		if hr, _, _ := syscall.SyscallN(dashboardSetThemeAttr, h, 1, uintptr(unsafe.Pointer(&opt)), unsafe.Sizeof(opt)); int32(hr) >= 0 {
			call("SetWindowPos", h, 0, 0, 0, 0, 0, 0x37) // recalculate non-client area, no activation
			return true
		}
	}
	return false
}

func drawDashboardBrand(dc uintptr, hero windowRect) {
	if !dashboardConnected {
		return
	}
	if dashboardBrandIcon == 0 {
		dashboardBrandIcon = call("LoadImageW", moduleHandle(), 1, 1, 64, 64, 0)
	}
	if dashboardBrandIcon != 0 {
		const size = 34
		call("DrawIconEx", dc, uintptr(hero.left+int32(scaleMain(15))), uintptr(hero.top+int32(scaleMain(25))), dashboardBrandIcon, uintptr(scaleMain(size)), uintptr(scaleMain(size)), 0, 0, 3)
	}
}

const settingsMaskSize = 48

// Monochrome coverage from the generated gear asset. Tint at paint time to
// preserve the native button's disabled/pressed states on every background.
var settingsMask, _ = base64.StdEncoding.DecodeString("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")

func drawDashboardSettingsGear(dc uintptr, cx, cy int32, fg, bg uintptr) {
	const n = settingsMaskSize
	side := min(n, max(10, scaleMain(17)))
	if len(settingsMask) != n*n {
		return
	}
	var pixels [n * n]uint32
	mix := func(shift uint, a int) uint32 {
		f, b := int(fg>>shift&255), int(bg>>shift&255)
		return uint32((f*a + b*(255-a) + 127) / 255)
	}
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			sum, count := 0, 0
			for yy := y * n / side; yy < (y+1)*n/side; yy++ {
				for xx := x * n / side; xx < (x+1)*n/side; xx++ {
					sum += min(255, max(0, (int(settingsMask[yy*n+xx])-36)*255/192))
					count++
				}
			}
			a := sum / count
			pixels[y*side+x] = mix(0, a)<<16 | mix(8, a)<<8 | mix(16, a)
		}
	}
	// BITMAPINFOHEADER: top-down 32-bit BGR at the actual scaled button size.
	info := [10]uint32{40, uint32(side), uint32(-int32(side)), 32<<16 | 1}
	gdi.NewProc("StretchDIBits").Call(dc, uintptr(cx-int32(side/2)), uintptr(cy-int32(side/2)), uintptr(side), uintptr(side), 0, 0, uintptr(side), uintptr(side), uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&info[0])), 0, 0x00cc0020)
}
