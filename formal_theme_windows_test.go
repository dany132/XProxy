//go:build windows

package main

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestTrayNativeMenuHasPlainCommands(t *testing.T) {
	for _, route := range []menuItem{{id: idStart, label: "Подключить", flags: 3}, {id: idStop, label: "Отключить"}} {
		cards := []menuItem{item(idTrayOpen, "Открыть XProxy"), route, {flags: 0x800}, item(idTrayExit, "Выход")}
		h := makeTrayPopup(cards)
		if h == 0 {
			t.Fatal("native tray menu unavailable")
		}
		func() {
			defer call("DestroyMenu", h)
			if count := call("GetMenuItemCount", h); count != 4 {
				t.Fatalf("tray commands and separator: %d", count)
			}
			for pos, want := range cards {
				var label [80]uint16
				row := nativeMenuItem{mask: 0x100 | 0x40 | 2 | 1, id: 0, text: &label[0], textLength: uint32(len(label))}
				row.size = uint32(unsafe.Sizeof(row))
				if call("GetMenuItemInfoW", h, uintptr(pos), 1, uintptr(unsafe.Pointer(&row))) == 0 {
					t.Fatalf("cannot query native menu row %d", pos)
				}
				if row.kind&0x100 != 0 || row.bitmap != 0 {
					t.Errorf("row %d is owner-drawn or has a bitmap", pos)
				}
				if want.id == 0 {
					if row.kind&0x800 == 0 {
						t.Errorf("row %d is not a separator", pos)
					}
					continue
				}
				if row.id != uint32(want.id) || syscall.UTF16ToString(label[:]) != want.label || row.state&3 != uint32(want.flags) {
					t.Errorf("wrong native command at %d: id=%d disabled=%d", pos, row.id, row.state&3)
				}
			}
		}()
	}
}

func TestFormalThemeUsesNeutralSurfaces(t *testing.T) {
	grayEnough := func(c uintptr) bool {
		r, g, b := int(c&255), int(c>>8&255), int(c>>16&255)
		return max(r, g, b)-min(r, g, b) <= 10
	}
	for _, c := range []uintptr{backgroundColor, panelColor, dashboardListColor, dashboardAltColor, siteCardColor, siteBorderColor, journalBackground, focusRowColor, outlineColor, successText} {
		if !grayEnough(c) {
			t.Errorf("decorative color is too saturated: %#06x", c)
		}
	}
	for _, id := range []uint32{idStart, idStop, idSettings, idAdd} {
		for _, state := range []uint32{0, dDisabled, dHot, dPressed, dFocus} {
			c := actionColors(id, state, id == idStop, true)
			if (id == idSettings || id == idAdd || state&dDisabled != 0) && (!grayEnough(c.fill) || !grayEnough(c.text)) {
				t.Errorf("button %d is not neutral in %#x: %+v", id, state, c)
			}
		}
	}
}
