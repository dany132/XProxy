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

func TestSettingsMenuGroupOrderAndExportLabel(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	previousTray := trayReady
	trayReady = true
	defer func() { trayReady = previousTray }()
	items := settingsMenuItems()
	want := []int{
		idAutoStart, idStartupTray, idAutoConnect, 0,
		idSubscriptionsDialog, idDNSSettings, idSiteRules, 0,
		idImport, idExport, idExportFull, 0,
		idCheckComponents, idComponentUpdates, idPrepareFilterPackage, 0,
		idAppUpdate, 0, idDiagnostics, idCheckRoute, idHelp,
	}
	if len(items) != len(want) {
		t.Fatalf("settings has %d rows, want %d", len(items), len(want))
	}
	for i, id := range want {
		if items[i].id != id || id == 0 && items[i].flags != menuSeparatorFlag {
			t.Fatalf("row %d: %+v, want command %d", i, items[i], id)
		}
		if id == idExport && items[i].label != "Экспорт…" {
			t.Fatalf("unexpected export label %q", items[i].label)
		}
	}
}

func TestSettingsOwnerDrawnMenuHasNativeSeparators(t *testing.T) {
	items := []menuItem{checked(idAutoStart, "Запуск", true), {flags: menuSeparatorFlag}, item(idExport, "Экспорт…")}
	h, drawn := makeOwnerDrawnPopup(items)
	if h == 0 {
		t.Fatal("settings popup was not created")
	}
	defer call("DestroyMenu", h)
	if count := call("GetMenuItemCount", h); count != 3 || len(drawn) != 2 {
		t.Fatalf("rows: %d, drawn commands: %d", count, len(drawn))
	}
	for pos, want := range items {
		row := nativeMenuItem{mask: 0x100 | 0x02 | 0x01}
		row.size = uint32(unsafe.Sizeof(row))
		if call("GetMenuItemInfoW", h, uintptr(pos), 1, uintptr(unsafe.Pointer(&row))) == 0 {
			t.Fatalf("cannot query native menu row %d", pos)
		}
		if want.id == 0 {
			if row.kind&menuSeparatorFlag == 0 {
				t.Fatal("settings group boundary is not a native separator")
			}
			continue
		}
		if row.kind&0x100 == 0 || row.id != uint32(want.id) || row.state&8 != uint32(want.flags&8) {
			t.Fatalf("wrong command at row %d: %+v", pos, row)
		}
	}
}

func TestSettingsMenuStartupUpdateSummaryIsCompactAndSeparate(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	prevNotice, prevApp, prevComponents := pendingStartupUpdateNotice, appUpdateAvailable, componentAvailable
	defer func() {
		pendingStartupUpdateNotice, appUpdateAvailable, componentAvailable = prevNotice, prevApp, prevComponents
	}()
	pendingStartupUpdateNotice = startupUpdateNotice{}
	appUpdateAvailable = &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.13"}}
	componentAvailable = true
	for _, row := range settingsMenuItems() {
		if row.id == idStartupUpdatesSummary {
			t.Fatal("joined indicator shown before startup result settlement")
		}
	}
	pendingStartupUpdateNotice.recordApp("0.7.13")
	pendingStartupUpdateNotice.recordComponents("26.12.2", "")
	pendingStartupUpdateNotice.take(false)
	items := settingsMenuItems()
	if len(items) < 3 || items[0].id != idAutoStart || items[1].id != idStartupTray || items[2].id != idAutoConnect {
		t.Fatal("the informational row reordered the startup controls")
	}
	var summary, app, components int
	for _, row := range items {
		switch row.id {
		case idStartupUpdatesSummary:
			summary++
			if row.label != "Доступны обновления" || row.flags != 3 {
				t.Fatalf("summary must be noninteractive: %+v", row)
			}
		case idAppUpdate:
			app++
		case idComponentUpdates:
			components++
		}
	}
	if summary != 1 || app != 1 || components != 1 {
		t.Fatalf("wanted one summary and separate actions, got %d,%d,%d", summary, app, components)
	}
}
