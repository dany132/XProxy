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
		idSubscriptionsDialog, idSiteRules, 0,
		idImport, idExport, 0,
		idCheckComponents, idComponentUpdates, 0,
		idAppUpdate,
	}
	want = append(want, 0, idDiagnostics, idCheckRoute, 840, idHelp)
	if len(items) != len(want) {
		t.Fatalf("settings has %d rows, want %d", len(items), len(want))
	}
	for i, id := range want {
		if items[i].id != id || id == 0 && items[i].flags != menuSeparatorFlag {
			t.Fatalf("row %d: %+v, want command %d", i, items[i], id)
		}
		switch id {
		case idImport:
			if items[i].label != "Импорт настроек" {
				t.Fatalf("unexpected import label %q", items[i].label)
			}
		case idExport:
			if items[i].label != "Экспорт настроек" {
				t.Fatalf("unexpected export label %q", items[i].label)
			}
		}
	}
}

func TestSettingsMenuTransferAvailabilityMatchesNativeCommands(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	oldActive, oldBusy, oldLocked := active, busy, locked
	defer func() { active, busy, locked = oldActive, oldBusy, oldLocked }()
	for _, tt := range []struct {
		name                         string
		active, busy, locked         bool
		importEnabled, exportEnabled bool
	}{
		{"idle", false, false, false, true, true},
		{"connected", true, false, false, false, true},
		{"busy", false, true, false, false, false},
		{"locked", false, false, true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			active, busy, locked = nil, tt.busy, tt.locked
			if tt.active {
				active = &coreRun{}
			}
			menu, drawn := makeOwnerDrawnPopup(settingsMenuItems())
			if menu == 0 {
				t.Fatal("native settings menu was not created")
			}
			defer call("DestroyMenu", menu)
			for id, enabled := range map[int]bool{idImport: tt.importEnabled, idExport: tt.exportEnabled} {
				label, ok := drawn[id]
				if !ok || (label.flags&3 == 0) != enabled {
					t.Fatalf("incorrect availability for command %d: %+v", id, label)
				}
				row := nativeMenuItem{mask: 0x02 | 0x01}
				row.size = uint32(unsafe.Sizeof(row))
				if call("GetMenuItemInfoW", menu, uintptr(id), 0, uintptr(unsafe.Pointer(&row))) == 0 ||
					row.id != uint32(id) || (row.state&3 == 0) != enabled {
					t.Fatalf("native availability does not match command %d: %+v", id, row)
				}
			}
		})
	}
}

func TestSettingsOwnerDrawnMenuHasNativeSeparators(t *testing.T) {
	items := []menuItem{checked(idAutoStart, "Запуск", true), {flags: menuSeparatorFlag}, item(idExport, "Экспорт настроек")}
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

func TestSettingsMenuKeepsOneActionableAppUpdate(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	prevNotice, prevApp, prevComponents := pendingStartupUpdateNotice, appUpdateAvailable, componentAvailable
	defer func() {
		pendingStartupUpdateNotice, appUpdateAvailable, componentAvailable = prevNotice, prevApp, prevComponents
	}()
	for _, tc := range []struct {
		name      string
		available bool
		wantLabel string
	}{
		{name: "idle", wantLabel: "Проверить обновления XProxy…"},
		{name: "offers", available: true, wantLabel: "Обновить XProxy до 0.7.18…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pendingStartupUpdateNotice = startupUpdateNotice{}
			appUpdateAvailable, componentAvailable = nil, false
			if tc.available {
				appUpdateAvailable = &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.18"}}
				componentAvailable = true
				pendingStartupUpdateNotice.recordApp("0.7.18")
				pendingStartupUpdateNotice.recordComponents("26.12.2", "")
				pendingStartupUpdateNotice.take(false)
			}
			var apps, checks, components int
			for _, row := range settingsMenuItems() {
				switch row.id {
				case idStartupUpdatesSummary, idPrepareFilterPackage:
					t.Fatalf("obsolete Settings row: %+v", row)
				case idAppUpdate:
					apps++
					wantLabel := tc.wantLabel
					if appLocalManualRelease {
						wantLabel = "Проверить обновления"
					}
					if row.label != wantLabel || row.flags&3 != 0 {
						t.Fatalf("app update action changed: %+v", row)
					}
				case idCheckComponents:
					checks++
				case idComponentUpdates:
					components++
				}
			}
			if apps != 1 || checks != 1 || components != 1 {
				t.Fatalf("wanted one app update action and both component actions; got %d,%d,%d", apps, checks, components)
			}
		})
	}
}
