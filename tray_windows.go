//go:build windows

package main

import (
	"strings"
	"time"
	"unsafe"
)

const (
	wmTray          = 0x8003
	wmRestoreXProxy = 0x8004
	mainWindowClass = "XProxyPreviewNative"
)

type notifyIcon struct {
	size                uint32
	window              uintptr
	id, flags, callback uint32
	icon                uintptr
	tip                 [128]uint16
	state, stateMask    uint32
	info                [256]uint16
	version             uint32
	infoTitle           [64]uint16
	infoFlags           uint32
	guid                [16]byte
	balloonIcon         uintptr
}

var trayReady bool
var taskbarCreated uintptr
var trayStartupDeadline time.Time

func trayCommand(operation uintptr) bool {
	n := notifyIcon{window: win, id: 1, flags: 1 | 2 | 4, callback: wmTray, icon: appIcon}
	n.size = uint32(unsafe.Sizeof(n))
	copy(n.tip[:], []uint16{'X', 'P', 'r', 'o', 'x', 'y'})
	r, _, _ := shell.NewProc("Shell_NotifyIconW").Call(operation, uintptr(unsafe.Pointer(&n)))
	return r != 0
}

func retryTray() {
	if !trayReady {
		trayReady = trayCommand(0)
	}
	if !trayStartupDeadline.IsZero() && (trayReady || time.Now().After(trayStartupDeadline)) {
		trayStartupDeadline = time.Time{}
		if !trayReady {
			showMainWindow()
		}
	}
}

func showMainWindow() {
	trayStartupDeadline = time.Time{}
	showRememberedMainWindow(win)
	call("SetForegroundWindow", win)
}

func trayMenu() {
	var pt point
	call("GetCursorPos", uintptr(unsafe.Pointer(&pt)))
	trayMenuAt(pt)
}

func trayMenuAt(pt point) {
	route := item(idStart, "Подключить")
	if active != nil || hasJournal() {
		route = item(idStop, "Отключить")
	}
	if settingsCheckpointBlocked || busy && !(route.id == idStop && siteApplyCancel != nil && !siteApplyStopRequested) ||
		route.id == idStart && (locked || !state.hasRoutes() || globalServer(state) == "") {
		route.flags = 3
	}
	items := []menuItem{item(idTrayOpen, "Открыть XProxy"), route, checked(810, "Поверх других окон", dashboardPinned)}
	var targets []string
	if canQuickSwitch() {
		for _, p := range state.Profiles {
			if len(targets) >= 10 {
				break
			}
			if p.SubscriptionStale || p.ID == globalServer(state) {
				continue
			}
			if len(targets) == 0 {
				items = append(items, menuItem{flags: 0x800})
			}
			items = append(items, item(900+len(targets), "Выбрать · "+strings.ReplaceAll(p.Name, "&", "&&")))
			targets = append(targets, p.ID)
		}
	}
	items = append(items, menuItem{flags: 0x800}, item(idTrayExit, "Выход"))
	id := openNativeTrayMenu(pt, items)
	if !appLegacyCleanupExitRequested && id >= 900 && id-900 < len(targets) {
		quickSwitch(targets[id-900])
		return
	}
	if appLegacyCleanupExitRequested {
		return
	}
	switch id {
	case 810:
		togglePinned()
	case idTrayOpen:
		showMainWindow()
	case idTrayExit:
		showMainWindow()
		exitApp()
	case idStart, idStop:
		showMainWindow()
		handle(id)
	}
}

// A plain, native Windows menu honors the user's theme and keyboard navigation.
// Its labels are ordinary menu strings, without custom drawing or badges.
func makeTrayPopup(items []menuItem) uintptr {
	h := call("CreatePopupMenu")
	if h == 0 {
		return 0
	}
	for _, v := range items {
		var ok uintptr
		if v.id == 0 {
			ok = call("AppendMenuW", h, 0x800, 0, 0) // MF_SEPARATOR
		} else {
			ok = call("AppendMenuW", h, v.flags, uintptr(v.id), uintptr(unsafe.Pointer(utf(v.label))))
		}
		if ok == 0 {
			call("DestroyMenu", h)
			return 0
		}
	}
	call("SetMenuDefaultItem", h, idTrayOpen, 0) // by command ID
	return h
}

func openNativeTrayMenu(pt point, items []menuItem) int {
	h := makeTrayPopup(items)
	if h == 0 {
		return 0
	}
	defer call("DestroyMenu", h)
	call("SetForegroundWindow", win)
	const align = 0x08 | 0x20 | 0x4000 // RIGHTALIGN | BOTTOMALIGN | WORKAREA
	id := call("TrackPopupMenu", h, 0x0102|align, uintptr(pt.X), uintptr(pt.Y), 0, win, 0)
	call("PostMessageW", win, 0, 0, 0)
	return int(id)
}

func prepareTray() {
	taskbarCreated = call("RegisterWindowMessageW", uintptr(unsafe.Pointer(utf("TaskbarCreated"))))
	// Explorer normally runs at lower integrity than XProxy.
	filter := user.NewProc("ChangeWindowMessageFilterEx")
	if filter.Find() == nil {
		filter.Call(win, wmTray, 1, 0)
		if taskbarCreated != 0 {
			filter.Call(win, taskbarCreated, 1, 0)
		}
	}
	retryTray()
}
