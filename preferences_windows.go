//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"
)

const (
	idSettings    = 218
	idAutoStart   = 219
	idStartupTray = 220
	idTrayOpen    = 221
	idTrayExit    = 222
)

type preferences struct {
	Children      bool   `json:",omitempty"`
	BackupID      string `json:",omitempty"`
	HiddenMetrics int    `json:",omitempty"`
	StartInTray   bool
	AutoConnect   bool
	CheckRoute    bool
}

var prefs = preferences{StartInTray: true, AutoConnect: true}

const idAutoConnect = 225
const idDNSSettings = 226
const idCheckRoute = 363

var startupOn, startupPreviousTarget, startupStatusKnown bool
var startupStatusResults = make(chan startupDisplayState, 1)

const wmStartupState = 0x8005
const wmUpdateStartupCopy = 0x8006

var pendingUpdateStartupCopy updateStartupCopyTask

func queryStartupStatus() {
	if state, err := readStartupDisplayState(); err == nil {
		startupStatusResults <- state
		call("PostMessageW", win, wmStartupState, 0, 0)
	}
}

// Scheduler inspection and copy recovery run off the UI thread. The updated
// app announces that it is ready before starting this optional work.
func beginStartupCopyRefresh(h uintptr) {
	pendingUpdateStartupCopy.start(
		func() startupCopyResult { return refreshConfirmedStartupCopy(startupEnabled, refreshStartupExecutable) },
		func() { call("PostMessageW", h, wmUpdateStartupCopy, 0, 0) },
	)
}

// Called by the posted result and also by the main timer if the post failed.
func finishUpdateStartupCopy() bool {
	r, ok := pendingUpdateStartupCopy.take()
	if !ok {
		return false
	}
	if r.known {
		startupOn, startupStatusKnown = r.enabled, true
		startupPreviousTarget = r.enabled && (errors.Is(r.err, errStartupPreviousTarget) || (appLocalManualRelease && r.err != nil))
	}
	if r.err != nil {
		if errors.Is(r.err, errStartupTaskUnconfirmed) {
			log(r.err.Error())
		} else {
			log("Не удалось проверить автозапуск или обновить его копию: " + r.err.Error())
		}
	}
	if exitRequested {
		exitApp()
	}
	return true
}

func preferencesPath() string { return filepath.Join(localDir(), "preferences.json") }

func readPreferences() error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	raw, err := checkedLocalSettingsRead(false)
	if err != nil {
		return err
	}
	next, err := decodeLocalPrefs(raw, prefs)
	if err != nil {
		return err
	}
	prefs = next
	return nil
}

func savePreferences(next preferences) error {
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return saveLocalSettings(false, b)
}

type menuItem struct {
	id    int
	label string
	flags uintptr
}
type menuInfo struct {
	size, mask, style, maxHeight uint32
	brush                        uintptr
	helpID                       uint32
	data                         uintptr
}
type nativeMenuItem struct {
	size, mask, kind, state, id                   uint32
	subMenu, checkedBitmap, uncheckedBitmap, data uintptr
	text                                          *uint16
	textLength                                    uint32
	bitmap                                        uintptr
}
type measureItem struct {
	controlType, controlID, itemID, width, height uint32
	data                                          uintptr
}

var drawnMenuItems map[int]menuItem

func item(id int, label string) menuItem { return menuItem{id: id, label: label} }
func checked(id int, label string, on bool) menuItem {
	v := item(id, label)
	if on {
		v.flags = 8
	}
	return v
}

func openMenu(x, y int32, items []menuItem) int {
	return openMenuAligned(x, y, 0, items)
}

const menuSeparatorFlag = 0x800

func makeOwnerDrawnPopup(items []menuItem) (uintptr, map[int]menuItem) {
	menu := call("CreatePopupMenu")
	if menu == 0 {
		return 0, nil
	}
	info := menuInfo{mask: 2, brush: panelBrush}
	info.size = uint32(unsafe.Sizeof(info))
	call("SetMenuInfo", menu, uintptr(unsafe.Pointer(&info)))
	drawn := make(map[int]menuItem, len(items))
	for _, v := range items {
		var ok uintptr
		switch {
		case v.id != 0:
			row := nativeMenuItem{mask: 0x100 | 0x40 | 0x02 | 0x01, kind: 0x100, state: uint32(v.flags), id: uint32(v.id), text: utf(v.label)}
			row.size = uint32(unsafe.Sizeof(row))
			drawn[v.id] = v
			ok = call("InsertMenuItemW", menu, 0xffffffff, 1, uintptr(unsafe.Pointer(&row)))
		case v.flags == menuSeparatorFlag:
			ok = call("AppendMenuW", menu, menuSeparatorFlag, 0, 0)
		default:
			continue
		}
		if ok == 0 {
			call("DestroyMenu", menu)
			return 0, nil
		}
	}
	return menu, drawn
}

func openMenuAligned(x, y int32, align uintptr, items []menuItem) int {
	menu, drawn := makeOwnerDrawnPopup(items)
	if menu == 0 {
		return 0
	}
	defer call("DestroyMenu", menu)
	previous := drawnMenuItems
	drawnMenuItems = drawn
	defer func() { drawnMenuItems = previous }()
	call("SetForegroundWindow", win)
	id := call("TrackPopupMenu", menu, 0x0102|align, uintptr(x), uintptr(y), 0, win, 0)
	call("PostMessageW", win, 0, 0, 0)
	return int(id)
}

func drawMenuItem(d *drawItem) {
	// Windows puts the command ID in itemID for owner-drawn menu rows.
	v, ok := drawnMenuItems[int(d.item)]
	fill, color := uintptr(panelColor), uintptr(textColorLight)
	if d.state&1 != 0 {
		fill = activeRowColor
	}
	if d.state&0x06 != 0 {
		color = mutedText
	}
	outlineFill(d.dc, d.rect, fill)
	if !ok {
		return
	}
	gdi.NewProc("SetTextColor").Call(d.dc, color)
	gdi.NewProc("SetBkMode").Call(d.dc, 1)
	old, _, _ := gdi.NewProc("SelectObject").Call(d.dc, font)
	defer gdi.NewProc("SelectObject").Call(d.dc, old)
	r := d.rect
	r.left += 29
	r.right -= 10
	call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(v.label))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8a4)
	if v.flags&8 != 0 {
		r.left, r.right = d.rect.left+8, d.rect.left+27
		gdi.NewProc("SetTextColor").Call(d.dc, secondaryText)
		call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf("✓"))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x824)
	}
}

func startupSettingsMenuItem(enabled, previousTarget bool) menuItem {
	if enabled && previousTarget {
		return item(idAutoStart, "Отключить старый автозапуск XProxy")
	}
	label := "Запускать при входе в Windows"
	if appLocalManualRelease {
		label = "Автозапуск (администратор)"
	}
	return checked(idAutoStart, label, enabled)
}

func settingsMenuItems() []menuItem {
	if settingsCheckpointBlocked {
		exporter := item(idExport, "Экспорт настроек")
		if busy {
			exporter.flags |= 3
		}
		return []menuItem{exporter, item(idHelp, "Справка"), item(idTrayExit, "Выход")}
	}
	unavailable := locked || busy
	startupCopyPending := pendingUpdateStartupCopy.pending()
	auto := startupSettingsMenuItem(startupOn, startupPreviousTarget)
	if appLocalManualRelease && !startupStatusKnown {
		auto = item(idAutoStart, "Уточнить состояние автозапуска")
	}
	if unavailable || startupCopyPending {
		auto.flags |= 3
	}
	minimized := checked(idStartupTray, "При автозапуске сворачивать в трей", prefs.StartInTray)
	connect := checked(idAutoConnect, "Подключаться при автозапуске", prefs.AutoConnect)
	importer := item(idImport, "Импорт настроек")
	if active != nil || hasJournal() || unavailable {
		importer.flags |= 3
	}
	exporter := item(idExport, "Экспорт настроек")
	route := checked(idCheckRoute, "Проверять маршрут в фоне", prefs.CheckRoute)
	subscriptions := item(idSubscriptionsDialog, "Подписки")
	sites := checked(idSiteRules, "Правила сайтов (GeoSite)", state.Sites.Enabled)
	if unavailable {
		for _, row := range []*menuItem{&minimized, &connect, &exporter, &route, &subscriptions, &sites} {
			row.flags |= 3
		}
	}
	sep := menuItem{flags: menuSeparatorFlag}
	items := []menuItem{
		auto, minimized, connect, sep,
		subscriptions, sites, sep,
		importer, exporter, sep,
		item(idCheckComponents, "Проверить компоненты"), item(idComponentUpdates, componentUpdateMenuLabel()),
	}

	update := manualAppUpdateMenuItem()
	if !appLocalManualRelease {
		update = appUpdateMenuItem()
	}
	if startupCopyPending {
		update.flags |= 3
	}
	items = append(items, sep, update)
	items = append(items, sep, item(idDiagnostics, "Диагностика"), route, item(840, "Сеанс, маршруты и столбцы…"), item(idHelp, "Справка"))
	if !trayReady {
		items = append(items, sep, item(idTrayExit, "Выход"))
	}
	return items
}

// Keep the intent of the visible menu item. If the task state was not
// known, or has changed after the menu was displayed, query/update the
// display only. In particular, a stale click to disable an enabled task
// may never become an affirmative enable action.
func applyStartupMenuSelection(shown startupDisplayState, known bool, read func() (startupDisplayState, error), change func(bool) error) (startupDisplayState, bool, error) {
	current, err := read()
	if err != nil {
		return current, false, err
	}
	if !known || current != shown {
		return current, false, nil
	}
	enable := !shown.enabled
	if err = change(enable); err != nil {
		return current, false, err
	}
	return startupDisplayState{enabled: enable}, true, nil
}

func settingsMenu() {
	shown := startupDisplayState{enabled: startupOn, previousTarget: startupPreviousTarget}
	known := startupStatusKnown
	var bounds windowRect
	call("GetWindowRect", controls[idSettings], uintptr(unsafe.Pointer(&bounds)))
	items := settingsMenuItems()
	id := openMenuAligned(bounds.right, bounds.bottom+6, 0x08, items)
	if appLegacyCleanupExitRequested {
		return
	}
	switch id {
	case idAutoStart:
		if pendingUpdateStartupCopy.pending() {
			return
		}
		task(func() taskResult {
			next, changed, err := applyStartupMenuSelection(shown, known, readStartupDisplayState, setStartupFromMenu)
			if err != nil {
				return taskResult{err: fmt.Errorf("Не удалось изменить автозапуск: %w", err)}
			}
			msg := "Состояние автозапуска уточнено. Повторите выбор."
			if changed {
				msg = "Автозапуск выключен"
				if next.enabled {
					msg = "XProxy будет запускаться при входе в Windows"
				}
			}
			return taskResult{msg: msg, startup: &next}
		})
	case idStartupTray, idAutoConnect:
		if locked || busy {
			return
		}
		next := prefs
		if id == idStartupTray {
			next.StartInTray = !prefs.StartInTray
		} else {
			next.AutoConnect = !prefs.AutoConnect
		}
		if err := savePreferences(next); err != nil {
			message(err.Error(), 0x10)
			return
		}
		prefs = next
		log("Режим запуска сохранён")
	case idCheckRoute:
		toggleRouteProbe()
	case idSubscriptionsDialog:
		openSubscriptions()
	case idSiteRules:
		openSiteRules()
	case idImport, idExport, idHelp:
		handle(id)
	case idCheckComponents:
		checkComponentsInJournal()
	case idComponentUpdates:
		openComponentUpdateOverview()
	case idAppUpdate:
		handleAppUpdateMenu()
	case 840:
		showSessionMenu(bounds.right, bounds.bottom)
	case idDiagnostics:
		openDiagnostics()
	case idTrayExit:
		exitApp()
	}
}
