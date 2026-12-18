//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	StartInTray bool
	AutoConnect bool
}

var prefs = preferences{StartInTray: true, AutoConnect: true}

const idAutoConnect = 225
const idDNSSettings = 226

var startupOn, startupStatusKnown bool
var startupStatusResults = make(chan bool, 1)

const wmStartupState = 0x8005

func queryStartupStatus() {
	if on, err := startupEnabled(); err == nil {
		startupStatusResults <- on
		call("PostMessageW", win, wmStartupState, 0, 0)
	}
}

const startupTaskPrelude = `
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$taskName = 'XProxy Logon ' + $identity.User.Value
$exe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'XProxy\startup\XProxy.exe'
$task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
if ($task -and ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or $task.Actions[0].Arguments -cne '--startup')) {
    throw 'The existing scheduled task does not belong to XProxy.'
}
`

func preferencesPath() string { return filepath.Join(localDir(), "preferences.json") }

func readPreferences() error {
	b, err := os.ReadFile(preferencesPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	next := prefs
	if err := json.Unmarshal(b, &next); err != nil {
		return err
	}
	prefs = next
	return nil
}

func startupEnabled() (bool, error) {
	b, err := ps(startupTaskPrelude + `
if($task -and $task.State -ne 'Disabled'){ 'on' } else { 'off' }
`)
	if err != nil {
		return false, fmt.Errorf("Не удалось прочитать автозапуск XProxy: %w", err)
	}
	return strings.TrimSpace(string(b)) == "on", nil
}

func copyStartupExecutable() error {
	target := filepath.Join(protectedDir(), "startup", "XProxy.exe")
	if strings.EqualFold(ownExe, target) {
		return nil
	}
	source := ownExe
	// A portable build must not overwrite the scheduled startup copy with
	// itself once an installed signed build exists.
	if base, err := appUpdateBasePath(); err == nil {
		installed := filepath.Join(base, appUpdateInstalledName)
		if _, err := os.Lstat(installed); err == nil {
			if err := appUpdateProtectedDir(base, false); err != nil {
				return err
			}
			if err := appUpdatePathCheck(installed, false); err != nil {
				return err
			}
			source = installed
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	b, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return atomicWrite(target, b)
}
func refreshStartupCopy() error {
	target := filepath.Join(protectedDir(), "startup", "XProxy.exe")
	if strings.EqualFold(ownExe, target) {
		return nil
	}
	if _, err := os.Stat(target); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	on, err := startupEnabled()
	if err != nil || !on {
		return err
	}
	return copyStartupExecutable()
}

func setStartup(enable bool) error {
	if !enable {
		_, err := ps(startupTaskPrelude + `
if($task){ Unregister-ScheduledTask -TaskPath '\' -TaskName $taskName -Confirm:$false }
`)
		return err
	}
	if err := copyStartupExecutable(); err != nil {
		return err
	}
	_, err := ps(startupTaskPrelude + `
$action = New-ScheduledTaskAction -Execute $exe -Argument '--startup'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskPath '\' -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Starts XProxy at Windows sign-in.' -Force | Out-Null
`)
	return err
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

func openMenuAligned(x, y int32, align uintptr, items []menuItem) int {
	menu := call("CreatePopupMenu")
	if menu == 0 {
		return 0
	}
	defer call("DestroyMenu", menu)
	info := menuInfo{mask: 2, brush: panelBrush}
	info.size = uint32(unsafe.Sizeof(info))
	call("SetMenuInfo", menu, uintptr(unsafe.Pointer(&info)))
	drawnMenuItems = make(map[int]menuItem, len(items))
	defer func() {
		drawnMenuItems = nil
	}()
	for _, v := range items {
		if v.id != 0 {
			row := nativeMenuItem{mask: 0x100 | 0x40 | 0x02 | 0x01, kind: 0x100, state: uint32(v.flags), id: uint32(v.id), text: utf(v.label)}
			row.size = uint32(unsafe.Sizeof(row))
			drawnMenuItems[v.id] = v
			call("InsertMenuItemW", menu, 0xffffffff, 1, uintptr(unsafe.Pointer(&row)))
		}
	}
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

func settingsMenu() {
	auto := checked(idAutoStart, "Запускать при входе в Windows", startupOn)
	if locked || busy {
		auto.flags |= 3
	}
	minimized := checked(idStartupTray, "При автозапуске сворачивать в трей", prefs.StartInTray)
	importer := item(idImport, "Импорт настроек…")
	if active != nil || hasJournal() || locked || busy {
		importer.flags |= 3
	}
	exporter := item(idExport, "Экспорт без шифрования…")
	if locked || busy {
		exporter.flags |= 3
	}
	var bounds windowRect
	call("GetWindowRect", controls[idSettings], uintptr(unsafe.Pointer(&bounds)))
	dns := checked(idDNSSettings, "DNS через прокси…", state.DNS.Enabled)
	if locked || busy {
		dns.flags |= 3
	}
	items := []menuItem{auto, minimized, checked(idAutoConnect, "Подключаться при автозапуске", prefs.AutoConnect), dns, importer, exporter, item(idCheckComponents, "Проверить компоненты"), item(idComponentUpdates, componentUpdateMenuLabel()), appUpdateMenuItem(), item(idDiagnostics, "Диагностика…"), item(idHelp, "Справка")}
	if _, _, ok := selectedCoreUpdate(); ok {
		items = append(items, item(idRevertComponentCore, "Вернуть встроенный Xray…"))
	}
	sites := checked(idSiteRules, "Правила сайтов (GeoSite)…", state.Sites.Enabled)
	if locked || busy {
		sites.flags |= 3
	}
	pkg := item(idPrepareFilterPackage, "Подготовить пакет ProxiFyre…")
	if locked || busy {
		pkg.flags |= 3
	}
	items = append(items, sites, pkg)
	if !trayReady {
		items = append(items, item(idTrayExit, "Выход"))
	}
	switch id := openMenuAligned(bounds.right, bounds.bottom+6, 0x08, items); id {
	case idAutoStart:
		task(func() taskResult {
			startup, err := startupEnabled()
			if err != nil {
				return taskResult{err: err}
			}
			if err := setStartup(!startup); err != nil {
				return taskResult{err: fmt.Errorf("Не удалось изменить автозапуск: %w", err)}
			}
			msg := "Автозапуск выключен"
			if !startup {
				msg = "XProxy будет запускаться при входе в Windows"
			}
			next := !startup
			return taskResult{msg: msg, startup: &next}
		})
	case idStartupTray, idAutoConnect:
		next := prefs
		if id == idStartupTray {
			next.StartInTray = !prefs.StartInTray
		} else {
			next.AutoConnect = !prefs.AutoConnect
		}
		if err := atomicWrite(preferencesPath(), jsonBytes(next)); err != nil {
			message(err.Error(), 0x10)
			return
		}
		prefs = next
		log("Режим запуска сохранён")
	case idDNSSettings:
		openEditor(true)
	case idSiteRules:
		openSiteRules()
	case idImport, idExport, idHelp:
		handle(id)
	case idCheckComponents:
		checkComponentsInJournal()
	case idComponentUpdates:
		startComponentUpdateCheck(true)
	case idAppUpdate:
		startAppUpdateCheck(true)
	case idPrepareFilterPackage:
		prepareProxiFyrePackage()
	case idRevertComponentCore:
		undoComponentUpdate()
	case idDiagnostics:
		openDiagnostics()
	case idTrayExit:
		exitApp()
	}
}
