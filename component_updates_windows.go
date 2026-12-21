//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	idComponentUpdates      = 260
	idRevertComponentCore   = 261
	wmComponentUpdate       = 0x8058
	idStartupUpdatesSummary = 264
)

type componentCheckResult struct {
	xray, filter componentUpdate
	local        componentLocalOverview
	startup      bool
}
type componentLocalOverview struct {
	installed, running, filter, geosite, geoip string
}

var componentChecks = make(chan componentCheckResult, 1)

// These flags and summary are owned by the UI thread.
var componentCheckPending bool
var componentAvailable bool
var componentAlertKey string

const startupUpdateNoticeLimit = 30 * time.Second

var pendingStartupUpdateNotice startupUpdateNotice
var startupUpdateChecksStarted bool
var startupUpdateNoticeTimer *time.Timer

func startStartupUpdateChecks() {
	if startupUpdateChecksStarted {
		return
	}
	startupUpdateChecksStarted = true
	w := win
	// The requests already have their own time limits. This also covers
	// a delayed result delivery or local component inventory read.
	startupUpdateNoticeTimer = time.AfterFunc(startupUpdateNoticeLimit, func() {
		call("PostMessageW", w, wmAppUpdate, appUpdateMessageStartupNoticeTimeout, 0)
	})
	startComponentUpdateCheck(false)
	startAppUpdateCheck(false)
}

func finishStartupUpdateNotice(expired bool) {
	if !startupUpdateChecksStarted {
		return
	}
	versions, ready := pendingStartupUpdateNotice.take(expired)
	if !ready {
		return
	}
	if startupUpdateNoticeTimer != nil {
		startupUpdateNoticeTimer.Stop()
		startupUpdateNoticeTimer = nil
	}
	if versions == "" || exitRequested {
		return
	}
	const title = "Доступны обновления"
	log(title + ": " + versions + " · Настройки")
	if trayReady {
		n := notifyIcon{window: win, id: 1, flags: 0x10, infoFlags: 1}
		n.size = uint32(unsafe.Sizeof(n))
		copy(n.infoTitle[:60], syscall.StringToUTF16(title))
		copy(n.info[:250], syscall.StringToUTF16(versions+". Подробнее в настройках XProxy."))
		shell.NewProc("Shell_NotifyIconW").Call(1, uintptr(unsafe.Pointer(&n)))
	}
}

func componentUpdateMenuLabel() string {
	if componentAvailable {
		return "Обновления компонентов… •"
	}
	return "Обновления компонентов…"
}

func startComponentUpdateCheck(manual bool) {
	defer renderComponentOverview()
	if componentCheckPending {
		return
	}
	componentCheckPending = true
	target := win
	runningBinary := ""
	if active != nil && active.alive() && active.cmd != nil {
		runningBinary = active.cmd.Path
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := githubComponentClient(false)
		xout := make(chan componentUpdate, 1)
		go func() { xout <- getComponentUpdate(ctx, c, xrayRepo, coreVersionForUpdate()) }()
		f := getComponentUpdate(ctx, c, filterRepo, filterVersionForUpdate())
		componentChecks <- componentCheckResult{xray: <-xout, filter: f, local: readComponentLocalOverview(runningBinary, f.Current), startup: !manual}
		call("PostMessageW", target, wmComponentUpdate, 0, 0)
	}()
}

func notifyComponentUpdate(summary string) {
	if !trayReady {
		return
	}
	n := notifyIcon{window: win, id: 1, flags: 0x10, infoFlags: 1}
	n.size = uint32(unsafe.Sizeof(n))
	copy(n.infoTitle[:60], syscall.StringToUTF16("Обновления компонентов XProxy"))
	copy(n.info[:250], syscall.StringToUTF16(summary))
	shell.NewProc("Shell_NotifyIconW").Call(1, uintptr(unsafe.Pointer(&n)))
}

func componentGeoFileState(dir, name string, maxBytes int64) string {
	if !nonReparse(dir, true) {
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			return "Не подготовлен"
		}
		return "Не удалось подтвердить каталог"
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		return "Не подготовлен"
	case err != nil || !nonReparse(path, false) || info.Size() == 0 || info.Size() > maxBytes:
		return "Не удалось подтвердить файл"
	default:
		return "Файл подготовлен; отдельная версия не определена"
	}
}

func readComponentLocalOverview(runningBinary, filterVersion string) componentLocalOverview {
	o := componentLocalOverview{installed: "Не определено", running: "Не запущен", filter: "Не определено"}
	c, selectedBinary, selected := selectedCoreUpdate()
	installedBinary := coreExe()
	if selected {
		installedBinary = selectedBinary
	}
	if nonReparse(installedBinary, false) {
		if version := readComponentFileVersion(installedBinary); version != "" {
			o.installed = version
		} else if selected {
			o.installed = c.Version + " (по проверенной поставке)"
		} else {
			o.installed = "Штатный комплект " + embeddedXrayVersion + "; версия файла отдельно не подтверждена"
		}
	} else if _, err := os.Lstat(installedBinary); os.IsNotExist(err) {
		o.installed = "Не подготовлен"
	}
	if runningBinary != "" {
		o.running = "Процесс был запущен на момент проверки; версия не определена"
		if strings.EqualFold(runningBinary, installedBinary) || strings.EqualFold(runningBinary, coreExe()) {
			if nonReparse(runningBinary, false) {
				if selected && strings.EqualFold(runningBinary, selectedBinary) {
					o.running = c.Version + " (по поставке запущенного файла)"
				} else if version := readComponentFileVersion(runningBinary); version != "" {
					o.running = version + " (по ресурсам запущенного файла)"
				} else if strings.EqualFold(runningBinary, coreExe()) {
					o.running = "Штатный комплект " + embeddedXrayVersion + "; версия процесса отдельно не подтверждена"
				}
			}
		}
	}
	_, present, err := inspectService(svcName)
	if err == nil && !present {
		o.filter = "Служба не установлена"
	} else if err == nil && filterVersion != "" {
		o.filter = filterVersion
	}
	geoDir := filepath.Dir(installedBinary)
	if runningBinary != "" && (strings.EqualFold(runningBinary, installedBinary) || strings.EqualFold(runningBinary, coreExe())) {
		geoDir = filepath.Dir(runningBinary)
	}
	o.geosite = componentGeoFileState(geoDir, "geosite.dat", maxSiteCatalogBytes)
	o.geoip = componentGeoFileState(geoDir, "geoip.dat", maxGeoIPCatalogBytes)
	return o
}

func showComponentUpdateResult() {
	r := <-componentChecks
	componentCheckPending = false
	var available []string
	var xrayVersion, filterVersion string
	if r.xray.Found {
		xrayVersion = r.xray.Latest
		available = append(available, "Xray "+xrayVersion)
	}
	if r.filter.Found {
		filterVersion = r.filter.Latest
		available = append(available, "ProxiFyre "+filterVersion)
	}
	componentAvailable = len(available) > 0
	if r.startup {
		if componentAvailable {
			componentAlertKey = strings.Join(available, ", ")
		}
		pendingStartupUpdateNotice.recordComponents(xrayVersion, filterVersion)
		finishStartupUpdateNotice(false)
	} else if componentAvailable {
		id := strings.Join(available, ", ")
		if id != componentAlertKey {
			componentAlertKey = id
			log("Доступны обновления: " + id + " · Настройки → Обновления компонентов")
			notifyComponentUpdate("Доступно: " + id)
		}
	}
	componentOverviewResult = &r
	renderComponentOverview()
}

// Action invokes the same verified staging path as the former confirmation
// dialog; the overview merely separates read-only refresh from consent.
func stageOverviewXray(update componentUpdate) {
	if locked || busy || active != nil || hasJournal() || !update.installable() {
		return
	}
	if message("Скачать и проверить Xray "+update.Latest+"? Оно будет использовано при следующем подключении. Если ядро не запустится, XProxy попробует встроенную версию.", 0x124) != 6 {
		return
	}
	if locked || busy || active != nil || hasJournal() {
		return
	}
	savedSites := cloneState().Sites
	task(func() taskResult {
		if coreVersionForUpdate() != update.Current {
			return taskResult{err: fmt.Errorf("Версия Xray изменилась. Повторите проверку обновлений.")}
		}
		candidate, err := prepareComponentCore(context.Background(), update, savedSites)
		if err != nil {
			return taskResult{err: fmt.Errorf("Обновление Xray не установлено: %w", err)}
		}
		defer candidate.Discard()
		step := componentUpdateStep{name: "Xray", activate: candidate.Activate, rollback: candidate.Rollback, commit: candidate.Commit}
		if err := applyComponentTransaction([]componentUpdateStep{step}, false, componentTransactionHooks{}); err != nil {
			return taskResult{err: err}
		}
		return taskResult{msg: "Xray " + update.Latest + " и оба каталога проверены и готовы к следующему подключению. Встроенное ядро сохранено."}
	})
}

const (
	idComponentOverviewCheck   = 410
	idComponentOverviewXray    = 411
	idComponentOverviewGeo     = 412
	idComponentOverviewFilter  = 413
	idComponentOverviewClose   = 414
	idComponentOverviewInstall = 415
)

var componentOverviewWindow uintptr
var componentOverviewResult *componentCheckResult
var componentOverviewClass bool
var componentOverviewStatus, componentOverviewXray, componentOverviewGeo, componentOverviewFilter uintptr
var componentOverviewAction int

type componentOverviewActions struct{ xray, geo, filter bool }

func overviewActions(r *componentCheckResult, checking, blocked, disconnected, geoEditable bool) componentOverviewActions {
	if r == nil || checking || blocked {
		return componentOverviewActions{}
	}
	return componentOverviewActions{
		xray:   disconnected && r.xray.installable(),
		geo:    disconnected && geoEditable && (r.local.geosite == "Не подготовлен" || r.local.geoip == "Не подготовлен"),
		filter: r.filter.FilterZIPReady || validFilterZipMetadata(r.filter),
	}
}

func currentOverviewActions() componentOverviewActions {
	disconnected := active == nil && !hasJournal()
	return overviewActions(componentOverviewResult, componentCheckPending, locked || busy, disconnected, canEditSiteRules())
}

func renderComponentOverview() {
	h := componentOverviewWindow
	if h == 0 {
		return
	}
	status := "Нажмите «Проверить обновления» для запроса официальных версий."
	if componentCheckPending {
		status = "Проверка обновлений…"
	} else if componentInstallGate != nil && componentInstallGate.phase.Load() == componentPhaseSwitching {
		status = "Установка обновлений и проверка соединения…"
	} else if componentInstallOverviewStatus != "" {
		status = componentInstallOverviewStatus
	} else if componentOverviewResult != nil {
		status = "Проверка завершена. Пакеты не скачивались."
	}
	setText(componentOverviewStatus, status)
	setText(componentOverviewXray, "Сведения ещё не получены.")
	setText(componentOverviewGeo, "Состояние файлов ещё не проверено.")
	setText(componentOverviewFilter, "Сведения ещё не получены.")
	if r := componentOverviewResult; r != nil {
		xray := fmt.Sprintf("Установлен: %s.\r\nЗапущен: %s.\r\n%s.", r.local.installed, r.local.running, componentOfferSummary(xrayRepo, r.xray))
		if r.xray.installable() && (active != nil || hasJournal()) {
			xray += "\r\nОбщая установка переподключит прежний сеанс."
		}
		setText(componentOverviewXray, xray)
		setText(componentOverviewGeo, fmt.Sprintf("GeoSite: %s.\r\nGeoIP: %s.\r\nОбновляются вместе с Xray.", r.local.geosite, r.local.geoip))
		setText(componentOverviewFilter, fmt.Sprintf("Установлено: %s.\r\n%s.\r\nДрайвер и системные библиотеки проверяются вручную.", r.local.filter, componentOfferSummary(filterRepo, r.filter)))
	}
	a := currentOverviewActions()
	for _, button := range []struct {
		id   int
		show bool
	}{{idComponentOverviewXray, a.xray}, {idComponentOverviewGeo, a.geo}, {idComponentOverviewFilter, a.filter}} {
		b := call("GetDlgItem", h, uintptr(button.id))
		if button.show {
			call("ShowWindow", b, 5)
			call("EnableWindow", b, 1)
		} else {
			call("EnableWindow", b, 0)
			call("ShowWindow", b, 0)
		}
	}
	enabled := uintptr(0)
	if !componentCheckPending && !componentInstallInProgress {
		enabled = 1
	}
	call("EnableWindow", call("GetDlgItem", h, idComponentOverviewCheck), enabled)
	install := call("GetDlgItem", h, idComponentOverviewInstall)
	title := "Обновить компоненты"
	var installEnabled uintptr
	if componentInstallGate != nil {
		switch {
		case componentInstallGate.phase.Load() == componentPhaseCancelled || siteApplyStopRequested:
			title = "Отмена обновления…"
		case componentInstallGate.phase.Load() == componentPhaseSwitching:
			title = "Установка обновлений…"
		default:
			title = "Отменить подготовку"
			installEnabled = 1
		}
	} else if componentInstallAllowed() {
		installEnabled = 1
	}
	setText(install, title)
	call("EnableWindow", install, installEnabled)
}

func componentOverviewWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x111:
		if w>>16 != 0 {
			return 0
		}
		id := int(w & 0xffff)
		if id == idComponentOverviewCheck {
			if !componentInstallInProgress {
				componentInstallOverviewStatus = ""
				startComponentUpdateCheck(true)
			}
			return 0
		}
		if id == idComponentOverviewInstall {
			if componentInstallInProgress {
				cancelComponentInstallFromOverview()
			} else if componentInstallAllowed() {
				componentOverviewAction = id
				call("DestroyWindow", h)
			}
			return 0
		}
		a := currentOverviewActions()
		if id == idComponentOverviewClose || id == idComponentOverviewXray && a.xray || id == idComponentOverviewGeo && a.geo || id == idComponentOverviewFilter && a.filter {
			componentOverviewAction = id
			call("DestroyWindow", h)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		componentOverviewWindow = 0
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}

func createComponentUpdateDialog(owner uintptr) bool {
	instance := moduleHandle()
	class := utf("XProxyComponentOverview")
	if !componentOverviewClass {
		wc := wndClass{WndProc: syscall.NewCallback(componentOverviewWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: class}
		wc.Size = uint32(unsafe.Sizeof(wc))
		componentOverviewClass = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !componentOverviewClass {
			return false
		}
	}
	work := mainWorkArea(call("MonitorFromWindow", owner, 2))
	workW, workH := int(work.right-work.left), int(work.bottom-work.top)
	scale := max(1, min(max(96, mainWindowDPI(owner))*1000/96, workW*1000/790, workH*1000/670))
	px := func(n int) uintptr { return uintptr(n * scale / 1000) }
	width, height := int(px(790)), int(px(640))
	componentOverviewWindow = call("CreateWindowExW", 1, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Обновления компонентов"))), 0x80c80000, uintptr(int(work.left)+(workW-width)/2), uintptr(int(work.top)+(workH-height)/2), uintptr(width), uintptr(height), owner, 0, instance, 0)
	h := componentOverviewWindow
	if h == 0 {
		return false
	}
	componentOverviewAction = 0
	applyDarkTitle(h)
	add := func(kind, label string, style uintptr, x, y, w, height, id int) uintptr {
		control := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(label))), 0x50000000|style, px(x), px(y), px(w), px(height), h, uintptr(id), instance, 0)
		send(control, 0x30, font, 1)
		styleNativeControl(control, kind)
		return control
	}
	add("STATIC", "Xray", 0, 24, 16, 700, 25, 0)
	componentOverviewXray = add("STATIC", "", 0, 24, 45, 715, 98, 0)
	add("BUTTON", "Скачать и обновить Xray", 0x1000b, 24, 150, 280, 34, idComponentOverviewXray)
	add("STATIC", "GeoSite / GeoIP", 0, 24, 199, 700, 25, 0)
	componentOverviewGeo = add("STATIC", "", 0, 24, 228, 715, 63, 0)
	add("BUTTON", "Открыть подготовку каталогов…", 0x1000b, 24, 290, 300, 34, idComponentOverviewGeo)
	add("STATIC", "ProxiFyre", 0, 24, 339, 700, 25, 0)
	componentOverviewFilter = add("STATIC", "", 0, 24, 368, 715, 81, 0)
	add("BUTTON", "Скачать ZIP ProxiFyre", 0x1000b, 24, 455, 280, 34, idComponentOverviewFilter)
	componentOverviewStatus = add("STATIC", "", 0, 24, 508, 715, 32, 0)
	add("BUTTON", "Проверить обновления", 0x1000b, 24, 550, 255, 36, idComponentOverviewCheck)
	add("BUTTON", "Обновить компоненты", 0x1000b, 292, 550, 276, 36, idComponentOverviewInstall)
	add("BUTTON", "Закрыть", 0x1000b, 582, 550, 155, 36, idComponentOverviewClose)
	renderComponentOverview()
	return true
}

func openComponentUpdateOverview() {
	if componentOverviewWindow != 0 || !createComponentUpdateDialog(win) {
		return
	}
	h := componentOverviewWindow
	call("EnableWindow", win, 0)
	call("ShowWindow", h, 5)
	call("SetFocus", call("GetDlgItem", h, idComponentOverviewCheck))
	var m msg
	for componentOverviewWindow != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && m.WParam == 0x1b && (m.Hwnd == h || call("IsChild", h, m.Hwnd) != 0) {
			send(h, 0x111, idComponentOverviewClose, 0)
			continue
		}
		if call("IsDialogMessageW", h, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	if componentOverviewWindow != 0 {
		call("DestroyWindow", h)
	}
	call("EnableWindow", win, 1)
	call("SetActiveWindow", win)
	switch componentOverviewAction {
	case idComponentOverviewInstall:
		startComponentInstall()
	case idComponentOverviewXray:
		if r := componentOverviewResult; r != nil {
			componentOverviewResult = nil
			stageOverviewXray(r.xray)
		}
	case idComponentOverviewGeo:
		openSiteRules()
	case idComponentOverviewFilter:
		prepareProxiFyrePackage()
	}
}

func undoComponentUpdate() {
	if locked || busy || active != nil || hasJournal() {
		message("Отключите текущий сеанс, чтобы вернуться к встроенному Xray.", 0x40)
		return
	}
	if message("Использовать встроенное ядро Xray при следующем подключении? Файлы новой версии останутся на диске.", 0x124) != 6 {
		return
	}
	if locked || busy || active != nil || hasJournal() {
		return
	}
	task(func() taskResult {
		if err := revertComponentCore(); err != nil {
			return taskResult{err: err}
		}
		return taskResult{msg: "При следующем подключении будет использовано встроенное ядро Xray."}
	})
}
