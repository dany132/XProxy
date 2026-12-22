//go:build windows

package main

import (
	"context"
	"fmt"
	"net/http"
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
	xray, filter                componentUpdate
	local                       componentLocalOverview
	startup                     bool
	filterOwned, filterExternal bool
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
	if appLegacyCleanupExitRequested {
		return
	}
	defer renderComponentOverview()
	if componentCheckPending {
		return
	}
	if _, err := checkRuntimeWorkspace(false); err != nil {
		if manual {
			componentInstallOverviewStatus = err.Error()
		} else {
			pendingStartupUpdateNotice.recordComponents("", "")
			finishStartupUpdateNotice(false)
		}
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
		observe := newComponentLifecycleObserver(recordComponentUpdateDiagnostic)
		ctx = withComponentLifecycle(ctx, observe)
		c := githubComponentClient(false)
		xout := make(chan componentUpdate, 1)
		go func() {
			u := getComponentUpdate(ctx, c, xrayRepo, coreVersionForUpdate())
			outcome := componentCheckOutcome(u, verifiedComponentCoreOffer(u))
			if u.Issue != "" && ctx.Err() != nil {
				outcome = componentLifecycleFailure(ctx.Err())
			}
			observe.emit(diagUpdateCore, diagUpdateCheck, outcome)
			xout <- u
		}()
		f, owned, external := readComponentFilterOffer(ctx, c)
		componentChecks <- componentCheckResult{xray: <-xout, filter: f, local: readComponentLocalOverview(runningBinary, f.Current), startup: !manual, filterOwned: owned, filterExternal: external}
		call("PostMessageW", target, wmComponentUpdate, 0, 0)
	}()
}

func readComponentFilterOffer(ctx context.Context, c *http.Client) (offer componentUpdate, owned, external bool) {
	observe := componentLifecycle(ctx)
	kind, outcome := diagUpdateUnclassifiedFilter, diagUpdateUnavailable
	defer func() { observe.emit(kind, diagUpdateCheck, outcome) }()
	service, present, err := inspectService(svcName)
	if err != nil {
		outcome = diagUpdateFailed
		return componentUpdate{Issue: "не удалось прочитать состояние службы"}, false, false
	}
	if !present {
		return componentUpdate{}, false, false
	}
	version, owned := managedFilterVersionForUpdate(service)
	if !owned {
		installed, blocker := readExternalFilterOverview(service)
		switch {
		case installed == "":
			outcome = diagUpdatePackageUnproven
			return componentUpdate{Current: filterVersionForUpdate(), Issue: "отдельная установка не подтверждена для автоматического обновления"}, false, false
		case externalFilterComponentUpdatePending() || filterComponentUpdatePending():
			kind, outcome = diagUpdateExternalFilter, diagUpdateDeferred
			return componentUpdate{Current: installed, Issue: "требуется восстановление прерванного обновления"}, false, true
		case installed == externalFilterToVersion:
			kind, outcome = diagUpdateExternalFilter, diagUpdateCurrent
			return componentUpdate{Current: installed}, false, true
		case blocker != nil:
			kind, outcome = diagUpdateExternalFilter, diagUpdateBlocked
			reason := componentLifecycleFailure(blocker)
			if reason == diagUpdateFailed {
				reason = diagUpdateBlocked
			}
			observe.emit(kind, diagUpdateCompatibility, reason)
			return componentUpdate{Current: installed, Issue: blocker.Error()}, false, true
		}
		kind = diagUpdateExternalFilter
		observe.emit(kind, diagUpdateCompatibility, diagUpdateVerified)
		offer = getComponentUpdate(ctx, c, filterRepo, externalFilterFromVersion)
		outcome = componentCheckOutcome(offer, externalFilterOffer(offer))
		if offer.Issue == "" && !externalFilterOffer(offer) {
			outcome = diagUpdatePackageUnproven
			offer.Issue = "установщик для этой пары версий не прошёл проверку"
		} else if offer.Issue != "" && ctx.Err() != nil {
			outcome = componentLifecycleFailure(ctx.Err())
		}
		return offer, false, true
	}
	kind = diagUpdateManagedFilter
	if version == "" {
		outcome = diagUpdatePackageUnproven
		if filterComponentUpdatePending() {
			outcome = diagUpdateDeferred
			return componentUpdate{Issue: "завершите восстановление прерванного обновления ProxiFyre"}, true, false
		}
		return componentUpdate{Issue: "не удалось подтвердить файлы штатного ProxiFyre; пакет не изменён"}, true, false
	}
	offer, err = officialFilterZip(ctx, c, version)
	if err != nil {
		outcome = componentLifecycleFailure(err)
		if offer.Found && !validFilterZipMetadata(offer) {
			outcome = diagUpdatePackageUnproven
		}
	} else {
		outcome = componentCheckOutcome(offer, validFilterZipMetadata(offer))
		if offer.Found {
			err = checkManagedFilterCompatibilityContext(ctx, offer.Latest)
			if err != nil {
				outcome = diagUpdateBlocked
			}
		}
	}
	if err != nil {
		offer.Issue = err.Error()
	}
	return offer, true, false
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
	if verifiedComponentCoreOffer(r.xray) {
		xrayVersion = r.xray.Latest
		available = append(available, "Xray "+xrayVersion)
	}
	if verifiedManagedFilterOffer(&r) || verifiedExternalFilterOffer(&r) {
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

const (
	idComponentOverviewCheck   = 410
	idComponentOverviewClose   = 414
	idComponentOverviewInstall = 415
)

var componentOverviewWindow uintptr
var componentOverviewResult *componentCheckResult
var componentOverviewClass bool
var componentOverviewStatus, componentOverviewWarning uintptr
var componentOverviewXray, componentOverviewGeo, componentOverviewFilter uintptr
var componentOverviewWarnedRun *coreRun
var componentOverviewRenderedPlan componentInstallPlan

type componentInstallPlan struct{ xray, filter, externalFilter componentUpdate }

func (p componentInstallPlan) available() bool {
	return p.xray.Found || p.filter.Found || p.externalFilter.Found
}

func verifiedComponentCoreOffer(u componentUpdate) bool {
	next, nextOK := parseReleaseVersion(u.Latest)
	current, currentOK := parseReleaseVersion(u.Current)
	return u.Issue == "" && u.installable() && nextOK && currentOK && next.newerThan(current) &&
		u.Package.State == "uploaded" &&
		(releaseURL(u.Package.URL, xrayRepo, "/releases/download/v"+u.Latest+"/"+xrayWindowsAsset) ||
			releaseURL(u.Package.URL, xrayRepo, "/releases/download/"+u.Latest+"/"+xrayWindowsAsset))
}

func verifiedManagedFilterOffer(r *componentCheckResult) bool {
	return r != nil && r.filterOwned && !r.filterExternal && r.filter.Issue == "" && validFilterZipMetadata(r.filter)
}

func verifiedExternalFilterOffer(r *componentCheckResult) bool {
	return r != nil && r.filterExternal && !r.filterOwned && r.filter.Issue == "" && externalFilterOffer(r.filter)
}

func componentPlanForOverview(r *componentCheckResult, filterSession bool) componentInstallPlan {
	var plan componentInstallPlan
	if r == nil {
		return plan
	}
	if verifiedComponentCoreOffer(r.xray) {
		plan.xray = r.xray
	}
	if filterSession {
		if verifiedManagedFilterOffer(r) {
			plan.filter = r.filter
		} else if verifiedExternalFilterOffer(r) {
			plan.externalFilter = r.filter
		}
	}
	return plan
}

func componentOverviewControls(checking, installInProgress, permitted bool, phase uint32, plan componentInstallPlan) (checkEnabled, actionEnabled bool, actionLabel string) {
	if installInProgress {
		switch phase {
		case componentPhaseCancelled:
			return false, false, "Отмена подготовки…"
		case componentPhaseSwitching:
			return false, false, "Установка обновлений…"
		default:
			return false, true, "Отменить подготовку"
		}
	}
	return !checking, !checking && permitted && plan.available(), "Обновить всё"
}

func componentOverviewHasFilterSession() bool {
	return active != nil && active.alive() && !active.updateResumeFailed && len(state.Rules) != 0
}

func componentFilterOverviewText(r *componentCheckResult, plan componentInstallPlan) string {
	if r.local.filter == "Служба не установлена" {
		return "Не установлен. При первом подключении программы XProxy предложит настроить фильтр."
	}
	if r.filterExternal && !r.filterOwned && r.filter.Current == externalFilterToVersion && r.filter.Issue == "" && !r.filter.Found {
		return fmt.Sprintf("Установлен: %s. Нет доступных автообновлений.", r.filter.Current)
	}
	if r.filterExternal && !r.filterOwned && r.filter.Current != "" && r.filter.Issue != "" {
		return fmt.Sprintf("Установлен: %s. Автообновление недоступно: %s.", r.filter.Current, r.filter.Issue)
	}
	if !r.filterOwned && !r.filterExternal && r.filter.Current != "" && r.filter.Issue != "" {
		return fmt.Sprintf("Версия в файле службы: %s. Автообновление недоступно: %s.", r.filter.Current, r.filter.Issue)
	}
	filter := fmt.Sprintf("Установлен: %s. %s.", r.local.filter, componentOfferSummary(filterRepo, r.filter))
	if verifiedExternalFilterOffer(r) {
		filter = fmt.Sprintf("Отдельная установка: %s → %s. Обновляется официальным установщиком ProxiFyre.", r.filter.Current, r.filter.Latest)
	}
	if r.filterOwned && r.filter.Issue != "" {
		filter = fmt.Sprintf("Установлен: %s. Автообновление недоступно: %s.", r.local.filter, r.filter.Issue)
	}
	if (verifiedManagedFilterOffer(r) || verifiedExternalFilterOffer(r)) && !plan.filter.Found && !plan.externalFilter.Found {
		filter += "\r\nДля обновления ProxiFyre сначала подключите правило программы."
	}
	return filter
}

func renderComponentOverview() {
	h := componentOverviewWindow
	if h == 0 {
		return
	}
	plan := componentPlanForOverview(componentOverviewResult, componentOverviewHasFilterSession())
	status := "Список обновлений ещё не получен."
	phase := componentPhasePreparing
	if componentInstallGate != nil {
		phase = componentInstallGate.phase.Load()
		if siteApplyStopRequested {
			phase = componentPhaseCancelled
		}
	}
	switch {
	case componentCheckPending:
		status = "Проверка обновлений…"
	case phase == componentPhaseSwitching:
		status = "Установка обновлений и проверка соединения…"
	case componentInstallOverviewStatus != "":
		status = componentInstallOverviewStatus
	case plan.available():
		status = "Доступны обновления. Пакеты ещё не скачаны."
	case componentOverviewResult != nil:
		r := componentOverviewResult
		if r.xray.Issue != "" || ((r.filterOwned || r.filterExternal) && r.filter.Issue != "") {
			status = "Не удалось подтвердить все обновления. См. сведения по компонентам."
		} else {
			status = "Нет обновлений, которые сейчас можно установить."
		}
	}
	setText(componentOverviewStatus, status)
	setText(componentOverviewXray, "Сведения ещё не получены.")
	setText(componentOverviewGeo, "Состояние файлов ещё не проверено.")
	setText(componentOverviewFilter, "Сведения ещё не получены.")
	if r := componentOverviewResult; r != nil {
		xray := fmt.Sprintf("Установлен: %s. Запущен: %s.\r\n%s.", r.local.installed, r.local.running, componentOfferSummary(xrayRepo, r.xray))
		setText(componentOverviewXray, xray)
		geo := fmt.Sprintf("GeoSite: %s. GeoIP: %s.\r\nОбновляются вместе с Xray.", r.local.geosite, r.local.geoip)
		if !plan.xray.Found && (r.local.geosite == "Не подготовлен" || r.local.geoip == "Не подготовлен") {
			geo += " Подготовить отсутствующие файлы можно в правилах сайтов."
		}
		setText(componentOverviewGeo, geo)
		setText(componentOverviewFilter, componentFilterOverviewText(r, plan))
	}
	warning := "Драйвер Windows не обновляется этой кнопкой."
	if active != nil {
		warning = "На время установки соединение прервётся. Трафик может идти напрямую, звонки могут оборваться."
	}
	if plan.externalFilter.Found {
		warning = "Отдельный ProxiFyre обновит официальный установщик. Соединение прервётся, трафик может идти напрямую, звонки могут оборваться."
	}
	setText(componentOverviewWarning, warning)
	componentOverviewWarnedRun = active
	if componentOverviewWarning != 0 && componentOverviewFilter != 0 {
		componentOverviewRenderedPlan = plan
	} else {
		componentOverviewRenderedPlan = componentInstallPlan{}
	}
	checkEnabled, installEnabled, installLabel := componentOverviewControls(componentCheckPending, componentInstallInProgress, componentInstallAllowed(), phase, plan)
	setEnabled := func(id int, allow bool) {
		v := uintptr(0)
		if allow {
			v = 1
		}
		call("EnableWindow", call("GetDlgItem", h, uintptr(id)), v)
	}
	setEnabled(idComponentOverviewCheck, checkEnabled)
	setText(call("GetDlgItem", h, idComponentOverviewInstall), installLabel)
	setEnabled(idComponentOverviewInstall, installEnabled)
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
			} else if componentOverviewWarnedRun == active && l == call("GetDlgItem", h, idComponentOverviewInstall) {
				startComponentInstall(componentOverviewRenderedPlan)
			} else {
				// Display the interruption warning for a newly changed
				// session before accepting an install click.
				renderComponentOverview()
			}
			return 0
		}
		if id == idComponentOverviewClose {
			call("DestroyWindow", h)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		componentOverviewWindow = 0
		componentOverviewWarnedRun = nil
		componentOverviewRenderedPlan = componentInstallPlan{}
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
	scale := max(1, min(max(96, mainWindowDPI(owner))*1000/96, workW*1000/790, workH*1000/540))
	px := func(n int) uintptr { return uintptr(n * scale / 1000) }
	width, height := int(px(790)), int(px(520))
	componentOverviewWindow = call("CreateWindowExW", 1, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Обновления компонентов"))), 0x80c80000, uintptr(int(work.left)+(workW-width)/2), uintptr(int(work.top)+(workH-height)/2), uintptr(width), uintptr(height), owner, 0, instance, 0)
	h := componentOverviewWindow
	if h == 0 {
		return false
	}
	applyDarkTitle(h)
	add := func(kind, label string, style uintptr, x, y, w, height, id int) uintptr {
		control := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(label))), 0x50000000|style, px(x), px(y), px(w), px(height), h, uintptr(id), instance, 0)
		send(control, 0x30, font, 1)
		styleNativeControl(control, kind)
		return control
	}
	add("STATIC", "Xray", 0, 24, 16, 715, 25, 0)
	componentOverviewXray = add("STATIC", "", 0, 24, 44, 715, 65, 0)
	add("STATIC", "GeoSite / GeoIP", 0, 24, 116, 715, 25, 0)
	componentOverviewGeo = add("STATIC", "", 0, 24, 144, 715, 65, 0)
	add("STATIC", "ProxiFyre", 0, 24, 216, 715, 25, 0)
	componentOverviewFilter = add("STATIC", "", 0, 24, 244, 715, 71, 0)
	componentOverviewStatus = add("STATIC", "", 0, 24, 320, 715, 40, 0)
	componentOverviewWarning = add("STATIC", "", 0, 24, 367, 715, 51, 0)
	add("BUTTON", "Проверить обновления", 0x1000b, 24, 428, 255, 36, idComponentOverviewCheck)
	add("BUTTON", "Обновить всё", 0x1000b, 292, 428, 276, 36, idComponentOverviewInstall)
	add("BUTTON", "Закрыть", 0x1000b, 582, 428, 155, 36, idComponentOverviewClose)
	renderComponentOverview()
	return true
}

func openComponentUpdateOverview() {
	if componentOverviewWindow != 0 || !createComponentUpdateDialog(win) {
		return
	}
	h := componentOverviewWindow
	call("EnableWindow", win, 0)
	if !componentInstallInProgress {
		// Prefer a check already in flight (including the startup check).
		// A stale completed result is not actionable on a new opening.
		componentOverviewResult = nil
		componentInstallOverviewStatus = ""
		startComponentUpdateCheck(true)
	}
	call("ShowWindow", h, 5)
	call("SetFocus", call("GetDlgItem", h, idComponentOverviewClose))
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
		if _, err := checkRuntimeWorkspace(false); err != nil {
			return taskResult{err: err}
		}
		if err := revertComponentCore(); err != nil {
			return taskResult{err: err}
		}
		return taskResult{msg: "При следующем подключении будет использовано встроенное ядро Xray."}
	})
}
