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
	// This local edition never checks releases or component versions merely
	// because the GUI opened. Explicit component checks remain independent.
	if appLocalManualRelease {
		return
	}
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
			componentSelectedRows = componentInstallPlan{}
			componentOverviewResult = nil
			journalLine(err.Error(), true)
		} else {
			pendingStartupUpdateNotice.recordComponents("", "")
			finishStartupUpdateNotice(false)
		}
		return
	}
	componentInstallOverviewStatus = ""
	componentCheckPending = true
	target := win
	port := 0
	runningBinary := ""
	if active != nil && active.alive() && active.cmd != nil {
		runningBinary = active.cmd.Path
		port = active.ports[globalServer(state)]
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		observe := newComponentLifecycleObserver(recordComponentUpdateDiagnostic)
		ctx = withComponentLifecycle(ctx, observe)
		if port > 0 && port <= 65535 {
			ctx = context.WithValue(ctx, componentPortKey{}, port)
		}
		c := routedComponentClient(ctx, false)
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
	idComponentOverviewCore    = 411
	idComponentOverviewFilter  = 412
	idComponentOverviewCheck   = 410
	idComponentOverviewClose   = 414
	idComponentOverviewInstall = 415
)

var componentOverviewWindow uintptr
var componentOverviewResult *componentCheckResult
var componentOverviewClass bool
var overviewScale int
var overviewChildren []overviewChild

type overviewChild struct {
	h               uintptr
	x, y, w, height int
}

func overviewPx(n int) int { return n * overviewScale / 1000 }
func layoutOverview(h uintptr) {
	if h == 0 || h != componentOverviewWindow || overviewScale == 0 {
		return
	}
	var rc windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
	if rc.right == 0 || rc.bottom == 0 {
		return
	}
	dx := int(rc.right) - overviewPx(761)
	bottom := int(rc.bottom) - overviewPx(58)
	extra := bottom - overviewPx(244)
	for _, c := range overviewChildren {
		x, y, w, height := overviewPx(c.x), overviewPx(c.y), overviewPx(c.w), overviewPx(c.height)
		switch {
		case c.y == 428:
			y = bottom
			if c.x == 582 {
				x += dx
			} else if c.x == 292 {
				w += dx
			}
		default:
			if c.x == 606 {
				x += dx
			}
			if c.x == 345 {
				w += dx
			}
			if c.y >= 137 {
				y += extra / 2
			}
			if c.y == 57 || c.y == 143 {
				height = overviewPx(76) + extra/2
			}
		}
		call("MoveWindow", c.h, uintptr(x), uintptr(y), uintptr(max(1, w)), uintptr(max(1, height)), 1)
	}
}
func renderOverviewProgress(phase uint32) {
	core, filter := componentOverviewCoreOffer, componentOverviewFilterOffer
	if componentCheckPending {
		setText(core, "Проверка…")
		setText(filter, "Проверка…")
		return
	}
	if !componentInstallInProgress {
		if componentInstallOverviewStatus != "" && componentOverviewResult == nil {
			status := "Завершено"
			if strings.Contains(componentInstallOverviewStatus, "отменено") {
				status = "Отменено"
			} else if strings.HasPrefix(componentInstallOverviewStatus, "Обновление не завершено") {
				status = "Ошибка · см. журнал"
			} else if !componentSelectedRows.available() {
				status = "Проверка недоступна"
			}
			if componentSelectedRows.xray.Found || !componentSelectedRows.available() {
				setText(core, status)
			}
			if componentSelectedRows.filter.Found || componentSelectedRows.externalFilter.Found || !componentSelectedRows.available() {
				setText(filter, status)
			}
		}
		return
	}
	current := componentPreparingRow.Load()
	for i, selected := range []bool{componentSelectedRows.xray.Found, componentSelectedRows.filter.Found || componentSelectedRows.externalFilter.Found} {
		if !selected {
			continue
		}
		label := "Ожидание…"
		switch {
		case phase == componentPhaseSwitching:
			label = "Установка и проверка…"
		case phase == componentPhaseCancelled:
			label = "Отмена…"
		case current > int32(i+1):
			label = "Пакет готов"
		case current == int32(i+1):
			label = "Подготовка пакета…"
			if p := componentDownloadPercent.Load(); p >= 0 {
				label = fmt.Sprintf("Загрузка · %d%%", p)
				if speed := componentRate.Load(); speed > 0 && p < 100 {
					label += fmt.Sprintf("\r\n%d КиБ/с", speed)
					if sec := componentETA.Load(); sec > 0 {
						label += fmt.Sprintf(" · ≈ %d:%02d", sec/60, sec%60)
					}
				}
			}
		}
		setText([]uintptr{core, filter}[i], label)
	}
}

var componentOverviewXray, componentOverviewCoreOffer, componentOverviewFilterOffer, componentOverviewFilter uintptr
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
	phase := componentPhasePreparing
	if componentInstallGate != nil {
		phase = componentInstallGate.phase.Load()
		if siteApplyStopRequested {
			phase = componentPhaseCancelled
		}
	}

	setText(componentOverviewXray, "—")
	setText(componentOverviewFilter, "—")
	setText(componentOverviewCoreOffer, "—")
	setText(componentOverviewFilterOffer, "—")
	if r := componentOverviewResult; r != nil {
		setText(componentOverviewXray, r.local.installed)
		installed := r.local.filter
		if (r.filterOwned || r.filterExternal) && r.filter.Current != "" {
			installed = r.filter.Current
		}
		setText(componentOverviewFilter, installed)
		coreDetail := componentOfferSummary(xrayRepo, r.xray)
		if plan.xray.Found {
			coreDetail = r.xray.Latest
		} else if r.xray.Issue == "" && r.xray.Latest != "" && !r.xray.Found {
			coreDetail = "Актуальная версия"
		}
		setText(componentOverviewCoreOffer, coreDetail)
		detail := componentOfferSummary(filterRepo, r.filter)
		if !r.filterOwned || r.filter.Issue != "" {
			detail = componentFilterOverviewText(r, plan)
		}
		if verifiedManagedFilterOffer(r) && !plan.filter.Found {
			detail = r.filter.Latest + " · подключите XProxy с правилом программы"
		}
		if plan.filter.Found {
			detail = r.filter.Latest
		} else if r.filterOwned && r.filter.Issue == "" && r.filter.Latest != "" && !r.filter.Found {
			detail = "Актуальная версия"
		}
		setText(componentOverviewFilterOffer, detail)
	}
	renderOverviewProgress(phase)
	componentOverviewWarnedRun = active
	if componentOverviewCoreOffer != 0 && componentOverviewFilter != 0 {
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
	setEnabled(idComponentOverviewCore, installEnabled && !componentInstallInProgress && plan.xray.Found)
	setEnabled(idComponentOverviewFilter, installEnabled && !componentInstallInProgress && (plan.filter.Found || plan.externalFilter.Found))
}

func componentOverviewWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case 0x24:
		if overviewScale > 0 {
			(*windowMinMax)(unsafe.Pointer(l)).minTrack = point{int32(overviewPx(790)), int32(overviewPx(354))}
			return 0
		}
	case 5:
		layoutOverview(h)
		return 0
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
		if id == idComponentOverviewInstall || id == idComponentOverviewCore || id == idComponentOverviewFilter {
			if id != idComponentOverviewInstall && componentInstallInProgress {
				return 0
			}
			if componentInstallInProgress {
				cancelComponentInstallFromOverview()
			} else if componentOverviewWarnedRun == active && l == call("GetDlgItem", h, uintptr(id)) {
				startComponentInstall(componentOverviewRenderedPlan, id)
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
	scale := max(1, min(max(96, mainWindowDPI(owner))*1000/96, workW*1000/920, workH*1000/430))
	px := func(n int) uintptr { return uintptr(n * scale / 1000) }
	overviewScale = scale
	overviewChildren = nil
	width, height := int(px(920)), int(px(405))
	componentOverviewWindow = call("CreateWindowExW", 1, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Обновления компонентов"))), 0x80cc0000, uintptr(int(work.left)+(workW-width)/2), uintptr(int(work.top)+(workH-height)/2), uintptr(width), uintptr(height), owner, 0, instance, 0)
	h := componentOverviewWindow
	if h == 0 {
		return false
	}
	applyDarkTitle(h)
	add := func(kind, label string, style uintptr, x, y, w, height, id int) uintptr {
		control := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(label))), 0x50000000|style, px(x), px(y), px(w), px(height), h, uintptr(id), instance, 0)
		send(control, 0x30, font, 1)
		styleNativeControl(control, kind)
		overviewChildren = append(overviewChildren, overviewChild{control, x, y, w, height})
		return control
	}
	add("STATIC", "Компонент", 0, 24, 16, 150, 26, 0)
	add("STATIC", "Установлено", 0, 184, 16, 155, 26, 0)
	add("STATIC", "Обновление", 0, 345, 16, 255, 26, 0)
	add("STATIC", "Xray", 0, 24, 57, 150, 28, 0)
	componentOverviewXray = add("STATIC", "", 0, 184, 57, 155, 55, 0)
	componentOverviewCoreOffer = add("STATIC", "", 0, 345, 57, 250, 78, 0)
	add("BUTTON", "Обновить", 0x1000b, 606, 50, 131, 36, idComponentOverviewCore)
	add("STATIC", "ProxiFyre", 0, 24, 143, 150, 28, 0)
	componentOverviewFilter = add("STATIC", "", 0, 184, 143, 155, 65, 0)
	componentOverviewFilterOffer = add("STATIC", "", 0, 345, 143, 250, 103, 0)
	add("BUTTON", "Обновить", 0x1000b, 606, 137, 131, 36, idComponentOverviewFilter)
	add("BUTTON", "Проверить обновления", 0x1000b, 24, 428, 255, 36, idComponentOverviewCheck)
	add("BUTTON", "Обновить всё", 0x1000b, 292, 428, 276, 36, idComponentOverviewInstall)
	add("BUTTON", "Закрыть", 0x1000b, 582, 428, 155, 36, idComponentOverviewClose)
	layoutOverview(h)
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
