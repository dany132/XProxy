//go:build windows

package main

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const idAppUpdate = 263
const wmAppUpdate = 0x8059

const (
	appUpdateMessageResult = iota
	appUpdateMessageProgress
	appUpdateMessageVerify
	appUpdateMessageStartupNoticeTimeout
)

type appUpdateResult struct {
	release           *appRelease
	err               error
	stage, mode       string
	download          bool
	startup           bool
	portableAutomatic bool
	portableProof     *appUpdatePortableProof
	portableProofErr  error
}

type appUpdatePrepared struct {
	stage, mode string
	origin      appUpdateOrigin
	portable    *appUpdatePortablePlan
}

var appUpdateResults = make(chan appUpdateResult, 1)

// All flags, snapshots, and pending operations are owned by the UI thread.
var appUpdateCheckPending, appUpdateManual, appUpdatePromptOpen bool
var appUpdateDownloadCancel context.CancelFunc
var appUpdateDownloadOrigin appUpdateOrigin
var appUpdateDownloadPortablePlan *appUpdatePortablePlan
var appUpdateDownloadBytes, appUpdateDownloadTotal int64
var appUpdateDownloadVerifying, appUpdateDownloadCancelRequested bool
var appUpdateStopping *appUpdatePrepared
var appUpdateAvailable *appRelease
var appUpdateNotifiedVersion string

func appUpdateMenuItem() menuItem {
	label := "Проверить обновления XProxy…"
	switch {
	case appUpdateDownloadCancelRequested:
		label = "Отмена загрузки XProxy…"
	case appUpdateDownloadVerifying:
		label = "Проверка файла обновления XProxy…"
	case appUpdateDownloadCancel != nil:
		label = "Отменить загрузку XProxy"
		if appUpdateDownloadTotal > 0 && appUpdateDownloadBytes > 0 {
			label = fmt.Sprintf("Отменить загрузку XProxy (%d%%)", appUpdateDownloadBytes*100/appUpdateDownloadTotal)
		}
	case appUpdateStopping != nil:
		label = "Установка обновления XProxy…"
	case appUpdateCheckPending:
		label = "Проверка обновлений XProxy…"
	case appUpdateAvailable != nil:
		label = "Обновить XProxy до " + appUpdateAvailable.Version + "…"
	}
	i := item(idAppUpdate, label)
	if appUpdateDownloadCancelRequested || appUpdateDownloadVerifying || appUpdateStopping != nil || appUpdatePromptOpen {
		i.flags |= 3
	}
	return i
}

func handleAppUpdateMenu() {
	if appUpdateDownloadCancel != nil {
		if !appUpdateDownloadCancelRequested && !appUpdateDownloadVerifying && !exitRequested {
			appUpdateDownloadCancelRequested = true
			appUpdateDownloadCancel()
		}
		return
	}
	startAppUpdateCheck(true)
}

func postAppUpdate(w uintptr, r appUpdateResult) {
	appUpdateResults <- r
	call("PostMessageW", w, wmAppUpdate, appUpdateMessageResult, 0)
}

func showAppUpdateDownloadProgress(kind, bytes uintptr) {
	if appUpdateDownloadCancel == nil || appUpdateDownloadCancelRequested || exitRequested || appUpdateDownloadTotal <= 0 {
		return
	}
	if kind == appUpdateMessageVerify {
		appUpdateDownloadVerifying = true
		log("Файл обновления скачан. Проверяется целостность пакета.")
		return
	}
	n := int64(bytes)
	if appUpdateDownloadVerifying || n <= appUpdateDownloadBytes || n > appUpdateDownloadTotal {
		return
	}
	previous := appUpdateDownloadBytes * 4 / appUpdateDownloadTotal
	appUpdateDownloadBytes = n
	if quarter := n * 4 / appUpdateDownloadTotal; quarter > previous && quarter < 4 {
		log(fmt.Sprintf("Скачивание XProxy: %d%% (%.1f из %.1f МБ).", n*100/appUpdateDownloadTotal, float64(n)/1e6, float64(appUpdateDownloadTotal)/1e6))
	}
}

func startAppUpdateCheck(manual bool) { startAppUpdateCheckMode(manual, !manual) }

func startAppUpdateCheckMode(manual, startup bool) {
	if appLegacyCleanupExitRequested {
		return
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		if manual {
			message(err.Error()+".", 0x40)
		} else if startup {
			pendingStartupUpdateNotice.recordApp("")
			finishStartupUpdateNotice(false)
		}
		return
	}
	if appUpdateDownloadCancel != nil || appUpdateStopping != nil || appUpdatePromptOpen || exitRequested {
		return
	}
	if manual {
		appUpdateManual = true
	}
	if appUpdateCheckPending {
		return
	}
	appUpdateCheckPending = true
	w := win
	cached := appUpdateClonePortableProof(appUpdatePortableCurrentProof)
	var launched *appUpdatePortableProofIdentity
	if id := appUpdatePortableLaunchIdentity; id != nil {
		launched = &appUpdatePortableProofIdentity{Size: id.Size, SHA: id.SHA}
	}
	go func() {
		var readCurrent func(context.Context) (*appUpdatePortableProof, error)
		if base, e := appUpdateBasePath(); e == nil && appUpdateModeForExecutable(ownExe, base) == appUpdatePortableMode {
			readCurrent = func(ctx context.Context) (*appUpdatePortableProof, error) {
				return appUpdatePortableReadCurrentProof(ctx, trust)
			}
		}
		r, proof, err, proofErr := checkAppUpdateAndPortableProof(context.Background(), 25*time.Second, 25*time.Second,
			trust, appVersion, cached, launched, func(ctx context.Context) (*appRelease, error) {
				return checkAppRelease(ctx, appUpdateClient(), trust, appVersion)
			}, readCurrent)
		postAppUpdate(w, appUpdateResult{release: r, err: err, startup: startup, portableProof: proof, portableProofErr: proofErr})
	}()
}

func appUpdateNotify(version string) {
	log("Доступен XProxy " + version + " · Настройки → Обновить XProxy")
	if !trayReady {
		return
	}
	n := notifyIcon{window: win, id: 1, flags: 0x10, infoFlags: 1}
	n.size = uint32(unsafe.Sizeof(n))
	copy(n.infoTitle[:60], syscall.StringToUTF16("Обновление XProxy"))
	copy(n.info[:250], syscall.StringToUTF16("Доступна версия "+version+". Для установки откройте «Настройки»."))
	shell.NewProc("Shell_NotifyIconW").Call(1, uintptr(unsafe.Pointer(&n)))
}

func showAppUpdateResult(h, kind, value uintptr) {
	if kind == appUpdateMessageStartupNoticeTimeout {
		finishStartupUpdateNotice(true)
		return
	}
	if kind != appUpdateMessageResult {
		if kind == appUpdateMessageProgress || kind == appUpdateMessageVerify {
			showAppUpdateDownloadProgress(kind, value)
		}
		return
	}
	var r appUpdateResult
	select {
	case r = <-appUpdateResults:
	default:
		return
	}
	if r.download {
		applyDownloadedAppUpdate(h, r)
		return
	}
	appUpdateCheckPending = false
	manual := appUpdateManual
	appUpdateManual = false
	appUpdateAvailable = r.release
	appUpdatePortableCurrentProof = r.portableProof
	if r.startup {
		version := ""
		if r.err == nil && r.release != nil {
			version = r.release.Version
			appUpdateNotifiedVersion = version
		}
		pendingStartupUpdateNotice.recordApp(version)
		finishStartupUpdateNotice(false)
	} else if r.release != nil && r.release.Version != appUpdateNotifiedVersion {
		appUpdateNotifiedVersion = r.release.Version
		appUpdateNotify(r.release.Version)
	}
	if !manual || exitRequested {
		return
	}
	if r.err != nil {
		message("Проверка обновления не завершена: "+r.err.Error()+".", 0x30)
		return
	}
	if r.release == nil {
		message("Подписанной версии XProxy новее "+appVersion+" нет.", 0x40)
		return
	}
	version := r.release.Version
	trust, err := configuredAppUpdate()
	if err != nil {
		return
	}
	base, err := appUpdateBasePath()
	if err != nil {
		message("Обновление недоступно: "+err.Error()+".", 0x30)
		return
	}
	mode := appUpdateModeForExecutable(ownExe, base)
	if appUpdateRequiresSetup(version) && mode != appUpdateReplaceMode {
		message(errAppUpdateSetupRequired.Error()+".\n\nhttps://github.com/"+trust.repo+"/releases/tag/"+r.release.tag, 0x40)
		return
	}
	var origin appUpdateOrigin
	var portable *appUpdatePortablePlan
	var portableErr error
	if mode == appUpdatePortableMode {
		candidate, e := captureAppUpdatePortablePlan()
		if e == nil {
			_, e = checkRuntimeWorkspace(false)
		}
		portableErr = e
		if e == errAppPortableUpdateProof && r.portableProofErr != nil {
			portableErr = r.portableProofErr
		}
		if e == nil {
			portable = &candidate
		}
	}
	msg := "Скачать подписанную переносную версию XProxy " + version + "? После загрузки XProxy покажет проверенный файл. Соединение и текущая версия не изменятся. Чтобы обновиться, замените EXE в своей папке вручную."
	if mode == appUpdateReplaceMode || portable != nil {
		origin, err = captureAppUpdateOrigin(version)
		if err != nil {
			message("Обновление не запущено: "+err.Error()+".", 0x30)
			return
		}
		msg = "Установить подписанную версию XProxy " + version + "? "
		if origin.run != nil {
			msg += "Скачивание не прервёт соединение. После проверки файла XProxy ненадолго отключится, установит обновление, перезапустится и попробует подключиться к прежнему серверу."
		} else {
			msg += "После перезапуска прокси останется отключённым."
		}
	}
	if portable != nil {
		msg = "Установить подписанную версию XProxy " + version + " в прежнюю папку? После проверки приложение сохранит резервную копию настроек, перезапустится из защищённого пакета и попробует восстановить прежнее подключение."
	} else if mode == appUpdatePortableMode {
		reason := appUpdatePortableFallbackReason(portableErr)
		if portableErr == errRuntimeWorkspaceUnsafe {
			reason = errRuntimeWorkspaceUnsafe.Error()
		}
		msg = reason + ".\n\nСкачать подписанный XProxy " + version + " для ручной замены? Перед заменой экспортируйте настройки. Текущее соединение не изменится."
	}
	appUpdatePromptOpen = true
	approved := message(msg, 0x124) == 6
	appUpdatePromptOpen = false
	if !approved || exitRequested {
		return
	}
	if mode == appUpdateReplaceMode || portable != nil {
		current, err := captureAppUpdateOrigin(version)
		if err != nil || !appUpdateSameOrigin(origin, current) {
			message("Сеанс изменился до старта загрузки. Повторите обновление вручную.", 0x30)
			return
		}
	}
	if portable != nil {
		current, e := captureAppUpdatePortablePlan()
		if e != nil || !appUpdatePortablePlanEqual(*portable, current) {
			message("Исходный EXE перемещён или изменился. Обновление отменено.", 0x30)
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	appUpdateDownloadCancel = cancel
	appUpdateDownloadPortablePlan = portable
	downloadSize := r.release.downloadSize()
	appUpdateDownloadTotal, appUpdateDownloadBytes = downloadSize, 0
	appUpdateDownloadVerifying = false
	appUpdateDownloadOrigin = origin
	log("Скачивается подписанное обновление XProxy " + version + ".")
	w := win
	go func() {
		lastBucket := int64(-1)
		stage, mode, err := createAppUpdateStage(ctx, trust, *r.release, func(n int64) {
			bucket := n * 20 / downloadSize
			if bucket != lastBucket {
				lastBucket = bucket
				call("PostMessageW", w, wmAppUpdate, appUpdateMessageProgress, uintptr(n))
			}
		}, func() { call("PostMessageW", w, wmAppUpdate, appUpdateMessageVerify, 0) })
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		postAppUpdate(w, appUpdateResult{release: r.release, stage: stage, mode: mode, err: err, download: true})
	}()
}

type appUpdateNextStep uint8

const (
	appUpdateAbort appUpdateNextStep = iota
	appUpdateStopThenInstall
	appUpdateInstallDisconnected
	appUpdateDeliverPortable
)

func chooseAppUpdateNextStep(result appUpdateResult, origin, current appUpdateOrigin, snapshotErr error, exiting bool) appUpdateNextStep {
	if exiting || result.err != nil || result.stage == "" || result.release == nil ||
		!appIsNewer(result.release.Version, appVersion) {
		return appUpdateAbort
	}
	if result.mode == appUpdatePortableMode && !result.portableAutomatic {
		return appUpdateDeliverPortable
	}
	if (result.mode != appUpdateReplaceMode && !(result.mode == appUpdatePortableMode && result.portableAutomatic)) || snapshotErr != nil || !appUpdateSameOrigin(origin, current) {
		return appUpdateAbort
	}
	if origin.run != nil {
		return appUpdateStopThenInstall
	}
	return appUpdateInstallDisconnected
}

func applyDownloadedAppUpdate(h uintptr, r appUpdateResult) {
	// The worker may have posted success just before the user clicked Cancel.
	// An accepted UI cancellation still wins; clean any prepared stage below.
	if appUpdateDownloadCancelRequested {
		r.err = context.Canceled
	}
	if appUpdateDownloadCancel != nil {
		appUpdateDownloadCancel()
		appUpdateDownloadCancel = nil
	}
	origin := appUpdateDownloadOrigin
	portable := appUpdateDownloadPortablePlan
	appUpdateDownloadPortablePlan = nil
	r.portableAutomatic = portable != nil
	appUpdateDownloadOrigin = appUpdateOrigin{}
	appUpdateDownloadBytes, appUpdateDownloadTotal = 0, 0
	appUpdateDownloadVerifying, appUpdateDownloadCancelRequested = false, false
	p := appUpdatePrepared{stage: r.stage, mode: r.mode, origin: origin, portable: portable}
	if exitRequested {
		p.clean()
		exitApp()
		return
	}
	if r.err != nil {
		p.clean()
		log("Обновление XProxy не установлено. Установленная версия не менялась.")
		if r.err == context.Canceled {
			log("Загрузка отменена; обновление можно запустить снова из настроек.")
		} else {
			message("Обновление не подготовлено: "+r.err.Error()+". Установленная версия не менялась.", 0x30)
		}
		return
	}
	var current appUpdateOrigin
	var err error
	if (r.mode != appUpdatePortableMode || r.portableAutomatic) && r.release != nil && r.stage != "" {
		current, err = captureAppUpdateOrigin(r.release.Version)
		if err == nil && portable != nil {
			plan, e := captureAppUpdatePortablePlan()
			if e != nil || !appUpdatePortablePlanEqual(*portable, plan) {
				err = errAppUpdateSessionChanged
			}
		}
	}
	step := chooseAppUpdateNextStep(r, origin, current, err, exitRequested)
	if step != appUpdateAbort {
		if e := snapshotSettingsBeforeUpdate(r.release.Version); e != nil {
			p.clean()
			message("Обновление отменено: не удалось сохранить проверенную резервную копию настроек. "+e.Error(), 0x30)
			return
		}
		if step != appUpdateDeliverPortable {
			if e := validateAppUpdateProfileIntegrity(origin.integrity); e != nil {
				p.clean()
				message("Обновление отменено: настройки изменились. "+e.Error(), 0x30)
				return
			}
		}
	}
	switch step {
	case appUpdateDeliverPortable:
		log("Переносной XProxy " + r.release.Version + " скачан и проверен. Текущая версия не менялась.")
		showAppUpdatePortableReady(p.stage, false)
	case appUpdateAbort:
		p.clean()
		log("Обновление отменено: сеанс или настройки изменились.")
		message("Обновление не установлено: "+errAppUpdateSessionChanged.Error()+".", 0x30)
	case appUpdateStopThenInstall:
		// The package has passed signature, hash, and x64 validation. Only
		// now run the same recovery/stop path as ordinary Disconnect.
		appUpdateStopping = &p
		task(func() taskResult { return stopCurrentSession(origin.run, false) })
	case appUpdateInstallDisconnected:
		applyPreparedAppUpdate(h, p)
	}
}

func (p appUpdatePrepared) clean() {
	if p.stage == "" {
		return
	}
	if p.mode == appUpdatePortableMode {
		appUpdateRemovePortableStage(p.stage)
	} else if p.mode == appUpdateReplaceMode {
		appUpdateRemoveStage(p.stage)
	}
}

// Called after the UI has applied the result of the ordinary stop operation.
func appUpdateStopped(h uintptr, r taskResult) bool {
	p := appUpdateStopping
	if p == nil {
		return false
	}
	appUpdateStopping = nil
	if exitRequested || r.err != nil || !r.stopped || active != nil || hasJournal() || anyFilterComponentUpdatePending() || browserProxyShuttingDown.Load() {
		p.clean()
		status()
		if r.err != nil {
			exitRequested = false
			journalLine("Обновление отменено: остановка текущего сеанса не завершена.", true)
			message("Обновление отменено. Не удалось завершить восстановление прежней конфигурации. Повторите «Отключить» перед обновлением.", 0x10)
		} else if !exitRequested {
			message("Обновление отменено: настройки прежнего сеанса требуют проверки.", 0x30)
		}
		if exitRequested && r.err == nil {
			exitApp()
		}
		return true
	}
	applyPreparedAppUpdate(h, *p)
	return true
}

func applyPreparedAppUpdate(h uintptr, p appUpdatePrepared) {
	if active != nil || hasJournal() || anyFilterComponentUpdatePending() || locked || exitRequested || browserProxyShuttingDown.Load() {
		p.clean()
		if exitRequested {
			exitApp()
		}
		return
	}
	var err error
	if err = validateAppUpdateProfileIntegrity(p.origin.integrity); err == nil {
		if p.portable != nil {
			err = startAppUpdatePortableInstaller(p.stage, p.origin, *p.portable)
		} else {
			err = startAppUpdateInstaller(p.stage, p.mode, p.origin.resume, p.origin.integrity)
		}
	}
	if err != nil {
		p.clean()
		log("Обновление XProxy не установлено.")
		status()
		text := fmt.Sprintf("Не удалось запустить установщик: %v. Текущая версия не изменена.", err)
		if p.origin.run != nil {
			text += " Прокси отключён; нажмите «Подключить», чтобы восстановить сеанс."
		}
		message(text, 0x10)
		return
	}
	call("DestroyWindow", h)
}
