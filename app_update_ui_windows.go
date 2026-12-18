//go:build windows

package main

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const idAppUpdate = 263
const wmAppUpdate = 0x8059

type appUpdateResult struct {
	release     *appRelease
	err         error
	stage, mode string
	download    bool
}

type appUpdatePrepared struct {
	stage, mode string
	origin      appUpdateOrigin
}

var appUpdateResults = make(chan appUpdateResult, 1)

// All flags, snapshots, and pending operations are owned by the UI thread.
var appUpdateCheckPending, appUpdateManual, appUpdatePromptOpen bool
var appUpdateDownloadCancel context.CancelFunc
var appUpdateDownloadOrigin appUpdateOrigin
var appUpdateStopping *appUpdatePrepared
var appUpdateAvailable *appRelease
var appUpdateNotifiedVersion string

func appUpdateMenuItem() menuItem {
	label := "Проверить обновления XProxy…"
	switch {
	case appUpdateDownloadCancel != nil:
		label = "Скачивание обновления XProxy…"
	case appUpdateStopping != nil:
		label = "Установка обновления XProxy…"
	case appUpdateCheckPending:
		label = "Проверка обновлений XProxy…"
	case appUpdateAvailable != nil:
		label = "Обновить XProxy до " + appUpdateAvailable.Version + "…"
	}
	i := item(idAppUpdate, label)
	if appUpdateDownloadCancel != nil || appUpdateStopping != nil || appUpdatePromptOpen {
		i.flags |= 3
	}
	return i
}

func postAppUpdate(w uintptr, r appUpdateResult) {
	appUpdateResults <- r
	call("PostMessageW", w, wmAppUpdate, 0, 0)
}

func startAppUpdateCheck(manual bool) {
	trust, err := configuredAppUpdate()
	if err != nil {
		if manual {
			message(err.Error()+".", 0x40)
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
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		r, err := checkAppRelease(ctx, appUpdateClient(), trust, appVersion)
		postAppUpdate(w, appUpdateResult{release: r, err: err})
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

func showAppUpdateResult(h uintptr) {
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
	if r.release != nil && r.release.Version != appUpdateNotifiedVersion {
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
	origin, err := captureAppUpdateOrigin(version)
	if err != nil {
		message("Обновление не запущено: "+err.Error()+".", 0x30)
		return
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return
	}
	base, err := appUpdateBasePath()
	if err != nil {
		message("Обновление недоступно: "+err.Error()+".", 0x30)
		return
	}
	msg := "Установить подписанную версию XProxy " + version + "? "
	if origin.run != nil {
		msg += "Скачивание не прервёт соединение. После проверки файла XProxy ненадолго отключится, установит обновление, перезапустится и попробует подключиться к прежнему серверу."
	} else {
		msg += "После перезапуска прокси останется отключённым."
	}
	if !strings.EqualFold(ownExe, base+"\\"+appUpdateInstalledName) {
		msg += "\n\nНовая версия будет установлена в Program Files\\XProxyApp. Исходный EXE останется на месте."
	}
	appUpdatePromptOpen = true
	approved := message(msg, 0x124) == 6
	appUpdatePromptOpen = false
	if !approved || exitRequested {
		return
	}
	current, err := captureAppUpdateOrigin(version)
	if err != nil || !appUpdateSameOrigin(origin, current) {
		message("Сеанс изменился до старта загрузки. Повторите обновление вручную.", 0x30)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	appUpdateDownloadCancel = cancel
	appUpdateDownloadOrigin = origin
	log("Скачивается подписанное обновление XProxy " + version + ".")
	w := win
	go func() {
		stage, mode, err := createAppUpdateStage(ctx, trust, *r.release)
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
)

func chooseAppUpdateNextStep(result appUpdateResult, origin, current appUpdateOrigin, snapshotErr error, exiting bool) appUpdateNextStep {
	if exiting || result.err != nil || result.stage == "" || result.release == nil ||
		!appIsNewer(result.release.Version, appVersion) || snapshotErr != nil || !appUpdateSameOrigin(origin, current) {
		return appUpdateAbort
	}
	if origin.run != nil {
		return appUpdateStopThenInstall
	}
	return appUpdateInstallDisconnected
}

func applyDownloadedAppUpdate(h uintptr, r appUpdateResult) {
	if appUpdateDownloadCancel != nil {
		appUpdateDownloadCancel()
		appUpdateDownloadCancel = nil
	}
	origin := appUpdateDownloadOrigin
	appUpdateDownloadOrigin = appUpdateOrigin{}
	p := appUpdatePrepared{stage: r.stage, mode: r.mode, origin: origin}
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
	if r.release != nil && r.stage != "" {
		current, err = captureAppUpdateOrigin(r.release.Version)
	}
	switch chooseAppUpdateNextStep(r, origin, current, err, exitRequested) {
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
	if p.stage != "" {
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
	if exitRequested || r.err != nil || !r.stopped || active != nil || hasJournal() || browserProxyShuttingDown.Load() {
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
	if active != nil || hasJournal() || locked || exitRequested || browserProxyShuttingDown.Load() {
		p.clean()
		if exitRequested {
			exitApp()
		}
		return
	}
	if err := startAppUpdateInstaller(p.stage, p.mode, p.origin.resume); err != nil {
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
