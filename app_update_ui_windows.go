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

var appUpdateResults = make(chan appUpdateResult, 1)

// All flags and the candidate are owned by the UI thread.
var appUpdateCheckPending, appUpdateManual, appUpdateDownloading bool
var appUpdateAvailable *appRelease
var appUpdateNotifiedVersion string

func appUpdateMenuItem() menuItem {
	label := "Проверить обновления XProxy…"
	switch {
	case appUpdateDownloading:
		label = "Скачивание обновления XProxy…"
	case appUpdateCheckPending:
		label = "Проверка обновлений XProxy…"
	case appUpdateAvailable != nil:
		label = "Обновить XProxy до " + appUpdateAvailable.Version + "…"
	}
	i := item(idAppUpdate, label)
	if appUpdateDownloading {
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
	if appUpdateDownloading {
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
		appUpdateDownloading, busy = false, false
		if r.err == nil && (active != nil || hasJournal() || locked) {
			r.err = fmt.Errorf("приложение больше не готово к обновлению")
		}
		if r.err == nil {
			r.err = startAppUpdateInstaller(r.stage, r.mode)
		}
		if r.err == nil {
			call("DestroyWindow", h)
			return
		}
		if r.stage != "" {
			appUpdateRemoveStage(r.stage)
		}
		log("Обновление XProxy не установлено.")
		status()
		message("Обновление XProxy не установлено: "+r.err.Error()+". Текущая версия не изменена.", 0x10)
		if exitRequested {
			exitApp()
		}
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
	if !manual {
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
	if busy || locked || active != nil || hasJournal() {
		message("Доступен XProxy "+r.release.Version+". Отключите текущий сеанс и повторите обновление.", 0x40)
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
	msg := "Установить подписанную версию XProxy " + r.release.Version + "? Приложение перезапустится без автоподключения."
	if !strings.EqualFold(ownExe, base+"\\"+appUpdateInstalledName) {
		msg += "\n\nНовая версия будет установлена в Program Files\\XProxyApp. Исходный EXE останется на месте."
	}
	if message(msg, 0x124) != 6 || busy || locked || active != nil || hasJournal() {
		return
	}
	appUpdateDownloading, busy = true, true
	status()
	log("Скачивается подписанное обновление XProxy " + r.release.Version + ".")
	w := win
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		stage, mode, err := createAppUpdateStage(ctx, trust, *r.release)
		postAppUpdate(w, appUpdateResult{stage: stage, mode: mode, err: err, download: true})
	}()
}
