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
var componentCheckPending, componentCheckManual bool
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
	if manual {
		componentCheckManual = true
	}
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
	manual := componentCheckManual
	componentCheckManual = false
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
	if !manual {
		return
	}
	summary := fmt.Sprintf("Xray — установленный комплект: %s.\nЗапущенный Xray: %s.\n%s.\n\nGeoSite: %s.\nGeoIP: %s.\n\nProxiFyre — установлено: %s.\n%s.\n\nДрайвер и системные библиотеки: ручная проверка; автоматическая установка не выполняется.",
		r.local.installed, r.local.running, componentOfferSummary(xrayRepo, r.xray),
		r.local.geosite, r.local.geoip, r.local.filter, componentOfferSummary(filterRepo, r.filter)) +
		"\nИсточники: GitHub Releases — XTLS/Xray-core и wiresock/ProxiFyre."
	if validFilterZipMetadata(r.filter) {
		summary += "\nПроверенный ZIP можно скачать через «Настройки → Подготовить пакет ProxiFyre…». Это не меняет сетевую службу и не устанавливает обновление."
	}
	if !r.xray.installable() {
		if r.xray.Found {
			summary += "\nДля установки Xray из приложения нужен официальный пакет Windows x64 с SHA-256 в метаданных."
		}
		message(summary, 0x40)
		return
	}
	if locked || busy || active != nil || hasJournal() {
		message(summary+"\n\nЧтобы установить новое ядро, отключите сеанс и повторите проверку.", 0x40)
		return
	}
	if message(summary+"\n\nСкачать и проверить Xray "+r.xray.Latest+"? Оно будет использовано при следующем подключении. Если ядро не запустится, XProxy попробует встроенную версию.", 0x124) != 6 {
		return
	}
	update := r.xray
	if locked || busy || active != nil || hasJournal() {
		return
	}
	task(func() taskResult {
		if err := stageComponentCore(update); err != nil {
			return taskResult{err: fmt.Errorf("Обновление Xray не установлено: %w", err)}
		}
		return taskResult{msg: "Xray " + update.Latest + " проверен и готов к следующему подключению. Встроенное ядро сохранено."}
	})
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
