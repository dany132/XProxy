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

const (
	idComponentUpdates    = 260
	idRevertComponentCore = 261
	wmComponentUpdate     = 0x8058
)

type componentCheckResult struct{ xray, filter componentUpdate }

var componentChecks = make(chan componentCheckResult, 1)

// These flags and summary are owned by the UI thread.
var componentCheckPending, componentCheckManual bool
var componentAvailable bool
var componentAlertKey string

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
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := githubComponentClient(false)
		xout := make(chan componentUpdate, 1)
		go func() { xout <- getComponentUpdate(ctx, c, xrayRepo, coreVersionForUpdate()) }()
		f := getComponentUpdate(ctx, c, filterRepo, filterVersionForUpdate())
		componentChecks <- componentCheckResult{<-xout, f}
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

func componentLine(name string, u componentUpdate) string {
	switch {
	case u.Issue != "":
		return fmt.Sprintf("%s: проверка не завершена (%s).", name, u.Issue)
	case u.Current == "":
		return fmt.Sprintf("%s: официальный релиз %s; установленная версия не определена.", name, u.Latest)
	case u.Found:
		return fmt.Sprintf("%s: %s → %s.", name, u.Current, u.Latest)
	default:
		return fmt.Sprintf("%s: %s; стабильного релиза новее нет.", name, u.Current)
	}
}

func showComponentUpdateResult() {
	r := <-componentChecks
	componentCheckPending = false
	manual := componentCheckManual
	componentCheckManual = false
	var available []string
	if r.xray.Found {
		available = append(available, "Xray "+r.xray.Latest)
	}
	if r.filter.Found {
		available = append(available, "ProxiFyre "+r.filter.Latest)
	}
	componentAvailable = len(available) > 0
	if componentAvailable {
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
	summary := componentLine("Xray", r.xray) + "\n" + componentLine("ProxiFyre", r.filter) +
		"\n\nИсточники: GitHub Releases — XTLS/Xray-core и wiresock/ProxiFyre." +
		"\nGeoSite и GeoIP поставляются вместе с Xray. Драйвер и системные библиотеки автоматически не обновляются."
	if r.filter.Found {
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
