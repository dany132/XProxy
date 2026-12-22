//go:build windows

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	appSetupWizardClass     = "XProxySetupWizard.1"
	appSetupWizardTitle     = "Установка XProxy"
	appSetupWizardBack      = 8201
	appSetupWizardNext      = 8202
	appSetupWizardCommit    = 8203
	appSetupWizardFinish    = 8204
	appSetupWizardFolder    = 8205
	appSetupWizardCancel    = 2
	appSetupWizardHeading   = 8210
	appSetupWizardBody      = 8211
	appSetupWizardPath      = 8212
	appSetupWizardStageText = 8213
	appSetupWizardProgress  = 8214
	appSetupWizardShortcut  = 8215
	appSetupWizardDetails   = 8216
	appSetupWizardStep      = 8217
	appSetupWizardLine      = 8218
	appSetupWizardPathLabel = 8219

	appSetupWizardEvent   = 0x8000 + 0x1C0 // WM_APP
	appSetupWizardTimer   = 1
	appSetupWizardStyle   = 0x02CA0000 // WS_CLIPCHILDREN | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
	appSetupWizardExStyle = 0x00010001 // WS_EX_CONTROLPARENT | WS_EX_DLGMODALFRAME
	appSetupWizardClientW = 804
	appSetupWizardClientH = 492
)

type appSetupWizardPage uint8

const (
	appSetupWizardWelcome appSetupWizardPage = iota
	appSetupWizardLocation
	appSetupWizardReview
	appSetupWizardInstalling
	appSetupWizardDone
	appSetupWizardFailed
)

type appSetupWizardAction uint8

const (
	appSetupWizardNone appSetupWizardAction = iota
	appSetupWizardRender
	appSetupWizardRun
	appSetupWizardClose
	appSetupWizardShowFolder
)

type appSetupWizardNavigation struct{ page appSetupWizardPage }

// A distinct commit command, accepted only on Review, prevents a queued Next
// from authorizing installation. All paths that close the HWND use this gate.
func (n *appSetupWizardNavigation) command(id int) appSetupWizardAction {
	if n.page == appSetupWizardInstalling {
		return appSetupWizardNone
	}
	switch id {
	case appSetupWizardCancel:
		return appSetupWizardClose
	case appSetupWizardNext:
		if n.page == appSetupWizardWelcome || n.page == appSetupWizardLocation {
			n.page++
			return appSetupWizardRender
		}
	case appSetupWizardBack:
		if n.page == appSetupWizardLocation || n.page == appSetupWizardReview {
			n.page--
			return appSetupWizardRender
		}
	case appSetupWizardCommit:
		if n.page == appSetupWizardReview {
			n.page = appSetupWizardInstalling
			return appSetupWizardRun
		}
	case appSetupWizardFinish:
		if n.page == appSetupWizardDone || n.page == appSetupWizardFailed {
			return appSetupWizardClose
		}
	case appSetupWizardFolder:
		if n.page == appSetupWizardDone {
			return appSetupWizardShowFolder
		}
	}
	return appSetupWizardNone
}

func (n *appSetupWizardNavigation) complete(err error) {
	if n.page != appSetupWizardInstalling {
		return
	}
	if err != nil {
		n.page = appSetupWizardFailed
	} else {
		n.page = appSetupWizardDone
	}
}

func appSetupWizardFit(w, h, dpi int) int {
	return appSetupWizardFitFor(w, h, dpi, appSetupWizardClientW)
}

func appSetupWizardStageTitle(stage appSetupWizardStage) string {
	switch stage {
	case appSetupStageVerify:
		return "Проверка подписи и установочных файлов…"
	case appSetupStagePrepare:
		return "Подготовка защищённой папки установки…"
	case appSetupStageFiles:
		return "Копирование файлов XProxy…"
	case appSetupStageRegister:
		return "Регистрация приложения и ярлыка…"
	case appSetupStageLauncher:
		return "Подготовка деинсталлятора Uninstall.exe…"
	default:
		return "Выполняется установка…"
	}
}

type appSetupWizardCompletion struct {
	result appSetupWizardResult
	err    error
}

type appSetupWizard struct {
	hwnd                    uintptr
	controls                map[int]uintptr
	info                    appSetupWizardInfo
	install                 appSetupWizardInstall
	options                 appSetupWizardOptions
	nav                     appSetupWizardNavigation
	stages                  chan appSetupWizardStage
	completion              chan appSetupWizardCompletion
	finished                appSetupWizardCompletion
	stageLabel              string
	closed, ready           bool
	defaultID               int
	lastScale               int
	fonts                   [6]uintptr
	designLayout            appSetupWizardGeometry
	designPalette           appSetupWizardPalette
	designBrushes           map[uintptr]uintptr
	designButtons           map[int]bool
	marquee, nativeProgress bool
	activityFrame           int
}

var (
	appSetupWizardClassOnce    sync.Once
	appSetupWizardClassErr     error
	appSetupWizardProgressOnce sync.Once
	appSetupWizardProgressV6   bool
	appSetupWizardInstances    sync.Map
	appSetupWizardProc         = syscall.NewCallback(appSetupWizardWindowProc)
)

func runAppSetupWizard(info appSetupWizardInfo, install appSetupWizardInstall) error {
	if install == nil || info.Destination == "" {
		return errors.New("Мастер установки XProxy не получил настройки запуска")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if setDPI := user.NewProc("SetThreadDpiAwarenessContext"); setDPI.Find() == nil {
		if previous, _, _ := setDPI.Call(^uintptr(3)); previous != 0 { // PER_MONITOR_AWARE_V2 = -4
			defer setDPI.Call(previous)
		}
	}
	w, err := newAppSetupWizard(info, install)
	if err != nil {
		return err
	}
	defer w.dispose()
	call("ShowWindow", w.hwnd, 5)
	call("UpdateWindow", w.hwnd)
	w.focusDefault()
	for !w.closed {
		var m msg
		result := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if result <= 0 {
			// A foreign WM_QUIT/GUI error is not permission to interrupt
			// an already-authorized installation transaction.
			if w.nav.page == appSetupWizardInstalling {
				w.finished = <-w.completion
				w.nav.complete(w.finished.err)
			}
			if result < 0 {
				return errors.New("Не удалось обработать события мастера установки")
			}
			break
		}
		// Holding Enter on one page must not activate a control on the next.
		if m.Message == 0x0100 && m.WParam == 0x0D && m.LParam&(1<<30) != 0 &&
			(m.Hwnd == w.hwnd || call("IsChild", w.hwnd, m.Hwnd) != 0) {
			continue
		}
		if call("IsDialogMessageW", w.hwnd, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	return nil
}

func newAppSetupWizard(info appSetupWizardInfo, install appSetupWizardInstall) (*appSetupWizard, error) {
	appSetupWizardClassOnce.Do(func() {
		instance := moduleHandle()
		icon := call("LoadIconW", instance, 101)
		if icon == 0 {
			icon = call("LoadIconW", 0, 32512)
		}
		c := wndClass{WndProc: appSetupWizardProc, Instance: instance, Icon: icon, SmallIcon: icon,
			Cursor: call("LoadCursorW", 0, 32512), Background: 6, ClassName: utf(appSetupWizardClass)}
		c.Size = uint32(unsafe.Sizeof(c))
		if call("RegisterClassExW", uintptr(unsafe.Pointer(&c))) == 0 {
			appSetupWizardClassErr = errors.New("Не удалось зарегистрировать окно мастера установки")
		}
	})
	if appSetupWizardClassErr != nil {
		return nil, appSetupWizardClassErr
	}
	w := &appSetupWizard{info: info, install: install, controls: make(map[int]uintptr),
		options: appSetupWizardOptions{StartMenuShortcut: info.StartMenuAvailable},
		stages:  make(chan appSetupWizardStage, 16), completion: make(chan appSetupWizardCompletion, 1)}
	dpi := systemDPI()
	x, y, width, height := appSetupWizardBounds(dpi, nil)
	w.hwnd = call("CreateWindowExW", appSetupWizardExStyle, uintptr(unsafe.Pointer(utf(appSetupWizardClass))),
		uintptr(unsafe.Pointer(utf(appSetupWizardTitle))), appSetupWizardStyle, uintptr(x), uintptr(y),
		uintptr(width), uintptr(height), 0, 0, moduleHandle(), 0)
	if w.hwnd == 0 {
		return nil, errors.New("Не удалось открыть окно мастера установки")
	}
	appSetupWizardInstances.Store(w.hwnd, w)
	w.designPalette = appSetupWizardGetPalette()
	if initial := mainWindowDPI(w.hwnd); initial != dpi {
		hint := windowRect{left: int32(x), top: int32(y), right: int32(x + width), bottom: int32(y + height)}
		x, y, width, height = appSetupWizardBounds(initial, &hint)
		call("SetWindowPos", w.hwnd, 0, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0x14)
	}
	if err := w.createControls(); err != nil {
		w.dispose()
		return nil, err
	}
	if call("SetTimer", w.hwnd, appSetupWizardTimer, 125, 0) == 0 {
		w.dispose()
		return nil, errors.New("Не удалось открыть канал состояния установщика")
	}
	w.ready = true
	w.render()
	return w, nil
}

func appSetupWizardBounds(dpi int, hint *windowRect) (x, y, width, height int) {
	var cursor point
	r := windowRect{}
	if hint != nil {
		r = *hint
	} else if call("GetCursorPos", uintptr(unsafe.Pointer(&cursor))) != 0 {
		r = windowRect{left: cursor.X, top: cursor.Y, right: cursor.X + 1, bottom: cursor.Y + 1}
	}
	monitor := call("MonitorFromRect", uintptr(unsafe.Pointer(&r)), 2)
	type monitorInfo struct {
		size          uint32
		monitor, work windowRect
		flags         uint32
	}
	var mi monitorInfo
	mi.size = uint32(unsafe.Sizeof(mi))
	if monitor == 0 || call("GetMonitorInfoW", monitor, uintptr(unsafe.Pointer(&mi))) == 0 {
		if call("SystemParametersInfoW", 0x30, 0, uintptr(unsafe.Pointer(&mi.work)), 0) == 0 {
			mi.work = windowRect{right: 800, bottom: 600}
		}
	}
	workW, workH := int(mi.work.right-mi.work.left), int(mi.work.bottom-mi.work.top)
	frame := windowRect{}
	ok := uintptr(0)
	if adjust := user.NewProc("AdjustWindowRectExForDpi"); adjust.Find() == nil {
		ok, _, _ = adjust.Call(uintptr(unsafe.Pointer(&frame)), appSetupWizardStyle, 0, appSetupWizardExStyle, uintptr(dpi))
	}
	if ok == 0 {
		call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), appSetupWizardStyle, 0, appSetupWizardExStyle)
	}
	frameW, frameH := int(frame.right-frame.left), int(frame.bottom-frame.top)
	clientW, clientH := appSetupWizardClientSize(workW-frameW-16, workH-frameH-16, dpi)
	width, height = clientW+frameW, clientH+frameH
	if hint != nil {
		x = max(int(mi.work.left), min(int(hint.left), int(mi.work.right)-width))
		y = max(int(mi.work.top), min(int(hint.top), int(mi.work.bottom)-height))
	} else {
		x = int(mi.work.left) + (workW-width)/2
		y = int(mi.work.top) + (workH-height)/2
	}
	return
}

func appSetupWizardInitNativeProgress() bool {
	appSetupWizardProgressOnce.Do(func() {
		system32, err := externalFilterSystemDir()
		if err != nil {
			return
		}
		// Setup is elevated. The only optional DLL is resolved explicitly
		// under the Windows system directory, never in the launch directory.
		path := filepath.Join(system32, "comctl32.dll")
		handle, _, _ := kernel.NewProc("LoadLibraryExW").Call(uintptr(unsafe.Pointer(utf(path))), 0, 0x800) // LOAD_LIBRARY_SEARCH_SYSTEM32
		if handle == 0 {
			return
		}
		init, err1 := syscall.GetProcAddress(syscall.Handle(handle), "InitCommonControlsEx")
		version, err2 := syscall.GetProcAddress(syscall.Handle(handle), "DllGetVersion")
		options := [2]uint32{8, 0x20} // ICC_PROGRESS_CLASS
		info := [5]uint32{20}
		if err1 == nil && err2 == nil {
			ok, _, _ := syscall.SyscallN(init, uintptr(unsafe.Pointer(&options[0])))
			hr, _, _ := syscall.SyscallN(version, uintptr(unsafe.Pointer(&info[0])))
			appSetupWizardProgressV6 = ok != 0 && int32(hr) >= 0 && info[1] >= 6
		}
		runtime.KeepAlive(options)
		runtime.KeepAlive(info)
		if !appSetupWizardProgressV6 {
			kernel.NewProc("FreeLibrary").Call(handle)
		}
		// On success the class stays registered for the lifetime of Setup.
	})
	return appSetupWizardProgressV6
}

func (w *appSetupWizard) createControls() error {
	const (
		child  = 0x40000000
		tab    = 0x00010000
		border = 0x00000200 // WS_EX_CLIENTEDGE
	)
	type item struct {
		id          int
		class, text string
		style, ex   uintptr
	}
	items := []item{
		{appSetupWizardStep, "STATIC", "", child, 0},
		{appSetupWizardHeading, "STATIC", "", child, 0},
		{appSetupWizardBody, "STATIC", "", child | 0x80, 0}, // SS_NOPREFIX
		{appSetupWizardPathLabel, "STATIC", "Папка установки", child, 0},
		{appSetupWizardPath, "EDIT", w.info.Destination, child | tab | 0x0880, border},        // ES_READONLY | ES_AUTOHSCROLL
		{appSetupWizardShortcut, "BUTTON", "Создать ярлык в меню «Пуск»", child | tab | 3, 0}, // BS_AUTOCHECKBOX
		{appSetupWizardStageText, "STATIC", "", child, 0},
		{appSetupWizardProgress, "msctls_progress32", "", child | 8, 0},       // PBS_MARQUEE
		{appSetupWizardDetails, "EDIT", "", child | tab | 0x00200844, border}, // ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL
		{appSetupWizardBrandName, "STATIC", "XProxy", child | 0x80, 0},
		{appSetupWizardBrandMeta, "STATIC", "Windows x64", child | 0x80, 0},
		{appSetupWizardRailTitle, "STATIC", "МАСТЕР УСТАНОВКИ", child | 0x80, 0},
		{appSetupWizardRailStart, "STATIC", "Начало", child | 0x80, 0},
		{appSetupWizardRailOptions, "STATIC", "Параметры", child | 0x80, 0},
		{appSetupWizardRailReview, "STATIC", "Подтверждение", child | 0x80, 0},
		{appSetupWizardRailInstall, "STATIC", "Установка", child | 0x80, 0},
		{appSetupWizardRailFinish, "STATIC", "Завершение", child | 0x80, 0},
		{appSetupWizardRailVersion, "STATIC", "Версия " + w.info.Version, child | 0x80, 0},
		{appSetupWizardBack, "BUTTON", "Назад", child | tab, 0},
		{appSetupWizardNext, "BUTTON", "Далее", child | tab, 0},
		{appSetupWizardCommit, "BUTTON", "Установить", child | tab, 0},
		{appSetupWizardFolder, "BUTTON", "Открыть папку", child | tab, 0},
		{appSetupWizardFinish, "BUTTON", "Готово", child | tab, 0},
		{appSetupWizardCancel, "BUTTON", "Отмена", child | tab, 0},
	}
	w.nativeProgress = appSetupWizardInitNativeProgress()
	create := func(i item) uintptr {
		return call("CreateWindowExW", i.ex, uintptr(unsafe.Pointer(utf(i.class))),
			uintptr(unsafe.Pointer(utf(i.text))), i.style, 0, 0, 1, 1, w.hwnd, uintptr(i.id), moduleHandle(), 0)
	}
	for _, i := range items {
		var h uintptr
		if i.id == appSetupWizardProgress {
			if w.nativeProgress {
				h = create(i)
			}
			if h == 0 {
				w.nativeProgress = false
				i.class, i.style = "STATIC", child|0x0D // SS_OWNERDRAW
				h = create(i)
			}
		} else {
			h = create(i)
		}
		if h == 0 {
			return errors.New("Не удалось создать элементы окна мастера установки")
		}
		w.controls[i.id] = h
		w.styleNativeButton(i.id, h)
	}
	if w.options.StartMenuShortcut {
		call("SendMessageW", w.controls[appSetupWizardShortcut], 0x00F1, 1, 0) // BM_SETCHECK
	}
	return nil
}

func (w *appSetupWizard) dispose() {
	if !w.closed {
		call("DestroyWindow", w.hwnd)
	}
	appSetupWizardInstances.Delete(w.hwnd)
	w.freeDesignBrushes()
	for _, f := range w.fonts {
		if f != 0 {
			gdi.NewProc("DeleteObject").Call(f)
		}
	}
}

func (w *appSetupWizard) layout() {
	if !w.ready {
		return
	}
	var r windowRect
	if call("GetClientRect", w.hwnd, uintptr(unsafe.Pointer(&r))) == 0 || r.right <= 0 || r.bottom <= 0 {
		return
	}
	w.applyDesign(appSetupWizardLayoutFor(int(r.right), int(r.bottom), mainWindowDPI(w.hwnd),
		w.nav.page, w.finished.result.Warning != ""))
}

func (w *appSetupWizard) applyDesign(g appSetupWizardGeometry) {
	w.designLayout = g
	for id, box := range g.boxes {
		if h := w.controls[id]; h != 0 {
			call("MoveWindow", h, uintptr(box.left), uintptr(box.top), uintptr(max(1, box.right-box.left)), uintptr(max(1, box.bottom-box.top)), 0)
		}
	}
	w.designShowBrand()
	w.applyFonts(g.scale)
	// Redraw the full structure and its native controls as a single pass.
	call("RedrawWindow", w.hwnd, 0, 0, 0x0081) // RDW_INVALIDATE | RDW_ALLCHILDREN
}

func (w *appSetupWizard) applyFonts(scale int) {
	if scale == w.lastScale {
		return
	}
	w.lastScale = scale
	old := w.fonts
	for i, px := range []int{16, 30, 13, 26, 14, 12} {
		weight := uintptr(400)
		if i == 1 || i == 2 || i == 3 {
			weight = 600
		}
		f, _, _ := gdi.NewProc("CreateFontW").Call(uintptr(-max(1, px*scale/1000)), 0, 0, 0, weight,
			0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf("Segoe UI"))))
		w.fonts[i] = f
	}
	for id, h := range w.controls {
		if h == 0 {
			continue
		}
		index := 0
		switch id {
		case appSetupWizardHeading:
			index = 1
		case appSetupWizardStep, appSetupWizardPathLabel, appSetupWizardRailTitle:
			index = 2
		case appSetupWizardBrandName:
			index = 3
		case appSetupWizardRailStart, appSetupWizardRailOptions, appSetupWizardRailReview, appSetupWizardRailInstall, appSetupWizardRailFinish:
			index = 4
		case appSetupWizardBrandMeta, appSetupWizardRailVersion:
			index = 5
		}
		font := w.fonts[index]
		if font == 0 {
			font, _, _ = gdi.NewProc("GetStockObject").Call(17) // DEFAULT_GUI_FONT
		}
		call("SendMessageW", h, 0x0030, font, 1) // WM_SETFONT
	}
	for _, f := range old {
		if f != 0 {
			gdi.NewProc("DeleteObject").Call(f)
		}
	}
}

func (w *appSetupWizard) label(id int, text string) {
	if h := w.controls[id]; h != 0 {
		call("SetWindowTextW", h, uintptr(unsafe.Pointer(utf(strings.ReplaceAll(text, "\x00", "")))))
	}
}

func (w *appSetupWizard) show(id int, visible bool) {
	if h := w.controls[id]; h != 0 {
		if visible {
			call("ShowWindow", h, 5)
		} else {
			call("ShowWindow", h, 0)
		}
	}
}

func (w *appSetupWizard) enable(id int, enabled bool) {
	if h := w.controls[id]; h != 0 {
		v := uintptr(0)
		if enabled {
			v = 1
		}
		call("EnableWindow", h, v)
	}
}

func (w *appSetupWizard) primary(id int) {
	if w.defaultID == id {
		return
	}
	if h := w.controls[w.defaultID]; h != 0 {
		call("SendMessageW", h, 0x00F4, 0, 1) // BM_SETSTYLE, BS_PUSHBUTTON
	}
	w.defaultID = id
	if h := w.controls[id]; h != 0 {
		call("SendMessageW", h, 0x00F4, 1, 1) // BS_DEFPUSHBUTTON
	}
}

func (w *appSetupWizard) focusDefault() {
	if call("IsWindowVisible", w.hwnd) == 0 {
		return
	}
	if h := w.controls[w.defaultID]; h != 0 {
		call("SetFocus", h)
	}
}

func (w *appSetupWizard) render() {
	p := w.nav.page
	var title, body, step string
	path, details, stage := "", "", ""
	primary := appSetupWizardNext
	running := p == appSetupWizardInstalling
	switch p {
	case appSetupWizardWelcome:
		step, title = "Шаг 1 из 5 · Начало", "Установка XProxy"
		body = "XProxy " + w.info.Version + " установится как обычное приложение Windows.\r\n\r\nНастройки и профили сохранятся. Ярлык на рабочем столе не создаётся."
	case appSetupWizardLocation:
		step, title = "Шаг 2 из 5 · Параметры", "Папка и ярлыки"
		body = "Windows установит XProxy в защищённую системную папку. Путь можно скопировать из поля ниже."
		if !w.info.StartMenuAvailable {
			body += "\r\nВ этой системе мастер не может безопасно создать ярлык в меню «Пуск»."
		}
		path = w.info.Destination
	case appSetupWizardReview:
		step, title = "Шаг 3 из 5 · Подтверждение", "Всё готово к установке"
		body = "Будет установлена версия " + w.info.Version + ". Профили, настройки и сетевые компоненты останутся без изменений."
		if w.options.StartMenuShortcut {
			body += "\r\nЯрлык в меню «Пуск» будет создан, если Windows позволяет это безопасно."
		} else {
			body += "\r\nНовый ярлык в меню «Пуск» создавать не нужно."
		}
		path = w.info.Destination
		primary = appSetupWizardBack // full consent requires focusing/clicking Install
	case appSetupWizardInstalling:
		step, title = "Шаг 4 из 5 · Установка", "Выполняется установка"
		body = "Дождитесь окончания. Чтобы не прерывать запись файлов, мастер временно отключил кнопку отмены."
		stage, primary = w.stageLabel, 0
	case appSetupWizardDone:
		step, title = "Шаг 5 из 5 · Завершение", "XProxy установлен"
		body = "Программа не запускалась автоматически. "
		if w.finished.result.StartMenuShortcut {
			body += "Откройте XProxy через меню «Пуск» или из папки установки."
		} else {
			body += "Откройте папку установки и запустите XProxy.exe."
		}
		if w.finished.result.Uninstaller != "" {
			body += "\r\nДля удаления можно открыть Uninstall.exe в этой папке."
		}
		details = w.finished.result.Warning
		path = w.finished.result.Destination
		if path == "" {
			path = w.info.Destination
		}
		primary = appSetupWizardFinish
	case appSetupWizardFailed:
		step, title = "Установка остановлена", "Не удалось завершить установку"
		body = "Установка не подтверждена. Устраните причину и снова запустите Setup той же версии. Подробности можно скопировать из поля ниже."
		if w.finished.err != nil {
			details = w.finished.err.Error()
		}
		primary = appSetupWizardFinish
	}
	w.label(appSetupWizardStep, step)
	w.label(appSetupWizardHeading, title)
	w.label(appSetupWizardBody, body)
	w.label(appSetupWizardPath, path)
	w.label(appSetupWizardStageText, stage)
	w.label(appSetupWizardDetails, strings.ReplaceAll(strings.ReplaceAll(details, "\r\n", "\n"), "\n", "\r\n"))
	w.label(appSetupWizardFinish, "Готово")
	if p == appSetupWizardFailed {
		w.label(appSetupWizardFinish, "Закрыть")
	}
	for _, id := range []int{appSetupWizardStep, appSetupWizardHeading, appSetupWizardBody} {
		w.show(id, true)
	}
	w.show(appSetupWizardPathLabel, path != "")
	w.show(appSetupWizardPath, path != "")
	w.show(appSetupWizardShortcut, p == appSetupWizardLocation && w.info.StartMenuAvailable)
	w.show(appSetupWizardStageText, running)
	w.show(appSetupWizardProgress, running)
	w.show(appSetupWizardDetails, details != "")
	w.show(appSetupWizardBack, p == appSetupWizardLocation || p == appSetupWizardReview)
	w.show(appSetupWizardNext, p == appSetupWizardWelcome || p == appSetupWizardLocation)
	w.show(appSetupWizardCommit, p == appSetupWizardReview)
	w.show(appSetupWizardFolder, p == appSetupWizardDone)
	w.show(appSetupWizardFinish, p == appSetupWizardDone || p == appSetupWizardFailed)
	w.show(appSetupWizardCancel, p <= appSetupWizardInstalling)
	for _, id := range []int{appSetupWizardBack, appSetupWizardNext, appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish, appSetupWizardFolder} {
		w.enable(id, !running)
	}
	if menu := call("GetSystemMenu", w.hwnd, 0); menu != 0 {
		flags := uintptr(0)
		if running {
			flags = 0x1
		}
		call("EnableMenuItem", menu, 0xF060, flags)
		call("DrawMenuBar", w.hwnd)
	}
	if h := w.controls[appSetupWizardProgress]; w.nativeProgress && h != 0 && running != w.marquee {
		value := uintptr(0)
		if running {
			value = 1
		}
		call("SendMessageW", h, 0x040A, value, 35) // PBM_SETMARQUEE
		w.marquee = running
	}
	w.primary(primary)
	w.layout()
	w.focusDefault()
}

func (w *appSetupWizard) perform(id int) {
	if w.nav.page == appSetupWizardLocation && (id == appSetupWizardNext || id == appSetupWizardBack) && w.info.StartMenuAvailable {
		w.options.StartMenuShortcut = call("SendMessageW", w.controls[appSetupWizardShortcut], 0x00F0, 0, 0) == 1 // BM_GETCHECK
	}
	switch w.nav.command(id) {
	case appSetupWizardRender:
		w.render()
	case appSetupWizardRun:
		w.stageLabel = appSetupWizardStageTitle(appSetupStageVerify)
		w.render()
		h, options := w.hwnd, w.options
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			done := appSetupWizardCompletion{}
			defer func() {
				if recover() != nil {
					done = appSetupWizardCompletion{err: errors.New("Мастер получил внутреннюю ошибку. Повторно запустите тот же Setup для проверки или восстановления установки")}
				}
				w.completion <- done
				call("PostMessageW", h, appSetupWizardEvent, 0, 0)
			}()
			done.result, done.err = w.install(options, func(stage appSetupWizardStage) {
				select {
				case w.stages <- stage:
				default:
					// Installation must never wait for the user-interface thread.
				}
				call("PostMessageW", h, appSetupWizardEvent, 0, 0)
			})
		}()
	case appSetupWizardClose:
		call("DestroyWindow", w.hwnd)
	case appSetupWizardShowFolder:
		if err := appSetupWizardOpenFolder(w.info.Destination); err != nil {
			w.finished.result.Warning = strings.TrimSpace(w.finished.result.Warning + "\r\nНе удалось открыть папку автоматически. Скопируйте путь из поля выше.")
			w.render()
		}
	}
}

func (w *appSetupWizard) pump() {
	if w.nav.page != appSetupWizardInstalling {
		return
	}
	// Bound work per dispatch, even if an installer's progress producer is noisy.
	before := w.stageLabel
	for i := 0; i < cap(w.stages); i++ {
		select {
		case stage := <-w.stages:
			w.stageLabel = appSetupWizardStageTitle(stage)
		default:
			i = cap(w.stages)
		}
	}
	if w.stageLabel != before {
		w.label(appSetupWizardStageText, w.stageLabel)
	}
	select {
	case done := <-w.completion:
		w.finished = done
		w.nav.complete(done.err)
		w.render()
	default:
	}
}

func (w *appSetupWizard) drawActivity(d *drawItem) {
	r := d.rect
	w.designRound(d.dc, r, max(2, int(r.bottom-r.top)), w.designPalette.fieldBorder)
	left, right := r.left+2, r.right-2
	if right <= left || r.bottom-r.top < 4 {
		return
	}
	width := right - left
	bar := max(int32(3), width/5)
	offset := int32(w.activityFrame)*(width+bar)/32 - bar
	active := windowRect{left: max(left, left+offset), right: min(right, left+offset+bar), top: r.top + 2, bottom: r.bottom - 2}
	if active.left < active.right {
		w.designRound(d.dc, active, max(2, int(active.bottom-active.top)), w.designPalette.brand)
	}
}

func appSetupWizardWindowProc(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
	value, live := appSetupWizardInstances.Load(hwnd)
	if !live {
		return call("DefWindowProcW", hwnd, uintptr(m), wp, lp)
	}
	w := value.(*appSetupWizard)
	switch m {
	case 0x0002: // WM_DESTROY
		call("KillTimer", hwnd, appSetupWizardTimer)
		w.closed = true
		appSetupWizardInstances.Delete(hwnd)
		return 0
	case 0x0010: // WM_CLOSE / keyboard / caption / automation
		w.perform(appSetupWizardCancel)
		return 0
	case 0x002B: // WM_DRAWITEM: native BUTTON paint / indeterminate progress fallback.
		if lp != 0 {
			d := (*drawItem)(unsafe.Pointer(lp))
			if w.designDrawButton(d, int(wp)) {
				return 1
			}
			if int(wp) == appSetupWizardProgress && !w.nativeProgress {
				w.drawActivity(d)
				return 1
			}
		}
	case 0x000F: // WM_PAINT
		var ps struct {
			dc              uintptr
			erase           int32
			rect            windowRect
			restore, update int32
			reserved        [32]byte
		}
		dc := call("BeginPaint", hwnd, uintptr(unsafe.Pointer(&ps)))
		if dc != 0 {
			w.designDraw(dc)
		}
		call("EndPaint", hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	case 0x0014: // WM_ERASEBKGND: WM_PAINT covers the entire region.
		return 1
	case 0x0318: // WM_PRINTCLIENT: native offscreen capture of this surface.
		if wp != 0 {
			w.designDraw(wp)
		}
		return 0
	case 0x0015, 0x001A, 0x031A: // system colors, high contrast, theme
		w.refreshDesign()
	case 0x0138: // Static labels and native read-only EDIT
		return w.designTextColor(wp, lp, false)
	case 0x0135: // Native BUTTON/checkbox keeps its actual keyboard semantics.
		return w.designTextColor(wp, lp, true)
	case 0x0112: // WM_SYSCOMMAND
		if wp&0xFFF0 == 0xF060 && w.nav.page == appSetupWizardInstalling {
			return 0
		}
	case 0x0111: // WM_COMMAND, BN_CLICKED only
		id := int(wp & 0xFFFF)
		if (wp>>16)&0xFFFF == 0 {
			if id == appSetupWizardCancel && lp == 0 {
				// Esc action from IsDialogMessage, even if Cancel is hidden.
				w.perform(id)
			} else if h := w.controls[id]; h != 0 && (lp == h || lp == 0 && call("GetFocus") == h) &&
				call("IsWindowVisible", h) != 0 && call("IsWindowEnabled", h) != 0 {
				w.perform(id)
			}
			return 0
		}
	case 0x0005: // WM_SIZE
		if wp != 1 {
			w.layout()
		} // SIZE_MINIMIZED
		return 0
	case 0x02E0: // WM_DPICHANGED
		if lp != 0 {
			suggested := (*windowRect)(unsafe.Pointer(lp))
			x, y, width, height := appSetupWizardBounds(int(wp&0xFFFF), suggested)
			call("SetWindowPos", hwnd, 0, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0x14)
		}
		w.layout()
		return 0
	case 0x0400: // DM_GETDEFID used by IsDialogMessageW
		if w.defaultID != 0 {
			return (0x534B << 16) | uintptr(w.defaultID)
		}
		return 0
	case 0x0401: // DM_SETDEFID
		if id := int(wp); id != 0 && w.nav.page != appSetupWizardInstalling {
			switch id {
			case appSetupWizardBack, appSetupWizardNext, appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish, appSetupWizardFolder:
				if h := w.controls[id]; h != 0 && call("IsWindowVisible", h) != 0 && call("IsWindowEnabled", h) != 0 {
					w.primary(id)
				}
			}
		}
		return 1
	case appSetupWizardEvent:
		w.pump()
		return 0
	case 0x0113: // WM_TIMER, also handles a failed PostMessage
		if wp == appSetupWizardTimer {
			if w.nav.page == appSetupWizardInstalling && !w.nativeProgress {
				w.activityFrame = (w.activityFrame + 1) % 32
				call("InvalidateRect", w.controls[appSetupWizardProgress], 0, 0)
			}
			w.pump()
			return 0
		}
	}
	return call("DefWindowProcW", hwnd, uintptr(m), wp, lp)
}

func appSetupWizardOpenFolder(path string) error {
	base, err := appUpdateBasePath()
	if err != nil || !strings.EqualFold(filepath.Clean(path), base) || appUpdateProtectedDir(base, false) != nil {
		return errors.New("Папка установки XProxy не подтверждена")
	}
	// Ask Explorer to display the verified folder. Do not execute XProxy,
	// explorer.exe, commands, or a ShellExecute file association elevated.
	init, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2) // COINIT_APARTMENTTHREADED
	if int32(init) < 0 {
		return errors.New("Не удалось открыть Проводник из мастера")
	}
	defer appUpdateOle.NewProc("CoUninitialize").Call()
	installed := filepath.Join(base, appUpdateInstalledName)
	if appUpdatePathCheck(installed, false) != nil {
		return errors.New("Файл установленного XProxy не подтверждён")
	}
	var pidl uintptr
	hr, _, _ := shell.NewProc("SHParseDisplayName").Call(uintptr(unsafe.Pointer(utf(installed))), 0, uintptr(unsafe.Pointer(&pidl)), 0, 0)
	if int32(hr) < 0 || pidl == 0 {
		return fmt.Errorf("Путь к установленной программе не открыт в Проводнике (0x%08x)", uint32(hr))
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(pidl)
	hr, _, _ = shell.NewProc("SHOpenFolderAndSelectItems").Call(pidl, 0, 0, 0)
	if int32(hr) < 0 {
		return fmt.Errorf("Проводник не открыл папку (0x%08x)", uint32(hr))
	}
	return nil
}
