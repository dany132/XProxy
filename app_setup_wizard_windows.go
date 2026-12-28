//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	appSetupWizardClass     = "XProxySetupWizard.2"
	appSetupWizardTitle     = "Установка — XProxy"
	appSetupWizardCommit    = 8203
	appSetupWizardFinish    = 8204
	appSetupWizardCancel    = 2
	appSetupWizardHeading   = 8210
	appSetupWizardBody      = 8211
	appSetupWizardStageText = 8213
	appSetupWizardProgress  = 8214
	appSetupWizardBrowse    = 8220
	appSetupWizardBack      = 8221
	appSetupWizardPath      = 8219
	appSetupWizardLaunch    = 8218
	appSetupWizardShortcut  = 8215
	appSetupWizardDetails   = 8216
	appSetupWizardVersion   = 8217

	appSetupWizardEvent   = 0x8000 + 0x1C0 // WM_APP
	appSetupWizardTimer   = 1
	appSetupWizardStyle   = 0x02CA0000 // WS_CLIPCHILDREN | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
	appSetupWizardExStyle = 0x00010001 // WS_EX_CONTROLPARENT | WS_EX_DLGMODALFRAME
	appSetupWizardClientW = 544
	appSetupWizardClientH = 319
	appSetupWizardFooterY = 261
)

type appSetupWizardPage uint8

const (
	appSetupWizardWelcome appSetupWizardPage = iota
	appSetupWizardDirectory
	appSetupWizardInstalling
	appSetupWizardDone
	appSetupWizardFailed
)

type appSetupWizardAction uint8

const (
	appSetupWizardNone appSetupWizardAction = iota
	appSetupWizardNavigate
	appSetupWizardRun
	appSetupWizardClose
)

type appSetupWizardNavigation struct{ page appSetupWizardPage }

// Opening the wizard or changing the checkbox is not permission to install.
// Only the Install command on the directory screen starts one transaction.
func (n *appSetupWizardNavigation) command(id int) appSetupWizardAction {
	if n.page == appSetupWizardInstalling {
		return appSetupWizardNone
	}
	switch id {
	case appSetupWizardCancel:
		return appSetupWizardClose
	case appSetupWizardBack:
		if n.page == appSetupWizardDirectory {
			n.page = appSetupWizardWelcome
			return appSetupWizardNavigate
		}
	case appSetupWizardCommit:
		if n.page == appSetupWizardWelcome {
			n.page = appSetupWizardDirectory
			return appSetupWizardNavigate
		}
		if n.page == appSetupWizardDirectory {
			n.page = appSetupWizardInstalling
			return appSetupWizardRun
		}
	case appSetupWizardFinish:
		if n.page == appSetupWizardDone || n.page == appSetupWizardFailed {
			return appSetupWizardClose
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
	return max(1, min(max(96, dpi)*1000/96, w*1000/appSetupWizardClientW, h*1000/appSetupWizardClientH))
}

type appSetupWizardGeometry struct {
	scale, dx, dy int
}

func appSetupWizardClientGeometry(width, height, dpi int) appSetupWizardGeometry {
	g := appSetupWizardGeometry{scale: appSetupWizardFit(width, height, dpi)}
	g.dx = (width - g.size(appSetupWizardClientW)) / 2
	g.dy = (height - g.size(appSetupWizardClientH)) / 2
	return g
}

func (g appSetupWizardGeometry) size(value int) int { return value * g.scale / 1000 }
func (g appSetupWizardGeometry) x(value int) int    { return g.dx + g.size(value) }
func (g appSetupWizardGeometry) y(value int) int    { return g.dy + g.size(value) }

func appSetupWizardStageTitle(stage appSetupWizardStage) string {
	switch stage {
	case appSetupStageVerify:
		return "Проверка подписи и установочных файлов…"
	case appSetupStagePrepare:
		return "Подготовка защищённой папки установки…"
	case appSetupStageFiles:
		return "Копирование файлов XProxy…"
	case appSetupStageRegister:
		return "Регистрация XProxy в Windows…"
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
	fonts                   [3]uintptr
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
		// Enter activates only an actually focused action button, never the
		// installer just because the dialog appeared, and ignores key repeat.
		if m.Message == 0x0100 && (m.WParam == 0x0D || m.WParam == 0x1B) &&
			(m.Hwnd == w.hwnd || call("IsChild", w.hwnd, m.Hwnd) != 0) {
			if m.LParam&(1<<30) == 0 {
				if m.WParam == 0x1B {
					w.perform(appSetupWizardCancel)
				} else {
					w.perform(w.enterFrom(call("GetFocus")))
				}
			}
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
	scale := appSetupWizardFit(workW-frameW-16, workH-frameH-16, dpi)
	width = appSetupWizardClientW*scale/1000 + frameW
	height = appSetupWizardClientH*scale/1000 + frameH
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
		{appSetupWizardVersion, "STATIC", "", child | 0x80, 0}, // SS_NOPREFIX
		{appSetupWizardHeading, "STATIC", "", child | 0x80, 0},
		{appSetupWizardBody, "STATIC", "", child | 0x80, 0},
		{appSetupWizardPath, "EDIT", infoPath043(w.info.Destination), child | tab | 0x80, border},
		{appSetupWizardBrowse, "BUTTON", "Обзор…", child | tab, 0},
		{appSetupWizardBack, "BUTTON", "< Назад", child | tab, 0},
		{appSetupWizardLaunch, "BUTTON", "Запустить XProxy после установки", child | tab | 3, 0},
		{appSetupWizardShortcut, "BUTTON", "Создать ярлык на рабочем столе", child | tab | 3, 0},
		{appSetupWizardStageText, "STATIC", "", child | 0x80, 0},
		{appSetupWizardProgress, "msctls_progress32", "", child | 8, 0},       // PBS_MARQUEE
		{appSetupWizardDetails, "EDIT", "", child | tab | 0x00200844, border}, // ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL
		{appSetupWizardCommit, "BUTTON", "Установить", child | tab, 0},
		{appSetupWizardCancel, "BUTTON", "Отмена", child | tab, 0},
		{appSetupWizardFinish, "BUTTON", "Готово", child | tab, 0},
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
	}
	// The zero backend option stays false. These UI defaults are sampled
	// when the user presses Finish.
	call("SendMessageW", w.controls[appSetupWizardLaunch], 0x00F1, 1, 0)
	call("SendMessageW", w.controls[appSetupWizardShortcut], 0x00F1, 1, 0) // BM_SETCHECK
	return nil
}

func (w *appSetupWizard) dispose() {
	if !w.closed {
		call("DestroyWindow", w.hwnd)
	}
	appSetupWizardInstances.Delete(w.hwnd)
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
	if call("GetClientRect", w.hwnd, uintptr(unsafe.Pointer(&r))) == 0 {
		return
	}
	g := appSetupWizardClientGeometry(int(r.right), int(r.bottom), mainWindowDPI(w.hwnd))
	move := func(id, x, y, cw, ch int) {
		if h := w.controls[id]; h != 0 {
			call("MoveWindow", h, uintptr(g.x(x)), uintptr(g.y(y)), uintptr(max(1, g.size(cw))), uintptr(max(1, g.size(ch))), 1)
		}
	}
	move(appSetupWizardHeading, 24, 11, 414, 21)
	move(appSetupWizardVersion, 40, 33, 416, 20)
	if w.nav.page == appSetupWizardDirectory {
		move(appSetupWizardBody, 40, 88, 462, 28)
	} else {
		move(appSetupWizardBody, 40, 88, 462, 110)
	}
	move(appSetupWizardPath, 40, 130, 365, 23)
	move(appSetupWizardBrowse, 415, 128, 88, 26)
	move(appSetupWizardBack, 226, 276, 98, 27)
	move(appSetupWizardShortcut, 40, 161, 460, 22)
	move(appSetupWizardLaunch, 40, 190, 460, 22)
	move(appSetupWizardStageText, 40, 109, 462, 42)
	move(appSetupWizardProgress, 40, 152, 462, 20)
	move(appSetupWizardDetails, 40, 80, 462, 75)
	move(appSetupWizardCommit, 332, 276, 99, 27)
	move(appSetupWizardCancel, 439, 276, 89, 27)
	move(appSetupWizardFinish, 439, 276, 89, 27)
	w.applyFonts(g.scale)
	call("InvalidateRect", w.hwnd, 0, 0)
}

func (w *appSetupWizard) applyFonts(scale int) {
	if scale == w.lastScale {
		return
	}
	w.lastScale = scale
	old := w.fonts
	for i, px := range []int{13, 14, 13} {
		weight := uintptr(400)
		if i == 1 {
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
		if id == appSetupWizardHeading {
			index = 1
		} else if id == appSetupWizardVersion {
			index = 2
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

func (w *appSetupWizard) enterFrom(focused uintptr) int {
	for _, id := range []int{appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish, appSetupWizardBrowse, appSetupWizardBack} {
		h := w.controls[id]
		if h != 0 && h == focused && call("IsWindowVisible", h) != 0 && call("IsWindowEnabled", h) != 0 {
			return id
		}
	}
	return 0
}

func (w *appSetupWizard) focusDefault() {
	if call("IsWindowVisible", w.hwnd) == 0 {
		return
	}
	id := w.defaultID
	if w.nav.page == appSetupWizardWelcome {
		id = appSetupWizardCommit
	}
	if h := w.controls[id]; h != 0 {
		call("SetFocus", h)
	}
}

func appSetupWizardSuccessText(result appSetupWizardResult) string {
	switch {
	case result.DesktopShortcut:
		return "Ярлык создан на рабочем столе. Можно запустить XProxy."
	case result.StartMenuShortcut:
		return "Запустите XProxy из меню «Пуск»."
	case result.Executable != "":
		return "Путь к установленному XProxy:\r\n" + result.Executable
	default:
		return "Запустите XProxy.exe из папки установки."
	}
}

func (w *appSetupWizard) render() {
	p := w.nav.page
	title, body, details, stage := "Установка XProxy", "", "", ""
	primary := 0
	running := p == appSetupWizardInstalling
	switch p {
	case appSetupWizardWelcome:
		title = "Добро пожаловать в мастер установки XProxy"
		body = "XProxy направляет трафик выбранных программ и сайтов через настроенные прокси-серверы.\r\n\r\nПеред установкой закройте XProxy. Профили и настройки сохранятся."
		primary = appSetupWizardCommit
	case appSetupWizardDirectory:
		title = "Выбор папки установки"
		body = "Укажите папку для установки XProxy."
		primary = appSetupWizardCommit
	case appSetupWizardInstalling:
		title = "Устанавливаем XProxy"
		body = ""
		stage = w.stageLabel
	case appSetupWizardDone:
		title = "XProxy установлен"
		body = ""
		details = w.finished.result.Warning
		primary = appSetupWizardFinish
	case appSetupWizardFailed:
		title = "Установка не завершена"
		body = ""
		if w.finished.err != nil {
			details = w.finished.err.Error()
		}
		primary = appSetupWizardFinish
	}
	w.label(appSetupWizardVersion, "Версия "+w.info.Version)
	w.label(appSetupWizardHeading, title)
	w.label(appSetupWizardBody, body)
	w.label(appSetupWizardStageText, stage)
	w.label(appSetupWizardDetails, strings.ReplaceAll(strings.ReplaceAll(details, "\r\n", "\n"), "\n", "\r\n"))
	w.label(appSetupWizardFinish, "Готово")
	if p == appSetupWizardFailed {
		w.label(appSetupWizardFinish, "Закрыть")
	}
	for _, id := range []int{appSetupWizardVersion, appSetupWizardHeading, appSetupWizardBody} {
		w.show(id, true)
	}
	w.show(appSetupWizardBody, p == appSetupWizardDirectory || p == appSetupWizardWelcome)
	w.show(appSetupWizardBrowse, p == appSetupWizardDirectory)
	w.show(appSetupWizardBack, p == appSetupWizardDirectory)
	w.show(appSetupWizardPath, p == appSetupWizardDirectory)
	if p == appSetupWizardWelcome {
		w.label(appSetupWizardCommit, "Далее >")
	} else {
		w.label(appSetupWizardCommit, "Установить")
	}
	w.show(appSetupWizardLaunch, p == appSetupWizardDone)
	w.show(appSetupWizardShortcut, p == appSetupWizardDone)
	w.show(appSetupWizardCommit, p == appSetupWizardWelcome || p == appSetupWizardDirectory)
	w.show(appSetupWizardCancel, p == appSetupWizardWelcome || p == appSetupWizardDirectory || running)
	w.enable(appSetupWizardCancel, !running)
	w.show(appSetupWizardStageText, running)
	w.show(appSetupWizardProgress, running)
	w.show(appSetupWizardDetails, details != "")
	w.show(appSetupWizardFinish, p == appSetupWizardDone || p == appSetupWizardFailed)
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
	w.defaultID = primary
	w.layout()
	w.focusDefault()
}

func (w *appSetupWizard) perform(id int) {
	if id == appSetupWizardBrowse && w.nav.page == appSetupWizardDirectory {
		w.browse043()
		return
	}
	if id == appSetupWizardCommit && w.nav.page == appSetupWizardDirectory {
		raw := strings.TrimSpace(textOf(w.controls[appSetupWizardPath]))
		if raw == "" || !filepath.IsAbs(raw) || filepath.Clean(raw) != raw || filepath.Dir(raw) == raw {
			message("Укажите полный путь к папке XProxy.", 0x30)
			return
		}
		w.options.Destination = filepath.Join(raw, appUpdateInstalledDir)
		if !strings.EqualFold(w.options.Destination, w.info.Destination) {
			if _, e := os.Lstat(w.info.Destination); !os.IsNotExist(e) {
				message("Для обновления используйте текущую папку установки.", 0x30)
				return
			}
			if e := validateDestination043(w.options.Destination); e != nil {
				message(e.Error(), 0x30)
				return
			}
		}
	}
	switch w.nav.command(id) {
	case appSetupWizardNavigate:
		w.render()
	case appSetupWizardRun:
		w.options.DesktopShortcut = false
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
		if id == appSetupWizardFinish && w.nav.page == appSetupWizardDone && appSetupDistribution == "1" {
			if call("SendMessageW", w.controls[appSetupWizardShortcut], 0x00F0, 0, 0) == 1 {
				if e := finishOptions043(w.finished.result); e != nil {
					message("Не удалось создать ярлык. "+e.Error(), 0x30)
				}
			}
		}
		if id == appSetupWizardFinish && w.nav.page == appSetupWizardDone && appSetupDistribution == "1" && call("SendMessageW", w.controls[appSetupWizardLaunch], 0x00F0, 0, 0) == 1 {
			if e := launchInstalled043(w.finished.result); e != nil {
				message(e.Error(), 0x30)
			}
		}
		call("DestroyWindow", w.hwnd)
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
	colors := appSetupWizardColors()
	appSetupWizardFill(d.dc, r, colors.field)
	width := r.right - r.left
	bar := max(int32(3), width/5)
	offset := int32(w.activityFrame)*(width+bar)/32 - bar
	active := windowRect{left: max(r.left, r.left+offset), right: min(r.right, r.left+offset+bar), top: r.top, bottom: r.bottom}
	appSetupWizardFill(d.dc, active, colors.accent)
}

func (w *appSetupWizard) paintShell() {
	var paint dashboardPaintInfo
	dc := call("BeginPaint", w.hwnd, uintptr(unsafe.Pointer(&paint)))
	if dc == 0 {
		return
	}
	defer call("EndPaint", w.hwnd, uintptr(unsafe.Pointer(&paint)))
	var r windowRect
	if call("GetClientRect", w.hwnd, uintptr(unsafe.Pointer(&r))) != 0 {
		drawAppSetupWizardShell(dc, r, mainWindowDPI(w.hwnd))
	}
}

type appSetupWizardPalette struct {
	page, footer, text, secondary, line, field, accent, pressed, accentText, badge uintptr
}

func appSetupWizardColors() appSetupWizardPalette {
	var contrast struct {
		size, flags uint32
		scheme      uintptr
	}
	contrast.size = uint32(unsafe.Sizeof(contrast))
	high := call("SystemParametersInfoW", 0x42, uintptr(contrast.size), uintptr(unsafe.Pointer(&contrast)), 0) != 0 &&
		contrast.flags&1 != 0 // SPI_GETHIGHCONTRAST / HCF_HIGHCONTRASTON
	color := func(i uintptr) uintptr { return call("GetSysColor", i) }
	if high {
		return appSetupWizardPalette{color(5), color(15), color(8), color(8), color(8), color(15),
			color(13), color(13), color(14), color(15)}
	}
	// GDI COLORREF stores RGB in little-endian order (0xBBGGRR).
	return appSetupWizardPalette{0xFFFFFF, 0xF0F0F0, 0x26221F, 0x6E6055,
		0xE2DAD3, 0xEFE9E5, 0xBD5327, 0x983B1B, 0xFFFFFF, 0xFAEDE3}
}

func appSetupWizardFill(dc uintptr, rect windowRect, color uintptr) {
	if rect.left >= rect.right || rect.top >= rect.bottom {
		return
	}
	brush, _, _ := gdi.NewProc("CreateSolidBrush").Call(color)
	if brush != 0 {
		call("FillRect", dc, uintptr(unsafe.Pointer(&rect)), brush)
		gdi.NewProc("DeleteObject").Call(brush)
	}
}

func appSetupWizardRoundRect(dc uintptr, rect windowRect, radius int, fill, border uintptr) {
	brush, _, _ := gdi.NewProc("CreateSolidBrush").Call(fill)
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, 1, border)
	deleteObject := gdi.NewProc("DeleteObject")
	if brush != 0 {
		defer deleteObject.Call(brush)
	}
	if pen != 0 {
		defer deleteObject.Call(pen)
	}
	if brush == 0 || pen == 0 {
		appSetupWizardFill(dc, rect, fill)
		return
	}
	selectObject := gdi.NewProc("SelectObject")
	if old, _, _ := selectObject.Call(dc, brush); old != 0 && old != ^uintptr(0) {
		defer selectObject.Call(dc, old)
	}
	if old, _, _ := selectObject.Call(dc, pen); old != 0 && old != ^uintptr(0) {
		defer selectObject.Call(dc, old)
	}
	gdi.NewProc("RoundRect").Call(dc, uintptr(rect.left), uintptr(rect.top), uintptr(rect.right), uintptr(rect.bottom), uintptr(radius), uintptr(radius))
}

func drawAppSetupWizardShell(dc uintptr, client windowRect, dpi int) {
	c := appSetupWizardColors()
	g := appSetupWizardClientGeometry(int(client.right), int(client.bottom), dpi)
	footer := int32(min(int(client.bottom), g.y(appSetupWizardFooterY)))
	appSetupWizardFill(dc, windowRect{right: client.right, bottom: footer}, c.page)
	appSetupWizardFill(dc, windowRect{top: footer, right: client.right, bottom: client.bottom}, c.footer)
	appSetupWizardFill(dc, windowRect{top: footer, right: client.right, bottom: min(footer+1, client.bottom)}, c.line)
	top := int32(g.y(65))
	appSetupWizardFill(dc, windowRect{top: top, right: client.right, bottom: footer}, c.footer)
	appSetupWizardFill(dc, windowRect{top: top, right: client.right, bottom: top + 1}, c.line)
	if icon := call("LoadIconW", 0, 32512); icon != 0 {
		call("DrawIconEx", dc, uintptr(g.x(484)), uintptr(g.y(10)), icon, uintptr(g.size(42)), uintptr(g.size(42)), 0, 0, 3)
	}
}
func infoPath043(base string) string { return filepath.Dir(base) }
func (w *appSetupWizard) drawButton(d *drawItem) {
	c := appSetupWizardColors()
	fill, line, text := c.page, c.line, c.text
	if d.id == appSetupWizardCommit || d.id == appSetupWizardFinish {
		fill, line, text = c.accent, c.accent, c.accentText
	}
	if d.state&0x0004 != 0 { // ODS_DISABLED
		fill, line, text = c.field, c.line, c.secondary
	} else if d.state&0x0001 != 0 { // ODS_SELECTED
		if d.id == appSetupWizardCancel {
			fill = c.field
		} else {
			fill, line = c.pressed, c.pressed
		}
	}
	scale := w.lastScale
	if scale <= 0 {
		scale = 1000
	}
	appSetupWizardFill(d.dc, d.rect, c.footer)
	appSetupWizardRoundRect(d.dc, d.rect, max(2, 12*scale/1000), fill, line)
	if saved, _, _ := gdi.NewProc("SaveDC").Call(d.dc); saved != 0 {
		defer gdi.NewProc("RestoreDC").Call(d.dc, saved)
		if w.fonts[0] != 0 {
			gdi.NewProc("SelectObject").Call(d.dc, w.fonts[0])
		}
		gdi.NewProc("SetBkMode").Call(d.dc, 1)
		gdi.NewProc("SetTextColor").Call(d.dc, text)
		r := d.rect
		label := utf(textOf(d.window))
		call("DrawTextW", d.dc, uintptr(unsafe.Pointer(label)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x0825) // DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
		runtime.KeepAlive(label)
	}
	if d.state&0x0200 == 0 && d.state&0x0010 != 0 { // !ODS_NOFOCUSRECT && ODS_FOCUS
		r := d.rect
		inset := int32(max(2, 4*scale/1000))
		r.left, r.top, r.right, r.bottom = r.left+inset, r.top+inset, r.right-inset, r.bottom-inset
		call("DrawFocusRect", d.dc, uintptr(unsafe.Pointer(&r)))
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
	case 0x000F: // WM_PAINT
		w.paintShell()
		return 0
	case 0x0014: // WM_ERASEBKGND: WM_PAINT supplies all backgrounds.
		return 1
	case 0x0010: // WM_CLOSE / keyboard / caption / automation
		w.perform(appSetupWizardCancel)
		return 0
	case 0x002B: // WM_DRAWITEM
		if lp != 0 {
			d := (*drawItem)(unsafe.Pointer(lp))
			switch int(wp) {
			case appSetupWizardCommit, appSetupWizardFinish, appSetupWizardCancel:
				w.drawButton(d)
				return 1
			case appSetupWizardProgress:
				if !w.nativeProgress {
					w.drawActivity(d)
					return 1
				}
			}
		}
	case 0x0138: // WM_CTLCOLORSTATIC
		c := appSetupWizardColors()
		if lp != w.controls[appSetupWizardHeading] && lp != w.controls[appSetupWizardVersion] {
			return call("DefWindowProcW", hwnd, uintptr(m), wp, lp)
		}
		labelColor := c.text
		if lp == w.controls[appSetupWizardVersion] {
			labelColor = c.secondary
		}
		gdi.NewProc("SetBkColor").Call(wp, c.page)
		gdi.NewProc("SetTextColor").Call(wp, labelColor)
		if c.page == call("GetSysColor", 5) {
			return call("GetSysColorBrush", 5)
		}
		white, _, _ := gdi.NewProc("GetStockObject").Call(0)
		return white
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
	case 0x0400: // DM_GETDEFID, owner-drawn actions keep their own visual state
		return 0
	case 0x0401: // DM_SETDEFID, do not convert the owner-drawn button style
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

func (w *appSetupWizard) browse043() {
	var name, path [260]uint16
	b := struct {
		owner, root     uintptr
		display, title  *uint16
		flags           uint32
		callback, param uintptr
		image           int32
	}{owner: w.hwnd, display: &name[0], title: utf("Выберите папку для XProxy"), flags: 0x41}
	hr, _, _ := appUpdateOle.NewProc("OleInitialize").Call(0)
	if int32(hr) >= 0 {
		defer appUpdateOle.NewProc("OleUninitialize").Call()
	}
	item, _, _ := shell.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&b)))
	if item == 0 {
		return
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(item)
	ok, _, _ := shell.NewProc("SHGetPathFromIDListW").Call(item, uintptr(unsafe.Pointer(&path[0])))
	if ok == 0 {
		return
	}
	dir := syscall.UTF16ToString(path[:])
	if !strings.EqualFold(filepath.Base(dir), "XProxy") {
		dir = filepath.Join(dir, "XProxy")
	}
	w.label(appSetupWizardPath, dir)
}
