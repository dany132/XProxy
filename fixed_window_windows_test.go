//go:build windows

package main

import (
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestMainScaleForWorkArea(t *testing.T) {
	for _, dims := range [][2]int{{1600, 1000}, {950, 800}, {960, 500}, {500, 300}} {
		scale := mainScaleForWorkArea(dims[0], dims[1])
		if scale < 1 || scale > 1000 ||
			mainClientWidth*scale/1000 > dims[0] || mainClientHeight*scale/1000 > dims[1] {
			t.Fatalf("scale %d does not fit %v", scale, dims)
		}
	}
	if got := mainScaleForWorkArea(1920, 1080); got != 1000 {
		t.Errorf("standard clients must not stretch on large displays; scale=%d", got)
	}
}

func TestProgramColumnsHideServerAndPreserveCompletePath(t *testing.T) {
	const path = "C:\\Program Files\\Example\\Versions\\1.2\\app.exe"
	r := Rule{Path: path, ProfileID: "invisible-server"}
	name, got := programRowText(r, true)
	if name != "app.exe" || got != path {
		t.Fatalf("unexpected columns: %q, %q", name, got)
	}
	name, got = programRowText(r, false)
	if !strings.HasPrefix(name, "app.exe") || !strings.Contains(name, "файл не найден") || got != path {
		t.Fatalf("missing file must retain its full path: %q, %q", name, got)
	}
}

func TestResizableMainWindowControls(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	instance := moduleHandle()
	class := utf("XProxyFixedWindowSmokeTest")
	proc := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		if m == 2 {
			return 0
		} // The test window isn't the application message loop.
		return wnd(h, m, w, l)
	})
	wc := wndClass{WndProc: proc, Instance: instance, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("cannot register isolated GUI smoke window")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance)
	x, y, w, h := mainWindowBounds()
	win = call("CreateWindowExW", 0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Test XProxy"))), mainWindowStyle, uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, instance, 0)
	if win == 0 {
		t.Fatal("cannot create isolated GUI smoke window")
	}
	defer func() {
		call("DestroyWindow", win)
		win = 0
		controls = map[int]uintptr{}
		interactive = nil
		hasRichJournal = false
		mainUIScale = 1000
	}()
	makeUI()
	style := call("GetWindowLongPtrW", win, ^uintptr(15)) // GWL_STYLE = -16
	const styleResizable = 0x00040000 | 0x00010000 | 0x00020000
	if style&styleResizable != styleResizable {
		t.Errorf("normal window must support resize, maximize and minimize; style=%#x", style)
	}
	var minMax windowMinMax
	send(win, 0x24, 0, uintptr(unsafe.Pointer(&minMax)))
	if minMax.minTrack.X < int32(w) || minMax.minTrack.Y < int32(h) {
		t.Errorf("minimum window must not be smaller than its initial bounds: %+v, initial=%dx%d", minMax, w, h)
	}
	var client windowRect
	call("GetClientRect", win, uintptr(unsafe.Pointer(&client)))
	if client.right != int32(scaleMain(mainClientWidth)) || client.bottom != int32(scaleMain(mainClientHeight)) {
		t.Errorf("unexpected client size: %v", client)
	}
	labels := map[string]uintptr{}
	for child := call("GetWindow", win, 5); child != 0; child = call("GetWindow", child, 2) {
		caption := textOf(child)
		if strings.Contains(caption, "↕") {
			t.Errorf("unexpected divider label %q", caption)
		}
		if caption != "" {
			labels[caption] = child
		}
	}
	for _, s := range []string{"Серверы", "Правила", "Настроить сайты", "Программы · 0", "Сайты · 0", "Журнал", "Исполняемый файл", "Путь", "TCP-пинг", "HTTPS-пинг", "Скорость", "Проверить всё"} {
		if labels[s] == 0 {
			t.Errorf("missing label: %s", s)
		}
	}
	if labels["Программы"] != 0 || labels["Правила сайтов"] != 0 || labels["Проверки"] != 0 ||
		labels["Режим сайтов"] != 0 || labels["Автоматически (Windows)"] != 0 {
		t.Error("dashboard repeats obsolete headings or check launcher")
	}
	if dashboardControlVisible(controls[idProgramSearch]) {
		t.Fatal("search takes up dashboard space by default")
	}
	if !dashboardShortcut(msg{Message: 0x100, WParam: 'F'}, true) || !dashboardControlVisible(controls[idProgramSearch]) {
		t.Fatal("Ctrl+F did not reveal the search")
	}
	setText(controls[idProgramSearch], "example")
	if !dashboardShortcut(msg{Message: 0x100, WParam: 0x1b}, false) || dashboardControlVisible(controls[idProgramSearch]) || textOf(controls[idProgramSearch]) != "" {
		t.Fatal("Escape did not dismiss and reset the search")
	}
	if !dashboardControlVisible(controls[idStart]) || dashboardControlVisible(controls[idStop]) {
		t.Fatal("dashboard must show one main action when disconnected")
	}
	active = &coreRun{done: make(chan struct{})}
	status()
	if dashboardControlVisible(controls[idStart]) || !dashboardControlVisible(controls[idStop]) {
		t.Error("dashboard must show one main action when connected")
	}
	active = nil
	status()
	sF, pF, jF := send(labels["Серверы"], 0x31, 0, 0), send(labels["Правила"], 0x31, 0, 0), send(labels["Журнал"], 0x31, 0, 0)
	if sF == 0 || sF != pF || sF != jF {
		t.Error("section headings must use the same font")
	}
	rows := make([]string, 50)
	for i := range rows {
		rows[i] = "строка для проверки прокрутки"
	}
	fill(idProfiles, rows, 0)
	fill(idRules, rows, 0)
	setText(controls[idLog], strings.Join(rows, "\r\n"))
	for _, id := range []int{idProfiles, idRules, idLog} {
		h := controls[id]
		var item windowRect
		if h == 0 || call("GetWindowRect", h, uintptr(unsafe.Pointer(&item))) == 0 {
			t.Fatalf("missing control %d", id)
		}
		p := point{X: item.right, Y: item.bottom}
		call("ScreenToClient", win, uintptr(unsafe.Pointer(&p)))
		if p.X > client.right || p.Y > client.bottom {
			t.Errorf("control %d clipped: %v vs. client %v", id, p, client)
		}
		if call("GetWindowLongPtrW", h, ^uintptr(15))&0x00200000 == 0 {
			t.Errorf("control %d lost vertical scroll", id)
		}
	}
	checkInteractiveDashboardSplits(t, win)
	checkExpandedProgramWindow(t, win, mainUIScale)
}
