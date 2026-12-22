//go:build windows

package main

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

type testBitmapInfo struct {
	size                   uint32
	width, height          int32
	planes, depth          uint16
	compression, imageSize uint32
	xppm, yppm             int32
	used, important        uint32
}

type testSurface struct {
	dc, bmp, old  uintptr
	width, height int
	bits          unsafe.Pointer
}

func makeTestSurface(t *testing.T, width, height int) testSurface {
	t.Helper()
	display := call("GetDC", 0)
	if display == 0 {
		t.Fatal("no display DC")
	}
	defer call("ReleaseDC", 0, display)
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(display)
	if dc == 0 {
		t.Fatal("CreateCompatibleDC")
	}
	info := testBitmapInfo{size: 40, width: int32(width), height: -int32(height), planes: 1, depth: 32}
	var bits unsafe.Pointer
	bmp, _, _ := gdi.NewProc("CreateDIBSection").Call(display, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		gdi.NewProc("DeleteDC").Call(dc)
		t.Fatal("CreateDIBSection")
	}
	old, _, _ := gdi.NewProc("SelectObject").Call(dc, bmp)
	return testSurface{dc, bmp, old, width, height, bits}
}

func (s testSurface) close() {
	gdi.NewProc("SelectObject").Call(s.dc, s.old)
	gdi.NewProc("DeleteObject").Call(s.bmp)
	gdi.NewProc("DeleteDC").Call(s.dc)
}

func (s testSurface) png(name string) error {
	gdi.NewProc("GdiFlush").Call()
	bytes := unsafe.Slice((*byte)(s.bits), s.width*s.height*4)
	frame := image.NewNRGBA(image.Rect(0, 0, s.width, s.height))
	for i := 0; i < len(bytes); i += 4 {
		frame.Pix[i], frame.Pix[i+1], frame.Pix[i+2], frame.Pix[i+3] = bytes[i+2], bytes[i+1], bytes[i], 255
	}
	f, e := os.Create(name)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = png.Encode(f, frame); e != nil {
		return e
	}
	return f.Close()
}

func controlClientRect(parent, child uintptr) windowRect {
	var r windowRect
	call("GetWindowRect", child, uintptr(unsafe.Pointer(&r)))
	call("MapWindowPoints", 0, parent, uintptr(unsafe.Pointer(&r)), 2)
	return r
}

func controlClass(h uintptr) string {
	var b [96]uint16
	call("GetClassNameW", h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	return syscall.UTF16ToString(b[:])
}

func TestModernWindowRendering(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	instance := moduleHandle()
	class := utf("XProxyModernRenderTest")
	proc := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		if m == 2 {
			return 0
		}
		return wnd(h, m, w, l)
	})
	wc := wndClass{WndProc: proc, Instance: instance, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("cannot register isolated window")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance)
	defer func() {
		win, windowBrush, panelBrush, journalBrush = 0, 0, 0, 0
		controls = map[int]uintptr{}
		interactive = nil
		mainMutedLabels = nil
		hasRichJournal = false
		mainUIScale = 1000
		state = State{}
		displayedPrograms = nil
		metrics = map[string]serverMetrics{}
	}()
	previewDir := os.Getenv("XPROXY_RENDER_TEST_DIR")
	for _, scale := range []int{1000, 1250, 1500, 2000} {
		t.Run(fmt.Sprintf("%d", scale/10), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			mainUIScale = scale
			controls = map[int]uintptr{}
			interactive = nil
			hasRichJournal = false
			brushes := []*uintptr{&windowBrush, &panelBrush, &journalBrush}
			for i, value := range []uintptr{backgroundColor, panelColor, journalBackground} {
				*brushes[i], _, _ = gdi.NewProc("CreateSolidBrush").Call(value)
				defer gdi.NewProc("DeleteObject").Call(*brushes[i])
			}
			frame := mainFrame(systemDPI())
			w, h := scaleMain(mainMinClientWidth), scaleMain(mainClientHeight)
			win = call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle, 0, 0, uintptr(w+int(frame.right-frame.left)), uintptr(h+int(frame.bottom-frame.top)), 0, 0, instance, 0)
			if win == 0 {
				t.Fatal("cannot create hidden window")
			}
			defer call("DestroyWindow", win)
			if got := textOf(win); got != "XProxy "+appVersion || strings.Contains(got, " x64") || strings.Contains(got, "Windows") {
				t.Fatalf("unexpected native caption: %q", got)
			}
			makeUI()
			if dashboardControlVisible(controls[idSitesInMain]) {
				t.Fatal("site footer action visible on startup Programs tab")
			}
			oldState := state
			state.Sites = SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"youtube"}, IPGroups: []string{"private"}, Domains: []string{"example.org"}}
			updateSiteCard()
			send(win, 0x111, idSitesTab, controls[idSitesTab])
			if !dashboardShowSites || dashboardControlVisible(controls[idRules]) || !dashboardControlVisible(controls[idSiteRuleList]) ||
				!dashboardControlVisible(controls[idSitesInMain]) || dashboardControlVisible(controls[idBrowse]) ||
				dashboardControlVisible(controls[idRunning]) || dashboardControlVisible(controls[idDelRule]) ||
				send(controls[idSiteRuleList], 0x18b, 0, 0) != 3 ||
				textOf(programCount) != "Тип" || textOf(mainRuleLabel) != "Правило" {
				t.Fatal("the native sites tab did not open a populated rules list")
			}
			send(win, 0x111, idProgramTab, controls[idProgramTab])
			if dashboardShowSites || !dashboardControlVisible(controls[idRules]) || dashboardControlVisible(controls[idSiteRuleList]) ||
				!dashboardControlVisible(controls[idBrowse]) || !dashboardControlVisible(controls[idRunning]) ||
				!dashboardControlVisible(controls[idDelRule]) || dashboardControlVisible(controls[idSitesInMain]) ||
				textOf(programCount) != "Исполняемый файл" || textOf(mainRuleLabel) != "Путь" {
				t.Fatal("the native programs tab lost its controls")
			}
			state = oldState
			updateSiteCard()
			for id, control := range controls {
				r := controlClientRect(win, control)
				if r.left < 0 || r.top < 0 || r.right > int32(w) || r.bottom > int32(h) {
					t.Errorf("control %d outside window: %v", id, r)
				}
			}
			checkDashboardPanelAlignment(t, win)
			checkDashboardFooter(t, win)
			checkDashboardActionCaptions(t, win)
			rLog := controlClientRect(win, controls[idLog])
			if got := rLog.bottom - rLog.top; got < int32(scaleMain(journalViewportH)) {
				t.Errorf("journal too small: %d", got)
			}
			for child := call("GetWindow", win, 5); child != 0; child = call("GetWindow", child, 2) {
				if textOf(child) == "00" || textOf(child) == "02" {
					t.Error("standalone server count still visible")
				}
				if textOf(child) == "Сервер" {
					t.Error("redundant header")
				}
			}
			for _, id := range []int{idAdd, idSettings} {
				ch := controls[id]
				area := controlClientRect(win, ch)
				w, h := int(area.right-area.left), int(area.bottom-area.top)
				surface := makeTestSurface(t, w, h)
				defer surface.close()
				if loaded := send(ch, 0x31, 0, 0); loaded == 0 || loaded != headerButtonFont || loaded != actionFont {
					t.Errorf("header typography is inconsistent on %d", id)
				}
				if id == idSettings && textOf(ch) != "Настройки" {
					t.Fatal("native gear lost its accessible name")
				}
				label := utf(textOf(ch))
				sel := gdi.NewProc("SelectObject")
				old, _, _ := sel.Call(surface.dc, headerButtonFont)
				var size point
				gdi.NewProc("GetTextExtentPoint32W").Call(surface.dc, uintptr(unsafe.Pointer(label)), uintptr(len(syscall.StringToUTF16(textOf(ch)))-1), uintptr(unsafe.Pointer(&size)))
				sel.Call(surface.dc, old)
				padding := 14
				if id != idSettings && (int(size.X) > w-scaleMain(padding) || size.Y >= int32(h-4)) {
					t.Errorf("button caption clips at %d: %v in %dx%d", scale, size, w, h)
				}
				for _, state := range []uint32{0, dFocus, dPressed, dHot, dDisabled, dDisabled | dFocus} {
					item := drawItem{id: uint32(id), window: ch, dc: surface.dc, state: state, rect: windowRect{right: int32(w), bottom: int32(h)}}
					drawAction(&item)
					expected := actionColors(uint32(id), state, false, true).border
					p, _, _ := gdi.NewProc("GetPixel").Call(surface.dc, uintptr(w/2), uintptr(h-2))
					if p != expected {
						t.Errorf("broken bottom edge: scale=%d id=%d state=%#x pixel=%#x expected %#x", scale, id, state, p, expected)
					}
					p, _, _ = gdi.NewProc("GetPixel").Call(surface.dc, uintptr(w-2), uintptr(h/2))
					if p != expected {
						t.Errorf("broken right edge: scale=%d id=%d state=%#x pixel=%#x expected %#x", scale, id, state, p, expected)
					}
				}
			}
			if previewDir != "" && (scale == 1000 || scale == 1500) {
				if err := renderModernPreview(t, previewDir, scale, w, h); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func renderModernPreview(t *testing.T, dir string, scale, w, h int) error {
	s := makeTestSurface(t, w, h)
	defer s.close()
	state = State{
		Profiles:          []Profile{{ID: "demo-active", Name: "Домашний сервер", Kind: "VLESS", Host: "proxy.example.test", Port: 443}, {ID: "demo-standby", Name: "Резервный сервер", Kind: "SOCKS5", Host: "backup.example.test", Port: 1080}, {ID: "demo-untested", Name: "Новый сервер", Kind: "SOCKS5", Host: "new.example.test", Port: 1080}},
		SelectedProfileID: "demo-active",
		Rules:             []Rule{{Path: `C:\Программы\Discord\Discord.exe`, ProfileID: "demo-active"}, {Path: `C:\Программы\Telegram\Telegram.exe`, ProfileID: "demo-active"}},
		Sites:             SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"openai", "youtube"}, Domains: []string{"docs.example.org"}},
	}
	metrics = map[string]serverMetrics{"demo-active": {"17 мс", "52 мс", "112 Мбит/с"}, "demo-standby": {"34 мс", "83 мс", ""}}
	displayedPrograms = []programDisplayRow{
		{name: "Discord.exe", path: `C:\Программы\Discord\Discord.exe`},
		{name: "Telegram.exe", path: `C:\Программы\Telegram\Telegram.exe`},
	}
	updateDashboardStatus(true)
	setMainButtonVisible(controls[idStart], false)
	setMainButtonVisible(controls[idStop], true)

	updateSiteCard()
	drawDashboard(s.dc, windowRect{right: int32(w), bottom: int32(h)})
	for child := call("GetWindow", win, 5); child != 0; child = call("GetWindow", child, 2) {
		if !dashboardControlVisible(child) {
			continue
		}
		r := controlClientRect(win, child)
		id := uint32(call("GetDlgCtrlID", child))
		class := controlClass(child)
		switch {
		case strings.EqualFold(class, "Button"):
			item := drawItem{id: id, window: child, dc: s.dc, rect: r}
			drawAction(&item)
		case id == idProfiles || id == idRules:
			outlineFill(s.dc, r, dashboardListColor)
			draw := drawServerRow
			n := len(state.Profiles)
			rowHeight := dashboardServerRowHeight
			if id == idRules {
				draw = drawProgramRow
				n = len(displayedPrograms)
				rowHeight = dashboardProgramRowHeight
			}
			for i := 0; i < n; i++ {
				line := r
				line.top += int32(i * scaleMain(rowHeight))
				line.bottom = line.top + int32(scaleMain(rowHeight))
				draw(&drawItem{item: uint32(i), window: child, dc: s.dc, rect: line})
			}
		case id == idProgramSearch:
			roundedShape(s.dc, r, panelColor, outlineColor, uintptr(scaleMain(6)))
			sel := gdi.NewProc("SelectObject")
			old, _, _ := sel.Call(s.dc, font)
			gdi.NewProc("SetBkMode").Call(s.dc, 1)
			gdi.NewProc("SetTextColor").Call(s.dc, secondaryText)
			r.left += int32(scaleMain(10))
			call("DrawTextW", s.dc, uintptr(unsafe.Pointer(utf("Найти по имени программы или пути"))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8824)
			sel.Call(s.dc, old)
		case id == idLog:
			before, previousText := journalTable, textOf(child)
			fixture := journalTableView{h: child, cols: journalCurrentCols(child)}
			for i, entry := range []struct {
				raw    string
				failed bool
			}{
				{"Фильтр запущен. Для уже открытых программ закройте их и запустите заново.", false},
				{"ChatGPT.exe → example.com:443 · TCP · Маршрут: прокси", false},
				{"Правила сайтов сохранены. Выполнено переподключение к тому же серверу.", false},
				{"Сетевой фильтр · соединение отклонено", true},
				{"Telegram.exe → video.example.org:443 · TCP · Маршрут: прокси", false},
			} {
				fixture.add(classifyJournal(fmt.Sprintf("18:04:%02d", i+12), entry.raw, entry.failed))
			}
			fixture.render(child)
			gdi.NewProc("SetViewportOrgEx").Call(s.dc, uintptr(r.left), uintptr(r.top), 0)
			send(child, 0x317, s.dc, 0x0c) // WM_PRINT with native RichEdit tabs and formatting.
			gdi.NewProc("SetViewportOrgEx").Call(s.dc, 0, 0, 0)
			if before.h == child && hasRichJournal && !before.external {
				before.render(child)
			} else {
				setText(child, previousText)
			}
			journalTable = before
		default:
			if cap := strings.TrimSpace(textOf(child)); cap != "" {
				sel := gdi.NewProc("SelectObject")
				old, _, _ := sel.Call(s.dc, send(child, 0x31, 0, 0))
				controlColors(0x138, s.dc, child)
				call("DrawTextW", s.dc, uintptr(unsafe.Pointer(utf(cap))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8820)
				sel.Call(s.dc, old)
			} else if icon := send(child, 0x171, 0, 0); icon != 0 {
				call("DrawIconEx", s.dc, uintptr(r.left), uintptr(r.top), icon, uintptr(r.right-r.left), uintptr(r.bottom-r.top), 0, 0, 3)
			}
		}
	}
	return s.png(filepath.Join(dir, fmt.Sprintf("XProxy-preview-%d.png", scale/10)))
}

func TestServerCheckMenuOrder(t *testing.T) {
	menu := serverCheckItems()
	want := []int{idTCP, idTest, idSpeed, idCheckAll}
	if len(menu) != len(want) {
		t.Fatalf("checks: %v", menu)
	}
	for i, id := range want {
		if menu[i].id != id {
			t.Fatalf("check at position %d: %v", i, menu[i])
		}
	}
}

func TestDashboardBrandAssets(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldScale := mainUIScale
	defer func() { mainUIScale = oldScale }()
	for _, scale := range []int{1000, 1250, 1500, 2000} {
		mainUIScale = scale
		s := makeTestSurface(t, 200, 200)
		bg := uintptr(0x282625)
		outlineFill(s.dc, windowRect{0, 0, 200, 200}, bg)
		pixel := func(x, y int) uintptr {
			c, _, _ := gdi.NewProc("GetPixel").Call(s.dc, uintptr(x), uintptr(y))
			return c
		}
		drawDashboardSettingsGear(s.dc, 100, 100, 0xcccaca, bg)
		if pixel(100, 100) != bg || pixel(100, 100-scaleMain(6)) == bg {
			t.Errorf("scale %d: generated gear does not show both a tooth and a transparent centre", scale)
		}
		hero := windowRect{0, 0, 180, 180}
		// The paint code has no connection-state gate.
		drawDashboardBrand(s.dc, hero)
		found := false
		for y := scaleMain(25); y < scaleMain(25+34) && !found; y++ {
			for x := scaleMain(15); x < scaleMain(15+34); x++ {
				if pixel(x, y) != bg {
					found = true
					break
				}
			}
		}
		if !found {
			t.Errorf("scale %d: actual brand icon missing from status card", scale)
		}
		s.close()
	}

}

func TestDashboardStatusUsesOnlyLiveSession(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	oldWin, oldRun, oldBusy, oldControls := win, active, busy, controls
	oldLocked, oldWarning, oldLease, oldState := locked, componentWarning, activeBrowserLease, state
	oldProbe := activeRouteProbe
	defer func() {
		win, active, busy, controls = oldWin, oldRun, oldBusy, oldControls
		locked, componentWarning, activeBrowserLease, state = oldLocked, oldWarning, oldLease, oldState
		activeRouteProbe = oldProbe
	}()
	h := call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(utf("STATIC"))), uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle, 0, 0, 300, 200, 0, 0, moduleHandle(), 0)
	if h == 0 {
		t.Fatal("cannot create hidden dashboard window")
	}
	defer call("DestroyWindow", h)
	win, locked, componentWarning = h, false, ""
	label := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("STATIC"))), 0, 0x50000000, 0, 0, 200, 36, h, 0, moduleHandle(), 0)
	if label == 0 {
		t.Fatal("cannot create the status label")
	}
	controls = map[int]uintptr{idStatus: label}
	state, activeBrowserLease, activeRouteProbe = State{}, browserLeaseMonitor{}, routeProbeController{}
	running, ended := make(chan struct{}), make(chan struct{})
	close(ended)
	r := &coreRun{done: running}
	for _, tc := range []struct {
		name    string
		run     *coreRun
		busy    bool
		rules   []Rule
		warning string
		want    string
	}{
		{name: "disabled", want: dashboardStatusDisconnected},
		{name: "testing while disabled", busy: true, want: dashboardStatusDisconnected},
		{name: "active without HTTPS proof", run: r, want: routeStatusConnected},
		{name: "testing does not hide active session", run: r, busy: true, want: routeStatusConnected},
		{name: "core stopped", run: &coreRun{done: ended}, want: dashboardStatusDisconnected},
		{name: "failed recovery", run: &coreRun{done: running, updateResumeFailed: true}, want: dashboardStatusDisconnected},
		{name: "filter known stopped", run: r, warning: "test", want: dashboardStatusDisconnected},
		{name: "browser-only route lost", run: &coreRun{done: running, siteAuto: true}, want: dashboardStatusDisconnected},
		{name: "program routes stay active", run: &coreRun{done: running, siteAuto: true}, rules: []Rule{{Path: "test.exe"}}, want: routeStatusConnected},
	} {
		// Win32 SendMessage must stay on the locked thread that owns the
		// fixture window. A t.Run goroutine would wait on the blocked parent.
		active, busy, componentWarning, state.Rules = tc.run, tc.busy, tc.warning, tc.rules
		status()
		if got := textOf(label); got != tc.want {
			t.Errorf("%s: status = %q; want %q", tc.name, got, tc.want)
		}
	}
}

func TestDashboardConnectBlockHint(t *testing.T) {
	first := Profile{ID: "one"}
	state := State{Profiles: []Profile{first}}
	selected := withGlobalServer(state, first.ID)
	programs := selected
	programs.Rules = []Rule{{Path: "App.exe", ProfileID: first.ID}}
	sites := selected
	sites.Sites = SiteRules{Enabled: true, Domains: []string{"example.test"}}
	for _, tt := range []struct {
		name     string
		s        State
		busy     bool
		locked   bool
		recovery bool
		want     string
	}{
		{name: "empty", want: "Добавьте сервер"},
		{name: "first row only", s: state, want: "Выберите сервер"},
		{name: "server only", s: selected, want: "Добавьте программу или сайт"},
		{name: "program ready", s: programs},
		{name: "sites only ready", s: sites},
		{name: "operation", s: programs, busy: true, want: "Дождитесь завершения операции"},
		{name: "recover session", s: programs, recovery: true, want: "Требуется восстановление"},
		{name: "locked beats operation", s: programs, locked: true, busy: true, want: "Запуск заблокирован. См. журнал"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := dashboardConnectBlockHint(tt.s, tt.busy, tt.locked, tt.recovery); got != tt.want {
				t.Fatalf("connect hint = %q; want %q", got, tt.want)
			}
		})
	}
}

func TestDeleteServerPromptDescribesWhatHappensToRules(t *testing.T) {
	s := State{Profiles: []Profile{{ID: "one"}, {ID: "two"}}, SelectedProfileID: "one"}
	if got := deleteServerPrompt(s, "two"); !strings.Contains(got, "без изменений") {
		t.Fatalf("deleting an unselected server: %q", got)
	}
	if got := deleteServerPrompt(s, "one"); !strings.Contains(got, "первый из оставшихся") || !strings.Contains(got, "Правила сохранятся") {
		t.Fatalf("deleting the selected server: %q", got)
	}
	s.Profiles = s.Profiles[:1]
	if got := deleteServerPrompt(s, "one"); !strings.Contains(got, "добавить сервер") || !strings.Contains(got, "Правила сохранятся") {
		t.Fatalf("deleting the only server: %q", got)
	}
}

func newDashboardCaptionFixture(t *testing.T, name string, legacy bool) uintptr {
	t.Helper()
	instance, class := moduleHandle(), utf(name)
	procedure := syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		if (m == 0x01 || m == 0x7f) && !legacy {
			return wnd(h, m, w, l)
		}
		return call("DefWindowProcW", h, m, w, l)
	})
	wc := dashboardWindowClass(class, instance, procedure, 6)
	if legacy {
		wc.Icon, wc.SmallIcon = appIcon, smallAppIcon
	} else if wc.Icon != 0 || wc.SmallIcon != 0 {
		t.Fatal("registration reserves the old caption icon slot")
	}
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("cannot register native caption fixture")
	}
	t.Cleanup(func() { call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance) })
	h := call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle, 70, 100, 560, 180, 0, 0, instance, 0)
	if h == 0 {
		t.Fatal("cannot create native caption fixture")
	}
	t.Cleanup(func() { call("DestroyWindow", h) })
	applyDarkTitle(h)
	if legacy {
		send(h, 0x80, 1, appIcon)
		theme := systemUIProc(loadSystemUIDLL("uxtheme.dll"), "SetWindowThemeAttribute")
		if theme == 0 {
			t.Skip("legacy caption baseline needs uxtheme")
		}
		opt := [2]uint32{2, 2}
		syscall.SyscallN(theme, h, 1, uintptr(unsafe.Pointer(&opt)), unsafe.Sizeof(opt))
		call("SetWindowPos", h, 0, 0, 0, 0, 0, 0x37)
	}
	return h
}

func dashboardCaptionIconsFixture(t *testing.T) {
	t.Helper()
	big, small := appIcon, smallAppIcon
	t.Cleanup(func() { appIcon, smallAppIcon = big, small })
	appIcon = call("LoadImageW", moduleHandle(), 1, 1, 0, 0, 0x8040) // LR_DEFAULTSIZE | LR_SHARED
	smallAppIcon = call("LoadImageW", moduleHandle(), 1, 1, 16, 16, 0x8000)
	if appIcon == 0 || smallAppIcon == 0 {
		t.Fatal("XProxy icon resources not loaded")
	}
}

func checkDashboardCaptionContract(t *testing.T, h uintptr) {
	t.Helper()
	if got := textOf(h); got != mainWindowTitle() {
		t.Fatalf("native accessibility caption is %q", got)
	}
	for i, want := range []uintptr{smallAppIcon, appIcon, smallAppIcon} {
		if got := send(h, 0x7f, uintptr(i), uintptr(systemDPI())); got != want {
			t.Fatalf("WM_GETICON %d: unexpected shell icon", i)
		}
	}
	menu := call("GetSystemMenu", h, 0)
	for _, cmd := range []uintptr{0xf010, 0xf020, 0xf060, 0xf000, 0xf030} { // SC_MOVE, SC_MINIMIZE, SC_CLOSE, SC_SIZE, SC_MAXIMIZE
		if state := uint32(call("GetMenuState", menu, cmd, 0)); menu == 0 || state == 0xffffffff || state&3 != 0 {
			t.Fatalf("missing native system command %x", cmd)
		}
	}
	if style := call("GetWindowLongPtrW", h, ^uintptr(15)); style&0x00cf0000 != 0x00cf0000 {
		t.Fatalf("window should retain the native caption, move/minimize and close, sizing/maximization: %#x", style)
	}
}

func TestDashboardCaptionKeepsNativeShellContract(t *testing.T) {
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	dashboardCaptionIconsFixture(t)
	h := newDashboardCaptionFixture(t, "XProxyNativeCompactCaptionContract", false)
	checkDashboardCaptionContract(t, h)
}

// Run explicitly on a composited Windows desktop. It paints only two short-
// lived, non-activating fixture windows; no XProxy session or settings are read.
func TestDashboardNativeCaptionInset(t *testing.T) {
	if os.Getenv("XPROXY_TEST_NATIVE_CAPTION") != "1" {
		t.Skip("requires an opted-in Windows desktop capture")
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	enableMainDPI()
	dashboardCaptionIconsFixture(t)
	capture := func(h uintptr, hideTitle bool, bounds windowRect) []uint32 {
		t.Helper()
		if hideTitle {
			setText(h, "")
		}
		call("UpdateWindow", h)
		syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmFlush").Call()
		time.Sleep(40 * time.Millisecond)
		w, height := int(bounds.right-bounds.left), int(bounds.bottom-bounds.top)
		s := makeTestSurface(t, w, height)
		defer s.close()
		if call("PrintWindow", h, s.dc, 2) == 0 {
			t.Skip("composited non-client capture unavailable")
		}
		gdi.NewProc("GdiFlush").Call()
		return append([]uint32(nil), unsafe.Slice((*uint32)(s.bits), w*height)...)
	}
	firstTitlePixel := func(h uintptr, dpi int) int {
		t.Helper()
		call("ShowWindow", h, 4) // SW_SHOWNOACTIVATE
		defer call("ShowWindow", h, 0)
		var bounds windowRect
		if call("GetWindowRect", h, uintptr(unsafe.Pointer(&bounds))) == 0 {
			t.Fatal("cannot read caption fixture bounds")
		}
		a := capture(h, false, bounds)
		b := capture(h, true, bounds)
		setText(h, mainWindowTitle())
		w, height := int(bounds.right-bounds.left), int(bounds.bottom-bounds.top)
		for x := 0; x < w/3; x++ {
			for y := 0; y < min(height, dpi*45/96); y++ {
				i := y*w + x
				if (a[i]^b[i])&0xffffff != 0 {
					return x
				}
			}
		}
		t.Fatal("no rendered native title text difference captured")
		return 0
	}
	legacy := newDashboardCaptionFixture(t, "XProxyNativeCaptionBaseline", true)
	compact := newDashboardCaptionFixture(t, "XProxyNativeCompactCaptionPaint", false)
	checkDashboardCaptionContract(t, compact)
	dpi := systemDPI()
	if p := user.NewProc("GetDpiForWindow"); p.Find() == nil {
		if actual, _, _ := p.Call(compact); actual != 0 {
			dpi = int(actual)
		}
	}
	oldX, newX := firstTitlePixel(legacy, dpi), firstTitlePixel(compact, dpi)
	t.Logf("native title first pixel at %d DPI: legacy x=%d, compact x=%d", dpi, oldX, newX)
	if oldX-newX < 8*dpi/96 {
		t.Fatalf("caption did not move reliably toward the left border: %d → %d", oldX, newX)
	}
}
