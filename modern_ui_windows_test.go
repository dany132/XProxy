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
			w, h := scaleMain(mainClientWidth), scaleMain(mainClientHeight)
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
			checkSplitActionCaptions(t, win)
			before := dashboardPanels
			for _, extreme := range []int{1, 9999} {
				dashboardPanels.Servers = extreme
				layoutDashboardWindow(win, true)
				checkDashboardFooter(t, win)
				checkSplitActionCaptions(t, win)
			}
			dashboardPanels = before
			layoutDashboardWindow(win, true)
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
	updateDashboardStatus(routeStatusConnected, true)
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
	oldScale, oldConnected := mainUIScale, dashboardConnected
	defer func() { mainUIScale, dashboardConnected = oldScale, oldConnected }()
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
		dashboardConnected = false
		drawDashboardBrand(s.dc, hero)
		dashboardConnected = true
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
			t.Errorf("scale %d: actual brand icon missing from connected card", scale)
		}
		s.close()
	}
	h := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("STATIC"))), uintptr(unsafe.Pointer(utf("XProxy"))), mainWindowStyle, 0, 0, 300, 200, 0, 0, moduleHandle(), 0)
	if h == 0 {
		t.Fatal("cannot create caption test window")
	}
	defer call("DestroyWindow", h)
	if !hideDashboardCaptionIcon(h) {
		t.Fatal("Windows did not accept caption-only icon suppression")
	}
}

func TestDashboardBrandRemainsDuringBusySession(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldWin, oldRun, oldBusy, oldConnected := win, active, busy, dashboardConnected
	oldLocked, oldWarning := locked, componentWarning
	defer func() {
		win, active, busy, dashboardConnected = oldWin, oldRun, oldBusy, oldConnected
		locked, componentWarning = oldLocked, oldWarning
	}()
	h := call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(utf("STATIC"))), uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle, 0, 0, 300, 200, 0, 0, moduleHandle(), 0)
	if h == 0 {
		t.Fatal("cannot create hidden dashboard window")
	}
	defer call("DestroyWindow", h)
	win, locked, componentWarning = h, false, ""
	running := make(chan struct{})
	active = &coreRun{done: running}
	for _, runningCheck := range []bool{false, true, false} {
		busy = runningCheck
		status()
		if !dashboardConnected {
			t.Fatalf("live session's logo disappeared (busy=%v)", busy)
		}
	}
	close(running)
	status()
	if dashboardConnected {
		t.Fatal("stopped session still shows a live-session logo")
	}
}
