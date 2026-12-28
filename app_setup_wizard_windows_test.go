//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestAppSetupWizardSingleExplicitCommit(t *testing.T) {
	n := appSetupWizardNavigation{}
	for _, id := range []int{0, appSetupWizardShortcut, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d committed without Install: %v", id, got)
		}
	}
	if n.page != appSetupWizardWelcome || n.command(appSetupWizardCommit) != appSetupWizardNavigate || n.page != appSetupWizardDirectory || n.command(appSetupWizardCommit) != appSetupWizardRun || n.page != appSetupWizardInstalling {
		t.Fatal("Install did not start exactly one transaction")
	}
	for _, id := range []int{appSetupWizardCommit, appSetupWizardCancel, appSetupWizardShortcut, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d escaped the transaction gate: %v", id, got)
		}
	}
	n.complete(nil)
	if n.page != appSetupWizardDone || n.command(appSetupWizardCommit) != appSetupWizardNone ||
		n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("inconsistent successful finish state")
	}
}

func TestAppSetupWizardCancellationAndErrorHaveNoCommit(t *testing.T) {
	n := appSetupWizardNavigation{}
	if n.command(appSetupWizardCancel) != appSetupWizardClose || n.page != appSetupWizardWelcome {
		t.Fatal("Cancel must close without installing")
	}
	n.complete(errors.New("late callback"))
	if n.page != appSetupWizardWelcome {
		t.Fatal("unexpected completion escaped a non-active page")
	}
	n = appSetupWizardNavigation{page: appSetupWizardInstalling}
	n.complete(errors.New("fixture backend error"))
	if n.page != appSetupWizardFailed || n.command(appSetupWizardCommit) != appSetupWizardNone ||
		n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("error page allows retry or unexpected side effects")
	}
}

func TestAppSetupWizardScaleAlwaysFitsWorkArea(t *testing.T) {
	for _, f := range []struct{ width, height, dpi, want int }{
		{544, 319, 96, 1000}, {1024, 768, 144, 1500}, {1460, 900, 192, 2000},
		{1024, 768, 192, 1882}, {720, 459, 192, 1323}, {560, 390, 144, 1029},
	} {
		got := appSetupWizardFit(f.width, f.height, f.dpi)
		if got != f.want || appSetupWizardClientW*got/1000 > f.width || appSetupWizardClientH*got/1000 > f.height {
			t.Errorf("%d×%d at DPI %d: fit=%d, want %d", f.width, f.height, f.dpi, got, f.want)
		}
	}
}

func TestAppSetupWizardShowsActualStagesNotPercent(t *testing.T) {
	stages := []appSetupWizardStage{appSetupStageVerify, appSetupStagePrepare, appSetupStageFiles, appSetupStageRegister, appSetupStageLauncher}
	names := map[string]bool{}
	for _, step := range stages {
		name := appSetupWizardStageTitle(step)
		if name == "" || strings.Contains(name, "%") || names[name] {
			t.Errorf("not a distinct truthful label: %q", name)
		}
		names[name] = true
	}
	if appSetupWizardStageTitle(appSetupStageFiles) != "Копирование файлов XProxy…" {
		t.Fatal("expected stable Files label")
	}
}

func TestAppSetupWizardClassicShellDPI(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, tc := range []struct{ width, height, dpi int }{
		{544, 319, 96}, {1024, 768, 144}, {1140, 700, 192}, {482, 320, 192},
	} {
		t.Run(fmt.Sprintf("%dx%d-dpi%d", tc.width, tc.height, tc.dpi), func(t *testing.T) {
			client := windowRect{right: int32(tc.width), bottom: int32(tc.height)}
			g, c := appSetupWizardClientGeometry(tc.width, tc.height, tc.dpi), appSetupWizardColors()
			footer := g.y(appSetupWizardFooterY)
			if footer <= tc.height/2 || footer >= tc.height-16 ||
				g.x(appSetupWizardClientW) > tc.width || g.y(appSetupWizardClientH) > tc.height {
				t.Fatalf("composition outside client: %+v", g)
			}
			s := makeTestSurface(t, tc.width, tc.height)
			defer s.close()
			drawAppSetupWizardShell(s.dc, client, tc.dpi)
			for _, check := range []struct {
				x, y int
				want uintptr
			}{
				{g.x(30), g.y(140), c.footer},
				{g.x(54), g.y(52), c.page},
				{g.x(54), g.y(35), c.page},
				{g.x(282), g.y(155), c.footer},
				{g.x(220), footer, c.line},
				{g.x(220), footer + 12, c.footer},
			} {
				got, _, _ := gdi.NewProc("GetPixel").Call(s.dc, uintptr(check.x), uintptr(check.y))
				if got != check.want {
					t.Errorf("pixel (%d,%d) = %x, want %x", check.x, check.y, got, check.want)
				}
			}
		})
	}
}

func TestAppSetupWizardFourPagesAndDesktopOptOut(t *testing.T) {
	for _, checked := range []bool{true, false} {
		t.Run(fmt.Sprintf("desktop-%t", checked), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			info := appSetupWizardInfo{Version: appVersion, Destination: `C:\Program Files\XProxy\App`, StartMenuAvailable: true}
			options := make(chan appSetupWizardOptions, 2)
			permitFinish := make(chan struct{})
			w, err := newAppSetupWizard(info, func(o appSetupWizardOptions, stage func(appSetupWizardStage)) (appSetupWizardResult, error) {
				options <- o
				<-permitFinish
				stage(appSetupStageFiles)
				return appSetupWizardResult{DesktopShortcut: o.DesktopShortcut, StartMenuShortcut: o.StartMenuShortcut}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer w.dispose()
			released := false
			defer func() {
				if !released {
					close(permitFinish)
					// Drain only the fixture transaction, not any live installation.
					if w.nav.page == appSetupWizardInstalling {
						<-w.completion
					}
				}
			}()
			visible := func(id int) bool {
				// WS_VISIBLE of the actual control in a hidden fixture host.
				return call("GetWindowLongW", w.controls[id], ^uintptr(15))&0x10000000 != 0
			}
			enabled := func(id int) bool { return call("IsWindowEnabled", w.controls[id]) != 0 }
			checkbox := w.controls[appSetupWizardShortcut]
			if !visible(appSetupWizardCommit) || !visible(appSetupWizardCancel) || visible(appSetupWizardShortcut) ||
				visible(appSetupWizardFinish) || w.defaultID != appSetupWizardCommit || w.options.DesktopShortcut ||
				textOf(w.controls[appSetupWizardHeading]) != "Добро пожаловать в мастер установки XProxy" || visible(appSetupWizardLaunch) || call("SendMessageW", w.controls[appSetupWizardLaunch], 0x00F0, 0, 0) != 1 ||
				textOf(w.controls[appSetupWizardVersion]) != "Версия "+appVersion ||
				textOf(checkbox) != "Создать ярлык на рабочем столе" ||
				call("SendMessageW", checkbox, 0x00F0, 0, 0) != 1 {
				t.Fatal("welcome must hide both finish options")
			}
			for id := range w.controls {
				if visible(id) && strings.Contains(textOf(w.controls[id]), info.Destination) {
					t.Fatal("installation path leaked into simplified page")
				}
			}
			if preview := os.Getenv("XPROXY_SETUP_UI_TEST_RENDER_DIR"); preview != "" && checked {
				renderAppSetupWizardFixture(t, w, filepath.Join(preview, "setup-0732-welcome.png"))
			}
			if !checked {
				call("SendMessageW", checkbox, 0x00F1, 0, 0)
			}
			w.perform(appSetupWizardShortcut)
			select {
			case <-options:
				t.Fatal("checkbox caused installation before consent")
			default:
			}
			initialCommit := controlClientRect(w.hwnd, w.controls[appSetupWizardCommit])
			w.perform(appSetupWizardCommit)
			if textOf(w.controls[appSetupWizardPath]) != filepath.Dir(info.Destination) || !visible(appSetupWizardBrowse) || !visible(appSetupWizardPath) || visible(appSetupWizardShortcut) || visible(appSetupWizardLaunch) {
				t.Fatal("directory page")
			}
			if preview := os.Getenv("XPROXY_SETUP_UI_TEST_RENDER_DIR"); preview != "" && checked {
				renderAppSetupWizardFixture(t, w, filepath.Join(preview, "directory.png"))
			}
			w.perform(appSetupWizardBack)
			w.perform(appSetupWizardCommit)
			w.perform(appSetupWizardCommit)
			w.perform(appSetupWizardCommit)
			select {
			case got := <-options:
				if got.DesktopShortcut || got.Destination != info.Destination || !got.StartMenuShortcut {
					t.Fatalf("installation received wrong options: %+v", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no fixture install callback")
			}
			if !visible(appSetupWizardProgress) || enabled(appSetupWizardCancel) || visible(appSetupWizardShortcut) ||
				visible(appSetupWizardCommit) || textOf(w.controls[appSetupWizardStageText]) == "" {
				t.Fatal("installation progress is not exclusive")
			}
			if preview := os.Getenv("XPROXY_SETUP_UI_TEST_RENDER_DIR"); preview != "" && checked {
				renderAppSetupWizardFixture(t, w, filepath.Join(preview, "setup-0732-progress.png"))
			}
			close(permitFinish)
			released = true
			for deadline := time.Now().Add(5 * time.Second); w.nav.page == appSetupWizardInstalling && time.Now().Before(deadline); {
				w.pump()
				time.Sleep(time.Millisecond)
			}
			finish := controlClientRect(w.hwnd, w.controls[appSetupWizardFinish])
			if w.nav.page != appSetupWizardDone || w.defaultID != appSetupWizardFinish || !visible(appSetupWizardFinish) ||
				textOf(w.controls[appSetupWizardFinish]) != "Готово" || visible(appSetupWizardCancel) ||
				textOf(w.controls[appSetupWizardHeading]) != "XProxy установлен" ||
				!visible(appSetupWizardShortcut) || !visible(appSetupWizardLaunch) || initialCommit.right > finish.left {
				t.Fatal("finish needs a separate close-only action")
			}
			if preview := os.Getenv("XPROXY_SETUP_UI_TEST_RENDER_DIR"); preview != "" && checked {
				renderAppSetupWizardFixture(t, w, filepath.Join(preview, "setup-0732-finished.png"))
			}
			select {
			case <-options:
				t.Fatal("queued duplicate click called the backend again")
			default:
			}
		})
	}
}

func renderAppSetupWizardFixture(t *testing.T, w *appSetupWizard, path string) {
	t.Helper()
	var client windowRect
	call("GetClientRect", w.hwnd, uintptr(unsafe.Pointer(&client)))
	s := makeTestSurface(t, int(client.right), int(client.bottom))
	defer s.close()
	drawAppSetupWizardShell(s.dc, client, mainWindowDPI(w.hwnd))
	for _, id := range []int{appSetupWizardVersion, appSetupWizardHeading, appSetupWizardBody, appSetupWizardBrowse, appSetupWizardBack, appSetupWizardPath, appSetupWizardLaunch, appSetupWizardShortcut,
		appSetupWizardStageText, appSetupWizardProgress, appSetupWizardDetails, appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish} {
		h := w.controls[id]
		if call("GetWindowLongW", h, ^uintptr(15))&0x10000000 == 0 {
			continue
		}
		box := controlClientRect(w.hwnd, h)
		saved, _, _ := gdi.NewProc("SaveDC").Call(s.dc)
		if saved == 0 {
			t.Fatal("cannot save fixture drawing state")
		}
		gdi.NewProc("IntersectClipRect").Call(s.dc, uintptr(box.left), uintptr(box.top), uintptr(box.right), uintptr(box.bottom))
		gdi.NewProc("SetViewportOrgEx").Call(s.dc, uintptr(box.left), uintptr(box.top), 0)
		d := drawItem{id: uint32(id), window: h, dc: s.dc, rect: windowRect{right: box.right - box.left, bottom: box.bottom - box.top}}
		switch id {
		case appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish:
			if call("IsWindowEnabled", h) == 0 {
				d.state = 0x0004
			}
			call("SendMessageW", h, 0x0317, s.dc, 0x06)
		case appSetupWizardPath:
			call("SendMessageW", h, 0xF, s.dc, 0)
		case appSetupWizardProgress:
			old := w.activityFrame
			w.activityFrame = 20
			w.drawActivity(&d)
			w.activityFrame = old
		default:
			call("SendMessageW", h, 0x0317, s.dc, 0x06) // WM_PRINT, PRF_CLIENT|PRF_ERASEBKGND
		}
		gdi.NewProc("RestoreDC").Call(s.dc, saved)
	}
	if err := s.png(path); err != nil {
		t.Fatal(err)
	}
}

func TestAppSetupWizardTypographyFitsDPI(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w, err := newAppSetupWizard(appSetupWizardInfo{Version: appVersion, Destination: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.dispose()
	s := makeTestSurface(t, 12, 12)
	defer s.close()
	for _, dpi := range []int{96, 144, 192} {
		scale := dpi * 1000 / 96
		for _, page := range []appSetupWizardPage{appSetupWizardWelcome, appSetupWizardDirectory, appSetupWizardInstalling, appSetupWizardDone, appSetupWizardFailed} {
			w.nav.page = page
			w.stageLabel = appSetupWizardStageTitle(appSetupStageVerify)
			w.render()
			w.applyFonts(scale)
			for _, m := range []struct{ id, font, width, height int }{
				{appSetupWizardHeading, 1, 419, 43},
				{appSetupWizardVersion, 2, 418, 23},
				{appSetupWizardBody, 0, 462, 110},
				{appSetupWizardShortcut, 0, 450, 32}, {appSetupWizardLaunch, 0, 450, 32},
				{appSetupWizardStageText, 0, 480, 23},
				{appSetupWizardCommit, 0, 112, 34},
				{appSetupWizardCancel, 0, 112, 34},
				{appSetupWizardFinish, 0, 112, 34},
			} {
				label := textOf(w.controls[m.id])
				if label == "" {
					continue
				}
				font := w.fonts[m.font]
				if font == 0 {
					t.Fatalf("no native font for DPI %d", dpi)
				}
				selectObject := gdi.NewProc("SelectObject")
				old, _, _ := selectObject.Call(s.dc, font)
				if old == 0 || old == ^uintptr(0) {
					t.Fatal("could not select native text font")
				}
				size := func(n int) int32 { return int32(n * scale / 1000) }
				box := windowRect{right: size(m.width)}
				p := utf(label)
				call("DrawTextW", s.dc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&box)), 0x0C10) // DT_CALCRECT | DT_NOPREFIX | DT_WORDBREAK
				runtime.KeepAlive(p)
				selectObject.Call(s.dc, old)
				if box.right > size(m.width) || box.bottom <= 0 || box.bottom > size(m.height) {
					t.Errorf("DPI %d, page %d: %q is %dx%d in %dx%d", dpi, page, label, box.right, box.bottom, size(m.width), size(m.height))
				}
			}
		}
		w.nav.page = appSetupWizardWelcome
	}
}

func TestAppSetupWizardFinishUsesOnlyVerifiedShortcut(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "XProxy.exe")
	if got := appSetupWizardSuccessText(appSetupWizardResult{DesktopShortcut: true, StartMenuShortcut: true, Executable: path}); !strings.Contains(got, "Ярлык создан") {
		t.Fatalf("desktop success not explained: %s", got)
	}
	if got := appSetupWizardSuccessText(appSetupWizardResult{StartMenuShortcut: true, Executable: path}); !strings.Contains(got, "«Пуск»") || strings.Contains(got, "рабочем столе") {
		t.Fatalf("unchecked shortcut claimed a desktop success: %s", got)
	}
	if got := appSetupWizardSuccessText(appSetupWizardResult{Executable: path}); !strings.Contains(got, dir) || !strings.Contains(got, "XProxy.exe") {
		t.Fatalf("no shortcut and no direct-path instruction: %s", got)
	}
}

func TestUnified043Migration(t *testing.T) {
	for _, extra := range []bool{false, true} {
		pf := t.TempDir()
		stage := filepath.Join(pf, "XProxyPortableDownloads", "stage-"+strings.Repeat("a", 32))
		startup := filepath.Join(pf, "XProxyStartup", "startup")
		for _, d := range []string{stage, startup, filepath.Join(pf, "XProxyApp"), filepath.Join(pf, "XProxy", "App")} {
			if err := os.MkdirAll(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		keep := filepath.Join(pf, "profiles.dpapi")
		for _, path := range []string{keep, filepath.Join(stage, "XProxy.exe"), filepath.Join(startup, "XProxy.exe"), filepath.Join(startup, startupPortableReceiptLeaf)} {
			if err := os.WriteFile(path, []byte("sample"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if extra {
			if err := os.WriteFile(filepath.Join(startup, "foreign"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		err := retireFolders043(pf, func(p string, _ bool) error {
			if !nonReparse(p, true) {
				return errRuntimeWorkspaceUnsafe
			}
			return nil
		})
		if (err != nil) != extra {
			t.Fatal(err)
		}
		for _, d := range []string{"XProxyApp", "XProxyPortableDownloads", "XProxyStartup"} {
			if _, e := os.Lstat(filepath.Join(pf, d)); os.IsNotExist(e) == (extra && d == "XProxyStartup") {
				t.Fatal(d, e)
			}
		}
		if b, e := os.ReadFile(keep); e != nil || string(b) != "sample" {
			t.Fatal("changed settings")
		}
	}
}
