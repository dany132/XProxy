//go:build windows

package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestAppSetupWizardSingleExplicitCommit(t *testing.T) {
	n := appSetupWizardNavigation{}
	for _, id := range []int{appSetupWizardCommit, appSetupWizardBack, appSetupWizardFolder, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d escaped welcome page: %v", id, got)
		}
	}
	for i := 0; i < 2; i++ {
		if got := n.command(appSetupWizardNext); got != appSetupWizardRender {
			t.Fatalf("Next did not advance: %v", got)
		}
	}
	if n.page != appSetupWizardReview || n.command(appSetupWizardNext) != appSetupWizardNone {
		t.Fatal("duplicate Next authorized installation")
	}
	if n.command(appSetupWizardBack) != appSetupWizardRender || n.page != appSetupWizardLocation {
		t.Fatal("Back did not return to selected options")
	}
	if n.command(appSetupWizardCommit) != appSetupWizardNone || n.command(appSetupWizardNext) != appSetupWizardRender {
		t.Fatal("commit escaped the Review boundary")
	}
	if n.command(appSetupWizardCommit) != appSetupWizardRun || n.page != appSetupWizardInstalling {
		t.Fatal("explicit Review commit did not start")
	}
	for _, id := range []int{appSetupWizardCommit, appSetupWizardNext, appSetupWizardBack, appSetupWizardCancel, appSetupWizardFolder, appSetupWizardFinish} {
		if got := n.command(id); got != appSetupWizardNone {
			t.Fatalf("command %d escaped the transaction gate: %v", id, got)
		}
	}
	n.complete(nil)
	if n.page != appSetupWizardDone || n.command(appSetupWizardCommit) != appSetupWizardNone ||
		n.command(appSetupWizardFolder) != appSetupWizardShowFolder || n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("inconsistent successful finish state")
	}
}

func TestAppSetupWizardCancellationAndErrorHaveNoCommit(t *testing.T) {
	for _, p := range []appSetupWizardPage{appSetupWizardWelcome, appSetupWizardLocation, appSetupWizardReview} {
		n := appSetupWizardNavigation{page: p}
		if n.command(appSetupWizardCancel) != appSetupWizardClose || n.page != p {
			t.Fatalf("cannot cancel page %v without changing state", p)
		}
		n.complete(errors.New("late callback"))
		if n.page != p {
			t.Fatalf("unexpected completion escaped a non-active page: %v", p)
		}
	}
	n := appSetupWizardNavigation{page: appSetupWizardInstalling}
	n.complete(errors.New("fixture backend error"))
	if n.page != appSetupWizardFailed || n.command(appSetupWizardFolder) != appSetupWizardNone ||
		n.command(appSetupWizardCommit) != appSetupWizardNone || n.command(appSetupWizardFinish) != appSetupWizardClose {
		t.Fatal("error page allows retry, uninstall, or folder side effects")
	}
}

func TestAppSetupWizardScaleAlwaysFitsWorkArea(t *testing.T) {
	for _, f := range []struct{ width, height, dpi, want int }{
		{648, 446, 96, 1000},
		{1024, 768, 144, 1500},
		{1460, 900, 192, 2000},
		{1024, 768, 192, 1580},
		{720, 459, 192, 1029},
		{560, 390, 144, 864},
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

func TestAppSetupWizardShellDPIAndSystemColors(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, tc := range []struct{ width, height, dpi int }{
		{648, 446, 96}, {1024, 768, 144}, {1340, 900, 192}, {560, 390, 192},
	} {
		t.Run(fmt.Sprintf("%dx%d-dpi%d", tc.width, tc.height, tc.dpi), func(t *testing.T) {
			client := windowRect{right: int32(tc.width), bottom: int32(tc.height)}
			g := appSetupWizardClientGeometry(tc.width, tc.height, tc.dpi)
			rail, footer := g.x(appSetupWizardBrandW), g.y(appSetupWizardFooterY)
			if rail <= 0 || rail >= tc.width/2 || footer <= tc.height/2 || footer >= tc.height-16 ||
				g.x(appSetupWizardClientW) > tc.width || g.y(appSetupWizardClientH) > tc.height {
				t.Fatalf("composition outside client: %+v", g)
			}
			s := makeTestSurface(t, tc.width, tc.height)
			defer s.close()
			drawAppSetupWizardShell(s.dc, client, tc.dpi)
			pixel := func(x, y int) uintptr {
				c, _, _ := gdi.NewProc("GetPixel").Call(s.dc, uintptr(x), uintptr(y))
				return c
			}
			tests := []struct {
				x, y int
				want uintptr
			}{
				{rail + 12, g.y(92), call("GetSysColor", 5)},
				{rail + 12, footer + 12, call("GetSysColor", 15)},
				{rail + 12, footer, call("GetSysColor", 16)},
				{g.x(100), g.y(155), 0xFFFFFF},
				{g.x(25), g.y(214), 38 | 48<<8 | 132<<16},
			}
			for _, check := range tests {
				if got := pixel(check.x, check.y); got != check.want {
					t.Errorf("pixel (%d,%d) = %x, want %x", check.x, check.y, got, check.want)
				}
			}
		})
	}
}

func TestAppSetupWizardNativePagesAndSafeFooter(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	info := appSetupWizardInfo{Version: "0.7.31", Destination: t.TempDir(), StartMenuAvailable: true}
	unexpected := make(chan struct{}, 1)
	w, err := newAppSetupWizard(info, func(appSetupWizardOptions, func(appSetupWizardStage)) (appSetupWizardResult, error) {
		unexpected <- struct{}{}
		return appSetupWizardResult{}, errors.New("UI-only fixture must not run installer")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.dispose()
	visible := func(id int) bool {
		// WS_VISIBLE on the child, even though its fixture parent stays hidden.
		return call("GetWindowLongW", w.controls[id], ^uintptr(15))&0x10000000 != 0
	}
	enabled := func(id int) bool { return call("IsWindowEnabled", w.controls[id]) != 0 }
	if !visible(appSetupWizardBack) || enabled(appSetupWizardBack) || !visible(appSetupWizardCancel) ||
		w.defaultID != appSetupWizardNext || textOf(w.controls[appSetupWizardHeading]) != "Установка XProxy" {
		t.Fatal("welcome footer or heading is invalid")
	}
	w.perform(appSetupWizardNext)
	if !visible(appSetupWizardShortcut) || !enabled(appSetupWizardBack) ||
		strings.Contains(strings.ToLower(textOf(w.controls[appSetupWizardBody])), "переносн") ||
		strings.Contains(strings.ToLower(textOf(w.controls[appSetupWizardShortcut])), "рабоч") {
		t.Fatal("location is not installer-only or offers an unintended desktop shortcut")
	}
	next := controlClientRect(w.hwnd, w.controls[appSetupWizardNext])
	w.perform(appSetupWizardNext)
	w.perform(appSetupWizardNext) // queued Next must not authorize its replacement
	commit := controlClientRect(w.hwnd, w.controls[appSetupWizardCommit])
	back := controlClientRect(w.hwnd, w.controls[appSetupWizardBack])
	if w.nav.page != appSetupWizardReview || w.defaultID != appSetupWizardBack ||
		!visible(appSetupWizardCommit) || visible(appSetupWizardNext) || commit.right > next.left || back.right > commit.left {
		t.Fatal("review authorizes installation implicitly or overlaps the Next target")
	}
	w.nav.page = appSetupWizardInstalling
	w.stageLabel = appSetupWizardStageTitle(appSetupStageFiles)
	w.render()
	if !visible(appSetupWizardProgress) || enabled(appSetupWizardCancel) ||
		!strings.Contains(textOf(w.controls[appSetupWizardStageText]), "Копирование") {
		t.Fatal("actual installation stage is not visible or cancellation is enabled")
	}
	w.finished.result.Destination = info.Destination
	w.nav.complete(nil)
	w.render()
	if w.defaultID != appSetupWizardFinish || !visible(appSetupWizardFinish) ||
		textOf(w.controls[appSetupWizardFinish]) != "Готово" || visible(appSetupWizardCancel) ||
		textOf(w.controls[appSetupWizardHeading]) != "XProxy установлен" {
		t.Fatal("successful page does not finish like a native installer")
	}
	select {
	case <-unexpected:
		t.Fatal("fixture unexpectedly ran the installer")
	default:
	}
}
