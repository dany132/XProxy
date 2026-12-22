//go:build windows

package main

import (
	"errors"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func appSetupWizardVisibleContent(page appSetupWizardPage, warning bool) []int {
	ids := []int{appSetupWizardStep, appSetupWizardHeading, appSetupWizardBody}
	switch page {
	case appSetupWizardWelcome:
		ids = append(ids, appSetupWizardNext, appSetupWizardCancel)
	case appSetupWizardLocation:
		ids = append(ids, appSetupWizardPathLabel, appSetupWizardPath, appSetupWizardShortcut, appSetupWizardBack, appSetupWizardNext, appSetupWizardCancel)
	case appSetupWizardReview:
		ids = append(ids, appSetupWizardPathLabel, appSetupWizardPath, appSetupWizardBack, appSetupWizardCommit, appSetupWizardCancel)
	case appSetupWizardInstalling:
		ids = append(ids, appSetupWizardStageText, appSetupWizardProgress, appSetupWizardCancel)
	case appSetupWizardDone:
		ids = append(ids, appSetupWizardPathLabel, appSetupWizardPath, appSetupWizardFinish, appSetupWizardFolder)
		if warning {
			ids = append(ids, appSetupWizardDetails)
		}
	case appSetupWizardFailed:
		ids = append(ids, appSetupWizardDetails, appSetupWizardFinish)
	}
	return ids
}

func appSetupWizardBoxesOverlap(a, b windowRect) bool {
	return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
}

func TestAppSetupWizardDesignFitsAllPagesAndKeepConsentGeometry(t *testing.T) {
	cases := []struct {
		w, h, dpi int
		compact   bool
	}{
		{804, 492, 96, false},
		{1280, 790, 144, false},
		{1640, 1010, 192, false},
		{1024, 710, 144, true},
		{762, 538, 144, true},
		{540, 395, 192, true},
	}
	for _, c := range cases {
		w, h := appSetupWizardClientSize(c.w, c.h, c.dpi)
		if w < 1 || h < 1 || w > c.w || h > c.h {
			t.Fatalf("unfitted wizard: %+v -> %dx%d", c, w, h)
		}
		for page := appSetupWizardWelcome; page <= appSetupWizardFailed; page++ {
			g := appSetupWizardLayoutFor(w, h, c.dpi, page, true)
			if g.compact != c.compact {
				t.Fatalf("incorrect compact mode at %+v -> %dx%d", c, w, h)
			}
			if g.compact && g.sidebar.right != 0 || !g.compact && g.sidebar.right < 1 {
				t.Fatalf("incorrect rail at %+v", c)
			}
			ids := appSetupWizardVisibleContent(page, true)
			if !g.compact {
				ids = append(ids, appSetupWizardBrandName, appSetupWizardBrandMeta, appSetupWizardRailTitle, appSetupWizardRailStart,
					appSetupWizardRailOptions, appSetupWizardRailReview, appSetupWizardRailInstall, appSetupWizardRailFinish, appSetupWizardRailVersion)
			}
			for i, id := range ids {
				a, ok := g.boxes[id]
				if !ok || a.left < 0 || a.top < 0 || a.right > int32(w) || a.bottom > int32(h) || a.left >= a.right || a.top >= a.bottom {
					t.Fatalf("case %+v page %d: control %d outside %dx%d: %+v", c, page, id, w, h, a)
				}
				for _, other := range ids[:i] {
					if appSetupWizardBoxesOverlap(a, g.boxes[other]) {
						t.Fatalf("case %+v page %d: %d overlaps %d", c, page, id, other)
					}
				}
			}
		}
		options := appSetupWizardLayoutFor(w, h, c.dpi, appSetupWizardLocation, false)
		review := appSetupWizardLayoutFor(w, h, c.dpi, appSetupWizardReview, false)
		if appSetupWizardBoxesOverlap(options.boxes[appSetupWizardNext], review.boxes[appSetupWizardCommit]) {
			t.Fatal("layout allows second Next click to land on Install")
		}
	}
}

func TestAppSetupWizardDesignPaletteContrast(t *testing.T) {
	p := appSetupWizardColorMode(false, nil)
	for _, pair := range [][2]uintptr{{p.text, p.paper}, {p.muted, p.paper}, {p.accent, p.paper}, {p.text, p.card},
		{p.sideText, p.side}, {p.sideMuted, p.side}, {p.selectedText, p.selected}, {p.logo, p.brand},
		{p.actionText, p.action}, {p.actionText, p.pressedAction}, {p.secondaryText, p.secondary}, {p.focusRing, p.footer}} {
		if got := appSetupWizardContrast(pair[0], pair[1]); got < 4.5 {
			t.Fatalf("insufficient text contrast %.2f:1 for %x/%x", got, pair[0], pair[1])
		}
	}
	h := appSetupWizardColorMode(true, func(i int) uintptr { return uintptr(1000 + i) })
	if h.paper != 1005 || h.text != 1008 || h.selected != 1013 || h.selectedText != 1014 || h.brand != 1013 || h.logo != 1014 ||
		h.card != h.paper || h.footer != h.paper || h.side != h.paper || h.accent != h.text || h.muted != h.text ||
		h.action != 1013 || h.actionText != 1014 || h.secondary != 1015 || h.secondaryText != 1018 || h.inactiveText != 1017 {
		t.Fatalf("high contrast uses non-system UI colors: %+v", h)
	}
}

func TestAppSetupWizardModernButtonVisualStates(t *testing.T) {
	p := appSetupWizardColorMode(false, nil)
	wantPrimary := map[appSetupWizardPage]int{appSetupWizardWelcome: appSetupWizardNext, appSetupWizardLocation: appSetupWizardNext,
		appSetupWizardReview: appSetupWizardCommit, appSetupWizardDone: appSetupWizardFinish, appSetupWizardFailed: appSetupWizardFinish}
	for page := appSetupWizardWelcome; page <= appSetupWizardFailed; page++ {
		for _, id := range []int{appSetupWizardBack, appSetupWizardNext, appSetupWizardCommit, appSetupWizardCancel, appSetupWizardFinish, appSetupWizardFolder} {
			active := appSetupWizardButtonLook(p, page, id, false, false)
			disabled := appSetupWizardButtonLook(p, page, id, true, false)
			pressed := appSetupWizardButtonLook(p, page, id, false, true)
			if (active.fill == p.action) != (id == wantPrimary[page]) || disabled.fill != p.inactiveButton || disabled.text != p.inactiveText ||
				pressed.fill == active.fill {
				t.Fatalf("page %d button %d has ambiguous normal, pressed, or disabled colors", page, id)
			}
		}
	}
}

func appSetupWizardAssertButtonDialogCodes(t *testing.T, w *appSetupWizard, id int, defaultButton bool) {
	t.Helper()
	h := w.controls[id]
	var class [32]uint16
	call("GetClassNameW", h, uintptr(unsafe.Pointer(&class[0])), uintptr(len(class)))
	if !strings.EqualFold(syscall.UTF16ToString(class[:]), "Button") {
		t.Fatal("styled control lost its native Button class")
	}
	if w.designButtons[id] {
		// IsDialogMessage and DM_SETDEFID can request BM_SETSTYLE directly.
		// Such requests must not silently revert drawing or native semantics.
		call("SendMessageW", h, 0xF4, 1, 1)
		if call("GetWindowLongW", h, ^uintptr(15))&0x0F != 0x0B {
			t.Fatal("dialog navigation stripped the styled BUTTON")
		}
	}
	code := call("SendMessageW", h, 0x87, 0, 0) // WM_GETDLGCODE
	want := uintptr(0x20)
	if defaultButton {
		want = 0x10
	}
	if code&0x2030 != 0x2000|want {
		t.Fatalf("native button %d dialog code 0x%X, expected default=%v", id, code, defaultButton)
	}
}

func appSetupWizardContrast(a, b uintptr) float64 {
	f := func(p uintptr) float64 {
		l := 0.0
		for i, part := range []float64{0.2126, 0.7152, 0.0722} {
			v := float64((p>>uint(i*8))&255) / 255
			if v <= 0.04045 {
				v /= 12.92
			} else {
				v = math.Pow((v+0.055)/1.055, 2.4)
			}
			l += part * v
		}
		return l
	}
	x, y := f(a), f(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

func appSetupWizardAssertMeasuredText(t *testing.T, w *appSetupWizard, id int, page appSetupWizardPage, dpi int) {
	t.Helper()
	h := w.controls[id]
	text := textOf(h)
	if text == "" {
		t.Fatalf("expected native text for control %d page %d", id, page)
	}
	rect := w.designLayout.boxes[id]
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(0)
	if dc == 0 {
		t.Fatal("failed to create isolated measuring DC")
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	font := call("SendMessageW", h, 0x0031, 0, 0) // WM_GETFONT: use the font actually assigned to this control.
	if font == 0 {
		t.Fatalf("no native font for control %d", id)
	}
	prev, _, _ := gdi.NewProc("SelectObject").Call(dc, font)
	defer gdi.NewProc("SelectObject").Call(dc, prev)
	bounds := windowRect{right: rect.right - rect.left}
	drawn := call("DrawTextW", dc, uintptr(unsafe.Pointer(utf(text))), ^uintptr(0), uintptr(unsafe.Pointer(&bounds)), 0x00000c10)
	if drawn == 0 || bounds.bottom > rect.bottom-rect.top || bounds.right > rect.right-rect.left {
		t.Errorf("page %d control %d at test-layout %d DPI (%q) measures %dx%d in %dx%d", page, id, dpi, text,
			bounds.right, bounds.bottom, rect.right-rect.left, rect.bottom-rect.top)
	}
}

func TestAppSetupWizardDesignHiddenNativeControlsAndCommit(t *testing.T) {
	// Use the very same constructor and native HWND controls as Setup but
	// never show its top-level window or run an actual installer backend.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target := filepath.Join(t.TempDir(), "Test migration with spaces and кириллица", "XProxyApp")
	var calls int
	reply := make(chan appSetupWizardOptions, 1)
	w, err := newAppSetupWizard(appSetupWizardInfo{Version: "0.7.25", Destination: target, StartMenuAvailable: false},
		func(opts appSetupWizardOptions, report func(appSetupWizardStage)) (appSetupWizardResult, error) {
			report(appSetupStageFiles)
			reply <- opts
			return appSetupWizardResult{Destination: target, Warning: "Не удалось подтвердить отдельный Uninstall.exe."}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer w.dispose()
	if call("IsWindowVisible", w.hwnd) != 0 {
		t.Fatal("native fixture unexpectedly displayed a window")
	}
	if appSetupWizardSetSubclass != 0 && appSetupWizardRemoveSubclass != 0 && appSetupWizardDefaultSubclass != 0 &&
		!w.designButtons[appSetupWizardNext] {
		t.Fatal("native subclass APIs were available but did not style the actual Next button")
	}
	appSetupWizardAssertButtonDialogCodes(t, w, appSetupWizardNext, true)
	appSetupWizardAssertButtonDialogCodes(t, w, appSetupWizardCancel, false)
	edit := w.controls[appSetupWizardPath]
	if call("GetWindowLongW", edit, ^uintptr(15))&0x800 == 0 {
		t.Fatal("native destination is not read-only")
	}
	w.perform(appSetupWizardNext)
	if w.nav.page != appSetupWizardLocation || textOf(edit) != target {
		t.Fatal("native destination option did not render")
	}
	w.perform(appSetupWizardNext)
	if w.nav.page != appSetupWizardReview || w.defaultID == appSetupWizardCommit {
		t.Fatal("unsafe review keyboard default")
	}
	appSetupWizardAssertButtonDialogCodes(t, w, appSetupWizardBack, true)
	appSetupWizardAssertButtonDialogCodes(t, w, appSetupWizardCommit, false)
	w.perform(appSetupWizardNext)
	select {
	case <-reply:
		t.Fatal("duplicate Next committed an installation")
	default:
	}
	w.perform(appSetupWizardCommit)
	select {
	case opts := <-reply:
		calls++
		if opts.StartMenuShortcut {
			t.Fatal("unavailable shortcut reached the fake backend")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native wizard never invoked the fake backend")
	}
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until) && w.nav.page == appSetupWizardInstalling; {
		w.pump()
		time.Sleep(time.Millisecond)
	}
	if calls != 1 || w.nav.page != appSetupWizardDone || textOf(w.controls[appSetupWizardHeading]) != "XProxy установлен" ||
		!strings.Contains(textOf(w.controls[appSetupWizardDetails]), "Uninstall.exe") {
		t.Fatal("actual native finish did not preserve the fake backend's warning")
	}
	// Measure actual HWND-assigned fonts at representative layout sizes.
	// 144 is an injected *layout* DPI, not a physical monitor DPI change.
	for _, c := range []struct{ w, h, dpi int }{{804, 492, 96}, {1240, 768, 144}, {900, 642, 144}} {
		ww, hh := appSetupWizardClientSize(c.w, c.h, c.dpi)
		for p := appSetupWizardWelcome; p <= appSetupWizardFailed; p++ {
			w.nav.page = p
			w.finished.err = errors.New("Установка не подтверждена.")
			w.stageLabel = appSetupWizardStageTitle(appSetupStageFiles)
			w.render()
			w.applyDesign(appSetupWizardLayoutFor(ww, hh, c.dpi, p, true))
			for _, id := range []int{appSetupWizardStep, appSetupWizardHeading, appSetupWizardBody} {
				appSetupWizardAssertMeasuredText(t, w, id, p, c.dpi)
			}
			if !w.designLayout.compact {
				for _, id := range []int{appSetupWizardBrandName, appSetupWizardBrandMeta, appSetupWizardRailTitle,
					appSetupWizardRailReview, appSetupWizardRailFinish, appSetupWizardRailVersion} {
					appSetupWizardAssertMeasuredText(t, w, id, p, c.dpi)
				}
			}
		}
	}
}
