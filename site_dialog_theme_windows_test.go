//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestSiteDialogOnlyOffersAutomaticMode(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old := state
	previous := SiteRules{Enabled: true, Categories: []string{"openai"}, Domains: []string{"example.com"}, Password: "example-only", Port: 18088}
	state = State{Sites: previous}
	defer func() { state = old }()
	if !makeSiteRulesWindow() {
		t.Fatal("could not create isolated site dialogue")
	}
	defer call("DestroyWindow", siteWindow)
	if len(chosenSiteGroups) != 1 || siteCatalogLabel(chosenSiteGroups[0]) != "OpenAI / ChatGPT  ·  openai" {
		t.Fatalf("OpenAI label missing: %v", chosenSiteGroups)
	}
	foundAutoNotice := false
	for child := call("GetWindow", siteWindow, 5); child != 0; child = call("GetWindow", child, 2) {
		v := textOf(child)
		caption := strings.ToLower(v)
		for _, hidden := range []string{"18088", "example-only", "вручную", "пароль", "как настроить браузер", "+ youtube"} {
			if strings.Contains(caption, hidden) {
				t.Fatalf("unexpected manual configuration in editor: %q", v)
			}
		}
		if strings.Contains(v, "прокси Windows") {
			foundAutoNotice = true
		}
	}
	if !foundAutoNotice || len(siteDialogSurface.boxes) != 5 || len(siteDialogSurface.dividers) != 3 {
		t.Fatal("no automatic-mode explanation or panel hierarchy")
	}
	if got := textOf(siteChosenCount); got != "Выбрано: 1" {
		t.Fatalf("selection counter: %q", got)
	}
	switchSiteCatalog(tabGeoIP)
	if got := textOf(siteChosenCount); got != "Выбрано: 0" {
		t.Fatalf("GeoIP selection counter: %q", got)
	}
	switchSiteCatalog(tabGeoSite)
	if got := textOf(siteChosenCount); got != "Выбрано: 1" {
		t.Fatalf("GeoSite selection counter after round trip: %q", got)
	}
	assertSiteControlGeometry(t, siteWindow)
	draft := siteRulesDraft()
	if !draft.AutoBrowser || !draft.Enabled || draft.Port != 0 || draft.Password != "" {
		t.Fatal("new rules should draft automatic settings only")
	}
	if !siteRulesConfirmAutomatic(previous, draft) {
		t.Fatal("switching a previously enabled profile must be confirmed")
	}
	if state.Sites.AutoBrowser || state.Sites.Password != previous.Password || state.Sites.Port != previous.Port {
		t.Fatal("opening the editor must not migrate or overwrite existing settings")
	}
	if dir := os.Getenv("XPROXY_SITE_DIALOG_RENDER_TEST_DIR"); dir != "" {
		renderSiteDialog(t, siteWindow, filepath.Join(dir, "XProxy-GeoSite.png"))
	}
}

func assertSiteControlGeometry(t *testing.T, w uintptr) {
	t.Helper()
	var winRect windowRect
	call("GetClientRect", w, uintptr(unsafe.Pointer(&winRect)))
	dc := call("GetDC", w)
	if dc == 0 {
		t.Fatal("missing dialog DC")
	}
	defer call("ReleaseDC", w, dc)
	for child := call("GetWindow", w, 5); child != 0; child = call("GetWindow", child, 2) {
		r := controlClientRect(w, child)
		style := call("GetWindowLongPtrW", child, ^uintptr(15))
		if controlClass(child) == "Button" && style&15 == 11 {
			old, _, _ := gdi.NewProc("SelectObject").Call(dc, send(child, 0x31, 0, 0))
			label := syscall.StringToUTF16(textOf(child))
			var bounds point
			gdi.NewProc("GetTextExtentPoint32W").Call(dc, uintptr(unsafe.Pointer(&label[0])), uintptr(len(label)-1), uintptr(unsafe.Pointer(&bounds)))
			gdi.NewProc("SelectObject").Call(dc, old)
			p := siteDialogSurface
			if bounds.X > r.right-r.left-int32(p.px(18)) {
				t.Fatalf("button label clipped: %q, %v in %v", textOf(child), bounds, r)
			}
		}
		if r.left < 0 || r.top < 0 || r.right > winRect.right || r.bottom > winRect.bottom {
			t.Fatalf("child clipped: %q %v in %v", textOf(child), r, winRect)
		}
	}
}

func renderSiteDialog(t *testing.T, w uintptr, path string) {
	t.Helper()
	var r windowRect
	call("GetClientRect", w, uintptr(unsafe.Pointer(&r)))
	s := makeTestSurface(t, int(r.right), int(r.bottom))
	defer s.close()
	p := siteDialogSurface
	if p == nil {
		t.Fatal("missing dialog surface")
	}
	p.erased(w, s.dc)
	for child := call("GetWindow", w, 5); child != 0; child = call("GetWindow", child, 2) {
		style := call("GetWindowLongPtrW", child, ^uintptr(15)) // GWL_STYLE
		if style&0x10000000 == 0 {
			continue
		}
		area := controlClientRect(w, child)
		class := strings.ToUpper(controlClass(child))
		if class == "BUTTON" && style&15 == 11 {
			d := drawItem{id: uint32(call("GetDlgCtrlID", child)), window: child, dc: s.dc, rect: area}
			if style&0x08000000 != 0 {
				d.state = dDisabled
			}
			p.draw(&d)
			continue
		}
		p.tint(0x138, s.dc, child)
		prev, _, _ := gdi.NewProc("SelectObject").Call(s.dc, send(child, 0x31, 0, 0))
		gdi.NewProc("SetBkMode").Call(s.dc, 1)
		paint := func(value string, line windowRect, flags uintptr) {
			call("DrawTextW", s.dc, uintptr(unsafe.Pointer(utf(value))), ^uintptr(0), uintptr(unsafe.Pointer(&line)), flags)
		}
		switch class {
		case "BUTTON":
			x, y, k := area.left+int32(p.px(3)), area.top+int32(p.px(5)), int32(p.px(16))
			fill := uintptr(siteGraphiteField)
			if send(child, 0xf0, 0, 0) == 1 {
				fill = siteGraphiteAccent
			}
			radius := uintptr(p.px(5))
			if style&15 == 9 {
				radius = uintptr(k)
			}
			roundedShape(s.dc, windowRect{x, y, x + k, y + k}, fill, siteGraphiteBorder, radius)
			if send(child, 0xf0, 0, 0) == 1 {
				check := windowRect{x + 1, y - 1, x + k, y + k}
				gdi.NewProc("SetTextColor").Call(s.dc, siteGraphiteInk)
				paint("✓", check, 0x825)
				gdi.NewProc("SetTextColor").Call(s.dc, siteGraphiteText)
			}
			area.left = x + k + int32(p.px(8))
			paint(textOf(child), area, 0x824)
		case "LISTBOX":
			rows := int(send(child, 0x18b, 0, 0))
			top := int(send(child, 0x18e, 0, 0))
			height := int32(send(child, 0x1a1, 0, 0))
			if height <= 0 {
				height = int32(p.px(20))
			}
			for idx := top; idx >= 0 && idx < rows; idx++ {
				line := area
				line.top += int32(idx-top) * height
				line.bottom = line.top + height
				if line.bottom > area.bottom {
					break
				}
				n := int(int32(send(child, 0x18a, uintptr(idx), 0)))
				if n < 1 || n > 500 {
					continue
				}
				buf := make([]uint16, n+1)
				send(child, 0x189, uintptr(idx), uintptr(unsafe.Pointer(&buf[0])))
				paint(syscall.UTF16ToString(buf), line, 0x8824)
			}
		case "EDIT":
			v := textOf(child)
			if child == siteSearch && v == "" {
				v = activeSiteCatalog.cue()
			}
			if style&4 == 0 {
				paint(v, area, 0x8824)
			} else {
				paint(v, area, 0x810)
			}
		default:
			flags := uintptr(0x810)
			if style&0x1f == 2 {
				flags |= 2
			} // SS_RIGHT
			paint(textOf(child), area, flags)
		}
		if prev != 0 {
			gdi.NewProc("SelectObject").Call(s.dc, prev)
		}
	}
	if e := s.png(path); e != nil {
		t.Fatal(e)
	}
}
