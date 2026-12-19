//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func TestSiteEditorSavedSizeClampsAndScales(t *testing.T) {
	stored := siteEditorSize{1000, 800, 96}
	if w, h := fitSiteEditorSize(stored, 144, 850, 670, 1900, 1400); w != 1500 || h != 1200 {
		t.Fatalf("DPI restore: %d×%d", w, h)
	}
	if w, h := fitSiteEditorSize(stored, 96, 650, 510, 900, 740); w != 900 || h != 740 {
		t.Fatalf("small work-area clamp: %d×%d", w, h)
	}
	if w, h := fitSiteEditorSize(siteEditorSize{50000, 50000, 96}, 96, 840, 669, 1920, 1080); w != 840 || h != 669 {
		t.Fatalf("corrupt width accepted: %d×%d", w, h)
	}
	f := filepath.Join(t.TempDir(), "layout.json")
	if e := os.WriteFile(f, []byte(`{"Width":999999,"Height":800,"DPI":96}`), 0600); e != nil {
		t.Fatal(e)
	}
	if s := readSiteEditorSize(f); s.valid() {
		t.Fatal("oversized local placement was accepted")
	}
}

func TestSiteEditorWindowExpandsAndRestoresWithoutScrollJump(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old := state
	state = State{}
	defer func() { state = old }()
	if !makeSiteRulesWindow() {
		t.Fatal("could not create isolated editor")
	}
	defer func() {
		if siteWindow != 0 {
			call("DestroyWindow", siteWindow)
		}
	}()
	if call("IsWindowVisible", siteWindow) != 0 {
		t.Fatal("editor should stay hidden")
	}
	d := siteEditor
	if d == nil {
		t.Fatal("editor layout not initialized")
	}
	var tracking windowMinMax
	send(siteWindow, 0x24, 0, uintptr(unsafe.Pointer(&tracking)))
	if tracking.minTrack != (point{int32(d.minW), int32(d.minH)}) {
		t.Fatalf("incorrect track minimum: %v", tracking.minTrack)
	}
	initial := d.last
	if call("GetWindowLongPtrW", siteWindow, ^uintptr(15))&0x00040000 == 0 {
		t.Fatal("dialog has no resizable frame")
	}
	work := currentWorkArea(siteWindow)
	w, h := initialSiteEditorSize(siteEditorSize{}, d.dpi, d.minW, d.minH, int(work.right-work.left), int(work.bottom-work.top))
	if initial.Width != w || initial.Height != h {
		t.Fatalf("first open %v, want %d×%d", initial, w, h)
	}
	assertSiteControlGeometry(t, siteWindow)
	var client windowRect
	call("GetClientRect", siteWindow, uintptr(unsafe.Pointer(&client)))
	if grip := d.gripRect(client); grip != (windowRect{}) {
		for _, id := range []int{idSaveSites, idCancelSites} {
			r := dashboardChildRect(siteWindow, call("GetDlgItem", siteWindow, uintptr(id)))
			if r.right > grip.left && r.bottom > grip.top {
				t.Fatalf("button %d overlaps resize grip: %v / %v", id, r, grip)
			}
		}
		pt := point{grip.left + 1, grip.top + 1}
		if call("ClientToScreen", siteWindow, uintptr(unsafe.Pointer(&pt))) == 0 {
			t.Fatal("could not map resize grip to screen")
		}
		packed := uintptr(uint16(pt.X)) | uintptr(uint16(pt.Y))<<16
		if hit := send(siteWindow, 0x84, 0, packed); hit != 17 {
			t.Fatalf("resize grip hit-test = %d, want HTBOTTOMRIGHT", hit)
		}
	}
	log := make([]string, 80)
	for i := range log {
		log[i] = fmt.Sprintf("rule%d.example.com", i)
	}
	setText(siteDomains, strings.Join(log, "\r\n"))
	setSiteList(siteAvailable, log, false)
	send(siteAvailable, 0x197, 35, 0) // LB_SETTOPINDEX
	send(siteDomains, 0xb6, 0, 26)    // EM_LINESCROLL
	availTop, domainsTop := send(siteAvailable, 0x18e, 0, 0), send(siteDomains, 0xce, 0, 0)
	if availTop == 0 || domainsTop == 0 {
		t.Fatal("scroll fixtures didn't advance")
	}
	beforeList, beforeSelected, beforeDomains := dashboardChildRect(siteWindow, siteAvailable), dashboardChildRect(siteWindow, siteSelected), dashboardChildRect(siteWindow, siteDomains)
	save := call("GetDlgItem", siteWindow, idSaveSites)
	beforeSave := dashboardChildRect(siteWindow, save)
	dx, dy := min(180, int(work.right-work.left)-initial.Width), min(120, int(work.bottom-work.top)-initial.Height)
	if dx < 60 || dy < 50 {
		// Very small test desktop may legitimately refuse further enlargement.
		// Hidden resize still exercises geometry; the open path clamps at the work area.
		dx, dy = 150, 100
	}
	send(siteWindow, 0x231, 0, 0)
	call("SetWindowPos", siteWindow, 0, 0, 0, uintptr(initial.Width+dx), uintptr(initial.Height+dy), 0x16) // NOMOVE | NOZORDER | NOACTIVATE
	if got := dashboardChildRect(siteWindow, siteAvailable); got != beforeList {
		t.Fatalf("relayout was not batched: %v -> %v", beforeList, got)
	}
	send(siteWindow, 0x113, siteEditorResizeTimer, 0)
	afterList, afterSelected, afterDomains := dashboardChildRect(siteWindow, siteAvailable), dashboardChildRect(siteWindow, siteSelected), dashboardChildRect(siteWindow, siteDomains)
	afterSave := dashboardChildRect(siteWindow, save)
	if afterList.right <= beforeList.right || afterList.bottom <= beforeList.bottom || afterSelected.left <= beforeSelected.left || afterSelected.bottom <= beforeSelected.bottom || afterDomains.top <= beforeDomains.top || afterDomains.right <= beforeDomains.right || afterDomains.bottom-afterDomains.top <= beforeDomains.bottom-beforeDomains.top || afterSave.left <= beforeSave.left || afterSave.top <= beforeSave.top {
		t.Fatalf("children not expanded or anchored: %v %v %v %v", afterList, afterSelected, afterDomains, afterSave)
	}
	if got := send(siteAvailable, 0x18e, 0, 0); got != availTop {
		t.Fatalf("catalog scrolled from %d to %d", availTop, got)
	}
	if got := send(siteDomains, 0xce, 0, 0); got != domainsTop {
		t.Fatalf("domains scrolled from %d to %d", domainsTop, got)
	}
	if _, e := os.Stat(siteEditorLayoutPath()); !os.IsNotExist(e) {
		t.Fatal("persisted while dragging")
	}
	send(siteWindow, 0x232, 0, 0)
	assertSiteControlGeometry(t, siteWindow)
	if dir := os.Getenv("XPROXY_SITE_EDITOR_LARGE_RENDER_DIR"); dir != "" {
		renderSiteDialog(t, siteWindow, filepath.Join(dir, "XProxy-GeoSite-large.png"))
	}
	latest := readSiteEditorSize(siteEditorLayoutPath())
	if !latest.valid() || latest.Width <= initial.Width || latest.Height <= initial.Height {
		t.Fatalf("did not persist normal expanded size: %v (original %v)", latest, initial)
	}
	call("DestroyWindow", siteWindow)
	if !makeSiteRulesWindow() {
		t.Fatal("reopen after persisting")
	}
	w, h = fitSiteEditorSize(latest, siteEditor.dpi, siteEditor.minW, siteEditor.minH, int(work.right-work.left), int(work.bottom-work.top))
	if s := siteEditor.last; s.Width != w || s.Height != h {
		t.Fatalf("reopened to %v, want %d×%d", s, w, h)
	}
	assertSiteControlGeometry(t, siteWindow)
}
