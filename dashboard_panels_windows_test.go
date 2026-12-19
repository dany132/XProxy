//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestDashboardFixedDefaultsAtSeveralDPI(t *testing.T) {
	before := mainUIScale
	defer func() { mainUIScale = before }()
	for _, scale := range []int{590, 1000, 1250, 1500, 2000} {
		mainUIScale = scale
		for _, extra := range []int{0, scaleMain(200), scaleMain(960)} {
			w, h := scaleMain(mainClientWidth)+extra, scaleMain(mainClientHeight)+extra
			l, r, p, j := dashboardPanelDeltas(w, h)
			if l != extra*56/100 || r != extra-l || p != extra*3/5 || j != extra-p {
				t.Fatalf("default layout changed at scale=%d extra=%d: %v", scale, extra, []int{l, r, p, j})
			}
		}
	}
}

func panelMouseParam(x, y int) uintptr { return uintptr(uint16(x)) | uintptr(uint16(y))<<16 }
func checkDashboardActionCaptions(t *testing.T, h uintptr) {
	t.Helper()
	s := makeTestSurface(t, 2, 2)
	defer s.close()
	selectObject := gdi.NewProc("SelectObject")
	for _, id := range []int{idAdd, idSwitch, idRemove, idTCP, idTest, idSpeed, idCheckAll, idBrowse, idRunning, idDelRule, idSitesInMain} {
		ctl := controls[id]
		caption := textOf(ctl)
		bounds := controlClientRect(h, ctl)
		f := send(ctl, 0x31, 0, 0)
		old, _, _ := selectObject.Call(s.dc, f)
		var size point
		str := utf(caption)
		gdi.NewProc("GetTextExtentPoint32W").Call(s.dc, uintptr(unsafe.Pointer(str)), uintptr(len(syscall.StringToUTF16(caption))-1), uintptr(unsafe.Pointer(&size)))
		selectObject.Call(s.dc, old)
		inset := 7
		if dashboardUsesFooterFont(id) {
			inset = dashboardFooterTextInset
		}
		if int(size.X)+2*scaleMain(inset) > int(bounds.right-bounds.left) || size.Y >= bounds.bottom-bounds.top {
			t.Errorf("panel button %q clips: text %v in %v", caption, size, bounds)
		}
	}
}

func checkDashboardFooter(t *testing.T, h uintptr) {
	t.Helper()
	head := controlClientRect(h, controls[idSwitch])
	left, right, _, _ := dashboardExtra()
	browse := controlClientRect(h, controls[idBrowse])
	siteSettings := controlClientRect(h, controls[idSitesInMain])
	if siteSettings.left != browse.left || siteSettings.top != browse.top || siteSettings.bottom != browse.bottom {
		t.Errorf("site action not aligned with the rules footer: %v vs %v", siteSettings, browse)
	}
	remove := controlClientRect(h, controls[idDelRule])
	if want := int32(scaleMain(dashboardRuleEdge+dashboardRuleFooterPad) + left); browse.left != want {
		t.Errorf("rule import actions not anchored left: %d; want %d", browse.left, want)
	}
	if want := int32(scaleMain(dashboardEndX-dashboardRuleFooterPad-dashboardRuleActionWidth) + scaleMain(dashboardRuleActionWidth) + left + right); remove.right != want {
		t.Errorf("rule remove action not anchored right: %d; want %d", remove.right, want)
	}
	var ruleWidth int32
	for i, id := range []int{idSwitch, idRemove, idTCP, idTest, idSpeed, idCheckAll, idBrowse, idRunning, idDelRule} {
		r := controlClientRect(h, controls[id])
		if r.top != head.top || r.bottom != head.bottom {
			t.Errorf("action %d not aligned with footer: %v vs %v", id, r, head)
		}
		if i >= 6 {
			if i == 6 {
				ruleWidth = r.right - r.left
			}
			if r.right-r.left != ruleWidth {
				t.Errorf("rule action %d width differs: %v; want %d", id, r, ruleWidth)
			}
		}
	}
	for _, ids := range [][2]int{{idSwitch, idRemove}, {idRemove, idTCP}, {idTCP, idTest}, {idTest, idSpeed}, {idSpeed, idCheckAll}, {idBrowse, idRunning}, {idRunning, idDelRule}} {
		a, b := controlClientRect(h, controls[ids[0]]), controlClientRect(h, controls[ids[1]])
		if a.right >= b.left {
			t.Errorf("footer actions overlap: %v %v %v", ids, a, b)
		}
	}
}

func checkFixedDashboardGutters(t *testing.T, h uintptr) {
	t.Helper()
	legacy := filepath.Join(localDir(), "dashboard-panels.json")
	const oldRatios = `{"servers":4200,"work":5500}`
	if err := os.MkdirAll(filepath.Dir(legacy), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(oldRatios), 0600); err != nil {
		t.Fatal(err)
	}
	layoutDashboardWindow(h, true)
	ids := []int{idProfiles, idRules, idLog, idStart}
	before := map[int]windowRect{}
	for _, id := range ids {
		before[id] = controlClientRect(h, controls[id])
	}
	if got := before[idProfiles]; got != dashboardPosition(mainLayoutItem{id: idProfiles, x: serverListX, y: serverListY, w: serverListWidth, h: serverListHeight}) {
		t.Fatalf("server geometry differs from the fixed default: %v", got)
	}
	lines := make([]string, 360)
	for i := range lines {
		lines[i] = fmt.Sprintf("Строка журнала %03d: соединение проксировано", i)
	}
	journal := controls[idLog]
	setText(journal, strings.Join(lines, "\r\n"))
	wantText := textOf(journal)
	send(journal, 0x115, 6, 0) // WM_VSCROLL, SB_TOP
	send(journal, 0xb6, 0, 60) // EM_LINESCROLL
	wantTop := send(journal, 0xce, 0, 0)
	if wantTop == 0 || journalAtBottom(journal) {
		t.Fatal("the journal did not scroll into the middle")
	}

	left, right, pane, _ := dashboardExtra()
	points := []point{
		{int32((scaleMain(dashboardServerEdge)+scaleMain(dashboardRuleEdge))/2 + left),
			int32((scaleMain(dashboardPaneY) + scaleMain(dashboardPaneBottom) + pane) / 2)},
		{int32((scaleMain(dashboardLeftEdge) + scaleMain(dashboardEndX) + left + right) / 2),
			int32((scaleMain(dashboardPaneBottom)+scaleMain(dashboardJournalY))/2 + pane)},
	}
	var client windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	screen := makeTestSurface(t, int(client.right), int(client.bottom))
	defer screen.close()
	drawDashboard(screen.dc, client)
	gdi.NewProc("GdiFlush").Call()
	get := gdi.NewProc("GetPixel")
	capture := call("GetCapture")
	for _, p := range points {
		if got, _, _ := get.Call(screen.dc, uintptr(p.X), uintptr(p.Y)); got != backgroundColor {
			t.Errorf("a painted grip remains in the panel gutter at %v: %#x", p, got)
		}
		x, y := int(p.X), int(p.Y)
		send(h, 0x201, 1, panelMouseParam(x, y))
		if call("GetCapture") != capture {
			t.Fatal("dashboard gutter still captures the pointer")
		}
		send(h, 0x200, 1, panelMouseParam(x+scaleMain(90), y+scaleMain(90)))
		send(h, 0x202, 0, panelMouseParam(x+scaleMain(90), y+scaleMain(90)))
		send(h, 0x203, 1, panelMouseParam(x, y))
	}
	for id, was := range before {
		if got := controlClientRect(h, controls[id]); got != was {
			t.Errorf("panel gesture moved control %d: %v -> %v", id, was, got)
		}
	}
	if got := send(journal, 0xce, 0, 0); got != wantTop || textOf(journal) != wantText {
		t.Fatalf("panel gesture changed journal scroll/content: %d != %d", got, wantTop)
	}
	if raw, err := os.ReadFile(legacy); err != nil || string(raw) != oldRatios {
		t.Fatalf("legacy panel file was touched: %q, %v", raw, err)
	}
	checkDashboardPanelAlignment(t, h)
	checkDashboardActionCaptions(t, h)
	checkDashboardFooter(t, h)
}

// This catches an incorrect viewport origin or BitBlt source when the
// invalidated rectangle begins below/right of the client's origin.
func TestDashboardPaintClipsToDirtyRectangle(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	beforeW, beforeH, beforeScale := mainLayoutWidth, mainLayoutHeight, mainUIScale
	defer func() {
		mainLayoutWidth, mainLayoutHeight, mainUIScale = beforeW, beforeH, beforeScale
	}()
	mainLayoutWidth, mainLayoutHeight, mainUIScale = 1000, 850, 1000
	screen := makeTestSurface(t, 1000, 850)
	reference := makeTestSurface(t, 1000, 850)
	defer screen.close()
	defer reference.close()
	client := windowRect{right: 1000, bottom: 850}
	dirty := windowRect{left: 300, top: 350, right: 750, bottom: 700}
	const untouched = uintptr(0x655432)
	outlineFill(screen.dc, client, untouched)
	drawDashboard(reference.dc, client)
	paintDashboardBuffer(screen.dc, dirty, client)
	get := gdi.NewProc("GetPixel")
	for _, xy := range []point{{300, 350}, {450, 480}, {600, 560}, {749, 699}} {
		a, _, _ := get.Call(screen.dc, uintptr(xy.X), uintptr(xy.Y))
		b, _, _ := get.Call(reference.dc, uintptr(xy.X), uintptr(xy.Y))
		if a != b || a == untouched {
			t.Errorf("dirty pixel %v: got %#x want %#x", xy, a, b)
		}
	}
	if a, _, _ := get.Call(screen.dc, 299, 350); a != untouched {
		t.Errorf("paint escaped dirty rectangle: %#x", a)
	}
}
