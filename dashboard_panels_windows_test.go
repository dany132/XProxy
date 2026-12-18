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

func TestDashboardSplitMinimumAtSeveralDPI(t *testing.T) {
	before := mainUIScale
	defer func() { mainUIScale = before }()
	for _, scale := range []int{590, 1000, 1250, 1500, 2000} {
		mainUIScale = scale
		for _, extra := range []int{0, scaleMain(200), scaleMain(960)} {
			w, h := scaleMain(mainClientWidth)+extra, scaleMain(mainClientHeight)+extra
			tx, ty, bx, by, dx, dy := dashboardPanelExtents(w, h)
			for _, hi := range []int{1, 9999} {
				l, r, p, j := dashboardPanelDeltas(w, h, dashboardRatios{hi, hi})
				if l+r != dx || p+j != dy {
					t.Fatalf("space not redistributed: dpi=%d, extra=%d, split=%d", scale, extra, hi)
				}
				if got := bx + l; got < scaleMain(dashboardMinServers) || tx-got < scaleMain(dashboardMinRules) {
					t.Fatalf("too narrow: dpi=%d, split=%d, widths=%d/%d", scale, hi, got, tx-got)
				}
				if got := by + p; got < scaleMain(dashboardMinWork) || ty-got < scaleMain(dashboardMinJournal) {
					t.Fatalf("too short: dpi=%d, split=%d, heights=%d/%d", scale, hi, got, ty-got)
				}
			}
			l, r, p, j := dashboardPanelDeltas(w, h, dashboardRatios{})
			if l != dx*56/100 || r != dx-l || p != dy*3/5 || j != dy-p {
				t.Fatalf("default layout changed at scale=%d extra=%d: %v", scale, extra, []int{l, r, p, j})
			}
		}
	}
}
func TestDashboardSplitCorruptPersistence(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "dashboard-panels.json")
	for _, case0 := range []struct {
		raw  string
		want dashboardRatios
	}{
		{"{\"servers\":-1,\"work\":6200}", dashboardRatios{Work: 6200}},
		{"{\"servers\":4200,\"work\":10000}", dashboardRatios{Servers: 4200}},
		{"not-json", dashboardRatios{}},
	} {
		if err := os.WriteFile(file, []byte(case0.raw), 0600); err != nil {
			t.Fatal(err)
		}
		if got := loadDashboardPanels(file); got != case0.want {
			t.Fatalf("got %+v after %q; want %+v", got, case0.raw, case0.want)
		}
	}
}
func panelMouseParam(x, y int) uintptr { return uintptr(uint16(x)) | uintptr(uint16(y))<<16 }
func centerOfDashboardRect(r windowRect) (int, int) {
	return int((r.left + r.right) / 2), int((r.top + r.bottom) / 2)
}
func checkSplitActionCaptions(t *testing.T, h uintptr) {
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

func checkInteractiveDashboardSplits(t *testing.T, h uintptr) {
	t.Helper()
	t.Setenv("LOCALAPPDATA", t.TempDir())
	before, beforeSaved := dashboardPanels, savedDashboardPanels
	defer func() {
		dashboardPanels, savedDashboardPanels = before, beforeSaved
		dashboardSplitDrag.axis, dashboardSplitHover = dashboardNoSplit, dashboardNoSplit
		layoutDashboardWindow(h, true)
	}()
	initDashboardPanels()
	layoutDashboardWindow(h, true)
	initial := func(id int) windowRect { return controlClientRect(h, controls[id]) }
	wOf := func(r windowRect) int32 { return r.right - r.left }
	hOf := func(r windowRect) int32 { return r.bottom - r.top }
	server0, rules0, log0, hero0 := initial(idProfiles), initial(idRules), initial(idLog), initial(idStart)
	// Model an active session with a long journal that the reader has scrolled back into.
	lines := make([]string, 360)
	for i := range lines {
		lines[i] = fmt.Sprintf("Строка журнала %03d: соединение проксировано", i)
	}
	setText(controls[idLog], strings.Join(lines, "\r\n"))
	wantLog := textOf(controls[idLog])
	send(controls[idLog], 0x115, 6, 0) // WM_VSCROLL, SB_TOP
	send(controls[idLog], 0xb6, 0, 60) // EM_LINESCROLL
	journalFirst := send(controls[idLog], 0xce, 0, 0)
	if journalFirst == 0 || journalAtBottom(controls[idLog]) {
		t.Fatalf("journal fixture is not scrolled into the middle: first line %d", journalFirst)
	}
	checkLog := func() {
		t.Helper()
		if got := send(controls[idLog], 0xce, 0, 0); got != journalFirst || textOf(controls[idLog]) != wantLog {
			t.Fatalf("journal jumped or changed after moving a divider: first line %d, want %d", got, journalFirst)
		}
	}
	checkPath := func() {
		t.Helper()
		table, name, path := initial(idRules), dashboardChildRect(h, programCount), dashboardChildRect(h, mainRuleLabel)
		if got, want := path.left-table.left, int32(programPathOffset()); got != want || name.right >= path.left {
			t.Fatalf("rule labels overlap/misalign: name=%v path=%v table=%v offset=%d want=%d", name, path, table, got, want)
		}
	}
	checkPath()
	snap := func() dashboardRatios { return loadDashboardPanels(dashboardPanelFile()) }
	v, _ := dashboardSplitRects()
	x, y := centerOfDashboardRect(v)
	if got := dashboardSplitHit(x, y); got != dashboardVertical {
		t.Fatalf("vertical handle is not reachable: %d", got)
	}
	send(h, 0x201, 1, panelMouseParam(x, y))
	if dashboardSplitDrag.axis != dashboardVertical {
		t.Fatal("did not begin vertical drag")
	}
	for dx := 1; dx <= scaleMain(60); dx++ {
		send(h, 0x200, 1, panelMouseParam(x-dx, y))
	}
	if got := initial(idRules); got != rules0 {
		t.Fatalf("burst of mouse events relaid out controls before a frame: %v → %v", rules0, got)
	}
	x -= scaleMain(60)
	send(h, 0x113, dashboardDragTimerID, 0)
	checkPath()
	checkLog()
	server1, rules1 := initial(idProfiles), initial(idRules)
	if wOf(server1) >= wOf(server0) || wOf(rules1) <= wOf(rules0) || wOf(server1)+wOf(rules1) != wOf(server0)+wOf(rules0) {
		t.Fatalf("width was not given to the neighbouring panel: %v %v", server1, rules1)
	}
	if _, err := os.Stat(dashboardPanelFile()); !os.IsNotExist(err) {
		t.Fatalf("drag should not write settings: %v", err)
	}
	send(h, 0x202, 0, panelMouseParam(x, y))
	if dashboardSplitDrag.axis != dashboardNoSplit || snap().Servers <= 0 || snap().Work != 0 {
		t.Fatal("vertical drag did not save its split on release")
	}

	_, bar := dashboardSplitRects()
	x, y = centerOfDashboardRect(bar)
	if got := dashboardSplitHit(x, y); got != dashboardHorizontal {
		t.Fatalf("horizontal handle is not reachable: %d", got)
	}
	saved := snap()
	send(h, 0x201, 1, panelMouseParam(x, y))
	for dy := 1; dy <= scaleMain(130); dy++ {
		send(h, 0x200, 1, panelMouseParam(x, y-dy))
	}
	if got := initial(idLog); got.bottom-got.top != log0.bottom-log0.top {
		t.Fatalf("journal resized before a frame: %v → %v", log0, got)
	}
	y -= scaleMain(130)
	send(h, 0x113, dashboardDragTimerID, 0)
	checkLog()
	// New events are not suspended during a drag, even while the reader
	// is scrolled back. The next frame must preserve the new tail as well.
	journalLine("Новая строка во время перетягивания", false)
	wantLog = textOf(controls[idLog])
	if !strings.HasSuffix(wantLog, "Новая строка во время перетягивания") {
		t.Fatal("journal did not accept live events during drag")
	}
	checkLog()
	if snap() != saved {
		t.Fatal("horizontal drag wrote settings before release")
	}
	if got := initial(idLog); hOf(got) <= hOf(log0) || hOf(initial(idRules)) >= hOf(rules1) {
		t.Fatalf("journal has not expanded or rules have not shrunk: %v %v", got, initial(idRules))
	}
	send(h, 0x202, 0, panelMouseParam(x, y))
	if saved = snap(); saved.Servers == 0 || saved.Work == 0 {
		t.Fatalf("missing second saved split: %+v", saved)
	}
	if got := initial(idStart); got != hero0 {
		t.Fatalf("top status strip moved: %v -> %v", hero0, got)
	}
	for _, pair := range [][2]int{{idSwitch, idRemove}, {idTCP, idTest}, {idTest, idSpeed}, {idSpeed, idCheckAll}, {idBrowse, idRunning}} {
		if a, b := initial(pair[0]), initial(pair[1]); a.right >= b.left {
			t.Fatalf("buttons %v overlap: %v and %v", pair, a, b)
		}
	}
	if a, b := initial(idRules), initial(idDelRule); a.bottom >= b.top {
		t.Fatal("rules list overlaps its actions")
	}
	if a, b := initial(idSiteRuleList), initial(idSitesInMain); a.bottom >= b.top {
		t.Fatal("site rules list overlaps its footer action")
	}
	if a, b := initial(idSitesInMain), initial(idLog); a.bottom >= b.top {
		t.Fatal("site card overlaps the journal")
	}
	if hOf(initial(idProfiles)) < int32(scaleMain(dashboardServerRowHeight)) || hOf(initial(idRules)) < int32(scaleMain(dashboardProgramRowHeight*2)) {
		t.Fatal("a list lost all usable visible rows")
	}
	for _, i := range []int{idProfiles, idRules, idLog} {
		if call("GetWindowLongPtrW", controls[i], ^uintptr(15))&0x00200000 == 0 {
			t.Fatalf("drag removed scrollbar: %d", i)
		}
	}

	checkSplitActionCaptions(t, h)
	checkDashboardFooter(t, h)
	checkPath()
	checkLog()

	// Read as from a fresh invocation, and check it does not depend on pixels.
	wantWidth, wantHeight := wOf(initial(idProfiles)), hOf(initial(idLog))
	dashboardPanels, savedDashboardPanels = dashboardRatios{}, dashboardRatios{}
	layoutDashboardWindow(h, true)
	initDashboardPanels()
	layoutDashboardWindow(h, true)
	if dashboardPanels != saved || wOf(initial(idProfiles)) != wantWidth || hOf(initial(idLog)) != wantHeight {
		t.Fatalf("restored split differs: got %+v want %+v", dashboardPanels, saved)
	}
	// Actively shrink the rules and journal as well; the opposite extrema
	// must leave room for their existing headers, buttons and list rows.
	v, _ = dashboardSplitRects()
	x, y = centerOfDashboardRect(v)
	send(h, 0x201, 1, panelMouseParam(x, y))
	x += scaleMain(500)
	send(h, 0x200, 1, panelMouseParam(x, y))
	send(h, 0x202, 0, panelMouseParam(x, y))
	if wOf(initial(idRules)) < int32(scaleMain(dashboardMinRules-40)) {
		t.Fatal("rules panel shrank under its minimum")
	}
	_, bar = dashboardSplitRects()
	x, y = centerOfDashboardRect(bar)
	send(h, 0x201, 1, panelMouseParam(x, y))
	y += scaleMain(500)
	send(h, 0x200, 1, panelMouseParam(x, y))
	send(h, 0x202, 0, panelMouseParam(x, y))
	if hOf(initial(idLog)) < int32(scaleMain(dashboardMinJournal-(journalViewportY-dashboardJournalY)-20)-1) {
		t.Fatal("journal shrank under its minimum")
	}
	checkSplitActionCaptions(t, h)
	checkDashboardFooter(t, h)
	checkPath()
	checkLog()
	v, bar = dashboardSplitRects()
	x, y = centerOfDashboardRect(v)
	send(h, 0x203, 1, panelMouseParam(x, y))
	if got := snap(); got.Servers != 0 || got.Work == 0 {
		t.Fatalf("double click should reset only the vertical split: %+v", got)
	}
	_, bar = dashboardSplitRects()
	x, y = centerOfDashboardRect(bar)
	send(h, 0x203, 1, panelMouseParam(x, y))
	if got := snap(); got != (dashboardRatios{}) {
		t.Fatalf("both splits should be reset: %+v", got)
	}
	if initial(idProfiles) != server0 || initial(idRules) != rules0 || initial(idLog) != log0 {
		t.Fatal("reset did not restore original geometry")
	}
	if dir := os.Getenv("XPROXY_PANELS_RENDER_TEST_DIR"); dir != "" {
		prevState, prevRows, prevMetrics := state, displayedPrograms, metrics
		defer func() { state, displayedPrograms, metrics = prevState, prevRows, prevMetrics }()
		dashboardPanels = dashboardRatios{Servers: 4200, Work: 5500}
		layoutDashboardWindow(h, true)
		if err := renderModernPreview(t, dir, mainUIScale, mainLayoutWidth, mainLayoutHeight); err != nil {
			t.Fatal(err)
		}
	}
}

// This catches an incorrect viewport origin or BitBlt source when the
// invalidated rectangle begins below/right of the client's origin.
func TestDashboardPaintClipsToDirtyRectangle(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	beforeW, beforeH, beforeScale := mainLayoutWidth, mainLayoutHeight, mainUIScale
	beforePanels := dashboardPanels
	defer func() {
		mainLayoutWidth, mainLayoutHeight, mainUIScale = beforeW, beforeH, beforeScale
		dashboardPanels = beforePanels
	}()
	mainLayoutWidth, mainLayoutHeight, mainUIScale = 1000, 850, 1000
	dashboardPanels = dashboardRatios{Servers: 4700, Work: 6500}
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
