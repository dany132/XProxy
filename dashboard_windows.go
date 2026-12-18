//go:build windows

package main

import (
	"fmt"
	"strings"
	"unsafe"
)

const (
	idServerCheckMenu         = 309 // Retained for native menu/action dispatch.
	idProgramTab              = 311
	idSitesTab                = 312
	idSiteRuleList            = 314
	dashboardHeroY            = 16
	dashboardPaneY            = 119
	dashboardPaneBottom       = 506
	dashboardJournalY         = 523
	dashboardLeftEdge         = 24
	dashboardServerEdge       = 527
	dashboardRuleEdge         = 543
	dashboardRuleBody         = 563
	dashboardEndX             = 930
	dashboardServerRowHeight  = 43
	dashboardProgramRowHeight = 32
	dashboardFooterY          = 456
	dashboardFooterHeight     = 32
	dashboardFooterGap        = 5
	dashboardFooterTextInset  = 4
	dashboardServerFooterPad  = 12
	dashboardSwitchWidth      = 64
	dashboardRemoveWidth      = 63
	dashboardTCPWidth         = 65
	dashboardHTTPSWidth       = 80
	dashboardSpeedWidth       = 67
	dashboardCheckAllWidth    = 101
	dashboardRuleActionWidth  = 108
	dashboardRuleActionGap    = 7
)

var mainSiteLabels map[uintptr]bool
var mainSurfaceLabels map[uintptr]bool
var mainSiteBrush, mainListBrush uintptr
var mainRenderedLogo uintptr
var mainRuleLabel uintptr
var dashboardStatusDetail, dashboardServerCaption, dashboardServerName uintptr
var dashboardRouteCaption, dashboardRouteCounts uintptr
var dashboardServerCount uintptr
var programSearchOpen, dashboardShowSites bool
var dashboardStatusTone int // 0 idle, 1 active, 2 needs attention.
var dashboardSiteRows [][2]string

func dashboardUsesFooterFont(id int) bool {
	switch id {
	case idSwitch, idRemove, idTCP, idTest, idSpeed, idCheckAll, idBrowse, idRunning, idDelRule:
		return true
	}
	return false
}

func dashboardExtra() (left, right, pane, journal int) {
	return dashboardPanelDeltas(mainLayoutWidth, mainLayoutHeight, dashboardPanels)
}

func dashboardPosition(e mainLayoutItem) windowRect {
	left, right, pane, journal := dashboardExtra()
	sc := scaleMain
	x, y, w, h := sc(e.x), sc(e.y), sc(e.w), sc(e.h)
	dx := left + right
	switch {
	case e.id == idLog:
		y += pane
		w += dx
		h += journal
	case e.y >= dashboardJournalY:
		y += pane
		if e.id == idJournalFilter {
			x += dx
		}
	case e.y < dashboardPaneY:
		switch e.id {
		case idStart, idStop, idSettings:
			x += dx
		case idStatus:
			w += dx * 30 / 100
		default:
			switch e.hwnd {
			case dashboardStatusDetail:
				w += dx * 30 / 100
			case dashboardServerCaption, dashboardServerName:
				x += dx * 30 / 100
				w += dx * 27 / 100
			case dashboardRouteCaption, dashboardRouteCounts:
				x += dx * 57 / 100
				w += dx * 43 / 100
			}
		}
	case e.x < dashboardRuleEdge:
		if e.id == idProfiles {
			w += left
			h += pane
		}
		if e.y >= 444 {
			y += pane
		}
		switch e.id {
		case idAdd, idTCP, idTest, idSpeed, idCheckAll, idServerCheckMenu:
			x += left
		}
	default:
		x += left
		if e.id == idRules || e.id == idSiteRuleList {
			w += right
			h += pane
		}
		if e.y >= 444 {
			y += pane
		}
		switch e.id {
		case idSitesInMain:
			x += right
		case idBrowse, idRunning, idDelRule:
			x += right / 2
		case idProgramSearch:
			w += right
		}
		if e.hwnd == mainRuleLabel {
			x = sc(programTableX) + left + programPathOffset()
			w = max(1, sc(910)+dx-x)
		}
		if e.hwnd == programCount {
			w = max(1, sc(programTableX)+left+programPathOffset()-x-sc(7))
		}
	}
	return windowRect{left: int32(x), top: int32(y), right: int32(x + w), bottom: int32(y + h)}
}

func drawDashboard(dc uintptr, client windowRect) {
	outlineFill(dc, client, backgroundColor)
	left, right, pane, _ := dashboardExtra()
	dx := int32(left + right)
	sc := func(v int) int32 { return int32(scaleMain(v)) }
	rect := func(x, y, x2, y2 int) windowRect { return windowRect{sc(x), sc(y), sc(x2), sc(y2)} }
	round := func(r windowRect, color, border uintptr) {
		roundedShape(dc, r, color, border, uintptr(max(6, scaleMain(12))))
	}
	hero := rect(dashboardLeftEdge, dashboardHeroY, dashboardEndX, 102)
	hero.right += dx
	round(hero, panelColor, outlineColor)
	line := func(x, y, x2, y2 int32) {
		outlineFill(dc, windowRect{left: x, top: y, right: x2, bottom: y2}, outlineColor)
	}
	for _, x := range [...]int32{sc(314) + dx*30/100, sc(519) + dx*57/100} {
		line(x, sc(39), x+1, sc(78))
	}
	badge := rect(43, 42, 75, 74)
	badgeFill, badgeEdge, badgeInk := uintptr(siteCardColor), uintptr(siteBorderColor), uintptr(secondaryText)
	switch dashboardStatusTone {
	case 1:
		badgeFill, badgeEdge, badgeInk = graphiteGoodSurface, graphiteGoodEdge, graphiteGreen
	case 2:
		badgeFill, badgeEdge, badgeInk = graphiteWarmSurface, graphiteWarmEdge, graphiteAccent
	}
	roundedShape(dc, badge, badgeFill, badgeEdge, uintptr(max(4, scaleMain(8))))
	drawLineSegmentsWithWidth(dc, badgeInk, 1,
		[4]int32{sc(49), sc(58), sc(54), sc(58)},
		[4]int32{sc(54), sc(58), sc(57), sc(52)},
		[4]int32{sc(57), sc(52), sc(61), sc(64)},
		[4]int32{sc(61), sc(64), sc(64), sc(57)},
		[4]int32{sc(64), sc(57), sc(69), sc(57)})

	lp := rect(dashboardLeftEdge, dashboardPaneY, dashboardServerEdge, dashboardPaneBottom)
	lp.right += int32(left)
	lp.bottom += int32(pane)
	round(lp, panelColor, outlineColor)
	header := windowRect{lp.left + 1, sc(serverHeaderY), lp.right - 1, sc(serverListY)}
	outlineFill(dc, header, graphiteTableHead)
	line(header.left, header.top, header.right, header.top+1)
	line(header.left, header.bottom-1, header.right, header.bottom)
	drawServerTableHeader(dc)
	line(lp.left+1, sc(442)+int32(pane), lp.right-1, sc(442)+int32(pane)+1)

	rp := rect(dashboardRuleEdge, dashboardPaneY, dashboardEndX, dashboardPaneBottom)
	rp.left += int32(left)
	rp.right += dx
	rp.bottom += int32(pane)
	round(rp, panelColor, outlineColor)
	for _, y := range [...]int32{sc(202), sc(442) + int32(pane)} {
		line(rp.left+1, y, rp.right-1, y+1)
	}

	jp := rect(dashboardLeftEdge, dashboardJournalY, dashboardEndX, 791)
	jp.top += int32(pane)
	jp.bottom = client.bottom - sc(18)
	jp.right += dx
	round(jp, panelColor, outlineColor)
	drawJournalTableHeader(dc)
	drawDashboardGrips(dc)
}

func updateDashboardTabs(sites, focus bool) {
	dashboardShowSites = sites
	if sites {
		programSearchOpen = false
		if h := controls[idProgramSearch]; h != 0 && textOf(h) != "" {
			setText(h, "")
		}
	}
	for _, id := range []int{idRules, idBrowse, idRunning, idDelRule} {
		setMainButtonVisible(controls[id], !sites)
	}
	setMainButtonVisible(controls[idSiteRuleList], sites)
	setMainButtonVisible(controls[idProgramSearch], !sites && programSearchOpen)
	setMainButtonVisible(programCount, sites || !programSearchOpen)
	setMainButtonVisible(mainRuleLabel, sites || !programSearchOpen)
	if sites {
		setText(programCount, "Тип")
		setText(mainRuleLabel, "Правило")
	} else {
		updateDashboardProgramHeadings()
	}
	for _, id := range []int{idProgramTab, idSitesTab} {
		call("InvalidateRect", controls[id], 0, 0)
	}
	if focus {
		id := idProgramTab
		if sites {
			id = idSitesTab
		}
		call("SetFocus", controls[id])
	}
}

func updateDashboardProgramHeadings() {
	if programCount == 0 || dashboardShowSites {
		return
	}
	caption := "Исполняемый файл"
	if n := strings.TrimSpace(textOf(controls[idProgramSearch])); n != "" {
		caption = fmt.Sprintf("Исполняемый файл · %d из %d", len(displayedPrograms), len(state.Rules))
	}
	setText(programCount, caption)
	setText(mainRuleLabel, "Путь")
}

func showProgramSearch(show bool) {
	h := controls[idProgramSearch]
	if h == 0 || !show && dashboardShowSites {
		return
	}
	programSearchOpen = show
	updateDashboardTabs(false, false)
	if show {
		call("SetFocus", h)
		send(h, 0xb1, 0, ^uintptr(0))
	} else {
		if textOf(h) != "" {
			setText(h, "")
		}
		call("SetFocus", controls[idRules])
	}
}

func dashboardControlVisible(h uintptr) bool {
	return call("GetWindowLongW", h, ^uintptr(15))&0x10000000 != 0 // GWL_STYLE, WS_VISIBLE
}

func dashboardShortcut(m msg, ctrlDown bool) bool {
	if m.Message != 0x100 {
		return false
	}
	if ctrlDown && m.WParam == 'F' {
		showProgramSearch(true)
		return true
	}
	if m.WParam == 0x1b && programSearchOpen {
		showProgramSearch(false)
		return true
	}
	return false
}

func setMainButtonVisible(h uintptr, visible bool) {
	if h == 0 || dashboardControlVisible(h) == visible {
		return
	}
	if visible {
		call("ShowWindow", h, 5)
	} else {
		call("ShowWindow", h, 0)
	}
}

func resizeDashboardLogo() {
	// Native caption supplies the application icon. Kept for the font scaler.
}

func serverCheckItems() []menuItem {
	return []menuItem{
		item(idTCP, "TCP-пинг"),
		item(idTest, "HTTPS-пинг"),
		item(idSpeed, "Скорость загрузки"),
		item(idCheckAll, "Проверить всё"),
	}
}

func openServerCheckMenu() {
	h := controls[idServerCheckMenu]
	if h == 0 {
		return
	}
	var r windowRect
	call("GetWindowRect", h, uintptr(unsafe.Pointer(&r)))
	if chosen := openMenuAligned(r.right, r.bottom+4, 0x08, serverCheckItems()); chosen != 0 {
		probeServers(chosen)
	}
}

func setDashboardText(h uintptr, value string) {
	if h != 0 && textOf(h) != value {
		setText(h, value)
	}
}

func dashboardSiteRuleCount(s SiteRules) int {
	return len(s.Categories) + len(s.Domains) + len(s.IPGroups)
}

func dashboardCount(n int, endings [3]string) string {
	form := 2
	if n%100 < 11 || n%100 > 14 {
		if n%10 == 1 {
			form = 0
		} else if n%10 >= 2 && n%10 <= 4 {
			form = 1
		}
	}
	return fmt.Sprintf("%d %s", n, endings[form])
}

func rebuildDashboardSiteRules() {
	h := controls[idSiteRuleList]
	if h == 0 {
		return
	}
	s := state.Sites
	rows := make([][2]string, 0, dashboardSiteRuleCount(s))
	for _, v := range s.Categories {
		rows = append(rows, [2]string{"GeoSite", siteCategoryTitle(v)})
	}
	for _, v := range s.IPGroups {
		rows = append(rows, [2]string{"GeoIP", v})
	}
	for _, v := range s.Domains {
		rows = append(rows, [2]string{"Домен", v})
	}
	if len(rows) == 0 {
		rows = append(rows, [2]string{"", "Правила сайтов не добавлены"})
	}
	if len(rows) == len(dashboardSiteRows) {
		same := true
		for i := range rows {
			same = same && rows[i] == dashboardSiteRows[i]
		}
		if same {
			return
		}
	}
	dashboardSiteRows = rows
	native := make([]string, len(rows))
	for i, row := range rows {
		native[i] = strings.TrimSpace(row[0] + "  " + row[1])
	}
	send(h, 0xb, 0, 0)
	fill(idSiteRuleList, native, -1)
	send(h, 0xb, 1, 0)
	call("InvalidateRect", h, 0, 1)
}

func updateSiteCard() {
	setDashboardText(controls[idProgramTab], fmt.Sprintf("Программы · %d", len(state.Rules)))
	setDashboardText(controls[idSitesTab], fmt.Sprintf("Сайты · %d", dashboardSiteRuleCount(state.Sites)))
	setDashboardText(dashboardServerCount, fmt.Sprintf("%02d", len(state.Profiles)))
	rebuildDashboardSiteRules()
}

func updateDashboardStatus(s string) {
	title, detail, tone := "Отключено", "", 0
	switch {
	case s == "Подключено":
		title, detail, tone = s, "Маршрутизация активна", 1
	case busy:
		title, detail = "Подождите", s
	case s != "Нет активного подключения":
		title, detail, tone = "Нужна проверка", s, 2
	default:
		detail = "Нет активного подключения"
	}
	setDashboardText(controls[idStatus], title)
	setDashboardText(dashboardStatusDetail, detail)
	if dashboardStatusTone != tone {
		dashboardStatusTone = tone
		r := windowRect{int32(scaleMain(42)), int32(scaleMain(41)), int32(scaleMain(76)), int32(scaleMain(75))}
		call("InvalidateRect", win, uintptr(unsafe.Pointer(&r)), 0)
	}
	name := "Не выбран"
	for _, p := range state.Profiles {
		if p.ID == globalServer(state) {
			name = p.Name
			break
		}
	}
	setDashboardText(dashboardServerName, name)
	sites := 0
	if state.Sites.Enabled {
		sites = dashboardSiteRuleCount(state.Sites)
	}
	setDashboardText(dashboardRouteCounts, dashboardCount(len(state.Rules), [3]string{"программа", "программы", "программ"})+" · "+dashboardCount(sites, [3]string{"правило", "правила", "правил"}))
	if tone == 1 {
		setDashboardText(dashboardRouteCaption, "ЧЕРЕЗ ПРОКСИ")
	} else {
		setDashboardText(dashboardRouteCaption, "НАСТРОЕННЫЕ ПРАВИЛА")
	}
}
