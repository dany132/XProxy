//go:build windows

package main

import (
	"strings"
	"unsafe"
)

const (
	idServerCheckMenu         = 309
	dashboardHeroY            = 18
	dashboardPaneY            = 117
	dashboardPaneBottom       = 550
	dashboardJournalY         = 568
	dashboardSiteY            = 466
	dashboardLeftEdge         = 24
	dashboardRuleEdge         = 448
	dashboardRuleBody         = 468
	dashboardEndX             = 930
	dashboardServerRowHeight  = 48
	dashboardProgramRowHeight = 36
)

var mainSiteLabels map[uintptr]bool
var mainSurfaceLabels map[uintptr]bool
var mainSiteBrush, mainListBrush uintptr
var mainRenderedLogo uintptr
var mainRuleLabel, siteCardState uintptr
var programSearchOpen bool

func dashboardExtra() (left, right, pane, journal int) {
	return dashboardPanelDeltas(mainLayoutWidth, mainLayoutHeight, dashboardPanels)
}

func dashboardPosition(e mainLayoutItem) windowRect {
	left, right, pane, journal := dashboardExtra()
	sc := scaleMain
	x, y, w, h := sc(e.x), sc(e.y), sc(e.w), sc(e.h)
	switch {
	case e.id == idLog:
		y += pane
		w += left + right
		h += journal
	case e.y >= dashboardJournalY:
		y += pane
	case e.y < dashboardPaneY:
		if e.id == idStatus {
			w += left + right
		} else if e.x > 550 {
			x += left + right
		}
	case e.x < dashboardRuleEdge:
		if e.id == idProfiles {
			w += left
			h += pane
		}
		if e.y >= 392 {
			y += pane
		}
		// Bottom actions share the shrink instead of overlapping each other.
		shrink := max(0, -left)
		switchLoss := shrink * 40 / 60
		removeLoss := shrink * 3 / 60
		checkLoss := shrink - switchLoss - removeLoss
		switch e.id {
		case idAdd:
			x += left
		case idSwitch:
			w -= switchLoss
		case idRemove:
			x -= switchLoss
			w -= removeLoss
		case idServerCheckMenu:
			x += max(0, left) - switchLoss - removeLoss
			w -= checkLoss
		}
		if e.x == 44 && e.y == 136 {
			w = min(w, sc(263)-sc(44)+left-sc(10))
		}
	default:
		x += left
		if e.id == idRules {
			w += right
			h += pane
		}
		if e.y >= 411 {
			y += pane
		}
		if e.id == idBrowse || e.id == idRunning || e.id == idSitesInMain {
			x += right
		}
		if e.id == idProgramSearch {
			w += right
		}
		// Header and every list row use one fixed offset from the same
		// list origin. Separate labels must never paint over each other.
		if e.hwnd == mainRuleLabel {
			x = sc(programTableX) + left + programPathOffset()
		}
		if e.hwnd == programCount {
			w = max(1, sc(programTableX)+left+programPathOffset()-x-sc(7))
		}
		if e.hwnd == sitesOverview {
			w += right
		}
		// Keep text controls out from under their neighbouring buttons/labels.
		if e.x == dashboardRuleBody && e.y == 136 {
			w = min(w, sc(643)-sc(dashboardRuleBody)+right-sc(10))
		}
		if e.x == 482 && e.y == 474 {
			w = min(w, sc(635)-sc(482)-sc(8))
		}
		if e.hwnd == siteCardState {
			w = min(w, sc(784)-sc(635)+right-sc(8))
		}
	}
	return windowRect{left: int32(x), top: int32(y), right: int32(x + w), bottom: int32(y + h)}
}

func drawDashboard(dc uintptr, client windowRect) {
	outlineFill(dc, client, backgroundColor)
	left, right, pane, _ := dashboardExtra()
	dx := left + right
	sc := func(v int) int32 { return int32(scaleMain(v)) }
	rect := func(x, y, x2, y2 int) windowRect { return windowRect{sc(x), sc(y), sc(x2), sc(y2)} }
	round := func(r windowRect, color, border uintptr) {
		roundedShape(dc, r, color, border, uintptr(max(8, scaleMain(20))))
	}
	hero := rect(24, 18, 930, 102)
	hero.right += int32(dx)
	round(hero, panelColor, outlineColor)
	lp := rect(24, dashboardPaneY, 432, dashboardPaneBottom)
	lp.right += int32(left)
	lp.bottom += int32(pane)
	round(lp, panelColor, outlineColor)
	drawServerTableHeader(dc)
	rp := rect(dashboardRuleEdge, dashboardPaneY, 930, dashboardPaneBottom)
	rp.left += int32(left)
	rp.right += int32(dx)
	rp.bottom += int32(pane)
	round(rp, panelColor, outlineColor)
	site := rect(dashboardRuleBody, dashboardSiteY, 910, 532)
	site.left += int32(left)
	site.right += int32(dx)
	site.top += int32(pane)
	site.bottom += int32(pane)
	round(site, siteCardColor, siteBorderColor)
	jp := rect(24, dashboardJournalY, 930, 791)
	jp.top += int32(pane)
	jp.bottom = client.bottom - sc(18)
	jp.right += int32(dx)
	round(jp, panelColor, outlineColor)
	drawDashboardGrips(dc)
}

func showProgramSearch(show bool) {
	h := controls[idProgramSearch]
	if h == 0 {
		return
	}
	programSearchOpen = show
	setMainButtonVisible(programCount, !show)
	setMainButtonVisible(mainRuleLabel, !show)
	if show {
		call("ShowWindow", h, 5)
		call("SetFocus", h)
		send(h, 0xb1, 0, ^uintptr(0))
	} else {
		call("ShowWindow", h, 0)
		if textOf(h) != "" {
			setText(h, "")
		}
		if list := controls[idRules]; list != 0 {
			call("SetFocus", list)
		}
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
	iconSize := uintptr(max(8, scaleMain(38)))
	icon := call("LoadImageW", moduleHandle(), 1, 1, iconSize, iconSize, 0)
	if icon == 0 {
		return
	}
	old := mainRenderedLogo
	send(mainLogo, 0x170, icon, 0)
	mainRenderedLogo = icon
	if old != 0 && old != icon {
		call("DestroyIcon", old)
	}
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
	var r windowRect
	call("GetWindowRect", controls[idServerCheckMenu], uintptr(unsafe.Pointer(&r)))
	if chosen := openMenuAligned(r.right, r.bottom+4, 0x08, serverCheckItems()); chosen != 0 {
		probeServers(chosen)
	}
}

func updateSiteCard() {
	if sitesOverview == 0 {
		return
	}
	caption := siteOverviewText(state.Sites)
	_, elements, split := strings.Cut(caption, " · ")
	stateLabel := ""
	if split {
		caption = elements
		if state.Sites.Enabled {
			stateLabel = "Сохраните заново"
			if state.Sites.AutoBrowser {
				stateLabel = "Авто"
			}
		} else {
			stateLabel = "Выключены"
		}
	}
	if textOf(sitesOverview) != caption {
		setText(sitesOverview, caption)
	}
	if siteCardState != 0 && textOf(siteCardState) != stateLabel {
		setText(siteCardState, stateLabel)
	}
}
