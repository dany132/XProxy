//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const (
	idSiteRules         = 270
	idSaveSites         = 271
	idCancelSites       = 272
	idToggleSites       = 273
	idSiteSearch        = 274
	idTabGeoSite        = 277
	idTabGeoIP          = 278
	idAddSiteGroups     = 275
	idRemoveSiteGroups  = 276
	idSiteAvailableList = 305
	idSiteSelectedList  = 306
)

// Extended selection and native list strings preserve keyboard navigation,
// accessibility and the existing Add/Remove behavior.
const siteListStyle = 0x210951 // LBS_OWNERDRAWFIXED | LBS_HASSTRINGS, with existing list flags

var siteWindow, siteOn, siteSearch, siteAvailable, siteSelected, siteDomains, siteCatalogStatus, siteChosenCount uintptr
var siteAddGroupButton, siteRemoveGroupButton, siteDialogFont, siteFooterNote uintptr
var siteClassRegistered, siteEditable bool
var dialogSiteCatalog siteCatalog
var visibleCatalogGroups, chosenSiteGroups, chosenGeoIPGroups []string

func siteMessage(h uintptr, value string, flags uintptr) uintptr {
	return call("MessageBoxW", h, uintptr(unsafe.Pointer(utf(value))), uintptr(unsafe.Pointer(utf("Правила сайтов"))), flags)
}

// The site editor is sized from its owner's monitor work area. In
// small work areas the layout and its font shrink together.
func createSiteDialog(class, title string, registered *bool, proc func(uintptr, uintptr, uintptr, uintptr) uintptr, owner uintptr, clientW, clientH int) (uintptr, uintptr, int) {
	instance := moduleHandle()
	cls := utf(class)
	if !*registered {
		wc := wndClass{WndProc: syscall.NewCallback(proc), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: cls}
		wc.Size = uint32(unsafe.Sizeof(wc))
		*registered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !*registered {
			return 0, 0, 1000
		}
	}
	style := uintptr(0x82c80000) // WS_CLIPCHILDREN keeps paint out of child controls.
	resizable := class == "XProxySiteRules"
	if resizable {
		style |= 0x00040000
	} // WS_THICKFRAME.
	const ex = 0x10001
	var mi struct {
		size          uint32
		monitor, work windowRect
		flags         uint32
	}
	mi.size = uint32(unsafe.Sizeof(mi))
	mon := call("MonitorFromWindow", owner, 2)
	if mon == 0 || call("GetMonitorInfoW", mon, uintptr(unsafe.Pointer(&mi))) == 0 {
		if call("SystemParametersInfoW", 0x30, 0, uintptr(unsafe.Pointer(&mi.work)), 0) == 0 {
			mi.work.right = int32(call("GetSystemMetrics", 0))
			mi.work.bottom = int32(call("GetSystemMetrics", 1))
		}
	}
	dpi := systemDPI()
	var frame windowRect
	if fn := user.NewProc("GetDpiForWindow"); fn.Find() == nil && owner != 0 {
		if d, _, _ := fn.Call(owner); d > 0 {
			dpi = int(d)
		}
	}
	adjusted := false
	if fn := user.NewProc("AdjustWindowRectExForDpi"); fn.Find() == nil {
		ok, _, _ := fn.Call(uintptr(unsafe.Pointer(&frame)), style, 0, ex, uintptr(dpi))
		adjusted = ok != 0
	}
	if !adjusted {
		call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), style, 0, ex)
	}
	work := mi.work
	fw, fh := int(frame.right-frame.left), int(frame.bottom-frame.top)
	w, h := int(work.right-work.left), int(work.bottom-work.top)
	scale := max(1, min(max(96, dpi)*1000/96, (w-fw)*1000/clientW, (h-fh)*1000/clientH))
	width, height := clientW*scale/1000+fw, clientH*scale/1000+fh
	if resizable {
		siteEditor = &siteEditorLayoutState{scale: scale, dpi: dpi, baseW: clientW * scale / 1000, baseH: clientH * scale / 1000, minW: width, minH: height}
		width, height = fitSiteEditorSize(readSiteEditorSize(siteEditorLayoutPath()), dpi, width, height, w, h)
	}
	x, y := int(work.left)+(w-width)/2, int(work.top)+(h-height)/2
	if owner != 0 {
		var bounds windowRect
		if call("GetWindowRect", owner, uintptr(unsafe.Pointer(&bounds))) != 0 {
			x = max(int(work.left), min(int(work.right)-width, (int(bounds.left)+int(bounds.right)-width)/2))
			y = max(int(work.top), min(int(work.bottom)-height, (int(bounds.top)+int(bounds.bottom)-height)/2))
		}
	}
	handle := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(utf(title))), style, uintptr(x), uintptr(y), uintptr(width), uintptr(height), owner, 0, instance, 0)
	if handle == 0 {
		if resizable {
			siteEditor = nil
		}
		return 0, 0, scale
	}
	if resizable {
		loadSiteEditorClientBounds(siteEditor, handle)
	}
	applyDarkTitle(handle)
	return handle, uiFont(uintptr(max(1, 16*scale/1000)), 400), scale
}

func siteChild(owner, font uintptr, scale int) func(string, string, uintptr, uintptr, int, int, int, int, int) uintptr {
	return func(class, caption string, style, ex uintptr, x, y, w, h, id int) uintptr {
		s := func(i int) uintptr { return uintptr(i * scale / 1000) }
		c := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x50000000|style, s(x), s(y), s(w), s(h), owner, uintptr(id), moduleHandle(), 0)
		styleNativeControl(c, class)
		send(c, 0x30, font, 1)
		return c
	}
}

func selectedSiteIndices(h uintptr, count int) []int32 {
	n := int(int32(send(h, 0x190, 0, 0))) // LB_GETSELCOUNT
	if n < 1 || n > count {
		return nil
	}
	result := make([]int32, n)
	got := int(int32(send(h, 0x191, uintptr(n), uintptr(unsafe.Pointer(&result[0]))))) // LB_GETSELITEMS
	if got < 1 || got > n {
		return nil
	}
	return result[:got]
}

func updateAvailableSiteGroups() {
	if siteAvailable == 0 || siteCatalogStatus == 0 {
		return
	}
	tags, count, loaded := activeSiteCatalog.search(textOf(siteSearch))
	visibleCatalogGroups = tags
	setSiteList(siteAvailable, tags, false)
	s := fmt.Sprintf("%d из %d · Ctrl / Shift", len(tags), count)
	if !loaded {
		s = "База " + activeSiteCatalog.name() + " недоступна."
	} else if len(tags) == 0 {
		s = "Совпадений нет."
	}
	setText(siteCatalogStatus, s)
}

func updateSiteChosenCount() {
	if siteChosenCount != 0 {
		setText(siteChosenCount, fmt.Sprintf("Выбрано: %d", len(*activeSiteCatalog.chosen())))
	}
}

func addChosenSiteGroups() {
	if !siteEditable {
		return
	}
	tags := make([]string, 0)
	for _, i := range selectedSiteIndices(siteAvailable, len(visibleCatalogGroups)) {
		if i >= 0 && int(i) < len(visibleCatalogGroups) {
			tags = append(tags, visibleCatalogGroups[i])
		}
	}
	if len(tags) == 0 {
		return
	}
	chosen := activeSiteCatalog.chosen()
	next, e := addSiteSelections(*chosen, tags)
	if e != nil {
		siteMessage(siteWindow, e.Error(), 0x30)
		return
	}
	*chosen = next
	setSiteList(siteSelected, *chosen, true)
	updateSiteChosenCount()
}

func removeChosenSiteGroups() {
	if !siteEditable {
		return
	}
	chosen := activeSiteCatalog.chosen()
	gone := map[int32]bool{}
	for _, i := range selectedSiteIndices(siteSelected, len(*chosen)) {
		gone[i] = true
	}
	if len(gone) == 0 {
		return
	}
	next := make([]string, 0, len(*chosen))
	for i, tag := range *chosen {
		if !gone[int32(i)] {
			next = append(next, tag)
		}
	}
	*chosen = next
	setSiteList(siteSelected, *chosen, true)
	updateSiteChosenCount()
}

// Drafting this value does not change Windows or the saved configuration.
func siteRulesDraft() SiteRules {
	return SiteRules{
		Enabled:     send(siteOn, 0xf0, 0, 0) == 1,
		AutoBrowser: true,
		Categories:  append([]string(nil), chosenSiteGroups...),
		Domains:     splitSiteInput(textOf(siteDomains)),
		IPGroups:    append([]string(nil), chosenGeoIPGroups...),
	}
}

func siteRulesConfirmAutomatic(before, after SiteRules) bool {
	return after.Enabled && (!before.Enabled || !before.AutoBrowser)
}

func saveSiteRulesFromWindow(h uintptr) {
	if !siteEditable || !canEditSiteRules() {
		return
	}
	if issue := checkSiteDomainInput(textOf(siteDomains)); issue != nil {
		siteMessage(h, issue.message, 0x30)
		if siteWindow == h && siteDomains != 0 {
			call("SetFocus", siteDomains)
			send(siteDomains, 0xb1, uintptr(issue.first), uintptr(issue.last)) // EM_SETSEL
			send(siteDomains, 0xb7, 0, 0)                                      // EM_SCROLLCARET
		}
		return
	}
	current := active
	previous := cloneState()
	rules, e := siteRulesDraft().normalized()
	if e == nil {
		e = dialogSiteCatalog.validate(rules)
	}
	if e == nil {
		e = checkSiteGeoIPDraft(rules)
	}
	if e != nil {
		siteMessage(h, e.Error(), 0x30)
		return
	}
	if siteRulesConfirmAutomatic(previous.Sites, rules) {
		const prompt = "Включить правила сайтов? При подключении XProxy временно включит локальный прокси Windows. При отключении вернёт прежние параметры. Расширение не нужно. Если в Windows уже включён другой прокси или сценарий PAC, XProxy оставит его без изменений."
		if siteMessage(h, prompt, 0x24|0x100) != 6 {
			return
		}
	}
	// The confirmation runs its own message loop; do not override a manual
	// disconnect or other change made while it was open.
	if !canEditSiteRules() || active != current || !equalSiteRules(previous.Sites, state.Sites) {
		siteMessage(h, "Подключение изменилось. Откройте настройки заново.", 0x30)
		return
	}
	next := cloneState()
	next.Sites = rules
	if equalSiteRules(previous.Sites, rules) {
		call("DestroyWindow", h)
		return
	}
	if current == nil || !previous.Sites.Enabled && !rules.Enabled {
		if save(next) {
			log("Правила сайтов сохранены")
			call("DestroyWindow", h)
		}
		return
	}
	call("DestroyWindow", h)
	startSiteRuleApply(current, previous, next)
}

func siteWnd(h, m, w, l uintptr) uintptr {
	if handleSiteEditorResize(h, m, w, l) {
		return 0
	}
	switch m {
	case 0x14:
		if siteDialogSurface != nil {
			return 1
		}
	case 0xf: // WM_PAINT
		if siteDialogSurface != nil {
			paintSiteEditor(h)
			return 0
		}
	case 0x133, 0x134, 0x135, 0x138:
		return siteDialogSurface.tint(int(m), w, l)
	case 0x2c: // WM_MEASUREITEM: fixed-height catalog listbox.
		m := (*measureItem)(unsafe.Pointer(l))
		if p := siteDialogSurface; p != nil && m.controlType == 2 && isSiteCatalogList(m.controlID) {
			m.height = uint32(max(1, p.px(22)))
			return 1
		}
	case 0x2b: // WM_DRAWITEM
		d := (*drawItem)(unsafe.Pointer(l))
		if p := siteDialogSurface; p != nil && isSiteCatalogList(d.id) {
			drawButtonBuffered(d, p.drawCatalogRow)
		} else {
			siteDialogSurface.draw(d)
		}
		return 1
	case 0x111:
		id, note := int(w&0xffff), (w>>16)&0xffff
		if id == idSiteSearch && note == 0x300 {
			if !switchingSiteCatalog {
				updateAvailableSiteGroups()
			}
			return 0
		}
		if note == 2 {
			switch id {
			case idSiteAvailableList:
				addChosenSiteGroups()
			case idSiteSelectedList:
				removeChosenSiteGroups()
			}
			return 0
		}
		if note != 0 {
			return 0
		}
		switch id {
		case idSaveSites:
			saveSiteRulesFromWindow(h)
		case idToggleSites:
			updateSiteFooterHint()
		case idCancelSites:
			call("DestroyWindow", h)
		case idAddSiteGroups:
			addChosenSiteGroups()
		case idRemoveSiteGroups:
			removeChosenSiteGroups()
		case idTabGeoSite:
			switchSiteCatalog(tabGeoSite)
		case idTabGeoIP:
			switchSiteCatalog(tabGeoIP)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		saveSiteEditorClientBounds(h)
		call("KillTimer", h, siteEditorResizeTimer)
		// Do not delete the font until child controls have been destroyed.
		return 0
	case 0x82: // WM_NCDESTROY
		if siteDialogFont != 0 {
			gdi.NewProc("DeleteObject").Call(siteDialogFont)
		}
		siteDialogSurface.release()
		siteDialogSurface = nil
		siteEditor = nil
		siteWindow, siteDialogFont, siteAvailable, siteSelected, siteCatalogStatus = 0, 0, 0, 0, 0
		siteOn, siteSearch, siteDomains, siteChosenCount, siteFooterNote = 0, 0, 0, 0, 0
		dialogSiteCatalog = nil
		visibleCatalogGroups, chosenSiteGroups, chosenGeoIPGroups = nil, nil, nil
		resetSiteCatalogTabs()
	}
	return call("DefWindowProcW", h, m, w, l)
}

func updateSiteFooterHint() {
	note := "Сохранённые правила вступят в силу при подключении."
	enabled := send(siteOn, 0xf0, 0, 0) == 1
	if !siteEditable {
		note = "Сначала нажмите «Отключить» для восстановления сеанса."
	} else if active != nil {
		switch {
		case !enabled && !state.Sites.Enabled:
			note = "Текущее подключение не изменится."
		case !enabled && len(state.Rules) == 0:
			note = "Если выключить все правила, XProxy отключится."
		default:
			note = "После сохранения XProxy переподключится к тому же серверу."
		}
	}
	setText(siteFooterNote, note)
}

func makeSiteRulesWindow() bool {
	if siteWindow != 0 || locked || busy {
		return false
	}
	siteEditable = canEditSiteRules()
	dialogSiteCatalog, _ = loadSiteCatalog(active)
	chosenSiteGroups = append([]string(nil), state.Sites.Categories...)
	chosenGeoIPGroups = append([]string(nil), state.Sites.IPGroups...)
	var scale int
	siteWindow, siteDialogFont, scale = createSiteDialog("XProxySiteRules", "Правила сайтов", &siteClassRegistered, siteWnd, win, 760, 633)
	if siteWindow == 0 {
		return false
	}
	add := siteEditorAdd(siteChild(siteWindow, siteDialogFont, scale))
	p := newSiteDialogPaint(scale, siteDialogFont)
	siteDialogSurface = p
	p.boxes = append(p.boxes, sitePaintBox{20, siteCatalogTop, 740, 421, false})
	p.dividers = []sitePaintDivider{{0, 81, 760, false}, {33, 223, 727, false}, {0, siteFooterTop, 760, true}}
	p.label(add, "Правила сайтов", siteBase, siteText, p.titleFont, 22, 16, 714, 34)
	p.label(add, "Выберите готовые наборы или добавьте свои домены.", siteBase, siteMuted, p.smallFont, 22, 51, 714, 22)
	siteOn = add("BUTTON", "Применять правила сайтов автоматически в Windows", 0x10003, 0, 22, 94, 640, 26, idToggleSites)
	send(siteOn, 0x30, p.actionFont, 1)
	p.labels[siteOn] = sitePaintLabel{siteBase, siteText}
	if state.Sites.Enabled {
		send(siteOn, 0xf1, 1, 0)
	}
	p.label(add, "XProxy временно включает прокси Windows и возвращает прежние параметры при отключении.", siteBase, siteMuted, p.smallFont, 22, 122, 714, 20)

	p.label(add, "Каталог правил", siteCard, siteText, p.headingFont, 33, 164, 292, 24)
	siteChosenCount = p.labelRight(add, "", siteCard, siteMuted, p.smallFont, 534, 169, 190, 18)
	siteTabButtons[tabGeoSite] = p.button(add, "GeoSite", siteCard, 30, 190, 82, 33, idTabGeoSite)
	siteTabButtons[tabGeoIP] = p.button(add, "GeoIP", siteCard, 116, 190, 71, 33, idTabGeoIP)
	siteTabHint = p.label(add, "", siteCard, siteMuted, p.smallFont, 206, 197, 519, 22)
	p.label(add, "Доступные наборы", siteCard, siteMuted, p.smallFont, 33, siteCardContentTop, 329, 19)
	p.label(add, "Выбранные наборы", siteCard, siteMuted, p.smallFont, 391, siteCardContentTop, 334, 19)
	siteSearch = p.input(add, "EDIT", "", 0x30080, 33, 251, 333, 30, idSiteSearch)
	send(siteSearch, 0xc5, 80, 0)
	siteAvailable = p.input(add, "LISTBOX", "", siteListStyle, 33, siteListTop, 333, 93, idSiteAvailableList)
	siteSelected = p.input(add, "LISTBOX", "", siteListStyle, 391, 251, 335, 129, idSiteSelectedList)
	siteAddGroupButton = p.button(add, "Добавить →", siteCard, 32, siteCardActionsTop, 117, 29, idAddSiteGroups)
	siteRemoveGroupButton = p.button(add, "Убрать наборы", siteCard, 390, siteCardActionsTop, 139, 29, idRemoveSiteGroups)
	siteCatalogStatus = p.label(add, "", siteCard, siteMuted, p.smallFont, 158, 390, 207, 22)

	p.label(add, "Свои домены", siteBase, siteText, p.headingFont, 22, siteDomainsTop, 714, 25)
	siteDomains = p.input(add, "EDIT", strings.Join(state.Sites.Domains, "\r\n"), 0x211044, 22, 460, 716, 79, 0)
	send(siteDomains, 0xc5, 16384, 0)
	p.label(add, "Через запятую, точку с запятой или с новой строки. Без https://, порта и пути.", siteBase, siteMuted, p.smallFont, 22, siteDomainHintTop, 715, 17)
	p.label(add, "Например: example.com, video.example.org", siteBase, siteMuted, p.smallFont, 22, 560, 715, 17)

	p.label(add, "ⓘ", siteBase, siteWarm, p.actionFont, 22, 592, 19, 20)
	siteFooterNote = p.label(add, "", siteBase, siteMuted, p.smallFont, 44, 592, 480, 28)
	p.button(add, "Отмена", siteBase, 542, 585, 85, 32, idCancelSites)
	saveButton := p.button(add, "Сохранить", siteBase, 635, 585, 103, 32, idSaveSites)
	updateSiteFooterHint()
	showSiteCatalogTab()
	if !siteEditable {
		for _, c := range []uintptr{siteOn, siteAddGroupButton, siteRemoveGroupButton, siteDomains, saveButton} {
			call("EnableWindow", c, 0)
		}
	}
	if siteEditor != nil {
		siteEditor.ready = true
		layoutSiteEditor(siteWindow)
	}
	return true
}

func openSiteRules() {
	if makeSiteRulesWindow() {
		runSiteModal(&siteWindow, win, siteSearch, idCancelSites)
	}
}

func runSiteModal(handle *uintptr, owner, focus uintptr, closeID int) {
	call("EnableWindow", owner, 0)
	call("ShowWindow", *handle, 1)
	call("SetFocus", focus)
	defer func() { call("EnableWindow", owner, 1); call("SetActiveWindow", owner) }()
	var m msg
	for *handle != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && m.WParam == 0x09 && call("GetKeyState", 0x11)&0x8000 != 0 { // Ctrl+Tab
			switchSiteCatalog(tabGeoIP - activeSiteCatalog)
			continue
		}
		if m.Message == 0x100 && m.WParam == 0x1b {
			send(*handle, 0x111, uintptr(closeID), 0)
			continue
		}
		if call("IsDialogMessageW", *handle, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
}
