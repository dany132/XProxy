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
	idSiteSearch        = 274
	idTabGeoSite        = 277
	idTabGeoIP          = 278
	idAddSiteGroups     = 275
	idRemoveSiteGroups  = 276
	idSiteAvailableList = 305
	idSiteSelectedList  = 306
)
const siteListStyle = 0x210901 // scrolling list with extended selection and no clipped last line

var siteWindow, siteOn, siteSearch, siteAvailable, siteSelected, siteDomains, siteCatalogStatus uintptr
var siteAddGroupButton, siteRemoveGroupButton, siteDialogFont uintptr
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
	s := fmt.Sprintf("Найдено: %d из %d · Ctrl / Shift", len(tags), count)
	if !loaded {
		s = "База " + activeSiteCatalog.name() + " недоступна."
	} else if len(tags) == 0 {
		s = "Ничего не найдено.\r\nПопробуйте другое название."
	}
	setText(siteCatalogStatus, s)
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
	case 0x2b:
		siteDialogSurface.draw((*drawItem)(unsafe.Pointer(l)))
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
		siteOn, siteSearch, siteDomains = 0, 0, 0
		dialogSiteCatalog = nil
		visibleCatalogGroups, chosenSiteGroups, chosenGeoIPGroups = nil, nil, nil
		resetSiteCatalogTabs()
	}
	return call("DefWindowProcW", h, m, w, l)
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
	siteWindow, siteDialogFont, scale = createSiteDialog("XProxySiteRules", "Правила сайтов", &siteClassRegistered, siteWnd, win, 840, 669)
	if siteWindow == 0 {
		return false
	}
	add := siteEditorAdd(siteChild(siteWindow, siteDialogFont, scale))
	p := newSiteDialogPaint(scale, siteDialogFont)
	siteDialogSurface = p
	p.boxes = append(p.boxes,
		sitePaintBox{20, 86, 820, 169, false},
		sitePaintBox{20, 181, 820, 446, false},
		sitePaintBox{20, 458, 820, 573, false},
	)
	p.label(add, "Правила сайтов", siteBase, siteText, p.titleFont, 22, 17, 796, 35)
	p.label(add, "Выберите, какие сайты и IP-адреса идут через сервер XProxy.", siteBase, siteMuted, 0, 23, 55, 794, 23)
	siteOn = add("BUTTON", "Включить правила сайтов", 0x10003, 0, 35, 95, 475, 27, 0)
	send(siteOn, 0x30, p.actionFont, 1)
	p.labels[siteOn] = sitePaintLabel{siteCard, siteText}
	if state.Sites.Enabled {
		send(siteOn, 0xf1, 1, 0)
	}
	applyHint := "Вступят в силу при подключении"
	if active != nil && siteEditable {
		applyHint = "Сохранение переподключит XProxy"
	}
	p.label(add, applyHint, siteCard, siteMuted, p.smallFont, 520, 100, 282, 21)
	p.label(add, "XProxy временно включает системный прокси Windows. Расширение не нужно.", siteCard, siteMuted, p.smallFont, 37, 127, 765, 19)
	p.label(add, "При отключении XProxy вернёт прежние параметры.", siteCard, siteMuted, p.smallFont, 37, 147, 765, 19)
	siteTabButtons[tabGeoSite] = p.button(add, "Каталог GeoSite", siteCard, 36, 193, 151, 31, idTabGeoSite)
	siteTabButtons[tabGeoIP] = p.button(add, "Каталог GeoIP", siteCard, 197, 193, 151, 31, idTabGeoIP)
	siteTabHint = p.label(add, "", siteCard, siteMuted, p.smallFont, 369, 193, 429, 36)
	p.label(add, "Доступные наборы", siteCard, siteMuted, p.smallFont, 37, 230, 364, 20)
	p.label(add, "Выбранные наборы", siteCard, siteMuted, p.smallFont, 430, 230, 368, 20)
	siteSearch = p.input(add, "EDIT", "", 0x30080, 36, 252, 364, 32, idSiteSearch)
	send(siteSearch, 0xc5, 80, 0)
	siteAvailable = p.input(add, "LISTBOX", "", siteListStyle, 36, 290, 364, 105, idSiteAvailableList)
	siteSelected = p.input(add, "LISTBOX", "", siteListStyle, 430, 252, 373, 143, idSiteSelectedList)
	siteAddGroupButton = p.button(add, "Добавить →", siteCard, 36, 402, 124, 32, idAddSiteGroups)
	siteRemoveGroupButton = p.button(add, "Убрать наборы", siteCard, 430, 402, 181, 32, idRemoveSiteGroups)
	siteCatalogStatus = p.label(add, "", siteCard, siteMuted, p.smallFont, 173, 407, 238, 31)
	p.label(add, "Свои домены", siteCard, siteText, p.headingFont, 36, 466, 152, 25)
	p.label(add, "Через запятую, точку с запятой или с новой строки. Без https:// и путей.", siteCard, siteMuted, p.smallFont, 191, 465, 609, 17)
	p.label(add, "Например: example.com, video.example.org", siteCard, siteMuted, p.smallFont, 191, 481, 609, 16)
	siteDomains = p.input(add, "EDIT", strings.Join(state.Sites.Domains, "\r\n"), 0x211044, 36, 497, 767, 65, 0)
	send(siteDomains, 0xc5, 16384, 0)
	note := "Совпадения идут через сервер. Чтобы не проксировать весь браузер, не добавляйте его по EXE."
	if !siteEditable {
		note = "Прежний сеанс требует восстановления. Нажмите «Отключить» и откройте настройки снова."
	}
	p.label(add, note, siteBase, siteMuted, 0, 23, 586, 796, 23)
	p.button(add, "Закрыть", siteBase, 579, 619, 112, 35, idCancelSites)
	saveButton := p.button(add, "Сохранить", siteBase, 701, 619, 119, 35, idSaveSites)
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
