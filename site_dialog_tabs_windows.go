//go:build windows

package main

import "unsafe"

type siteCatalogKind uint8

const (
	tabGeoSite siteCatalogKind = iota
	tabGeoIP
	siteCatalogTabCount
)

type siteCatalogView struct {
	query                   string
	availableTop, chosenTop uintptr
}

var (
	activeSiteCatalog    siteCatalogKind
	siteCatalogViews     [siteCatalogTabCount]siteCatalogView
	siteTabButtons       [siteCatalogTabCount]uintptr
	siteTabHint          uintptr
	switchingSiteCatalog bool
	dialogGeoIPCatalog   geoIPCatalog
	geoIPCatalogLoaded   bool
)

func (tab siteCatalogKind) name() string {
	if tab == tabGeoIP {
		return "GeoIP"
	}
	return "GeoSite"
}

func (tab siteCatalogKind) cue() string {
	if tab == tabGeoIP {
		return "Название или тег, например ru"
	}
	return "Название или тег, например ChatGPT"
}

func (tab siteCatalogKind) hint() string {
	if tab == tabGeoIP {
		return "Для IP-адресов назначения, не для имён сайтов."
	}
	return "Для доменов и групп сайтов."
}

func (tab siteCatalogKind) chosen() *[]string {
	if tab == tabGeoIP {
		return &chosenGeoIPGroups
	}
	return &chosenSiteGroups
}

func (tab siteCatalogKind) search(query string) ([]string, int, bool) {
	if tab == tabGeoIP {
		return dialogGeoIPCatalog.search(query), len(dialogGeoIPCatalog), dialogGeoIPCatalog != nil
	}
	return dialogSiteCatalog.search(query), len(dialogSiteCatalog), dialogSiteCatalog != nil
}

func (tab siteCatalogKind) label(tag string, chosen bool) string {
	name, has, loaded := siteCatalogLabel(tag), dialogSiteCatalog.has(tag), dialogSiteCatalog != nil
	if tab == tabGeoIP {
		name, has, loaded = geoIPLabel(tag), dialogGeoIPCatalog[tag], dialogGeoIPCatalog != nil
	}
	if chosen && !has {
		if !loaded {
			return name + "  ·  не проверен"
		}
		return name + "  ·  нет в базе"
	}
	return name
}

func setSiteList(h uintptr, tags []string, chosen bool) {
	send(h, 0xb, 0, 0)   // WM_SETREDRAW
	send(h, 0x184, 0, 0) // LB_RESETCONTENT
	for _, tag := range tags {
		label := activeSiteCatalog.label(tag, chosen)
		send(h, 0x180, 0, uintptr(unsafe.Pointer(utf(label)))) // LB_ADDSTRING
	}
	send(h, 0xb, 1, 0)
	call("InvalidateRect", h, 0, 1)
}

func siteTabIsActive(id uint32) bool {
	return (id == idTabGeoSite && activeSiteCatalog == tabGeoSite) ||
		(id == idTabGeoIP && activeSiteCatalog == tabGeoIP)
}

func rememberSiteCatalogView() {
	view := &siteCatalogViews[activeSiteCatalog]
	view.query = textOf(siteSearch)
	view.availableTop = send(siteAvailable, 0x18e, 0, 0) // LB_GETTOPINDEX
	view.chosenTop = send(siteSelected, 0x18e, 0, 0)
}

func switchSiteCatalog(tab siteCatalogKind) {
	if tab == activeSiteCatalog || siteWindow == 0 {
		return
	}
	rememberSiteCatalogView()
	activeSiteCatalog = tab
	showSiteCatalogTab()
}

func showSiteCatalogTab() {
	if activeSiteCatalog == tabGeoIP && !geoIPCatalogLoaded {
		dialogGeoIPCatalog, _ = loadGeoIPCatalog(active)
		geoIPCatalogLoaded = true
	}
	view := &siteCatalogViews[activeSiteCatalog]
	switchingSiteCatalog = true // WM_SETTEXT may notify the parent synchronously.
	setText(siteSearch, view.query)
	switchingSiteCatalog = false
	send(siteSearch, 0x1501, 0, uintptr(unsafe.Pointer(utf(activeSiteCatalog.cue()))))
	setText(siteTabHint, activeSiteCatalog.hint())
	updateAvailableSiteGroups()
	setSiteList(siteSelected, *activeSiteCatalog.chosen(), true)
	updateSiteChosenCount()
	if view.availableTop < uintptr(len(visibleCatalogGroups)) && view.availableTop > 0 {
		send(siteAvailable, 0x197, view.availableTop, 0) // LB_SETTOPINDEX
	}
	if view.chosenTop < uintptr(len(*activeSiteCatalog.chosen())) && view.chosenTop > 0 {
		send(siteSelected, 0x197, view.chosenTop, 0)
	}
	for _, tab := range siteTabButtons {
		call("InvalidateRect", tab, 0, 0)
	}
}

func resetSiteCatalogTabs() {
	activeSiteCatalog = tabGeoSite
	siteCatalogViews = [siteCatalogTabCount]siteCatalogView{}
	siteTabButtons = [siteCatalogTabCount]uintptr{}
	siteTabHint = 0
	switchingSiteCatalog = false
	dialogGeoIPCatalog, geoIPCatalogLoaded = nil, false
}

// Recheck the rules against the asset that will be used when connecting,
// independent of which catalog tab the user has opened.
func checkSiteGeoIPDraft(rules SiteRules) error {
	if !rules.Enabled || len(rules.IPGroups) == 0 {
		return nil
	}
	catalog, err := loadGeoIPCatalog(active)
	if err != nil {
		return geoIPCatalog(nil).validate(rules)
	}
	return catalog.validate(rules)
}
