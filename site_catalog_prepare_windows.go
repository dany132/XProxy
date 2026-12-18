//go:build windows

package main

import (
	"context"
	"fmt"
	"time"
)

const (
	idPrepareSiteCatalogs   = 307
	siteCatalogPrepareTimer = 172
)

type preparedSiteCatalogs struct {
	sites siteCatalog
	ips   geoIPCatalog
	err   error
}

type siteCatalogLoader func(context.Context) preparedSiteCatalogs

type siteCatalogPreparation struct {
	done                    chan preparedSiteCatalogs
	cancel                  context.CancelFunc
	cancelling, closeWindow bool
}

// These handles and the task state belong exclusively to the window thread.
var siteCatalogPrepareButton uintptr
var siteCatalogPending *siteCatalogPreparation

func siteCatalogUnavailable() bool {
	if activeSiteCatalog == tabGeoIP {
		return dialogGeoIPCatalog == nil
	}
	return dialogSiteCatalog == nil
}

func siteCatalogPreparationAllowed(h uintptr) bool {
	return h != 0 && h == siteWindow && siteEditable && active == nil &&
		siteCatalogPending == nil && canEditSiteRules() && siteCatalogUnavailable()
}

func updateSiteCatalogPrepareUI() {
	if siteCatalogPrepareButton == 0 {
		return
	}
	pending := siteCatalogPending
	setMainButtonVisible(siteCatalogPrepareButton, pending != nil || siteCatalogUnavailable())
	label := "Загрузить каталоги"
	var enable uintptr
	if pending != nil {
		if pending.cancelling {
			label = "Отмена загрузки…"
		} else {
			label = "Прервать загрузку"
			enable = 1
		}
		setText(siteCatalogStatus, "Подготовка GeoSite и GeoIP…")
	} else if siteCatalogPreparationAllowed(siteWindow) {
		enable = 1
	} else if siteCatalogUnavailable() && active != nil {
		setText(siteCatalogStatus, "Для загрузки отключите XProxy.")
	}
	setText(siteCatalogPrepareButton, label)
	call("EnableWindow", siteCatalogPrepareButton, enable)
	if save := call("GetDlgItem", siteWindow, idSaveSites); save != 0 {
		var canSave uintptr
		if siteEditable && pending == nil {
			canSave = 1
		}
		call("EnableWindow", save, canSave)
	}
}

func beginSiteCatalogPreparation(h uintptr, load siteCatalogLoader) bool {
	if !siteCatalogPreparationAllowed(h) {
		return false
	}
	if call("SetTimer", h, siteCatalogPrepareTimer, 100, 0) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	p := &siteCatalogPreparation{done: make(chan preparedSiteCatalogs, 1), cancel: cancel}
	siteCatalogPending = p
	busy = true
	status()
	updateSiteCatalogPrepareUI()
	go func() { p.done <- load(ctx) }()
	return true
}

func requestSiteCatalogPreparation(h uintptr) {
	if siteCatalogPending != nil {
		cancelSiteCatalogPreparation(false)
		return
	}
	if !siteCatalogPreparationAllowed(h) {
		return
	}
	const prompt = "Подготовить GeoSite и GeoIP из проверенного пакета Xray? Если пакета нет, XProxy загрузит его с GitHub. Подключение, прокси Windows и сетевой фильтр не изменятся."
	if siteMessage(h, prompt, 0x24|0x100) != 6 || !siteCatalogPreparationAllowed(h) {
		return
	}
	if !beginSiteCatalogPreparation(h, prepareSiteCatalogs) {
		siteMessage(h, "Не удалось начать подготовку каталогов. Попробуйте ещё раз.", 0x30)
	}
}

func cancelSiteCatalogPreparation(closeWindow bool) {
	p := siteCatalogPending
	if p == nil {
		return
	}
	p.closeWindow = p.closeWindow || closeWindow
	p.cancelling = true
	p.cancel()
	updateSiteCatalogPrepareUI()
}

func requestSiteEditorClose(h uintptr) {
	if siteCatalogPending != nil {
		cancelSiteCatalogPreparation(true)
		return
	}
	call("DestroyWindow", h)
}

func pollSiteCatalogPreparation(h uintptr) {
	p := siteCatalogPending
	if p == nil || h != siteWindow {
		return
	}
	if exitRequested {
		cancelSiteCatalogPreparation(true)
	}
	var r preparedSiteCatalogs
	select {
	case r = <-p.done:
	default:
		return
	}
	p.cancel()
	call("KillTimer", h, siteCatalogPrepareTimer)
	siteCatalogPending, busy = nil, false
	if p.closeWindow {
		call("DestroyWindow", h)
		if exitRequested {
			exitApp()
		} else {
			status()
		}
		return
	}
	status()
	if !p.cancelling && r.err == nil {
		rememberSiteCatalogView()
		dialogSiteCatalog, dialogGeoIPCatalog = r.sites, r.ips
		geoIPCatalogLoaded = true
		showSiteCatalogTab()
		log("Каталоги GeoSite и GeoIP готовы")
		return
	}
	updateAvailableSiteGroups()
	if !p.cancelling {
		siteMessage(h, "Не удалось подготовить каталоги GeoSite и GeoIP: "+r.err.Error(), 0x30)
	}
}

// Uses the same SHA-256-pinned Xray preparation as connection startup, but
// never calls startCore, activates WinINet, alters routes, or prepares a filter.
func prepareSiteCatalogs(ctx context.Context) preparedSiteCatalogs {
	load := func() preparedSiteCatalogs {
		sites, e := loadSiteCatalog(nil)
		if e != nil {
			return preparedSiteCatalogs{err: fmt.Errorf("GeoSite: %w", e)}
		}
		ips, e := loadGeoIPCatalog(nil)
		if e != nil {
			return preparedSiteCatalogs{err: fmt.Errorf("GeoIP: %w", e)}
		}
		return preparedSiteCatalogs{sites: sites, ips: ips}
	}
	if e := ctx.Err(); e != nil {
		return preparedSiteCatalogs{err: e}
	}
	if r := load(); r.err == nil {
		return r
	}
	if _, _, selected := selectedCoreUpdate(); selected {
		return preparedSiteCatalogs{err: fmt.Errorf("Каталоги выбранного обновления Xray недоступны. Верните встроенный Xray в настройках или переустановите обновление ядра.")}
	}
	if e := ensureXrayContext(ctx); e != nil {
		return preparedSiteCatalogs{err: e}
	}
	if e := ctx.Err(); e != nil {
		return preparedSiteCatalogs{err: e}
	}
	return load()
}
