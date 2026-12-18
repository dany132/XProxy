//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestSiteCatalogPreparationRefreshesBothTabsWithoutSavingDraft(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old, oldActive, oldBusy, oldExit := state, active, busy, exitRequested
	state, active, busy, exitRequested = State{}, nil, false, false
	defer func() { state, active, busy, exitRequested = old, oldActive, oldBusy, oldExit }()
	if !makeSiteRulesWindow() {
		t.Fatal("cannot create site editor")
	}
	defer func() {
		if siteWindow != 0 {
			call("DestroyWindow", siteWindow)
		}
	}()
	h := siteWindow
	dialogSiteCatalog = nil
	updateAvailableSiteGroups()
	if !dashboardControlVisible(siteCatalogPrepareButton) || call("IsWindowEnabled", siteCatalogPrepareButton) == 0 {
		t.Fatal("missing catalog is not preparable from the editor")
	}
	setText(siteDomains, "draft.example")
	setText(siteSearch, "youtube")
	chosenSiteGroups = []string{"youtube"}
	switchSiteCatalog(tabGeoIP)
	dialogGeoIPCatalog = nil
	updateAvailableSiteGroups()
	setText(siteSearch, "ru")
	chosenGeoIPGroups = []string{"ru"}
	release := make(chan struct{})
	if !beginSiteCatalogPreparation(h, func(ctx context.Context) preparedSiteCatalogs {
		select {
		case <-release:
			return preparedSiteCatalogs{sites: siteCatalog{"youtube": true}, ips: geoIPCatalog{"ru": true}}
		case <-ctx.Done():
			return preparedSiteCatalogs{err: ctx.Err()}
		}
	}) {
		t.Fatal("cannot start isolated catalog preparation")
	}
	if call("IsWindowEnabled", call("GetDlgItem", h, idSaveSites)) != 0 || !busy {
		t.Fatal("Save and competing session work not disabled while preparing")
	}
	setText(siteDomains, "draft.example\r\nnext.example")
	close(release)
	waitForSiteCatalogPreparation(t, h)
	if busy || !geoIPCatalogLoaded || !dialogGeoIPCatalog["ru"] || textOf(siteSearch) != "ru" || dashboardControlVisible(siteCatalogPrepareButton) {
		t.Fatal("active GeoIP tab was not refreshed or query/controls were lost")
	}
	switchSiteCatalog(tabGeoSite)
	if textOf(siteSearch) != "youtube" || !dialogSiteCatalog["youtube"] || len(visibleCatalogGroups) != 1 || visibleCatalogGroups[0] != "youtube" {
		t.Fatal("GeoSite catalog or its independent search was not refreshed")
	}
	draft := siteRulesDraft()
	if !slices.Equal(draft.Categories, []string{"youtube"}) || !slices.Equal(draft.IPGroups, []string{"ru"}) ||
		!slices.Equal(draft.Domains, []string{"draft.example", "next.example"}) {
		t.Fatalf("draft lost: %+v", draft)
	}
	if state.hasRoutes() || active != nil || hasJournal() || call("IsWindowEnabled", call("GetDlgItem", h, idSaveSites)) == 0 {
		t.Fatal("preparation saved, started or failed to restore Save")
	}
}

func waitForSiteCatalogPreparation(t *testing.T, h uintptr) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for siteCatalogPending != nil && time.Now().Before(until) {
		pollSiteCatalogPreparation(h)
		time.Sleep(10 * time.Millisecond)
	}
	if siteCatalogPending != nil {
		t.Fatal("catalog preparation did not finish")
	}
}

func TestSiteCatalogPreparationCancellationKeepsEditorAndDraft(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	old, oldActive, oldBusy, oldExit := state, active, busy, exitRequested
	state, active, busy, exitRequested = State{}, nil, false, false
	defer func() { state, active, busy, exitRequested = old, oldActive, oldBusy, oldExit }()
	if !makeSiteRulesWindow() {
		t.Fatal("cannot create site editor")
	}
	defer func() {
		if siteWindow != 0 {
			call("DestroyWindow", siteWindow)
		}
	}()
	h := siteWindow
	dialogSiteCatalog = nil
	updateAvailableSiteGroups()
	setText(siteDomains, "draft.example")
	if !beginSiteCatalogPreparation(h, func(ctx context.Context) preparedSiteCatalogs {
		<-ctx.Done()
		return preparedSiteCatalogs{err: ctx.Err()}
	}) {
		t.Fatal("cannot start isolated catalog preparation")
	}
	cancelSiteCatalogPreparation(false)
	waitForSiteCatalogPreparation(t, h)
	if siteWindow != h || busy || textOf(siteDomains) != "draft.example" || call("IsWindowEnabled", siteCatalogPrepareButton) == 0 {
		t.Fatal("cancellation affected the editor, draft, or retry button")
	}
}

func TestSiteCatalogPreparationFromPinnedPublicPackage(t *testing.T) {
	if len(xrayArchive) != 0 {
		t.Skip("requires the public_release build path, without embedded assets")
	}
	zip := os.Getenv("XPROXY_SITE_PREP_TEST_XRAY_ZIP")
	if zip == "" {
		t.Skip("will not contact GitHub; provide the exact official Xray ZIP as an offline fixture")
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	prev := ownExe
	ownExe = filepath.Join(t.TempDir(), "XProxy.exe")
	defer func() { ownExe = prev }()
	dep := filepath.Join(filepath.Dir(ownExe), "dependencies", dependencies.core.file)
	if err := os.MkdirAll(filepath.Dir(dep), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(zip)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dep, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadSiteCatalog(nil); err == nil {
		t.Fatal("unexpected clean-install GeoSite catalog")
	}
	if _, err = loadGeoIPCatalog(nil); err == nil {
		t.Fatal("unexpected clean-install GeoIP catalog")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	got := prepareSiteCatalogs(ctx)
	if got.err != nil || !got.sites["youtube"] || !got.ips["private"] {
		t.Fatalf("official fixture did not prepare both catalogs: sites %d IP %d, err %v", len(got.sites), len(got.ips), got.err)
	}
	if _, err = os.Stat(filepath.Join(protectedDir(), "runtime")); !os.IsNotExist(err) {
		t.Fatal("started a core runtime")
	}
	if hasJournal() {
		t.Fatal("catalog preparation created a proxy or filter journal")
	}
}
