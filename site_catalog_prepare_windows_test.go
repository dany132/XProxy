//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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
	if err := validateCandidateGeoRules(ctx, coreExe(), filepath.Dir(coreExe()), SiteRules{
		Enabled: true, Categories: []string{"youtube"}, IPGroups: []string{"private"},
	}); err != nil {
		t.Fatal("official fixture did not pass the offline Xray probe:", err)
	}
	if _, err = os.Stat(filepath.Join(protectedDir(), "runtime")); !os.IsNotExist(err) {
		t.Fatal("started a core runtime")
	}
	if hasJournal() {
		t.Fatal("catalog preparation created a proxy or filter journal")
	}
}

func stagedGeoSiteFixture(tags ...string) []byte {
	domain := append([]byte{0x08, 0x03}, geoString(2, []byte("fixture.example"))...)
	var asset []byte
	for _, tag := range tags {
		group := append(geoString(1, []byte(tag)), geoString(2, domain)...)
		asset = append(asset, geoString(1, group)...)
	}
	return asset
}

func TestComponentGeoProbeUsesPairAndSavedRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), stagedGeoSiteFixture("YOUTUBE", "DISCORD"), 0600); err != nil {
		t.Fatal(err)
	}
	ipData := append(geoIPFixture("CN", []byte{192, 0, 2, 1}), geoIPFixture("RU", []byte{192, 0, 2, 2})...)
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), ipData, 0600); err != nil {
		t.Fatal(err)
	}
	activeRules := SiteRules{Enabled: true, Categories: []string{"Geosite:Discord@ads", "youtube"}, IPGroups: []string{"GeoIP:RU"},
		Domains: []string{"personal-fixture.example"}, Password: "personal-fixture-password"}
	got, err := candidateGeoProbeConfig(dir, activeRules)
	if err != nil {
		t.Fatal(err)
	}
	rules := got["routing"].(obj)["rules"].([]obj)
	if len(rules) != 2 || !slices.Equal(rules[0]["domain"].([]string), []string{"geosite:youtube", "geosite:discord@ads"}) ||
		!slices.Equal(rules[1]["ip"].([]string), []string{"geoip:cn", "geoip:ru"}) {
		t.Fatal("the runtime probe omitted a catalog or an active selector")
	}
	if strings.Contains(string(jsonBytes(got)), "personal-fixture") {
		t.Fatal("the runtime probe disclosed unrelated local settings")
	}
	activeRules.Enabled = false
	activeRules.Categories = []string{"not-available"}
	activeRules.IPGroups = []string{"not-available"}
	if _, err := candidateGeoProbeConfig(dir, activeRules); err != nil {
		t.Fatal("disabled site rules should not block the base upgrade:", err)
	}
}

func TestComponentGeoProbeRejectsIncompleteOrMissingRules(t *testing.T) {
	dir := t.TempDir()
	sitePath, ipPath := filepath.Join(dir, "geosite.dat"), filepath.Join(dir, "geoip.dat")
	old := filepath.Join(t.TempDir(), "selection.json")
	oldContents := []byte("previous verified selection")
	if err := os.WriteFile(old, oldContents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sitePath, stagedGeoSiteFixture("YOUTUBE"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidateGeoProbeConfig(dir, SiteRules{}); err == nil {
		t.Fatal("accepted a partial package without GeoIP")
	}
	if err := os.WriteFile(ipPath, []byte{0x0a, 0xff}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidateGeoProbeConfig(dir, SiteRules{}); err == nil {
		t.Fatal("accepted damaged GeoIP data")
	}
	if err := os.WriteFile(ipPath, geoIPFixture("CN", []byte{192, 0, 2, 1}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rules SiteRules
		want  string
	}{
		{SiteRules{Enabled: true, Categories: []string{"discord"}}, "GeoSite"},
		{SiteRules{Enabled: true, IPGroups: []string{"ru"}}, "GeoIP"},
	} {
		if _, err := candidateGeoProbeConfig(dir, tc.rules); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("missing active set was accepted or not identified: %v", err)
		}
	}
	stillActive, err := os.ReadFile(old)
	if err != nil || string(stillActive) != string(oldContents) {
		t.Fatal("preflight failure changed the previous configuration")
	}
}
