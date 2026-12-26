//go:build windows

package main

import (
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func componentOverviewQAOffers() (xray, filter componentUpdate) {
	digest := "sha256:" + strings.Repeat("a", 64)
	xray = componentUpdate{
		Current: "26.11.9", Latest: "26.12.1", Found: true,
		Package: componentAsset{
			Name: xrayWindowsAsset, State: "uploaded", Size: 4096, Digest: digest,
			URL: "https://github.com/" + xrayRepo + "/releases/download/v26.12.1/" + xrayWindowsAsset,
		},
	}
	filter = componentUpdate{
		Current: "2.10.1", Latest: "2.11.0", Found: true,
		Package: componentAsset{
			Name: "ProxiFyre-v2.11.0-x64.zip", State: "uploaded", Size: 4096, Digest: digest,
			URL: "https://github.com/" + filterRepo + "/releases/download/v2.11.0/ProxiFyre-v2.11.0-x64.zip",
		},
	}
	return
}

func TestComponentOverviewPlanRequiresVerifiedActionableMetadata(t *testing.T) {
	xray, filter := componentOverviewQAOffers()
	invalidCore := xray
	invalidCore.Package.Digest = ""
	badCoreOrigin := xray
	badCoreOrigin.Package.URL = strings.Replace(badCoreOrigin.Package.URL, "github.com", "example.invalid", 1)
	coreIssue := xray
	coreIssue.Issue = "metadata check failed"
	coreSame := xray
	coreSame.Latest = coreSame.Current
	filterIssue := filter
	filterIssue.Issue = "metadata check failed"
	invalidFilter := filter
	invalidFilter.Package.URL = strings.Replace(invalidFilter.Package.URL, "github.com", "example.invalid", 1)
	oldFilter := filter
	oldFilter.Latest = oldFilter.Current
	installer := filter
	installer.FilterZIPReady = true
	installer.Package.Name = "ProxiFyre-2.11.0-win-x64.msi"
	installer.Package.URL = "https://github.com/" + filterRepo + "/releases/download/v2.11.0/" + installer.Package.Name

	cases := []struct {
		name          string
		result        *componentCheckResult
		filterSession bool
		wantXray      bool
		wantFilter    bool
	}{
		{name: "not yet checked"},
		{name: "check completed with no offers", result: &componentCheckResult{}},
		{name: "official Xray ZIP independent of filter", result: &componentCheckResult{xray: xray}, wantXray: true},
		{name: "Xray found but no archive digest", result: &componentCheckResult{xray: invalidCore}},
		{name: "Xray presented from wrong origin", result: &componentCheckResult{xray: badCoreOrigin}},
		{name: "Xray check failed despite stale package", result: &componentCheckResult{xray: coreIssue}},
		{name: "Xray is not newer", result: &componentCheckResult{xray: coreSame}},
		{name: "owned filter with verified ZIP and active rule", result: &componentCheckResult{filter: filter, filterOwned: true}, filterSession: true, wantFilter: true},
		{name: "filter on offline or sites-only session", result: &componentCheckResult{filter: filter, filterOwned: true}},
		{name: "third-party filter is not changed", result: &componentCheckResult{filter: filter}, filterSession: true},
		{name: "filter installer is not an update", result: &componentCheckResult{filter: installer, filterOwned: true}, filterSession: true},
		{name: "filter presented from wrong origin", result: &componentCheckResult{filter: invalidFilter, filterOwned: true}, filterSession: true},
		{name: "filter is not newer", result: &componentCheckResult{filter: oldFilter, filterOwned: true}, filterSession: true},
		{name: "filter check failed despite stale package", result: &componentCheckResult{filter: filterIssue, filterOwned: true}, filterSession: true},
		{name: "blocked filter does not hide verified Xray", result: &componentCheckResult{xray: xray, filter: filter}, filterSession: true, wantXray: true},
		{name: "both separate verified offers", result: &componentCheckResult{xray: xray, filter: filter, filterOwned: true}, filterSession: true, wantXray: true, wantFilter: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := componentPlanForOverview(tc.result, tc.filterSession)
			var wantXray, wantFilter componentUpdate
			if tc.wantXray {
				wantXray = tc.result.xray
			}
			if tc.wantFilter {
				wantFilter = tc.result.filter
			}
			if p.xray != wantXray || p.filter != wantFilter || p.available() != (tc.wantXray || tc.wantFilter) {
				t.Fatalf("unexpected install plan: xray = %v, filter = %v, available = %v", p.xray.Found, p.filter.Found, p.available())
			}
		})
	}
}

func TestComponentOverviewControlStatesDoNotAccidentallyInstall(t *testing.T) {
	xray, _ := componentOverviewQAOffers()
	available := componentPlanForOverview(&componentCheckResult{xray: xray}, false)
	cases := []struct {
		name                  string
		checking, installing  bool
		permitted             bool
		phase                 uint32
		plan                  componentInstallPlan
		wantCheck, wantAction bool
		wantLabel             string
	}{
		{name: "open before result", permitted: true, wantCheck: true, wantLabel: "Обновить всё"},
		{name: "checking suppresses stale verified plan", checking: true, permitted: true, plan: available, wantLabel: "Обновить всё"},
		{name: "verified result enables action only", permitted: true, plan: available, wantCheck: true, wantAction: true, wantLabel: "Обновить всё"},
		{name: "local safety gate suppresses checked offer", plan: available, wantCheck: true, wantLabel: "Обновить всё"},
		{name: "preparation only allows cancellation", installing: true, phase: componentPhasePreparing, wantAction: true, wantLabel: "Отменить подготовку"},
		{name: "switch does not allow download or cancel", installing: true, phase: componentPhaseSwitching},
		{name: "cancelled waits for cleanup", installing: true, phase: componentPhaseCancelled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check, action, label := componentOverviewControls(tc.checking, tc.installing, tc.permitted, tc.phase, tc.plan)
			if check != tc.wantCheck || action != tc.wantAction || label == "" || tc.wantLabel != "" && label != tc.wantLabel {
				t.Fatalf("check = %v, action = %v, label = %q; want %v, %v, %q", check, action, label, tc.wantCheck, tc.wantAction, tc.wantLabel)
			}
		})
	}
}

// Exercise real disabled/enabled Win32 controls in one hidden dialog. Don't
// open the modal loop, click through confirmation, touch a live session, or
// start a background check. All result/phase transitions here are synthetic.
func TestComponentOverviewNativeWindowKeepsIndependentActionsAndOneHandle(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if componentOverviewWindow != 0 {
		t.Fatal("refusing to alter an existing components dialog")
	}
	oldResult, oldStatus := componentOverviewResult, componentInstallOverviewStatus
	oldCheck, oldInstalling, oldGate := componentCheckPending, componentInstallInProgress, componentInstallGate
	oldBusy, oldLocked, oldExit := busy, locked, exitRequested
	oldActive, oldStop := active, siteApplyStopRequested
	defer func() {
		componentOverviewResult, componentInstallOverviewStatus = oldResult, oldStatus
		componentCheckPending, componentInstallInProgress, componentInstallGate = oldCheck, oldInstalling, oldGate
		busy, locked, exitRequested = oldBusy, oldLocked, oldExit
		active, siteApplyStopRequested = oldActive, oldStop
	}()
	componentOverviewResult, componentInstallOverviewStatus = nil, ""
	componentCheckPending, componentInstallInProgress, componentInstallGate = true, false, nil
	busy, locked, exitRequested, siteApplyStopRequested = false, false, false, false
	active = nil
	if !createComponentUpdateDialog(0) {
		t.Fatal("failed to create isolated Windows component dialog")
	}
	h := componentOverviewWindow
	defer func() {
		if call("IsWindow", h) != 0 {
			call("DestroyWindow", h)
		}
	}()
	coreButton := call("GetDlgItem", h, idComponentOverviewCore)
	filterButton := call("GetDlgItem", h, idComponentOverviewFilter)
	if coreButton == 0 || filterButton == 0 {
		t.Fatal("missing separate actions")
	}
	check := call("GetDlgItem", h, idComponentOverviewCheck)
	update := call("GetDlgItem", h, idComponentOverviewInstall)
	closeButton := call("GetDlgItem", h, idComponentOverviewClose)
	if check == 0 || update == 0 || closeButton == 0 {
		t.Fatal("one of the three dialog controls is missing")
	}
	var client windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	var rects []windowRect
	for _, b := range []uintptr{check, update, closeButton, coreButton, filterButton} {
		r := dashboardChildRect(h, b)
		if r.left < client.left || r.top < client.top || r.right > client.right || r.bottom > client.bottom || r.left >= r.right || r.top >= r.bottom {
			t.Fatalf("dialog button outside visible client area: %v / %v", r, client)
		}
		for _, other := range rects {
			if max(r.left, other.left) < min(r.right, other.right) && max(r.top, other.top) < min(r.bottom, other.bottom) {
				t.Fatalf("overlapping dialog controls: %v and %v", r, other)
			}
		}
		rects = append(rects, r)
	}
	assert := func(name string, wantCheck, wantUpdate bool) {
		t.Helper()
		if componentOverviewWindow != h || call("IsWindow", h) == 0 {
			t.Fatalf("%s: components window was replaced or destroyed", name)
		}
		c, u := call("IsWindowEnabled", check) != 0, call("IsWindowEnabled", update) != 0
		if c != wantCheck || u != wantUpdate {
			t.Fatalf("%s: Check=%v, Update=%v; want %v, %v", name, c, u, wantCheck, wantUpdate)
		}
	}
	assert("initial checking", false, false)
	before := dashboardChildRect(h, componentOverviewCoreOffer)
	call("SetWindowPos", h, 0, 0, 0, 1100, 550, 0x14)
	layoutOverview(h)
	after := dashboardChildRect(h, componentOverviewCoreOffer)
	if after.right-after.left <= before.right-before.left && client.right < 1050 {
		t.Fatal("column did not grow")
	}
	if after.right >= dashboardChildRect(h, coreButton).left {
		t.Fatal("status overlaps action")
	}
	componentCheckPending = false
	componentOverviewResult = &componentCheckResult{}
	renderComponentOverview()
	assert("verified result with no updates", true, false)

	// A verified current vendor package must use its pinned version,
	// not a stale or conflicting version label from the binary resource.
	componentOverviewResult = &componentCheckResult{
		filter: componentUpdate{Current: externalFilterToVersion}, filterExternal: true,
		local: componentLocalOverview{filter: "2.1.0"},
	}
	renderComponentOverview()
	assert("confirmed 2.11.0 has no repeat install", true, false)
	shown := textOf(componentOverviewFilterOffer)
	if !strings.Contains(shown, "Установлен: 2.11.0.") || !strings.Contains(shown, "Нет доступных автообновлений") ||
		strings.Contains(shown, "2.1.0.") || strings.Contains(shown, "не удалось") {
		t.Fatalf("wrong status for the confirmed current bundle: %q", shown)
	}

	componentOverviewResult.filter.Issue = "требуется восстановление прерванного обновления"
	renderComponentOverview()
	assert("pending recovery does not offer a repeat install", true, false)
	shown = textOf(componentOverviewFilterOffer)
	if !strings.Contains(shown, "Установлен: 2.11.0.") || !strings.Contains(shown, "требуется восстановление") {
		t.Fatalf("pending recovery discarded locally confirmed version: %q", shown)
	}

	componentOverviewResult = &componentCheckResult{
		filter: componentUpdate{Current: "2.11.0", Issue: "отдельная установка не подтверждена для автоматического обновления"},
	}
	renderComponentOverview()
	assert("unconfirmed installation has no offer", true, false)
	shown = textOf(componentOverviewFilterOffer)
	if !strings.Contains(shown, "Версия в файле службы: 2.11.0") || !strings.Contains(shown, "отдельная установка не подтверждена") {
		t.Fatalf("unverified version was not qualified: %q", shown)
	}
	xray, _ := componentOverviewQAOffers()
	componentOverviewResult = &componentCheckResult{xray: xray}
	renderComponentOverview()
	assert("verified Xray needs explicit action", true, true)
	if call("IsWindowEnabled", coreButton) == 0 || call("IsWindowEnabled", filterButton) != 0 {
		t.Fatal("incorrect individual offer")
	}
	componentInstallGate = &componentPreparationGate{}
	componentInstallInProgress, busy = true, true
	oldRows := componentSelectedRows
	defer func() { componentSelectedRows = oldRows }()
	componentSelectedRows = componentInstallPlan{xray: xray}
	componentInstallOverviewStatus = "Подготовка проверенных пакетов…"
	renderComponentOverview()
	assert("preparing; only cancellation enabled", false, true)
	if textOf(update) != "Отменить подготовку" {
		t.Fatalf("prepare action label = %q", textOf(update))
	}
	componentInstallGate.phase.Store(componentPhaseSwitching)
	renderComponentOverview()
	assert("switch must finish safely", false, false)
	if !strings.Contains(textOf(componentOverviewCoreOffer), "Установка") {
		t.Fatal("missing row status")
	}
	componentInstallGate, componentOverviewResult = nil, nil
	componentInstallInProgress, busy = false, false
	componentInstallOverviewStatus = "Компоненты обновлены."
	renderComponentOverview()
	assert("done with no stale install offer", true, false)
	if textOf(componentOverviewCoreOffer) != "Завершено" {
		t.Fatal("completion does not stay visible in the same dialog")
	}
}

func TestComponentOverviewExternalBurnRequiresVerifiedOfferAndFilterLease(t *testing.T) {
	offer := componentUpdate{
		Current: "2.10.1", Latest: "2.11.0", Found: true,
		Package: componentAsset{
			Name: "ProxiFyre-2.11.0-win-x64-setup.exe", Size: 2985256, State: "uploaded",
			Digest: "sha256:4ffa415134d8ff3983b2cfa594bf7c2460751a97f19cdf7b7d4b7d7f401e5d7e",
			URL:    "https://github.com/wiresock/ProxiFyre/releases/download/v2.11.0/ProxiFyre-2.11.0-win-x64-setup.exe",
		},
	}
	r := &componentCheckResult{filter: offer, filterExternal: true}
	if plan := componentPlanForOverview(r, true); !plan.available() || plan.filter.Found || plan.externalFilter != offer {
		t.Fatalf("the exact official bundle was not offered through the external backend: %+v", plan)
	}
	if plan := componentPlanForOverview(r, false); plan.available() {
		t.Fatal("external upgrade was offered without an active XProxy program lease")
	}
	r.filterOwned = true
	if plan := componentPlanForOverview(r, true); plan.available() {
		t.Fatal("ambiguous installation ownership allowed an external update")
	}
	r.filterOwned = false
	r.filter.Package.Digest = "sha256:" + strings.Repeat("0", 64)
	if plan := componentPlanForOverview(r, true); plan.available() {
		t.Fatal("unapproved external installer digest was offered")
	}
}
