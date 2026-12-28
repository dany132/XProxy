//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestManualLocalReleaseRejectsApplicationNetworkAndWorkers(t *testing.T) {
	if !appLocalManualRelease {
		t.Skip("local manual-release policy")
	}
	// Check the transport before calling it so the fixture can never make a
	// real HTTP request even if the protection regresses.
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/dany132/XProxy/releases?per_page=30", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []*http.Client{appReleaseClient(), appReleaseBinaryClient()} {
		transport, ok := client.Transport.(appManualReleaseTransport)
		if !ok {
			t.Fatal("live application release transport remains reachable")
		}
		if r, err := transport.RoundTrip(req); r != nil || !errors.Is(err, errAppManualRelease) {
			t.Fatal("application release transport accepted a request")
		}
	}
	// An unrelated pinned prerequisite can still use the ordinary transport;
	// this is a type assertion, not a component download.
	if _, ok := appUpdateBinaryClient().Transport.(*http.Transport); !ok {
		t.Fatal("manual prerequisite downloads were accidentally disabled")
	}
	stage, mode, err := createAppUpdateStage(context.Background(), appUpdateTrust{}, appRelease{}, nil, nil)
	if stage != "" || mode != "" || !errors.Is(err, errAppManualRelease) {
		t.Fatal("manual release entered the automatic staging path")
	}
	if err := runAppUpdateInstaller(nil); !errors.Is(err, errAppManualRelease) {
		t.Fatal("automatic application replacement not blocked")
	}
	if err := runAppUpdatePortableInstaller(nil); !errors.Is(err, errAppManualRelease) {
		t.Fatal("automatic portable replacement not blocked")
	}
	proof, err := appUpdatePortableReadCurrentProof(context.Background(), appUpdateTrust{})
	if proof != nil || !errors.Is(err, errAppManualRelease) {
		t.Fatal("current release metadata is still requested")
	}
	old := appUpdateRestartProtocolError
	defer func() { appUpdateRestartProtocolError = old }()
	for _, flag := range []string{appUpdateReadyMode, appUpdatePortableRestartMode} {
		appUpdateRestartProtocolError = nil
		if h, _, resume := appUpdateRestartHandle([]string{flag}); h != 0 || resume || !errors.Is(appUpdateRestartProtocolError, errAppManualRelease) {
			t.Fatalf("local executable accepted automatic restart flag %q", flag)
		}
	}
}

func TestManualLocalReleaseLeavesManualSettingsAndStartsNoReleaseChecks(t *testing.T) {
	if !appLocalManualRelease {
		t.Skip("local manual-release policy")
	}
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	before, oldStarted, oldTimer := appUpdateCheckPending, startupUpdateChecksStarted, startupUpdateNoticeTimer
	if before || oldStarted || oldTimer != nil {
		t.Fatal("unexpected pending release check in isolated fixture")
	}
	startAppUpdateCheckMode(false, false)
	startAppUpdateCheckMode(false, true)
	startStartupUpdateChecks()
	if appUpdateCheckPending || startupUpdateChecksStarted || startupUpdateNoticeTimer != nil {
		t.Fatal("local launch scheduled an application or component release check")
	}

	importer, exporter, components, check := false, false, false, false
	for _, row := range settingsMenuItems() {
		switch row.id {
		case idAppUpdate:
			if row.label != "Проверить обновления" {
				t.Fatal("local edition exposes an automatic application update command")
			}
			check = true
		case idImport:
			importer = true
		case idExport:
			exporter = true
		case idCheckComponents:
			components = true
		}
	}
	if !importer || !exporter || !components || !check {
		t.Fatal("manual import, export or component diagnostics unexpectedly removed")
	}
}

func appTestManualRelease(trust appUpdateTrust, version string, payload []byte) appGitHubRelease {
	r := appTestGitHubPortableRelease(trust, version, payload)
	name := manualAppReleaseAssetName(version)
	r.Assets[0].Name = name
	r.Assets[0].BrowserDownloadURL = appDownloadURL(trust, r.Tag, name)
	return r
}

func TestManualLocalReleaseCheckUsesOnlyVersionMetadata(t *testing.T) {
	trust := appUpdateTrust{repo: appManualReleaseRepo}
	body := appUpdateSetupFixturePE(t, 84)
	latest := appTestManualRelease(trust, "0.7.47", body)
	prerelease := appTestManualRelease(trust, "0.7.48-preview.1", body)
	retired := appTestGitHubPortableRelease(trust, "0.7.44", body)
	retired.Prerelease = true
	raw := appTestGitHubPortableJSON(t, []appGitHubRelease{prerelease, retired, latest})
	calls := 0
	client := &http.Client{Transport: appManualMetadataTransport{metadata: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != appManualReleaseListURL || req.Method != http.MethodGet {
			t.Fatal("manual release check requested a package")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)), Header: make(http.Header)}, nil
	})}}
	r, err := checkManualAppRelease(context.Background(), client, "0.7.46")
	if err != nil || r == nil || r.Version != "0.7.47" || calls != 1 {
		t.Fatalf("wrong version-only result: %v / %v / calls=%d", r, err, calls)
	}
	for _, req := range []struct{ method, address string }{
		{"GET", "https://github.com/" + appManualReleaseRepo + "/releases/download/v0.7.47/XProxy-0.7.47.exe"},
		{"GET", "https://github.com/" + appManualReleaseRepo + "/releases/download/v0.7.47/XProxy-0.7.47-x64.exe"},
		{"GET", "https://api.github.com/repos/" + appManualReleaseRepo + "/releases/tags/v0.7.47"},
		{"GET", "https://api.github.com/repos/example/XProxy/releases?per_page=30"},
		{"POST", appManualReleaseListURL},
	} {
		httpReq, err := http.NewRequest(req.method, req.address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := client.Transport.RoundTrip(httpReq); r != nil || !errors.Is(err, errAppManualRelease) || calls != 1 {
			t.Fatal("metadata-only request escaped its exact endpoint")
		}
	}
	// The production redirect callback is checked locally. It cannot follow
	// a package/CDN redirect or request a second resource even on click.
	production := appManualMetadataClient()
	if err := production.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatal("manual metadata request can follow redirects")
	}
	if appVersion == "0.7.46" {
		text := manualAppReleaseMessage(r, nil)
		if !strings.Contains(text, "https://github.com/"+appManualReleaseRepo+"/releases/tag/v0.7.47") || strings.Contains(text, "/releases/download/") {
			t.Fatal("manual check did not produce only an official release-page link")
		}
	}
}

func TestManualLocalReleaseRejectsObsoleteEntryProtocols(t *testing.T) {
	exe := "C:\\User\\Portable\\XProxy-local.exe"
	for _, tc := range []struct {
		exe, distribution string
		args              []string
		deny              bool
	}{
		{exe, "", nil, false},
		{exe, "", []string{"--startup"}, false},
		{exe, "1", nil, true},
		{"C:\\Old\\Uninstall.exe", "", nil, true},
		{exe, "", []string{appLegacyCleanupFlag}, true},
		{exe, "", []string{appSetupRemoveFlag}, true},
		{exe, "", []string{appSetupChooseRemovalFlag}, true},
		{exe, "", []string{appSetupRemoveWorker, "fixture"}, true},
		{exe, "", []string{appUpdateMode}, true},
		{exe, "", []string{appUpdateReadyMode}, true},
		{exe, "", []string{appUpdatePortableRestartMode}, true},
		{exe, "", []string{"--startup", "--XPROXY-UNINSTALL"}, true},
	} {
		if got := localManualObsoleteInvocation(tc.exe, tc.distribution, tc.args); got != tc.deny {
			t.Errorf("obsolete entry policy for %v = %v, want %v", tc.args, got, tc.deny)
		}
	}
}

// checkAppRelease/checkPortableChannel retain the deployed 0.7.42 canonical
// asset contract. A new manual-only asset cannot enter that updater.
func TestManualPublicationIsNotOfferedToLegacyAutomaticUpdater(t *testing.T) {
	trust := appUpdateTrust{repo: appManualReleaseRepo}
	body := appUpdateSetupFixturePE(t, 84)
	manual := appTestManualRelease(trust, "0.7.46", body)
	older := appTestGitHubPortableRelease(trust, "0.7.42", body)
	raw := appTestGitHubPortableJSON(t, []appGitHubRelease{manual, older})
	requests := []string{}
	client := appTestGitHubPortableHTTP(t, map[string][]byte{appManualReleaseListURL: raw}, &requests)
	r, err := checkAppRelease(context.Background(), client, trust, "0.7.42")
	if err == nil || r != nil || len(requests) != 1 || requests[0] != appManualReleaseListURL {
		t.Fatalf("legacy reader did not reject manual package before downloading: %v / %v / %v", r, err, requests)
	}
}

func TestManualReleaseCheckerRejectsLegacyAliasesAndUnverifiedLatest(t *testing.T) {
	trust := appUpdateTrust{repo: appManualReleaseRepo}
	body := appUpdateSetupFixturePE(t, 84)
	latest := appTestManualRelease(trust, "0.7.48", body)
	older := appTestManualRelease(trust, "0.7.47", body)
	for _, tc := range []struct {
		name   string
		mutate func(*appGitHubRelease)
	}{
		{"legacy-only", func(r *appGitHubRelease) { *r = appTestGitHubPortableRelease(trust, "0.7.48", body) }},
		{"dual-names", func(r *appGitHubRelease) {
			r.Assets = append(r.Assets, appTestGitHubPortableRelease(trust, "0.7.48", body).Assets[0])
		}},
		{"duplicate-manual", func(r *appGitHubRelease) { r.Assets = append(r.Assets, r.Assets[0]) }},
		{"invalid-digest", func(r *appGitHubRelease) { r.Assets[0].Digest = "" }},
		{"wrong-url", func(r *appGitHubRelease) { r.Assets[0].BrowserDownloadURL = "https://example.invalid/a.exe" }},
		{"missing-size", func(r *appGitHubRelease) { r.Assets[0].Size = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := latest
			r.Assets = append([]appGitHubAsset(nil), latest.Assets...)
			tc.mutate(&r)
			raw := appTestGitHubPortableJSON(t, []appGitHubRelease{older, r})
			requests := []string{}
			c := appTestGitHubPortableHTTP(t, map[string][]byte{appManualReleaseListURL: raw}, &requests)
			offer, err := checkManualAppRelease(context.Background(), c, "0.7.46")
			if err == nil || offer != nil || len(requests) != 1 || requests[0] != appManualReleaseListURL {
				t.Fatalf("invalid latest release accepted or fallback occurred: %v / %v / %v", offer, err, requests)
			}
		})
	}
}
