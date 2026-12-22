//go:build windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestSettingsFileDialogFilters(t *testing.T) {
	for saving, extensions := range map[bool]string{true: "*.xproxy", false: "*.json;*.xproxy"} {
		got := strings.Split(string(utf16.Decode(backupFileFilter(saving))), "\x00")
		if len(got) != 4 || got[1] != extensions || got[2] != "" || got[3] != "" {
			t.Fatalf("wrong Windows dialog extensions for saving=%v: %q", saving, got)
		}
	}
}

func TestSettingsExportAndImportCommandsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sourceRoot := filepath.Join(dir, "Source")
	destinationRoot := filepath.Join(dir, "Destination")
	t.Setenv("LOCALAPPDATA", sourceRoot)
	sub, err := newSubscription("DE", "https://subscriptions.example.invalid/list?fixture=test-token")
	if err != nil {
		t.Fatal(err)
	}
	socks, err := parseProfile("socks5://fixture-user:fixture-password@example.test:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	vless, err := parseProfile("vless://be69f2de-6c77-43c6-bfb5-cd138ccd2037@edge.example.test:443?security=tls&sni=edge.example.test&type=ws&path=%2Ffixture#DE")
	if err != nil {
		t.Fatal(err)
	}
	vless.SubscriptionID = sub.ID
	src := State{
		Profiles: []Profile{socks, vless}, SelectedProfileID: vless.ID, Subscriptions: []Subscription{sub},
		Rules: []Rule{{Path: filepath.Join(sourceRoot, "Fixture", "app.exe"), ProfileID: vless.ID}},
		DNS:   DNSSettings{Enabled: true, DoHURL: "https://dns.example.test/dns-query"},
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Categories: []string{"youtube"},
			Domains: []string{"fixture.example"}, IPGroups: []string{"de"}},
	}
	destination := filepath.Join(dir, "XProxy-settings.xproxy")
	step := 0
	var result taskResult
	transferSettingsWith(true, func(warning string, flags uintptr) uintptr {
		step++
		if step != 1 || flags != 0x134 || !strings.Contains(warning, "без шифрования") || !strings.Contains(warning, "ссылки подписок") {
			t.Fatalf("plaintext credentials warning: step=%d flags=%#x text=%q", step, flags, warning)
		}
		return 6
	}, func(saving bool) string {
		step++
		if !saving || step != 2 {
			t.Fatal("export invoked the incorrect native-dialog workflow")
		}
		return destination
	}, func() State {
		step++
		return src
	}, func(run func() taskResult) {
		step++
		result = run()
	})
	if step != 4 || result.err != nil || result.newState != nil {
		t.Fatalf("settings export did not finish: step=%d err=%v", step, result.err)
	}
	raw, err := os.ReadFile(destination)
	if err != nil || !bytes.HasPrefix(raw, []byte(fullBackupHeader)) ||
		!bytes.Contains(raw, []byte("fixture-password")) || !bytes.Contains(raw, []byte("test-token")) ||
		!bytes.Contains(raw, []byte("%LOCALAPPDATA%")) {
		t.Fatal("settings export did not preserve the v3 backup, credentials, subscription and portable EXE path", err)
	}
	if src.Rules[0].Path != filepath.Join(sourceRoot, "Fixture", "app.exe") {
		t.Fatal("export mutated source program paths")
	}

	t.Setenv("LOCALAPPDATA", destinationRoot)
	transferSettingsWith(false, func(string, uintptr) uintptr {
		t.Fatal("settings import must not display an export warning")
		return 0
	}, func(saving bool) string {
		if saving {
			t.Fatal("import opened a save dialog")
		}
		return destination
	}, func() State { return State{} }, func(run func() taskResult) { result = run() })
	if result.err != nil || result.newState == nil {
		t.Fatalf("settings import failed: %v", result.err)
	}
	saved, err := loadState()
	if err != nil || len(saved.Profiles) != 2 || len(saved.Subscriptions) != 1 || len(saved.Rules) != 1 {
		t.Fatalf("settings were not persisted by the import command: %v", err)
	}
	if saved.Subscriptions[0].Name != sub.Name || saved.Subscriptions[0].URL != sub.URL ||
		saved.Profiles[1].SubscriptionID != saved.Subscriptions[0].ID || globalServer(saved) != saved.Profiles[1].ID ||
		saved.Rules[0].Path != filepath.Join(destinationRoot, "Fixture", "app.exe") || saved.Rules[0].ProfileID != globalServer(saved) {
		t.Fatal("settings import lost subscription identity, the selected connection or the program rule")
	}
	for i, p := range saved.Profiles {
		if p.Host != src.Profiles[i].Host || p.Port != src.Profiles[i].Port || p.Name != src.Profiles[i].Name ||
			!bytes.Equal(jsonBytes(p.Outbound), jsonBytes(src.Profiles[i].Outbound)) {
			t.Fatalf("settings import changed saved connection %d", i)
		}
	}
	if saved.DNS != src.DNS || saved.Sites.Enabled != src.Sites.Enabled || saved.Sites.AutoBrowser != src.Sites.AutoBrowser ||
		!reflect.DeepEqual(saved.Sites.Categories, src.Sites.Categories) ||
		!reflect.DeepEqual(saved.Sites.Domains, src.Sites.Domains) ||
		!reflect.DeepEqual(saved.Sites.IPGroups, src.Sites.IPGroups) ||
		!strings.Contains(result.msg, "нажимать «Сохранить» не нужно") {
		t.Fatal("DNS or site routing did not restore immediately without an additional Save")
	}
}

func TestSettingsExportDoesNotReadStateBeforeConsentAndDestination(t *testing.T) {
	for _, tc := range []struct {
		name       string
		consent    uintptr
		wantPicker bool
	}{
		{"default-no", 7, false},
		{"cancel-save-dialog", 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			picked := false
			transferSettingsWith(true, func(string, uintptr) uintptr { return tc.consent }, func(bool) string {
				picked = true
				return ""
			}, func() State {
				t.Fatal("export read settings before consent and a destination")
				return State{}
			}, func(func() taskResult) {
				t.Fatal("export task ran without consent and a destination")
			})
			if picked != tc.wantPicker {
				t.Fatalf("save dialog choice: got %t, want %t", picked, tc.wantPicker)
			}
		})
	}
}

func TestLegacySettingsInventoryImport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", dir)
	p, err := parseProfile("socks5://test-user:test-password@proxy.example.test:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	src := State{
		Profiles: []Profile{p}, SelectedProfileID: p.ID,
		Rules: []Rule{{Path: `C:\Fixture\app.exe`, ProfileID: p.ID}},
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"fixture.example"}},
	}
	destination := filepath.Join(dir, "XProxy-list.json")
	b, _, err := encodeSettingsInventory(src)
	if err != nil || strings.Contains(string(b), "test-password") {
		t.Fatalf("invalid legacy fixture: %v", err)
	}
	if err := os.WriteFile(destination, b, 0600); err != nil {
		t.Fatal(err)
	}
	existing := State{Sites: SiteRules{Domains: []string{"existing.example"}, Port: 34000}}
	result := importSettingsFile(destination, existing)
	if result.err != nil || result.newState == nil {
		t.Fatalf("import of exported JSON failed: %v", result.err)
	}
	got := *result.newState
	if len(got.Profiles) != 0 || got.SelectedProfileID != "" || !got.Sites.Enabled || !got.Sites.AutoBrowser ||
		got.Sites.Port != 34000 || !reflect.DeepEqual(got.Sites.Domains, []string{"existing.example", "fixture.example"}) ||
		len(got.Rules) != 1 || got.Rules[0].Path != src.Rules[0].Path ||
		!strings.Contains(result.msg, "Серверов нужно добавить вручную: 1") {
		t.Fatal("JSON import did not safely restore site and program rules")
	}
	second := importSettingsFile(destination, got)
	if second.err != nil || second.newState == nil || !reflect.DeepEqual(got, *second.newState) {
		t.Fatalf("reimport was not idempotent: %v", second.err)
	}
	in, err := decodeSettingsInventory(b)
	if err != nil {
		t.Fatal(err)
	}
	known := State{Profiles: []Profile{p}, SelectedProfileID: p.ID}
	matched, missing, _, err := mergeSettingsInventory(known, in)
	if err != nil || missing != 0 || matched.SelectedProfileID != p.ID || len(matched.Rules) != 1 ||
		matched.Rules[0].ProfileID != p.ID {
		t.Fatalf("failed to reuse existing profile: %v", err)
	}
}

func TestSettingsInventoryReimportAtSiteLimit(t *testing.T) {
	var domains []string
	for i := 0; i < 128; i++ {
		domains = append(domains, fmt.Sprintf("fixture%d.example", i))
	}
	existing := State{Sites: SiteRules{Domains: domains}}
	in := settingsInventory{SiteRules: inventorySiteRules{Domains: domains}}
	next, _, _, err := mergeSettingsInventory(existing, in)
	if err != nil || !reflect.DeepEqual(next.Sites.Domains, domains) {
		t.Fatalf("reimport of max-size site rules changed the result: %v", err)
	}
}

func TestFullTransferRebasesPathsAndRegeneratesLocalPassword(t *testing.T) {
	dir := t.TempDir()
	localAppData := filepath.Join(dir, "Local")
	if err := os.Mkdir(localAppData, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", localAppData)
	sourceHome := filepath.Join(dir, "Source")
	targetHome := filepath.Join(dir, "Destination")
	t.Setenv("USERPROFILE", sourceHome)
	profile, err := parseProfile("socks5://portable-user:portable-password@proxy.example.test:1080")
	if err != nil {
		t.Fatal(err)
	}
	oldPassword, err := sitePassword()
	if err != nil {
		t.Fatal(err)
	}
	rootRelative := filepath.Join("Tools", "app.exe")
	source := State{
		Profiles: []Profile{profile}, SelectedProfileID: profile.ID,
		Rules: []Rule{{Path: filepath.Join(sourceHome, rootRelative), ProfileID: profile.ID}},
		Sites: SiteRules{Enabled: true, Domains: []string{"fixture.example"}, Password: oldPassword, Port: 34726},
	}
	file := filepath.Join(dir, "transfer.xproxy")
	if err := exportSettingsFile(file, source); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USERPROFILE", targetHome)
	got := importSettingsFile(file, State{})
	if got.err != nil || got.newState == nil {
		t.Fatalf("full import: %v", got.err)
	}
	s := *got.newState
	if len(s.Profiles) != 1 || !reflect.DeepEqual(jsonBytes(s.Profiles[0].Outbound), jsonBytes(profile.Outbound)) ||
		globalServer(s) != s.Profiles[0].ID || len(s.Rules) != 1 ||
		s.Rules[0].Path != filepath.Join(targetHome, rootRelative) || s.Rules[0].ProfileID != globalServer(s) {
		t.Fatal("full transfer did not restore the authenticated server and rebase the program path")
	}
	if !s.Sites.Enabled || s.Sites.AutoBrowser || s.Sites.Password == oldPassword || s.Sites.Password == "" || s.Sites.Port == source.Sites.Port {
		t.Fatal("manual site proxy did not get new machine-local credentials")
	}
	again := importSettingsFile(file, s)
	if again.err != nil || again.newState == nil || !reflect.DeepEqual(s, *again.newState) {
		t.Fatalf("full reimport was not idempotent: %v", again.err)
	}
}

func TestWebsiteDNSSettingsTransferralPreservesScopeAndWarnsOldReaders(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "Primary"))
	p, err := parseProfile("socks5://backup-fixture.invalid:1080#Site-DNS")
	if err != nil {
		t.Fatal(err)
	}
	s := State{
		DNS:      DNSSettings{SitesEnabled: true, DoHURL: "https://dns-fixture.invalid/dns-query"},
		Profiles: []Profile{p}, SelectedProfileID: p.ID,
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Domains: []string{"site-fixture.invalid"}},
	}
	file := filepath.Join(dir, "dns-transfer-v4.xproxy")
	var result taskResult
	transferSettingsWith(true, func(warning string, flags uintptr) uintptr {
		if flags != 0x134 || !strings.Contains(warning, "0.7.28") || !strings.Contains(warning, "без шифрования") {
			t.Fatal("version or privacy notice missing")
		}
		return 6
	}, func(saving bool) string {
		if !saving {
			t.Fatal("wrong dialog mode")
		}
		return file
	}, func() State { return s }, func(run func() taskResult) { result = run() })
	if result.err != nil || !strings.Contains(result.msg, "0.7.28") {
		t.Fatalf("v4 export failed: %v", result.err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || !bytes.HasPrefix(raw, []byte(siteDNSBackupHeader)) {
		t.Fatalf("wrong archive format: %v", err)
	}

	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "Destination"))
	result = importSettingsFile(file, State{})
	if result.err != nil || result.newState == nil || result.run != nil || !strings.Contains(result.msg, "при следующем подключении") {
		t.Fatalf("v4 import or pending state failed: %v", result.err)
	}
	disk, err := loadState()
	if err != nil || disk.DNS != s.DNS || !disk.Sites.Enabled || !disk.Sites.AutoBrowser || globalServer(disk) == "" {
		t.Fatalf("restored DNS scope, server or site settings lost: %v", err)
	}

	local := State{DNS: DNSSettings{Enabled: true, DoHURL: "https://existing-dns-fixture.invalid/other-query"}}
	result = importSettingsFile(file, local)
	if result.err != nil || result.newState == nil || result.newState.DNS != local.DNS || !strings.Contains(result.msg, "Существующие настройки DNS") {
		t.Fatal("v4 import overwrote current DNS policy or failed to report preservation")
	}

	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "Rejected"))
	mislabeled := filepath.Join(dir, "mislabelled-v3.xproxy")
	if err := os.WriteFile(mislabeled, bytes.Replace(raw, []byte(siteDNSBackupHeader), []byte(fullBackupHeader), 1), 0600); err != nil {
		t.Fatal(err)
	}
	result = importSettingsFile(mislabeled, State{})
	if result.err == nil || result.newState != nil {
		t.Fatal("accepted a v4 file disguised as v3")
	}
	if _, err := os.Stat(filepath.Join(localDir(), "profiles.dpapi")); !os.IsNotExist(err) {
		t.Fatal("invalid import touched local state")
	}
}
