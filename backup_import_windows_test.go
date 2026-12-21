//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestSettingsInventoryDialogFilter(t *testing.T) {
	got := strings.Split(string(utf16.Decode(backupFileFilter(false))), "\x00")
	if len(got) != 4 || got[1] != "*.json;*.xproxy" || got[2] != "" || got[3] != "" {
		t.Fatalf("Windows dialog filters do not include both supported formats: %q", got)
	}
}

func TestSettingsInventoryImportExport(t *testing.T) {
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
	if _, err := exportSettingsFile(destination, src); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(destination)
	if err != nil || strings.Contains(string(b), "test-password") {
		t.Fatalf("export error or leaked fixture secret: %v", err)
	}
	existing := State{Sites: SiteRules{Domains: []string{"existing.example"}, Port: 34000}}
	result := importSettingsFile(destination, existing)
	if result.err != nil || result.newState == nil {
		t.Fatalf("import of exported JSON failed: %v", result.err)
	}
	got := *result.newState
	if len(got.Profiles) != 0 || got.SelectedProfileID != "" || got.Sites.Enabled ||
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
