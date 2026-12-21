package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestPortableBackupRoundTrip(t *testing.T) {
	p, err := parseProfile("socks5://example-user:example-secret@example.org:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	s := State{
		Profiles: []Profile{p}, Rules: []Rule{{Path: "%LOCALAPPDATA%\\Example\\app.exe", ProfileID: p.ID}}, SelectedProfileID: p.ID,
		DNS:   DNSSettings{Enabled: true, DoHURL: "https://example.test/dns-query"},
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Port: 40567, Password: "DEVICE_ONLY_TEST_SECRET", Categories: []string{"youtube"}, Domains: []string{"example.test"}, IPGroups: []string{"ru"}},
	}
	b, err := encodeBackup(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte(backupHeader)) || !bytes.Contains(b, []byte("example-secret")) {
		t.Fatal("portable backup lost the selected proxy credentials")
	}
	for _, localOnly := range []string{"DEVICE_ONLY_TEST_SECRET", "40567", "AutoBrowser"} {
		if bytes.Contains(b, []byte(localOnly)) {
			t.Error("portable backup exposed a machine-local site setting")
		}
	}
	result, err := openBackup(b)
	if err != nil || len(result.Rules) != 1 || result.Rules[0] != s.Rules[0] || len(result.Profiles) != 1 ||
		result.Profiles[0].ID != p.ID || result.SelectedProfileID != p.ID || result.DNS != s.DNS {
		t.Fatal("portable backup round trip failed", err)
	}
	if result.Sites.Enabled || result.Sites.AutoBrowser || result.Sites.Port != 0 || result.Sites.Password != "" ||
		strings.Join(result.Sites.Categories, ",") != "youtube" || strings.Join(result.Sites.Domains, ",") != "example.test" ||
		strings.Join(result.Sites.IPGroups, ",") != "ru" {
		t.Fatal("site rule data or local-only protections not preserved")
	}
	if !s.Sites.Enabled || s.Sites.Password != "DEVICE_ONLY_TEST_SECRET" {
		t.Fatal("export modified input state")
	}
}

func TestPortableBackupRejectsLegacyAndCorrupt(t *testing.T) {
	bad := map[string][]byte{
		"wrong header":                []byte("not a backup"),
		"no settings":                 []byte(backupHeader + "null"),
		"truncated":                   []byte(backupHeader + "{\"Profiles\""),
		"trailing JSON":               []byte(backupHeader + "{} {}"),
		"unknown settings":            []byte(backupHeader + "{\"autoStart\":true}"),
		"machine-local site settings": []byte(backupHeader + "{\"Sites\":{\"Enabled\":true,\"Port\":27500}}"),
		"invalid selected server":     []byte(backupHeader + "{\"SelectedProfileID\":\"missing\"}"),
		"oversize":                    make([]byte, backupLimit+1),
		"invalid protocol":            []byte(backupHeader + "{\"Profiles\":[{\"ID\":\"p\",\"Host\":\"example.test\",\"Port\":1080,\"Outbound\":{\"protocol\":[]}}]}"),
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := openBackup(b); err == nil {
				t.Fatal("accepted invalid backup")
			}
		})
	}
	legacy := append([]byte(legacyBackupHeader), make([]byte, 80)...)
	if _, err := openBackup(legacy); !errors.Is(err, errLegacyBackup) {
		t.Fatal("old encrypted files must provide migration instructions without opening a password dialog")
	}
}

func TestBackupAcceptsNormalProxyTransports(t *testing.T) {
	links := []string{
		"socks5://example.test:1080", "http://example.test:1080", "https://example.test:1080",
		"trojan://synthetic@example.test:443?security=tls&type=ws&path=%2Ftest",
		"vless://00000000-0000-0000-0000-000000000001@example.test:443?security=reality&sni=front.example.test&pbk=synthetic&type=grpc&serviceName=test",
		"vless://00000000-0000-0000-0000-000000000001@example.test:443?security=tls&type=xhttp&path=%2Ftest&extra=%7B%22xPaddingBytes%22:%220-20%22%7D",
		"vless://00000000-0000-0000-0000-000000000001@example.test:443?security=tls&type=httpupgrade&host=front.example.test",
	}
	for i, link := range links {
		p, err := parseProfile(link)
		if err != nil {
			t.Fatalf("fixture %d: %v", i, err)
		}
		b, err := encodeBackup(State{Profiles: []Profile{p}})
		if err != nil {
			t.Fatalf("export %d: %v", i, err)
		}
		if _, err := openBackup(b); err != nil {
			t.Fatalf("import %d: %v", i, err)
		}
	}
}

func TestBackupRejectsUndisclosedServerAndTLSOverrides(t *testing.T) {
	proxy, err := parseProfile("https://proxy.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	server := proxy.Outbound["settings"].(obj)["servers"].([]obj)[0]
	stream := proxy.Outbound["streamSettings"].(obj)
	tls := stream["tlsSettings"].(obj)
	for _, change := range []struct {
		name string
		m    obj
		k    string
		v    any
	}{
		{"address", server, "address", "other.example.test"},
		{"port", server, "port", 444},
		{"security", tls, "allowInsecure", true},
		{"file certificate", tls, "certificates", []obj{{"certificateFile": "C:\\unknown.pem"}}},
		{"alternate network", stream, "sockopt", obj{"dialerProxy": "other"}},
	} {
		t.Run(change.name, func(t *testing.T) {
			prev, had := change.m[change.k]
			if had {
				defer func() { change.m[change.k] = prev }()
			} else {
				defer delete(change.m, change.k)
			}
			change.m[change.k] = change.v
			b, err := encodeBackup(State{Profiles: []Profile{proxy}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := openBackup(b); err == nil {
				t.Fatal("accepted a hidden dial target or unsafe TLS option")
			}
		})
	}
}

func TestBackupCannotExportMoreThanImportAllows(t *testing.T) {
	if _, err := encodeBackup(State{Rules: make([]Rule, backupMaxEntries+1)}); err == nil {
		t.Fatal("exported more rules than import accepts")
	}
}

func TestSettingsInventoryIsReadableAndUnbound(t *testing.T) {
	first, err := parseProfile("socks5://u:synthetic-proxy-secret@proxy.example.test:1080#Office%20%E2%80%93%20DE")
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseProfile("https://proxy.example.test:443#Personal%20TLS")
	if err != nil {
		t.Fatal(err)
	}
	s := State{
		Profiles: []Profile{first, second}, SelectedProfileID: second.ID,
		Rules: []Rule{
			{Path: "C:\\Program Files\\Example\\client.exe", ProfileID: first.ID},
			{Path: "D:\\Personal\\helper.exe", ProfileID: second.ID},
		},
		Sites: SiteRules{Enabled: true, AutoBrowser: true, Port: 40567, Categories: []string{"youtube"}, Domains: []string{"example.test"}, IPGroups: []string{"ru"}},
	}
	b, redacted, err := encodeSettingsInventory(s)
	if err != nil || redacted != 0 {
		t.Fatalf("inventory could not preserve ordinary labels: redacted=%d error=%v", redacted, err)
	}
	if !json.Valid(b) || !bytes.Contains(b, []byte("\n  \"servers\"")) {
		t.Fatal("expected indented plain JSON")
	}
	var out settingsInventory
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Format != "xproxy-inventory" || out.Version != 1 || out.GlobalServerID != "server-2" || len(out.Servers) != 2 || len(out.ProgramRules) != 2 ||
		out.Servers[0].ID != "server-1" || out.Servers[0].Name != "Office – DE" || out.Servers[0].Type != "SOCKS5" ||
		out.Servers[0].Address != first.Host || out.Servers[0].Port == nil || *out.Servers[0].Port != 1080 ||
		out.Servers[1].Name != "Personal TLS" || out.Servers[1].Type != "HTTPS" || out.Servers[1].Port == nil || *out.Servers[1].Port != 443 ||
		out.ProgramRules[0].Path != s.Rules[0].Path || out.ProgramRules[0].ServerID != "server-2" || out.ProgramRules[1].ServerID != "server-2" ||
		!out.SiteRules.Enabled || len(out.SiteRules.GeoSite) != 1 || out.SiteRules.GeoSite[0] != "youtube" ||
		len(out.SiteRules.Domains) != 1 || out.SiteRules.Domains[0] != "example.test" ||
		len(out.SiteRules.GeoIP) != 1 || out.SiteRules.GeoIP[0] != "ru" {
		t.Fatalf("wrong inventory projection: %+v", out)
	}
	for _, denied := range []string{first.ID, second.ID, "synthetic-proxy-secret", "40567", "AutoBrowser"} {
		if bytes.Contains(b, []byte(denied)) {
			t.Fatal("inventory contains an internal identifier, secret, or machine-local setting")
		}
	}
	if _, err := openBackup(b); !errors.Is(err, errInvalidBackup) {
		t.Fatal("inventory should not be mistaken for an importable backup")
	}
}

func TestSettingsInventoryHidesSecretsInEditableFields(t *testing.T) {
	const dummyUUID = "11111111-2222-4333-8444-555555555555"
	const user = "synthetic-proxy-login"
	const pass = "SYNTHETIC/password?demo"
	const tlsDummy = "synthetic-public-material"
	const pathToken = "synthetic-url-path"
	const queryToken = "synthetic-url-query"
	const sitePassword = "synthetic-local-password"
	socks, err := parseProfile("socks5://" + url.UserPassword(user, pass).String() + "@proxy.example.test:1080")
	if err != nil {
		t.Fatal(err)
	}
	vless, err := parseProfile("vless://" + dummyUUID + "@proxy.example.test:443?security=reality&sni=front.example.test&pbk=" + tlsDummy)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := newSubscription("Synthetic", "https://panel.example.test/feed/"+pathToken+"?token="+queryToken)
	if err != nil {
		t.Fatal(err)
	}
	vless.SubscriptionID = sub.ID
	inputs := []string{
		"copy " + user, "copy " + url.QueryEscape(pass), "copy " + dummyUUID,
		"copy " + tlsDummy, "copy " + sub.URL, "copy " + pathToken, "copy " + queryToken,
		"copy " + sitePassword, "copy " + vless.ID, "copy " + sub.ID,
		"vless://test-only@other.example.test:443", "demo:copy@other.example.test:1080",
		"Тест password=not-a-real-password", "copy " + url.QueryEscape("ss://independent-test-marker"),
	}
	profiles := []Profile{socks, vless}
	for _, label := range inputs {
		profiles = append(profiles, Profile{Name: label, Host: "proxy.example.test", Port: 1080})
	}
	s := State{
		Profiles: profiles, Subscriptions: []Subscription{sub},
		Rules: []Rule{{Path: "C:\\Test\\" + user + "\\app.exe"}},
		Sites: SiteRules{Password: sitePassword, Domains: []string{queryToken + ".example.test"}},
	}
	b, hidden, err := encodeSettingsInventory(s)
	wantHidden := len(inputs) + 2
	if err != nil || hidden != wantHidden {
		t.Fatalf("inventory did not account for every hidden field: %d / %d (%v)", hidden, wantHidden, err)
	}
	var out settingsInventory
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	for i, entry := range out.Servers[2:] {
		if entry.Name != inventoryHidden {
			t.Fatalf("sensitive label %d was not marked as hidden", i)
		}
	}
	if out.ProgramRules[0].Path != inventoryHidden || out.SiteRules.Domains[0] != inventoryHidden || out.RedactedFields != wantHidden ||
		out.Servers[0].Name != socks.Name || out.Servers[1].Name != vless.Name {
		t.Fatal("ordinary or redacted fields did not survive the projection as expected")
	}
	for _, denied := range []string{user, pass, dummyUUID, tlsDummy, queryToken, pathToken, sitePassword, sub.URL, sub.ID, socks.ID, vless.ID, "Outbound", "dns-query"} {
		if bytes.Contains(b, []byte(denied)) {
			t.Fatal("inventory contains a credential or internal field")
		}
	}
	if s.Profiles[2].Name != inputs[0] || s.Rules[0].Path == inventoryHidden || s.Sites.Password != sitePassword {
		t.Fatal("inventory sanitization changed application settings")
	}
}

// A full transfer retains credentials and site mode, but no machine-local
// HTTP credentials, listening port or Windows package registrations.
func TestFullBackupRoundTrip(t *testing.T) {
	socks, err := parseProfile("socks5://fixture-user:fixture-password@example.test:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	vless, err := parseProfile("vless://00000000-0000-0000-0000-000000000001@vless.example.test:443?security=tls&type=ws&path=%2Ftest")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := newSubscription("Fixture", "https://sub.example.test/feed?token=fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	vless.SubscriptionID = sub.ID
	for _, auto := range []bool{false, true} {
		for _, enabled := range []bool{false, true} {
			state := State{
				Profiles: []Profile{socks, vless}, SelectedProfileID: socks.ID, Subscriptions: []Subscription{sub},
				Rules:           []Rule{{Path: `C:\Fixture\app.exe`, ProfileID: socks.ID}},
				ProgramPackages: map[string]programPackageIdentity{`C:\Fixture\app.exe`: {Family: "fixture-local-only"}},
				Sites:           SiteRules{Enabled: enabled, AutoBrowser: auto, Domains: []string{"fixture.example"}, Password: "FIXTURE_LOCAL_PASSWORD", Port: 34726},
				DNS:             DNSSettings{Enabled: true, DoHURL: "https://dns.example.test/dns-query"},
			}
			b, err := encodeFullBackup(state)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(b, []byte(fullBackupHeader)) || !bytes.Contains(b, []byte("fixture-password")) || !bytes.Contains(b, []byte("fixture-token")) ||
				bytes.Contains(b, []byte("FIXTURE_LOCAL_PASSWORD")) || bytes.Contains(b, []byte("fixture-local-only")) || bytes.Contains(b, []byte("34726")) {
				t.Fatal("transfer omitted credentials or exposed machine-local settings")
			}
			got, err := openBackup(b)
			if err != nil || len(got.Profiles) != 2 || len(got.Rules) != 1 || got.Rules[0] != state.Rules[0] || got.SelectedProfileID != socks.ID ||
				len(got.Subscriptions) != 1 || got.Subscriptions[0].URL != sub.URL || got.Profiles[1].SubscriptionID != sub.ID ||
				got.Sites.Enabled != enabled || got.Sites.AutoBrowser != auto || got.Sites.Password != "" || got.Sites.Port != 0 ||
				len(got.ProgramPackages) != 0 || got.DNS != state.DNS {
				t.Fatalf("full transfer did not round-trip portable settings: %v", err)
			}
		}
	}
}

func TestFullBackupRejectsMachineLocalAndEmptyEnabledSites(t *testing.T) {
	for _, raw := range []string{
		`{"Sites":{"Password":"not portable"}}`,
		`{"Sites":{"Port":12345}}`,
		`{"ProgramPackages":{}}`,
		`{"SiteEnabled":true}`,
		`{"SiteEnabled":true,"Sites":{"Domains":["http://invalid.example/"]}}`,
	} {
		if _, err := openBackup([]byte(fullBackupHeader + raw)); err == nil {
			t.Fatalf("accepted unsafe or invalid portable fields: %s", raw)
		}
	}
	if _, err := openBackup([]byte(backupHeader + `{"SiteEnabled":true,"Sites":{"Domains":["fixture.example"]}}`)); err == nil {
		t.Fatal("legacy portable format accepted fields of the new format")
	}
}
