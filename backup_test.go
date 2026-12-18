package main

import (
	"bytes"
	"errors"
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
