package main

import (
	"reflect"
	"testing"
)

func TestDNSRoutingIsolation(t *testing.T) {
	profile, err := parseProfile("socks5://127.0.0.1:1085")
	if err != nil {
		t.Fatal(err)
	}
	path := "C:\\Apps\\Discord.exe"
	s := State{
		Profiles:          []Profile{profile},
		Rules:             []Rule{{Path: path, ProfileID: profile.ID}},
		SelectedProfileID: profile.ID,
		DNS:               DNSSettings{Enabled: true, DoHURL: "https://dns.google/dns-query"},
	}
	ports := map[string]int{profile.ID: 1086}
	activity := map[string]activityRoute{activityKey(path): {port: 1087, tag: "xproxy-app-1"}}
	x, filter, err := configsWithActivity(s, ports, activity, "")
	if err != nil {
		t.Fatal(err)
	}
	if filter["dns"].(obj)["mode"] != "Direct" || filter["bypassLan"] != true {
		t.Fatal("enabled DNS changed the system filter policy")
	}
	s.DNS = DNSSettings{}
	normal, direct, err := configsWithActivity(s, ports, activity, "")
	if err != nil || x["dns"] != nil || !reflect.DeepEqual(normal, x) || !reflect.DeepEqual(direct, filter) {
		t.Fatalf("legacy DNS changed config: %v", err)
	}
}

func TestDNSSettingsValidation(t *testing.T) {
	for _, raw := range []string{"http://dns.google/dns-query", "https+local://dns.google/dns-query", "https://user@dns.google/dns-query", "https://dns.google:65536/dns-query"} {
		if (DNSSettings{DoHURL: raw}).validate() == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"", "https://dns.google/dns-query", "https://[2606:4700:4700::1111]/dns-query"} {
		if err := (DNSSettings{DoHURL: raw}).validate(); err != nil {
			t.Errorf("rejected %q: %v", raw, err)
		}
	}
}
