package main

import "testing"

func TestManualSOCKS5(t *testing.T) {
	p, e := manualSOCKS5("Тест", "[2001:db8::1]", "1080", true, "u@a", "p:#%")
	if e != nil {
		t.Fatal(e)
	}
	if p.Host != "2001:db8::1" || p.Port != 1080 || p.Name != "Тест" || p.Kind != "SOCKS5" {
		t.Fatal("wrong endpoint")
	}
	s := p.Outbound["settings"].(obj)["servers"].([]obj)[0]
	credentials := s["users"].([]obj)[0]
	if credentials["user"] != "u@a" || credentials["pass"] != "p:#%" {
		t.Fatal("credentials did not round-trip")
	}
	p, e = manualSOCKS5("", " 192.0.2.1 ", "1", false, "ignored", "ignored")
	if e != nil {
		t.Fatal(e)
	}
	if p.Host != "192.0.2.1" || p.Port != 1 || p.Name != "192.0.2.1:1" {
		t.Fatalf("wrong IPv4 endpoint or derived name: %+v", p)
	}
	if _, ok := p.Outbound["settings"].(obj)["servers"].([]obj)[0]["users"]; ok {
		t.Fatal("unexpected auth")
	}
	for _, bad := range [][2]string{
		{"", "1080"}, {"proxy.example.test", "1080"}, {"[proxy.test]", "1080"},
		{"127.0.0.999", "1080"}, {"[127.0.0.1]", "1080"}, {"127.0.0.1:1080", "1080"},
		{"2001:db8:::1", "1080"}, {"[2001:db8::1]:1080", "1080"},
		{"socks5://127.0.0.1", "1080"}, {"127.0.0.1", "0"}, {"127.0.0.1", "65536"}, {"127.0.0.1", "+1"},
	} {
		if _, e := manualSOCKS5("", bad[0], bad[1], false, "", ""); e == nil {
			t.Errorf("accepted invalid endpoint: %v", bad)
		}
	}
	if _, e := manualSOCKS5("", "127.0.0.1", "1080", true, "user", ""); e == nil {
		t.Fatal("accepted empty password")
	}
}

func TestManualSOCKS5AcceptsBareIPv6AndPreservesDomainURLImport(t *testing.T) {
	p, err := manualSOCKS5("", "2001:db8::1", "65535", false, "", "")
	if err != nil || p.Host != "2001:db8::1" || p.Name != "[2001:db8::1]:65535" {
		t.Fatalf("bare IPv6: %+v, %v", p, err)
	}
	p, err = parseProfile("socks5://proxy.example.test:1080#Imported")
	if err != nil || p.Host != "proxy.example.test" || p.Kind != "SOCKS5" || p.Name != "Imported" {
		t.Fatalf("domain import: %+v, %v", p, err)
	}
	server := p.Outbound["settings"].(obj)["servers"].([]obj)[0]
	if server["address"] != "proxy.example.test" {
		t.Fatalf("domain was not preserved in the saved outbound: %+v", server)
	}
}

func TestEditSavedSOCKS5KeepsIDAndLegacyDomain(t *testing.T) {
	old, err := parseProfile("socks5://u:p%3A%23@proxy.example.test:1080#Old")
	if err != nil {
		t.Fatal(err)
	}
	c, err := socksFormValues(old)
	if err != nil || c == nil || c.User != "u" || c.Pass != "p:#" {
		t.Fatal("credentials unavailable")
	}
	replacement, err := manualSOCKS5WithLegacyHost("New", old.Host, "8080", false, "", "", old.Host)
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{old}, SelectedProfileID: old.ID, Rules: []Rule{{Path: "test.exe", ProfileID: old.ID}}}
	if err := updateSavedSOCKS5(&s, old, replacement); err != nil {
		t.Fatal(err)
	}
	got := s.Profiles[0]
	if got.ID != old.ID || got.Host != old.Host || got.Port != 8080 || got.Name != "New" || s.SelectedProfileID != old.ID || s.Rules[0].ProfileID != old.ID {
		t.Fatal("edit changed linkage or endpoint unexpectedly")
	}
	if c, err := socksFormValues(got); err != nil || c != nil {
		t.Fatal("disabled authorization was retained")
	}
	if _, err := manualSOCKS5WithLegacyHost("", "other.example.test", "1080", false, "", "", old.Host); err == nil {
		t.Fatal("edit accepted a new domain")
	}
	old.SubscriptionID = "subscription"
	if _, err := socksFormValues(old); err == nil {
		t.Fatal("subscription profile became manually editable")
	}
}
