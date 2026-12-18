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
	p, e = manualSOCKS5("", "proxy.example.test", "1", false, "ignored", "ignored")
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := p.Outbound["settings"].(obj)["servers"].([]obj)[0]["users"]; ok {
		t.Fatal("unexpected auth")
	}
	for _, bad := range [][2]string{{"127.0.0.999", "80"}, {"[proxy.test]", "80"}, {"a..b", "80"}, {"https://a", "80"}, {"a", "0"}, {"a", "65536"}, {"a", "+1"}} {
		if _, e := manualSOCKS5("", bad[0], bad[1], false, "", ""); e == nil {
			t.Errorf("accepted invalid endpoint: %v", bad)
		}
	}
	if _, e := manualSOCKS5("", "127.0.0.1", "1080", true, "user", ""); e == nil {
		t.Fatal("accepted empty password")
	}
}
