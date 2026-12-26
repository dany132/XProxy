package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCoreConfigVLESS(t *testing.T) {
	p, err := parseProfile("vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls&type=xhttp&encryption=none")
	if err != nil {
		t.Fatal(err)
	}
	input := jsonBytes(obj{"outbounds": []obj{outboundFor(p, "first"), outboundFor(p, "dns"), {"protocol": "blackhole"}}})
	original := bytes.Clone(input)
	old, err := coreConfigBytes(input, "26.11.9")
	if err != nil || !bytes.Equal(old, original) {
		t.Fatal("old config changed")
	}
	for _, version := range []string{"26.12.22", "27.1.1"} {
		b, err := coreConfigBytes(input, version)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct{ Outbounds []obj }
		if err = json.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		for i, tag := range []string{"first", "dns"} {
			o := cfg.Outbounds[i]
			s := o["settings"].(obj)
			if s["vnext"] != nil || s["address"] != "example.org" || s["port"] != float64(443) || s["id"] != "11111111-2222-4333-8444-555555555555" || s["encryption"] != "none" || o["tag"] != tag || o["streamSettings"].(obj)["network"] != "xhttp" {
				t.Fatal("wrong flat profile")
			}
		}
		if cfg.Outbounds[2]["protocol"] != "blackhole" || !bytes.Equal(input, original) {
			t.Fatal("unrelated data changed")
		}
		again, err := coreConfigBytes(b, version)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("not idempotent")
		}
	}
}
func TestCoreConfigRejectAmbiguous(t *testing.T) {
	for _, servers := range []any{[]obj{}, []obj{{}, {}}, []obj{{"users": []obj{{}, {}}}}} {
		raw := jsonBytes(obj{"outbounds": []obj{{"protocol": "vless", "settings": obj{"vnext": servers}}}})
		if _, err := coreConfigBytes(raw, "26.12.22"); err == nil {
			t.Fatal("ambiguous VLESS")
		}
	}
}
