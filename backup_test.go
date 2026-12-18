package main

import (
	"strings"
	"testing"
)

func TestEncryptedBackup(t *testing.T) {
	p, err := parseProfile("socks5://example-user:example-secret@example.org:1080#Office")
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{p}, Rules: []Rule{{Path: `%LOCALAPPDATA%\Example\app.exe`, ProfileID: p.ID}}}
	b, err := sealBackup(s, "correct backup password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "example-secret") {
		t.Fatal("credentials in plaintext")
	}
	result, err := openBackup(b, "correct backup password")
	if err != nil || len(result.Rules) != 1 || result.Rules[0] != s.Rules[0] || result.Profiles[0].ID != p.ID {
		t.Fatal("backup round trip failed", err)
	}
	if _, err := openBackup(b, "wrong password"); err == nil {
		t.Fatal("accepted wrong password")
	}
	b[len(b)-1] ^= 1
	if _, err := openBackup(b, "correct backup password"); err == nil {
		t.Fatal("accepted corrupt backup")
	}
}
