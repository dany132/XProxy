package main

import (
	"os"
	"strings"
	"testing"
)

func TestRegisteredChatGPTUpdateConfigOnHost(t *testing.T) {
	expected := os.Getenv("XPROXY_TEST_CHATGPT_EXE")
	if expected == "" {
		t.Skip("real ChatGPT not supplied")
	}
	parts, ok := versionedPackagePath(expected)
	if !ok {
		t.Fatal("unrecognized package path")
	}
	old := strings.Replace(expected, parts.fullName, strings.Replace(parts.fullName, "_"+parts.identity[1]+"_", "_0.0.0.0_", 1), 1)
	profile, err := parseProfile("socks5://example.org:1080#test")
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{profile}, SelectedProfileID: profile.ID, Rules: []Rule{{Path: old, ProfileID: profile.ID}}}
	resolved := resolveProgramRules(s.Rules, windowsProgramRuleResolver())
	next, err := resolved.effectiveState(s)
	if err != nil {
		t.Fatalf("actual Windows registration: %v; found candidates=%v", err, registeredRulePackages(strings.Replace(parts.fullName, "_"+parts.identity[1]+"_", "_0.0.0.0_", 1)))
	}
	_, filter, err := configs(next, map[string]int{profile.ID: 10801}, ownExe)
	if err != nil {
		t.Fatal(err)
	}
	got := filter["proxies"].([]obj)[0]["appNames"].([]string)
	if len(got) != 1 || !strings.EqualFold(got[0], expected) || s.Rules[0].Path != old {
		t.Fatalf("wrong routing or mutated saved state: %v", got)
	}
	t.Log("registered current ChatGPT EXE is in generated filter rule; saved path unchanged")
}
