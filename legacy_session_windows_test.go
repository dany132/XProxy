//go:build windows

package main

import (
	"path/filepath"
	"testing"
)

func TestLegacySessionMatches(t *testing.T) {
	root := "C:\\Program Files\\XProxy"
	dir := filepath.Join(root, managedFilterDirName)
	s := service{State: "Stopped", DisplayName: "XProxy Network Filter", PathName: "\"" + filepath.Join(dir, "ProxiFyre.exe") + "\""}
	cfg := []byte("{\"proxies\":[]}")
	j := journal{ConfigPath: filepath.Join(dir, filterConfigFile), NewHash: hash(cfg), NormalizedHash: hash(comparableFilterConfig(cfg))}
	raw := jsonBytes(j)
	if !legacySessionMatches(root, s, raw, cfg) {
		t.Fatal("valid session rejected")
	}
	if legacySessionMatches(root, s, raw, append(cfg, ' ')) || legacySessionMatches(root, s, []byte("{}"), cfg) {
		t.Fatal("changed input")
	}
	for _, edit := range []func(*journal){func(x *journal) { x.OldExists = true }, func(x *journal) { x.Old = []byte("payload") }, func(x *journal) { x.ConfigPath += ".other" }, func(x *journal) { x.NormalizedHash = "" }} {
		x := j
		edit(&x)
		if legacySessionMatches(root, s, jsonBytes(x), cfg) {
			t.Fatal("unsafe journal")
		}
	}
	other := s
	other.PathName += ".other"
	s.State = "Running"
	if legacySessionMatches(root, s, raw, cfg) || legacySessionMatches(root, other, raw, cfg) {
		t.Fatal("unsafe service")
	}
}
