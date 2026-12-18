//go:build windows

package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifiedDependencyPayload(t *testing.T) {
	ctx := context.Background()
	expected := []byte("public-release-test")
	d := pinnedDependency{"test", "fixture.zip", "https://github.com/example/example", hash(expected), 128}
	calls := 0
	download := func(_ context.Context, _ pinnedDependency) ([]byte, error) { calls++; return expected, nil }
	exe := filepath.Join(t.TempDir(), "xp.exe")
	if b, e := verifiedDependencyPayload(ctx, d, expected, exe, download); e != nil || string(b) != string(expected) || calls != 0 {
		t.Fatalf("embedded: %q, %v, %d", b, e, calls)
	}
	if _, e := verifiedDependencyPayload(ctx, d, []byte("altered"), exe, download); e == nil || calls != 0 {
		t.Fatalf("bad embedded: %v", e)
	}
	if b, e := verifiedDependencyPayload(ctx, d, nil, exe, download); e != nil || string(b) != string(expected) || calls != 1 {
		t.Fatalf("download: %q, %v, %d", b, e, calls)
	}
	dir := filepath.Join(filepath.Dir(exe), "dependencies")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(dir, d.file)
	if e := os.WriteFile(f, expected, 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := verifiedDependencyPayload(ctx, d, nil, exe, download); e != nil || string(b) != string(expected) || calls != 1 {
		t.Fatalf("manual: %q, %v, %d", b, e, calls)
	}
	if e := os.WriteFile(f, []byte(strings.Repeat("x", 130)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := verifiedDependencyPayload(ctx, d, nil, exe, download); e == nil || calls != 1 {
		t.Fatalf("bad manual: %v", e)
	}
	if _, e := verifiedDependencyPayload(ctx, d, nil, "", func(context.Context, pinnedDependency) ([]byte, error) { return nil, fmt.Errorf("offline") }); e == nil || !strings.Contains(e.Error(), d.origin) {
		t.Fatalf("missing manual instructions: %v", e)
	}
}

func TestPinnedDependencyRedirectsStayOnGitHub(t *testing.T) {
	for s, want := range map[string]bool{
		"https://github.com/a/b":                         true,
		"https://release-assets.githubusercontent.com/a": true,
		"https://objects.githubusercontent.com/a":        true,
		"http://github.com/a":                            false,
		"https://github.com.attacker.test/a":             false,
		"https://user@github.com/a":                      false,
		"https://github.com:443/a":                       false,
		"https://github.com/a#x":                         false,
	} {
		u, e := url.Parse(s)
		if e != nil || allowedDependencyURL(u) != want {
			t.Errorf("%s: got %v, want %v", s, allowedDependencyURL(u), want)
		}
	}
}
