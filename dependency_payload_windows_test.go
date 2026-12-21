//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	if b, e := verifiedDependencyPayload(ctx, d, nil, exe, download); e != nil || string(b) != string(expected) || calls != 2 {
		t.Fatalf("oversized manual should fall back: %q, %v, %d", b, e, calls)
	}
	if _, e := verifiedDependencyPayload(ctx, d, nil, "", func(context.Context, pinnedDependency) ([]byte, error) { return nil, fmt.Errorf("offline") }); e == nil || !strings.Contains(e.Error(), d.origin) {
		t.Fatalf("missing manual instructions: %v", e)
	}
}

func TestInvalidAdjacentDependencyFallsBackWithoutChangingIt(t *testing.T) {
	expected := []byte("public-release-test")
	d := pinnedDependency{"test", "fixture.zip", "https://github.com/example/example", hash(expected), 128}
	for _, tc := range []struct {
		name      string
		data      string
		directory bool
		locked    bool
	}{
		{name: "wrong_digest", data: "wrong local file"},
		{name: "empty_or_stub"},
		{name: "not_regular", directory: true},
		{name: "not_readable", data: string(expected), locked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "Рабочий стол")
			dir := filepath.Join(parent, "dependencies")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			local := filepath.Join(dir, d.file)
			if tc.directory {
				if err := os.Mkdir(local, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(local, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			var held syscall.Handle
			if tc.locked {
				// Deny read sharing only on this synthetic fixture. No ACL
				// changes and no access to the user's real desktop.
				h, err := syscall.CreateFile(utf(local), syscall.GENERIC_READ, 0, nil,
					syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
				if err != nil {
					t.Fatal(err)
				}
				held = h
				defer func() {
					if held != 0 {
						syscall.CloseHandle(held)
					}
				}()
			}
			calls := 0
			b, err := verifiedDependencyPayload(context.Background(), d, nil, filepath.Join(parent, "XProxy.exe"),
				func(_ context.Context, requested pinnedDependency) ([]byte, error) {
					calls++
					if requested != d {
						t.Fatal("attempted to change pinned source, fingerprint or size")
					}
					return expected, nil
				})
			if err != nil || string(b) != string(expected) || calls != 1 {
				t.Fatalf("fallback: got %q, %v and %d downloads", b, err, calls)
			}
			if held != 0 {
				syscall.CloseHandle(held)
				held = 0
			}
			if tc.directory {
				if info, err := os.Stat(local); err != nil || !info.IsDir() {
					t.Fatalf("local directory was removed or replaced: %v", err)
				}
			} else if left, err := os.ReadFile(local); err != nil || string(left) != tc.data {
				t.Fatalf("manual ZIP was removed or altered: %v", err)
			}
		})
	}
}

func TestAdjacentAndOfficialDependencyErrorsAreBothShown(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "XProxy.exe")
	expected := []byte("expected bytes")
	d := pinnedDependency{"fixture", "fixture.zip", "https://github.com/example/example", hash(expected), 32}
	dir := filepath.Join(filepath.Dir(exe), "dependencies")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, d.file), []byte("bad local ZIP"), 0600); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("fixture connection refused")
	for _, tc := range []struct {
		body []byte
		err  error
		want string
	}{
		{err: offline, want: "fixture connection refused"},
		{body: []byte("bad online ZIP"), want: "SHA-256"},
		{body: []byte(strings.Repeat("x", 33)), want: "SHA-256"},
	} {
		calls := 0
		b, err := verifiedDependencyPayload(context.Background(), d, nil, exe,
			func(context.Context, pinnedDependency) ([]byte, error) { calls++; return tc.body, tc.err })
		if b != nil || err == nil || !strings.Contains(err.Error(), "Соседний ZIP") ||
			!strings.Contains(err.Error(), "с GitHub") || !strings.Contains(err.Error(), tc.want) ||
			strings.Contains(err.Error(), filepath.Dir(exe)) || calls != 1 {
			t.Fatalf("did not preserve both errors and discard invalid bytes: %v (calls %d)", err, calls)
		}
		if tc.err != nil && !errors.Is(err, tc.err) {
			t.Fatalf("did not preserve online error identity: %v", err)
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if b, err := verifiedDependencyPayload(canceled, d, nil, exe,
		func(context.Context, pinnedDependency) ([]byte, error) {
			t.Fatal("started download after cancellation")
			return nil, nil
		}); b != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dependency fallback: %q, %v", b, err)
	}
}

func TestAdjacentDependencyOfflineAttributes(t *testing.T) {
	for attr, unavailable := range map[uint32]bool{
		0: false, 0x20: false, 0x00040000: false, // archive or extended attributes alone
		0x00001000: true, 0x00400000: true, 0x00400400: true,
	} {
		if got := manualDependencyOfflineAttributes(attr); got != unavailable {
			t.Fatalf("attributes %#x: got unavailable=%v want %v", attr, got, unavailable)
		}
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
