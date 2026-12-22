//go:build windows

package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestRecoverNormalizedFilterConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app-config.json")
	before := []byte(`{"dns":{"mode":"Direct"},"proxies":[{"socks5ProxyEndpoint":"127.0.0.1:1234","includeChildren":false}]}`)
	normalized := []byte(`{"proxies":[{"socks5ProxyEndpoint":"127.0.0.1:1234","tlsAllowInvalidCertificate":false}],"dns":{"mode":"Direct","proxyId":null,"serverOverride":null}}`)
	if err := os.WriteFile(p+".bak", before, 0600); err != nil {
		t.Fatal(err)
	}
	if !matchesSessionConfig(p, normalized, hash(before)) {
		t.Fatal("filter normalization blocked recovery")
	}
	changed := []byte(strings.ReplaceAll(string(normalized), ":1234", ":9999"))
	if matchesSessionConfig(p, changed, hash(before)) {
		t.Fatal("actual change was treated as default normalization")
	}
}

func TestRecoverLegacyConfigWithoutBackup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app-config.json")
	before := jsonBytes(obj{"dns": obj{"mode": "Direct"}, "proxies": []obj{{"socks5ProxyEndpoint": "127.0.0.1:1234", "includeChildren": false}}})
	normalized := []byte(`{"proxies":[{"socks5ProxyEndpoint":"127.0.0.1:1234","tlsAllowInvalidCertificate":false}],"dns":{"mode":"Direct","proxyId":null,"serverOverride":null}}`)
	if !matchesSessionConfig(p, normalized, hash(before)) {
		t.Fatal("recovery rejected a legacy configuration that only changed formatting")
	}
	if matchesSessionConfig(p, []byte(strings.ReplaceAll(string(normalized), ":1234", ":9999")), hash(before)) {
		t.Fatal("recovery accepted modified routing")
	}
}

func TestEmbeddedXrayProfiles(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	profiles := []string{
		"socks5://user:pass@127.0.0.1:1080",
		vless + "type=tcp&security=reality&sni=example.com&fp=chrome&pbk=" + publicKey + "&sid=0123&flow=xtls-rprx-vision",
		vless + "type=xhttp&security=reality&sni=example.com&fp=chrome&pbk=" + publicKey + "&sid=0123&path=%2Fa",
		vless + "type=xhttp&security=tls&sni=example.com&path=%2Fa",
	}
	for _, link := range profiles {
		p, err := parseProfile(link)
		if err != nil {
			t.Fatal(err)
		}
		run, _, err := startCore(State{Profiles: []Profile{p}}, []string{p.ID})
		if err != nil {
			t.Fatal(err)
		}
		if !socksReady(run.ports[p.ID]) {
			run.stop()
			t.Fatal("embedded core did not answer the SOCKS5 handshake")
		}
		run.stop()
		if _, err := os.Stat(run.dir); !os.IsNotExist(err) {
			t.Fatalf("runtime directory still exists: %v", err)
		}
	}
	cmd := hidden(context.Background(), coreExe(), "version")
	version, err := cmd.Output()
	if err != nil || !strings.Contains(string(version), "26.11.9") {
		t.Fatalf("unexpected embedded core: %s (%v)", version, err)
	}
}

func TestRecoverSessionAttemptsBothIndependentOwners(t *testing.T) {
	browserErr := errors.New("browser baseline changed")
	filterErr := errors.New("filter baseline changed")
	for _, tc := range []struct{ first, second error }{
		{nil, nil}, {browserErr, nil}, {nil, filterErr}, {browserErr, filterErr},
	} {
		calls := 0
		got := recoverSessionParts(func() error {
			calls++
			if calls != 1 {
				t.Error("browser recovery order")
			}
			return tc.first
		},
			func() error {
				calls++
				if calls != 2 {
					t.Error("filter recovery must follow browser recovery")
				}
				return tc.second
			})
		if calls != 2 || (got == nil) != (tc.first == nil && tc.second == nil) ||
			(tc.first != nil && !errors.Is(got, tc.first)) || (tc.second != nil && !errors.Is(got, tc.second)) {
			t.Fatalf("calls=%d, want both errors %v and %v, got %v", calls, tc.first, tc.second, got)
		}
	}
}

func TestRuntimeWorkspaceUnavailableDoesNotFollowEnvironmentOrDisableLocalTransfer(t *testing.T) {
	oldWorkspace, oldLocked, oldBusy, oldActive := guiRuntimeWorkspace, locked, busy, active
	t.Cleanup(func() {
		guiRuntimeWorkspace, locked, busy, active = oldWorkspace, oldLocked, oldBusy, oldActive
	})
	foreign, local := t.TempDir(), t.TempDir()
	t.Setenv("ProgramFiles", foreign)
	t.Setenv("LOCALAPPDATA", local)
	guiRuntimeWorkspace, locked, busy, active = &runtimeWorkspace{}, false, false, nil
	if got := protectedDir(); got == "" || filepath.Join(foreign, "XProxy") == got {
		t.Fatalf("native folder failure fell back to an arbitrary path: %q", got)
	}
	if ready, err := checkRuntimeWorkspace(false); ready || !errors.Is(err, errRuntimeWorkspaceUnsafe) {
		t.Fatalf("unverified GUI root was accepted: ready=%v, error=%v", ready, err)
	}
	if err := requireRuntimeWorkspace(); !errors.Is(err, errRuntimeWorkspaceUnsafe) {
		t.Fatalf("privileged path unexpectedly allowed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(foreign, "XProxy")); !os.IsNotExist(err) {
		t.Fatalf("untrusted inherited folder was modified: %v", err)
	}
	menu := settingsMenuItems()
	for _, want := range []int{idImport, idExport} {
		found := false
		for _, row := range menu {
			if row.id == want {
				found = true
				if row.flags&3 != 0 {
					t.Fatalf("runtime failure disabled local setting action %d", want)
				}
			}
		}
		if !found {
			t.Fatalf("local setting action %d went missing", want)
		}
	}
}

func TestRuntimeWorkspaceUnsafeFixtureIsNotSweptOnGUIStart(t *testing.T) {
	old := guiRuntimeWorkspace
	t.Cleanup(func() { guiRuntimeWorkspace = old })
	parent := t.TempDir()
	root := filepath.Join(parent, "XProxy")
	runtimeDir := filepath.Join(root, "runtime")
	if err := os.MkdirAll(runtimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(runtimeDir, "unrelated-fixture.txt")
	if err := os.WriteFile(marker, []byte("first-owner"), 0600); err != nil {
		t.Fatal(err)
	}
	w := &runtimeWorkspace{base: filepath.Join(parent, appUpdateInstalledDir), root: root}
	guiRuntimeWorkspace = w
	if ready, err := checkRuntimeWorkspace(false); ready || !errors.Is(err, errRuntimeWorkspaceUnsafe) {
		t.Fatalf("test's untrusted parent was accepted: ready=%v error=%v", ready, err)
	}
	if err := requireRuntimeWorkspace(); !errors.Is(err, errRuntimeWorkspaceUnsafe) {
		t.Fatalf("untrusted existing fixture allowed preparation: %v", err)
	}
	cleanupRuntime()
	b, err := os.ReadFile(marker)
	if err != nil || string(b) != "first-owner" {
		t.Fatalf("unknown old runtime contents changed: %q, %v", b, err)
	}
}

func TestRuntimeConfidentialACLRejectsReadForOtherOrdinaryAccounts(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		permit      bool
	}{
		{"system-and-admin-only", "", true},
		{"built-in-users-can-read", "(A;OICI;FR;;;BU)", false},
		{"authenticated-users-abstract-read", "(A;OICI;GR;;;AU)", false},
		{"another-profile-can-read-data", "(A;OICI;0x00000001;;;S-1-5-21-1-2-3-1002)", false},
		{"another-profile-can-list", "(A;OICI;0x00000001;;;S-1-5-21-1-2-3-1003)", false},
		{"another-profile-explicit-deny", "(D;OICI;FR;;;S-1-5-21-1-2-3-1002)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sd uintptr
			ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
				uintptr(unsafe.Pointer(utf(filterUpdatePrivateSD+tc.extra))), 1, uintptr(unsafe.Pointer(&sd)), 0)
			if ok == 0 || sd == 0 {
				t.Fatalf("synthetic DACL could not be parsed: %v", err)
			}
			defer kernel.NewProc("LocalFree").Call(sd)
			_, acl, _ := appUpdateACLParts(sd)
			if got := runtimeConfidentialACL(acl); got != tc.permit {
				t.Fatalf("confidential ACL was classified as %v; want %v", got, tc.permit)
			}
		})
	}
}
