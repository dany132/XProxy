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
