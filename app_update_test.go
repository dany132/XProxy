package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func appUpdateTestSigned(t *testing.T, data []byte) (appUpdateTrust, ed25519.PrivateKey, appReleaseManifest, []byte, []byte) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := appUpdateTrust{"example/XProxy", p}
	sum := sha256.Sum256(data)
	m := appReleaseManifest{tr.repo, "0.7.2-preview.20", "windows", "amd64", appReleaseAssetName("0.7.2-preview.20"), hex.EncodeToString(sum[:]), int64(len(data))}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return tr, k, m, raw, []byte(hex.EncodeToString(ed25519.Sign(k, raw)) + "\n")
}

func TestXProxyReleaseSignatureBindsVersionRepoPlatformAndAsset(t *testing.T) {
	tr, k, m, raw, sig := appUpdateTestSigned(t, bytes.Repeat([]byte{7}, 2048))
	if n, err := verifyAppRelease(tr, raw, sig); err != nil || n != m {
		t.Fatalf("valid release rejected: %v", err)
	}
	tamper := append([]byte{}, raw...)
	tamper[15] ^= 1
	for _, c := range []struct{ raw, sig []byte }{{tamper, sig}, {raw, []byte(strings.Repeat("a", 128))}, {append(raw, '\n'), sig}} {
		if _, err := verifyAppRelease(tr, c.raw, c.sig); err == nil {
			t.Fatal("altered signature or bytes accepted")
		}
	}
	for i, mutate := range []func(*appReleaseManifest){
		func(x *appReleaseManifest) { x.Repo = "outsider/XProxy" },
		func(x *appReleaseManifest) { x.OS = "linux" },
		func(x *appReleaseManifest) { x.Arch = "arm64" },
		func(x *appReleaseManifest) { x.Asset = "../XProxy.exe" },
		func(x *appReleaseManifest) { x.Version = "01.0.0" },
		func(x *appReleaseManifest) { x.Size = appUpdateMaxBinary + 1 },
		func(x *appReleaseManifest) { x.SHA256 = "0" },
	} {
		n := m
		mutate(&n)
		raw, _ := json.Marshal(n)
		if _, err := verifyAppRelease(tr, raw, []byte(hex.EncodeToString(ed25519.Sign(k, raw)))); err == nil {
			t.Errorf("signed invalid manifest %d accepted", i)
		}
	}
}

type appUpdateTestTransport func(*http.Request) (*http.Response, error)

func (f appUpdateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestXProxyReleaseFromSyntheticGitHubAndHashCheck(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	tr, _, m, raw, sig := appUpdateTestSigned(t, data)
	files := map[string][]byte{
		"https://api.github.com/repos/example/XProxy/releases?per_page=30": []byte(fmt.Sprintf("[{\"tag_name\":\"v%s\",\"prerelease\":true,\"assets\":[{\"name\":\"%s\"},{\"name\":\"%s\"},{\"name\":\"%s\"}]}]", m.Version, appUpdateManifestAsset, appUpdateSignatureAsset, m.Asset)),
		appDownloadURL(tr, "v"+m.Version, appUpdateManifestAsset):          raw,
		appDownloadURL(tr, "v"+m.Version, appUpdateSignatureAsset):         sig,
		appDownloadURL(tr, "v"+m.Version, m.Asset):                         data,
	}
	c := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		out, ok := files[req.URL.String()]
		if !ok {
			t.Errorf("wrong endpoint: %s", req.URL)
			return nil, fmt.Errorf("unknown endpoint")
		}
		if req.Header.Get("Authorization") != "" {
			t.Error("update request used credentials")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(out)), ContentLength: int64(len(out)), Header: make(http.Header)}, nil
	})}
	ctx := context.Background()
	for _, version := range []string{"0.7.2", "0.7.2-preview.20", "0.7.2-preview.21"} {
		if r, err := checkAppRelease(ctx, c, tr, version); err != nil || r != nil {
			t.Fatalf("unexpected downgrade or prerelease on stable (%s): %v %v", version, r, err)
		}
	}
	r, err := checkAppRelease(ctx, c, tr, "0.7.2-preview.13")
	if err != nil || r == nil || r.appReleaseManifest != m {
		t.Fatalf("valid update missing: %v", err)
	}
	dst, err := os.Create(filepath.Join(t.TempDir(), "stage.exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := appUpdateRequest(ctx, c, appDownloadURL(tr, r.tag, r.Asset), dst, r.Size); err != nil {
		t.Fatal(err)
	}
	if err := validateAppUpdateFile(dst, r.appReleaseManifest); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.WriteAt([]byte{byte(data[0] ^ 0xff)}, 0); err != nil {
		t.Fatal(err)
	}
	if err := validateAppUpdateFile(dst, r.appReleaseManifest); err == nil {
		t.Fatal("altered binary accepted")
	}
}

func TestXProxyReleaseVersionAndOriginRules(t *testing.T) {
	for _, pair := range [][2]string{{"0.7.2-preview.13", "0.7.2-preview.12"}, {"0.7.2", "0.7.2-preview.12"}, {"1.0.0-preview.1", "0.99.99"}} {
		if !appIsNewer(pair[0], pair[1]) || appIsNewer(pair[1], pair[0]) {
			t.Errorf("bad version ordering for %v", pair)
		}
	}
	for _, s := range []string{"http://github.com/x", "https://github.com.hacker.test/x", "https://github.com:443/x", "https://user@github.com/x", "https://raw.githubusercontent.com/x"} {
		u, err := url.Parse(s)
		if err != nil || validAppUpdateOrigin(u) {
			t.Errorf("untrusted origin accepted: %s", s)
		}
	}
	cl := appUpdateClient()
	for _, s := range []string{"https://bad.test/download", "https://github.com/other", "http://release-assets.githubusercontent.com/a"} {
		r, _ := http.NewRequest("GET", s, nil)
		good, _ := http.NewRequest("GET", "https://github.com/owner/repo/releases/download/v1/a", nil)
		if cl.CheckRedirect(r, []*http.Request{good}) == nil {
			t.Errorf("untrusted redirect accepted: %s", s)
		}
	}
}

// A published release with an invalid manifest is not permission to install
// an intermediate one. The installed version remains untouched on that error.
func TestXProxyNonAdjacentReleaseSelection(t *testing.T) {
	const current = "0.7.2-preview.14"
	const newest = "0.7.2-preview.17"
	tr, priv, m, _, _ := appUpdateTestSigned(t, bytes.Repeat([]byte{7}, 2048))
	m.Version, m.Asset = newest, appReleaseAssetName(newest)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := []byte(hex.EncodeToString(ed25519.Sign(priv, raw)))
	entry := func(version string, draft, complete bool) appGitHubRelease {
		r := appGitHubRelease{Tag: "v" + version, Draft: draft, Prerelease: true}
		names := []string{appUpdateManifestAsset, appUpdateSignatureAsset}
		if complete {
			names = append(names, appReleaseAssetName(version))
		}
		for _, name := range names {
			r.Assets = append(r.Assets, struct {
				Name string `json:"name"`
			}{name})
		}
		return r
	}
	list := []appGitHubRelease{
		entry("0.7.2-preview.15", false, true),
		entry(newest, false, true),
		entry("0.7.2-preview.18", false, false),
		entry("0.7.2-preview.16", false, true),
		entry("0.7.2-preview.19", true, true),
	}
	listRaw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, fail := range []string{"", "signature", "network"} {
		t.Run("case="+fail, func(t *testing.T) {
			var got []string
			api := "https://api.github.com/repos/" + tr.repo + "/releases?per_page=30"
			manifestURL := appDownloadURL(tr, "v"+newest, appUpdateManifestAsset)
			signatureURL := appDownloadURL(tr, "v"+newest, appUpdateSignatureAsset)
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				endpoint := req.URL.String()
				got = append(got, endpoint)
				var data []byte
				switch endpoint {
				case api:
					data = listRaw
				case manifestURL:
					if fail == "network" {
						return nil, fmt.Errorf("offline")
					}
					data = raw
				case signatureURL:
					data = sig
					if fail == "signature" {
						data = []byte(strings.Repeat("0", 128))
					}
				default:
					t.Errorf("unexpected request: %s", endpoint)
					return nil, fmt.Errorf("unexpected request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: make(http.Header)}, nil
			})}
			result, err := checkAppRelease(context.Background(), client, tr, current)
			if fail == "" {
				if err != nil || result == nil || result.Version != newest || result.tag != "v"+newest {
					t.Fatalf("direct upgrade missing or an intermediate release selected: %v", err)
				}
			} else if err == nil || result != nil {
				t.Fatal("broken newest release must fail closed instead of returning an intermediate release")
			}
			want := []string{api, manifestURL, signatureURL}
			if fail == "network" {
				want = want[:2]
			}
			if !slices.Equal(got, want) {
				t.Fatalf("requests %v, want %v", got, want)
			}
		})
	}
}

func TestXProxyStableReleaseChannelSelection(t *testing.T) {
	entry := func(version string, draft, prerelease, complete bool) appGitHubRelease {
		r := appGitHubRelease{Tag: "v" + version, Draft: draft, Prerelease: prerelease}
		names := []string{appUpdateManifestAsset, appUpdateSignatureAsset}
		if complete {
			names = append(names, appReleaseAssetName(version))
		}
		for _, name := range names {
			r.Assets = append(r.Assets, struct {
				Name string `json:"name"`
			}{name})
		}
		return r
	}
	for _, tc := range []struct {
		name, current, newest string
		extra                 []appGitHubRelease
	}{
		{"preview16-to-stable", "0.7.2-preview.16", "0.7.3", []appGitHubRelease{
			entry("0.7.2-preview.17", false, true, true),
			entry("0.7.3-preview.9", false, true, true),
			entry("0.7.4", false, false, false),
			entry("0.7.5", true, false, true),
			entry("0.7.6", false, true, true),
		}},
		{"stable-waits-for-next-stable", "0.7.3", "", []appGitHubRelease{
			entry("0.7.3", false, false, true),
			entry("0.7.4-preview.1", false, true, true),
			entry("0.7.5-preview.1", false, false, true),
		}},
		{"stable-to-next-stable", "0.7.3", "0.7.4", []appGitHubRelease{
			entry("0.7.2-preview.17", false, true, true),
			entry("0.7.5-preview.1", false, true, true),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, priv, m, _, _ := appUpdateTestSigned(t, bytes.Repeat([]byte{7}, 2048))
			defer clear(priv)
			m.Version, m.Asset = tc.newest, appReleaseAssetName(tc.newest)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			sig := []byte(hex.EncodeToString(ed25519.Sign(priv, raw)))
			entries := tc.extra
			var manifestURL, signatureURL string
			if tc.newest != "" {
				entries = append(entries, entry(tc.newest, false, false, true))
				manifestURL = appDownloadURL(tr, "v"+tc.newest, appUpdateManifestAsset)
				signatureURL = appDownloadURL(tr, "v"+tc.newest, appUpdateSignatureAsset)
			}
			listRaw, err := json.Marshal(entries)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			api := "https://api.github.com/repos/" + tr.repo + "/releases?per_page=30"
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				endpoint := req.URL.String()
				got = append(got, endpoint)
				var data []byte
				switch endpoint {
				case api:
					data = listRaw
				case manifestURL:
					data = raw
				case signatureURL:
					data = sig
				default:
					return nil, fmt.Errorf("unexpected request: %s", endpoint)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: make(http.Header)}, nil
			})}
			r, err := checkAppRelease(context.Background(), client, tr, tc.current)
			want := []string{api}
			if tc.newest == "" {
				if r != nil || err != nil {
					t.Fatalf("stable channel offered a preview: %v %v", r, err)
				}
			} else {
				if err != nil || r == nil || r.Version != tc.newest || r.tag != "v"+tc.newest {
					t.Fatalf("stable destination %s not selected directly: %v %v", tc.newest, r, err)
				}
				want = append(want, manifestURL, signatureURL)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("requests %v, want %v", got, want)
			}
		})
	}
}
