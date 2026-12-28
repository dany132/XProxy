package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func appTestGitHubPortableRelease(trust appUpdateTrust, version string, payload []byte) appGitHubRelease {
	v, _ := parseAppReleaseVersion(version)
	name := appReleaseAssetName(version)
	digest := sha256.Sum256(payload)
	return appGitHubRelease{Tag: "v" + version, Prerelease: v[3] != 1_000_000_000, Assets: []appGitHubAsset{{Name: name,
		Size: int64(len(payload)), State: "uploaded", Digest: "sha256:" + hex.EncodeToString(digest[:]),
		BrowserDownloadURL: appDownloadURL(trust, "v"+version, name)}}}
}

func appTestGitHubPortableJSON(t *testing.T, data any) []byte {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func appTestGitHubPortableHTTP(t *testing.T, files map[string][]byte, requests *[]string) *http.Client {
	t.Helper()
	return &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		*requests = append(*requests, req.URL.String())
		b, ok := files[req.URL.String()]
		if !ok || req.Method != http.MethodGet {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL)
			return nil, errors.New("unknown endpoint")
		}
		if req.Header.Get("Authorization") != "" {
			t.Error("update request exposed credentials")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Header: make(http.Header)}, nil
	})}
}

func TestXProxyGitHubPortableDownloadOnlyOfficialRawEXE(t *testing.T) {
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	body := appUpdateSetupFixturePE(t, 84)
	latest := appTestGitHubPortableRelease(trust, "0.7.37", body)
	list := []appGitHubRelease{
		appTestGitHubPortableRelease(trust, "0.7.33", body),
		appTestGitHubPortableRelease(trust, "0.7.36", body), latest,
		appTestGitHubPortableRelease(trust, "1.0.0-preview.1", body),
		appTestGitHubPortableRelease(trust, "0.7.34", body),
	}
	// Drafts are invisible and malformed tags must not become canonical URLs.
	draft := appTestGitHubPortableRelease(trust, "1.0.0", body)
	draft.Draft = true
	badTag := appTestGitHubPortableRelease(trust, "0.9.9", body)
	badTag.Tag = "0.9.9"
	list = append(list, draft, badTag)
	api := "https://api.github.com/repos/" + trust.repo + "/releases?per_page=30"
	exact := "https://api.github.com/repos/" + trust.repo + "/releases/tags/" + latest.Tag
	asset := latest.Assets[0].BrowserDownloadURL
	var requests []string
	client := appTestGitHubPortableHTTP(t, map[string][]byte{
		api: appTestGitHubPortableJSON(t, list), exact: appTestGitHubPortableJSON(t, latest), asset: body,
	}, &requests)
	ctx := context.Background()
	r, err := checkAppRelease(ctx, client, trust, "0.7.34")
	if err != nil || r == nil || r.Version != "0.7.37" || r.tag != "v0.7.37" || len(r.signature) != 0 || r.setupSize != 0 || r.downloadSize() != int64(len(body)) {
		t.Fatalf("standalone release missing: %v %v", r, err)
	}
	if len(requests) != 1 || requests[0] != api || appUpdateRequiresSetup(r.Version) {
		t.Fatalf("unexpected metadata requests or Setup route: %v", requests)
	}
	verified, err := verifyAppGitHubRelease(ctx, client, trust, r.manifest)
	if err != nil || verified != r.appReleaseManifest || len(requests) != 2 || requests[1] != exact {
		t.Fatalf("digest not re-verified from exact release: %v %v", requests, err)
	}
	var downloaded bytes.Buffer
	var progressed int64
	if err := appUpdateBinaryRequest(ctx, client, appDownloadURL(trust, r.tag, r.Asset), &downloaded, r.Size, time.Second, func(n int64) { progressed = n }); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 || requests[2] != asset || progressed != int64(len(body)) || !bytes.Equal(downloaded.Bytes(), body) {
		t.Fatalf("incorrect download: %v progress=%d", requests, progressed)
	}
	if err := validateAppUpdateImage(bytes.NewReader(downloaded.Bytes()), verified); err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(body)
	altered[len(altered)-1] ^= 0x80
	if err := validateAppUpdateImage(bytes.NewReader(altered), verified); err == nil {
		t.Fatal("altered executable was accepted")
	}
	wrongImage := bytes.Repeat([]byte{7}, len(body))
	otherRelease := appTestGitHubPortableRelease(trust, r.Version, wrongImage)
	wrongManifest, err := appGitHubPortableManifest(trust, otherRelease, r.Version)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAppUpdateImage(bytes.NewReader(wrongImage), wrongManifest); err == nil {
		t.Fatal("digest-correct non-Windows executable was accepted")
	}
}

func TestXProxyGitHubPortableInvalidNewestDoesNotFallBack(t *testing.T) {
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	body := appUpdateSetupFixturePE(t, 84)
	older := appTestGitHubPortableRelease(trust, "0.7.35", body)
	const version = "0.7.36"
	api := "https://api.github.com/repos/" + trust.repo + "/releases?per_page=30"
	for _, tc := range []struct {
		name   string
		mutate func(*appGitHubRelease)
	}{
		{"missing raw", func(r *appGitHubRelease) { r.Assets = nil }},
		{"duplicate raw", func(r *appGitHubRelease) { r.Assets = append(r.Assets, r.Assets[0]) }},
		{"wrong name", func(r *appGitHubRelease) { r.Assets[0].Name = appUpdateSetupAssetName(version) }},
		{"not uploaded", func(r *appGitHubRelease) { r.Assets[0].State = "new" }},
		{"no digest", func(r *appGitHubRelease) { r.Assets[0].Digest = "" }},
		{"wrong algorithm", func(r *appGitHubRelease) { r.Assets[0].Digest = "md5:" + strings.Repeat("a", 32) }},
		{"malformed digest", func(r *appGitHubRelease) { r.Assets[0].Digest = "sha256:" + strings.Repeat("x", 64) }},
		{"wrong case digest", func(r *appGitHubRelease) { r.Assets[0].Digest = "sha256:" + strings.Repeat("A", 64) }},
		{"size 0", func(r *appGitHubRelease) { r.Assets[0].Size = 0 }},
		{"oversized", func(r *appGitHubRelease) { r.Assets[0].Size = appUpdateMaxBinary + 1 }},
		{"foreign origin", func(r *appGitHubRelease) { r.Assets[0].BrowserDownloadURL = "https://github.com.evil.example/a" }},
		{"wrong repo", func(r *appGitHubRelease) {
			r.Assets[0].BrowserDownloadURL = strings.ReplaceAll(r.Assets[0].BrowserDownloadURL, trust.repo, "attacker/XProxy")
		}},
		{"wrong tag path", func(r *appGitHubRelease) {
			r.Assets[0].BrowserDownloadURL = strings.ReplaceAll(r.Assets[0].BrowserDownloadURL, "/v"+version+"/", "/v0.7.37/")
		}},
		{"query", func(r *appGitHubRelease) { r.Assets[0].BrowserDownloadURL += "?foo=bar" }},
		{"http", func(r *appGitHubRelease) {
			r.Assets[0].BrowserDownloadURL = strings.Replace(r.Assets[0].BrowserDownloadURL, "https:", "http:", 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := appTestGitHubPortableRelease(trust, version, body)
			tc.mutate(&r)
			var requests []string
			c := appTestGitHubPortableHTTP(t, map[string][]byte{api: appTestGitHubPortableJSON(t, []appGitHubRelease{r, older})}, &requests)
			got, err := checkAppRelease(context.Background(), c, trust, "0.7.34")
			if err == nil || got != nil || len(requests) != 1 {
				t.Fatalf("invalid newest release accepted or fallback occurred: %v %v", got, err)
			}
		})
	}
}

func TestXProxyGitHubPortableVersionSelection(t *testing.T) {
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	body := appUpdateSetupFixturePE(t, 84)
	api := "https://api.github.com/repos/" + trust.repo + "/releases?per_page=30"
	for _, tc := range []struct {
		name, current, expected string
		versions                []string
		wantErr                 bool
	}{
		{"no downgrade or same", "0.7.34", "", []string{"0.7.33", "0.7.34"}, false},
		{"stable never preview", "0.7.34", "", []string{"0.7.35-preview.1", "1.0.0-preview.2"}, false},
		{"preview promotes", "0.7.34-preview.1", "0.7.34", []string{"0.7.34", "0.7.34-preview.2"}, false},
		{"duplicates", "0.7.34", "", []string{"0.7.35", "0.7.35"}, true},
		{"older duplicate ignored", "0.7.34", "0.7.36", []string{"0.7.35", "0.7.36", "0.7.35"}, false},
		{"legacy requires manual transition", "0.7.33", "", []string{"0.7.34"}, false},
		{"portable before setup gap selects restored channel", "0.7.42", "0.7.44", []string{"0.7.44", "0.7.43", "0.7.45-preview.1"}, false},
		{"deployed setup reader cannot consume portable release", "0.7.43", "", []string{"0.7.44"}, false},
		{"future portable release, previous tag removed", "0.7.44", "0.8.0", []string{"0.8.0"}, false},
		{"no signed-to-unsigned downgrade of 0.7.43", "0.7.42", "", []string{"0.7.43"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entries []appGitHubRelease
			for _, v := range tc.versions {
				entries = append(entries, appTestGitHubPortableRelease(trust, v, body))
			}
			var requests []string
			c := appTestGitHubPortableHTTP(t, map[string][]byte{api: appTestGitHubPortableJSON(t, entries)}, &requests)
			r, err := checkAppRelease(context.Background(), c, trust, tc.current)
			if (err != nil) != tc.wantErr || len(requests) != 1 {
				t.Fatalf("wrong outcome: %v %v requests=%v", r, err, requests)
			}
			if tc.expected == "" {
				if r != nil {
					t.Fatalf("unexpected release: %v", r)
				}
			} else if r == nil || r.Version != tc.expected || r.downloadSize() != int64(len(body)) || appUpdateRequiresSetup(r.Version) {
				t.Fatalf("expected %s, got %v", tc.expected, r)
			}
		})
	}
	for _, version := range []string{"0.7.31", "0.7.32", "0.7.33", "0.7.43-preview.1", "0.7.43"} {
		if appReleaseIsGitHubPortable(version) || !appUpdateRequiresSetup(version) {
			t.Fatalf("historical Setup compatibility lost: %s", version)
		}
	}
}

func TestXProxyGitHubPortableProofRejectsUntrustedManifest(t *testing.T) {
	trust := appUpdateTrust{repo: "dany132/XProxy"}
	body := appUpdateSetupFixturePE(t, 84)
	const version = "0.7.35"
	entry := appTestGitHubPortableRelease(trust, version, body)
	m, err := appGitHubPortableManifest(trust, entry, version)
	if err != nil {
		t.Fatal(err)
	}
	exact := "https://api.github.com/repos/" + trust.repo + "/releases/tags/v" + version
	for _, tc := range []struct {
		name         string
		mutate       func(*appReleaseManifest)
		wantRequests int
	}{
		{"forged sha256", func(x *appReleaseManifest) { x.SHA256 = strings.Repeat("a", 64) }, 1},
		{"forged size", func(x *appReleaseManifest) { x.Size++ }, 1},
		{"foreign repo", func(x *appReleaseManifest) { x.Repo = "attacker/XProxy" }, 0},
		{"invalid version", func(x *appReleaseManifest) { x.Version = "0.7.35/../../evil" }, 0},
		{"wrong platform", func(x *appReleaseManifest) { x.OS = "linux" }, 0},
		{"wrong binary", func(x *appReleaseManifest) { x.Asset = "malware.exe" }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forged := m
			tc.mutate(&forged)
			var requests []string
			c := appTestGitHubPortableHTTP(t, map[string][]byte{exact: appTestGitHubPortableJSON(t, entry)}, &requests)
			got, err := verifyAppGitHubRelease(context.Background(), c, trust, appTestGitHubPortableJSON(t, forged))
			if err == nil || got != (appReleaseManifest{}) || len(requests) != tc.wantRequests {
				t.Fatalf("forgery accepted: %v %v requests=%v", got, err, requests)
			}
		})
	}
	// Correct digest and file identity prove only structural correspondence. A
	// callback rejecting the official lookup cannot be bypassed with cached data.
	id := &appUpdatePortableProofIdentity{Size: int64(len(body)), SHA: sha256.Sum256(body)}
	proof := &appUpdatePortableProof{Manifest: appTestGitHubPortableJSON(t, m)}
	if err := verifyAppUpdatePortableProof(trust, *proof, version, id); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAppRelease(trust, proof.Manifest, nil); err == nil {
		t.Fatal("legacy cryptographic verifier accepted unsigned metadata")
	}
	calls := 0
	_, got, releaseErr, proofErr := checkAppUpdateAndPortableProof(context.Background(), time.Second, time.Second, trust, version, proof, id,
		func(context.Context) (*appRelease, error) {
			return &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.36"}}, nil
		},
		func(context.Context) (*appUpdatePortableProof, error) {
			calls++
			return nil, fmt.Errorf("official current proof unavailable")
		})
	if calls != 1 || got != nil || releaseErr != nil || !errors.Is(proofErr, errAppPortableUpdateProof) {
		t.Fatalf("unverified digest cache bypassed authority: calls=%d %v %v %v", calls, got, releaseErr, proofErr)
	}
}

func TestXProxyGitHubPortableConfiguredWithoutSeparateSigningKey(t *testing.T) {
	oldRepo, oldKey := appUpdateRepo, appUpdatePublicKey
	t.Cleanup(func() { appUpdateRepo, appUpdatePublicKey = oldRepo, oldKey })
	appUpdateRepo, appUpdatePublicKey = "dany132/XProxy", ""
	if got, err := configuredAppUpdate(); err != nil || got.repo != "dany132/XProxy" || len(got.key) != 0 {
		t.Fatalf("portable distribution not configured without signing key: %v", err)
	}
	for _, bad := range []string{"", "attacker/XProxy", "dany132/XProxy/../Other"} {
		appUpdateRepo = bad
		if _, err := configuredAppUpdate(); !errors.Is(err, errAppUpdateUnconfigured) {
			t.Fatalf("incorrectly configured %q: %v", bad, err)
		}
	}
}

func TestXProxyGitHubPortableRateLimitOnlyOfficialAPI(t *testing.T) {
	for _, tc := range []struct {
		name, host, remaining string
		status                int
		wantRateLimit         bool
	}{
		{"exhausted API 403", "api.github.com", "0", 403, true},
		{"API 429", "api.github.com", "", 429, true},
		{"API 403 ordinary", "api.github.com", "17", 403, false},
		{"API 403 no limit header", "api.github.com", "", 403, false},
		{"API 500 not limit", "api.github.com", "0", 500, false},
		{"binary 403", "github.com", "0", 403, false},
		{"binary 429", "github.com", "", 429, false},
		{"CDN 403", "release-assets.githubusercontent.com", "0", 403, false},
		{"CDN 429", "objects.githubusercontent.com", "0", 429, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				h := http.Header{}
				if tc.remaining != "" {
					h.Set("X-RateLimit-Remaining", tc.remaining)
				}
				// These untrusted headers/body may include arbitrary text and URLs.
				h.Set("Retry-After", "do-not-disclose-SECRET")
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader("do-not-disclose-SECRET")), Header: h}, nil
			})}
			resp, err := appUpdateResponse(context.Background(), c, "https://"+tc.host+"/x", 4096)
			if resp != nil || err == nil || calls != 1 || errors.Is(err, errAppUpdateRateLimited) != tc.wantRateLimit {
				t.Fatalf("unexpected result or retried: %v %v %d", resp, err, calls)
			}
			want := fmt.Sprintf("GitHub вернул HTTP %d", tc.status)
			if tc.wantRateLimit {
				want = "GitHub временно ограничил запросы на обновление. Повторите позже"
			}
			if err.Error() != want {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
