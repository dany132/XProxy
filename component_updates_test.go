package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type updatesFixture func(*http.Request) (*http.Response, error)

func (f updatesFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func releaseFixture(t *testing.T, repo, tag, name string, body []byte) componentRelease {
	t.Helper()
	digest := sha256.Sum256(body)
	return componentRelease{Tag: tag, Page: "https://github.com/" + repo + "/releases/tag/" + tag, Assets: []componentAsset{
		{Name: name, State: "uploaded", URL: "https://github.com/" + repo + "/releases/download/" + tag + "/" + name, Digest: fmt.Sprintf("sha256:%x", digest), Size: int64(len(body))},
	}}
}
func releaseFixtureClient(t *testing.T, repo string, r componentRelease) *http.Client {
	t.Helper()
	return &http.Client{Transport: updatesFixture(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.github.com/repos/"+repo+"/releases/latest" || req.Header.Get("Authorization") != "" || req.Header.Get("Accept") != "application/vnd.github+json" {
			t.Fatalf("unexpected metadata request: %s", req.URL)
		}
		b, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})}
}

func TestComponentUpdateStableAndOfficial(t *testing.T) {
	ctx := context.Background()
	stable := releaseFixture(t, xrayRepo, "v26.12.2", xrayWindowsAsset, []byte("fixture"))
	update := getComponentUpdate(ctx, releaseFixtureClient(t, xrayRepo, stable), xrayRepo, embeddedXrayVersion)
	if !update.installable() || update.Latest != "26.12.2" {
		t.Fatalf("expected installable release, got %+v", update)
	}
	for _, c := range []string{"26.12.2", "26.12.10", "invalid unknown", ""} {
		update = getComponentUpdate(ctx, releaseFixtureClient(t, xrayRepo, stable), xrayRepo, c)
		if update.Found {
			t.Errorf("%q must not be updated to 26.12.2", c)
		}
	}
	for _, mod := range []func(*componentRelease){
		func(r *componentRelease) { r.Prerelease = true },
		func(r *componentRelease) { r.Draft = true },
		func(r *componentRelease) { r.Tag = "v26.12.2-rc.1" },
		func(r *componentRelease) {
			r.Page = "https://github.com.evil.example/XTLS/Xray-core/releases/tag/v26.12.2"
		},
		func(r *componentRelease) {
			r.Assets[0].URL = "https://github.com/elsewhere/Xray-core/releases/download/v26.12.2/Xray-windows-64.zip"
		},
		func(r *componentRelease) { r.Assets[0].URL += "?redirect=wrong" },
		func(r *componentRelease) { r.Assets[0].Name = "Xray-windows-arm64-v8a.zip" },
	} {
		r := releaseFixture(t, xrayRepo, "v26.12.2", xrayWindowsAsset, []byte("fixture"))
		mod(&r)
		update = getComponentUpdate(ctx, releaseFixtureClient(t, xrayRepo, r), xrayRepo, embeddedXrayVersion)
		if update.Found || update.Issue == "" {
			t.Errorf("untrusted candidate accepted: %+v", r)
		}
	}
	p := releaseFixture(t, filterRepo, "v2.11.0", "ProxiFyre-2.11.0-win-x64-setup.exe", []byte("fixture"))
	update = getComponentUpdate(ctx, releaseFixtureClient(t, filterRepo, p), filterRepo, embeddedFilterVersion)
	if !update.Found || update.installable() {
		t.Fatalf("expected a notification-only ProxiFyre update: %+v", update)
	}
}

func TestComponentArchiveSHAAndSize(t *testing.T) {
	r := releaseFixture(t, xrayRepo, "v27.1.1", xrayWindowsAsset, []byte("expected bytes"))
	u := componentUpdate{Current: embeddedXrayVersion, Latest: "27.1.1", Found: true, Package: r.Assets[0]}
	clientFor := func(body string) *http.Client {
		return &http.Client{Transport: updatesFixture(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != r.Assets[0].URL {
				t.Fatalf("unexpected download: %s", req.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
	}
	b, e := fetchVerifiedCore(context.Background(), clientFor("expected bytes"), u)
	if e != nil || string(b) != "expected bytes" {
		t.Fatalf("%v %q", e, b)
	}
	for _, bad := range []string{"incorrect byte", "short", strings.Repeat("x", 100)} {
		if b, e = fetchVerifiedCore(context.Background(), clientFor(bad), u); e == nil {
			t.Fatalf("accepted modified package: %q", b)
		}
	}
	u.Package.Digest = ""
	if _, e = fetchVerifiedCore(context.Background(), clientFor("expected bytes"), u); e == nil {
		t.Fatal("accepted missing SHA-256")
	}
}

func TestComponentRedirectBlocksForeignHosts(t *testing.T) {
	check := githubComponentClient(true).CheckRedirect
	for _, str := range []string{
		"https://release-assets.githubusercontent.com.evil.example/file",
		"http://release-assets.githubusercontent.com/file",
		"https://user@release-assets.githubusercontent.com/file",
		"https://release-assets.githubusercontent.com:8443/file",
	} {
		r, _ := http.NewRequest("GET", str, nil)
		if e := check(r, nil); e == nil {
			t.Errorf("accepted insecure redirect to %s", str)
		}
	}
	r, _ := http.NewRequest("GET", "https://release-assets.githubusercontent.com/file?signature=temporary", nil)
	if e := check(r, nil); e != nil {
		t.Fatalf("%v", e)
	}
	if e := githubComponentClient(false).CheckRedirect(r, nil); e == nil {
		t.Fatal("API request allowed a redirect")
	}
}
