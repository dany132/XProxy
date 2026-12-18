//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type filterTransport func(*http.Request) (*http.Response, error)

func (f filterTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func filterFixtureMetadata(blob []byte) componentUpdate {
	sum := sha256.Sum256(blob)
	return componentUpdate{
		Current: "2.10.1", Latest: "2.11.0", Found: true,
		Package: componentAsset{Name: "ProxiFyre-v2.11.0-x64.zip", State: "uploaded",
			URL:    "https://github.com/wiresock/ProxiFyre/releases/download/v2.11.0/ProxiFyre-v2.11.0-x64.zip",
			Digest: "sha256:" + hex.EncodeToString(sum[:]), Size: int64(len(blob))},
	}
}
func filterFixtureTransport(t *testing.T, data []byte, rel componentRelease, requested *[]string) *http.Client {
	t.Helper()
	metadata, e := json.Marshal(rel)
	if e != nil {
		t.Fatal(e)
	}
	return &http.Client{Transport: filterTransport(func(req *http.Request) (*http.Response, error) {
		raw := req.URL.String()
		*requested = append(*requested, raw)
		var body []byte
		if raw == "https://api.github.com/repos/wiresock/ProxiFyre/releases/latest" {
			body = metadata
		} else if raw == "https://github.com/wiresock/ProxiFyre/releases/download/v2.11.0/ProxiFyre-v2.11.0-x64.zip" {
			body = data
		} else {
			t.Fatalf("unexpected request %q", raw)
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})}
}

func filterPackageTestArchive(t *testing.T) []byte {
	t.Helper()
	if path := os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if len(b) != 1906765 || hex.EncodeToString(sum[:]) != "bfa21ffb13a5bf6af9c304d276988b5df0e31ec6f829c87512c4eb88330c7150" {
			t.Fatal("fixture is not the published x64 ZIP")
		}
		return b
	}
	if len(filterArchive) == 0 {
		t.Skip("verified ProxiFyre ZIP fixture not supplied")
	}
	return filterArchive
}

func TestProxiFyreOfficialZipAndCacheWithoutService(t *testing.T) {
	blob := filterPackageTestArchive(t)
	expected := filterFixtureMetadata(blob)
	rel := componentRelease{Tag: "v2.11.0", Page: "https://github.com/wiresock/ProxiFyre/releases/tag/v2.11.0",
		Assets: []componentAsset{{Name: "ProxiFyre-2.11.0-win-x64-setup.exe", State: "uploaded", Size: 3}, expected.Package}}
	var req []string
	ctx := context.Background()
	client := filterFixtureTransport(t, blob, rel, &req)
	got, e := officialFilterZip(ctx, client, "2.10.1")
	if e != nil || got.Package != expected.Package {
		t.Fatalf("zip selection: %+v %v", got, e)
	}
	b, e := fetchVerifiedFilterZip(ctx, client, got)
	if e != nil || !bytes.Equal(b, blob) {
		t.Fatalf("selection and download: %v", e)
	}
	if len(req) != 2 {
		t.Fatalf("expected metadata + one ZIP, got %v", req)
	}
	root := t.TempDir()
	path, e := cacheVerifiedFilterPackage(root, got, b)
	if e != nil {
		t.Fatal(e)
	}
	dirs, e := os.ReadDir(root)
	if e != nil || len(dirs) != 1 || dirs[0].Name() != "filter-packages" {
		t.Fatalf("unexpected side effect: %v %v", dirs, e)
	}
	files, e := os.ReadDir(filepath.Dir(path))
	if e != nil || len(files) != 1 || !strings.HasSuffix(files[0].Name(), ".zip") {
		t.Fatalf("unexpected extraction: %v %v", files, e)
	}
	old, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(old, blob) {
		t.Fatalf("did not preserve zip: %v", e)
	}
	if p, e := cacheVerifiedFilterPackage(root, got, b); e != nil || p != path {
		t.Fatalf("duplicate cache: %q %v", p, e)
	}
	// Existing different bytes are never overwritten.
	if e = os.WriteFile(path, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = cacheVerifiedFilterPackage(root, got, b); e == nil {
		t.Fatal("overwriting acknowledged unexpectedly")
	}
	if old, e = os.ReadFile(path); e != nil || string(old) != "existing" {
		t.Fatalf("candidate overwrote existing: %q %v", old, e)
	}
}

func TestProxiFyreRejectsUnsignedMetadataOrWrongDigest(t *testing.T) {
	blob := filterPackageTestArchive(t)
	valid := filterFixtureMetadata(blob)
	base := componentRelease{Tag: "v2.11.0", Page: "https://github.com/wiresock/ProxiFyre/releases/tag/v2.11.0"}
	ctx := context.Background()
	for _, change := range []func(*componentRelease){
		func(r *componentRelease) { r.Assets[0].Digest = "" },
		func(r *componentRelease) { r.Assets[0].URL = "https://updates.example.org/" + r.Assets[0].Name },
		func(r *componentRelease) { r.Assets[0].URL += "?anything" },
		func(r *componentRelease) { r.Assets[0].State = "new" },
		func(r *componentRelease) { r.Assets[0].Size = maxFilterZipBytes + 1 },
		func(r *componentRelease) { r.Draft = true },
		func(r *componentRelease) { r.Prerelease = true },
		func(r *componentRelease) { r.Assets = append(r.Assets, r.Assets[0]) },
	} {
		r := base
		r.Assets = []componentAsset{valid.Package}
		change(&r)
		var req []string
		if _, e := officialFilterZip(ctx, filterFixtureTransport(t, blob, r, &req), "2.10.1"); e == nil || len(req) != 1 {
			t.Fatalf("invalid release did not fail before download: %+v %v", r, e)
		}
	}
	var req []string
	client := filterFixtureTransport(t, append([]byte{0}, blob[1:]...), base, &req)
	if _, e := fetchVerifiedFilterZip(ctx, client, valid); e == nil || !strings.Contains(e.Error(), "SHA-256") {
		t.Fatalf("tampered bytes: %v", e)
	}
	// If the installed version is at least the offered version, metadata is enough.
	got, e := officialFilterZip(ctx, filterFixtureTransport(t, blob, base, &req), "2.11.0")
	if e != nil || got.Found {
		t.Fatalf("not an update: %+v %v", got, e)
	}
}
func TestProxiFyreRejectsInvalidZipLayout(t *testing.T) {
	for _, name := range []string{"subdir/ProxiFyre.exe", "ProxiFyre.exe", "socksify.dll", ""} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		if name != "" {
			w, e := z.Create(name)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte("not an x64 executable")); e != nil {
				t.Fatal(e)
			}
		}
		if e := z.Close(); e != nil {
			t.Fatal(e)
		}
		if e := verifyFilterZip(b.Bytes()); e == nil {
			t.Fatalf("unexpected valid archive: %q", name)
		}
	}
}

func TestOfficialProxiFyre211FixtureIfProvided(t *testing.T) {
	path := os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP")
	if path == "" {
		t.Skip("official ZIP fixture not supplied")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	if len(b) != 1906765 || hex.EncodeToString(sum[:]) != "bfa21ffb13a5bf6af9c304d276988b5df0e31ec6f829c87512c4eb88330c7150" {
		t.Fatal("fixture is not the published x64 ZIP")
	}
	if e = verifyFilterZip(b); e != nil {
		t.Fatal(e)
	}
}
