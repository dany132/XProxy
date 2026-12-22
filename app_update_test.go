package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"xproxy/internal/setupbundle"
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
	// Exercise actual Windows PE bytes on Windows; a Linux test executable
	// is ELF, so the portable test uses the same synthetic PE fixture as
	// the other release verification tests instead of accepting ELF.
	var data []byte
	if runtime.GOOS == "windows" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		data, err = os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		data = appUpdateSetupFixturePE(t, 84)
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
			r.Assets = append(r.Assets, appGitHubAsset{Name: name})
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
			var gotMu sync.Mutex
			var got []string
			api := "https://api.github.com/repos/" + tr.repo + "/releases?per_page=30"
			manifestURL := appDownloadURL(tr, "v"+newest, appUpdateManifestAsset)
			signatureURL := appDownloadURL(tr, "v"+newest, appUpdateSignatureAsset)
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				endpoint := req.URL.String()
				gotMu.Lock()
				got = append(got, endpoint)
				gotMu.Unlock()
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
			// Cancellation may stop the sibling before its request reaches the transport.
			if fail == "network" && len(got) == 2 {
				want = want[:2]
			}
			if len(got) > 1 {
				slices.Sort(got[1:])
			}
			slices.Sort(want[1:])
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
			r.Assets = append(r.Assets, appGitHubAsset{Name: name})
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
			var gotMu sync.Mutex
			var got []string
			api := "https://api.github.com/repos/" + tr.repo + "/releases?per_page=30"
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				endpoint := req.URL.String()
				gotMu.Lock()
				got = append(got, endpoint)
				gotMu.Unlock()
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
			if len(got) > 1 {
				slices.Sort(got[1:])
			}
			slices.Sort(want[1:])
			if !slices.Equal(got, want) {
				t.Fatalf("requests %v, want %v", got, want)
			}
		})
	}
}

func appUpdateSetupFixturePE(t *testing.T, marker byte) []byte {
	t.Helper()
	img := make([]byte, 2048)
	copy(img, "MZ")
	binary.LittleEndian.PutUint32(img[0x3c:], 0x80)
	copy(img[0x80:], "PE\x00\x00")
	opt := pe.OptionalHeader64{Magic: 0x20b, SizeOfImage: 4096, SizeOfHeaders: 512, FileAlignment: 512,
		SectionAlignment: 4096, Subsystem: 2, NumberOfRvaAndSizes: 16}
	var out bytes.Buffer
	if err := binary.Write(&out, binary.LittleEndian, pe.FileHeader{
		Machine: pe.IMAGE_FILE_MACHINE_AMD64, SizeOfOptionalHeader: uint16(binary.Size(opt)),
		Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE,
	}); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&out, binary.LittleEndian, opt); err != nil {
		t.Fatal(err)
	}
	copy(img[0x84:], out.Bytes())
	img[len(img)-1] = marker
	return img
}

func appUpdateSetupFixture(t *testing.T, inner []byte) (appUpdateTrust, appRelease, []byte, func([]byte) []byte) {
	t.Helper()
	trust, key, m, _, _ := appUpdateTestSigned(t, inner)
	t.Cleanup(func() { clear(key) })
	const version = "0.7.32"
	m.Version, m.Asset = version, appReleaseAssetName(version)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := []byte(hex.EncodeToString(ed25519.Sign(key, raw)) + "\n")
	stub := appUpdateSetupFixturePE(t, 19)
	var bundle bytes.Buffer
	if err := setupbundle.Write(&bundle, bytes.NewReader(stub), bytes.NewReader(inner), int64(len(stub)), int64(len(inner)), raw, sig); err != nil {
		t.Fatal(err)
	}
	sign := func(body []byte) []byte {
		// Construct the established public signing format independently of
		// SignaturePayload, so the builder/verifier contract is tested too.
		payload := []byte(fmt.Sprintf("XProxy Setup v1\n%s\n%s\n%d\n%x\n", trust.repo, version, len(body), sha256.Sum256(body)))
		return []byte(hex.EncodeToString(ed25519.Sign(key, payload)) + "\n")
	}
	data := bundle.Bytes()
	r := appRelease{appReleaseManifest: m, tag: "v" + version, manifest: raw, signature: sig, setupSize: int64(len(data)), setupSignature: sign(data)}
	return trust, r, data, sign
}

func TestXProxySetupOnlyDiscoveryUsesSignedSmallMetadata(t *testing.T) {
	trust, r, setup, _ := appUpdateSetupFixture(t, appUpdateSetupFixturePE(t, 23))
	const current = "0.7.31"
	asset := appUpdateSetupAssetName(r.Version)
	for _, name := range []string{"valid", "raw-only", "missing detached proof", "missing inner proof", "over limit", "duplicate setup", "bad setup proof"} {
		t.Run(name, func(t *testing.T) {
			assets := []appGitHubAsset{{Name: appUpdateManifestAsset}, {Name: appUpdateSignatureAsset}}
			setupFile := appGitHubAsset{Name: asset, Size: int64(len(setup))}
			proof := appGitHubAsset{Name: asset + ".sig"}
			switch name {
			case "raw-only":
				assets = append(assets, appGitHubAsset{Name: r.Asset, Size: r.Size})
			case "missing detached proof":
				assets = append(assets, setupFile)
			case "missing inner proof":
				assets = append(assets[:1], setupFile, proof)
			case "over limit":
				setupFile.Size = setupbundle.MaxBundle + 1
				assets = append(assets, setupFile, proof)
			case "duplicate setup":
				assets = append(assets, setupFile, setupFile, proof)
			default:
				assets = append(assets, setupFile, proof)
			}
			list, err := json.Marshal([]appGitHubRelease{{Tag: r.tag, Assets: assets}})
			if err != nil {
				t.Fatal(err)
			}
			api := "https://api.github.com/repos/" + trust.repo + "/releases?per_page=30"
			files := map[string][]byte{api: list}
			if name == "valid" || name == "bad setup proof" {
				files[appDownloadURL(trust, r.tag, appUpdateManifestAsset)] = r.manifest
				files[appDownloadURL(trust, r.tag, appUpdateSignatureAsset)] = r.signature
				files[appDownloadURL(trust, r.tag, proof.Name)] = r.setupSignature
				if name == "bad setup proof" {
					files[appDownloadURL(trust, r.tag, proof.Name)] = []byte("not a detached signature")
				}
			}
			var mu sync.Mutex
			called := 0
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				mu.Lock()
				called++
				mu.Unlock()
				if content, ok := files[req.URL.String()]; ok {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(content)), ContentLength: int64(len(content)), Header: make(http.Header)}, nil
				}
				t.Errorf("discovery requested an unexpected file: %s", req.URL.Path)
				return nil, errors.New("unexpected request")
			})}
			got, err := checkAppRelease(context.Background(), client, trust, current)
			if name == "valid" {
				if err != nil || got == nil || got.appReleaseManifest != r.appReleaseManifest || got.downloadSize() != int64(len(setup)) || !bytes.Equal(got.setupSignature, r.setupSignature) {
					t.Fatalf("signed Setup-only release not selected: %v", err)
				}
			} else if got != nil || (name == "bad setup proof") != (err != nil) {
				t.Fatalf("invalid Setup-only release result: %v", err)
			}
			if called != len(files) {
				t.Fatalf("metadata requests = %d, want %d", called, len(files))
			}
		})
	}
}

func TestXProxySetupBundleRequiresBothExactSignaturesAndInnerPE(t *testing.T) {
	exe := appUpdateSetupFixturePE(t, 23)
	trust, r, setup, sign := appUpdateSetupFixture(t, exe)
	for _, name := range []string{"valid", "altered outer", "altered signed inner", "altered signed envelope", "altered signed footer", "wrong API size", "non PE"} {
		t.Run(name, func(t *testing.T) {
			trust, r, setup := trust, r, bytes.Clone(setup)
			switch name {
			case "altered outer":
				setup[0] ^= 1
			case "altered signed inner":
				setup[2048+len(exe)-1] ^= 1
				r.setupSignature = sign(setup)
			case "altered signed envelope":
				setup[2048+len(exe)+len(r.manifest)-1] ^= 1
				r.setupSignature = sign(setup)
			case "altered signed footer":
				setup[len(setup)-1] ^= 1
				r.setupSignature = sign(setup)
			case "wrong API size":
				r.setupSize++
			case "non PE":
				trust, r, setup, _ = appUpdateSetupFixture(t, bytes.Repeat([]byte{25}, len(exe)))
			}
			f, err := os.CreateTemp(t.TempDir(), "setup")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.Write(setup); err != nil {
				t.Fatal(err)
			}
			got, err := verifiedAppUpdateSetupPayload(f, trust, r)
			if name != "valid" {
				if err == nil || got != nil {
					t.Fatal("unverified Setup downloaded as an update")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(got)
			if err != nil || !bytes.Equal(content, exe) {
				t.Fatal("verified reader did not return precisely the inner PE", err)
			}
		})
	}
}

func TestXProxySetupMetadataDownloadsOverlap(t *testing.T) {
	trust, r, setup, _ := appUpdateSetupFixture(t, appUpdateSetupFixturePE(t, 3))
	asset := appUpdateSetupAssetName(r.Version)
	list, err := json.Marshal([]appGitHubRelease{{Tag: r.tag, Assets: []appGitHubAsset{
		{Name: appUpdateManifestAsset}, {Name: appUpdateSignatureAsset},
		{Name: asset, Size: int64(len(setup))}, {Name: asset + ".sig"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		appDownloadURL(trust, r.tag, appUpdateManifestAsset):  r.manifest,
		appDownloadURL(trust, r.tag, appUpdateSignatureAsset): r.signature,
		appDownloadURL(trust, r.tag, asset+".sig"):            r.setupSignature,
	}
	started, release := make(chan string, 3), make(chan struct{})
	client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		body := list
		if req.URL.Host != "api.github.com" {
			var ok bool
			body, ok = files[req.URL.String()]
			if !ok {
				return nil, errors.New("unexpected request during metadata check")
			}
			started <- req.URL.String()
			select {
			case <-release:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Header: make(http.Header)}, nil
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		got, err := checkAppRelease(ctx, client, trust, "0.7.31")
		if got == nil && err == nil {
			err = errors.New("release not selected")
		}
		done <- err
	}()
	seen := map[string]bool{}
	for range files {
		select {
		case name := <-started:
			seen[name] = true
		case <-ctx.Done():
			t.Fatal("one blocked metadata request delayed starting its siblings")
		}
	}
	close(release)
	if len(seen) != len(files) {
		t.Fatal("missing or duplicate metadata request")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("metadata check did not finish")
	}
}

func TestXProxyReleaseMetadataFetchOverlapsAndCancels(t *testing.T) {
	tr, _, m, raw, sig := appUpdateTestSigned(t, bytes.Repeat([]byte{7}, 2048))
	tag := "v" + m.Version
	api := "https://api.github.com/repos/" + tr.repo + "/releases?per_page=30"
	urls := []string{
		appDownloadURL(tr, tag, appUpdateManifestAsset),
		appDownloadURL(tr, tag, appUpdateSignatureAsset),
	}
	list := []byte(fmt.Sprintf(`[{"tag_name":%q,"prerelease":true,"assets":[{"name":%q},{"name":%q},{"name":%q}]}]`, tag, appUpdateManifestAsset, appUpdateSignatureAsset, m.Asset))
	payloads := [][]byte{raw, sig}
	for _, tc := range []struct {
		name         string
		failedURL    int
		cancelParent bool
	}{
		{"both-fixtures-complete", -1, false},
		{"manifest-error-cancels-signature", 0, false},
		{"signature-error-cancels-manifest", 1, false},
		{"parent-cause-is-not-disclosed", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
			peerFinished := make(chan struct{})
			// A backstop for a sequential implementation, not a latency assertion.
			timeout, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			ctx, cancel := context.WithCancelCause(timeout)
			defer cancel(nil)
			response := func(status int, data []byte) *http.Response {
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: make(http.Header)}
			}
			client := &http.Client{Transport: appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() == api {
					return response(http.StatusOK, list), nil
				}
				index := slices.Index(urls, req.URL.String())
				if index < 0 {
					return nil, errors.New("unexpected fixture endpoint")
				}
				close(started[index])
				// Neither asset can complete until both requests have started.
				select {
				case <-started[1-index]:
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
				if tc.cancelParent {
					cancel(errors.New("private fixture cause"))
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if tc.failedURL == index {
					return response(http.StatusServiceUnavailable, nil), nil
				}
				if tc.failedURL >= 0 {
					defer close(peerFinished)
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return response(http.StatusOK, payloads[index]), nil
			})}
			got, err := checkAppRelease(ctx, client, tr, "0.7.2-preview.19")
			if tc.cancelParent {
				if err == nil || got != nil || err.Error() != "не удалось получить выпуск от GitHub" {
					t.Fatalf("parent cancellation cause was not sanitized: %v", err)
				}
				return
			}
			if tc.failedURL < 0 {
				if err != nil || got == nil || got.appReleaseManifest != m {
					t.Fatalf("concurrent metadata requests did not produce the signed release: %v", err)
				}
				return
			}
			if err == nil || err.Error() != "GitHub вернул HTTP 503" || got != nil {
				t.Fatalf("the triggering failure must be retained, got %v", err)
			}
			select {
			case <-peerFinished:
			default:
				t.Fatal("returned before the canceled sibling finished")
			}
		})
	}
}

// Keep the production origin checks, but route the test request entirely to a
// local HTTP fixture. No update is executed or staged.
func appUpdateBinaryFixture(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	local, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := appUpdateBinaryClient()
	c.Transport = appUpdateTestTransport(func(req *http.Request) (*http.Response, error) {
		r := req.Clone(req.Context())
		r.URL.Scheme, r.URL.Host = local.Scheme, local.Host
		return s.Client().Transport.RoundTrip(r)
	})
	return c
}

const appUpdateBinaryFixtureURL = "https://github.com/example/XProxy/releases/download/v1.0.0/XProxy-1.0.0-x64.exe"

func TestXProxyBinaryDownloadProgressOutlastsOldTotalLimit(t *testing.T) {
	chunk := bytes.Repeat([]byte{7}, 512)
	payload := bytes.Repeat(chunk, 4)
	c := appUpdateBinaryFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		for i := 0; i < 4; i++ {
			_, _ = w.Write(chunk)
			w.(http.Flusher).Flush()
			if i < 3 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(60 * time.Millisecond):
				}
			}
		}
	})
	old := *c
	old.Timeout = 75 * time.Millisecond // scaled-down model of the old 75s client
	if err := appUpdateRequest(context.Background(), &old, appUpdateBinaryFixtureURL, io.Discard, int64(len(payload))); err == nil {
		t.Fatal("the old total budget accepted the slow transfer")
	}
	var out bytes.Buffer
	var progress []int64
	err := appUpdateBinaryRequest(context.Background(), c, appUpdateBinaryFixtureURL, &out, int64(len(payload)), 400*time.Millisecond, func(n int64) { progress = append(progress, n) })
	if err != nil || !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("ongoing slow transfer failed: bytes=%d error=%v", out.Len(), err)
	}
	if len(progress) < 2 || !slices.IsSorted(progress) || progress[0] <= 0 || progress[len(progress)-1] != int64(len(payload)) {
		t.Fatalf("invalid byte progress: %v", progress)
	}
}

func TestXProxyBinaryDownloadReportsStallAndCancel(t *testing.T) {
	c := appUpdateBinaryFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2048")
		_, _ = w.Write(bytes.Repeat([]byte{7}, 512))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	if err := appUpdateBinaryRequest(context.Background(), c, appUpdateBinaryFixtureURL, io.Discard, 2048, 60*time.Millisecond, nil); !errors.Is(err, errAppUpdateDownloadStalled) {
		t.Fatalf("wrong no-progress error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := appUpdateBinaryRequest(ctx, c, appUpdateBinaryFixtureURL, io.Discard, 2048, time.Second, func(int64) { cancel() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("wrong cancellation error: %v", err)
	}
}

func TestXProxyBinaryDownloadRejectsWrongLengthAndWriteError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		length    string
		payload   int
		want      error
		badWriter bool
	}{
		{"declared size mismatch", "1024", 1024, errAppUpdateDownloadSize, false},
		{"oversize chunked", "", 2049, errAppUpdateDownloadSize, false},
		{"truncated body", "2048", 2047, errAppUpdateDownloadBroken, false},
		{"write error", "2048", 2048, errAppUpdateDownloadWrite, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := appUpdateBinaryFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				if tc.length != "" {
					w.Header().Set("Content-Length", tc.length)
				} else {
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write(bytes.Repeat([]byte{7}, tc.payload))
			})
			var out io.Writer = io.Discard
			if tc.badWriter {
				out = appUpdateFailWriter{}
			}
			if err := appUpdateBinaryRequest(context.Background(), c, appUpdateBinaryFixtureURL, out, 2048, time.Second, nil); !errors.Is(err, tc.want) {
				t.Fatalf("wanted %v, got %v", tc.want, err)
			}
		})
	}
}

type appUpdateFailWriter struct{}

func (appUpdateFailWriter) Write([]byte) (int, error) { return 0, errors.New("fixture write failure") }

func TestXProxySetupUpdateSkipsPreviousReleaseProof(t *testing.T) {
	latest := &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.33"}}
	for _, current := range []string{"0.7.31", "0.7.32"} {
		t.Run(current, func(t *testing.T) {
			called := false
			release, proof, releaseErr, proofErr := checkAppUpdateAndPortableProof(context.Background(), time.Second, time.Second,
				appUpdateTrust{}, current, nil, nil, func(context.Context) (*appRelease, error) { return latest, nil },
				func(context.Context) (*appUpdatePortableProof, error) {
					called = true
					return nil, errors.New("old release removed from GitHub")
				})
			if called || release != latest || proof != nil || releaseErr != nil || proofErr != nil {
				t.Fatalf("Setup update incorrectly depended on old release metadata: calls=%t release=%v proof=%v errors=%v,%v", called, release != nil, proof != nil, releaseErr, proofErr)
			}
		})
	}
}

func TestXProxyPortableProofGetsSeparateBudgetAfterReleaseCheck(t *testing.T) {
	body := bytes.Repeat([]byte{7}, 2048)
	trust, _, m, raw, sig := appUpdateTestSigned(t, body)
	id := &appUpdatePortableProofIdentity{Size: m.Size, SHA: sha256.Sum256(body)}
	latest := &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.30"}}
	var latestCtx context.Context
	release, proof, releaseErr, proofErr := checkAppUpdateAndPortableProof(context.Background(), 5*time.Millisecond, time.Second,
		trust, m.Version, nil, id, func(ctx context.Context) (*appRelease, error) {
			// A fully read release can finish validation at its deadline.
			latestCtx = ctx
			<-ctx.Done()
			return latest, nil
		}, func(ctx context.Context) (*appUpdatePortableProof, error) {
			if latestCtx == nil || !errors.Is(latestCtx.Err(), context.DeadlineExceeded) || ctx.Err() != nil || latestCtx == ctx {
				t.Fatalf("current proof did not have a fresh context: prior=%v current=%v", latestCtx, ctx.Err())
			}
			return &appUpdatePortableProof{raw, sig}, nil
		})
	if release != latest || releaseErr != nil || proofErr != nil || proof == nil || !bytes.Equal(proof.Signature, sig) {
		t.Fatalf("valid proof was lost after latest check used its budget: release=%v proof=%v errors=%v,%v", release != nil, proof != nil, releaseErr, proofErr)
	}
}

func TestXProxyPortableProofTimeoutDoesNotInvalidateLatestRelease(t *testing.T) {
	body := bytes.Repeat([]byte{7}, 2048)
	trust, _, m, raw, sig := appUpdateTestSigned(t, body)
	id := &appUpdatePortableProofIdentity{Size: m.Size, SHA: sha256.Sum256(body)}
	latest := &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.30"}}
	release, proof, releaseErr, proofErr := checkAppUpdateAndPortableProof(context.Background(), time.Second, 5*time.Millisecond,
		trust, m.Version, nil, id, func(context.Context) (*appRelease, error) { return latest, nil },
		func(ctx context.Context) (*appUpdatePortableProof, error) {
			<-ctx.Done()
			// Even a callback erroneously returning success after timeout is not accepted.
			return &appUpdatePortableProof{raw, sig}, nil
		})
	if release != latest || releaseErr != nil || proof != nil || !errors.Is(proofErr, errAppPortableUpdateProofTimeout) {
		t.Fatalf("timeout should permit verified manual mode only: release=%v proof=%v errors=%v,%v", release != nil, proof != nil, releaseErr, proofErr)
	}
}

func TestXProxyPortableProofCacheRequiresSignedLaunchIdentity(t *testing.T) {
	body := bytes.Repeat([]byte{7}, 2048)
	trust, key, m, raw, sig := appUpdateTestSigned(t, body)
	good := appUpdatePortableProof{raw, sig}
	id := appUpdatePortableProofIdentity{Size: m.Size, SHA: sha256.Sum256(body)}
	badSig := appUpdatePortableProof{raw, []byte(strings.Repeat("a", 128))}
	other := m
	other.SHA256 = strings.Repeat("0", 64)
	otherRaw, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	otherFile := appUpdatePortableProof{otherRaw, []byte(hex.EncodeToString(ed25519.Sign(key, otherRaw)))}
	latest := &appRelease{appReleaseManifest: appReleaseManifest{Version: "0.7.30"}}
	latestErr := errors.New("synthetic latest lookup unavailable")
	for _, tc := range []struct {
		name      string
		cache     *appUpdatePortableProof
		launch    *appUpdatePortableProofIdentity
		latestErr error
		fresh     *appUpdatePortableProof
		wantRead  bool
		wantProof bool
		wantErr   error
	}{
		{"signed cache survives transient latest error", &good, &id, latestErr, nil, false, true, nil},
		{"matching cache avoids second metadata fetch", &good, &id, nil, nil, false, true, nil},
		{"unsigned cache refreshed", &badSig, &id, nil, &good, true, true, nil},
		{"wrong file in signed cache refreshed", &otherFile, &id, nil, &good, true, true, nil},
		{"unknown launch identity forbids cache reuse", &good, nil, nil, &good, true, true, nil},
		{"bad cache cleared when latest fails", &badSig, &id, latestErr, nil, false, false, nil},
		{"unsigned current proof refused", nil, &id, nil, &badSig, true, false, errAppPortableUpdateProof},
		{"signed fresh proof for different EXE refused", nil, &id, nil, &otherFile, true, false, errAppPortableUpdateRelease},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			_, got, releaseErr, proofErr := checkAppUpdateAndPortableProof(context.Background(), time.Second, time.Second,
				trust, m.Version, tc.cache, tc.launch, func(context.Context) (*appRelease, error) {
					if tc.latestErr != nil {
						return nil, tc.latestErr
					}
					return latest, nil
				}, func(context.Context) (*appUpdatePortableProof, error) {
					calls++
					return tc.fresh, nil
				})
			if calls > 1 || (calls == 1) != tc.wantRead || (got != nil) != tc.wantProof ||
				!errors.Is(releaseErr, tc.latestErr) || !errors.Is(proofErr, tc.wantErr) {
				t.Fatalf("unexpected result: reads=%d proof=%t errors=%v,%v", calls, got != nil, releaseErr, proofErr)
			}
			if got != nil && (got == tc.cache || got == tc.fresh || !bytes.Equal(got.Manifest, raw) || !bytes.Equal(got.Signature, sig)) {
				t.Fatal("proof was not an independent copy of the exact signed release")
			}
		})
	}
}

func TestXProxyPortableFallbackReasonsNeverRevealWrappedDetails(t *testing.T) {
	const private = `C:\Users\Private\proxy password=hidden`
	for _, category := range []error{
		errAppPortableUpdateProof, errAppPortableUpdateProofTimeout, errAppPortableUpdateOrigin,
		errAppPortableUpdateAccount, errAppPortableUpdateLaunchAccount, errAppPortableUpdateLaunchPath,
		errAppPortableUpdatePath, errAppPortableUpdateRelease, errAppPortableUpdateLaunched,
	} {
		err := fmt.Errorf("%w: %s", category, private)
		if got := appUpdatePortableFallbackReason(err); got != category.Error() || strings.Contains(got, private) {
			t.Fatalf("wrong or unredacted fallback: %q", got)
		}
	}
	if got := appUpdatePortableFallbackReason(errors.New(private)); strings.Contains(got, private) || got == "" {
		t.Fatalf("unknown reason leaked raw text: %q", got)
	}
}
