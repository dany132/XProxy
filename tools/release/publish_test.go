// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const fixtureCommitSHA = "1234567890123456789012345678901234567890"
const fixtureTreeSHA = "ab12345678901234567890123456789012345678"
const fixtureTag = "v0.7.2-preview.16"

type publisherRoundTrip func(*http.Request) (*http.Response, error)

func (f publisherRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func publisherResponse(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(b)), Header: make(http.Header)}
}

func writeFixture(t *testing.T, path string, contents []byte) {
	t.Helper()
	if e := os.WriteFile(path, contents, 0600); e != nil {
		t.Fatal(e)
	}
}

func createPublisherStage(t *testing.T) string {
	t.Helper()
	s := t.TempDir()
	if e := os.MkdirAll(filepath.Join(s, "tools", "release"), 0700); e != nil {
		t.Fatal(e)
	}
	files := map[string]string{
		"app_version.go":                 "package main\nconst appVersion = \"0.7.2-preview.16\"\n",
		"LICENSE":                        "example license\n",
		"THIRD_PARTY.md":                 "example notices\n",
		"tools/release/source-files.txt": "app_version.go\nLICENSE\nTHIRD_PARTY.md\ntools/release/source-files.txt\n",
	}
	for n, b := range files {
		writeFixture(t, filepath.Join(s, filepath.FromSlash(n)), []byte(b))
	}
	return s
}

func TestPublisherValidatesSignedFilesBeforeNetwork(t *testing.T) {
	for _, tag := range []string{fixtureTag, "v0.7.3"} {
		t.Run(tag, func(t *testing.T) { testPublisherSignedFiles(t, tag) })
	}
}

func testPublisherSignedFiles(t *testing.T, tag string) {
	t.Helper()
	s, d := createPublisherStage(t), t.TempDir()
	version := strings.TrimPrefix(tag, "v")
	writeFixture(t, filepath.Join(s, "app_version.go"), []byte(fmt.Sprintf("package main\nconst appVersion = %q\n", version)))
	notes := filepath.Join(t.TempDir(), "notes.txt")
	writeFixture(t, notes, []byte("Portable settings and updater fixture.\n"))
	pub, pvt, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(pvt)
	fixture := filepath.Join(t.TempDir(), "harmless.go")
	writeFixture(t, fixture, []byte(fmt.Sprintf("package main\nfunc main(){println(%q,%q,%q)}\n", publisherRepo, hex.EncodeToString(pub), version)))
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goTool += ".exe"
	}
	exe := filepath.Join(d, assetName(version))
	cmd := exec.Command(goTool, "build", "-ldflags", "-H windowsgui", "-o", exe, fixture)
	cmd.Env = isolatedBuildEnv(os.Environ())
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture PE: %v: %s", err, b)
	}
	raw, sig, err := signExecutable(exe, publisherRepo, version, pvt)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(d, manifestName), raw)
	writeFixture(t, filepath.Join(d, signatureName), sig)
	for _, f := range []string{"LICENSE", "THIRD_PARTY.md"} {
		b, err := os.ReadFile(filepath.Join(s, f))
		if err != nil {
			t.Fatal(err)
		}
		writeFixture(t, filepath.Join(d, f), b)
	}
	plan, err := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub)
	if err != nil || len(plan.files) != 5 || plan.tag != tag || plan.preview != strings.Contains(version, "-preview.") || !strings.Contains(plan.body, "xproxy-release-publisher:v1") {
		t.Fatalf("valid signed release rejected: %v", err)
	}
	writeFixture(t, filepath.Join(d, "extra.txt"), []byte("must not be uploaded"))
	if _, err := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); err == nil {
		t.Fatal("extra artifact accepted")
	}
	if err := os.Remove(filepath.Join(d, "extra.txt")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(d, signatureName), []byte(strings.Repeat("0", 128)))
	if _, err := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); err == nil {
		t.Fatal("invalid signature accepted")
	}
	writeFixture(t, filepath.Join(d, signatureName), sig)
	writeFixture(t, filepath.Join(d, "LICENSE"), []byte("different license"))
	if _, err := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); err == nil {
		t.Fatal("changed license accepted")
	}
	lic, _ := os.ReadFile(filepath.Join(s, "LICENSE"))
	writeFixture(t, filepath.Join(d, "LICENSE"), lic)
	writeFixture(t, exe, []byte("modified PE"))
	if _, err := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); err == nil {
		t.Fatal("substituted executable accepted")
	}
	called := false
	if err := runPublisher([]string{"publish", "-source", s, "-dist", d, "-commit", fixtureCommitSHA, "-notes", notes},
		io.Discard, nil, func() (string, error) { called = true; return "", nil }); err == nil || called {
		t.Fatal("failed local release checks must not reach credential lookup")
	}
}

func TestPublisherChecksExactStagedGitTree(t *testing.T) {
	s := createPublisherStage(t)
	hashes, err := stagedBlobs(s)
	if err != nil || len(hashes) != 4 {
		t.Fatalf("staged source: %v", err)
	}
	remote := []gitTreeEntry{{Path: "tools", Type: "tree", Mode: "040000"}}
	for n, sha := range hashes {
		remote = append(remote, gitTreeEntry{Path: n, SHA: sha, Mode: "100644", Type: "blob"})
	}
	writes := 0
	client := publisherHTTP{client: publisherClient(publisherRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			writes++
		}
		switch r.URL.Path {
		case publisherPath + "/commits/" + fixtureCommitSHA:
			return publisherResponse(200, map[string]any{"sha": fixtureCommitSHA, "commit": map[string]any{"tree": map[string]string{"sha": fixtureTreeSHA}}}), nil
		case publisherPath + "/git/trees/" + fixtureTreeSHA:
			if r.URL.Query().Get("recursive") != "1" {
				t.Fatal("missing recursive tree request")
			}
			return publisherResponse(200, map[string]any{"sha": fixtureTreeSHA, "tree": remote}), nil
		default:
			t.Fatalf("unexpected API path %s", r.URL.Path)
			return nil, errors.New("unexpected request")
		}
	}))}
	if err := client.verifySource(context.Background(), s, fixtureCommitSHA); err != nil {
		t.Fatal(err)
	}
	remote[1].Mode = "120000"
	if err := client.verifySource(context.Background(), s, fixtureCommitSHA); err == nil {
		t.Fatal("mismatched non-regular remote file accepted")
	}
	writeFixture(t, filepath.Join(s, "unsafe-extra.txt"), []byte("extra file"))
	if err := client.verifySource(context.Background(), s, fixtureCommitSHA); err == nil || writes != 0 {
		t.Fatal("unexpected local file accepted or write attempted")
	}
}

func TestPublisherCheckAuthUsesAuthenticatedIdentityAndNoWrites(t *testing.T) {
	token := "github" + "_pat_" + strings.Repeat("A", 60)
	push := true
	identity := publisherOwner
	var paths []string
	httpFake := publisherRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("unexpected authentication request")
		}
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/user":
			return publisherResponse(200, map[string]string{"login": identity}), nil
		case publisherPath:
			return publisherResponse(200, map[string]any{"full_name": publisherRepo, "permissions": map[string]bool{"push": push}}), nil
		default:
			t.Fatal("unexpected request")
			return nil, errors.New("unexpected request")
		}
	})
	var out bytes.Buffer
	run := func() error {
		return runPublisher([]string{"check-auth"}, &out, httpFake, func() (string, error) { return token, nil })
	}
	if err := run(); err != nil || len(paths) != 2 || paths[0] != "/user" ||
		!strings.Contains(out.String(), "No writes performed") || strings.Contains(out.String(), token) {
		t.Fatalf("check-auth contract failed: %v", err)
	}
	push = false
	if err := run(); err == nil {
		t.Fatal("read-only repo metadata misreported as push access")
	}
	identity = "not-publisher"
	if err := run(); err == nil || paths[len(paths)-1] != "/user" {
		t.Fatal("wrong authenticated account was accepted")
	}
}

func TestPublisherNeverFollowsRedirectOrEchoesResponse(t *testing.T) {
	calls := 0
	client := publisherHTTP{token: "do-not-echo", client: publisherClient(publisherRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls != 1 || r.URL.Host != "api.github.com" {
			t.Fatal("unexpected redirect followed")
		}
		res := publisherResponse(307, map[string]string{"secret": "do-not-echo"})
		res.Header.Set("Location", "https://example.test/collect")
		return res, nil
	}))}
	var v any
	err := client.get(context.Background(), "/user", nil, &v)
	if !isGithubStatus(err, 307) || calls != 1 || strings.Contains(err.Error(), "do-not-echo") {
		t.Fatal("redirect or output constraint failed")
	}
	if err := client.request(context.Background(), "POST", "https://example.test", publisherPath, nil, nil, "", &v); err == nil || calls != 1 {
		t.Fatal("unexpected API origin accepted")
	}
}

func mockPlan() releasePlan { return mockPlanForTag(fixtureTag) }

func mockPlanForTag(tag string) releasePlan {
	r := releasePlan{tag: tag, commit: fixtureCommitSHA, preview: strings.Contains(tag, "-preview."), title: "fixture title", body: "fixture body"}
	for _, name := range []string{"LICENSE", "THIRD_PARTY.md", assetName(strings.TrimPrefix(tag, "v")), manifestName, signatureName} {
		data := []byte("fixture data for " + name)
		sum := sha256.Sum256(data)
		r.files = append(r.files, releaseFile{name, data, "sha256:" + hex.EncodeToString(sum[:])})
	}
	return r
}

type publisherMock struct {
	t                       *testing.T
	plan                    releasePlan
	release                 *githubRelease
	unsafeTag               bool
	loseUpload              bool
	assetStarter            bool
	mismatchDigest          bool
	badDownloadPresentation string
	useUntaggedDraftURL     bool
	writes                  int
	patches                 int
}

func (f *publisherMock) roundTrip(req *http.Request) (*http.Response, error) {
	f.t.Helper()
	p := f.plan
	path := req.URL.Path
	tagRef := publisherPath + "/git/ref/tags/" + p.tag
	pub := publisherPath + "/releases/tags/" + p.tag
	mutate := req.Method != "GET"
	if mutate {
		f.writes++
		if req.Header.Get("Authorization") != "Bearer synthetic" {
			f.t.Fatal("no authentication on mock mutation")
		}
	}
	switch {
	case req.Method == "GET" && path == tagRef:
		if !f.unsafeTag {
			return publisherResponse(404, map[string]any{}), nil
		}
		return publisherResponse(200, map[string]any{"ref": "refs/tags/" + p.tag, "object": map[string]string{"type": "commit", "sha": strings.Repeat("a", 40)}}), nil
	case req.Method == "GET" && path == publisherPath+"/releases":
		if f.release == nil {
			return publisherResponse(200, []any{}), nil
		}
		return publisherResponse(200, []githubRelease{*f.release}), nil
	case req.Method == "GET" && (path == pub || path == publisherPath+"/releases/latest"):
		if req.Header.Get("Authorization") != "" || f.release == nil || f.release.Draft {
			f.t.Fatal("public verification is not anonymous or release is not published")
		}
		return publisherResponse(200, f.release), nil
	case req.Method == "GET" && path == publisherPath+"/commits/"+p.tag:
		if req.Header.Get("Authorization") != "" {
			f.t.Fatal("public commit verification leaked authentication")
		}
		return publisherResponse(200, map[string]string{"sha": p.commit}), nil
	case req.Method == "POST" && path == publisherPath+"/releases" && req.URL.Host == "api.github.com":
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			f.t.Fatal(err)
		}
		if f.release != nil || body["tag_name"] != p.tag || body["target_commitish"] != p.commit ||
			body["body"] != p.body || body["draft"] != true || body["prerelease"] != p.preview || body["make_latest"] != "false" {
			f.t.Fatal("unexpected draft creation")
		}
		f.release = &githubRelease{ID: 31, Tag: p.tag, Target: p.commit, Draft: true, Prerelease: p.preview, Name: p.title, Body: p.body}
		return publisherResponse(201, f.release), nil
	case req.Method == "POST" && path == publisherPath+"/releases/31/assets" && req.URL.Host == "uploads.github.com":
		var want releaseFile
		for _, x := range p.files {
			if x.name == req.URL.Query().Get("name") {
				want = x
			}
		}
		b, err := io.ReadAll(req.Body)
		if f.release == nil || !f.release.Draft || err != nil || want.name == "" || !bytes.Equal(b, want.data) ||
			req.Header.Get("Content-Type") != "application/octet-stream" || req.ContentLength != int64(len(b)) {
			f.t.Fatal("unexpected upload")
		}
		label := releaseAssetLabel(p, want.name)
		if req.URL.Query().Get("label") != label || (label == "" && req.URL.Query().Has("label")) {
			f.t.Fatal("incorrect label or use of label instead of filename")
		}
		a := githubAsset{Name: want.name, State: "uploaded", Digest: want.digest, Size: int64(len(b)), Label: label,
			BrowserDownloadURL: releaseAssetDownloadURL(p, want.name)}
		if f.useUntaggedDraftURL {
			a.BrowserDownloadURL = fixtureReleaseUntaggedURL(want.name)
		}
		if label != "" {
			switch f.badDownloadPresentation {
			case "label":
				a.Label = "wrong label"
			case "URL":
				a.BrowserDownloadURL = "https://example.test/" + want.name
			}
		}
		if f.assetStarter {
			a.State = "starter"
		}
		if f.mismatchDigest {
			a.Digest = "sha256:" + strings.Repeat("0", 64)
		}
		f.release.Assets = append(f.release.Assets, a)
		if f.loseUpload {
			f.loseUpload = false
			return nil, errors.New("simulated lost upload response")
		}
		return publisherResponse(201, a), nil
	case req.Method == "PATCH" && path == publisherPath+"/releases/31" && req.URL.Host == "api.github.com":
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			f.t.Fatal(err)
		}
		latest := "legacy"
		if p.preview {
			latest = "false"
		} else if releaseGitHubPortable(strings.TrimPrefix(p.tag, "v")) {
			latest = "true"
		}
		if f.release == nil || !f.release.Draft || len(f.release.Assets) != len(p.files) || len(body) != 2 || body["draft"] != false || body["make_latest"] != latest {
			f.t.Fatal("publish attempted before verification")
		}
		if _, err := matchRelease(p, *f.release, true); err != nil {
			f.t.Fatal(err)
		}
		f.patches++
		f.release.Draft = false
		if f.useUntaggedDraftURL {
			for i := range f.release.Assets {
				a := &f.release.Assets[i]
				a.BrowserDownloadURL = releaseAssetDownloadURL(p, a.Name)
			}
		}
		return publisherResponse(200, f.release), nil
	default:
		f.t.Fatalf("unexpected API operation %s %s", req.Method, req.URL.Path)
		return nil, errors.New("unexpected request")
	}
}

func TestPublisherResumesAfterLostUploadAndDoesNotMutatePublicRelease(t *testing.T) {
	mock := publisherMock{t: t, plan: mockPlan(), loseUpload: true}
	c := publisherHTTP{publisherClient(publisherRoundTrip(mock.roundTrip)), "synthetic"}
	if err := c.publish(context.Background(), mock.plan); err == nil || mock.patches != 0 || !mock.release.Draft || len(mock.release.Assets) != 1 {
		t.Fatal("lost response should leave reconciliable draft")
	}
	if err := c.publish(context.Background(), mock.plan); err != nil || mock.patches != 1 || mock.release.Draft || mock.writes != 7 {
		t.Fatalf("draft did not resume exactly once: err=%v writes=%d", err, mock.writes)
	}
	if err := c.publish(context.Background(), mock.plan); err != nil || mock.patches != 1 || mock.writes != 7 {
		t.Fatalf("matching public release must be an idempotent no-op; %v", err)
	}
}

func TestPublisherRefusesConflictingTagAndAssets(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*publisherMock)
		writes    int
	}{
		{"existing-tag-wrong-commit", func(m *publisherMock) { m.unsafeTag = true }, 0},
		{"incompatible-draft", func(m *publisherMock) {
			m.release = &githubRelease{ID: 31, Tag: fixtureTag, Target: fixtureCommitSHA, Draft: true, Prerelease: true, Name: m.plan.title, Body: "different notes"}
		}, 0},
		{"partial-asset", func(m *publisherMock) { m.assetStarter = true }, 2},
		{"bad-digest", func(m *publisherMock) { m.mismatchDigest = true }, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := publisherMock{t: t, plan: mockPlan()}
			tc.configure(&m)
			c := publisherHTTP{publisherClient(publisherRoundTrip(m.roundTrip)), "synthetic"}
			if err := c.publish(context.Background(), m.plan); err == nil || m.patches != 0 || m.writes != tc.writes {
				t.Fatalf("unsafe state allowed: err=%v patches=%d writes=%d", err, m.patches, m.writes)
			}
		})
	}
}

func TestPublisherStableReleaseIsNotPreview(t *testing.T) {
	mock := publisherMock{t: t, plan: mockPlanForTag("v0.7.3")}
	c := publisherHTTP{publisherClient(publisherRoundTrip(mock.roundTrip)), "synthetic"}
	if err := c.publish(context.Background(), mock.plan); err != nil || mock.patches != 1 || mock.release.Draft || mock.release.Prerelease || mock.writes != 7 {
		t.Fatalf("stable release not verified as non-preview: %v", err)
	}
}

func publisherUserDownloadsFixture() releasePlan {
	p := mockPlanForTag("v0.7.25")
	for _, name := range []string{
		"XProxy-Cleanup-0.7.25-x64.bat",
	} {
		raw := []byte("fixture " + name)
		digest := sha256.Sum256(raw)
		p.files = append(p.files, releaseFile{name, raw, "sha256:" + hex.EncodeToString(digest[:])})
	}
	return p
}

func TestPublisherDownloadLinksAndTechnicalSection(t *testing.T) {
	notes := filepath.Join(t.TempDir(), "notes.md")
	writeFixture(t, notes, []byte("Сначала сделайте резервную копию.\n"))
	want := publisherUserDownloadsFixture()
	planned, err := releasePlanWithNotes(want, notes)
	if err != nil {
		t.Fatal(err)
	}
	top, details, ok := strings.Cut(planned.body, "<details>\n")
	if !ok || !strings.HasPrefix(top, "## Скачать для Windows x64\n") || !strings.Contains(top, "Сначала сделайте резервную копию.") {
		t.Fatal(planned.body)
	}
	const base = "https://github.com/dany132/XProxy/releases/download/v0.7.25/"
	for _, pair := range []struct{ label, name string }{
		{"Портативная версия", "XProxy-0.7.25-x64.exe"},
		{"Полная очистка (.bat)", "XProxy-Cleanup-0.7.25-x64.bat"},
	} {
		if !strings.Contains(top, "["+pair.label+"]("+base+pair.name+")") {
			t.Fatalf("missing public download: %v", pair)
		}
	}
	for _, name := range []string{"xproxy-update-windows-amd64.json", "xproxy-update-windows-amd64.json.sig", "LICENSE", "THIRD_PARTY.md"} {
		if strings.Contains(top, base+name+")") || !strings.Contains(details, base+name+")") {
			t.Fatalf("technical link not collapsed: %s", name)
		}
	}
	if strings.Contains(planned.body, ".zip") || strings.Contains(planned.body, "XProxy-Setup-") || !strings.Contains(details, "SHA-256 BAT: "+printableDigest(want.files[len(want.files)-1].digest)) ||
		!strings.Contains(details, "</details>\n\n<!-- xproxy-release-publisher:v1 sha256:") {
		t.Fatal(planned.body)
	}
	// The five-asset plan is checked before the package is built. It must
	// not present a broken link to an asset that has not been verified yet.
	ordinary := want
	ordinary.files = ordinary.files[:len(ordinary.files)-1]
	plannedOrdinary, err := releasePlanWithNotes(ordinary, notes)
	if err != nil || strings.Contains(plannedOrdinary.body, ".bat)") || plannedOrdinary.body == planned.body {
		t.Fatalf("phantom BAT link: %v", err)
	}
	old, err := releasePlanWithNotes(mockPlanForTag("v0.7.24"), notes)
	if err != nil || strings.Contains(old.body, "<details>") || !strings.HasPrefix(old.body, "Сначала сделайте резервную копию.") {
		t.Fatalf("legacy publisher metadata changed: %v", err)
	}
}

func TestPublisherChecksLabelsAndURLsBeforeAndAfterPublish(t *testing.T) {
	p := publisherUserDownloadsFixture()
	mock := publisherMock{t: t, plan: p}
	c := publisherHTTP{publisherClient(publisherRoundTrip(mock.roundTrip)), "synthetic"}
	if err := c.publish(context.Background(), p); err != nil || mock.patches != 1 || len(mock.release.Assets) != 6 {
		t.Fatalf("new release metadata was not verified: %v", err)
	}
	for _, a := range mock.release.Assets {
		switch a.Name {
		case "XProxy-0.7.25-x64.exe", "XProxy-Cleanup-0.7.25-x64.bat":
			if a.Label == "" || !strings.HasSuffix(a.BrowserDownloadURL, "/v0.7.25/"+a.Name) {
				t.Fatalf("would change the visible name or direct URL: %+v", a)
			}
		default:
			if a.Label != "" {
				t.Fatalf("service asset was unexpectedly renamed: %+v", a)
			}
		}
	}
	for _, field := range []string{"label", "URL"} {
		t.Run(field, func(t *testing.T) {
			m := publisherMock{t: t, plan: p, badDownloadPresentation: field}
			client := publisherHTTP{publisherClient(publisherRoundTrip(m.roundTrip)), "synthetic"}
			if err := client.publish(context.Background(), p); err == nil || !m.release.Draft || m.patches != 0 {
				t.Fatalf("changed %s must leave draft unpublished", field)
			}
		})
	}
	asset := &mock.release.Assets[2]
	asset.Label = "Изменено на сервере"
	writes := mock.writes
	if err := c.publish(context.Background(), p); err == nil || mock.writes != writes {
		t.Fatal("publisher replaced or accepted a changed published asset")
	}
}

func TestPublisherResumeDraftUntaggedURLAndVerifyPublicURL(t *testing.T) {
	p := publisherUserDownloadsFixture()
	mock := publisherMock{t: t, plan: p, useUntaggedDraftURL: true}
	mock.release = &githubRelease{ID: 31, Tag: p.tag, Target: p.commit, Draft: true, Prerelease: p.preview, Name: p.title, Body: p.body}
	for _, existing := range p.files[:3] {
		mock.release.Assets = append(mock.release.Assets, githubAsset{
			Name: existing.name, State: "uploaded", Digest: existing.digest, Size: int64(len(existing.data)),
			Label: releaseAssetLabel(p, existing.name), BrowserDownloadURL: fixtureReleaseUntaggedURL(existing.name),
		})
	}
	c := publisherHTTP{publisherClient(publisherRoundTrip(mock.roundTrip)), "synthetic"}
	if err := c.publish(context.Background(), p); err != nil || mock.writes != 4 || mock.patches != 1 {
		t.Fatalf("resume unexpectedly rewrote existing assets or failed: writes=%d patches=%d err=%v", mock.writes, mock.patches, err)
	}
	for i := range mock.release.Assets {
		a := &mock.release.Assets[i]
		if a.Label == "" {
			continue
		}
		a.BrowserDownloadURL = fixtureReleaseUntaggedURL(a.Name)
		if err := c.publish(context.Background(), p); err == nil || mock.writes != 4 {
			t.Fatal("published untagged alias should be rejected without additional writes")
		}
		return
	}
	t.Fatal("no user download asset to test")
}

func fixtureReleaseUntaggedURL(name string) string {
	return "https://github.com/dany132/XProxy/releases/download/untagged-d3b27ba27917af82b359/" + name
}

func TestPublisherDraftURLRejectsForeignOrMalformedValues(t *testing.T) {
	p := publisherUserDownloadsFixture()
	want := p.files[2]
	good := githubAsset{Name: want.name, Label: releaseAssetLabel(p, want.name), State: "uploaded", Digest: want.digest, Size: int64(len(want.data))}
	alias := fixtureReleaseUntaggedURL(want.name)
	good.BrowserDownloadURL = alias
	if good.Label == "" || !verifyReleaseAsset(p, want, good, true) || verifyReleaseAsset(p, want, good, false) {
		t.Fatal("private untagged alias accepted outside draft or rejected inside draft")
	}
	for _, u := range []string{
		alias + "?x=y", alias + "#x", alias + "/other", strings.Replace(alias, "untagged-d3b27ba27917af82b359", "untagged-deadbeef", 1),
		strings.Replace(alias, "github.com", "github.com.evil.example", 1), strings.Replace(alias, "github.com", "user@github.com", 1),
		strings.Replace(alias, "/dany132/XProxy/", "/other/XProxy/", 1), strings.Replace(alias, want.name, "different.exe", 1),
		strings.Replace(alias, "untagged-d3b27ba27917af82b359", "v0.7.24", 1),
	} {
		got := good
		got.BrowserDownloadURL = u
		if verifyReleaseAsset(p, want, got, true) {
			t.Errorf("accepted mismatching draft URL %q", u)
		}
	}
	for _, corrupt := range []func(*githubAsset){
		func(a *githubAsset) { a.Digest = "sha256:wrong" },
		func(a *githubAsset) { a.Size++ },
		func(a *githubAsset) { a.State = "starter" },
		func(a *githubAsset) { a.Label = "wrong" },
		func(a *githubAsset) { a.Name = "wrong.exe" },
	} {
		got := good
		corrupt(&got)
		if verifyReleaseAsset(p, want, got, true) {
			t.Errorf("accepted changed draft asset metadata %+v", got)
		}
	}
}

func TestPublisherRequiresCurrentSignedCleanup(t *testing.T) {
	current := mockPlanForTag("v" + cleanupVersion)
	if !requiresReleaseCleanup(current) ||
		requiresReleaseCleanup(mockPlanForTag("v0.7.29")) ||
		requiresReleaseCleanup(mockPlanForTag("v"+cleanupVersion+"-preview.1")) {
		t.Fatalf("manual cleanup release gate does not match the current stable version %q", cleanupVersion)
	}
	found := false
	for _, d := range releasePrimaryDownloads(current) {
		if d.name == cleanupBatName() {
			found = true
			if !strings.HasSuffix(releaseAssetDownloadURL(current, d.name), "/v"+cleanupVersion+"/"+cleanupBatName()) {
				t.Fatal("current clean-up download link mismatch")
			}
		} else if releaseSetupOnly(cleanupVersion) != strings.Contains(d.name, "Setup") {
			t.Fatal("wrong download shape for the current stable release")
		}
	}
	if !found {
		t.Fatal("manual cleanup asset not listed")
	}
}

func TestSetupOnlyPublisherExposesOnlyInstallerAndManualBAT(t *testing.T) {
	plan := mockPlanForTag("v0.7.31")
	downloads := releasePrimaryDownloads(plan)
	if len(downloads) != 2 || downloads[0].name != setupAssetName("0.7.31") || downloads[1].name != releaseBATAssetName(plan) ||
		releaseAssetLabel(plan, assetName("0.7.31")) != "" ||
		releaseAssetLabel(plan, manifestName) != "" || releaseAssetLabel(plan, signatureName) != "" {
		t.Fatalf("unexpected setup-only links/labels: %+v", downloads)
	}
}

func TestSetupOnlyPublisherEnglishPrimaryLinksFrom032(t *testing.T) {
	old := releasePrimaryDownloads(mockPlanForTag("v0.7.31"))
	if len(old) != 2 || old[0].label != "\u0423\u0441\u0442\u0430\u043d\u043e\u0432\u0449\u0438\u043a XProxy" ||
		old[1].label != "\u041f\u043e\u043b\u043d\u0430\u044f \u043e\u0447\u0438\u0441\u0442\u043a\u0430 (.bat)" {
		t.Fatalf("published 0.7.31 labels changed: %+v", old)
	}
	for _, version := range []string{"0.7.32", "0.7.33"} {
		t.Run(version, func(t *testing.T) {
			p := mockPlanForTag("v" + version)
			setup, bat := setupAssetName(version), releaseBATAssetName(p)
			p.files = []releaseFile{{name: setup}, {name: setup + ".sig"}, {name: manifestName}, {name: signatureName}, {name: bat}}
			d := releasePrimaryDownloads(p)
			if len(d) != 2 || d[0].name != setup || d[0].label != "Setup XProxy" || d[1].name != bat || d[1].label != "Clean XProxy BAT" ||
				releaseAssetLabel(p, setup) != d[0].label || releaseAssetLabel(p, bat) != d[1].label ||
				releaseAssetLabel(p, setup+".sig") != "" || releaseAssetLabel(p, assetName(version)) != "" {
				t.Fatalf("wrong setup-only download labels: %+v", d)
			}
			body := releaseDownloadText(p, "Fixture notes.")
			for _, link := range d {
				if !strings.Contains(body, "["+link.label+"]("+releaseAssetDownloadURL(p, link.name)+")") {
					t.Fatalf("missing primary download: %+v", link)
				}
			}
			if strings.Contains(body, "/"+assetName(version)) {
				t.Fatal("an internal package is included in public links")
			}
		})
	}
}
