// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const publisherRepo = "dany132/XProxy"
const publisherOwner = "dany132"
const publisherKey = "3819f52d9a46188144c70db20ed439cfaa4abafb678c6fcd56685ae8d50d2a91"
const publisherCredential = "XProxyReleasePublisher-dany132-XProxy"
const publisherAPI = "https://api.github.com"
const publisherUpload = "https://uploads.github.com"
const publisherPath = "/repos/" + publisherRepo
const publisherMaxJSON = 8 << 20

var githubCommit = regexp.MustCompile("^[0-9a-f]{40}$")
var githubDraftDownloadTag = regexp.MustCompile("^untagged-[0-9a-f]{20}$")
var githubPAT = regexp.MustCompile("^github_pat_[A-Za-z0-9_]{40,244}$")
var sourceFileName = regexp.MustCompile(`^(?:(?:tools/release|internal/setupbundle)/)?[.A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var notesUnsafe = regexp.MustCompile("(?i)github_pat_|gh[opusr]_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xproxy-release-publisher:v1")

type publisherHTTP struct {
	client *http.Client
	token  string
}

type releaseFile struct {
	name   string
	data   []byte
	digest string
}

type releasePlan struct {
	tag, commit, body, title string
	preview                  bool
	files                    []releaseFile // exact public upload inventory
	// Only the separate signed BAT builder/verifier consumes this field.
	// The upload and notes routines use files exclusively.
	localCleanupEXE []byte
}

type gitTreeEntry struct {
	Path string
	Mode string
	Type string
	SHA  string
}

type githubAsset struct {
	Name, State, Digest, Label string
	BrowserDownloadURL         string `json:"browser_download_url"`
	Size                       int64
}

type githubRelease struct {
	ID         int64
	Tag        string `json:"tag_name"`
	Target     string `json:"target_commitish"`
	Draft      bool
	Prerelease bool
	Name       string
	Body       string
	Assets     []githubAsset
}

type githubStatus struct {
	status int
}

func (e githubStatus) Error() string { return fmt.Sprintf("GitHub API returned HTTP %d", e.status) }

func isGithubStatus(err error, status int) bool {
	var v githubStatus
	return errors.As(err, &v) && v.status == status
}

func publisherClient(transport http.RoundTripper) *http.Client {
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		transport = t
	}
	return &http.Client{
		Transport: transport,
		Timeout:   4 * time.Minute,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Production URLs are built at the caller from fixed origins and the pinned
// repository. No server-provided URL, proxy, or redirect gets a credential.
func (p publisherHTTP) request(ctx context.Context, method, origin, endpoint string, query url.Values, body io.Reader, contentType string, out any) error {
	u, err := url.Parse(origin + endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Host != "api.github.com" && u.Host != "uploads.github.com") {
		return errors.New("invalid GitHub API endpoint")
	}
	if u.Host == "api.github.com" && u.Path != "/user" && u.Path != publisherPath && !strings.HasPrefix(u.Path, publisherPath+"/") {
		return errors.New("unexpected repository in GitHub API endpoint")
	}
	if u.Host == "uploads.github.com" && (method != http.MethodPost || !strings.HasPrefix(u.Path, publisherPath+"/releases/")) {
		return errors.New("invalid GitHub asset upload endpoint")
	}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return errors.New("cannot prepare GitHub API request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "XProxy-release-publisher")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return errors.New("GitHub API request did not complete; retry with the same files to reconcile")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		// Do not echo remote error bodies, headers, or presigned URLs.
		return githubStatus{res.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, publisherMaxJSON+1))
	if err != nil || len(raw) > publisherMaxJSON || json.Unmarshal(raw, out) != nil {
		return errors.New("missing or unreadable GitHub API response; retry with the same files to reconcile")
	}
	return nil
}

func (p publisherHTTP) get(ctx context.Context, endpoint string, query url.Values, out any) error {
	return p.request(ctx, http.MethodGet, publisherAPI, endpoint, query, nil, "", out)
}

func (p publisherHTTP) JSON(ctx context.Context, method, endpoint string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return p.request(ctx, method, publisherAPI, endpoint, nil, bytes.NewReader(b), "application/json", out)
}

func (p publisherHTTP) checkAuth(ctx context.Context) error {
	if !githubPAT.MatchString(p.token) {
		return errors.New("Windows credential must contain a fine-grained GitHub token")
	}
	var me struct{ Login string }
	if err := p.get(ctx, "/user", nil, &me); err != nil {
		return fmt.Errorf("authenticate GitHub account: %w", err)
	}
	if !strings.EqualFold(me.Login, publisherOwner) {
		return errors.New("GitHub token did not authenticate the expected dany132 account")
	}
	var repo struct {
		FullName    string `json:"full_name"`
		Permissions struct{ Push bool }
		Archived    bool
	}
	if err := p.get(ctx, publisherPath, nil, &repo); err != nil {
		return fmt.Errorf("verify GitHub repository access: %w", err)
	}
	if repo.FullName != publisherRepo || repo.Archived || !repo.Permissions.Push {
		return errors.New("GitHub did not report push access to the expected active XProxy repository")
	}
	return nil
}

func releaseReadFile(dir, name string, max int64) ([]byte, error) {
	file := filepath.Join(dir, filepath.FromSlash(name))
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > max {
		return nil, fmt.Errorf("missing, non-regular or oversized release input: %s", name)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("cannot open release input: %s", name)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, fmt.Errorf("release input changed while opening: %s", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) != st.Size() {
		return nil, fmt.Errorf("cannot read complete release input: %s", name)
	}
	return data, nil
}

func signedReleasePlan(source, dist, commit, notes string, pub ed25519.PublicKey) (releasePlan, error) {
	var plan releasePlan
	if !githubCommit.MatchString(commit) {
		return plan, errors.New("use the exact lowercase 40-character GitHub source commit SHA")
	}
	s, err := filepath.Abs(source)
	if err != nil {
		return plan, err
	}
	d, err := filepath.Abs(dist)
	if err != nil {
		return plan, err
	}
	s, err = filepath.EvalSymlinks(s)
	if err != nil {
		return plan, err
	}
	d, err = filepath.EvalSymlinks(d)
	if err != nil {
		return plan, err
	}
	if containsPath(s, d) || containsPath(d, s) {
		return plan, errors.New("release source and signed output folders must be separate")
	}
	raw, err := releaseReadFile(d, manifestName, 8192)
	if err != nil {
		return plan, err
	}
	proof, err := releaseReadFile(d, signatureName, ed25519.SignatureSize*2+2)
	if err != nil {
		return plan, err
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(proof)))
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, raw, sig) {
		return plan, errors.New("release manifest signature is missing or not signed by the trusted XProxy key")
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.Decode(new(any)) != io.EOF ||
		m.Repo != publisherRepo || !canonicalVersion.MatchString(m.Version) || m.Asset != assetName(m.Version) ||
		m.OS != "windows" || m.Arch != "amd64" || m.Size < 1024 || m.Size > maxExeSize || len(m.SHA256) != 64 || releaseGitHubPortable(m.Version) {
		return plan, errors.New("invalid or unexpected signed XProxy release manifest")
	}
	versionSource, err := releaseReadFile(s, "app_version.go", 8192)
	if err != nil {
		return plan, err
	}
	versions := versionDeclaration.FindAllSubmatch(versionSource, -1)
	if len(versions) != 1 || string(versions[0][1]) != m.Version {
		return plan, errors.New("staged source declares a different XProxy version")
	}
	names := map[string]bool{manifestName: true, signatureName: true, m.Asset: true, "LICENSE": true, "THIRD_PARTY.md": true}
	// The old Setup policy is based on historical staged source presence;
	// every Setup-only release requires the signed complete Setup bundle.
	setupOnly := releaseSetupOnly(m.Version)
	hasSetup := setupOnly
	if !releasePortableOnly(m.Version) {
		_, setupSrcErr := os.Lstat(filepath.Join(s, "tools", "release", "setup.go"))
		if setupSrcErr != nil && (setupOnly || !errors.Is(setupSrcErr, os.ErrNotExist)) {
			return plan, setupSrcErr
		}
		hasSetup = setupSrcErr == nil
	}
	setup := setupAssetName(m.Version)
	if hasSetup {
		names[setup], names[setup+".sig"] = true, true
	}
	entries, err := os.ReadDir(d)
	if err != nil || len(entries) != len(names) {
		return plan, errors.New("release output does not contain exactly the expected files")
	}
	for _, entry := range entries {
		if !names[entry.Name()] || !entry.Type().IsRegular() {
			return plan, errors.New("release output contains an unexpected file or directory")
		}
	}
	exe, err := releaseReadFile(d, m.Asset, maxExeSize)
	if err != nil {
		return plan, err
	}
	digest := sha256.Sum256(exe)
	if int64(len(exe)) != m.Size || hex.EncodeToString(digest[:]) != m.SHA256 {
		return plan, errors.New("release executable size or SHA-256 does not match signed manifest")
	}
	peFile, err := pe.NewFile(bytes.NewReader(exe))
	if err != nil || peFile.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return plan, errors.New("release executable is not a Windows x64 PE")
	}
	if hdr, ok := peFile.OptionalHeader.(*pe.OptionalHeader64); !ok || hdr.Subsystem != 2 {
		return plan, errors.New("release executable is not a Windows GUI PE")
	}
	if !bytes.Contains(exe, []byte(publisherRepo)) || !bytes.Contains(exe, []byte(hex.EncodeToString(pub))) || !bytes.Contains(exe, []byte(m.Version)) {
		return plan, errors.New("release executable is missing the expected repository, public update key or version")
	}
	plan = releasePlan{
		tag: "v" + m.Version, commit: commit, title: "XProxy " + m.Version,
		preview: strings.Contains(m.Version, "-preview."),
	}
	appendFile := func(name string, data []byte) {
		h := sha256.Sum256(data)
		plan.files = append(plan.files, releaseFile{name, data, "sha256:" + hex.EncodeToString(h[:])})
	}
	for _, name := range []string{"LICENSE", "THIRD_PARTY.md"} {
		b, err := releaseReadFile(d, name, 1<<20)
		if err != nil {
			return releasePlan{}, err
		}
		staged, err := releaseReadFile(s, name, 1<<20)
		if err != nil || !bytes.Equal(b, staged) {
			return releasePlan{}, fmt.Errorf("release license does not match staged source: %s", name)
		}
		appendFile(name, b)
	}
	if setupOnly {
		plan.localCleanupEXE = exe
	} else {
		appendFile(m.Asset, exe)
	}
	appendFile(manifestName, raw)
	appendFile(signatureName, proof)
	if hasSetup {
		b, err := releaseReadFile(d, setup, 2*maxExeSize+(16<<10))
		if err != nil {
			return releasePlan{}, err
		}
		proofSetup, err := releaseReadFile(d, setup+".sig", 256)
		if err != nil {
			return releasePlan{}, err
		}
		if err := verifySetupArtifact(m.Repo, m.Version, b, proofSetup, exe, raw, proof, pub); err != nil {
			return releasePlan{}, err
		}
		appendFile(setup, b)
		appendFile(setup+".sig", proofSetup)
	}
	return releasePlanWithNotes(plan, notes)
}

type releaseDownload struct {
	name, label, detail string
}

func showReleaseDownloads(plan releasePlan) bool {
	// Preserve the exact descriptions and metadata of already published releases.
	v := strings.TrimPrefix(plan.tag, "v")
	return !plan.preview && (releasePortableOnly(v) || releaseSetupOnly(v) || releaseGitHubPortable(v))
}

func releaseBATAssetName(plan releasePlan) string {
	return "XProxy-Cleanup-" + strings.TrimPrefix(plan.tag, "v") + "-x64.bat"
}

func releasePrimaryDownloads(plan releasePlan) []releaseDownload {
	if !showReleaseDownloads(plan) {
		return nil
	}
	v := strings.TrimPrefix(plan.tag, "v")
	if releaseGitHubPortable(v) {
		name := assetName(v)
		main := []releaseDownload{{name, name, "переносное приложение Windows x64, установщик не нужен"}}
		if releaseHasPortableReset(v) {
			main = append(main, releaseDownload{portableResetName, portableResetName, "ручная диагностика и удаление; для обновления не запускайте"})
		}
		return main
	}
	main := releaseDownload{assetName(v), "Портативная версия", "один EXE, запускается из любой обычной папки, в том числе с рабочего стола"}
	if releaseSetupOnly(v) {
		main = releaseDownload{setupAssetName(v), "Установщик XProxy", "скачайте и запустите в Windows; не запускайте BAT при обычном обновлении"}
	}
	downloads := []releaseDownload{main, {releaseBATAssetName(plan), "Полная очистка (.bat)", "отдельный ручной запуск; удаляет настройки и профили XProxy"}}
	// Keep the labels of existing releases byte-for-byte unchanged.
	if releaseAtLeast(v, 32) {
		downloads[0].label = "Setup XProxy"
		downloads[1].label = "Clean XProxy BAT"
	}
	return downloads
}

func releaseAssetLabel(plan releasePlan, name string) string {
	for _, d := range releasePrimaryDownloads(plan) {
		if d.name == name {
			return d.label
		}
	}
	return ""
}

func releaseAssetDownloadURL(plan releasePlan, name string) string {
	return "https://github.com/" + publisherRepo + "/releases/download/" + url.PathEscape(plan.tag) + "/" + url.PathEscape(name)
}

func releaseDraftDownloadURL(name, value string) bool {
	// GitHub assigns a private draft alias while the public tag does not
	// exist. It will replace this path on publication. No foreign host,
	// asset name, query string or arbitrary ref is accepted here.
	path, ok := strings.CutPrefix(value, "https://github.com/"+publisherRepo+"/releases/download/")
	if !ok {
		return false
	}
	alias, file, ok := strings.Cut(path, "/")
	return ok && githubDraftDownloadTag.MatchString(alias) && file == url.PathEscape(name)
}

func verifyReleaseAsset(plan releasePlan, want releaseFile, got githubAsset, draft bool) bool {
	if got.Name != want.name || got.State != "uploaded" || got.Digest != want.digest || got.Size != int64(len(want.data)) {
		return false
	}
	if label := releaseAssetLabel(plan, want.name); label != "" || releaseGitHubPortable(strings.TrimPrefix(plan.tag, "v")) {
		return got.Label == label && (got.BrowserDownloadURL == releaseAssetDownloadURL(plan, want.name) ||
			draft && releaseDraftDownloadURL(want.name, got.BrowserDownloadURL))
	}
	return true
}

func printableDigest(digest string) string {
	return fmt.Sprintf("`%s`", strings.TrimPrefix(digest, "sha256:"))
}

func releaseDownloadText(plan releasePlan, notes string) string {
	downloads := releasePrimaryDownloads(plan)
	if len(downloads) == 0 {
		return notes
	}
	files := make(map[string]bool, len(plan.files))
	for _, f := range plan.files {
		files[f.name] = true
	}
	var b strings.Builder
	b.WriteString("## Скачать для Windows x64\n\n")
	for _, d := range downloads {
		if files[d.name] {
			fmt.Fprintf(&b, "- **[%s](%s)** — %s.\n", d.label, releaseAssetDownloadURL(plan, d.name), d.detail)
			delete(files, d.name)
		}
	}
	b.WriteString("\n")
	b.WriteString(notes)
	if releaseGitHubPortable(strings.TrimPrefix(plan.tag, "v")) {
		return b.String()
	}
	b.WriteString("\n\n<details>\n<summary>Служебные файлы: подписи, контрольные суммы и лицензии</summary>\n\n")
	b.WriteString("Для запуска XProxy отдельно скачивать их не нужно. Они остаются доступны в списке Assets; программа использует подписанный манифест для проверки обновлений.\n\n")
	for _, f := range plan.files {
		if files[f.name] {
			fmt.Fprintf(&b, "- [%s](%s)\n", f.name, releaseAssetDownloadURL(plan, f.name))
		} else if f.name == releaseBATAssetName(plan) {
			fmt.Fprintf(&b, "\nSHA-256 BAT: %s. Подпись Ed25519 входит в файл BAT.\n\n", printableDigest(f.digest))
		}
	}
	b.WriteString("\n</details>")
	return b.String()
}

func releasePlanWithNotes(plan releasePlan, notes string) (releasePlan, error) {
	b, err := releaseReadFile(filepath.Dir(notes), filepath.Base(notes), 64<<10)
	if err != nil || !utf8.Valid(b) || notesUnsafe.Match(b) || strings.TrimSpace(string(b)) == "" {
		return releasePlan{}, errors.New("release notes are empty, malformed or include prohibited secret markers")
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s\n", publisherRepo, plan.tag, plan.commit)
	for _, f := range plan.files {
		fmt.Fprintf(h, "%s\n%s\n", f.name, f.digest)
	}
	h.Write(b)
	body := strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
	if showReleaseDownloads(plan) {
		body = releaseDownloadText(plan, body)
		fmt.Fprintln(h, "release-downloads:v1")
		fmt.Fprintln(h, body)
	}
	plan.body = body + "\n\n<!-- xproxy-release-publisher:v1 sha256:" + hex.EncodeToString(h.Sum(nil)) + " -->"
	return plan, nil
}

func stagedBlobs(source string) (map[string]string, error) {
	list, err := releaseReadFile(source, "tools/release/source-files.txt", 1<<20)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string)
	for _, name := range strings.Split(strings.ReplaceAll(string(list), "\r\n", "\n"), "\n") {
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		if !sourceFileName.MatchString(name) || strings.Contains(name, "..") || len(names) >= 1024 {
			return nil, errors.New("unexpected path in public source allowlist")
		}
		if _, exists := names[name]; exists {
			return nil, errors.New("duplicate file in public source allowlist")
		}
		names[name] = ""
	}
	for _, required := range []string{"app_version.go", "tools/release/source-files.txt", "LICENSE", "THIRD_PARTY.md"} {
		if _, ok := names[required]; !ok {
			return nil, errors.New("required file missing from public source allowlist")
		}
	}
	err = filepath.WalkDir(source, func(full string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errors.New("unable to read staged source directory")
		}
		rel, err := filepath.Rel(source, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && rel != "tools" && rel != "tools/release" && rel != "internal" && rel != "internal/setupbundle" {
				return errors.New("staged source has an unexpected directory; use stage-public.ps1")
			}
			return nil
		}
		if _, ok := names[rel]; !ok || !d.Type().IsRegular() {
			return errors.New("staged source has an unexpected file; use stage-public.ps1")
		}
		b, err := releaseReadFile(source, rel, 2<<20)
		if err != nil {
			return err
		}
		h := sha1.New() // Git object identity, not a cryptographic trust decision.
		fmt.Fprintf(h, "blob %d%c", len(b), 0)
		h.Write(b)
		names[rel] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, hash := range names {
		if hash == "" {
			return nil, errors.New("an allowlisted public source file is missing")
		}
	}
	return names, nil
}

func (p publisherHTTP) verifySource(ctx context.Context, source, commit string) error {
	local, err := stagedBlobs(source)
	if err != nil {
		return err
	}
	var c struct {
		SHA    string
		Commit struct{ Tree struct{ SHA string } }
	}
	if err := p.get(ctx, publisherPath+"/commits/"+commit, nil, &c); err != nil {
		return fmt.Errorf("verify target commit: %w", err)
	}
	if c.SHA != commit || !githubCommit.MatchString(c.Commit.Tree.SHA) {
		return errors.New("GitHub did not return the exact requested source commit")
	}
	var tree struct {
		SHA       string
		Truncated bool
		Tree      []gitTreeEntry
	}
	if err := p.get(ctx, publisherPath+"/git/trees/"+c.Commit.Tree.SHA, url.Values{"recursive": {"1"}}, &tree); err != nil {
		return fmt.Errorf("verify GitHub source tree: %w", err)
	}
	if tree.SHA != c.Commit.Tree.SHA || tree.Truncated {
		return errors.New("GitHub source tree is incomplete")
	}
	for _, entry := range tree.Tree {
		if entry.Type == "tree" {
			continue
		}
		hash, ok := local[entry.Path]
		if !ok || entry.Type != "blob" || entry.Mode != "100644" || hash != entry.SHA {
			return errors.New("GitHub commit differs from the clean staged source")
		}
		delete(local, entry.Path)
	}
	if len(local) != 0 {
		return errors.New("GitHub commit is missing staged source files")
	}
	return nil
}

func (p publisherHTTP) verifyExistingRef(ctx context.Context, plan releasePlan) error {
	var ref struct {
		Ref    string
		Object struct{ Type, SHA string }
	}
	err := p.get(ctx, publisherPath+"/git/ref/tags/"+plan.tag, nil, &ref)
	if isGithubStatus(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("verify existing Git tag: %w", err)
	}
	if ref.Ref != "refs/tags/"+plan.tag || ref.Object.Type != "commit" || ref.Object.SHA != plan.commit {
		return errors.New("existing tag is not a lightweight tag at the exact requested commit; no replacement")
	}
	return nil
}

func (p publisherHTTP) findRelease(ctx context.Context, tag string) (*githubRelease, error) {
	var hit *githubRelease
	// Find drafts too: get-by-tag is documented for published releases only.
	for i := 1; i <= 20; i++ {
		var page []githubRelease
		if err := p.get(ctx, publisherPath+"/releases", url.Values{"per_page": {"100"}, "page": {fmt.Sprint(i)}}, &page); err != nil {
			return nil, fmt.Errorf("list releases and drafts: %w", err)
		}
		for _, rel := range page {
			if rel.Tag != tag {
				continue
			}
			if hit != nil {
				return nil, errors.New("more than one release or draft matches the specified tag")
			}
			hit = &rel
		}
		if len(page) < 100 {
			return hit, nil
		}
	}
	return nil, errors.New("release listing exceeded the verification limit")
}

func matchRelease(plan releasePlan, release githubRelease, draft bool) (map[string]bool, error) {
	if release.ID < 1 || release.Tag != plan.tag || release.Prerelease != plan.preview || release.Draft != draft ||
		release.Name != plan.title || release.Body != plan.body || (draft && release.Target != plan.commit) {
		return nil, errors.New("release metadata differs from this publisher's exact draft; no replacement")
	}
	local := make(map[string]releaseFile)
	for _, f := range plan.files {
		local[f.name] = f
	}
	present := make(map[string]bool)
	for _, asset := range release.Assets {
		want, ok := local[asset.Name]
		if !ok || present[asset.Name] || !verifyReleaseAsset(plan, want, asset, draft) {
			return nil, errors.New("release has an unexpected, partial or mismatching asset; no replacement")
		}
		present[asset.Name] = true
	}
	if !draft && len(present) != len(plan.files) {
		return nil, errors.New("published release is missing expected assets")
	}
	return present, nil
}

func (p publisherHTTP) verifyPublic(ctx context.Context, plan releasePlan, expectedID int64) error {
	public := publisherHTTP{client: p.client}
	var release githubRelease
	if err := public.get(ctx, publisherPath+"/releases/tags/"+plan.tag, nil, &release); err != nil {
		return fmt.Errorf("verify public release after publish: %w", err)
	}
	if _, err := matchRelease(plan, release, false); err != nil {
		return err
	}
	if release.ID != expectedID {
		return errors.New("public release ID changed; inspect on GitHub")
	}
	var commit struct{ SHA string }
	if err := public.get(ctx, publisherPath+"/commits/"+plan.tag, nil, &commit); err != nil {
		return fmt.Errorf("verify public tag target after publish: %w", err)
	}
	if commit.SHA != plan.commit {
		return errors.New("public release tag points to a different commit")
	}
	if releaseGitHubPortable(strings.TrimPrefix(plan.tag, "v")) && !plan.preview {
		var latest githubRelease
		if err := public.get(ctx, publisherPath+"/releases/latest", nil, &latest); err != nil {
			return fmt.Errorf("verify latest public release: %w", err)
		}
		if latest.ID != expectedID {
			return errors.New("GitHub latest release differs from the verified portable release")
		}
		if _, err := matchRelease(plan, latest, false); err != nil {
			return err
		}
	}
	return nil
}

func (p publisherHTTP) publish(ctx context.Context, plan releasePlan) error {
	if err := p.verifyExistingRef(ctx, plan); err != nil {
		return err
	}
	r, err := p.findRelease(ctx, plan.tag)
	if err != nil {
		return err
	}
	if r != nil && !r.Draft {
		// Same publication is a safe no-op; never mutate an existing release.
		return p.verifyPublic(ctx, plan, r.ID)
	}
	if r == nil {
		r = &githubRelease{}
		if err := p.JSON(ctx, http.MethodPost, publisherPath+"/releases", map[string]any{
			"tag_name": plan.tag, "target_commitish": plan.commit, "name": plan.title, "body": plan.body,
			"draft": true, "prerelease": plan.preview, "make_latest": "false",
		}, r); err != nil {
			return fmt.Errorf("create draft release: %w", err)
		}
	}
	present, err := matchRelease(plan, *r, true)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("%s/releases/%d", publisherPath, r.ID)
	for _, want := range plan.files {
		if present[want.name] {
			continue
		}
		var asset githubAsset
		q := url.Values{"name": {want.name}}
		if label := releaseAssetLabel(plan, want.name); label != "" {
			q.Set("label", label)
		}
		if err := p.request(ctx, http.MethodPost, publisherUpload, path+"/assets", q, bytes.NewReader(want.data), "application/octet-stream", &asset); err != nil {
			return fmt.Errorf("upload %s to release draft (rerun to reconcile): %w", want.name, err)
		}
		if !verifyReleaseAsset(plan, want, asset, true) {
			return fmt.Errorf("GitHub asset verification failed for %s; draft remains unpublished", want.name)
		}
	}
	if err := p.verifyExistingRef(ctx, plan); err != nil {
		return err
	}
	fresh, err := p.findRelease(ctx, plan.tag)
	if err != nil {
		return err
	}
	if fresh == nil || fresh.ID != r.ID || !fresh.Draft {
		return errors.New("release changed during upload; no publication attempted")
	}
	present, err = matchRelease(plan, *fresh, true)
	if err != nil {
		return err
	}
	if len(present) != len(plan.files) {
		return errors.New("files are missing from the release draft; no publication attempted")
	}
	latest := "legacy"
	if plan.preview {
		latest = "false"
	} else if releaseGitHubPortable(strings.TrimPrefix(plan.tag, "v")) {
		latest = "true"
	}
	var published githubRelease
	if err := p.JSON(ctx, http.MethodPatch, path, map[string]any{"draft": false, "make_latest": latest}, &published); err != nil {
		return fmt.Errorf("publish verified draft (rerun to reconcile): %w", err)
	}
	if published.ID != r.ID {
		return errors.New("GitHub returned an unexpected release after publish")
	}
	return p.verifyPublic(ctx, plan, r.ID)
}

func requiresReleaseCleanup(plan releasePlan) bool {
	return !plan.preview && !releaseGitHubPortable(strings.TrimPrefix(plan.tag, "v")) && plan.tag == "v"+cleanupVersion
}

func runPublisher(args []string, out io.Writer, transport http.RoundTripper, auth func() (string, error)) error {
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var source, dist, commit, notes, manualCleanup, expectedSHA string
	var dry bool
	if cmd == "publish" {
		fs.StringVar(&source, "source", "", "clean allowlisted source directory used to build the release")
		fs.StringVar(&dist, "dist", "", "Windows x64 release directory")
		fs.StringVar(&commit, "commit", "", "exact GitHub source commit SHA")
		fs.StringVar(&notes, "notes", "", "UTF-8 release notes file")
		fs.StringVar(&manualCleanup, "cleanup-package", "", "historical signed manual cleanup BAT only")
		fs.StringVar(&expectedSHA, "sha256", "", "SHA-256 printed by the audited portable build (0.7.34+)")
		fs.BoolVar(&dry, "check", false, "validate credentials, release files, and source without GitHub writes")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("use named release options only")
	}
	var plan releasePlan
	if cmd == "publish" {
		if source == "" || dist == "" || commit == "" || notes == "" {
			return errors.New("provide explicit -source, -dist, -commit and -notes")
		}
		version, err := releaseSourceVersion(source)
		if err != nil {
			return err
		}
		pub, _ := hex.DecodeString(publisherKey)
		if releaseGitHubPortable(version) {
			if manualCleanup != "" {
				return errors.New("portable releases use their own verified assets; omit -cleanup-package")
			}
			plan, err = portableReleasePlan(source, dist, commit, notes, expectedSHA)
		} else {
			if expectedSHA != "" {
				return errors.New("-sha256 is only for the new portable release contract")
			}
			plan, err = signedReleasePlan(source, dist, commit, notes, pub)
		}
		if err != nil {
			return err
		}
		if requiresReleaseCleanup(plan) && manualCleanup == "" {
			return fmt.Errorf("XProxy %s requires its separately signed manual cleanup BAT", cleanupVersion)
		}
		if manualCleanup != "" {
			extra, err := cleanupExtraReleaseFiles(plan, manualCleanup, pub)
			if err != nil {
				return err
			}
			if requiresReleaseCleanup(plan) && (len(extra) != 1 || extra[0].name != releaseBATAssetName(plan)) {
				return fmt.Errorf("XProxy %s requires exactly one separately signed BAT", cleanupVersion)
			}
			plan.files = append(plan.files, extra...)
			plan, err = releasePlanWithNotes(plan, notes)
			if err != nil {
				return err
			}
		}
	}
	token, err := auth()
	if err != nil {
		return err
	}
	p := publisherHTTP{publisherClient(transport), token}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if err := p.checkAuth(ctx); err != nil {
		return err
	}
	if cmd == "check-auth" {
		fmt.Fprintln(out, "Authenticated as "+publisherOwner+"; GitHub reports push access to "+publisherRepo+". No writes performed; token Contents write was not exercised.")
		return nil
	}
	if err := p.verifySource(ctx, source, commit); err != nil {
		return err
	}
	if dry {
		if err := p.verifyExistingRef(ctx, plan); err != nil {
			return err
		}
		r, err := p.findRelease(ctx, plan.tag)
		if err != nil {
			return err
		}
		if r != nil {
			if _, err := matchRelease(plan, *r, r.Draft); err != nil {
				return err
			}
			if !r.Draft {
				if err := p.verifyPublic(ctx, plan, r.ID); err != nil {
					return err
				}
			}
		}
		fmt.Fprintf(out, "Verified release files, repository and exact commit for %s. No writes performed.\n", plan.tag)
		return nil
	}
	if err := p.publish(ctx, plan); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Public release verified: https://github.com/"+publisherRepo+"/releases/tag/"+plan.tag)
	return err
}
