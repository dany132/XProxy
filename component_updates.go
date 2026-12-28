package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Repositories are fixed, not user-provided. A version check never downloads code.
const (
	xrayRepo              = "XTLS/Xray-core"
	filterRepo            = "wiresock/ProxiFyre"
	xrayWindowsAsset      = "Xray-windows-64.zip"
	embeddedXrayVersion   = "26.11.9"
	embeddedFilterVersion = "2.11.0"
	maxComponentMetadata  = 2 << 20
	maxCoreArchiveBytes   = 64 << 20
)

type releaseVersion [3]uint64

var stableVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func parseReleaseVersion(s string) (releaseVersion, bool) {
	var v releaseVersion
	m := stableVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.ParseUint(m[i+1], 10, 32)
	}
	return v, true
}
func (v releaseVersion) newerThan(o releaseVersion) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] > o[i]
		}
	}
	return false
}

type componentAsset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}
type componentRelease struct {
	Tag        string           `json:"tag_name"`
	Page       string           `json:"html_url"`
	Draft      bool             `json:"draft"`
	Prerelease bool             `json:"prerelease"`
	Assets     []componentAsset `json:"assets"`
}

type componentUpdate struct {
	Current, Latest string
	Package         componentAsset
	FilterZIPReady  bool // official x64 ZIP confirmed by metadata; not installed
	Found           bool
	Issue           string
	Source          string
}

func (a componentAsset) sha256() ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	if !strings.HasPrefix(a.Digest, "sha256:") || len(a.Digest) != 7+sha256.Size*2 {
		return out, false
	}
	b, e := hex.DecodeString(a.Digest[7:])
	if e != nil {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

func (u componentUpdate) installable() bool {
	_, ok := u.Package.sha256()
	return u.Found && u.Package.Name == xrayWindowsAsset && u.Package.Size > 0 && u.Package.Size <= maxCoreArchiveBytes && ok
}

// These are display conclusions only. Package installation still goes through
// the existing download, SHA-256, platform, version and execution checks.
func componentOfferSummary(repo string, u componentUpdate) string {
	switch {
	case u.Issue != "":
		return "Не удалось проверить (" + u.Issue + ")"
	case u.Latest == "":
		return "Официальный выпуск не подтверждён"
	case u.Current == "":
		return "Официальный выпуск " + u.Latest + "; сравнение с установленной версией недоступно"
	case !u.Found:
		return "Официальный выпуск " + u.Latest + "; новее текущей версии нет"
	case repo == xrayRepo && u.installable():
		return "Официальный выпуск " + u.Latest + "; есть Windows x64 ZIP с SHA-256, совместимость проверяется при подготовке"
	case repo == filterRepo && validFilterZipMetadata(u):
		return "Доступно обновление до " + u.Latest
	default:
		return "Официальный выпуск " + u.Latest + "; подходящий проверяемый пакет не подтверждён"
	}
}

func releaseURL(raw, repo, suffix string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return false
	}
	expected := "/" + repo + suffix
	return len(u.Path) == len(expected) && strings.EqualFold(u.Path[:len(repo)+1], "/"+repo) && u.Path[len(repo)+1:] == suffix
}

func githubComponentClient(download bool) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // neither upload settings nor borrow a private proxy environment
	t.TLSHandshakeTimeout = 6 * time.Second
	t.ResponseHeaderTimeout = 10 * time.Second
	t.DisableKeepAlives = true
	timeout := 13 * time.Second
	if download {
		timeout = 10 * time.Minute
		t.ResponseHeaderTimeout = 30 * time.Second
	}
	return &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !download || len(via) > 4 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Port() != "" || r.URL.Fragment != "" {
			return http.ErrUseLastResponse
		}
		switch strings.ToLower(r.URL.Host) {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		default:
			return http.ErrUseLastResponse
		}
	}}
}

type downloadCallbackKey struct{}
type componentProgressReader struct {
	io.Reader
	n, total int64
	report   func(int32)
}

func (r *componentProgressReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.n += int64(n)
	if n > 0 {
		r.report(int32(min(100, r.n*100/r.total)))
	}
	return n, err
}
func readComponentResponse(ctx context.Context, c *http.Client, address string, limit int64, isAPI bool) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if e != nil {
		return nil, fmt.Errorf("неверный адрес источника")
	}
	req.Header.Set("User-Agent", "XProxy-component-check")
	if isAPI {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	rsp, e := c.Do(req)
	if e != nil {
		return nil, componentLifecycleProblem{"GitHub недоступен или истекло время ожидания", componentLifecycleFailure(e)}
	}
	defer rsp.Body.Close()
	switch rsp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, fmt.Errorf("GitHub ограничил запросы; повторите позже")
	default:
		return nil, fmt.Errorf("GitHub ответил HTTP %d", rsp.StatusCode)
	}
	if limit < 1 || rsp.ContentLength > limit {
		return nil, fmt.Errorf("ответ превышает допустимый размер")
	}
	var source io.Reader = rsp.Body
	if report, ok := ctx.Value(downloadCallbackKey{}).(func(int32)); ok && !isAPI && rsp.ContentLength > 0 {
		report(0)
		source = &componentProgressReader{Reader: source, total: rsp.ContentLength, report: report}
		defer report(-1)
	}
	b, e := io.ReadAll(io.LimitReader(source, limit+1))
	if e != nil {
		return nil, componentLifecycleProblem{"не удалось прочитать ответ в допустимом размере", componentLifecycleFailure(e)}
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("не удалось прочитать ответ в допустимом размере")
	}
	return b, nil
}

func getComponentUpdate(ctx context.Context, c *http.Client, repo, current string) componentUpdate {
	out := componentUpdate{Current: current, Source: "https://github.com/" + repo + "/releases"}
	if repo != xrayRepo && repo != filterRepo {
		out.Issue = "источник не поддерживается"
		return out
	}
	b, e := readComponentResponse(ctx, c, "https://api.github.com/repos/"+repo+"/releases/latest", maxComponentMetadata, true)
	if e != nil {
		out.Issue = e.Error()
		return out
	}
	var rel componentRelease
	if e = json.Unmarshal(b, &rel); e != nil || rel.Draft || rel.Prerelease {
		out.Issue = "не удалось подтвердить опубликованный стабильный релиз"
		return out
	}
	v, ok := parseReleaseVersion(rel.Tag)
	if !ok || !releaseURL(rel.Page, repo, "/releases/tag/"+rel.Tag) {
		out.Issue = "источник или номер релиза не удалось подтвердить"
		return out
	}
	version := strings.TrimPrefix(rel.Tag, "v")
	names := []string{xrayWindowsAsset}
	if repo == filterRepo {
		names = []string{"ProxiFyre-" + version + "-win-x64-setup.exe", "ProxiFyre-" + version + "-win-x64.msi", "ProxiFyre-v" + version + "-x64.zip"}
	}
	for _, n := range names {
		for _, a := range rel.Assets {
			if a.Name == n && a.State == "uploaded" && a.Size > 0 && releaseURL(a.URL, repo, "/releases/download/"+rel.Tag+"/"+n) {
				out.Package = a
				break
			}
		}
		if out.Package.Name != "" {
			break
		}
	}
	if out.Package.Name == "" {
		out.Issue = "нет подтверждённого актива Windows x64"
		return out
	}
	out.Latest = version
	if prev, known := parseReleaseVersion(current); known {
		out.Found = v.newerThan(prev)
	}
	if repo == filterRepo && out.Found {
		for _, asset := range rel.Assets {
			candidate := out
			candidate.Package = asset
			if validFilterZipMetadata(candidate) {
				out.FilterZIPReady = true
				break
			}
		}
	}
	return out
}

func fetchVerifiedCore(ctx context.Context, c *http.Client, u componentUpdate) ([]byte, error) {
	observe := componentLifecycle(ctx)
	// Recheck invariants here so even another caller cannot stage an untrusted URL.
	expected, ok := u.Package.sha256()
	version, versionOK := parseReleaseVersion(u.Latest)
	prev, prevOK := parseReleaseVersion(u.Current)
	if !ok || !u.installable() || !versionOK || !prevOK || !version.newerThan(prev) ||
		(!releaseURL(u.Package.URL, xrayRepo, "/releases/download/v"+u.Latest+"/"+xrayWindowsAsset) &&
			!releaseURL(u.Package.URL, xrayRepo, "/releases/download/"+u.Latest+"/"+xrayWindowsAsset)) {
		observe.emit(diagUpdateCore, diagUpdatePackageVerify, diagUpdatePackageUnproven)
		return nil, fmt.Errorf("в официальных метаданных нет допустимого архива с SHA-256")
	}
	observe.emit(diagUpdateCore, diagUpdateDownload, diagUpdateStarted)
	b, e := transferComponent(packageContext(ctx, u.Package.Digest), c, u.Package.URL, u.Package.Size)
	observe.finish(diagUpdateCore, diagUpdateDownload, diagUpdateSucceeded, e)
	if e != nil {
		return nil, e
	}
	if int64(len(b)) != u.Package.Size || sha256.Sum256(b) != expected {
		observe.emit(diagUpdateCore, diagUpdatePackageVerify, diagUpdatePackageUnproven)
		return nil, fmt.Errorf("архив не прошёл проверку размера и SHA-256")
	}
	return b, nil
}

// The two startup workers report independently. Only the window thread owns
// this one-shot notice; manual checks keep their separate UI and commands.
type startupUpdateNotice struct {
	appDone, componentsDone, done          bool
	appVersion, xrayVersion, filterVersion string
}

func (n *startupUpdateNotice) recordApp(version string) {
	if !n.done && !n.appDone {
		n.appDone = true
		n.appVersion = version
	}
}

func (n *startupUpdateNotice) recordComponents(xray, filter string) {
	if !n.done && !n.componentsDone {
		n.componentsDone = true
		n.xrayVersion, n.filterVersion = xray, filter
	}
}

func (n *startupUpdateNotice) take(expired bool) (string, bool) {
	if n.done || (!expired && (!n.appDone || !n.componentsDone)) {
		return "", false
	}
	n.done = true
	var items []string
	if n.appVersion != "" {
		items = append(items, "XProxy "+n.appVersion)
	}
	if n.xrayVersion != "" {
		items = append(items, "Xray "+n.xrayVersion)
	}
	if n.filterVersion != "" {
		items = append(items, "ProxiFyre "+n.filterVersion)
	}
	return strings.Join(items, ", "), true
}

type componentPortKey struct{}

// Scope the route to this operation. Keep the existing TLS, redirect and
// digest checks and never inherit machine proxy settings.
func routedComponentClient(ctx context.Context, download bool) *http.Client {
	c := githubComponentClient(download)
	if port, ok := ctx.Value(componentPortKey{}).(int); ok {
		t := c.Transport.(*http.Transport)
		t.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: "127.0.0.1:" + strconv.Itoa(port)})
	}
	return c
}
