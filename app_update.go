package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"xproxy/internal/setupbundle"
)

// Distribution builds pin the official repository at link time. The public
// key is retained only for verifying historical signed releases and cleanup.
// An unconfigured development build does not request application updates.
var appUpdateRepo = "dany132/XProxy"
var appUpdatePublicKey string

const (
	appUpdateManifestAsset  = "xproxy-update-windows-amd64.json"
	appUpdateSignatureAsset = appUpdateManifestAsset + ".sig"
	appUpdateMaxBinary      = 96 << 20
	appUpdateMaxManifest    = 4096
	appUpdateBinaryTimeout  = 5 * time.Minute
	appUpdateBinaryIdle     = 20 * time.Second
)

var (
	errAppUpdateRateLimited     = errors.New("GitHub временно ограничил запросы на обновление. Повторите позже")
	errAppUpdateDownloadStalled = errors.New("GitHub перестал передавать файл обновления")
	errAppUpdateDownloadTimeout = errors.New("истекло общее время скачивания файла обновления")
	errAppUpdateDownloadBroken  = errors.New("соединение прервалось до окончания скачивания файла обновления")
	errAppUpdateDownloadWrite   = errors.New("не удалось записать файл обновления на диск")
	errAppUpdateDownloadSize    = errors.New("размер файла не соответствует данным выпуска GitHub")
	errAppUpdateSetupRequired   = errors.New("новый XProxy доступен только в виде установщика. Сохраните настройки, закройте переносную копию и скачайте Setup со страницы выпусков XProxy на GitHub")
	errAppUpdateUnconfigured    = errors.New("в этой сборке не настроен канал обновлений XProxy")
	appUpdateRepoPattern        = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
	appUpdateVersionPattern     = regexp.MustCompile("^(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})(?:-preview\\.([1-9][0-9]{0,8}))?$")
	appUpdateDigestPattern      = regexp.MustCompile("^[a-f0-9]{64}$")
	appUpdateSignaturePattern   = regexp.MustCompile("^[a-f0-9]{128}$")
)

type appReleaseVersion [4]int

func parseAppReleaseVersion(s string) (v appReleaseVersion, ok bool) {
	m := appUpdateVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := 0; i < 4; i++ {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	if v[3] == 0 {
		v[3] = 1_000_000_000 // Stable version succeeds any preview of the same version.
	}
	return v, true
}

func appIsNewer(v, current string) bool {
	a, aok := parseAppReleaseVersion(v)
	b, bok := parseAppReleaseVersion(current)
	return aok && bok && slices.Compare(a[:], b[:]) > 0
}

type appReleaseManifest struct {
	Repo    string `json:"repo"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Asset   string `json:"asset"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type appRelease struct {
	appReleaseManifest
	tag                 string
	manifest, signature []byte
	setupSize           int64
	setupSignature      []byte
}

// All releases starting with the 0.7.34 version family are standalone portable
// executables, not Setup bundles. Keep the historical distinction for legacy
// release readers and migration fixtures.
func appReleaseIsGitHubPortable(version string) bool {
	v, ok := parseAppReleaseVersion(version)
	return ok && slices.Compare(v[:3], []int{0, 7, 34}) >= 0
}

func appUpdateRequiresSetup(version string) bool {
	return appIsNewer(version, "0.7.30") && !appReleaseIsGitHubPortable(version)
}

func appUpdateSetupAssetName(v string) string { return "XProxy-Setup-" + v + "-x64.exe" }

func (r appRelease) downloadSize() int64 {
	if appUpdateRequiresSetup(r.Version) {
		return r.setupSize
	}
	return r.Size
}

// Public signed release metadata is not authority to replace anything by
// itself. The Windows transaction re-verifies it against the actual open
// source file, its startup identity, Windows SID and pinned destination.
type appUpdatePortableProof struct{ Manifest, Signature []byte }

type appUpdatePortableProofIdentity struct {
	Size int64
	SHA  [sha256.Size]byte
}

var (
	errAppPortableUpdateProof         = errors.New("Не удалось подтвердить текущую версию XProxy через GitHub")
	errAppPortableUpdateProofTimeout  = errors.New("Истекло время проверки текущей версии XProxy через GitHub")
	errAppPortableUpdateOrigin        = errors.New("Не удалось найти исходный EXE автозапуска XProxy. Запустите свою переносную копию вручную")
	errAppPortableUpdateAccount       = errors.New("Windows не подтвердила обычные права той же учётной записи для замены EXE")
	errAppPortableUpdateLaunchAccount = errors.New("При запуске Windows не подтвердила обычные права той же учётной записи для обновления. Закройте XProxy и запустите исходный EXE снова")
	errAppPortableUpdateLaunchPath    = errors.New("При запуске Windows не подтвердила безопасный доступ к исходному EXE. Закройте XProxy и запустите исходный EXE снова")
	errAppPortableUpdatePath          = errors.New("Windows не подтвердила безопасный доступ к исходному EXE и его папке")
	errAppPortableUpdateRelease       = errors.New("Исходный EXE не совпал с выпуском XProxy")
	errAppPortableUpdateLaunched      = errors.New("Не удалось подтвердить, что исходный EXE не менялся с запуска XProxy. Закройте приложение и запустите исходный EXE снова")
)

func appUpdatePortableFallbackReason(err error) string {
	// Never echo wrapped Windows/network errors here: they can contain
	// paths, account names, proxy credentials or arbitrary response data.
	for _, safe := range []error{
		errAppPortableUpdateProof, errAppPortableUpdateProofTimeout, errAppPortableUpdateOrigin, errAppPortableUpdateAccount,
		errAppPortableUpdateLaunchAccount, errAppPortableUpdateLaunchPath, errAppPortableUpdatePath,
		errAppPortableUpdateRelease, errAppPortableUpdateLaunched,
	} {
		if errors.Is(err, safe) {
			return safe.Error()
		}
	}
	return "Безопасная автоматическая замена XProxy недоступна"
}

// This verifies the structural binding and file identity of an existing proof.
// A portable GitHub digest proof without a signature is NOT itself authority:
// callers must obtain it from the official API in-process, or verify its trusted
// protected-storage provenance before using it for a privileged operation.
func verifyAppUpdatePortableProof(trust appUpdateTrust, p appUpdatePortableProof, version string, id *appUpdatePortableProofIdentity) error {
	var m appReleaseManifest
	var err error
	if appReleaseIsGitHubPortable(version) {
		if len(p.Signature) != 0 {
			return errAppPortableUpdateProof
		}
		m, err = parseAppReleaseManifestBytes(trust, p.Manifest)
	} else {
		m, err = verifyAppRelease(trust, p.Manifest, p.Signature)
	}
	if err != nil || m.Version != version {
		return errAppPortableUpdateProof
	}
	if id != nil && (m.Size != id.Size || m.SHA256 != hex.EncodeToString(id.SHA[:])) {
		return errAppPortableUpdateRelease
	}
	return nil
}

func appUpdateClonePortableProof(p *appUpdatePortableProof) *appUpdatePortableProof {
	if p == nil {
		return nil
	}
	return &appUpdatePortableProof{Manifest: bytes.Clone(p.Manifest), Signature: bytes.Clone(p.Signature)}
}

func checkAppUpdateAndPortableProof(parent context.Context, releaseBudget, proofBudget time.Duration, trust appUpdateTrust, version string,
	cached *appUpdatePortableProof, launched *appUpdatePortableProofIdentity,
	checkRelease func(context.Context) (*appRelease, error),
	readCurrent func(context.Context) (*appUpdatePortableProof, error)) (*appRelease, *appUpdatePortableProof, error, error) {
	releaseCtx, stopRelease := context.WithTimeout(parent, releaseBudget)
	release, checkErr := checkRelease(releaseCtx)
	stopRelease()
	if readCurrent == nil || release != nil && appUpdateRequiresSetup(release.Version) {
		return release, nil, checkErr, nil
	}
	// A signed legacy proof can be reused after cryptographic verification.
	// For the new portable channel obtain the current proof via readCurrent:
	// unlike a signature, an unsigned cached digest has no independent authority.
	if !appReleaseIsGitHubPortable(version) && cached != nil && launched != nil && verifyAppUpdatePortableProof(trust, *cached, version, launched) == nil {
		return release, appUpdateClonePortableProof(cached), checkErr, nil
	}
	if checkErr != nil || release == nil {
		return release, nil, checkErr, nil
	}
	// Verifying the newly advertised release must not consume the time
	// allotted to the separate two-request proof of the current executable.
	proofCtx, stopProof := context.WithTimeout(parent, proofBudget)
	defer stopProof()
	p, err := readCurrent(proofCtx)
	if errors.Is(proofCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return release, nil, checkErr, errAppPortableUpdateProofTimeout
	}
	if err != nil || proofCtx.Err() != nil || p == nil {
		return release, nil, checkErr, errAppPortableUpdateProof
	}
	if e := verifyAppUpdatePortableProof(trust, *p, version, launched); e != nil {
		return release, nil, checkErr, e
	}
	return release, appUpdateClonePortableProof(p), checkErr, nil
}

type appUpdateTrust struct {
	repo string
	key  ed25519.PublicKey
}

func configuredAppUpdate() (appUpdateTrust, error) {
	if !appUpdateRepoPattern.MatchString(appUpdateRepo) {
		return appUpdateTrust{}, errAppUpdateUnconfigured
	}
	// The standalone distribution pins the owner's exact official repository.
	// No separate signing key is necessary to read its HTTPS release metadata.
	// Other repositories remain usable in legacy signed compatibility fixtures.
	if appUpdatePublicKey == "" && appUpdateRepo == "dany132/XProxy" {
		return appUpdateTrust{repo: appUpdateRepo}, nil
	}
	if !appUpdateDigestPattern.MatchString(appUpdatePublicKey) {
		return appUpdateTrust{}, errAppUpdateUnconfigured
	}
	k, err := hex.DecodeString(appUpdatePublicKey)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return appUpdateTrust{}, errAppUpdateUnconfigured
	}
	return appUpdateTrust{appUpdateRepo, k}, nil
}

func appReleaseAssetName(version string) string { return "XProxy-" + version + "-x64.exe" }

func verifyAppRelease(t appUpdateTrust, manifest, signature []byte) (appReleaseManifest, error) {
	var m appReleaseManifest
	s := strings.TrimSpace(string(signature))
	if len(manifest) == 0 || len(manifest) > appUpdateMaxManifest || !appUpdateSignaturePattern.MatchString(s) {
		return m, errors.New("неверный формат подписи выпуска")
	}
	sig, _ := hex.DecodeString(s)
	if len(t.key) != ed25519.PublicKeySize || !ed25519.Verify(t.key, manifest, sig) {
		return m, errors.New("подпись выпуска XProxy не подтверждена")
	}
	return parseAppReleaseManifestBytes(t, manifest)
}

// Parses and checks only the structural constraints. The returned manifest is
// NOT authenticated by this function: a caller needs the old signature or an
// official GitHub API digest (or a protected record of that verified digest).
func parseAppReleaseManifestBytes(t appUpdateTrust, manifest []byte) (appReleaseManifest, error) {
	var m appReleaseManifest
	if len(manifest) == 0 || len(manifest) > appUpdateMaxManifest {
		return m, errors.New("неверный размер данных выпуска")
	}
	d := json.NewDecoder(bytes.NewReader(manifest))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil || d.Decode(new(any)) != io.EOF {
		return m, errors.New("повреждён манифест выпуска")
	}
	if _, ok := parseAppReleaseVersion(m.Version); !ok || m.Repo != t.repo ||
		m.OS != "windows" || m.Arch != "amd64" || m.Asset != appReleaseAssetName(m.Version) ||
		m.Size < 1024 || m.Size > appUpdateMaxBinary || !appUpdateDigestPattern.MatchString(m.SHA256) {
		return m, errors.New("манифест относится к другому приложению, платформе или пакету")
	}
	return m, nil
}

func validateAppUpdateFile(f *os.File, m appReleaseManifest) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != m.Size {
		return errors.New("размер файла не соответствует данным выпуска")
	}
	return validateAppUpdateImage(f, m)
}

type appUpdateImageReader interface {
	io.Reader
	io.ReaderAt
	io.Seeker
}

func validateAppUpdateImage(f appUpdateImageReader, m appReleaseManifest) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, m.Size+1))
	if err != nil {
		return err
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("контрольная сумма файла не совпадает с данными выпуска")
	}
	p, err := pe.NewFile(f)
	if err != nil {
		return errors.New("загруженный файл не является программой Windows")
	}
	defer p.Close()
	if _, ok := p.OptionalHeader.(*pe.OptionalHeader64); !ok || p.Machine != pe.IMAGE_FILE_MACHINE_AMD64 ||
		p.Characteristics&pe.IMAGE_FILE_DLL != 0 || p.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
		return errors.New("выпуск не содержит приложение Windows x64")
	}
	return nil
}

// Neither the download nor bundle parsing executes the outer Setup. The
// returned reader is a bounded slice of the doubly verified signed package;
// callers stage only those inner PE bytes, never a path from the archive.
func verifiedAppUpdateSetupPayload(f *os.File, trust appUpdateTrust, r appRelease) (*io.SectionReader, error) {
	m, err := verifyAppRelease(trust, r.manifest, r.signature)
	s := strings.TrimSpace(string(r.setupSignature))
	if err != nil || m != r.appReleaseManifest || !appUpdateRequiresSetup(m.Version) || r.tag != "v"+m.Version ||
		r.setupSize < setupbundle.MinBundle || r.setupSize > setupbundle.MaxBundle || !appUpdateSignaturePattern.MatchString(s) {
		return nil, errors.New("не подтверждены подписанные данные установщика XProxy")
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != r.setupSize {
		return nil, errors.New("файл установщика не совпадает с заявленным размером выпуска")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, errors.New("не удалось прочитать файл установщика XProxy")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, r.setupSize+1))
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	sig, _ := hex.DecodeString(s)
	if err != nil || n != r.setupSize || !ed25519.Verify(trust.key, setupbundle.SignaturePayload(trust.repo, m.Version, n, digest), sig) {
		return nil, errors.New("подпись полного установщика XProxy не подтверждена")
	}
	bundle, err := setupbundle.Read(f, n)
	if err != nil {
		return nil, errors.New("повреждена структура подписанного установщика XProxy")
	}
	raw, readManifest := io.ReadAll(bundle.Manifest)
	proof, readSignature := io.ReadAll(bundle.Signature)
	if readManifest != nil || readSignature != nil || !bytes.Equal(raw, r.manifest) || !bytes.Equal(proof, r.signature) || bundle.EXE.Size() != m.Size {
		return nil, errors.New("внутренний манифест или размер XProxy не совпадает с выпуском")
	}
	if err := validateAppUpdateImage(bundle.EXE, m); err != nil {
		return nil, err
	}
	if _, err := bundle.EXE.Seek(0, io.SeekStart); err != nil {
		return nil, errors.New("не удалось прочитать проверенное приложение из установщика")
	}
	return bundle.EXE, nil
}

func validAppUpdateOrigin(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Port() != "" {
		return false
	}
	switch u.Host {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	return false
}

var errAppManualRelease = errors.New("В локальной версии XProxy обновление приложения выполняется вручную: скачайте новый EXE отдельно. Автоматическое скачивание и замена отключены")

// The application's own releases are separate from the generic HTTPS reader
// also used for explicitly requested, independently pinned component packages.
// Enforce the local manual-only policy even if a future caller forgets the UI
// or timer guard. Tests can still inject a private, synthetic HTTP transport.
type appManualReleaseTransport struct{}

func (appManualReleaseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errAppManualRelease
}

const appManualReleaseRepo = "dany132/XProxy"
const appManualReleaseListURL = "https://api.github.com/repos/" + appManualReleaseRepo + "/releases?per_page=30"

// The only allowed application network operation in the local edition is a
// user-initiated read of this exact metadata endpoint. Do not fetch a package,
// current-release proof, detached signature, arbitrary URL or redirect.
type appManualMetadataTransport struct{ metadata http.RoundTripper }

func (t appManualMetadataTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.Method != http.MethodGet ||
		req.URL.String() != appManualReleaseListURL || (req.Host != "" && req.Host != "api.github.com") || req.Body != nil ||
		req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || t.metadata == nil {
		return nil, errAppManualRelease
	}
	return t.metadata.RoundTrip(req)
}

func appManualMetadataClient() *http.Client {
	c := appUpdateClient()
	c.Transport = appManualMetadataTransport{c.Transport}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// A manual offer exposes only a version and a validated release-page tag.
// It cannot be passed to the historical package downloader/installer.
type manualAppReleaseOffer struct {
	Version string
	tag     string
}

func manualAppReleaseAssetName(version string) string { return "XProxy-" + version + ".exe" }

func checkManualAppRelease(ctx context.Context, c *http.Client, current string) (*manualAppReleaseOffer, error) {
	if _, ok := parseAppReleaseVersion(current); !ok {
		return nil, errors.New("Не удалось определить текущую версию XProxy")
	}
	var raw bytes.Buffer
	if err := appUpdateRequest(ctx, c, appManualReleaseListURL, &raw, 2<<20); err != nil {
		return nil, err
	}
	var releases []appGitHubRelease
	if err := json.Unmarshal(raw.Bytes(), &releases); err != nil {
		return nil, errors.New("Не удалось прочитать список выпусков")
	}
	latest := current
	var chosen *appGitHubRelease
	duplicate := false
	for i := range releases {
		r := &releases[i]
		version := strings.TrimPrefix(r.Tag, "v")
		v, ok := parseAppReleaseVersion(version)
		if !ok || r.Tag != "v"+version || v[3] != 1_000_000_000 || r.Draft || r.Prerelease || !appIsNewer(version, current) {
			continue
		}
		if version == latest && chosen != nil {
			duplicate = true
		} else if appIsNewer(version, latest) {
			latest, chosen, duplicate = version, r, false
		}
	}
	if chosen == nil {
		return nil, nil
	}
	// The manual asset name is deliberately different from the one consumed
	// by previously published automatic updaters. Never treat a legacy
	// -x64/Setup alias as a manual offer, and never fall back to a lower tag.
	name := manualAppReleaseAssetName(latest)
	var selected appGitHubAsset
	count := 0
	for _, a := range chosen.Assets {
		if a.Name == name {
			selected = a
			count++
		} else if strings.HasSuffix(strings.ToLower(a.Name), ".exe") {
			return nil, errors.New("Не подтверждён переносной выпуск только для ручного обновления XProxy")
		}
	}
	if duplicate || count != 1 || selected.State != "uploaded" ||
		selected.Size < 1024 || selected.Size > appUpdateMaxBinary ||
		selected.BrowserDownloadURL != appDownloadURL(appUpdateTrust{repo: appManualReleaseRepo}, chosen.Tag, name) ||
		!strings.HasPrefix(selected.Digest, "sha256:") || !appUpdateDigestPattern.MatchString(strings.TrimPrefix(selected.Digest, "sha256:")) {
		return nil, errors.New("Не подтверждён файл ручного обновления XProxy и его контрольная сумма")
	}
	return &manualAppReleaseOffer{Version: latest, tag: chosen.Tag}, nil
}

func manualAppReleaseMessage(r *manualAppReleaseOffer, err error) string {
	if err != nil {
		return "Не удалось проверить наличие новой версии XProxy: " + err.Error() + ". Файлы не скачивались."
	}
	if r == nil {
		return "Более новой стабильной версии XProxy на официальном GitHub нет. Проверка завершена; файлы не скачивались."
	}
	v, valid := parseAppReleaseVersion(r.Version)
	if !valid || v[3] != 1_000_000_000 || !appIsNewer(r.Version, appVersion) || r.tag != "v"+r.Version {
		return "Не удалось подтвердить новую стабильную версию XProxy. Файлы не скачивались."
	}
	return "Доступна версия XProxy " + r.Version + ". Для обновления скачайте новый переносной EXE вручную. Программа не будет скачивать или заменять файлы автоматически.\n\nhttps://github.com/" + appManualReleaseRepo + "/releases/tag/" + r.tag
}

func appReleaseClient() *http.Client {
	c := appUpdateClient()
	if appLocalManualRelease {
		c.Transport = appManualReleaseTransport{}
	}
	return c
}

func appReleaseBinaryClient() *http.Client {
	c := appUpdateBinaryClient()
	if appLocalManualRelease {
		c.Transport = appManualReleaseTransport{}
	}
	return c
}

func appUpdateClient() *http.Client {
	return &http.Client{Timeout: 75 * time.Second,
		Transport: &http.Transport{DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 4 || !validAppUpdateOrigin(req.URL) || via[0].URL.Host == "api.github.com" {
				return errors.New("неожиданное перенаправление GitHub")
			}
			if req.URL.Host != "release-assets.githubusercontent.com" && req.URL.Host != "objects.githubusercontent.com" {
				return errors.New("неожиданное перенаправление файла GitHub")
			}
			return nil
		},
	}
}

func appUpdateBinaryClient() *http.Client {
	c := appUpdateClient()
	// The package path is bounded by an overall context deadline and a body
	// idle deadline, not by the metadata client's shorter wall-clock limit.
	c.Timeout = 0
	c.Transport.(*http.Transport).DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	return c
}

func appUpdateResponse(ctx context.Context, c *http.Client, link string, maxBytes int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil || !validAppUpdateOrigin(req.URL) {
		return nil, errors.New("недопустимый адрес обновления")
	}
	req.Header.Set("User-Agent", "XProxy/"+appVersion)
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := c.Do(req)
	if err != nil {
		// Presigned CDN URLs must not appear in UI or diagnostics.
		return nil, errors.New("не удалось получить выпуск от GitHub")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		// GitHub reports API quota exhaustion as 403 with Remaining: 0,
		// or 429. Do not retry here or mislabel an ordinary CDN failure.
		// Never echo response body, headers, or signed CDN URLs to the UI.
		if req.URL.Host == "api.github.com" && (resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusForbidden && strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")) == "0") {
			return nil, errAppUpdateRateLimited
		}
		return nil, fmt.Errorf("GitHub вернул HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		resp.Body.Close()
		return nil, errors.New("файл выпуска слишком большой")
	}
	return resp, nil
}

func appUpdateRequest(ctx context.Context, c *http.Client, link string, w io.Writer, maxBytes int64) error {
	resp, err := appUpdateResponse(ctx, c, link, maxBytes)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || n > maxBytes {
		return errors.New("не удалось прочитать файл выпуска в допустимом размере")
	}
	return nil
}

type appUpdateIdleReader struct {
	io.Reader
	idle   time.Duration
	cancel context.CancelCauseFunc
}

func (r appUpdateIdleReader) Read(p []byte) (int, error) {
	// Canceling an HTTP request unblocks its body Read. The timer only
	// measures time waiting for bytes from GitHub, not local disk writes.
	timer := time.AfterFunc(r.idle, func() { r.cancel(errAppUpdateDownloadStalled) })
	defer timer.Stop()
	return r.Reader.Read(p)
}

type appUpdateProgressWriter struct {
	io.Writer
	size, written int64
	changed       func(int64)
	failed        bool
}

func (w *appUpdateProgressWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.failed = err != nil || n != len(p)
	w.written += int64(n)
	if w.changed != nil && n > 0 && !w.failed && w.written <= w.size {
		w.changed(w.written)
	}
	return n, err
}

func appUpdateBinaryRequest(ctx context.Context, c *http.Client, link string, w io.Writer, size int64, idle time.Duration, progress func(int64)) error {
	return appUpdateSizedBinaryRequest(ctx, c, link, w, size, appUpdateMaxBinary, idle, progress)
}

func appUpdateSizedBinaryRequest(ctx context.Context, c *http.Client, link string, w io.Writer, size, limit int64, idle time.Duration, progress func(int64)) error {
	if size < 1024 || size > limit {
		return errAppUpdateDownloadSize
	}
	deadline, stop := context.WithTimeoutCause(ctx, appUpdateBinaryTimeout, errAppUpdateDownloadTimeout)
	defer stop()
	bodyCtx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	resp, err := appUpdateResponse(bodyCtx, c, link, size)
	if err != nil {
		if cause := context.Cause(bodyCtx); cause != nil {
			return cause
		}
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return errAppUpdateDownloadSize
	}
	reader := appUpdateIdleReader{resp.Body, idle, cancel}
	out := &appUpdateProgressWriter{Writer: w, size: size, changed: progress}
	n, err := io.Copy(out, io.LimitReader(reader, size+1))
	if out.failed {
		return errAppUpdateDownloadWrite
	}
	if cause := context.Cause(bodyCtx); cause != nil {
		return cause
	}
	if n > size {
		return errAppUpdateDownloadSize
	}
	if err != nil || n < size {
		return errAppUpdateDownloadBroken
	}
	return nil
}

type appGitHubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	State              string `json:"state"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type appGitHubRelease struct {
	Tag        string           `json:"tag_name"`
	Draft      bool             `json:"draft"`
	Prerelease bool             `json:"prerelease"`
	Assets     []appGitHubAsset `json:"assets"`
}

func appDownloadURL(t appUpdateTrust, tag, asset string) string {
	return "https://github.com/" + t.repo + "/releases/download/" + tag + "/" + asset
}

func checkAppRelease(ctx context.Context, c *http.Client, t appUpdateTrust, current string) (*appRelease, error) {
	if appReleaseIsGitHubPortable(current) {
		return checkAppGitHubPortableRelease(ctx, c, t, current)
	}
	return checkAppLegacySignedRelease(ctx, c, t, current)
}

func checkAppLegacySignedRelease(ctx context.Context, c *http.Client, t appUpdateTrust, current string) (*appRelease, error) {
	cv, ok := parseAppReleaseVersion(current)
	if !ok {
		return nil, errors.New("не определена текущая версия XProxy")
	}
	var out bytes.Buffer
	if err := appUpdateRequest(ctx, c, "https://api.github.com/repos/"+t.repo+"/releases?per_page=30", &out, 2<<20); err != nil {
		return nil, err
	}
	var releases []appGitHubRelease
	if err := json.Unmarshal(out.Bytes(), &releases); err != nil {
		return nil, errors.New("не удалось прочитать список выпусков")
	}
	tag, latest := "", current
	var setupSize int64
	for _, r := range releases {
		v := strings.TrimPrefix(r.Tag, "v")
		parsed, ok := parseAppReleaseVersion(v)
		if appReleaseIsGitHubPortable(v) || r.Draft || !ok || (parsed[3] != 1_000_000_000) != r.Prerelease ||
			cv[3] == 1_000_000_000 && r.Prerelease || !appIsNewer(v, latest) {
			continue
		}
		wantSetup := appUpdateRequiresSetup(v)
		if wantSetup && r.Tag != "v"+v {
			continue
		}
		names := make(map[string]int, len(r.Assets))
		var candidateSetupSize int64
		for _, asset := range r.Assets {
			names[asset.Name]++
			if asset.Name == appUpdateSetupAssetName(v) {
				candidateSetupSize = asset.Size
			}
		}
		if names[appUpdateManifestAsset] != 1 || names[appUpdateSignatureAsset] != 1 {
			continue
		}
		if wantSetup {
			setup := appUpdateSetupAssetName(v)
			if names[setup] != 1 || names[setup+".sig"] != 1 ||
				candidateSetupSize < setupbundle.MinBundle || candidateSetupSize > setupbundle.MaxBundle {
				continue
			}
		} else {
			if names[appReleaseAssetName(v)] != 1 {
				continue
			}
			candidateSetupSize = 0
		}
		tag, latest, setupSize = r.Tag, v, candidateSetupSize
	}
	if tag == "" {
		return nil, nil
	}
	var manifest, sig, setupSig bytes.Buffer
	filesCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var firstErr error
	var failOnce sync.Once
	fetch := func(asset string, dst *bytes.Buffer, limit int64) {
		if err := appUpdateRequest(filesCtx, c, appDownloadURL(t, tag, asset), dst, limit); err != nil {
			failOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	type metadataFile struct {
		name  string
		bytes *bytes.Buffer
		limit int64
	}
	files := []metadataFile{{appUpdateManifestAsset, &manifest, appUpdateMaxManifest}, {appUpdateSignatureAsset, &sig, 256}}
	if setupSize > 0 {
		files = append(files, metadataFile{appUpdateSetupAssetName(latest) + ".sig", &setupSig, 256})
	}
	var fetched sync.WaitGroup
	fetched.Add(len(files))
	for _, file := range files {
		go func() {
			defer fetched.Done()
			fetch(file.name, file.bytes, file.limit)
		}()
	}
	// All requests share the same deadline, but no slow metadata file delays
	// starting its siblings. Read the separate buffers only after all exit.
	fetched.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	m, err := verifyAppRelease(t, manifest.Bytes(), sig.Bytes())
	if err != nil {
		return nil, err
	}
	if m.Version != latest {
		return nil, errors.New("версия тега не совпадает с подписью выпуска")
	}
	if setupSize > 0 && !appUpdateSignaturePattern.MatchString(strings.TrimSpace(setupSig.String())) {
		return nil, errors.New("неверный формат подписи установщика XProxy")
	}
	return &appRelease{appReleaseManifest: m, tag: tag, manifest: manifest.Bytes(), signature: sig.Bytes(), setupSize: setupSize, setupSignature: setupSig.Bytes()}, nil
}

// appGitHubPortableManifest accepts a digest supplied by GitHub's official
// release API, not a manifest file uploaded by an independent release author.
// The requested version, exact canonical tag, stable/preview channel, name,
// size and canonical browser_download_url are bound before a download starts.
func appGitHubPortableManifest(t appUpdateTrust, r appGitHubRelease, version string) (appReleaseManifest, error) {
	var zero appReleaseManifest
	v, ok := parseAppReleaseVersion(version)
	if !ok || !appReleaseIsGitHubPortable(version) || !appUpdateRepoPattern.MatchString(t.repo) ||
		r.Tag != "v"+version || r.Draft || r.Prerelease != (v[3] != 1_000_000_000) {
		return zero, errors.New("GitHub вернул неподходящий выпуск XProxy")
	}
	name := appReleaseAssetName(version)
	var selected appGitHubAsset
	count := 0
	for _, a := range r.Assets {
		if a.Name == name {
			selected = a
			count++
		}
	}
	if count != 1 || selected.State != "uploaded" || selected.Size < 1024 || selected.Size > appUpdateMaxBinary ||
		selected.BrowserDownloadURL != appDownloadURL(t, r.Tag, name) ||
		!strings.HasPrefix(selected.Digest, "sha256:") || !appUpdateDigestPattern.MatchString(strings.TrimPrefix(selected.Digest, "sha256:")) {
		return zero, errors.New("GitHub не подтвердил файл XProxy и его контрольную сумму")
	}
	return appReleaseManifest{Repo: t.repo, Version: version, OS: "windows", Arch: "amd64", Asset: name,
		SHA256: strings.TrimPrefix(selected.Digest, "sha256:"), Size: selected.Size}, nil
}

// readAppGitHubRelease obtains a fresh authoritative digest for one exact tag.
// Use this for verification across a privilege boundary; never trust a digest
// simply because it came from an unsigned manifest or user-supplied path.
func readAppGitHubRelease(ctx context.Context, c *http.Client, t appUpdateTrust, version string) (appReleaseManifest, error) {
	var m appReleaseManifest
	if !appReleaseIsGitHubPortable(version) || !appUpdateRepoPattern.MatchString(t.repo) {
		return m, errors.New("недопустимая версия или источник обновления XProxy")
	}
	var raw bytes.Buffer
	if err := appUpdateRequest(ctx, c, "https://api.github.com/repos/"+t.repo+"/releases/tags/v"+version, &raw, 2<<20); err != nil {
		return m, err
	}
	var release appGitHubRelease
	if err := json.Unmarshal(raw.Bytes(), &release); err != nil {
		return m, errors.New("не удалось прочитать выпуск XProxy от GitHub")
	}
	return appGitHubPortableManifest(t, release, version)
}

// verifyAppGitHubRelease authenticates the proposed manifest by comparing it
// with a new request to the exact official HTTPS API endpoint. This is not a
// publisher signature; the configured GitHub repository is the trust root.
func verifyAppGitHubRelease(ctx context.Context, c *http.Client, t appUpdateTrust, raw []byte) (appReleaseManifest, error) {
	m, err := parseAppReleaseManifestBytes(t, raw)
	if err != nil || !appReleaseIsGitHubPortable(m.Version) {
		return appReleaseManifest{}, errors.New("неверные данные переносного выпуска XProxy")
	}
	verified, err := readAppGitHubRelease(ctx, c, t, m.Version)
	if err != nil {
		return appReleaseManifest{}, err
	}
	if verified != m {
		return appReleaseManifest{}, errors.New("данные выпуска XProxy не совпали с официальным выпуском GitHub")
	}
	return verified, nil
}

func checkAppGitHubPortableRelease(ctx context.Context, c *http.Client, t appUpdateTrust, current string) (*appRelease, error) {
	return checkPortableChannel(ctx, c, t, current, false)
}
func checkPortableChannel(ctx context.Context, c *http.Client, t appUpdateTrust, current string, stableOnly bool) (*appRelease, error) {
	cv, ok := parseAppReleaseVersion(current)
	if !ok || !appReleaseIsGitHubPortable(current) || !appUpdateRepoPattern.MatchString(t.repo) {
		return nil, errors.New("не определена текущая версия или источник обновления XProxy")
	}
	var raw bytes.Buffer
	if err := appUpdateRequest(ctx, c, "https://api.github.com/repos/"+t.repo+"/releases?per_page=30", &raw, 2<<20); err != nil {
		return nil, err
	}
	var releases []appGitHubRelease
	if err := json.Unmarshal(raw.Bytes(), &releases); err != nil {
		return nil, errors.New("не удалось прочитать список выпусков")
	}
	latest := current
	var chosen *appGitHubRelease
	duplicate := false
	for i := range releases {
		r := &releases[i]
		version := strings.TrimPrefix(r.Tag, "v")
		v, valid := parseAppReleaseVersion(version)
		if !valid || r.Tag != "v"+version || !appReleaseIsGitHubPortable(version) || r.Draft ||
			r.Prerelease != (v[3] != 1_000_000_000) || (stableOnly || cv[3] == 1_000_000_000) && r.Prerelease || !appIsNewer(version, current) {
			continue
		}
		if version == latest && chosen != nil {
			duplicate = true
		} else if appIsNewer(version, latest) {
			latest, chosen, duplicate = version, r, false
		}
	}
	if chosen == nil {
		return nil, nil
	}
	if duplicate {
		return nil, errors.New("GitHub вернул неоднозначный выпуск XProxy")
	}
	// Do not silently downgrade to an intermediate version when the newest
	// advertised release is incomplete or has no usable GitHub checksum.
	m, err := appGitHubPortableManifest(t, *chosen, latest)
	if err != nil {
		return nil, err
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return &appRelease{appReleaseManifest: m, tag: chosen.Tag, manifest: manifest}, nil
}
