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
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Set both linker values on distribution builds. Unsigned development builds
// do not perform any application update requests.
var appUpdateRepo string
var appUpdatePublicKey string

const (
	appUpdateManifestAsset  = "xproxy-update-windows-amd64.json"
	appUpdateSignatureAsset = appUpdateManifestAsset + ".sig"
	appUpdateMaxBinary      = 96 << 20
	appUpdateMaxManifest    = 4096
)

var (
	errAppUpdateUnconfigured  = errors.New("в этой сборке не настроен подписанный канал обновлений XProxy")
	appUpdateRepoPattern      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
	appUpdateVersionPattern   = regexp.MustCompile("^(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})(?:-preview\\.([1-9][0-9]{0,8}))?$")
	appUpdateDigestPattern    = regexp.MustCompile("^[a-f0-9]{64}$")
	appUpdateSignaturePattern = regexp.MustCompile("^[a-f0-9]{128}$")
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
}

type appUpdateTrust struct {
	repo string
	key  ed25519.PublicKey
}

func configuredAppUpdate() (appUpdateTrust, error) {
	if !appUpdateRepoPattern.MatchString(appUpdateRepo) || !appUpdateDigestPattern.MatchString(appUpdatePublicKey) {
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
		return errors.New("размер файла не соответствует подписи")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, m.Size+1))
	if err != nil {
		return err
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("контрольная сумма файла не совпадает с подписанной")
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

func appUpdateRequest(ctx context.Context, c *http.Client, link string, w io.Writer, maxBytes int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil || !validAppUpdateOrigin(req.URL) {
		return errors.New("недопустимый адрес обновления")
	}
	req.Header.Set("User-Agent", "XProxy/"+appVersion)
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := c.Do(req)
	if err != nil {
		// Presigned CDN URLs must not appear in UI or diagnostics.
		return errors.New("не удалось получить выпуск от GitHub")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitHub вернул HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return errors.New("файл выпуска слишком большой")
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || n > maxBytes {
		return errors.New("не удалось прочитать файл выпуска в допустимом размере")
	}
	return nil
}

type appGitHubRelease struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func appDownloadURL(t appUpdateTrust, tag, asset string) string {
	return "https://github.com/" + t.repo + "/releases/download/" + tag + "/" + asset
}

func checkAppRelease(ctx context.Context, c *http.Client, t appUpdateTrust, current string) (*appRelease, error) {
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
	for _, r := range releases {
		v := strings.TrimPrefix(r.Tag, "v")
		parsed, ok := parseAppReleaseVersion(v)
		if r.Draft || !ok || (parsed[3] != 1_000_000_000) != r.Prerelease ||
			cv[3] == 1_000_000_000 && r.Prerelease || !appIsNewer(v, latest) {
			continue
		}
		has := [3]bool{}
		for _, asset := range r.Assets {
			switch asset.Name {
			case appUpdateManifestAsset:
				has[0] = true
			case appUpdateSignatureAsset:
				has[1] = true
			case appReleaseAssetName(v):
				has[2] = true
			}
		}
		if has[0] && has[1] && has[2] {
			tag, latest = r.Tag, v
		}
	}
	if tag == "" {
		return nil, nil
	}
	var manifest, sig bytes.Buffer
	if err := appUpdateRequest(ctx, c, appDownloadURL(t, tag, appUpdateManifestAsset), &manifest, appUpdateMaxManifest); err != nil {
		return nil, err
	}
	if err := appUpdateRequest(ctx, c, appDownloadURL(t, tag, appUpdateSignatureAsset), &sig, 256); err != nil {
		return nil, err
	}
	m, err := verifyAppRelease(t, manifest.Bytes(), sig.Bytes())
	if err != nil {
		return nil, err
	}
	if m.Version != latest {
		return nil, errors.New("версия тега не совпадает с подписью выпуска")
	}
	return &appRelease{m, tag, manifest.Bytes(), sig.Bytes()}, nil
}
