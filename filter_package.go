package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
)

const maxFilterZipBytes = 16 << 20
const maxFilterMemberBytes = 16 << 20
const maxFilterUnpackedBytes = 64 << 20

// Keep this exact extraction allowlist aligned with the managed service.
var filterManagedFiles = [...]string{
	"ProxiFyre.exe", "ProxiFyre.exe.config", "ProxiFyre.Configuration.dll",
	"Newtonsoft.Json.dll", "NLog.dll", "NLog.config", "Topshelf.dll", "socksify.dll",
}

func officialFilterZip(ctx context.Context, c *http.Client, current string) (componentUpdate, error) {
	u := componentUpdate{Current: current, Source: "https://github.com/" + filterRepo + "/releases"}
	installed, ok := parseReleaseVersion(current)
	if !ok {
		return u, fmt.Errorf("не удалось определить текущую версию ProxiFyre")
	}
	b, err := readComponentResponse(ctx, c, "https://api.github.com/repos/"+filterRepo+"/releases/latest", maxComponentMetadata, true)
	if err != nil {
		return u, err
	}
	var r componentRelease
	if err = json.Unmarshal(b, &r); err != nil || r.Draft || r.Prerelease {
		return u, fmt.Errorf("не удалось подтвердить стабильный релиз ProxiFyre")
	}
	latest, ok := parseReleaseVersion(r.Tag)
	if !ok || !releaseURL(r.Page, filterRepo, "/releases/tag/"+r.Tag) {
		return u, fmt.Errorf("не удалось подтвердить источник релиза ProxiFyre")
	}
	u.Latest = strings.TrimPrefix(r.Tag, "v")
	if !latest.newerThan(installed) {
		return u, nil
	}
	u.Found = true
	n := 0
	for _, a := range r.Assets {
		if a.Name != filterZipName(u.Latest) {
			continue
		}
		u.Package = a
		n++
	}
	if n != 1 || !validFilterZipMetadata(u) {
		return u, fmt.Errorf("у релиза нет официального ZIP Windows x64 с SHA-256")
	}
	return u, nil
}
func filterZipName(version string) string { return "ProxiFyre-v" + version + "-x64.zip" }
func validFilterZipMetadata(u componentUpdate) bool {
	next, ok := parseReleaseVersion(u.Latest)
	prev, known := parseReleaseVersion(u.Current)
	_, digestOK := u.Package.sha256()
	return ok && known && u.Found && next.newerThan(prev) && !strings.HasPrefix(u.Latest, "v") &&
		u.Package.State == "uploaded" && u.Package.Name == filterZipName(u.Latest) && u.Package.Size > 0 &&
		u.Package.Size <= maxFilterZipBytes && digestOK &&
		(releaseURL(u.Package.URL, filterRepo, "/releases/download/v"+u.Latest+"/"+u.Package.Name) ||
			releaseURL(u.Package.URL, filterRepo, "/releases/download/"+u.Latest+"/"+u.Package.Name))
}
func fetchVerifiedFilterZip(ctx context.Context, c *http.Client, u componentUpdate) ([]byte, error) {
	observe := componentLifecycle(ctx)
	if !validFilterZipMetadata(u) {
		observe.emit(diagUpdateManagedFilter, diagUpdatePackageVerify, diagUpdatePackageUnproven)
		return nil, fmt.Errorf("ZIP ProxiFyre не подтверждён метаданными официального релиза")
	}
	expected, _ := u.Package.sha256()
	observe.emit(diagUpdateManagedFilter, diagUpdateDownload, diagUpdateStarted)
	b, e := transferComponent(packageContext(ctx, u.Package.Digest), c, u.Package.URL, u.Package.Size)
	observe.finish(diagUpdateManagedFilter, diagUpdateDownload, diagUpdateSucceeded, e)
	if e != nil {
		return nil, e
	}
	if int64(len(b)) != u.Package.Size || sha256.Sum256(b) != expected {
		observe.emit(diagUpdateManagedFilter, diagUpdatePackageVerify, diagUpdatePackageUnproven)
		return nil, fmt.Errorf("архив ProxiFyre не прошёл проверку размера и SHA-256")
	}
	if e = verifyFilterZip(b); e != nil {
		observe.emit(diagUpdateManagedFilter, diagUpdatePackageVerify, diagUpdatePackageUnproven)
		return nil, e
	}
	return b, nil
}
func verifyFilterZip(b []byte) error {
	_, err := readManagedFilterZIP(b)
	return err
}

func readManagedFilterZIP(b []byte) (map[string][]byte, error) {
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil || len(b) > maxFilterZipBytes || len(z.File) > 80 {
		return nil, fmt.Errorf("некорректный архив ProxiFyre")
	}
	needed := make(map[string]bool, len(filterManagedFiles))
	for _, name := range filterManagedFiles {
		needed[name] = false
	}
	files := make(map[string][]byte, len(filterManagedFiles))
	seen := map[string]bool{}
	remaining := uint64(maxFilterUnpackedBytes)
	for _, f := range z.File {
		n := f.Name
		fold := strings.ToLower(n)
		if n == "" || len(n) > 128 || n == "." || n == ".." || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") ||
			strings.ContainsAny(n, "/\\:") || strings.ContainsFunc(n, unicode.IsControl) ||
			!f.Mode().IsRegular() || seen[fold] || f.UncompressedSize64 > maxFilterMemberBytes || f.UncompressedSize64 > remaining {
			return nil, fmt.Errorf("недопустимая структура ZIP ProxiFyre")
		}
		seen[fold] = true
		remaining -= f.UncompressedSize64
		// Read only what XProxy actually uses and require ZIP checksums for those files.
		if _, ok := needed[n]; !ok {
			continue
		}
		if f.UncompressedSize64 == 0 {
			return nil, fmt.Errorf("пустой файл в пакете ProxiFyre")
		}
		rd, e := f.Open()
		if e != nil {
			return nil, fmt.Errorf("не удалось открыть содержимое пакета ProxiFyre")
		}
		data, e := io.ReadAll(io.LimitReader(rd, int64(f.UncompressedSize64)+1))
		_ = rd.Close()
		if e != nil || uint64(len(data)) != f.UncompressedSize64 {
			return nil, fmt.Errorf("не удалось проверить содержимое пакета ProxiFyre")
		}
		if n == "ProxiFyre.exe" || n == "socksify.dll" || n == "ProxiFyre.Configuration.dll" {
			p, e := pe.NewFile(bytes.NewReader(data))
			if e != nil {
				return nil, fmt.Errorf("в архиве нет полного набора Windows x64")
			}
			_, pe64 := p.OptionalHeader.(*pe.OptionalHeader64)
			amd64 := p.Machine == pe.IMAGE_FILE_MACHINE_AMD64
			_ = p.Close()
			if !pe64 || !amd64 {
				return nil, fmt.Errorf("в архиве нет полного набора Windows x64")
			}
		}
		needed[n] = true
		files[n] = data
	}
	for _, found := range needed {
		if !found {
			return nil, fmt.Errorf("в архиве нет полного набора файлов службы ProxiFyre")
		}
	}
	return files, nil
}
