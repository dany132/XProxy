//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type installedCoreUpdate struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

const componentCoreSelection = "selected-xray-update.json"

var coreComponentFiles = []string{"xray.exe", "geoip.dat", "geosite.dat"}

func (c installedCoreUpdate) valid() bool {
	if _, ok := parseReleaseVersion(c.Version); !ok || strings.HasPrefix(c.Version, "v") || len(c.Digest) != 64 {
		return false
	}
	b, e := hex.DecodeString(c.Digest)
	return e == nil && len(b) == 32 && c.Digest == strings.ToLower(c.Digest)
}

func (c installedCoreUpdate) componentDir(root string) string {
	return filepath.Join(root, "core-update-v"+c.Version+"-"+c.Digest)
}

func trustedComponentRoot() (string, error) {
	// Restrict elevated updater files to the real 64-bit Program Files.
	folder := syscall.GUID{Data1: 0x905e63b6, Data2: 0xc1bf, Data3: 0x494e, Data4: [8]byte{0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a}}
	var p *uint16
	r, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&folder)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if r != 0 || p == nil {
		return "", fmt.Errorf("не удалось подтвердить системный каталог Program Files")
	}
	defer syscall.NewLazyDLL("ole32.dll").NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return "", fmt.Errorf("не удалось прочитать системный каталог Program Files")
	}
	known := syscall.UTF16ToString(unsafe.Slice(p, n))
	root := protectedDir()
	if !filepath.IsAbs(known) || !strings.EqualFold(filepath.Clean(root), filepath.Join(known, "XProxy")) {
		return "", fmt.Errorf("используется нестандартный каталог; обновление ядра отключено")
	}
	if !nonReparse(root, true) {
		return "", fmt.Errorf("не удалось подтвердить защищённую папку XProxy")
	}
	return root, nil
}

func nonReparse(p string, dir bool) bool {
	wide, e := syscall.UTF16PtrFromString(p)
	if e != nil {
		return false
	}
	a, e := syscall.GetFileAttributes(wide)
	if e != nil || a&0x400 != 0 || a&0x40 != 0 {
		return false
	}
	return (a&0x10 != 0) == dir
}

func selectedCoreUpdate() (installedCoreUpdate, string, bool) {
	var c installedCoreUpdate
	root, e := trustedComponentRoot()
	if e != nil {
		return c, "", false
	}
	cfg := filepath.Join(root, componentCoreSelection)
	if !nonReparse(cfg, false) {
		return c, "", false
	}
	f, e := os.Open(cfg)
	if e != nil {
		return c, "", false
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 || json.Unmarshal(b, &c) != nil || !c.valid() {
		return c, "", false
	}
	dir := c.componentDir(root)
	if !nonReparse(dir, true) {
		return c, "", false
	}
	for _, n := range coreComponentFiles {
		if !nonReparse(filepath.Join(dir, n), false) {
			return c, "", false
		}
	}
	return c, filepath.Join(dir, "xray.exe"), true
}

func coreVersionForUpdate() string {
	if c, _, ok := selectedCoreUpdate(); ok {
		return c.Version
	}
	return embeddedXrayVersion
}

func filterVersionForUpdate() string {
	s, present, e := inspectService(svcName)
	if e != nil {
		return ""
	}
	if !present {
		return embeddedFilterVersion
	}
	cfg, e := serviceConfig(s)
	if e != nil {
		return ""
	}
	exe := filepath.Join(filepath.Dir(cfg), "ProxiFyre.exe")
	owned := filepath.Join(protectedDir(), "filter-v"+embeddedFilterVersion, "ProxiFyre.exe")
	if strings.EqualFold(exe, owned) {
		return embeddedFilterVersion
	}
	if !nonReparse(exe, false) {
		return ""
	}
	return readComponentFileVersion(exe)
}

// Reads a Win32 version resource without running the service executable.
func readComponentFileVersion(p string) string {
	v := syscall.NewLazyDLL("version.dll")
	name := utf(p)
	n, _, _ := v.NewProc("GetFileVersionInfoSizeW").Call(uintptr(unsafe.Pointer(name)), 0)
	if n == 0 || n > 2<<20 {
		return ""
	}
	buf := make([]byte, n)
	ok, _, _ := v.NewProc("GetFileVersionInfoW").Call(uintptr(unsafe.Pointer(name)), 0, n, uintptr(unsafe.Pointer(&buf[0])))
	if ok == 0 {
		return ""
	}
	vroot := utf("\\")
	var data uintptr
	var words uint32
	ok, _, _ = v.NewProc("VerQueryValueW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(vroot)), uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&words)))
	base := uintptr(unsafe.Pointer(&buf[0]))
	if ok == 0 || words < 52 || data < base || data > base+n-52 {
		return ""
	}
	fixed := (*[13]uint32)(unsafe.Pointer(data))
	if fixed[0] != 0xfeef04bd {
		return ""
	}
	// Product version follows release tags; do not strip a nonzero fourth part.
	major, minor, patch, extra := fixed[4]>>16, fixed[4]&65535, fixed[5]>>16, fixed[5]&65535
	if major == 0 || extra != 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patch)
}

func unpackVerifiedXray(b []byte, root string) error {
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil || len(z.File) > 128 {
		return fmt.Errorf("неверный ZIP-архив Xray")
	}
	allowed := map[string]bool{"xray.exe": true, "geoip.dat": true, "geosite.dat": true, "LICENSE": true, "README.md": true}
	written := map[string]bool{}
	remaining := uint64(200 << 20)
	for _, f := range z.File {
		if strings.ContainsAny(f.Name, "\\:\x00") || !filepath.IsLocal(f.Name) {
			return fmt.Errorf("недопустимый путь внутри архива Xray")
		}
		if !allowed[f.Name] {
			continue
		}
		if written[f.Name] || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > 96<<20 || f.UncompressedSize64 > remaining {
			return fmt.Errorf("недопустимое содержимое архива Xray")
		}
		r, e := f.Open()
		if e != nil {
			return fmt.Errorf("не удалось открыть файл из архива Xray")
		}
		data, e := io.ReadAll(io.LimitReader(r, int64(f.UncompressedSize64)+1))
		_ = r.Close()
		if e != nil || uint64(len(data)) != f.UncompressedSize64 {
			return fmt.Errorf("не удалось проверить файл из архива Xray")
		}
		if e = atomicWrite(filepath.Join(root, f.Name), data); e != nil {
			return fmt.Errorf("не удалось записать подготовленный Xray")
		}
		written[f.Name] = true
		remaining -= f.UncompressedSize64
	}
	for _, n := range coreComponentFiles {
		if !written[n] {
			return fmt.Errorf("в архиве нет %s", n)
		}
	}
	return nil
}

func validateStagedXray(ctx context.Context, dir, version string) error {
	exe := filepath.Join(dir, "xray.exe")
	f, e := pe.Open(exe)
	if e != nil {
		return fmt.Errorf("архив не содержит исполняемого Windows x64 ядра")
	}
	amd64 := f.Machine == pe.IMAGE_FILE_MACHINE_AMD64
	_, exe64 := f.OptionalHeader.(*pe.OptionalHeader64)
	_ = f.Close()
	if !amd64 || !exe64 {
		return fmt.Errorf("обновление Xray не соответствует Windows x64")
	}
	c := hidden(ctx, exe, "version")
	c.Dir = dir
	b, e := c.Output()
	first := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
	if e != nil || len(first) < 2 || first[0] != "Xray" || first[1] != version {
		return fmt.Errorf("версия ядра в архиве не совпала с метаданными релиза")
	}
	// Validate the supplied executable and both geodata databases offline before activation.
	cfg := filepath.Join(dir, "validate.json")
	body := []byte(`{"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"type":"field","domain":["geosite:youtube"],"outboundTag":"direct"},{"type":"field","ip":["geoip:cn"],"outboundTag":"direct"}]}}`)
	if e = atomicWrite(cfg, body); e != nil {
		return fmt.Errorf("не удалось подготовить локальный тест ядра")
	}
	defer os.Remove(cfg)
	c = hidden(ctx, exe, "run", "-test", "-c", cfg)
	c.Dir = dir
	c.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+dir)
	if e = c.Run(); e != nil {
		return fmt.Errorf("новое ядро или базы GeoSite/GeoIP не прошли локальный тест")
	}
	return nil
}

func stageComponentCore(u componentUpdate) error {
	root, e := trustedComponentRoot()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, e := fetchVerifiedCore(ctx, githubComponentClient(true), u)
	if e != nil {
		return e
	}
	digest, ok := u.Package.sha256()
	if !ok {
		return fmt.Errorf("не удалось подтвердить контрольную сумму")
	}
	candidate := installedCoreUpdate{Version: u.Latest, Digest: hex.EncodeToString(digest[:])}
	dir := candidate.componentDir(root)
	work, e := os.MkdirTemp(root, "update-stage-")
	if e != nil {
		return fmt.Errorf("не удалось создать временную папку ядра")
	}
	defer func() {
		if strings.EqualFold(filepath.Dir(work), root) && strings.HasPrefix(filepath.Base(work), "update-stage-") {
			_ = os.RemoveAll(work)
		}
	}()
	if e = unpackVerifiedXray(b, work); e != nil {
		return e
	}
	valCtx, stop := context.WithTimeout(ctx, 18*time.Second)
	defer stop()
	if e = validateStagedXray(valCtx, work, candidate.Version); e != nil {
		return e
	}
	// Never replace an existing executable. An abandoned version does not become active.
	if _, e = os.Lstat(dir); e == nil {
		if !nonReparse(dir, true) {
			return fmt.Errorf("папка обновления имеет недопустимый тип")
		}
		for _, n := range coreComponentFiles {
			old, new := filepath.Join(dir, n), filepath.Join(work, n)
			fi, e := os.Stat(new)
			if e != nil || !nonReparse(old, false) {
				return fmt.Errorf("существующая копия обновления не прошла проверку")
			}
			a, e := readFixedSize(old, fi.Size())
			d, de := readFixedSize(new, fi.Size())
			if e != nil || de != nil || !bytes.Equal(a, d) {
				return fmt.Errorf("существующая копия обновления отличается; она оставлена без изменений")
			}
		}
	} else if !os.IsNotExist(e) {
		return fmt.Errorf("не удалось проверить каталог обновления")
	} else if e = os.Rename(work, dir); e != nil {
		return fmt.Errorf("не удалось сохранить отдельную версию Xray")
	}
	if e = atomicWrite(filepath.Join(root, componentCoreSelection), jsonBytes(candidate)); e != nil {
		return fmt.Errorf("версия проверена, но не удалось сделать её выбранной")
	}
	return nil
}

func readFixedSize(p string, n int64) ([]byte, error) {
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, n+1))
	if e != nil || int64(len(b)) != n {
		return nil, fmt.Errorf("размер файла отличается")
	}
	return b, nil
}

func revertComponentCore() error {
	root, e := trustedComponentRoot()
	if e != nil {
		return e
	}
	target := filepath.Join(root, componentCoreSelection)
	// Replace the selection atomically; keep old versions and the embedded copy.
	if e = atomicWrite(target, []byte("{}")); e != nil {
		return fmt.Errorf("не удалось вернуть встроенный Xray")
	}
	return nil
}
