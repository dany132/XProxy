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
	"sync"
	"sync/atomic"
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
	if !runtimeWorkspaceReadable() {
		return "", errRuntimeWorkspaceUnsafe
	}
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

const maxCoreSelectionBytes = 4096

// Keep the bytes as well as file presence, so activation can reject a concurrent
// selection change and rollback can restore even an absent selection exactly.
type componentCoreSelectionSnapshot struct {
	present bool
	body    []byte
}

func readComponentCoreSelection(root string) (componentCoreSelectionSnapshot, error) {
	var snap componentCoreSelectionSnapshot
	cfg := filepath.Join(root, componentCoreSelection)
	if _, err := os.Lstat(cfg); os.IsNotExist(err) {
		return snap, nil
	} else if err != nil || !nonReparse(cfg, false) {
		return snap, fmt.Errorf("не удалось подтвердить файл выбранной версии Xray")
	}
	f, err := os.Open(cfg)
	if err != nil {
		return snap, fmt.Errorf("не удалось прочитать файл выбранной версии Xray")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCoreSelectionBytes+1))
	if err != nil || len(b) > maxCoreSelectionBytes {
		return snap, fmt.Errorf("не удалось прочитать файл выбранной версии Xray")
	}
	return componentCoreSelectionSnapshot{present: true, body: b}, nil
}

func (s componentCoreSelectionSnapshot) equal(other componentCoreSelectionSnapshot) bool {
	return s.present == other.present && bytes.Equal(s.body, other.body)
}

func selectedCoreFromSnapshot(root string, snap componentCoreSelectionSnapshot) (installedCoreUpdate, string, bool) {
	var c installedCoreUpdate
	if !snap.present || json.Unmarshal(snap.body, &c) != nil || !c.valid() {
		return c, "", false
	}
	binary, ok := componentCoreBinary(root, c)
	return c, binary, ok
}

func componentCoreBinary(root string, c installedCoreUpdate) (string, bool) {
	if !c.valid() || !nonReparse(root, true) {
		return "", false
	}
	dir := c.componentDir(root)
	if !nonReparse(dir, true) {
		return "", false
	}
	for _, n := range coreComponentFiles {
		if !nonReparse(filepath.Join(dir, n), false) {
			return "", false
		}
	}
	return filepath.Join(dir, "xray.exe"), true
}

func selectedCoreUpdate() (installedCoreUpdate, string, bool) {
	root, err := trustedComponentRoot()
	if err != nil {
		return installedCoreUpdate{}, "", false
	}
	snap, err := readComponentCoreSelection(root)
	if err != nil {
		return installedCoreUpdate{}, "", false
	}
	return selectedCoreFromSnapshot(root, snap)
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
	if v, handled := managedFilterVersionForUpdate(s); handled {
		return v
	}
	cfg, e := serviceConfig(s)
	if e != nil {
		return ""
	}
	exe := filepath.Join(filepath.Dir(cfg), "ProxiFyre.exe")
	owned := filepath.Join(protectedDir(), managedFilterDirName, "ProxiFyre.exe")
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
	_, product := componentNativeVersions(p)
	// Product version follows release tags; do not strip a nonzero fourth part.
	if product[0] == 0 || product[3] != 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", product[0], product[1], product[2])
}

func componentNativeVersions(p string) (file, product [4]uint32) {
	var zero [4]uint32
	v := syscall.NewLazyDLL("version.dll")
	name := utf(p)
	n, _, _ := v.NewProc("GetFileVersionInfoSizeW").Call(uintptr(unsafe.Pointer(name)), 0)
	if n < 52 || n > 2<<20 {
		return zero, zero
	}
	buf := make([]byte, n)
	ok, _, _ := v.NewProc("GetFileVersionInfoW").Call(uintptr(unsafe.Pointer(name)), 0, n, uintptr(unsafe.Pointer(&buf[0])))
	if ok == 0 {
		return zero, zero
	}
	vroot := utf("\\")
	var data uintptr
	var words uint32
	ok, _, _ = v.NewProc("VerQueryValueW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(vroot)), uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&words)))
	base := uintptr(unsafe.Pointer(&buf[0]))
	if ok == 0 || words < 52 || data < base || data > base+n-52 {
		return zero, zero
	}
	fixed := (*[13]uint32)(unsafe.Pointer(data))
	if fixed[0] != 0xfeef04bd {
		return zero, zero
	}
	return [4]uint32{fixed[2] >> 16, fixed[2] & 65535, fixed[3] >> 16, fixed[3] & 65535},
		[4]uint32{fixed[4] >> 16, fixed[4] & 65535, fixed[5] >> 16, fixed[5] & 65535}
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
	return validateStagedXrayForSites(ctx, dir, version, SiteRules{})
}

func validateStagedXrayForSites(ctx context.Context, dir, version string, sites SiteRules) error {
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
	return validateCandidateGeoRules(ctx, exe, dir, sites)
}

// A running update first selects the candidate only in this process. If the
// application exits during its trial connection, the next launch still reads
// the previous durable selection, independently of the connection journals.
type componentCoreTransaction struct {
	root      string
	previous  componentCoreSelectionSnapshot
	candidate installedCoreUpdate
	committed bool // accessed with componentCoreSelectionMu
}

var (
	componentCoreSelectionMu sync.Mutex
	componentCoreOverride    atomic.Pointer[componentCoreTransaction]
)

func (t *componentCoreTransaction) requireSelection(want componentCoreSelectionSnapshot) error {
	now, err := readComponentCoreSelection(t.root)
	if err != nil {
		return err
	}
	if !now.equal(want) {
		return fmt.Errorf("выбранная версия Xray изменилась во время обновления")
	}
	return nil
}

func (t *componentCoreTransaction) Activate() error {
	componentCoreSelectionMu.Lock()
	defer componentCoreSelectionMu.Unlock()
	if t.committed || componentCoreOverride.Load() != nil {
		return fmt.Errorf("версия Xray уже выбрана для проверки")
	}
	if err := t.requireSelection(t.previous); err != nil {
		return err
	}
	if _, ok := componentCoreBinary(t.root, t.candidate); !ok {
		return fmt.Errorf("подготовленное ядро Xray недоступно")
	}
	componentCoreOverride.Store(t)
	return nil
}

func (t *componentCoreTransaction) Verify(run *coreRun) error {
	if componentCoreOverride.Load() != t {
		return fmt.Errorf("проверяемая версия Xray не выбрана")
	}
	binary, ok := componentCoreBinary(t.root, t.candidate)
	if !ok || !run.alive() || run.done == nil || run.cmd == nil || run.cmd.Process == nil || run.updateFallback != "" ||
		run.updateResumeFailed || !strings.EqualFold(filepath.Clean(run.cmd.Path), binary) {
		return fmt.Errorf("не удалось подтвердить запуск новой версии Xray")
	}
	return nil
}

func (t *componentCoreTransaction) candidateSelection() componentCoreSelectionSnapshot {
	return componentCoreSelectionSnapshot{present: true, body: jsonBytes(t.candidate)}
}

func (t *componentCoreTransaction) Commit() error {
	componentCoreSelectionMu.Lock()
	defer componentCoreSelectionMu.Unlock()
	if t.committed || componentCoreOverride.Load() != t {
		return fmt.Errorf("версия Xray не выбрана для применения")
	}
	if err := t.requireSelection(t.previous); err != nil {
		return err
	}
	if _, ok := componentCoreBinary(t.root, t.candidate); !ok {
		return fmt.Errorf("подготовленное ядро Xray недоступно")
	}
	if previous, _, ok := selectedCoreFromSnapshot(t.root, t.previous); ok && previous != t.candidate {
		if err := atomicWrite(filepath.Join(t.root, "previous-xray.json"), jsonBytes(previous)); err != nil {
			return fmt.Errorf("Не удалось сохранить сведения о предыдущей версии Xray")
		}
	}
	if err := atomicWrite(filepath.Join(t.root, componentCoreSelection), t.candidateSelection().body); err != nil {
		return fmt.Errorf("не удалось сохранить выбранную версию Xray: %w", err)
	}
	t.committed = true
	componentCoreOverride.Store(nil)
	return nil
}

func (t *componentCoreTransaction) Rollback() error {
	componentCoreSelectionMu.Lock()
	defer componentCoreSelectionMu.Unlock()
	if another := componentCoreOverride.Load(); another != nil && another != t {
		return fmt.Errorf("другая версия Xray уже выбрана для проверки")
	}
	if !t.committed {
		if !componentCoreOverride.CompareAndSwap(t, nil) {
			// A rejected activation made no write. Nothing to roll back.
			return nil
		}
		return t.requireSelection(t.previous)
	}
	if err := t.requireSelection(t.candidateSelection()); err != nil {
		return err
	}
	cfg := filepath.Join(t.root, componentCoreSelection)
	var err error
	if t.previous.present {
		err = atomicWrite(cfg, t.previous.body)
	} else {
		err = os.Remove(cfg)
	}
	if err != nil {
		return fmt.Errorf("не удалось восстановить предыдущий выбор Xray: %w", err)
	}
	t.committed = false
	return nil
}

func (t *componentCoreTransaction) Discard() {
	componentCoreSelectionMu.Lock()
	defer componentCoreSelectionMu.Unlock()
	// The package is cached by version and verified digest, never removed
	// here: another operation may have used it as an earlier selection.
	componentCoreOverride.CompareAndSwap(t, nil)
}

func prepareComponentCore(ctx context.Context, u componentUpdate, sites SiteRules) (_ *componentCoreTransaction, preparationErr error) {
	root, e := trustedComponentRoot()
	if e != nil {
		return nil, e
	}
	previous, e := readComponentCoreSelection(root)
	if e != nil {
		return nil, e
	}
	current := embeddedXrayVersion
	if c, _, ok := selectedCoreFromSnapshot(root, previous); ok {
		current = c.Version
	}
	if current != u.Current {
		return nil, fmt.Errorf("версия Xray изменилась; повторите проверку обновлений")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	b, e := fetchVerifiedCore(ctx, routedComponentClient(ctx, true), u)
	if e != nil {
		return nil, e
	}
	observe := componentLifecycle(ctx)
	observe.emit(diagUpdateCore, diagUpdatePackageVerify, diagUpdateStarted)
	defer func() { observe.finish(diagUpdateCore, diagUpdatePackageVerify, diagUpdateVerified, preparationErr) }()
	digest, ok := u.Package.sha256()
	if !ok {
		return nil, fmt.Errorf("не удалось подтвердить контрольную сумму")
	}
	candidate := installedCoreUpdate{Version: u.Latest, Digest: hex.EncodeToString(digest[:])}
	if !candidate.valid() {
		return nil, fmt.Errorf("неверная версия подготовленного Xray")
	}
	dir := candidate.componentDir(root)
	work, e := os.MkdirTemp(root, "update-stage-")
	if e != nil {
		return nil, fmt.Errorf("не удалось создать временную папку ядра")
	}
	defer func() {
		if strings.EqualFold(filepath.Dir(work), root) && strings.HasPrefix(filepath.Base(work), "update-stage-") {
			_ = os.RemoveAll(work)
		}
	}()
	if e = unpackVerifiedXray(b, work); e != nil {
		return nil, e
	}
	valCtx, stop := context.WithTimeout(ctx, 18*time.Second)
	defer stop()
	if e = validateStagedXrayForSites(valCtx, work, candidate.Version, sites); e != nil {
		return nil, e
	}
	// Never replace an existing executable. An abandoned version does not become active.
	if _, e = os.Lstat(dir); e == nil {
		if !nonReparse(dir, true) {
			return nil, fmt.Errorf("папка обновления имеет недопустимый тип")
		}
		for _, n := range coreComponentFiles {
			old, new := filepath.Join(dir, n), filepath.Join(work, n)
			fi, e := os.Stat(new)
			if e != nil || !nonReparse(old, false) {
				return nil, fmt.Errorf("существующая копия обновления не прошла проверку")
			}
			a, e := readFixedSize(old, fi.Size())
			d, de := readFixedSize(new, fi.Size())
			if e != nil || de != nil || !bytes.Equal(a, d) {
				return nil, fmt.Errorf("существующая копия обновления отличается; она оставлена без изменений")
			}
		}
	} else if !os.IsNotExist(e) {
		return nil, fmt.Errorf("не удалось проверить каталог обновления")
	} else if e = os.Rename(work, dir); e != nil {
		return nil, fmt.Errorf("не удалось сохранить отдельную версию Xray")
	}
	if err := recordVerifiedCore(root, candidate); err != nil {
		return nil, err
	}
	return &componentCoreTransaction{root: root, previous: previous, candidate: candidate}, nil
}

// Preserve the previous entry point for callers that install while disconnected.
func stageComponentCore(u componentUpdate) error {
	t, err := prepareComponentCore(context.Background(), u, SiteRules{})
	if err != nil {
		return err
	}
	defer t.Discard()
	if err := t.Activate(); err != nil {
		return err
	}
	return t.Commit()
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
	componentCoreSelectionMu.Lock()
	defer componentCoreSelectionMu.Unlock()
	if componentCoreOverride.Load() != nil {
		return fmt.Errorf("другое обновление Xray уже выполняется")
	}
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

// Test the complete live configuration before the transaction may stop it.
// stdin keeps the candidate configuration out of the command line and off disk.
func (t *componentCoreTransaction) testLiveConfig(ctx context.Context, live *coreRun) error {
	binary, ok := componentCoreBinary(t.root, t.candidate)
	if !ok || !live.alive() || live.dir == "" {
		return fmt.Errorf("Не удалось подтвердить ядро или активный сеанс")
	}
	release, err := holdRuntimeCoreExecutable(binary)
	if err != nil {
		return err
	}
	defer release()
	raw, err := appUpdateReadLocal(filepath.Join(live.dir, "config.json"), 16<<20)
	if err != nil {
		return fmt.Errorf("Не удалось прочитать конфигурацию активного Xray")
	}
	defer clear(raw)
	body, err := coreConfigBytes(raw, t.candidate.Version)
	if err != nil {
		return err
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := hidden(ctx, binary, "run", "-test", "-format", "json", "-c", "stdin:")
	cmd.Dir = filepath.Dir(binary)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+cmd.Dir)
	cmd.Stdin = bytes.NewReader(body)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("Xray %s не прошёл проверку полной конфигурации (%w)", t.candidate.Version, err)
	}
	return nil
}
