//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var crypt = syscall.NewLazyDLL("crypt32.dll")
var shell = syscall.NewLazyDLL("shell32.dll")
var user = syscall.NewLazyDLL("user32.dll")
var ownExe string

const svcName = "ProxiFyreService"

func utf(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
func admin() bool          { r, _, _ := shell.NewProc("IsUserAnAdmin").Call(); return r != 0 }
func shellOpen(verb, file, args string) error {
	r, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(utf(verb))), uintptr(unsafe.Pointer(utf(file))), uintptr(unsafe.Pointer(utf(args))), 0, 1)
	if r <= 32 {
		return fmt.Errorf("Windows не удалось открыть файл (код %d)", r)
	}
	return nil
}
func localDir() string {
	if bound := validatedProfileLocalDir(); bound != "" {
		return bound
	}
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "XProxy")
}

// The app window binds this once from the native Program Files known
// folder. Test harnesses and separately authenticated worker entry points
// that do not start a normal GUI keep their own existing path setup.
type runtimeWorkspace struct {
	mu      sync.Mutex
	base    string
	root    string
	release func()
}

var guiRuntimeWorkspace *runtimeWorkspace

var errRuntimeWorkspaceUnsafe = errors.New("Защита рабочей папки XProxy не подтверждена. Профиль и настройки доступны, но подключение и изменения компонентов остановлены. Существующие файлы не изменены")

func bindGUIRuntimeWorkspace() func() {
	w := &runtimeWorkspace{}
	if base, err := appUpdateBasePath(); err == nil {
		w.base = base
		w.root = filepath.Join(filepath.Dir(base), "XProxy")
	}
	guiRuntimeWorkspace = w
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.release != nil {
			w.release()
			w.release = nil
		}
	}
}

func runtimeProgramFiles() string {
	if w := guiRuntimeWorkspace; w != nil {
		if w.base == "" {
			return ""
		}
		return filepath.Dir(w.base)
	}
	return os.Getenv("ProgramFiles")
}

func protectedDir() string {
	if w := guiRuntimeWorkspace; w != nil {
		if w.root == "" {
			// A failed native lookup must not fall through to a relative
			// path or to the inherited ProgramFiles environment override.
			return "\x00"
		}
		return w.root
	}
	return filepath.Join(runtimeProgramFiles(), "XProxy")
}

func (w *runtimeWorkspace) available() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.release != nil
}

func runtimeWorkspaceReadable() bool {
	return guiRuntimeWorkspace == nil || guiRuntimeWorkspace.available()
}

// Unlike binaries and update helpers, the workspace contains live Xray
// credentials and recovery data. Read/list grants to ordinary accounts
// make an object unsuitable even when it is protected against writes.
func runtimeConfidentialACL(acl []byte) bool {
	if len(acl) < 8 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return false
		}
		sz := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if sz < 16 || off+sz > len(acl) || acl[off] > 1 {
			return false
		}
		if acl[off] == 0 && binary.LittleEndian.Uint32(acl[off+4:off+8]) != 0 &&
			!bootstrapTrustedSID(acl[off+8:off+sz]) {
			return false
		}
		off += sz
	}
	return true
}

func runtimeConfidentialObject(path string, dir bool, requireProtected bool) bool {
	h, _, release, err := appFullUninstallCoreOpenAccess(path, dir, false, true, false)
	if err != nil {
		return false
	}
	defer release()
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return false
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, protected := appUpdateACLParts(sd)
	return (!requireProtected || protected) && bootstrapOwnerTrusted(owner) && runtimeConfidentialACL(acl)
}

// Inspect without creating/migrating any existing folder. When a user has
// actually requested Connect/installation, create only the missing canonical
// directory under the verified parent with its final protected permissions.
func checkRuntimeWorkspace(create bool) (bool, error) {
	w := guiRuntimeWorkspace
	if w == nil {
		return true, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.release != nil {
		return true, nil
	}
	if w.base == "" || w.root != filepath.Join(filepath.Dir(w.base), "XProxy") {
		return false, errRuntimeWorkspaceUnsafe
	}
	if _, err := os.Lstat(w.root); os.IsNotExist(err) && !create {
		// A missing root is harmless for GUI and settings; no journal has
		// been trusted or modified. Return an error for an untrusted parent.
		unlock, err := holdProtectedStartupParents(w.base)
		if err != nil {
			return false, errRuntimeWorkspaceUnsafe
		}
		unlock()
		return false, nil
	}
	parentUnlock, err := profileOpenDirectoryChain(filepath.Dir(w.base))
	if err != nil {
		return false, errRuntimeWorkspaceUnsafe
	}
	defer parentUnlock()
	parentTrust, err := holdProtectedStartupParents(w.base)
	if err != nil {
		return false, errRuntimeWorkspaceUnsafe
	}
	defer parentTrust()
	if _, err := os.Lstat(w.root); os.IsNotExist(err) && create {
		if err = filterUpdatePrivateDir(w.root, true); err != nil {
			return false, errRuntimeWorkspaceUnsafe
		}
	}
	release, err := profileOpenDirectoryChain(w.root)
	if err != nil {
		return false, errRuntimeWorkspaceUnsafe
	}
	if !runtimeConfidentialObject(w.root, true, true) {
		release()
		return false, errRuntimeWorkspaceUnsafe
	}
	w.release = release
	return true, nil
}

func requireRuntimeWorkspace() error {
	_, err := checkRuntimeWorkspace(true)
	return err
}

var errRuntimeWorkspaceRepairCancelled = errors.New("Исправление рабочей папки отменено")
var errRuntimeWorkspaceRepairPending = errors.New("Сначала отключите прежнее соединение и завершите восстановление XProxy. Права и файлы рабочей папки не изменены")
var errRuntimeWorkspaceLegacyCore = errors.New("Не подтверждён целый штатный пакет Xray. Прежняя рабочая папка и её файлы сохранены")

func runtimeNetworkProcessPresent() (bool, error) {
	snapshot, _, err := kernel.NewProc("CreateToolhelp32Snapshot").Call(2, 0)
	if snapshot == ^uintptr(0) {
		return false, err
	}
	defer kernel.NewProc("CloseHandle").Call(snapshot)
	entry := processEntry{size: uint32(unsafe.Sizeof(processEntry{}))}
	first, next := kernel.NewProc("Process32FirstW"), kernel.NewProc("Process32NextW")
	ok, _, err := first.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	if ok == 0 {
		return false, err
	}
	for ok != 0 {
		name := syscall.UTF16ToString(entry.name[:])
		if strings.EqualFold(name, "xray.exe") || strings.EqualFold(name, "ProxiFyre.exe") {
			return true, nil
		}
		ok, _, err = next.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}
	if !errors.Is(err, syscall.Errno(18)) { // ERROR_NO_MORE_FILES
		return false, err
	}
	return false, nil
}

func runtimeLegacyRepairIdle(w *runtimeWorkspace, sid string) error {
	actual, err := startupUser()
	if err != nil || actual != sid {
		return errors.New("Восстановление XProxy: запустите программу из исходной учётной записи Windows.")
	}
	status := appFullUninstallCoreReadStartup(sid)
	if status.unknown {
		return errors.New("Не удалось прочитать задания автозапуска XProxy. Проверьте доступность Планировщика заданий Windows.")
	}
	if status.other {
		return errors.New("Найден автозапуск XProxy другой учётной записи. Проверьте её сеанс перед восстановлением.")
	}
	for _, entry := range []struct{ path, label string }{
		{filepath.Join(localDir(), "browser-proxy-recovery.dpapi"), "прокси Windows"},
		{filterUpdateJournalPath(w.root), "обновления встроенного ProxiFyre"},
		{externalFilterJournal(w.root), "обновления внешнего ProxiFyre"},
	} {
		if appFullUninstallCoreBlockJournal(entry.path) != nil {
			return fmt.Errorf("Требуется восстановление %s. Проверьте журнал %s", entry.label, filepath.Base(entry.path))
		}
	}
	s, present, err := inspectService(svcName)
	if err != nil {
		return fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	if present && s.State != "Stopped" {
		return fmt.Errorf("Служба ProxiFyre в состоянии %s. Завершите её сеанс перед восстановлением", s.State)
	}
	active, err := runtimeNetworkProcessPresent()
	if err != nil {
		return fmt.Errorf("Не удалось проверить процессы Xray и ProxiFyre: %w", err)
	}
	if active {
		return errors.New("В Windows ещё работает xray.exe или ProxiFyre.exe. Завершите соединение в программе, которая его запустила.")
	}
	return nil
}

// An old writable selection cannot authorize elevated execution. Preserve
// the descriptor and restart with the verified base package.
func archiveLegacySelection(root, sid string) error {
	path := filepath.Join(root, componentCoreSelection)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	if !nonReparse(path, false) || appLegacyCleanupCheckProfileOwner(path, false, sid) != nil {
		return errors.New("Не подтверждены права на selected-xray-update.json. Файл сохранён.")
	}
	snap, err := readComponentCoreSelection(root)
	if err != nil {
		return err
	}
	if _, ok := appFullUninstallCoreSelectionShape(snap.body); !ok {
		return errors.New("Файл выбора версии Xray повреждён. Исходный файл сохранён.")
	}
	dst := filepath.Join(root, "saved-xray-"+id()+".json")
	if err := os.Rename(path, dst); err != nil {
		return fmt.Errorf("Не удалось сохранить прежний выбор Xray: %w", err)
	}
	return nil
}

// Keep the entire old embedded Xray package open and verify its ordinary
// native files, exact ownership and pinned official bytes. A different core,
// partial package, or unexpected file is never blessed by an ACL repair.
func holdRuntimeLegacyCore(root, sid string) (func(), func(bool) bool, error) {
	dir := filepath.Join(root, "core-v"+embeddedXrayVersion)
	unlockDir, err := profileOpenDirectoryChain(dir)
	if os.IsNotExist(err) {
		return func() {}, func(bool) bool {
			_, err := os.Lstat(dir)
			return os.IsNotExist(err)
		}, nil
	}
	if err != nil {
		return nil, nil, errRuntimeWorkspaceLegacyCore
	}
	type member struct {
		h   syscall.Handle
		pin appFullUninstallCorePin
	}
	var files []member
	releases := []func(){unlockDir}
	closeAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	fail := func() (func(), func(bool) bool, error) {
		closeAll()
		return nil, nil, errRuntimeWorkspaceLegacyCore
	}
	if appLegacyCleanupCheckProfileOwner(dir, true, sid) != nil {
		return fail()
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(appFullUninstallCorePins) {
		return fail()
	}
	for _, entry := range entries {
		pin, known := appFullUninstallCorePins[entry.Name()]
		if !known {
			return fail()
		}
		h, info, release, err := appFullUninstallCoreOpenAccess(filepath.Join(dir, entry.Name()), false, false, true, true)
		if err != nil {
			return fail()
		}
		releases = append(releases, release)
		if uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow) != pin.size || appLegacyCleanupProfileOwner(h, sid) != nil {
			return fail()
		}
		files = append(files, member{h, pin})
	}
	// The initial proof may run on known legacy ACLs. The postcondition
	// refuses to start any executable whose children still grant writes.
	verify := func(private bool) bool {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != len(files) ||
			(private && !appFullUninstallCorePrivate(dir, true)) {
			return false
		}
		for _, x := range files {
			if private && !appFullUninstallCorePrivateHandle(x.h) {
				return false
			}
			if _, err := syscall.Seek(x.h, 0, 0); err != nil || !appFullUninstallCoreMatchBytes(x.h, x.pin) {
				return false
			}
		}
		return true
	}
	if !verify(false) {
		return fail()
	}
	return closeAll, verify, nil
}

// Only adopt an exact, stopped, managed session with no previous bytes to
// restore. Never carry writable legacy payloads into privileged recovery.
func legacySessionMatches(root string, s service, raw, cfg []byte) bool {
	if s.State != "Stopped" || !ownsBootstrapFilter(root, s) {
		return false
	}
	normalized := comparableFilterConfig(cfg)
	if normalized == nil {
		return false
	}
	expected := journal{ConfigPath: filepath.Join(root, managedFilterDirName, filterConfigFile), NewHash: hash(cfg), NormalizedHash: hash(normalized)}
	return bytes.Equal(raw, jsonBytes(expected))
}

var errLegacySessionMismatch = errors.New("Не удалось подтвердить журнал прежнего сеанса и конфигурацию ProxiFyre. Файлы сохранены. Проверьте службу и конфигурацию фильтра")

func holdLegacySession(root string) (func(), error) {
	path := filepath.Join(root, "session.json")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil
	}
	h, info, closeLog, err := appFullUninstallCoreOpenAccess(path, false, false, true, true)
	if err != nil {
		return nil, errLegacySessionMismatch
	}
	ok := false
	defer func() {
		if !ok {
			closeLog()
		}
	}()
	if info.FileSizeHigh != 0 || info.FileSizeLow > 4096 {
		return nil, errLegacySessionMismatch
	}
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return nil, errLegacySessionMismatch
	}
	owner, _, _ := appUpdateACLParts(sd)
	trusted := bootstrapOwnerTrusted(owner)
	kernel.NewProc("LocalFree").Call(sd)
	if !trusted {
		return nil, errLegacySessionMismatch
	}
	s, err := getService()
	if err != nil || !ownsBootstrapFilter(root, s) || s.State != "Stopped" {
		return nil, errLegacySessionMismatch
	}
	dir := filepath.Join(root, managedFilterDirName)
	p := filepath.Join(dir, filterConfigFile)
	ch, ci, closeCfg, err := appFullUninstallCoreOpenAccess(p, false, false, true, true)
	if err != nil {
		return nil, errLegacySessionMismatch
	}
	defer func() {
		if !ok {
			closeCfg()
		}
	}()
	if ci.FileSizeHigh != 0 || ci.FileSizeLow > 16<<20 || !runtimeConfidentialObject(dir, true, false) || !appFullUninstallCorePrivateHandle(ch) {
		return nil, errLegacySessionMismatch
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errLegacySessionMismatch
	}
	cfg, err := os.ReadFile(p)
	defer clear(cfg)
	if err != nil || !legacySessionMatches(root, s, raw, cfg) {
		return nil, errLegacySessionMismatch
	}
	ok = true
	return func() { closeCfg(); closeLog() }, nil
}

// Invoked with consent at startup or on Connect.
func repairRuntimeWorkspaceWithConsent(approve func() bool) error {
	w := guiRuntimeWorkspace
	if w == nil || w.root == "" {
		return errRuntimeWorkspaceUnsafe
	}
	parentUnlock, err := profileOpenDirectoryChain(filepath.Dir(w.base))
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	defer parentUnlock()
	parentTrust, err := holdProtectedStartupParents(w.base)
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	defer parentTrust()
	release, err := profileOpenDirectoryChain(w.root)
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	defer release()
	h, err := openBootstrapRootForACL(w.root)
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	defer syscall.CloseHandle(h)
	userSID, err := currentBootstrapUserSID()
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	owner, acl, protected := appUpdateACLParts(sd)
	safeLegacy := protected && bootstrapOwnerTrusted(owner) && legacyBootstrapACL(acl, userSID)
	kernel.NewProc("LocalFree").Call(sd)
	if !safeLegacy {
		return errRuntimeWorkspaceUnsafe
	}
	sid, err := startupUser()
	if err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	if err := runtimeLegacyRepairIdle(w, sid); err != nil {
		return err
	}
	if !approve() {
		return errRuntimeWorkspaceRepairCancelled
	}
	closePackage, verifyPackage, err := holdRuntimeLegacyCore(w.root, sid)
	if err != nil {
		return err
	}
	defer closePackage()
	if err := runtimeLegacyRepairIdle(w, sid); err != nil {
		return err
	}
	releaseSession, err := holdLegacySession(w.root)
	if err != nil {
		return err
	}
	pending := releaseSession != nil
	defer func() {
		if releaseSession != nil {
			releaseSession()
		}
	}()
	if err := runtimeLegacyRepairIdle(w, sid); err != nil {
		return err
	}
	if err := archiveLegacySelection(w.root, sid); err != nil {
		return err
	}
	if err := tightenLegacyBootstrapACL(h, userSID); err != nil {
		return errRuntimeWorkspaceUnsafe
	}
	if !verifyPackage(true) {
		return errors.New("Права рабочей папки исправлены, но проверка установленного Xray не завершилась. Запуск ядра остановлен; файлы не удалены")
	}
	if err := runtimeLegacyRepairIdle(w, sid); err != nil {
		return err
	}
	if err := appFullUninstallCoreBlockJournal(filepath.Join(w.root, componentCoreSelection)); err != nil {
		return err
	}
	if err := requireRuntimeWorkspace(); err != nil {
		return err
	}
	if !pending {
		return appFullUninstallCoreBlockJournal(filepath.Join(w.root, "session.json"))
	}
	if !runtimeConfidentialObject(filepath.Join(w.root, "session.json"), false, false) {
		return errRuntimeWorkspaceUnsafe
	}
	releaseSession()
	releaseSession = nil
	return restoreFilterSession()
}

func openRuntimeChildDir(path string) (func(), error) {
	if guiRuntimeWorkspace == nil {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	if err := requireRuntimeWorkspace(); err != nil || filepath.Dir(path) != protectedDir() {
		return nil, errRuntimeWorkspaceUnsafe
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err = filterUpdatePrivateDir(path, true); err != nil {
			return nil, errRuntimeWorkspaceUnsafe
		}
	}
	release, err := profileOpenDirectoryChain(path)
	if err != nil {
		return nil, errRuntimeWorkspaceUnsafe
	}
	if !runtimeConfidentialObject(path, true, false) {
		release()
		return nil, errRuntimeWorkspaceUnsafe
	}
	return release, nil
}

// An existing component can outlive a folder migration. Do not execute it
// merely because its parent workspace is trusted: hold the precise ordinary
// executable and verify its own and its package directory's permissions.
func holdRuntimeCoreExecutable(binary string) (func(), error) {
	if guiRuntimeWorkspace == nil {
		return func() {}, nil
	}
	if err := requireRuntimeWorkspace(); err != nil || !strings.EqualFold(filepath.Base(binary), "xray.exe") ||
		!strings.EqualFold(filepath.Dir(filepath.Dir(binary)), protectedDir()) {
		return nil, errRuntimeWorkspaceUnsafe
	}
	h, info, release, err := appFullUninstallCoreOpenAccess(binary, false, false, true, true)
	if err != nil {
		return nil, errRuntimeWorkspaceUnsafe
	}
	if !appFullUninstallCorePrivateHandle(h) || !appFullUninstallCorePrivate(filepath.Dir(binary), true) {
		release()
		return nil, errRuntimeWorkspaceUnsafe
	}
	if strings.EqualFold(binary, coreExe()) {
		pin := appFullUninstallCorePins["xray.exe"]
		if uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow) != pin.size || !appFullUninstallCoreMatchBytes(h, pin) {
			release()
			return nil, errRuntimeWorkspaceLegacyCore
		}
	}
	return release, nil
}

func coreExe() string     { return filepath.Join(protectedDir(), "core-v26.11.9", "xray.exe") }
func journalPath() string { return filepath.Join(protectedDir(), "session.json") }

var errXProxyAlreadyRunning = errors.New("XProxy уже запущен")

func mutex() (uintptr, error) {
	h, _, e := kernel.NewProc("CreateMutexW").Call(0, 1, uintptr(unsafe.Pointer(utf(`Global\XProxy-Selective-Preview-v1`))))
	if h == 0 {
		return 0, e
	}
	if e == syscall.Errno(183) {
		kernel.NewProc("CloseHandle").Call(h)
		return 0, errXProxyAlreadyRunning
	}
	return h, nil
}

type blob struct {
	N uint32
	P *byte
}

func dpapi(b []byte, protect bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("Пустые данные")
	}
	in := blob{uint32(len(b)), &b[0]}
	out := blob{}
	var r uintptr
	var e error
	if protect {
		r, _, e = crypt.NewProc("CryptProtectData").Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	} else {
		r, _, e = crypt.NewProc("CryptUnprotectData").Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	}
	if r == 0 {
		return nil, e
	}
	defer kernel.NewProc("LocalFree").Call(uintptr(unsafe.Pointer(out.P)))
	return append([]byte(nil), unsafe.Slice(out.P, int(out.N))...), nil
}
func atomicWrite(p string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(p), ".xproxy-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	r, _, err := kernel.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(utf(tmp))), uintptr(unsafe.Pointer(utf(p))), 1|8)
	if r == 0 {
		return err
	}
	return nil
}
func loadState() (State, error) {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	raw, err := checkedLocalSettingsRead(true)
	if err != nil {
		return State{}, err
	}
	return decodeLocalProfile(raw)
}
func saveState(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	defer clear(b)
	cipher, err := dpapi(b, true)
	if err != nil {
		return err
	}
	return saveLocalSettings(true, cipher)
}
func jsonBytes(o any) []byte    { b, _ := json.MarshalIndent(o, "", "  "); return b }
func systemExe(s string) string { return filepath.Join(os.Getenv("SystemRoot"), "System32", s) }
func hidden(ctx context.Context, p string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, p, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}
func ps(script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if guiRuntimeWorkspace == nil {
		return hidden(ctx, systemExe(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script).Output()
	}
	programFiles := runtimeProgramFiles()
	system, err := externalFilterSystemDir()
	if err != nil || programFiles == "" {
		return nil, errRuntimeWorkspaceUnsafe
	}
	engine := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	if err := appUpdatePathCheck(engine, false); err != nil {
		return nil, errRuntimeWorkspaceUnsafe
	}
	cmd := hidden(ctx, engine, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Dir = system
	cmd.Env = append(os.Environ(), "ProgramFiles="+programFiles, "SystemRoot="+filepath.Dir(system),
		"PSModulePath="+filepath.Join(filepath.Dir(engine), "Modules"))
	return cmd.Output()
}

type service struct {
	State, StartMode, PathName, DisplayName string
	Win32ExitCode, ServiceExitCode          uint32
}

func getService() (service, error) {
	s, exists, err := inspectService(svcName)
	if err != nil {
		return s, fmt.Errorf("Не удалось прочитать состояние ProxiFyre: %w", err)
	}
	if !exists {
		return s, fmt.Errorf("Служба ProxiFyre отсутствует")
	}
	return s, nil
}
func serviceExecutablePath(s service) (string, error) {
	p := strings.TrimSpace(s.PathName)
	if strings.HasPrefix(p, `"`) {
		end := strings.Index(p[1:], `"`)
		if end < 0 {
			return "", fmt.Errorf("Неверный путь службы")
		}
		p = p[1 : end+1]
	} else {
		idx := strings.Index(strings.ToLower(p), ".exe")
		if idx < 0 {
			return "", fmt.Errorf("Неверный путь службы")
		}
		p = p[:idx+4]
	}
	if !strings.EqualFold(filepath.Base(p), "ProxiFyre.exe") {
		return "", fmt.Errorf("Неожиданный исполняемый файл службы")
	}
	root := filepath.Clean(runtimeProgramFiles())
	clean := filepath.Clean(p)
	if !filepath.IsAbs(root) || !filepath.IsAbs(p) ||
		!strings.HasPrefix(strings.ToLower(clean), strings.ToLower(root)+`\`) {
		return "", fmt.Errorf("Поддерживается установка ProxiFyre x64 в Program Files")
	}
	return clean, nil
}

var errFilterServiceImageMissing = errors.New("Файл службы ProxiFyre не найден")

func serviceConfig(s service) (string, error) {
	exe, err := serviceExecutablePath(s)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(exe); os.IsNotExist(err) {
		return "", errFilterServiceImageMissing
	} else if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return "", fmt.Errorf("Файл службы ProxiFyre недоступен: %w", err)
	} else if !nonReparse(exe, false) {
		return "", fmt.Errorf("Файл службы ProxiFyre имеет недопустимый тип")
	}
	return filepath.Join(filepath.Dir(exe), filterConfigFile), nil
}

func filterConfigPathForRecovery(s service) (string, error) {
	path, err := serviceConfig(s)
	if !errors.Is(err, errFilterServiceImageMissing) || s.State != "Stopped" {
		return path, err
	}
	root, rootErr := managedFilterRoot()
	dir := filepath.Join(root, managedFilterDirName)
	// The package can be repaired separately. The session owns its old
	// configuration only at the exact managed SCM path and in a real
	// directory. Never create a missing directory to clear a recovery log.
	if rootErr != nil || !ownsBootstrapFilter(root, s) || !nonReparse(dir, true) {
		return "", err
	}
	p := filepath.Join(dir, filterConfigFile)
	if _, e := os.Lstat(p); e == nil && !nonReparse(p, false) || e != nil && !os.IsNotExist(e) {
		return "", fmt.Errorf("Не удалось подтвердить исходную конфигурацию ProxiFyre")
	}
	return p, nil
}

func waitService(want string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		s, e := getService()
		if e != nil {
			return e
		}
		if s.State == want {
			return nil
		}
		if want == "Running" && s.State == "Stopped" {
			return filterStoppedError(s)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("Служба ProxiFyre не перешла в состояние %s", want)
}

func filterStoppedError(s service) error {
	if s.Win32ExitCode != 0 {
		err := filterSCMError("запуск", syscall.Errno(s.Win32ExitCode))
		if s.ServiceExitCode != 0 {
			return fmt.Errorf("%w; код самой службы %d", err, s.ServiceExitCode)
		}
		return err
	}
	if s.ServiceExitCode != 0 {
		return fmt.Errorf("ProxiFyre остановилась при запуске (код службы %d)", s.ServiceExitCode)
	}
	return fmt.Errorf("ProxiFyre остановилась при запуске; проверьте её журнал")
}

func filterSCMError(action string, err error) error {
	var code syscall.Errno
	if errors.As(err, &code) && code != 0 {
		return fmt.Errorf("ProxiFyre: %s не выполнен, код Windows %d: %w", action, uint32(code), code)
	}
	return fmt.Errorf("ProxiFyre: %s не выполнен: %w", action, err)
}

func controlFilterService(action string) error {
	var access uint32
	switch action {
	case "start":
		access = 0x0010 // SERVICE_START
	case "stop":
		access = 0x0020 // SERVICE_STOP
	default:
		return fmt.Errorf("неподдерживаемая операция службы ProxiFyre")
	}
	manager, _, err := scm.NewProc("OpenSCManagerW").Call(0, 0, 1)
	if manager == 0 {
		return err
	}
	closeService := scm.NewProc("CloseServiceHandle")
	defer closeService.Call(manager)
	h, _, err := scm.NewProc("OpenServiceW").Call(manager, uintptr(unsafe.Pointer(utf(svcName))), uintptr(access))
	if h == 0 {
		return err
	}
	defer closeService.Call(h)
	var ok uintptr
	if action == "start" {
		ok, _, err = scm.NewProc("StartServiceW").Call(h, 0, 0)
	} else {
		var status [7]uint32
		ok, _, err = scm.NewProc("ControlService").Call(h, 1, uintptr(unsafe.Pointer(&status[0]))) // SERVICE_CONTROL_STOP
	}
	if ok == 0 {
		return err
	}
	return nil
}

func serviceCommand(action, want string) error {
	if err := controlFilterService(action); err != nil {
		if s, queryErr := getService(); queryErr == nil && s.State == want {
			return nil
		}
		return filterSCMError(action, err)
	}
	return waitService(want, 20*time.Second)
}

// Back up the old configuration on disk before any service change. Recovery is possible after a crash.
type journal struct {
	ConfigPath     string
	OldExists      bool
	Old            []byte
	NewHash        string
	NormalizedHash string
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func comparableFilterConfig(raw []byte) []byte {
	var config obj
	if json.Unmarshal(raw, &config) != nil || config == nil {
		return nil
	}
	if dns, ok := config["dns"].(obj); ok {
		for _, name := range []string{"proxyId", "serverOverride"} {
			if dns[name] == nil {
				delete(dns, name)
			}
		}
	}
	if proxies, ok := config["proxies"].([]any); ok {
		for _, entry := range proxies {
			if proxy, ok := entry.(obj); ok {
				for _, name := range []string{"includeChildren", "tlsAllowInvalidCertificate"} {
					if proxy[name] == false {
						delete(proxy, name)
					}
				}
			}
		}
	}
	return jsonBytes(config)
}

func matchesSessionConfig(path string, current []byte, expectedHash string) bool {
	if hash(current) == expectedHash {
		return true
	}
	normalized := comparableFilterConfig(current)
	var legacy obj
	if json.Unmarshal(normalized, &legacy) == nil {
		if proxies, ok := legacy["proxies"].([]any); ok {
			for _, entry := range proxies {
				if proxy, ok := entry.(obj); ok {
					if _, exists := proxy["includeChildren"]; !exists {
						proxy["includeChildren"] = false
					}
				}
			}
			if hash(jsonBytes(legacy)) == expectedHash {
				return true
			}
		}
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || hash(backup) != expectedHash {
		return false
	}
	a, b := normalized, comparableFilterConfig(backup)
	return a != nil && b != nil && bytes.Equal(a, b)
}

func recoverSession() error {
	return recoverSessionParts(restoreBrowserProxy, restoreFilterSession)
}

func recoverSessionParts(browser, filter func() error) error {
	// Each restores only the system settings that this session owns.
	// An independent failure must not prevent the other recovery attempt.
	browserErr := browser()
	filterErr := filter()
	if browserErr != nil && filterErr != nil {
		return fmt.Errorf("прокси Windows: %w; ProxiFyre: %w", browserErr, filterErr)
	}
	if browserErr != nil {
		return browserErr
	}
	return filterErr
}

func restoreFilterSession() error {
	if guiRuntimeWorkspace != nil {
		ready, err := checkRuntimeWorkspace(false)
		if err != nil || !ready {
			return err
		}
		if _, e := os.Lstat(journalPath()); !os.IsNotExist(e) &&
			(e != nil || !runtimeConfidentialObject(journalPath(), false, false)) {
			return errRuntimeWorkspaceUnsafe
		}
	}
	b, e := os.ReadFile(journalPath())
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var j journal
	if e = json.Unmarshal(b, &j); e != nil {
		return fmt.Errorf("Повреждён журнал восстановления")
	}
	s, e := getService()
	if e != nil {
		return e
	}
	p, e := filterConfigPathForRecovery(s)
	if errors.Is(e, errFilterServiceImageMissing) {
		p, e = restoreMissingManagedFilterDirectory(s, j, b)
	}
	if e != nil {
		return fmt.Errorf("Не удалось восстановить исходную конфигурацию ProxiFyre; журнал сохранён: %w", e)
	}
	if !strings.EqualFold(p, j.ConfigPath) {
		return fmt.Errorf("Путь ProxiFyre изменился; восстановление вручную")
	}
	current, e := os.ReadFile(p)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	normalized := comparableFilterConfig(current)
	if (normalized == nil || hash(normalized) != j.NormalizedHash) && !matchesSessionConfig(p, current, j.NewHash) {
		oldOK := (j.OldExists && e == nil && bytes.Equal(current, j.Old)) || (!j.OldExists && os.IsNotExist(e))
		if oldOK && s.State == "Stopped" {
			return os.Remove(journalPath())
		}
		return fmt.Errorf("Конфигурация ProxiFyre была изменена извне; автоматическое восстановление отменено")
	}
	if s.State != "Stopped" {
		if e = serviceCommand("stop", "Stopped"); e != nil {
			return e
		}
	}
	if j.OldExists {
		e = atomicWrite(p, j.Old)
	} else {
		e = os.Remove(p)
		if os.IsNotExist(e) {
			e = nil
		}
	}
	if e != nil {
		return e
	}
	return os.Remove(journalPath())
}
func prepareFilter(f obj) error {
	return prepareFilterExpected(f, nil)
}

func prepareFilterExpected(f obj, expected *appUpdateFilterBaseline) error {
	if _, e := os.Stat(journalPath()); !os.IsNotExist(e) {
		return fmt.Errorf("Есть незавершённый сеанс; сначала нажмите Стоп / восстановить")
	}
	s, e := getService()
	if e != nil {
		return e
	}
	if s.State != "Stopped" || s.StartMode != "Manual" {
		return fmt.Errorf("ProxiFyre должна быть остановлена, тип запуска — вручную. Не запускайте её отдельно")
	}
	p, e := serviceConfig(s)
	if e != nil {
		return e
	}
	var old []byte
	if expected != nil {
		old, e = appUpdateReadLocal(p, 16<<20)
	} else {
		old, e = os.ReadFile(p)
	}
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if expected != nil && appUpdateFilterDigest(p, exists, old) != *expected {
		return fmt.Errorf("Конфигурация ProxiFyre изменилась; переподключение отменено")
	}
	b := jsonBytes(f)
	j := journal{ConfigPath: p, OldExists: exists, Old: old, NewHash: hash(b), NormalizedHash: hash(comparableFilterConfig(b))}
	record := jsonBytes(j)
	if e = atomicWrite(journalPath(), record); e != nil {
		return e
	}
	if expected != nil {
		// Just as WinINet does, check the last observed baseline again
		// after saving the journal and before changing external settings.
		now, readErr := appUpdateReadLocal(p, 16<<20)
		matches := (readErr == nil || os.IsNotExist(readErr)) &&
			appUpdateFilterDigest(p, readErr == nil, now) == *expected
		clear(now)
		if !matches {
			// Remove only the unchanged record we just wrote. The
			// standard recovery path handles remaining journals.
			cur, readErr := appUpdateReadLocal(journalPath(), int64(len(record)))
			if readErr == nil && bytes.Equal(cur, record) {
				_ = os.Remove(journalPath())
			}
			clear(cur)
			return fmt.Errorf("Конфигурация ProxiFyre изменилась; переподключение отменено")
		}
	}
	if e = atomicWrite(p, b); e != nil {
		return e
	}
	return nil
}

// Start the core as a child of a kill-on-close Windows job, so a GUI crash does not leave Xray running.
type jobBasic struct {
	PerProcess, PerJob   int64
	Flags                uint32
	MinWS, MaxWS         uintptr
	Active               uint32
	Affinity             uintptr
	Priority, Scheduling uint32
}
type ioCounters struct{ ReadOp, WriteOp, OtherOp, ReadBytes, WriteBytes, OtherBytes uint64 }
type jobLimits struct {
	Basic                                    jobBasic
	IO                                       ioCounters
	ProcessMem, JobMem, PeakProcess, PeakJob uintptr
}

func makeJob() (uintptr, error) {
	h, _, e := kernel.NewProc("CreateJobObjectW").Call(0, 0)
	if h == 0 {
		return 0, e
	}
	l := jobLimits{}
	l.Basic.Flags = 0x2000
	r, _, e := kernel.NewProc("SetInformationJobObject").Call(h, 9, uintptr(unsafe.Pointer(&l)), unsafe.Sizeof(l))
	if r == 0 {
		kernel.NewProc("CloseHandle").Call(h)
		return 0, e
	}
	return h, nil
}
func assignJob(job uintptr, pid int) error {
	p, _, e := kernel.NewProc("OpenProcess").Call(0x0001|0x0100, 0, uintptr(pid))
	if p == 0 {
		return e
	}
	defer kernel.NewProc("CloseHandle").Call(p)
	r, _, e := kernel.NewProc("AssignProcessToJobObject").Call(job, p)
	if r == 0 {
		return e
	}
	return nil
}

type coreRun struct {
	meterPort                int
	routePaths               map[string]activityRoute
	cmd                      *exec.Cmd
	done                     chan struct{}
	dir                      string
	job                      uintptr
	ports                    map[string]int
	sitePort                 int
	siteAuto                 bool
	browserLease             bool
	browserRecoveryAttempted bool
	activity                 *activityWriter
	filterLog                *filterTail
	exitReported             bool
	diagnosticID             [8]byte
	diagnosticSession        [8]byte
	diagnosticLive           atomic.Bool
	updateFallback           string
	updateResumeFailed       bool // A partial start needs manual cleanup, not a connected badge.
}

func (r *coreRun) stop() {
	if r == nil {
		return
	}
	if r.job != 0 {
		kernel.NewProc("CloseHandle").Call(r.job)
		r.job = 0
	}
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
		}
	}
	_ = os.RemoveAll(r.dir)
	r.diagnosticStopped()
}
func (r *coreRun) alive() bool {
	if r == nil {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}
func reservePorts(ids []string) (map[string]int, []net.Listener, error) {
	m := map[string]int{}
	var ls []net.Listener
	for _, id := range ids {
		if _, ok := m[id]; ok {
			continue
		}
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			for _, l := range ls {
				l.Close()
			}
			return nil, nil, e
		}
		ls = append(ls, l)
		m[id] = l.Addr().(*net.TCPAddr).Port
	}
	return m, ls, nil
}
func startCore(s State, ids []string) (*coreRun, obj, error) {
	return startCoreWithDiagnostics(s, ids, [8]byte{})
}

func startCoreWithDiagnostics(s State, ids []string, incident [8]byte) (*coreRun, obj, error) {
	return startCoreWithMode(s, ids, incident, false)
}

func startCoreWithMode(s State, ids []string, incident [8]byte, existingOnly bool) (*coreRun, obj, error) {
	if err := requireRuntimeWorkspace(); err != nil {
		return nil, nil, err
	}
	if trial := componentCoreOverride.Load(); trial != nil {
		// A trial connection must either use exactly the prepared candidate
		// or fail; its owner restores the previous selection and reconnects.
		binary, ok := componentCoreBinary(trial.root, trial.candidate)
		if !ok {
			return nil, nil, fmt.Errorf("подготовленное ядро Xray недоступно")
		}
		return startCoreBinary(s, ids, incident, binary, trial.candidate.Version)
	}
	ensure := ensureXray
	if existingOnly {
		ensure = func() error { return appUpdateCorePresent(coreExe()) }
	}
	if selected, binary, ok := selectedCoreUpdate(); ok {
		if existingOnly && appUpdateCorePresent(binary) != nil {
			return nil, nil, fmt.Errorf("выбранное ядро Xray недоступно")
		}
		var r *coreRun
		var f obj
		e := verifyReceipt(filepath.Dir(filepath.Dir(binary)), selected)
		if e == nil {
			r, f, e = startCoreBinary(s, ids, incident, binary, selected.Version)
		}
		if e == nil {
			return r, f, nil
		}
		if e = ensure(); e != nil {
			return nil, nil, fmt.Errorf("новый Xray не запустился и встроенное ядро недоступно")
		}
		r, f, e = startCoreBinary(s, ids, incident, coreExe(), embeddedXrayVersion)
		if e != nil {
			return nil, nil, fmt.Errorf("новый Xray не запустился; встроенное ядро тоже не запустилось: %w", e)
		}
		r.updateFallback = selected.Version
		if !existingOnly && incident != ([8]byte{}) {
			_ = revertComponentCore()
		}
		return r, f, nil
	}
	if e := ensure(); e != nil {
		return nil, nil, fmt.Errorf("Не удалось подготовить Xray: %w", e)
	}
	return startCoreBinary(s, ids, incident, coreExe(), embeddedXrayVersion)
}
func startCoreBinary(s State, ids []string, incident [8]byte, binary, version string) (*coreRun, obj, error) {
	unlock, err := holdRuntimeCoreExecutable(binary)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	activity := map[string]activityRoute{}
	for _, rule := range s.Rules {
		key := activityKey(rule.Path)
		if _, exists := activity[key]; !exists {
			label := filepath.Base(rule.Path)
			activity[key] = activityRoute{tag: fmt.Sprintf("xproxy-app-%d", len(activity)+1), label: label}
		}
	}
	keys := append([]string(nil), ids...)
	meter := incident != ([8]byte{}) && (len(activity) > 0 || s.Sites.Enabled)
	if meter {
		keys = append(keys, "@stats")
	}
	for _, a := range activity {
		keys = append(keys, a.tag)
	}
	var siteListener net.Listener
	if s.Sites.Enabled {
		sites, err := s.Sites.normalized()
		if err != nil {
			return nil, nil, err
		}
		address := sites.address()
		if sites.AutoBrowser {
			address = "127.0.0.1:0"
		}
		siteListener, err = net.Listen("tcp4", address)
		if err != nil {
			if sites.AutoBrowser {
				return nil, nil, fmt.Errorf("Не удалось открыть локальный браузерный прокси")
			}
			return nil, nil, fmt.Errorf("Локальный HTTP-порт %d недоступен. Выберите другой в правилах сайтов", sites.Port)
		}
		sites.Port = siteListener.Addr().(*net.TCPAddr).Port
		s.Sites = sites
		defer siteListener.Close()
	}
	allPorts, ls, e := reservePorts(keys)
	if e != nil {
		return nil, nil, e
	}
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	ports := map[string]int{}
	for _, id := range ids {
		ports[id] = allPorts[id]
	}
	for key, a := range activity {
		a.port = allPorts[a.tag]
		activity[key] = a
	}
	x, f, e := configsWithActivity(s, ports, activity, ownExe)
	if e != nil {
		return nil, nil, e
	}
	if meter {
		configureMeter(x, allPorts["@stats"])
	}
	if childRouting.Load() {
		for _, p := range f["proxies"].([]obj) {
			p["includeChildren"] = true
		}
	}
	base := filepath.Join(protectedDir(), "runtime")
	releaseRuntime, e := openRuntimeChildDir(base)
	if e != nil {
		return nil, nil, e
	}
	defer releaseRuntime()
	dir, e := os.MkdirTemp(base, "run-")
	if e != nil {
		return nil, nil, e
	}
	r := &coreRun{dir: dir, ports: ports, diagnosticID: incident, meterPort: allPorts["@stats"], routePaths: activity}
	if incident != ([8]byte{}) {
		// Different core attempts (including a fallback binary) never share
		// one session identifier, even inside one connection incident.
		r.diagnosticSession = newDiagIncident()
	}
	if s.Sites.Enabled {
		r.sitePort = s.Sites.Port
		r.siteAuto = s.Sites.AutoBrowser
	}
	success := false
	defer func() {
		if !success {
			r.stop()
		}
	}()
	cfg := filepath.Join(dir, "config.json")
	runtimeJSON, e := coreConfigBytes(jsonBytes(x), version)
	if e != nil {
		return nil, nil, e
	}
	defer clear(runtimeJSON)
	if e = atomicWrite(cfg, runtimeJSON); e != nil {
		return nil, nil, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	check := hidden(ctx, binary, "run", "-test", "-c", cfg)
	check.Dir = filepath.Dir(binary)
	check.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+check.Dir)
	var summary coreDiagnosticBuffer
	check.Stderr = &summary
	check.Stdout = &summary
	defer clear(summary.data[:])
	if e = check.Run(); e != nil {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("Xray не завершил проверку конфигурации за 20 секунд")
		}
		var exit *exec.ExitError
		if !errors.As(e, &exit) {
			return nil, nil, fmt.Errorf("Windows не запустила Xray для проверки. Проверьте доступность файла ядра")
		}
		if reason := summary.reason(); reason != "" {
			return nil, nil, fmt.Errorf("Xray отклонил конфигурацию. %s", reason)
		}
		if s.Sites.Enabled {
			return nil, nil, fmt.Errorf("Xray отклонил конфигурацию. Проверьте параметры сервера и теги в правилах сайтов")
		}
		return nil, nil, fmt.Errorf("Xray отклонил конфигурацию. Проверьте параметры ссылки / версию ядра")
	}
	r.job, e = makeJob()
	if e != nil {
		return nil, nil, fmt.Errorf("Не удалось создать Windows Job")
	}
	for _, l := range ls {
		l.Close()
	}
	if siteListener != nil {
		_ = siteListener.Close()
	}
	r.cmd = hidden(context.Background(), binary, "run", "-c", cfg)
	r.cmd.Dir = filepath.Dir(binary)
	r.cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+r.cmd.Dir)
	if len(activity) != 0 || s.Sites.Enabled {
		r.activity = newActivityWriterWithConfig(activity, x)
		if incident != ([8]byte{}) {
			r.activity.outboundDiagnostic = func(code diagCode, protocol diagTransport, route diagRoute, phase diagPhase) {
				r.recordDiagnosticPhase(diagXrayOutbound, code, protocol, route, phase)
			}
		}
		r.cmd.Stdout, r.cmd.Stderr = r.activity, r.activity
	}
	if e = r.cmd.Start(); e != nil {
		return nil, nil, e
	}
	r.done = make(chan struct{})
	go func() { _ = r.cmd.Wait(); close(r.done) }()
	if e = assignJob(r.job, r.cmd.Process.Pid); e != nil {
		return nil, nil, fmt.Errorf("Не удалось привязать Xray к Windows Job")
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if !r.alive() {
			return nil, nil, fmt.Errorf("Xray завершился при запуске")
		}
		all := true
		for key, p := range allPorts {
			if key == "@stats" {
				continue
			}
			if !socksReady(p) {
				all = false
				break
			}
		}
		if all && (r.sitePort == 0 || (!r.siteAuto && siteHTTPReady(r.sitePort)) || (r.siteAuto && siteAutoHTTPReady(r.sitePort))) {
			success = true
			return r, f, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil, nil, fmt.Errorf("Локальные порты Xray не готовы")
}
func socksReady(port int) bool {
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return false
	}
	var b [2]byte
	_, e = io.ReadFull(c, b[:])
	return e == nil && b == [2]byte{5, 0}
}
func pingResponse(client *http.Client, target string) (int, bool) {
	n, err := pingResponseWithCause(client, target)
	return n, err == nil
}

func pingResponseWithCause(client *http.Client, target string) (int, error) {
	start := time.Now()
	res, err := client.Get(target)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return 0, probeDiagnosticError{"Тестовый сервер вернул неожиданный HTTP-статус", diagProbeUnexpectedStatus}
	}
	return int(time.Since(start).Milliseconds()), nil
}

func proxyGETDelay(port int) (string, string, error) {
	transport, err := newRouteProbeTransport(port)
	if err != nil {
		return "", "", probeDiagnosticError{"локальный прокси для проверки не запущен", diagCoreNotReady}
	}
	defer transport.CloseIdleConnections()
	return measureProxyGETDelay(transport, "https://"+serverProbeHostPath)
}

// A fresh proxy transport establishes TCP/TLS for exactly one request. The
// timer starts after the isolated core is ready, not during Xray startup.
func measureProxyGETDelay(transport *http.Transport, target string) (string, string, error) {
	client := &http.Client{Transport: transport, Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	n, err := pingResponseWithCause(client, target)
	if err != nil {
		code := classifyProbeError(err)
		message := "не получен ответ HTTP 204"
		if code > diagUnknown && int(code) < len(diagConnectionText) {
			message += ": " + diagConnectionText[code]
		}
		return "", "", probeDiagnosticError{message, code}
	}
	return fmt.Sprintf("%d мс", n), fmt.Sprintf("GET-пинг: %d мс (HTTP 204)", n), nil
}
func downloadSpeed(port int) (string, string, error) {
	return downloadSpeedLimit(context.Background(), port, 100)
}
func downloadSpeedLimit(ctx context.Context, port, mb int) (string, string, error) {
	if mb != 5 && mb != 25 && mb != 100 {
		return "", "", fmt.Errorf("Выберите 5, 25 или 100 МБ")
	}
	const warmupBytes = 2_000_000
	totalBytes := int64(mb) * 1_000_000
	const measurementWindow = 15 * time.Second
	proxyURL := &url.URL{Scheme: "socks5h", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 12 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 55 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return measureDownloadCtx(ctx, client, "https://speed.cloudflare.com/__down", warmupBytes, totalBytes, 25_000_000, measurementWindow)
}

func speedBlock(ctx context.Context, client *http.Client, target string, size int64) (io.ReadCloser, error) {
	addr, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	q := addr.Query()
	q.Set("bytes", strconv.FormatInt(size, 10))
	addr.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть тестовую загрузку")
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, fmt.Errorf("сервер замера вернул HTTP %d для блока %.0f МБ", res.StatusCode, float64(size)/1e6)
	}
	return res.Body, nil
}

func measureDownload(client *http.Client, target string, warmupBytes, totalBytes, blockBytes int64, measurementWindow time.Duration) (string, string, error) {
	return measureDownloadCtx(context.Background(), client, target, warmupBytes, totalBytes, blockBytes, measurementWindow)
}
func measureDownloadCtx(parent context.Context, client *http.Client, target string, warmupBytes, totalBytes, blockBytes int64, measurementWindow time.Duration) (string, string, error) {
	windowEnded := fmt.Errorf("measurement window ended")
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	var started time.Time
	var measured int64
	for remaining := totalBytes; remaining > 0; {
		size := min(blockBytes, remaining)
		body, err := speedBlock(ctx, client, target, size)
		if err != nil {
			if context.Cause(ctx) == windowEnded {
				break
			}
			return "", "", fmt.Errorf("Загрузка: %w", err)
		}
		remaining -= size
		if started.IsZero() {
			if _, err := io.CopyN(io.Discard, body, warmupBytes); err != nil {
				_ = body.Close()
				return "", "", fmt.Errorf("Загрузка прервалась на этапе разогрева соединения")
			}
			size -= warmupBytes
			started = time.Now()
			timer := time.AfterFunc(measurementWindow, func() { cancel(windowEnded) })
			defer timer.Stop()
		}
		n, err := io.CopyN(io.Discard, body, size)
		_ = body.Close()
		measured += n
		if context.Cause(ctx) == windowEnded {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("Замер прервался после %.1f МБ", float64(measured+warmupBytes)/1e6)
		}
	}
	if measured < 128_000 {
		return "", "", fmt.Errorf("Для замера получено слишком мало данных")
	}
	seconds := time.Since(started).Seconds()
	speed := fmt.Sprintf("%.1f Мбит/с", float64(measured)*8/1e6/seconds)
	return speed, fmt.Sprintf("Загрузка: %s (%.1f МБ за %.2f с после разогрева)", speed, float64(measured)/1e6, seconds), nil
}
func tcpDelay(p Profile) (string, string, error) { return tcpDelayCtx(context.Background(), p) }
func tcpDelayCtx(ctx context.Context, p Profile) (string, string, error) {
	start := time.Now()
	c, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
	if e != nil {
		return "", "", probeDiagnosticError{"TCP-подключение к серверу не удалось", classifyProbeError(e)}
	}
	c.Close()
	short := fmt.Sprintf("%d мс", time.Since(start).Milliseconds())
	return short, "TCP до сервера: " + short, nil
}

func ensureXray() error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	if appLocalManualRelease {
		// Lazy preparation must also repair an invalid pinned base that the
		// earlier eager startup used to check before enabling Connect.
		return portableCore(ctx)
	}
	return ensureXrayContext(ctx)
}

func ensureXrayContext(ctx context.Context) error { return prepareBaseCore(ctx, nil) }
func prepareBaseCore(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := requireRuntimeWorkspace(); err != nil {
		return err
	}
	if _, err := os.Stat(coreExe()); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	var e error
	if b == nil {
		b, e = dependencyPayload(ctx, dependencies.core, xrayArchive)
	} else if hash(b) != dependencies.core.sha256 {
		return fmt.Errorf("Ошибка проверки Xray")
	}
	if e != nil {
		return e
	}
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil {
		return e
	}
	root, e := os.MkdirTemp(protectedDir(), "core-stage-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	found := false
	for _, f := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := filepath.Base(f.Name)
		if n != "xray.exe" && n != "geoip.dat" && n != "geosite.dat" && n != "LICENSE" && n != "README.md" {
			continue
		}
		if f.UncompressedSize64 > 128<<20 {
			return fmt.Errorf("Слишком большой файл ядра")
		}
		rd, e := f.Open()
		if e != nil {
			return e
		}
		data, e := io.ReadAll(io.LimitReader(rd, (128<<20)+1))
		rd.Close()
		if e != nil {
			return e
		}
		if e = atomicWrite(filepath.Join(root, n), data); e != nil {
			return e
		}
		if n == "xray.exe" {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("В архиве отсутствует xray.exe")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e = os.Rename(root, filepath.Dir(coreExe())); e != nil {
		return fmt.Errorf("Не удалось переместить ядро в каталог core: %w", e)
	}
	return nil
}
func installPrerequisite(ctx context.Context, address, digest, name string, max int64, msi bool) error {
	b := embeddedPrerequisite(msi)
	if len(b) == 0 {
		var err error
		b, err = retryPackage(ctx, func() ([]byte, error) { return fetchPrerequisite(ctx, address, name, max) })
		if err != nil {
			return err
		}
	}
	if int64(len(b)) > max || hash(b) != digest {
		return fmt.Errorf("Не прошла проверка SHA-256 для %s", name)
	}
	p := filepath.Join(protectedDir(), "setup", name)
	if err := atomicWrite(p, b); err != nil {
		return err
	}
	defer os.Remove(p)
	logPath := p + ".log"
	c := hidden(ctx, p, "/install", "/quiet", "/norestart", "/log", logPath)
	if msi {
		c = hidden(ctx, systemExe("msiexec.exe"), "/i", p, "/qn", "/norestart", "/L*v", logPath)
	}
	if e := c.Run(); e != nil {
		if exit, ok := e.(*exec.ExitError); ok && (exit.ExitCode() == 3010 || exit.ExitCode() == 1641) {
			return fmt.Errorf("Перезагрузите Windows, затем снова нажмите «Подключить»")
		}
		return fmt.Errorf("Не удалось установить %s (%v). Журнал: %s", name, e, logPath)
	}
	return nil
}

func fetchPrerequisite(ctx context.Context, address, name string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return fmt.Errorf("Недопустимое перенаправление загрузки")
		}
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Не удалось скачать %s: HTTP %d", name, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func ensureFilterRequirements() error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	b, e := ps(`$ErrorActionPreference='Stop'; $p=Join-Path $env:SystemRoot 'System32'; $ok=$true; foreach($name in 'ucrtbase.dll','msvcp140.dll','msvcp140_atomic_wait.dll','vcruntime140.dll','vcruntime140_1.dll') { $f=Get-Item (Join-Path $p $name) -ErrorAction SilentlyContinue; if (!$f -or ($name -ne 'ucrtbase.dll' -and [version]::new($f.VersionInfo.FileMajorPart,$f.VersionInfo.FileMinorPart,$f.VersionInfo.FileBuildPart,$f.VersionInfo.FilePrivatePart) -lt [version]'14.44.35211.0')) { $ok=$false } }; if ($ok) { 'ready' }`)
	if e != nil {
		return fmt.Errorf("Не удалось проверить библиотеки Windows: %w", e)
	}
	if strings.TrimSpace(string(b)) != "ready" {
		e = installPrerequisite(ctx, "https://download.visualstudio.microsoft.com/download/pr/0b44c2d1-8944-4834-a01a-c9a225f8088a/CC0FF0EB1DC3F5188AE6300FAEF32BF5BEEBA4BDD6E8E445A9184072096B713B/VC_redist.x64.exe", "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b", "VC_redist.x64.exe", 26<<20, false)
		if e != nil {
			return e
		}
	}
	if e = ensureFilterDriver(ctx); e != nil {
		return e
	}
	return checkManagedFilterCompatibility(embeddedFilterVersion)
}

func installFilter() error {
	if err := ensureFilterRequirements(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	var e error
	dir := filepath.Join(protectedDir(), managedFilterDirName)
	if e = stageManagedFilterBootstrap(ctx, nil); e != nil {
		return e
	}
	_, e = ps(`$ErrorActionPreference='Stop'; $p=Join-Path $env:ProgramFiles 'XProxy\filter-v2.10.1\ProxiFyre.exe'; foreach($protocol in 'TCP','UDP'){ $name="XProxy-EmbeddedFilter-$protocol"; if (!(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name $name -DisplayName "XProxy Network Filter ($protocol)" -Program $p -Protocol $protocol -Action Allow -Direction Inbound -EdgeTraversalPolicy Block | Out-Null } }`)
	if e != nil {
		return fmt.Errorf("Не удалось настроить правила Windows для сетевого фильтра: %w", e)
	}
	image := `"` + filepath.Join(dir, "ProxiFyre.exe") + `"`
	c := hidden(ctx, systemExe("sc.exe"), "create", svcName, "binPath=", image, "start=", "demand", "depend=", "NDISRD", "DisplayName=", "XProxy Network Filter")
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("Не удалось зарегистрировать сетевой фильтр: %v (%s)", err, bytes.TrimSpace(out))
	}
	return nil
}

func ensureFilterDriver(ctx context.Context) error {
	driver, exists, err := inspectService(driverName)
	if err != nil {
		return err
	}
	if exists {
		if driver.StartMode == "Disabled" {
			return fmt.Errorf("Драйвер Windows Packet Filter отключён")
		}
		return nil
	}
	return installPrerequisite(ctx, "https://github.com/wiresock/ndisapi/releases/download/v3.6.2/Windows.Packet.Filter.3.6.2.1.x64.msi", "9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c", "Windows.Packet.Filter.x64.msi", 1<<20, true)
}

func stageFilter(dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	b, err := dependencyPayload(ctx, dependencies.filter, filterArchive)
	if err != nil {
		return err
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return err
	}
	files := map[string]bool{}
	for _, name := range []string{"ProxiFyre.exe", "ProxiFyre.exe.config", "ProxiFyre.Configuration.dll", "Newtonsoft.Json.dll", "NLog.dll", "NLog.config", "Topshelf.dll", "socksify.dll"} {
		files[name] = false
	}
	for _, f := range z.File {
		if _, ok := files[f.Name]; !ok {
			continue
		}
		data, err := fs.ReadFile(z, f.Name)
		if err != nil {
			return err
		}
		if err := atomicWrite(filepath.Join(dir, f.Name), data); err != nil {
			return err
		}
		files[f.Name] = true
	}
	for name, found := range files {
		if !found {
			return fmt.Errorf("В пакете фильтра отсутствует %s", name)
		}
	}
	return nil
}
func cleanupRuntime() {
	// Production only removes the run directory it created and owns.
	// An unrelated or stale directory tree must not be swept on launch.
	if guiRuntimeWorkspace == nil {
		_ = os.RemoveAll(filepath.Join(protectedDir(), "runtime"))
	}
}
