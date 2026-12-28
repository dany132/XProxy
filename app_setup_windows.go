//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"xproxy/internal/setupbundle"
)

// Only the offline release builder sets this linker value for Setup.
var appSetupDistribution string

const (
	appSetupRemoveFlag   = "--xproxy-uninstall"
	appSetupRemoveWorker = "--xproxy-uninstall-worker"
	appSetupRegPath      = `Software\Microsoft\Windows\CurrentVersion\Uninstall\XProxy.{F89A7C80-F3A1-4CC3-B99A-3B6D64D3C42B}`
	appSetupOwner        = "dany132/XProxy:setup:v1"
	appSetupRemover      = "XProxy-uninstall.exe"
)

var appSetupRemovePattern = regexp.MustCompile("^setup-remove-[a-f0-9]{32}$")

func appSetupLock() (func(), error) {
	h, _, err := kernel.NewProc("CreateMutexW").Call(0, 1, uintptr(unsafe.Pointer(utf(`Global\XProxy-Distribution-v1`))))
	if h == 0 {
		return nil, err
	}
	close := func() { kernel.NewProc("CloseHandle").Call(h) }
	if err == syscall.Errno(183) {
		close()
		return nil, errors.New("Установка или обновление XProxy уже выполняется")
	}
	return close, nil
}

func appSetupOwnership(base string) (string, error) {
	const read = syscall.KEY_QUERY_VALUE | syscall.KEY_WOW64_64KEY
	var h syscall.Handle
	err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, read, &h)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	for _, x := range []struct{ name, value string }{
		{"XProxyOwner", appSetupOwner}, {"InstallLocation", base},
		{"UninstallString", appSetupUninstallString(base)},
	} {
		got, e := appSetupReadString(h, x.name)
		if e != nil || got != x.value {
			return "", errors.New("Не удалось подтвердить, что запись удаления принадлежит XProxy")
		}
	}
	v, e := appSetupReadString(h, "DisplayVersion")
	if e != nil || !appUpdateVersionPattern.MatchString(v) {
		return "", errors.New("Версия установленного XProxy не подтверждена")
	}
	return v, nil
}

func appSetupUninstallString(base string) string {
	return `"` + filepath.Join(base, appUpdateInstalledName) + `" ` + appSetupRemoveFlag
}

func appSetupReadString(h syscall.Handle, name string) (string, error) {
	var v [16384]uint16
	n := uint32(len(v) * 2)
	var kind uint32
	if e := syscall.RegQueryValueEx(h, utf(name), nil, &kind, (*byte)(unsafe.Pointer(&v[0])), &n); e != nil {
		return "", e
	}
	if kind != syscall.REG_SZ || n < 2 || n%2 != 0 || n > uint32(len(v)*2) || v[n/2-1] != 0 {
		return "", errors.New("недопустимое значение записи XProxy")
	}
	for _, c := range v[:n/2-1] {
		if c == 0 {
			return "", errors.New("неоднозначное значение записи XProxy")
		}
	}
	return syscall.UTF16ToString(v[:n/2]), nil
}

func appSetupSetString(h syscall.Handle, name, val string) error {
	v, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	c, _, _ := appUpdateSecurity.NewProc("RegSetValueExW").Call(uintptr(h), uintptr(unsafe.Pointer(utf(name))), 0, syscall.REG_SZ, uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
	if c != 0 {
		return syscall.Errno(c)
	}
	return nil
}

func appSetupRemoveRegistration() error {
	c, _, _ := appUpdateSecurity.NewProc("RegDeleteKeyExW").Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(utf(appSetupRegPath))), syscall.KEY_WOW64_64KEY, 0)
	if c != 0 {
		return syscall.Errno(c)
	}
	return nil
}

func appSetupFlushRegistrationArea() error {
	var h syscall.Handle
	parent := filepath.Dir(appSetupRegPath)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(parent), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	rc, _, _ := appUpdateSecurity.NewProc("RegFlushKey").Call(uintptr(h))
	if rc != 0 {
		return syscall.Errno(rc)
	}
	return nil
}
func appSetupRegistrationValues(base, proof string) []struct{ name, value string } {
	return []struct{ name, value string }{
		{"XProxyOwner", appSetupOwner}, {"InstallLocation", base},
		{"UninstallString", appSetupUninstallString(base)},
		{"DisplayName", "XProxy"}, {"DisplayVersion", appVersion}, {"StartLinkProof", proof},
		{"Publisher", "dany132"}, {"DisplayIcon", filepath.Join(base, appUpdateInstalledName)},
	}
}

func appSetupCreateRegistration(base, proof string) error {
	class, err := appSetupRegistrationClass(base)
	if err != nil {
		return err
	}
	var key syscall.Handle
	var disposition uint32
	c, _, _ := appUpdateSecurity.NewProc("RegCreateKeyExW").Call(uintptr(syscall.HKEY_LOCAL_MACHINE), uintptr(unsafe.Pointer(utf(appSetupRegPath))), 0, uintptr(unsafe.Pointer(utf(class))), 0, syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY, 0, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&disposition)))
	if c != 0 {
		return syscall.Errno(c)
	}
	defer syscall.RegCloseKey(key)
	if disposition != 1 {
		return errors.New("Запись удаления XProxy уже существует; изменений нет")
	}
	for _, x := range appSetupRegistrationValues(base, proof) {
		if err := appSetupSetString(key, x.name, x.value); err != nil {
			return errors.Join(err, appSetupRemoveRegistration())
		}
	}
	return nil
}

func appSetupReadLinkProof() (string, error) {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	return appSetupReadString(h, "StartLinkProof")
}

func appSetupRecordLinkProof(proof string) error {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	return appSetupSetString(h, "StartLinkProof", proof)
}

type appSetupProof struct {
	manifest, signature []byte
}

func appSetupEncodeProof(p appSetupProof) string {
	return base64.RawStdEncoding.EncodeToString(p.manifest) + ":" + string(p.signature)
}

func appSetupDecodeProof(v string) (appSetupProof, error) {
	manifest, sig, ok := strings.Cut(v, ":")
	if !ok {
		return appSetupProof{}, errors.New("нет подписанного описания установленного файла")
	}
	b, err := base64.RawStdEncoding.DecodeString(manifest)
	if err != nil {
		return appSetupProof{}, err
	}
	return appSetupProof{b, []byte(sig)}, nil
}

func appSetupReadBinaryProof() (appSetupProof, error) {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return appSetupProof{}, err
	}
	defer syscall.RegCloseKey(h)
	v, err := appSetupReadString(h, "BinaryProof")
	if err != nil {
		return appSetupProof{}, err
	}
	return appSetupDecodeProof(v)
}

func appSetupCommitBinaryProof(base string, p appSetupProof) error {
	v, err := appSetupOwnership(base)
	if err != nil {
		return err
	}
	if v == "" {
		return errors.New("Регистрация XProxy больше не подтверждается")
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	m, err := verifyAppRelease(trust, p.manifest, p.signature)
	if err != nil || m.Version != appVersion {
		return errors.New("Подпись установки не соответствует XProxy")
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	previous, previousErr := appSetupReadString(h, "BinaryProof")
	if previousErr != nil && !errors.Is(previousErr, syscall.ERROR_FILE_NOT_FOUND) {
		return previousErr
	}
	if err := appSetupSetString(h, "BinaryProof", appSetupEncodeProof(p)); err != nil {
		return err
	}
	if err := appSetupSetString(h, "DisplayVersion", appVersion); err != nil {
		if previousErr == nil {
			return errors.Join(err, appSetupSetString(h, "BinaryProof", previous))
		}
		rc, _, _ := appUpdateSecurity.NewProc("RegDeleteValueW").Call(uintptr(h), uintptr(unsafe.Pointer(utf("BinaryProof"))))
		if rc != 0 {
			return errors.Join(err, syscall.Errno(rc))
		}
		return err
	}
	return nil
}

// An existing executable is eligible only with an authentic matching
// release description, not its name, PE version resource or an ARP string.
func appSetupPriorVersion(base, dest string, proof func() (appSetupProof, error)) (string, error) {
	trust, err := configuredAppUpdate()
	if err != nil {
		return "", err
	}
	f, err := os.Open(dest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	match := func(p appSetupProof) string {
		m, err := verifyAppRelease(trust, p.manifest, p.signature)
		if err == nil && validateAppUpdateFile(f, m) == nil {
			return m.Version
		}
		return ""
	}
	if proof != nil {
		if p, e := proof(); e == nil {
			if v := match(p); v != "" {
				return v, nil
			}
		}
	}
	if v := appSetupHistoricalPriorVersion(base, dest, trust); v != "" {
		return v, nil
	}
	d, err := os.Open(base)
	if err != nil {
		return "", err
	}
	defer d.Close()
	entries, e := d.ReadDir(256)
	if e != nil && e != io.EOF {
		return "", e
	}
	// Older self-update builds wrote the same signed proof into a
	// protected stage. Accept one only when it authenticates these bytes.
	for _, entry := range entries {
		stage := filepath.Join(base, entry.Name())
		if !appUpdateStagePattern.MatchString(entry.Name()) || appUpdatePathCheck(stage, true) != nil {
			continue
		}
		m, e1 := appUpdateReadLocal(filepath.Join(stage, appUpdateManifestAsset), appUpdateMaxManifest)
		s, e2 := appUpdateReadLocal(filepath.Join(stage, appUpdateSignatureAsset), 256)
		if e1 == nil && e2 == nil {
			if v := match(appSetupProof{m, s}); v != "" {
				return v, nil
			}
		}
	}
	return "", errors.New("Подпись уже установленной копии не найдена")
}

func appSetupMatchHistoricalProof(trust appUpdateTrust, proofs []appSetupProof, matchFile func(appReleaseManifest) bool) string {
	for _, p := range proofs {
		m, err := verifyAppRelease(trust, p.manifest, p.signature)
		if err == nil && (m.Version == "0.7.29" || m.Version == "0.7.30") && matchFile(m) {
			return m.Version
		}
	}
	return ""
}

// Compatibility only at the canonical, already protected installed path.
// The detached official pins substitute for a lost ARP/update receipt, not
// for proof of path, file identity, ownership, or a valid newer offer.
func appSetupHistoricalPriorVersion(base, dest string, trust appUpdateTrust) string {
	known, err := appSetupInstalledBasePath()
	if err != nil || !strings.EqualFold(base, known) || !strings.EqualFold(dest, filepath.Join(known, appUpdateInstalledName)) ||
		appUpdateProtectedDir(known, false) != nil || appSetupCheckExecutable(dest) != nil {
		return ""
	}
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(dest, false, false, true, true)
	if err != nil {
		return ""
	}
	defer closeFile()
	return appSetupMatchHistoricalProof(trust, appLegacyCleanupHistoricalStartupProofs(), func(m appReleaseManifest) bool {
		return appLegacyCleanupStartupFileMatches(h, info, m)
	})
}

func appSetupIsOrdinary(path string) (bool, error) {
	err := appUpdatePathCheck(path, false)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return false, nil
	}
	return err == nil, err
}

func appSetupIdleGuard(base string) (func(), error) {
	// Refuse a running application before taking the installer lock; do
	// not compete with its already acknowledged signed update handoff.
	h, err := mutex()
	if err != nil {
		return nil, errors.New("XProxy работает. Отключитесь и выберите «Выход» в меню значка XProxy рядом с часами, затем повторите действие")
	}
	closeSetup, err := appSetupLock()
	if err != nil {
		kernel.NewProc("CloseHandle").Call(h)
		return nil, err
	}
	close := func() { kernel.NewProc("CloseHandle").Call(h); closeSetup() }
	// Do not change any sessions/configuration from Setup or another
	// Windows account. Leave existing recovery to a normal XProxy launch.
	standard, e := defaultBase043()
	if e != nil {
		close()
		return nil, e
	}
	root := filepath.Dir(standard)
	for _, path := range []string{filepath.Join(root, "session.json"), filterUpdateJournalPath(root), externalFilterJournal(root)} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			close()
			return nil, errors.New("Остался незавершённый сеанс или обновление компонента. Сначала откройте XProxy, дождитесь восстановления, затем выйдите")
		}
	}
	if hasBrowserProxyJournal() {
		close()
		return nil, errors.New("Остался незавершённый сеанс браузера. Сначала откройте XProxy, дождитесь восстановления, затем выйдите")
	}
	return close, nil
}

var errAppSetupPriorOpen = errors.New("XProxy ещё открыт. Выберите «Выход» в меню значка XProxy рядом с часами, затем запустите Setup снова. Настройки не удалены")

type appSetupPriorWaitOps struct {
	stop   func()
	exited func() bool
	ready  func() error
	now    func() time.Time
	wait   func(time.Duration)
}

// No terminate operation is exposed to Setup. An old GUI's ordinary Stop
// controls future routing, not permission for Setup to terminate that process.
func appSetupWaitVerifiedPriorExit(ops appSetupPriorWaitOps) error {
	if ops.exited() {
		return nil
	}
	if err := ops.ready(); err != nil {
		ops.stop()
	}
	first := ops.now()
	for {
		if ops.exited() {
			return nil
		}
		now := ops.now()
		if err := ops.ready(); err == nil {
			if !now.Before(first.Add(4 * time.Second)) {
				return errAppSetupPriorOpen
			}
		} else if !now.Before(first.Add(26 * time.Second)) {
			return errors.Join(errAppSetupPriorOpen, err)
		}
		ops.wait(200 * time.Millisecond)
	}
}

// Setup-only guard, called exclusively on explicit Review -> Install after
// the payload is re-verified. A foreign app or pending recovery is not signaled.
func appSetupInstallIdleGuard(base string) (func(), error) {
	sid, err := startupUser()
	if err != nil {
		return nil, errors.New("Установка остановлена: подтвердите права администратора той же учётной записи Windows. Настройки не изменены")
	}
	h, err := mutex()
	if err == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return appSetupIdleGuard(base)
	}
	if !errors.Is(err, errXProxyAlreadyRunning) {
		return appSetupIdleGuard(base)
	}
	err = func() error {
		closeSetup, err := appSetupLock()
		if err != nil {
			return err
		}
		defer closeSetup()
		paths, err := appFullUninstallCorePathsNow(false)
		if err != nil || paths.sid != sid {
			return errStartupIdentityMismatch
		}
		if err := appLegacyCleanupAllJournalsIdle(paths); err != nil {
			return fmt.Errorf("Сначала отключитесь в прежнем XProxy, дождитесь восстановления и выберите «Выход»: %w", err)
		}
		// Read/synchronize access only, never PROCESS_TERMINATE.
		hwnd, pid, process, _, _, closeGUI, err := appLegacyCleanupOpenRunningGUI(base, "", sid, false)
		if err != nil {
			return fmt.Errorf("%w: работающая копия не подтверждена", errAppSetupPriorOpen)
		}
		defer closeGUI()
		sameWindow := func() bool {
			return appLegacyCleanupWindowPID(hwnd) == pid && appLegacyCleanupVerifyProcessUser(process, pid, sid)
		}
		return appSetupWaitVerifiedPriorExit(appSetupPriorWaitOps{
			stop: func() {
				if sameWindow() && appLegacyCleanupAllJournalsIdle(paths) == nil {
					appLegacyCleanupWindowsMessage(hwnd, 0x111, uintptr(idStop))
				}
			},
			exited: func() bool {
				state, err := syscall.WaitForSingleObject(process, 0)
				return err == nil && state == 0
			},
			ready: func() error {
				if err := appLegacyCleanupAllJournalsIdle(paths); err != nil {
					return err
				}
				if !sameWindow() || !appLegacyCleanupGUIIdle(hwnd, pid) {
					return errLegacyCleanupLiveBlocked
				}
				return nil
			},
			now: time.Now, wait: time.Sleep,
		})
	}()
	if err != nil {
		return nil, err
	}
	// Reacquire the ordinary installation locks and recheck all journals
	// after any graceful exit; a new running copy cannot be overwritten.
	return appSetupIdleGuard(base)
}

func appSetupReadPayload(path string) (*os.File, setupbundle.Contents, appReleaseManifest, error) {
	var c setupbundle.Contents
	var manifest appReleaseManifest
	trust, err := configuredAppUpdate()
	if err != nil {
		return nil, c, manifest, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, c, manifest, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, c, manifest, err
	}
	c, err = setupbundle.Read(f, fi.Size())
	if err != nil {
		return nil, c, manifest, err
	}
	b, err := io.ReadAll(c.Manifest)
	if err != nil {
		return nil, c, manifest, err
	}
	s, err := io.ReadAll(c.Signature)
	if err != nil {
		return nil, c, manifest, err
	}
	manifest, err = verifyAppRelease(trust, b, s)
	if err != nil {
		return nil, c, manifest, err
	}
	if manifest.Version != appVersion || c.EXE.Size() != manifest.Size {
		return nil, c, manifest, errors.New("Версия Setup не соответствует подписанному XProxy")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, c.EXE); err != nil {
		return nil, c, manifest, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != manifest.SHA256 {
		return nil, c, manifest, errors.New("Целостность подписанного XProxy не подтверждена")
	}
	if _, err := c.EXE.Seek(0, io.SeekStart); err != nil {
		return nil, c, manifest, err
	}
	ok = true
	return f, c, manifest, nil
}

func appSetupCheckExecutable(path string) error {
	if err := appUpdatePathCheck(path, false); err != nil {
		return err
	}
	if err := appSetupCommonDirectoryACL(path, true); err != nil {
		return errors.New("Исполняемый файл XProxy не защищён от изменения обычным пользователем")
	}
	return nil
}

func appSetupProtectExecutable(path string) error {
	if err := appUpdatePathCheck(path, false); err != nil {
		return err
	}
	const descriptor = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
	var sd uintptr
	r, _, e := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(utf(descriptor))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 || sd == 0 {
		return e
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, _, _ := appUpdateACLParts(sd)
	var acl uintptr
	var present, def uint32
	ok, _, e := appUpdateSecurity.NewProc("GetSecurityDescriptorDacl").Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&acl)), uintptr(unsafe.Pointer(&def)))
	if ok == 0 || owner == 0 || acl == 0 {
		return e
	}
	rc, _, _ := appUpdateSecurity.NewProc("SetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(utf(path))), 1, 0x80000005, owner, 0, acl, 0)
	if rc != 0 {
		return syscall.Errno(rc)
	}
	return appSetupCheckExecutable(path)
}

func appSetupVerifyInstalledFile(path string) (appReleaseManifest, error) {
	proof, err := appSetupReadBinaryProof()
	if err != nil {
		return appReleaseManifest{}, errors.New("Подпись установленного EXE не подтверждена. Сначала восстановите установку тем же Setup")
	}
	return appSetupVerifyFileProof(path, proof)
}

func appSetupVerifyFileProof(path string, proof appSetupProof) (appReleaseManifest, error) {
	var zero appReleaseManifest
	if err := appSetupCheckExecutable(path); err != nil {
		return zero, err
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return zero, err
	}
	m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
	if err != nil {
		return zero, err
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	if err := validateAppUpdateFile(f, m); err != nil {
		return zero, err
	}
	return m, nil
}

type appSetupStore struct {
	skipUnsafeShortcut        bool
	protectedDir              func(path string, create bool) error
	startLink                 func() (string, error)
	ownership                 func(base string) (string, error)
	createRegistration        func(base, proof string) error
	readLinkProof             func() (string, error)
	recordLinkProof           func(proof string) error
	removeRegistration        func() error
	readBinaryProof           func() (appSetupProof, error)
	commitBinaryProof         func(string, appSetupProof) error
	repairInitialRegistration func(base, proof string) error
	checkExecutable           func(string) error
	protectExecutable         func(string) error
	verifyInstalled           func(string) (appReleaseManifest, error)
	flushRegistration         func() error
	ownedLauncherPaths        func(base string) (launcher, receipt string)
	removeDesktopShortcut     func(base string) error
	retainedDesktopShortcut   func()
}

func appSetupWindowsStore() appSetupStore {
	return appSetupStore{
		skipUnsafeShortcut: true,
		protectedDir:       appUpdateProtectedDir, startLink: appSetupStartLink,
		ownership: appSetupOwnership, createRegistration: appSetupCreateRegistration,
		readLinkProof:   appSetupReadLinkProof,
		recordLinkProof: appSetupRecordLinkProof, removeRegistration: appSetupRemoveRegistration,
		readBinaryProof: appSetupReadBinaryProof, commitBinaryProof: appSetupCommitBinaryProof,
		repairInitialRegistration: appSetupRepairInitialRegistration,
		checkExecutable:           appSetupCheckExecutable, protectExecutable: appSetupProtectExecutable, verifyInstalled: appSetupVerifyInstalledFile, flushRegistration: appSetupFlushRegistrationArea,
		ownedLauncherPaths: appSetupOwnedLauncherPaths, removeDesktopShortcut: appSetupRemoveDesktopShortcut,
	}
}

func appSetupInstall(base string, c setupbundle.Contents, m appReleaseManifest, store appSetupStore) error {
	return appSetupInstallWithWizardOptions(base, c, m, store, appSetupWizardOptions{StartMenuShortcut: true}, nil)
}

func appSetupInstallWithWizardOptions(base string, c setupbundle.Contents, m appReleaseManifest, store appSetupStore,
	options appSetupWizardOptions, report func(appSetupWizardStage),
) (result error) {
	if err := store.protectedDir(base, true); err != nil {
		return err
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	intent, err := appSetupReadIntent(base)
	if err != nil {
		return err
	}
	if intent != nil && (intent.Version != m.Version || intent.Digest != m.SHA256) {
		return fmt.Errorf("Установка XProxy %s была прервана. Сначала повторно запустите Setup этой версии", intent.Version)
	}
	removeProof, removing, err := appSetupReadRemovalIntent(base)
	if err != nil {
		return err
	}
	if removing {
		trust, e := configuredAppUpdate()
		if e != nil {
			return e
		}
		old, e := verifyAppRelease(trust, removeProof.manifest, removeProof.signature)
		if e != nil {
			return e
		}
		if appIsNewer(old.Version, m.Version) || (old.Version == m.Version && old.SHA256 != m.SHA256) {
			return errors.New("Установка не понизит версию XProxy после прерванного удаления")
		}
		present, e := appSetupIsOrdinary(dest)
		if e != nil {
			return e
		}
		if present {
			// A prior removal can still be open when the same authenticated
			// Setup already replaced its EXE. Accept the new exact bytes
			// only when its matching protected installation intent exists.
			resumedInstall := false
			if intent != nil {
				if store.checkExecutable != nil {
					if e := store.checkExecutable(dest); e != nil {
						return e
					}
				}
				f, e := os.Open(dest)
				if e != nil {
					return e
				}
				resumedInstall = validateAppUpdateFile(f, m) == nil
				f.Close()
			}
			if !resumedInstall {
				if _, e := appSetupVerifyFileProof(dest, removeProof); e != nil {
					return e
				}
			}
		}
	}
	installed, err := store.ownership(base)
	// An ARP entry may already have the identity and DisplayVersion,
	// but be missing StartLinkProof, Publisher or Icon. Validate every
	// field of an interrupted first registration before reading its link.
	if (err != nil || installed != "") && intent != nil && !intent.HadRegistration && store.repairInitialRegistration != nil {
		if repairErr := store.repairInitialRegistration(base, intent.LinkProof); repairErr != nil {
			return errors.Join(err, repairErr)
		}
		installed, err = store.ownership(base)
	}
	if err != nil {
		return err
	}
	if installed != "" && appIsNewer(installed, m.Version) {
		return errors.New("Установка не понизит зарегистрированную версию XProxy")
	}
	link, linkErr := store.startLink()
	if linkErr == nil && link != "" && !strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(link)) {
		linkErr = errors.New("Общее меню «Пуск» и Program Files находятся на разных дисках")
	}
	if linkErr != nil {
		if !store.skipUnsafeShortcut {
			return linkErr
		}
		link = ""
	}
	var linkProof string
	if link != "" {
		linkProof, linkErr = appSetupLinkProof(link)
		if linkErr != nil {
			if !store.skipUnsafeShortcut {
				return linkErr
			}
			link, linkProof = "", ""
		}
	}
	linkOwned := false
	if linkProof != "" {
		var recorded string
		var e error
		if installed != "" {
			recorded, e = store.readLinkProof()
		}
		ownsJournal := intent != nil && intent.LinkProof == linkProof
		if ownsJournal || (e == nil && recorded != "" && recorded == linkProof) {
			match, linkErr := appSetupShellLink(link, dest, false)
			linkOwned = linkErr == nil && match
		}
	}
	preserveChangedLink := linkProof != "" && installed != "" && !linkOwned
	if linkProof != "" && installed == "" && !linkOwned {
		if !store.skipUnsafeShortcut {
			return errors.New("Существующий ярлык в меню «Пуск» не подтверждён как созданный установщиком XProxy.")
		}
		link, linkProof = "", ""
	}
	exists, err := appSetupIsOrdinary(dest)
	if err != nil {
		return err
	}
	upgrade := false
	if exists {
		if store.checkExecutable != nil {
			if err := store.checkExecutable(dest); err != nil {
				return err
			}
		}
		f, err := os.Open(dest)
		if err != nil {
			return err
		}
		e := validateAppUpdateFile(f, m)
		f.Close()
		if e != nil {
			previous, err := appSetupPriorVersion(base, dest, store.readBinaryProof)
			if err != nil {
				return errors.New("Не удалось подтвердить прежнюю установку XProxy. Сначала штатно удалите её с сохранением настроек. Если штатное удаление не работает, экспортируйте настройки перед использованием отдельного BAT")
			}
			if !appIsNewer(m.Version, previous) {
				return errors.New("Установка не заменит XProxy другой сборкой той же или более старой версии")
			}
			upgrade = true
		}
	}
	appSetupReportStage(report, appSetupStageFiles)
	if intent == nil {
		var registrationNonce [16]byte
		if _, err := rand.Read(registrationNonce[:]); err != nil {
			return err
		}
		intent = &appSetupIntent{Format: 1, Version: m.Version, Digest: m.SHA256, HadRegistration: installed != "", RegistrationID: hex.EncodeToString(registrationNonce[:])}
		if err := appSetupWriteIntent(base, intent); err != nil {
			return err
		}
	}
	newApp := false
	oldBackup := ""
	keep := false
	defer func() {
		if keep {
			if oldBackup != "" {
				_ = os.Remove(oldBackup)
				_ = os.Remove(filepath.Dir(oldBackup))
			}
			return
		}
		if oldBackup != "" {
			if err := appUpdateMove(oldBackup, dest, true); err != nil {
				result = errors.Join(result, fmt.Errorf("Не удалось вернуть предыдущий EXE; резервная копия: %s (%w)", oldBackup, err))
			} else {
				_ = os.Remove(filepath.Dir(oldBackup))
			}
		} else if newApp {
			result = errors.Join(result, os.Remove(dest))
		}
	}()
	if !exists || upgrade {
		f, err := os.CreateTemp(base, "setup-next-*.exe")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, e := io.Copy(f, c.EXE)
		if e == nil {
			e = f.Sync()
		}
		if e == nil {
			e = validateAppUpdateFile(f, m)
		}
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			return errors.Join(e, closeErr)
		}
		if store.protectExecutable != nil {
			if err := store.protectExecutable(f.Name()); err != nil {
				return err
			}
		}
		if upgrade {
			backupDir, err := os.MkdirTemp(base, "setup-backup-")
			if err != nil {
				return err
			}
			prior := filepath.Join(backupDir, "XProxy.prior.exe")
			if err := appUpdateReplace(dest, f.Name(), prior, true); err != nil {
				_ = os.Remove(backupDir)
				return err
			}
			oldBackup = prior
		} else {
			if err := appUpdateMove(f.Name(), dest, false); err != nil {
				return err
			}
			newApp = true
		}
		if store.checkExecutable != nil {
			if err := store.checkExecutable(dest); err != nil {
				return err
			}
		}
		finished, err := os.Open(dest)
		if err != nil {
			return err
		}
		e = validateAppUpdateFile(finished, m)
		finished.Close()
		if e != nil {
			return e
		}
	}
	appSetupReportStage(report, appSetupStageRegister)
	if options.StartMenuShortcut && link != "" && !linkOwned && !preserveChangedLink {
		// COM saves to a unique file in our protected directory. No
		// direct overwrite of an existing redirect or unrelated shortcut.
		tmp, err := os.CreateTemp(base, "setup-link-*.lnk")
		if err != nil {
			return err
		}
		name := tmp.Name()
		tmp.Close()
		defer os.Remove(name)
		if _, err := appSetupShellLink(name, dest, true); err != nil {
			return err
		}
		// Record proof from the protected source before the rename and
		// only accept that same file ID and digest at its final path.
		linkProof, err = appSetupLinkProof(name)
		if err != nil || linkProof == "" {
			return errors.Join(errors.New("Не удалось подтвердить созданный ярлык"), err)
		}
		intent.LinkProof = linkProof
		if err := appSetupWriteIntent(base, intent); err != nil {
			return err
		}
		if err := appUpdateMove(name, link, false); err != nil {
			return err
		}
		defer func() {
			if !keep {
				if current, _ := appSetupLinkProof(link); current == linkProof {
					result = errors.Join(result, os.Remove(link))
				}
			}
		}()
		if current, e := appSetupLinkProof(link); e != nil || current != linkProof {
			return errors.Join(errors.New("Не удалось подтвердить ярлык после перемещения"), e)
		}
	}
	if installed == "" {
		if intent.LinkProof != linkProof {
			intent.LinkProof = linkProof
			if err := appSetupWriteIntent(base, intent); err != nil {
				return err
			}
		}
		if err := store.createRegistration(base, linkProof); err != nil {
			return err
		}
		defer func() {
			if !keep {
				result = errors.Join(result, store.removeRegistration())
			}
		}()
	} else if link != "" && !preserveChangedLink && ((options.StartMenuShortcut && !linkOwned) || (linkOwned && intent.LinkProof != "" && intent.LinkProof == linkProof)) {
		oldProof, oldErr := store.readLinkProof()
		if oldErr != nil {
			return oldErr
		}
		if oldProof != linkProof {
			if err := store.recordLinkProof(linkProof); err != nil {
				return err
			}
			defer func() {
				if !keep {
					result = errors.Join(result, store.recordLinkProof(oldProof))
				}
			}()
		}
	}

	if store.commitBinaryProof != nil {
		read := func(r *io.SectionReader) ([]byte, error) {
			if _, err := r.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
			return io.ReadAll(r)
		}
		manifest, e1 := read(c.Manifest)
		signature, e2 := read(c.Signature)
		if e1 != nil || e2 != nil {
			return errors.Join(e1, e2)
		}
		if err := store.commitBinaryProof(base, appSetupProof{manifest, signature}); err != nil {
			return err
		}
	}

	keep = true
	if store.flushRegistration != nil {
		if err := store.flushRegistration(); err != nil {
			return err
		}
	}
	return errors.Join(appSetupClearIntent(base), appSetupClearRemovalIntent(base))
}

type appSetupWizardStage uint8

const (
	appSetupStageVerify appSetupWizardStage = iota + 1
	appSetupStagePrepare
	appSetupStageFiles
	appSetupStageRegister
	appSetupStageLauncher
)

type appSetupWizardInfo struct {
	Version, Destination string
	StartMenuAvailable   bool
}

type appSetupWizardOptions struct {
	Destination       string
	StartMenuShortcut bool
	DesktopShortcut   bool
}

type appSetupWizardResult struct {
	Destination, Executable, Uninstaller, Warning string
	StartMenuShortcut, DesktopShortcut            bool
}

type appSetupWizardInstall func(appSetupWizardOptions, func(appSetupWizardStage)) (appSetupWizardResult, error)

type appSetupWizardBackend struct {
	verify          func(string) (*os.File, setupbundle.Contents, appReleaseManifest, error)
	idle            func(string) (func(), error)
	install         func(string, setupbundle.Contents, appReleaseManifest, appSetupWizardOptions, func(appSetupWizardStage)) error
	launcher        func(string) error
	shortcut        func(string) bool
	desktopShortcut func(string, appReleaseManifest) error
}

func appSetupReportStage(report func(appSetupWizardStage), stage appSetupWizardStage) {
	if report != nil {
		report(stage)
	}
}

func appSetupWizardStartMenu(base string) (string, bool) {
	link, err := appSetupStartLink()
	return link, err == nil && link != "" && strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(link))
}

func appSetupWizardOwnedStartMenu(base string) bool {
	link, ok := appSetupWizardStartMenu(base)
	if !ok {
		return false
	}
	expected, e1 := appSetupReadLinkProof()
	actual, e2 := appSetupLinkProof(link)
	if e1 != nil || e2 != nil || expected == "" || actual != expected {
		return false
	}
	matches, err := appSetupShellLink(link, filepath.Join(base, appUpdateInstalledName), false)
	return err == nil && matches
}

// Capture only the verified installer identity and the canonical destination.
// No mutable installation or user state is read via inputs from the GUI.
func appSetupMakeWizardInstall(path string, initial appReleaseManifest, info appSetupWizardInfo, backend appSetupWizardBackend) appSetupWizardInstall {
	var called atomic.Bool
	return func(options appSetupWizardOptions, report func(appSetupWizardStage)) (appSetupWizardResult, error) {
		var result appSetupWizardResult
		if !called.CompareAndSwap(false, true) {
			return result, errors.New("Установка уже запускалась. Для повторной попытки откройте Setup заново")
		}
		// The Win32 front end runs this off its GUI thread. Keep Windows
		// mutex ownership and COM work on a stable thread for the operation.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		appSetupReportStage(report, appSetupStageVerify)
		f, c, m, err := backend.verify(path)
		if err != nil {
			return result, err
		}
		defer f.Close()
		if m != initial {
			return result, errors.New("Подписанный установщик изменился. Откройте проверенный Setup заново")
		}
		appSetupReportStage(report, appSetupStagePrepare)
		base := info.Destination
		if options.Destination != "" {
			base = options.Destination
		}
		unlock, err := backend.idle(base)
		if err != nil {
			return result, err
		}
		defer unlock()
		options.StartMenuShortcut = options.StartMenuShortcut && info.StartMenuAvailable
		if err := backend.install(base, c, m, options, report); err != nil {
			return result, fmt.Errorf("Установка не завершена. Исправьте указанную ошибку и запустите тот же Setup для повторной проверки или восстановления: %w", err)
		}
		result.Destination = base
		result.Executable = filepath.Join(base, appUpdateInstalledName)
		appSetupReportStage(report, appSetupStageLauncher)
		var warnings []string
		if err := backend.launcher(base); err != nil {
			warnings = append(warnings, "Отдельный Uninstall.exe не подтверждён. Обычное удаление доступно через «Установленные приложения» Windows: "+err.Error())
		} else {
			result.Uninstaller = filepath.Join(base, appSetupUninstallLauncherName)
		}
		result.StartMenuShortcut = backend.shortcut(base)
		if options.StartMenuShortcut && !result.StartMenuShortcut {
			warnings = append(warnings, "Ярлык в меню «Пуск» не создан: безопасность папки или принадлежность имеющегося ярлыка не подтверждена.")
		} else if !info.StartMenuAvailable && !result.StartMenuShortcut {
			warnings = append(warnings, "Windows не подтвердила безопасность общего меню «Пуск». Откройте XProxy по указанному пути.")
		}
		if options.DesktopShortcut {
			if backend.desktopShortcut != nil && backend.desktopShortcut(base, m) == nil {
				result.DesktopShortcut = true
			} else {
				warnings = append(warnings, "Ярлык на рабочем столе не создан. Существующие ярлыки не изменены.")
			}
		}
		if actual, e := appSetupInstalledBasePath(); e == nil && base == actual && appSetupDistribution == "1" {
			if err := finishUnified043(base); err != nil {
				warnings = append(warnings, err.Error())
			}
		}
		result.Warning = strings.Join(warnings, "\n\n")
		return result, nil
	}
}

func appSetupRun() error {
	if len(os.Args) != 1 {
		return errors.New("Установщик не принимает параметры")
	}
	path := ownExe
	// Treat invalid or unsigned input as untrusted before UAC or any
	// install UI. A second verification occurs when Install is pressed.
	f, _, m, err := appSetupReadPayload(path)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !admin() {
		return shellOpen("runas", path, "")
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return err
	}
	_, canLink := appSetupWizardStartMenu(base)
	info := appSetupWizardInfo{Version: m.Version, Destination: base, StartMenuAvailable: canLink}
	install := appSetupMakeWizardInstall(path, m, info, appSetupWizardBackend{
		verify: appSetupReadPayload, idle: appSetupInstallIdleGuard,
		install: func(base string, c setupbundle.Contents, m appReleaseManifest, options appSetupWizardOptions, report func(appSetupWizardStage)) error {
			return installUnified043(base, func() error {
				return appSetupInstallWithWizardOptions(base, c, m, appSetupWindowsStore(), options, report)
			})
		},
		launcher: appSetupInstallLauncher, shortcut: appSetupWizardOwnedStartMenu,
		desktopShortcut: appSetupCreateDesktopShortcut,
	})
	return runAppSetupWizard(info, install)
}
func appSetupBeginRemoval() error { return appSetupBeginRemovalMode(false) }

func appSetupBeginRemovalMode(choose bool) (result error) {
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return err
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	if !strings.EqualFold(dest, ownExe) || appUpdateProtectedDir(base, false) != nil {
		return errors.New("Удаление доступно только установленному XProxy из Program Files")
	}
	if pending, e := appSetupReadIntent(base); e != nil || pending != nil {
		return errors.New("Сначала завершите прерванную установку тем же Setup")
	}
	removeProof, removing, err := appSetupReadRemovalIntent(base)
	if err != nil {
		return err
	}
	v, err := appSetupOwnership(base)
	if err != nil {
		return err
	}
	if v == "" && !removing {
		return errors.New("Windows не нашла регистрацию этого установщика")
	}
	if !removing {
		removeProof, err = appSetupReadBinaryProof()
	}
	if err != nil {
		return err
	}
	m, err := appSetupVerifyFileProof(dest, removeProof)
	if err != nil {
		return err
	}
	if !admin() {
		flag := appSetupRemoveFlag
		if choose {
			flag = appSetupChooseRemovalFlag
		}
		return shellOpen("runas", dest, flag)
	}
	full := false
	if choose && !removing {
		switch message("Как удалить XProxy?\n\nДа: обычное удаление, настройки и профили останутся.\nНет: полное удаление с отдельным списком и подтверждением.\nОтмена: ничего не менять.", 0x23) {
		case 6: // IDYES, the ordinary/default path.
		case 7: // IDNO only selects full, never confirms deletion.
			full = true
		default:
			return nil
		}
	}
	purgeProfiles := false
	if full {
		// Deleting private profiles is a distinct, default-off choice. Selecting
		// full removal cannot itself authorize destruction of private settings.
		switch message("Также удалить личные настройки и профили XProxy этой учётной записи?\n\nПо умолчанию они сохраняются. Настройки переносного XProxy в этой же учётной записи тоже будут удалены при выборе «Да». Ручные экспорты и данные других пользователей не удаляются.", 0x123) {
		case 6:
			purgeProfiles = true
		case 7:
			// Default NO: remove only the explicitly confirmed components.
		default:
			return nil
		}
	}
	if !full && message("Удалить установленный XProxy?\n\nНастройки, профили, отдельные компоненты и переносные копии останутся. Если автозапуск включён, сначала выключите его в XProxy, иначе прежняя задача может запустить оставшуюся копию.", 0x124) != 6 {
		return nil
	}
	close, err := appSetupIdleGuard(base)
	if err != nil {
		return err
	}
	defer close()
	m, err = appSetupVerifyFileProof(dest, removeProof)
	if err != nil {
		return err
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	stage := filepath.Join(base, "setup-remove-"+hex.EncodeToString(token[:]))
	if err := appUpdateProtectedDir(stage, true); err != nil {
		return err
	}
	helper := filepath.Join(stage, appSetupRemover)
	success := false
	defer func() {
		if !success {
			_ = os.Remove(helper)
			_ = os.Remove(stage)
		}
	}()
	if err := makeAppUpdateReplacement(dest, helper, m); err != nil {
		return err
	}
	if err := appSetupProtectExecutable(helper); err != nil {
		return err
	}
	if _, err := appSetupVerifyFileProof(helper, removeProof); err != nil {
		return err
	}
	intentWritten := false
	writeIntent := func() error {
		if removing || intentWritten {
			return nil
		}
		if err := appSetupWriteRemovalIntent(base, removeProof); err != nil {
			return err
		}
		intentWritten = true
		return nil
	}
	defer func() {
		if !success && intentWritten {
			_ = appSetupClearRemovalIntent(base)
		}
	}()
	if !full {
		if err := writeIntent(); err != nil {
			return err
		}
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	handle, err := inheritedAppUpdateHandle(self, appUpdateSynchronize|0x1000)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(handle)
	ready, signalReady, err := appSetupCreateRemovalEvent(2) // EVENT_MODIFY_STATE
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(ready)
	defer syscall.CloseHandle(signalReady)
	proceed, waitProceed, err := appSetupCreateRemovalEvent(appUpdateSynchronize)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(proceed)
	defer syscall.CloseHandle(waitProceed)
	args := []string{appSetupRemoveWorker, strconv.FormatUint(uint64(handle), 10), strconv.Itoa(os.Getpid()),
		strconv.FormatUint(uint64(signalReady), 10), strconv.FormatUint(uint64(waitProceed), 10)}
	if full {
		cleaned, err := appSetupRunFullUninstall(func() (appSetupFullUninstallPlan, error) {
			return appSetupPrepareFullUninstall(purgeProfiles)
		}, appSetupConfirmFullUninstall)
		if err != nil || !cleaned {
			return err
		}
		// The worker never performs newly authorized data/component cleanup.
		// This token only describes work already completed by its verified
		// installed parent after the interactive, current-account confirmation.
		args = append(args, appSetupFullRemovalWorkerMode)
		defer func() {
			if result != nil {
				result = fmt.Errorf("Подтверждённая очистка выполнена, но установленный XProxy ещё не удалён: %w", result)
			}
		}()
		// Cancelling the full-removal preview leaves no pending-uninstall
		// journal, even if the user's machine shuts down at the confirmation.
		if err := writeIntent(); err != nil {
			return err
		}
	}
	cmd := exec.Command(helper, args...)
	cmd.Dir = stage
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000,
		AdditionalInheritedHandles: []syscall.Handle{handle, signalReady, waitProceed}}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Release()
	// Keep the verified installed process alive until the helper has
	// inspected its image. A second event is required: after a time-out
	// a delayed helper must never proceed based only on our process exit.
	if err := appSetupConfirmRemovalHandoff(ready, proceed, 15_000); err != nil {
		return err
	}
	success = true
	return nil
}

func appSetupCreateRemovalEvent(childAccess uint32) (syscall.Handle, syscall.Handle, error) {
	e, _, err := kernel.NewProc("CreateEventW").Call(0, 1, 0, 0)
	if e == 0 {
		return 0, 0, err
	}
	local := syscall.Handle(e)
	child, err := inheritedAppUpdateHandle(local, childAccess)
	if err != nil {
		syscall.CloseHandle(local)
		return 0, 0, err
	}
	return local, child, nil
}

func appSetupSetRemovalEvent(h syscall.Handle) error {
	ok, _, err := kernel.NewProc("SetEvent").Call(uintptr(h))
	if ok == 0 {
		return err
	}
	return nil
}

var errAppSetupRemovalHandoff = errors.New("Удаление XProxy не подтверждено. Программа не удалена")

func appSetupWaitRemovalEvent(h syscall.Handle, timeout uint32) error {
	state, err := syscall.WaitForSingleObject(h, timeout)
	if err != nil {
		return err
	}
	if state != 0 {
		return errAppSetupRemovalHandoff
	}
	return nil
}

func appSetupConfirmRemovalHandoff(ready, proceed syscall.Handle, timeout uint32) error {
	if err := appSetupWaitRemovalEvent(ready, timeout); err != nil {
		return err
	}
	return appSetupSetRemovalEvent(proceed)
}

func appSetupAcceptRemovalHandoff(ready, proceed syscall.Handle, timeout uint32) error {
	if err := appSetupSetRemovalEvent(ready); err != nil {
		return err
	}
	return appSetupWaitRemovalEvent(proceed, timeout)
}

// For an operating-system short/long path alias only, compare both final
// paths and the physical identity of the open file handles. Refuse a
// reparse file, extra links or a different executable with identical bytes.
func appSetupRemovalFileIdentity(path string) (string, syscall.ByHandleFileInformation, error) {
	var info syscall.ByHandleFileInformation
	path = strings.TrimPrefix(path, "\\\\?\\")
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 {
		return "", info, errors.New("не локальный путь XProxy")
	}
	const readAttrs = 0x80
	const openReparse = 0x00200000
	h, err := syscall.CreateFile(utf(path), readAttrs, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, openReparse, 0)
	if err != nil {
		return "", info, err
	}
	defer syscall.CloseHandle(h)
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return "", info, err
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return "", info, errors.New("не подтверждён файл XProxy")
	}
	var out [32768]uint16
	n, _, err := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), 0)
	if n == 0 || n >= uintptr(len(out)) {
		return "", info, fmt.Errorf("не удалось подтвердить конечный путь XProxy: %v", err)
	}
	return syscall.UTF16ToString(out[:n]), info, nil
}

func appSetupSameRemovalImage(image, expected string) bool {
	if strings.EqualFold(image, expected) {
		return true
	}
	// The expected path is below the verified protected installation.
	// An alias never grants a different parent access to removal.
	i, iInfo, e1 := appSetupRemovalFileIdentity(image)
	e, eInfo, e2 := appSetupRemovalFileIdentity(expected)
	return e1 == nil && e2 == nil && strings.EqualFold(i, e) &&
		iInfo.VolumeSerialNumber == eInfo.VolumeSerialNumber && iInfo.FileIndexHigh == eInfo.FileIndexHigh && iInfo.FileIndexLow == eInfo.FileIndexLow
}

func appSetupProveRemovalParent(h syscall.Handle, pid uint64, expected string) error {
	hpid, _, _ := kernel.NewProc("GetProcessId").Call(uintptr(h))
	if pid == 0 || uint64(hpid) != pid || int(pid) == os.Getpid() {
		return errors.New("Не подтверждён запустивший процесс XProxy")
	}
	if state, e := syscall.WaitForSingleObject(h, 0); e != nil || state != 258 {
		return errors.New("Запустивший процесс XProxy уже завершился")
	}
	var image [32768]uint16
	sz := uint32(len(image))
	r, _, _ := kernel.NewProc("QueryFullProcessImageNameW").Call(uintptr(h), 0, uintptr(unsafe.Pointer(&image[0])), uintptr(unsafe.Pointer(&sz)))
	if r == 0 || sz == 0 || sz >= uint32(len(image)) || !appSetupSameRemovalImage(syscall.UTF16ToString(image[:sz]), expected) {
		return errors.New("Удаление вызвано не установленным приложением XProxy")
	}
	return nil
}
func appSetupFinishRemoval(args []string) error {
	full := len(args) == 5 && args[4] == appSetupFullRemovalWorkerMode
	if !admin() || (len(args) != 4 && !full) {
		return errors.New("недопустимый запуск удаления XProxy")
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return err
	}
	stage := filepath.Dir(ownExe)
	if !strings.EqualFold(filepath.Dir(stage), base) || !appSetupRemovePattern.MatchString(filepath.Base(stage)) ||
		!strings.EqualFold(filepath.Base(ownExe), appSetupRemover) || appUpdateProtectedDir(base, false) != nil || appUpdateProtectedDir(stage, false) != nil {
		return errors.New("Недопустимый каталог удаления")
	}
	h, err := parseAppUpdateHandle(args[0])
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	pid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return err
	}
	ready, err := parseAppUpdateHandle(args[2])
	if err != nil || ready == h {
		return errAppSetupRemovalHandoff
	}
	defer syscall.CloseHandle(ready)
	proceed, err := parseAppUpdateHandle(args[3])
	if err != nil || proceed == h || proceed == ready {
		return errAppSetupRemovalHandoff
	}
	defer syscall.CloseHandle(proceed)
	if err := appSetupProveRemovalParent(h, pid, filepath.Join(base, appUpdateInstalledName)); err != nil {
		return err
	}
	if err := appSetupAcceptRemovalHandoff(ready, proceed, 15_000); err != nil {
		// The parent reports a timed-out/cancelled handoff. No effects.
		if errors.Is(err, errAppSetupRemovalHandoff) {
			return nil
		}
		return err
	}
	done, err := syscall.WaitForSingleObject(h, 30_000)
	if err != nil || done != 0 {
		return errors.New("Предыдущий процесс не завершился. XProxy не удалён")
	}
	close, err := appSetupIdleGuard(base)
	if err != nil {
		return err
	}
	defer close()
	removal, present, err := appSetupReadRemovalIntent(base)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("Не подтверждён запрос удаления XProxy")
	}
	if _, err := appSetupVerifyFileProof(ownExe, removal); err != nil {
		return err
	}
	if err := appSetupRemoveOwnDirectStartup(); err != nil {
		return err
	}
	store := appSetupWindowsStore()
	desktopShortcutRetained := false
	store.retainedDesktopShortcut = func() { desktopShortcutRetained = true }
	detached, err := appSetupRemoveOwned(base, stage, store)
	// Only the unique disposable helper path is scheduled for deletion.
	// Never queue deletion of the canonical exe or the installation folder:
	// the user may reinstall before reboot.
	cleanErr := appSetupDeferCleanup(ownExe)
	if err != nil {
		return errors.Join(err, cleanErr)
	}
	if !detached {
		return errors.New("Не удалось подтвердить удаление XProxy")
	}
	text := "XProxy удалён. Настройки и профили сохранены."
	if full {
		text = "XProxy удалён.\n\nОбщие и неподтверждённые компоненты из показанного списка не удалялись. Общий драйвер NDIS, библиотеки Visual C++ и внешний ProxiFyre не затрагивались. Личные настройки обработаны согласно вашему выбору."
	}
	if desktopShortcutRetained {
		text += "\n\nЯрлык на рабочем столе не подтверждён и не удалён."
	}
	message(text, 0x40)
	return cleanErr
}

func appSetupDeferCleanup(path string) error {
	for _, name := range []string{path, filepath.Dir(path)} {
		x, _, err := kernel.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(utf(name))), 0, 4)
		if x == 0 {
			return fmt.Errorf("Windows не запланировала удаление временного файла после перезапуска: %w", err)
		}
	}
	return nil
}

func appSetupRemoveOwned(base, stage string, store appSetupStore) (bool, error) {
	v, err := store.ownership(base)
	if err != nil {
		return false, err
	}
	removal, removing, e := appSetupReadRemovalIntent(base)
	if e != nil {
		return false, e
	}
	if v == "" && !removing {
		return false, errors.New("Регистрация XProxy больше не подтверждается")
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	if store.verifyInstalled != nil {
		if !removing {
			return false, errors.New("Нет подтверждённого запроса удаления XProxy")
		}
		if _, err := appSetupVerifyFileProof(dest, removal); err != nil {
			return false, err
		}
	}
	link, linkErr := store.startLink()
	if linkErr == nil && link != "" && !strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(link)) {
		linkErr = errors.New("Общее меню «Пуск» и Program Files находятся на разных дисках")
	}
	if linkErr != nil {
		if !store.skipUnsafeShortcut {
			return false, linkErr
		}
		link = ""
	}
	type move struct{ original, save string }
	var moved []move
	rollback := func(cause error) (bool, error) {
		for i := len(moved) - 1; i >= 0; i-- {
			x := moved[i]
			cause = errors.Join(cause, appUpdateMove(x.save, x.original, false))
		}
		return false, cause
	}
	moveIfExists := func(name, leaf string) error {
		present, e := appSetupIsOrdinary(name)
		if e != nil || !present {
			return e
		}
		next := filepath.Join(stage, leaf)
		if e := appUpdateMove(name, next, false); e != nil {
			return e
		}
		moved = append(moved, move{name, next})
		return nil
	}
	ownedLink := false
	if link != "" {
		linkProof, claimErr := store.readLinkProof()
		actual, proofErr := appSetupLinkProof(link)
		if claimErr == nil && proofErr == nil && linkProof != "" && linkProof == actual {
			ownedLink, _ = appSetupShellLink(link, dest, false)
		}
	}
	// The historic updater kept this rollback copy independently of Setup.
	// Its name is not proof of ownership; leave it and all shared files.
	// User-modified or replaced shortcuts are never deleted.
	if ownedLink {
		if err := moveIfExists(link, "owned.lnk"); err != nil {
			return rollback(err)
		}
	}
	if store.ownedLauncherPaths != nil {
		launcher, receipt := store.ownedLauncherPaths(base)
		if launcher == filepath.Join(base, appSetupUninstallLauncherName) {
			if err := moveIfExists(launcher, "owned-uninstall.exe"); err != nil {
				return rollback(err)
			}
		}
		if receipt == filepath.Join(base, appSetupUninstallLauncherProof) {
			if err := moveIfExists(receipt, "owned-uninstall-proof.json"); err != nil {
				return rollback(err)
			}
		}
	}
	// Leave the launchable app in the canonical location as long as
	// Windows still points at it for removal. If Windows loses power after
	// deleting that ARP entry, the executable itself can resume via intent.
	if v != "" {
		if err := store.removeRegistration(); err != nil {
			return rollback(err)
		}
	}
	if store.flushRegistration != nil {
		if err := store.flushRegistration(); err != nil {
			return false, err
		}
	}
	if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
		if store.verifyInstalled == nil {
			return rollback(err)
		}
		return false, fmt.Errorf("XProxy ещё доступен в Program Files. Запустите его, чтобы повторить удаление: %w", err)
	}
	err = appSetupClearRemovalIntent(base)
	// An unrelated/changed shortcut is preserved, but doesn't undo a
	// committed application uninstall or prevent further BAT vendor work.
	if store.removeDesktopShortcut != nil {
		if linkErr := store.removeDesktopShortcut(base); linkErr != nil && store.retainedDesktopShortcut != nil {
			store.retainedDesktopShortcut()
		}
	}
	for _, x := range moved {
		if e := os.Remove(x.save); e != nil {
			err = errors.Join(err, fmt.Errorf("не удалось удалить временный файл: %w", e))
		}
	}
	return true, err
}

// This gate is evaluated before main starts any GUI, initializes local data,
// or queries/restores a network session.
func appSetupDispatch(args []string) bool {
	// Never enter setup, invoke the old uninstaller or interpret its worker
	// arguments in a portable executable. Normal launches do not query HKLM.
	if appReleaseIsGitHubPortable(appVersion) {
		return len(args) > 0 && (args[0] == appSetupRemoveFlag || args[0] == appSetupChooseRemovalFlag || args[0] == appSetupRemoveWorker)
	}
	var run func() error
	switch {
	case appSetupDistribution == "1":
		run = appSetupRun
	case appSetupLauncherEntry(ownExe):
		run = func() error { return appSetupLauncherRun(args) }
	case len(args) == 1 && args[0] == appSetupRemoveFlag:
		run = appSetupBeginRemoval
	case len(args) == 1 && args[0] == appSetupChooseRemovalFlag:
		run = func() error { return appSetupBeginRemovalMode(true) }
	case len(args) > 0 && args[0] == appSetupRemoveWorker:
		run = func() error { return appSetupFinishRemoval(args[1:]) }
	default:
		return false
	}
	if err := run(); err != nil {
		message(err.Error(), 0x10)
	}
	return true
}

func launchInstalled043(r appSetupWizardResult) error {
	base, e := appSetupInstalledBasePath()
	if e != nil || r.Executable != filepath.Join(base, appUpdateInstalledName) {
		return errRuntimeWorkspaceUnsafe
	}
	unlock, e := holdConfirmedInstalledStartupExecutable(base, r.Executable)
	if e != nil {
		return e
	}
	defer unlock()
	return shellOpen("open", r.Executable, "")
}

func installUnified043(base string, install func() error) error {
	end := bindGUIRuntimeWorkspace()
	defer func() { end(); guiRuntimeWorkspace = nil }()
	if _, e := checkRuntimeWorkspace(true); e != nil {
		if e = repairRuntimeWorkspaceWithConsent(func() bool { return true }); e != nil {
			return e
		}
		if e = requireRuntimeWorkspace(); e != nil {
			return e
		}
	}
	standard, e := defaultBase043()
	if e != nil {
		return e
	}
	if !strings.EqualFold(base, standard) {
		if e = prepareDestination043(base); e != nil {
			return e
		}
	}
	old := filepath.Join(filepath.Dir(filepath.Dir(standard)), "XProxyApp")
	if _, e := os.Lstat(old); e == nil {
		if v, err := appSetupOwnership(old); err == nil && v != "" {
			if err = migrateInstalled043(old, base); err != nil {
				return err
			}
		}
	}
	return install()
}

func migrateInstalled043(old, base string) error {
	if err := appUpdateProtectedDir(old, false); err != nil {
		return err
	}
	if _, err := appLegacyCleanupReadRegistration(old, true); err != nil {
		return err
	}
	exe := filepath.Join(old, appUpdateInstalledName)
	if _, err := appSetupVerifyInstalledFile(exe); err != nil {
		return err
	}
	if _, err := os.Lstat(base); !os.IsNotExist(err) {
		return errors.New("Обнаружены две установки XProxy. Профили сохранены.")
	}
	files, err := os.ReadDir(old)
	if err != nil {
		return err
	}
	for _, f := range files {
		switch f.Name() {
		case appUpdateInstalledName, appSetupUninstallLauncherName, appSetupUninstallLauncherProof, appSetupDesktopReceipt:
			if !nonReparse(filepath.Join(old, f.Name()), false) {
				return errRuntimeWorkspaceUnsafe
			}
		default:
			return fmt.Errorf("Проверьте дополнительный файл в старой установке: %s", f.Name())
		}
	}
	var key syscall.Handle
	if err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY, &key); err != nil {
		return err
	}
	defer syscall.RegCloseKey(key)
	write := func(dir string) error {
		return errors.Join(appSetupSetString(key, "InstallLocation", dir), appSetupSetString(key, "DisplayIcon", filepath.Join(dir, appUpdateInstalledName)), appSetupSetString(key, "UninstallString", appSetupUninstallString(dir)))
	}
	if err = os.Rename(old, base); err != nil {
		return err
	}
	if err = write(base); err != nil {
		return errors.Join(err, write(old), os.Rename(base, old))
	}
	return nil
}

func finishUnified043(base string) error {
	if _, e := appSetupVerifyInstalledFile(filepath.Join(base, appUpdateInstalledName)); e != nil {
		return e
	}
	sid, e := startupUser()
	if e != nil {
		return e
	}
	status := appFullUninstallCoreReadStartup(sid)
	if status.unknown || status.other {
		return errors.New("Не удалось проверить все задания входа. Прежние файлы сохранены.")
	}
	if status.on {
		if _, e = runStartupFrom043(sid, startupEnable, filepath.Join(base, appUpdateInstalledName)); e != nil {
			return e
		}
	}
	standard, e := defaultBase043()
	if e != nil {
		return e
	}
	pf := filepath.Dir(filepath.Dir(standard))
	return retireFolders043(pf, appUpdateProtectedDir)
}
func retireFolders043(pf string, verify func(string, bool) error) error {
	var warnings []error
	for _, name := range []string{"XProxyStartup", "XProxyPortableDownloads", "XProxyApp"} {
		root := filepath.Join(pf, name)
		if _, e := os.Lstat(root); os.IsNotExist(e) {
			continue
		}
		if e := verify(root, false); e != nil {
			warnings = append(warnings, e)
			continue
		}
		switch name {
		case "XProxyStartup":
			dir := filepath.Join(root, "startup")
			if verify(dir, false) == nil {
				for _, leaf := range []string{appUpdateInstalledName, startupPortableReceiptLeaf} {
					p := filepath.Join(dir, leaf)
					if nonReparse(p, false) {
						_ = os.Remove(p)
					}
				}
				_ = os.Remove(dir)
			}
		case "XProxyPortableDownloads":
			files, _ := os.ReadDir(root)
			for _, f := range files {
				if f.IsDir() && appUpdateStagePattern.MatchString(f.Name()) {
					appUpdateRemovePortableStageIn(root, filepath.Join(root, f.Name()), verify)
				}
			}
		}
		if e := os.Remove(root); e != nil {
			warnings = append(warnings, fmt.Errorf("Остались файлы в %s", root))
		}
	}
	return errors.Join(warnings...)
}

func appSetupInstalledBasePath() (string, error) {
	standard, e := defaultBase043()
	if e != nil {
		return "", e
	}
	var h syscall.Handle
	e = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &h)
	if errors.Is(e, syscall.ERROR_FILE_NOT_FOUND) {
		return standard, nil
	}
	if e != nil {
		return "", e
	}
	defer syscall.RegCloseKey(h)
	base, e := appSetupReadString(h, "InstallLocation")
	if e != nil || strings.EqualFold(base, standard) || strings.EqualFold(base, filepath.Join(filepath.Dir(filepath.Dir(standard)), "XProxyApp")) {
		return standard, nil
	}
	if _, e = appSetupOwnership(base); e != nil {
		return "", e
	}
	if e = validateDestination043(base); e != nil {
		return "", e
	}
	if e = appUpdateProtectedDir(filepath.Dir(base), false); e != nil {
		return "", e
	}
	return base, nil
}
func validateDestination043(base string) error {
	bad := errors.New("Выберите отдельную папку на локальном диске, например D:\\XProxy. Родительская папка должна быть защищена от подмены.")
	dir := filepath.Dir(base)
	if !appFullUninstallCorePathValid(base) || len(filepath.VolumeName(dir)) != 2 || filepath.Base(base) != "App" || filepath.Dir(dir) == dir || len(syscall.StringToUTF16(base)) > 180 || strings.ContainsAny(dir[2:], ":*?<>|") {
		return bad
	}
	drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(filepath.VolumeName(dir) + "\\"))))
	if drive != 3 {
		return bad
	}
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		if !nonReparse(p, true) || appSetupCommonDirectoryACL(p, false) != nil {
			return bad
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}
func prepareDestination043(base string) error {
	if e := validateDestination043(base); e != nil {
		return e
	}
	dir := filepath.Dir(base)
	if e := appUpdateProtectedDir(dir, true); e != nil {
		return errors.New("Укажите новую папку для установки XProxy. Права существующей папки не изменены.")
	}
	return nil
}
func finishOptions043(r appSetupWizardResult) error {

	base, e := appSetupInstalledBasePath()
	if e != nil || !strings.EqualFold(base, r.Destination) {
		return errRuntimeWorkspaceUnsafe
	}
	end, e := appSetupIdleGuard(base)
	if e != nil {
		return e
	}
	defer end()
	m, e := appSetupVerifyInstalledFile(r.Executable)
	if e != nil || m.Version != appVersion {
		return errRuntimeWorkspaceUnsafe
	}
	return appSetupCreateDesktopShortcut(base, m)
}
