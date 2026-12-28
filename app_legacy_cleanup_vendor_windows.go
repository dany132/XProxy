//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const legacyVendorLogName = "ProxiFyre-uninstall.log"
const legacyVendorPrivateLogs = "private-logs"

func legacyVendorCheckIdle() error {
	// Caller must hold the special standalone cleanup's distribution/idle
	// guard. Do not reacquire its mutex or perform normal runtime recovery.
	if !admin() {
		return errors.New("Удаление компонентов требует прав администратора")
	}
	p, err := appFullUninstallCorePathsNow(false)
	if err != nil {
		return err
	}
	return appFullUninstallCoreBlockJournal(
		filepath.Join(p.local, "browser-proxy-recovery.dpapi"), filepath.Join(p.root, "session.json"),
		filterUpdateJournalPath(p.root), externalFilterJournal(p.root))
}

// Do not require the now-missing Program Files\XProxy root to inventory a
// separate vendor installation. All paths originate from Windows known roots.
func legacyProxiInventory() (*externalFilterComponentUpdate, externalFilterStatus, error) {
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return nil, externalFilterStatus{}, err
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		return nil, externalFilterStatus{}, err
	}
	parent := filepath.Dir(base)
	u := &externalFilterComponentUpdate{root: filepath.Join(parent, "XProxy"), dir: filepath.Join(parent, "ProxiFyre"), sys: sys}
	s, err := u.inventory()
	return u, s, err
}

const legacyProxiUpgradeCode = "{309431B2-9478-43FE-8CB6-EB289306C64C}"
const legacyProxiEngineComponent = "{C158A659-EB8F-57E4-A346-7105714DF32B}"

type legacyProxiPackageFile struct {
	p    externalFilterPackage
	mode legacyProxiMode
}

type legacyProxiProof struct {
	file                       legacyProxiPackageFile
	resultExe, cache, cacheSHA string
}

func (f legacyProxiPackageFile) key() string {
	if f.mode == legacyProxiMSIMode {
		return f.p.product
	}
	return f.p.bundle
}

func (f legacyProxiPackageFile) spec() (name, url, digest string, size int64) {
	if f.mode == legacyProxiBundleMode {
		return f.p.filename(), f.p.url(), f.p.digest, f.p.size
	}
	name = "ProxiFyre-" + f.p.version + "-win-x64.msi"
	url = "https://github.com/wiresock/proxifyre/releases/download/v" + f.p.version + "/" + name
	switch f.p {
	case externalFilterFrom:
		return name, url, "63cb455ee755f291deda3ad4b2fbf3c7062e7dbc5c416b77dc3311a4bdfead4e", 2359296
	case externalFilterTo:
		return name, url, "1253e065d3521f9d2e8d6b5dd886b1445adaa50767c4d869ac53722c92b8228c", 2277376
	}
	return "", "", "", 0
}

func legacyProxiObserve() (appLegacyVendorObservation, error) {
	u, s, err := legacyProxiInventory()
	if err != nil {
		return appLegacyVendorObservation{}, err
	}
	f, err := fullFilterInspectSCM()
	if err != nil {
		return appLegacyVendorObservation{}, err
	}
	deny := func(reason string) (appLegacyVendorObservation, error) {
		return appLegacyVendorObservation{reason: appLegacyProxiLabel + ": " + reason + "; оставлен."}, nil
	}
	if s.hasService != (f != nil) {
		return deny("состояние службы изменилось во время проверки")
	}
	msi, err := appSpecialNDISMsiDLL(u.sys)
	if err != nil {
		return deny("Windows Installer недоступен")
	}
	var candidate externalFilterPackage
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		machine, perUser, err := legacyProxiMSIScope(msi, p.product)
		if err != nil {
			return deny("Windows Installer не подтвердил контекст установки")
		}
		if perUser || machine && candidate != (externalFilterPackage{}) {
			return deny("найдены несколько установок или пользовательская копия ProxiFyre")
		}
		if machine {
			candidate = p
		}
	}
	alternate, err := legacyProxiAlternateMSI(msi, candidate.product)
	if err != nil || alternate {
		return deny("найдена или не исключена другая версия MSI ProxiFyre")
	}
	if candidate == (externalFilterPackage{}) {
		_, e := os.Lstat(filepath.Join(u.dir, "ProxiFyre.exe"))
		if !s.facts.ProxiFyreGUI && !s.facts.EngineProcess && !s.facts.Installer &&
			len(s.facts.Entries) == 0 && os.IsNotExist(e) && (f == nil || fullFilterServiceLayout(u.root, *f)) {
			return appLegacyVendorObservation{absent: true}, nil
		}
		return deny("обнаружены файлы, процессы или регистрация без штатного x64 MSI 2.10.1/2.11.0")
	}
	mode := legacyProxiRegistration(candidate, s.facts.Entries, filepath.Base)
	if mode == 0 {
		return deny("сведения о пакете в реестре не совпали с x64 MSI Windows Installer")
	}
	pkg := legacyProxiPackageFile{p: candidate, mode: mode}
	knownDeny := func(reason string) (appLegacyVendorObservation, error) {
		out, _ := deny(reason)
		out.key = pkg.key() // A known product was found; do not report complete success.
		return out, nil
	}
	if f == nil || f.Kind != 0x10 ||
		f.Display != "ProxiFyre Service" || f.Description != "Routes selected Windows applications through configured SOCKS5 proxies." ||
		!strings.EqualFold(f.Account, "LocalSystem") || !strings.EqualFold(f.Dependency, driverName) ||
		len(s.facts.Dependencies) != 1 || !strings.EqualFold(s.facts.Dependencies[0], driverName) ||
		f.Start != s.facts.Start || !legacyProxiStartMatches(f.Start, s.facts.Delayed) {
		return knownDeny("служба отсутствует или её конфигурация не соответствует официальному ProxiFyre")
	}
	proof, err := legacyProxiMSIProof(msi, u.sys, pkg)
	if err != nil {
		return knownDeny(err.Error())
	}
	if !strings.EqualFold(s.service.PathName, f.Image) ||
		(!strings.EqualFold(f.Image, "\""+proof.resultExe+"\"") &&
			(strings.ContainsAny(proof.resultExe, " \t") || !strings.EqualFold(f.Image, proof.resultExe))) {
		return knownDeny("путь службы не совпадает с путём установленного компонента MSI")
	}
	if err := legacyProxiInstalledExe(proof.resultExe, candidate.engineDigest); err != nil {
		return knownDeny("файл ProxiFyre.exe изменён или находится в незащищённой папке")
	}
	if s.facts.ProxiFyreGUI || s.facts.Installer {
		return knownDeny("сначала закройте окно ProxiFyre или его установщик")
	}
	if f.Dependents {
		return knownDeny("от службы ProxiFyre зависят другие службы; они не остановлены")
	}
	if err := legacyProxiProcessOwnership(*f, proof.resultExe); err != nil {
		return knownDeny(err.Error())
	}
	return appLegacyVendorObservation{eligible: true, key: pkg.key(), proof: proof}, nil
}

// MSI native contexts, not MsiQueryProductState (current user's view).
func legacyProxiMSIScope(msi *syscall.LazyDLL, product string) (machine, perUser bool, err error) {
	// Windows Installer requires an enumeration to stay on one native thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	enum := msi.NewProc("MsiEnumProductsExW")
	if err := enum.Find(); err != nil {
		return false, false, err
	}
	query := func(ctx uintptr, sid *uint16, index uintptr) (uintptr, string, uint32) {
		var got [39]uint16
		var context uint32
		var retSid [192]uint16
		capacity := uint32(len(retSid))
		rc, _, _ := enum.Call(uintptr(unsafe.Pointer(utf(product))), uintptr(unsafe.Pointer(sid)), ctx, index,
			uintptr(unsafe.Pointer(&got[0])), uintptr(unsafe.Pointer(&context)), uintptr(unsafe.Pointer(&retSid[0])), uintptr(unsafe.Pointer(&capacity)))
		return rc, syscall.UTF16ToString(got[:]), context
	}
	rc, got, context := query(4, nil, 0)
	if rc == 0 && strings.EqualFold(got, product) && context == 4 {
		machine = true
		if rc, _, _ = query(4, nil, 1); rc != 259 {
			return false, false, errors.New("повторная машинная регистрация MSI")
		}
	} else if rc != 259 {
		return false, false, errors.New("неоднозначная машинная регистрация MSI")
	}
	rc, _, _ = query(3, utf("S-1-1-0"), 0)
	switch rc {
	case 0:
		return machine, true, nil
	case 259:
		return machine, false, nil
	default:
		return false, false, syscall.Errno(rc)
	}
}

func legacyProxiAlternateMSI(msi *syscall.LazyDLL, allowed string) (bool, error) {
	// Windows Installer requires an enumeration to stay on one native thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := msi.NewProc("MsiEnumRelatedProductsW")
	if err := proc.Find(); err != nil {
		return false, err
	}
	for i := uintptr(0); i < 32; i++ {
		var p [39]uint16
		rc, _, _ := proc.Call(uintptr(unsafe.Pointer(utf(legacyProxiUpgradeCode))), 0, i, uintptr(unsafe.Pointer(&p[0])))
		if rc == 259 {
			return false, nil
		}
		if rc != 0 {
			return false, syscall.Errno(rc)
		}
		if allowed == "" || !strings.EqualFold(syscall.UTF16ToString(p[:]), allowed) {
			return true, nil
		}
	}
	return false, errors.New("слишком много родственных пакетов ProxiFyre")
}

// Read the authoritative registered engine path, including an alternate
// directory chosen in the official MSI, but never trust a DisplayIcon,
// InstallLocation or UninstallString supplied by Add/Remove Programs.
func legacyProxiMSIProof(msi *syscall.LazyDLL, sys string, f legacyProxiPackageFile) (legacyProxiProof, error) {
	p := f.p
	wantPackageID := "{306E56EA-CD06-42AE-8576-F002AF3CF65B}"
	if p == externalFilterTo {
		wantPackageID = "{7B69DE19-5F4A-484A-A66E-080F0D169ED3}"
	}
	get := func(name string) (string, error) { return appSpecialNDISMsiMachineInfo(msi, p.product, name) }
	for _, prop := range []struct{ key, exact string }{
		{"State", "5"}, {"InstalledProductName", "ProxiFyre"}, {"Publisher", "NT KERNEL"},
		{"VersionString", p.version}, {"PackageCode", wantPackageID}, {"Transforms", ""},
	} {
		value, err := get(prop.key)
		if err != nil || value != prop.exact && (prop.key != "VersionString" || !externalFilterVersionMatches(value, prop.exact)) {
			return legacyProxiProof{}, errors.New("код, версия или преобразования MSI не соответствуют штатному пакету")
		}
	}
	var patch, product [39]uint16
	var context uint32
	proc := msi.NewProc("MsiEnumPatchesExW")
	if proc.Find() != nil {
		return legacyProxiProof{}, errors.New("Windows Installer не смог проверить исправления MSI")
	}
	rc, _, _ := proc.Call(uintptr(unsafe.Pointer(utf(p.product))), 0, 4, 15, 0,
		uintptr(unsafe.Pointer(&patch[0])), uintptr(unsafe.Pointer(&product[0])), uintptr(unsafe.Pointer(&context)), 0, 0)
	if rc != 259 {
		return legacyProxiProof{}, errors.New("найдены или не исключены дополнительные исправления MSI")
	}
	component := msi.NewProc("MsiGetComponentPathExW")
	if component.Find() != nil {
		return legacyProxiProof{}, errors.New("Windows Installer не подтвердил расположение ProxiFyre")
	}
	var path [32768]uint16
	n := uint32(len(path))
	state, _, _ := component.Call(uintptr(unsafe.Pointer(utf(p.product))), uintptr(unsafe.Pointer(utf(legacyProxiEngineComponent))),
		0, 4, uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&n)))
	exe := syscall.UTF16ToString(path[:])
	if state != 3 || n == 0 || n >= uint32(len(path)) || !appFullUninstallCorePathValid(exe) ||
		!strings.EqualFold(filepath.Base(exe), "ProxiFyre.exe") {
		return legacyProxiProof{}, errors.New("Windows Installer не подтвердил файл установленного компонента ProxiFyre")
	}
	cache, err := get("LocalPackage")
	if err != nil || !appFullUninstallCorePathValid(cache) ||
		!strings.EqualFold(filepath.Dir(cache), filepath.Join(filepath.Dir(sys), "Installer")) ||
		!appSpecialNDISCachedName.MatchString(filepath.Base(cache)) {
		return legacyProxiProof{}, errors.New("не подтверждён системный кэш Windows Installer для ProxiFyre")
	}
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(cache, false, false, false, true)
	if err != nil {
		return legacyProxiProof{}, errors.New("системный MSI ProxiFyre отсутствует или недоступен")
	}
	defer closeFile()
	if appSetupCommonDirectoryACL(filepath.Dir(cache), true) != nil || appSetupCommonDirectoryACL(cache, true) != nil {
		return legacyProxiProof{}, errors.New("системный MSI ProxiFyre не защищён от изменения")
	}
	_, _, _, limit := (legacyProxiPackageFile{p: p, mode: legacyProxiMSIMode}).spec()
	digest, err := legacyProxiFileHash(h, info, uint64(limit))
	if err != nil {
		return legacyProxiProof{}, errors.New("не удалось прочитать системный MSI ProxiFyre")
	}
	id, err := appSpecialNDISMsiSource(sys, cache)
	if err != nil || !strings.EqualFold(id.product, p.product) || !strings.EqualFold(id.packageID, wantPackageID) ||
		id.maker != "NT KERNEL" || id.title != "ProxiFyre" || id.version != p.version ||
		id.template != "x64;1033" || id.allUsers != "1" || !strings.EqualFold(id.upgrade, legacyProxiUpgradeCode) {
		return legacyProxiProof{}, errors.New("системный MSI не совпадает с официальным пакетом ProxiFyre")
	}
	return legacyProxiProof{file: f, resultExe: exe, cache: cache, cacheSHA: digest}, nil
}

func legacyProxiFileHash(h syscall.Handle, info syscall.ByHandleFileInformation, limit uint64) (string, error) {
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if size == 0 || size > limit {
		return "", errors.New("размер файла не подтверждён")
	}
	b := make([]byte, size)
	var n uint32
	if err := syscall.ReadFile(h, b, &n, nil); err != nil || uint64(n) != size {
		return "", errors.New("не подтверждено чтение файла")
	}
	return filterFingerprintBytes(b), nil
}

func legacyProxiInstalledExe(exe, digest string) error {
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(exe, false, false, false, true)
	if err != nil {
		return err
	}
	defer closeFile()
	volume := filepath.VolumeName(exe) + "\\"
	drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(volume))))
	if drive != 3 || appSetupCheckExecutable(exe) != nil {
		return errors.New("неподтверждённый системный файл")
	}
	dir := filepath.Dir(exe)
	for p := dir; ; p = filepath.Dir(p) {
		if err := appSetupCommonDirectoryACL(p, p == dir); err != nil {
			return err
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	got, err := legacyProxiFileHash(h, info, maxFilterMemberBytes)
	if err != nil || digest != got {
		return errors.New("контрольная сумма файла службы изменилась")
	}
	return nil
}

// Check the engine belongs to the exact SCM service. A console instance,
// extra ProxiFyre, or a changing service state must not be killed by name.
func legacyProxiProcessOwnership(f fullFilterServiceProof, exe string) error {
	manager, err := fullFilterOpenSCM(1)
	if err != nil {
		return errors.New("не подтверждены процессы ProxiFyre")
	}
	defer fullFilterCloseSCMHandle(manager)
	h, err := fullFilterOpenService(manager, fullFilterSCMQuery)
	if err != nil {
		return errors.New("не подтверждена служба ProxiFyre")
	}
	defer fullFilterCloseSCMHandle(h)
	current, err := fullFilterSCMFacts(h)
	if err != nil || current != f {
		return errors.New("служба ProxiFyre изменилась во время проверки")
	}
	var data [9]uint32 // SERVICE_STATUS_PROCESS
	var size uint32
	ok, _, _ := scm.NewProc("QueryServiceStatusEx").Call(h, 0, uintptr(unsafe.Pointer(&data[0])),
		unsafe.Sizeof(data), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || data[1] != f.State || (f.State != 1 && f.State != 4) || f.State == 4 && data[7] == 0 {
		return errors.New("служба ProxiFyre не остановлена и не запущена устойчиво; повторите позже")
	}
	if f.State == 1 {
		data[7] = 0 // The PID field is not valid for SERVICE_STOPPED.
	}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return errors.New("не подтверждены процессы ProxiFyre")
	}
	defer syscall.CloseHandle(snap)
	e := syscall.ProcessEntry32{Size: uint32(unsafe.Sizeof(syscall.ProcessEntry32{}))}
	var engines []uint32
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		switch strings.ToLower(syscall.UTF16ToString(e.ExeFile[:])) {
		case "proxifyre.exe":
			engines = append(engines, e.ProcessID)
		case "proxifyreui.exe", "proxifyre-2.10.1-win-x64-setup.exe", "proxifyre-2.11.0-win-x64-setup.exe":
			return errors.New("сначала закройте окно ProxiFyre или его установщик")
		}
	}
	if !errors.Is(err, syscall.Errno(18)) || !legacyProxiProcessesMatch(data[7], engines) {
		return errors.New("обнаружена другая работающая копия ProxiFyre; закройте её и повторите")
	}
	if pid := data[7]; pid != 0 {
		process, err := syscall.OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid)
		if err != nil {
			return errors.New("не удалось подтвердить путь запущенной службы ProxiFyre")
		}
		defer syscall.CloseHandle(process)
		var path [32768]uint16
		n := uint32(len(path))
		ok, _, _ := kernel.NewProc("QueryFullProcessImageNameW").Call(uintptr(process), 0,
			uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&n)))
		if ok == 0 || n >= uint32(len(path)) || !strings.EqualFold(syscall.UTF16ToString(path[:n]), exe) {
			return errors.New("путь работающего процесса не совпадает с проверенным файлом ProxiFyre")
		}
	}
	return nil
}

func legacyProxiPackage(key string) (legacyProxiPackageFile, bool) {
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		for _, mode := range []legacyProxiMode{legacyProxiBundleMode, legacyProxiMSIMode} {
			f := legacyProxiPackageFile{p: p, mode: mode}
			if key == f.key() {
				return f, true
			}
		}
	}
	return legacyProxiPackageFile{}, false
}

// Cache paths are OS-derived, not whatever an ARP entry requests. A read
// cache or network blob is treated only as data before checking pinned bytes.
func legacyProxiPayload(ctx context.Context, p legacyProxiPackageFile) ([]byte, error) {
	name, url, digest, size := p.spec()
	programData, e := legacyProgramData()
	if e == nil && p.mode == legacyProxiBundleMode {
		root := filepath.Join(programData, "Package Cache")
		dir := filepath.Join(root, p.p.bundle)
		if nonReparse(root, true) && nonReparse(dir, true) {
			file := filepath.Join(dir, name)
			if data, e := appUpdateReadLocal(file, size); e == nil && int64(len(data)) == size &&
				filterFingerprintBytes(data) == digest {
				return data, nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	data, err := readComponentResponse(ctx, githubComponentClient(true), url, size, false)
	if err != nil || int64(len(data)) != size || filterFingerprintBytes(data) != digest {
		return nil, errors.New("Официальный пакет ProxiFyre не удалось подготовить или проверить")
	}
	return data, nil
}

func legacyVendorStage() (string, error) {
	root, err := appSpecialNDISTrustedStage()
	if err != nil {
		return "", err
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	stage := filepath.Join(root, "vendor-"+hex.EncodeToString(token[:]))
	if err := appUpdateProtectedDir(stage, true); err != nil {
		return "", err
	}
	return stage, nil
}

func legacyProxiPrepare(ctx context.Context, key string) (func(context.Context, string) (bool, []string, error), func(), error) {
	p, ok := legacyProxiPackage(key)
	if !ok {
		return nil, nil, errors.New("Неизвестный пакет ProxiFyre")
	}
	if err := legacyVendorCheckIdle(); err != nil {
		return nil, nil, err
	}
	current, err := legacyProxiObserve()
	if err != nil || !current.eligible || current.key != key {
		return nil, nil, errors.New("Не подтверждён ProxiFyre для безопасной подготовки")
	}
	proof, ok := current.proof.(legacyProxiProof)
	if !ok || proof.file != p {
		return nil, nil, errors.New("Не подтверждён источник ProxiFyre")
	}
	data, err := legacyProxiPayload(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	dir, err := legacyVendorStage()
	if err != nil {
		return nil, nil, err
	}
	name, _, _, _ := p.spec()
	path := filepath.Join(dir, name)
	logDir := filepath.Join(dir, legacyVendorPrivateLogs)
	var discardLog bool
	cleanup := func() {
		if appUpdateProtectedDir(dir, false) != nil {
			return
		}
		if appUpdatePathCheck(path, false) == nil {
			_ = os.Remove(path)
		}
		if filterUpdatePrivateDir(logDir, false) == nil {
			if discardLog {
				log := filepath.Join(logDir, legacyVendorLogName)
				if appFullUninstallCorePrivate(log, false) {
					_ = os.Remove(log) // Only the explicitly selected vendor log.
				}
			}
			_ = os.Remove(logDir) // Remove only an empty private directory; preserve diagnostic logs.
		}
		_ = os.Remove(dir) // Never recursively delete diagnostic data or third-party files.
	}
	// The package stage permits BUILTIN Users to read the verified package.
	// Burn opens logs with inherited permissions; create a protected
	// SYSTEM/Administrators-only child from the start, not after writing.
	if err := filterUpdatePrivateDir(logDir, true); err != nil {
		return nil, cleanup, errors.New("Не удалось создать приватный каталог журнала ProxiFyre")
	}
	if err := atomicWrite(path, data); err != nil {
		return nil, cleanup, err
	}
	if err := appSetupProtectExecutable(path); err != nil {
		return nil, cleanup, err
	}
	if err := legacyProxiVerifyStaged(p, dir); err != nil {
		return nil, cleanup, err
	}
	return func(ctx context.Context, actual string) (bool, []string, error) {
		if actual != key {
			return false, nil, errors.New("Подготовленный пакет ProxiFyre не соответствует проверенной установке")
		}
		reboot, notes, err := legacyProxiRemoveStaged(ctx, proof, dir)
		discardLog = err == nil && !reboot
		return reboot, notes, err
	}, cleanup, nil
}

func legacyProxiVerifyStaged(p legacyProxiPackageFile, dir string) error {
	closeFile, err := legacyProxiOpenStaged(p, dir)
	if closeFile != nil {
		closeFile()
	}
	return err
}

func legacyProxiOpenStaged(p legacyProxiPackageFile, dir string) (func(), error) {
	if filterUpdatePrivateDir(filepath.Dir(dir), false) != nil || appUpdateProtectedDir(dir, false) != nil {
		return nil, errors.New("Не подтверждён защищённый каталог пакета ProxiFyre")
	}
	name, _, digest, size := p.spec()
	path := filepath.Join(dir, name)
	if err := appSetupCheckExecutable(path); err != nil {
		return nil, err
	}
	// The separate stage is held read-only. Windows Installer must remain
	// free to stop/remove the service and delete its own installed/cache files.
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
	if err != nil {
		return nil, err
	}
	if uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow) != uint64(size) {
		closeFile()
		return nil, errors.New("Размер защищённого пакета ProxiFyre изменился")
	}
	got, err := legacyProxiFileHash(h, info, uint64(size))
	if err != nil || got != digest {
		closeFile()
		return nil, errors.New("Содержимое защищённого пакета ProxiFyre изменилось")
	}
	return closeFile, nil
}

// Execution is deliberately local-only. There is no invocation of the
// downloader after the app has changed its own components or connection.
func legacyProxiRemoveStaged(ctx context.Context, proof legacyProxiProof, dir string) (bool, []string, error) {
	if err := legacyVendorCheckIdle(); err != nil {
		return false, nil, err
	}
	_, before, err := legacyProxiInventory()
	if err != nil {
		return false, nil, err
	}
	p := proof.file
	s, err := legacyProxiObserve()
	now, ok := s.proof.(legacyProxiProof)
	if err != nil || !s.eligible || !ok || now != proof {
		return false, nil, errors.New("Пакет ProxiFyre изменился перед запуском официального удаления")
	}
	closeFile, err := legacyProxiOpenStaged(p, dir)
	if err != nil {
		return false, nil, err
	}
	defer closeFile()
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	name, _, _, _ := p.spec()
	path := filepath.Join(dir, name)
	logDir := filepath.Join(dir, legacyVendorPrivateLogs)
	if err := filterUpdatePrivateDir(logDir, false); err != nil {
		return false, nil, errors.New("Не подтверждён приватный каталог журнала ProxiFyre")
	}
	logPath := filepath.Join(logDir, legacyVendorLogName)
	if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
		return false, nil, errors.New("Путь приватного журнала ProxiFyre уже занят или не подтверждён")
	}
	// Do not terminate an elevated MSI/Burn transaction on cancellation.
	// Burn tears down its own registration; a standalone MSI has no
	// bundle. Never execute commands or a cached MSI path from the registry.
	var code uint32
	if p.mode == legacyProxiMSIMode {
		rc, e := appSpecialNDISRun("msiexec.exe", "/x", path, "/qn", "/norestart", "/L*v", logPath,
			"REBOOT=ReallySuppress", "MSIRESTARTMANAGERCONTROL=Disable")
		if e != nil {
			return false, nil, errors.New("Не удалось запустить Windows Installer для удаления ProxiFyre")
		}
		code = uint32(rc)
	} else {
		job := hidden(context.Background(), path, "/uninstall", "/quiet", "/norestart", "/log", logPath)
		job.Dir = dir
		runErr := job.Run()
		var e *exec.ExitError
		if errors.As(runErr, &e) {
			code = uint32(e.ExitCode())
		} else if runErr != nil {
			return false, nil, errors.New("Не удалось запустить официальный деинсталлятор ProxiFyre")
		}
	}
	if code == 1641 || code == 0x80070669 {
		return true, []string{"Поставщик ProxiFyre сообщил о начале перезагрузки. Удаление NDISRD не продолжено."}, errors.New("ProxiFyre: возврат 1641")
	}
	result := externalFilterExit(code)
	if errors.Is(result, errExternalFilterReboot) {
		return true, nil, nil
	}
	if result != nil {
		return false, nil, fmt.Errorf("Штатное удаление ProxiFyre вернуло код 0x%08X", code)
	}
	_, after, err := legacyProxiInventory()
	if err != nil || before.facts.Net != after.facts.Net || before.facts.UCRT != after.facts.UCRT ||
		strings.Join(before.facts.VC, "|") != strings.Join(after.facts.VC, "|") ||
		before.facts.DriverImage != after.facts.DriverImage || before.facts.DriverVersion != after.facts.DriverVersion {
		return false, nil, errors.New("После удаления ProxiFyre не подтверждена сохранность драйвера или общих библиотек; дальнейшая очистка остановлена")
	}
	if _, err := os.Lstat(proof.resultExe); !os.IsNotExist(err) {
		return false, nil, errors.New("После штатного удаления файл ProxiFyre.exe остался или его отсутствие не подтверждено")
	}
	var notes []string
	if entries, err := os.ReadDir(filepath.Dir(proof.resultExe)); err == nil && len(entries) != 0 {
		notes = append(notes, "Файлы ProxiFyre, оставленные официальным деинсталлятором (например настройки), вручную не удалялись.")
	}
	return false, notes, nil
}

func legacyProgramData() (string, error) {
	guid := syscall.GUID{Data1: 0x62ab5d82, Data2: 0xfdc1, Data3: 0x4dc3, Data4: [8]byte{0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97}}
	read := func(flags uintptr) (string, error) {
		var path *uint16
		rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&guid)), flags, 0, uintptr(unsafe.Pointer(&path)))
		if rc != 0 || path == nil {
			return "", errors.New("Не подтверждён системный путь ProgramData")
		}
		defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(path)))
		out := make([]uint16, 0, 260)
		for i := 0; i < 32768; i++ {
			v := *(*uint16)(unsafe.Add(unsafe.Pointer(path), i*2))
			if v == 0 {
				return syscall.UTF16ToString(out), nil
			}
			out = append(out, v)
		}
		return "", errors.New("Не подтверждён системный путь ProgramData")
	}
	path, err := read(0)
	if err != nil {
		return "", err
	}
	ordinary, err := read(0x400 | 0x200) // KF_FLAG_DEFAULT_PATH | KF_FLAG_NOT_PARENT_RELATIVE
	vol := filepath.VolumeName(path)
	if err != nil || !strings.EqualFold(path, ordinary) || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path || len(vol) != 2 || vol[1] != ':' {
		return "", errors.New("Перенаправленный каталог пакетов не используется")
	}
	for q := path; ; q = filepath.Dir(q) {
		if err := appUpdatePathCheck(q, true); err != nil {
			return "", err
		}
		if filepath.Dir(q) == q {
			break
		}
	}
	return path, nil
}

func appLegacyVendorWindowsOps() appLegacyVendorOperations {
	return appLegacyVendorOperations{
		guard: legacyVendorCheckIdle, proxi: legacyProxiObserve,
		sameProxi: func(a, b appLegacyVendorObservation) bool {
			x, ok := a.proof.(legacyProxiProof)
			y, ok2 := b.proof.(legacyProxiProof)
			return ok && ok2 && x == y
		},
		driver: func() (appLegacyVendorObservation, error) {
			p, err := appSpecialNDISPlan()
			if err != nil {
				return appLegacyVendorObservation{}, err
			}
			var k string
			if appSpecialNDISSameCandidate(p, p) {
				k = "windows-packet-filter-3.6.2.1-x64"
			}
			return appLegacyVendorObservation{key: k, absent: p.Absent, eligible: len(p.Remove) > 0 && k != "", proof: p, reason: strings.Join(p.Retain, " ")}, nil
		},
		sameDriver: func(a, b appLegacyVendorObservation) bool {
			x, ok := a.proof.(appSpecialNDISPlanState)
			y, ok2 := b.proof.(appSpecialNDISPlanState)
			return ok && ok2 && appSpecialNDISSameCandidate(x, y)
		},
	}
}

// These entry points are called only by the explicitly destructive legacy
// cleanup entry point. The ordinary uninstall flows never call either one.
func appLegacyCleanupVendorPlan() (appLegacyCleanupVendorPlanState, error) {
	return appLegacyVendorPlanWith(appLegacyVendorWindowsOps())
}

// A caller that omits the preflight cannot silently fall back to a
// download during cleanup. The signed special command uses Prepare below.
func appLegacyCleanupVendorExecute(_ appLegacyCleanupVendorPlanState) (appLegacyCleanupVendorOutcome, error) {
	return appLegacyCleanupVendorOutcome{}, errors.New("Сначала подготовьте пакеты поставщиков до очистки")
}

func appLegacyCleanupVendorPrepare(plan appLegacyCleanupVendorPlanState) (func() (appLegacyCleanupVendorOutcome, error), func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return appLegacyVendorPrepareWith(ctx, plan, appLegacyVendorWindowsOps(), appLegacyVendorPrepareOperations{
		proxi: legacyProxiPrepare,
		driver: func(ctx context.Context, old appLegacyVendorObservation) (func(context.Context, appLegacyVendorObservation) (bool, bool, []string, error), func(), error) {
			p, ok := old.proof.(appSpecialNDISPlanState)
			if !ok || !appSpecialNDISSameCandidate(p, p) {
				return nil, nil, errors.New("Не подтверждён пакет Windows Packet Filter")
			}
			apply, cleanup, err := appSpecialNDISPrepare(ctx, p)
			if err != nil || apply == nil {
				return nil, cleanup, err
			}
			return func(ctx context.Context, now appLegacyVendorObservation) (bool, bool, []string, error) {
				fresh, ok := now.proof.(appSpecialNDISPlanState)
				if !ok || !appSpecialNDISSameCandidate(p, fresh) {
					return false, false, nil, errors.New("Подготовленный Windows Packet Filter изменился")
				}
				r, err := apply(ctx)
				return r.Removed, r.RestartRequired, r.Remnants, err
			}, cleanup, nil
		},
	})
}

// Register only the separately authorized cleanup path; normal Setup,
// application startup and ordinary component updating never consume this hook.
func init() {
	appLegacyCleanupVendorPlanHook = func() (appLegacyCleanupVendorStep, error) {
		p, err := appLegacyCleanupVendorPlan()
		if err != nil {
			return appLegacyCleanupVendorStep{}, err
		}
		return appLegacyCleanupVendorStep{
			Remove: p.Remove, Retain: p.Retain,
			Prepare: func() (func() ([]string, []string, bool, error), func(), error) {
				run, cleanup, err := appLegacyCleanupVendorPrepare(p)
				if err != nil {
					return nil, cleanup, err
				}
				return func() ([]string, []string, bool, error) {
					result, err := run()
					if result.Partial {
						err = errors.Join(errLegacyCleanupComponentsRemaining, err)
					}
					return result.Removed, result.Retained, result.Reboot, err
				}, cleanup, nil
			},
		}, nil
	}
}
