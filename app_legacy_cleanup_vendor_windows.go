//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const legacyVendorDirectory = "XProxyLegacyVendorCleanup"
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
	base, err := appUpdateBasePath()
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

func legacyProxiObserve() (appLegacyVendorObservation, error) {
	u, s, err := legacyProxiInventory()
	if err != nil {
		return appLegacyVendorObservation{}, err
	}
	f, err := fullFilterInspectSCM()
	if err != nil {
		return appLegacyVendorObservation{}, err
	}
	if s.hasService != (f != nil) {
		return appLegacyVendorObservation{}, errors.New("Состояние службы ProxiFyre изменилось")
	}
	busy := s.facts.ProxiFyreGUI || s.facts.EngineProcess || s.facts.Installer
	_, e := os.Lstat(filepath.Join(u.dir, "ProxiFyre.exe"))
	engineAbsent := os.IsNotExist(e)
	if e != nil && !engineAbsent {
		return appLegacyVendorObservation{}, e
	}
	productOld, productNew := u.msiProductState(externalFilterFrom.product), u.msiProductState(externalFilterTo.product)
	if !busy && len(s.facts.Entries) == 0 && engineAbsent && productOld == -1 && productNew == -1 &&
		(f == nil || fullFilterServiceLayout(u.root, *f)) {
		return appLegacyVendorObservation{absent: true}, nil
	}
	deny := appLegacyVendorObservation{reason: appLegacyProxiLabel + ": это не точная x64-установка из поддерживаемого комплекта 2.10.1/2.11.0, либо служба изменена, занята или имеет зависимости; оставлено."}
	if f == nil || f.Start != 3 || f.Kind != 0x10 ||
		f.Display != "ProxiFyre Service" || f.Description != "Routes selected Windows applications through configured SOCKS5 proxies." ||
		!strings.EqualFold(f.Account, "LocalSystem") || !strings.EqualFold(f.Dependency, driverName) ||
		!strings.EqualFold(f.Image, `"`+filepath.Join(u.dir, "ProxiFyre.exe")+`"`) ||
		s.facts.Delayed != 0 || len(s.facts.Dependencies) != 1 {
		return deny, nil
	}
	exe := filepath.Join(u.dir, "ProxiFyre.exe")
	if appSetupCommonDirectoryACL(u.dir, true) != nil || appSetupCheckExecutable(exe) != nil {
		return deny, nil
	}
	p, err := u.registeredInstallation(s)
	if err != nil || !(p == externalFilterFrom || p == externalFilterTo) || !legacyProxiMSIMachineOnly(u.sys, p) {
		return deny, nil // No cache, uninstall string, or version supplied by ARP is executed.
	}
	if busy || f.State != 1 || f.Dependents {
		deny.key = p.bundle // Evidenced package, but still not eligible for removal.
		return deny, nil
	}
	return appLegacyVendorObservation{eligible: true, key: p.bundle}, nil
}

// ARP and MsiQueryProductState alone can misidentify another MSI
// context. Require exactly one per-machine product and no per-user copy.
func legacyProxiMSIMachineOnly(sys string, p externalFilterPackage) bool {
	// Exact WiX PackageCodes extracted read-only from the official x64 MSIs:
	// 2.10.1 SHA-256 63cb455ee755f291deda3ad4b2fbf3c7062e7dbc5c416b77dc3311a4bdfead4e
	// 2.11.0 SHA-256 1253e065d3521f9d2e8d6b5dd886b1445adaa50767c4d869ac53722c92b8228c
	var msiPackage string
	switch p {
	case externalFilterFrom:
		msiPackage = "{306E56EA-CD06-42AE-8576-F002AF3CF65B}"
	case externalFilterTo:
		msiPackage = "{7B69DE19-5F4A-484A-A66E-080F0D169ED3}"
	default:
		return false
	}
	dll := filepath.Join(sys, "msi.dll")
	if appUpdatePathCheck(dll, false) != nil {
		return false
	}
	msi := syscall.NewLazyDLL(dll)
	enum := msi.NewProc("MsiEnumProductsExW")
	query := msi.NewProc("MsiGetProductInfoExW")
	if enum.Find() != nil || query.Find() != nil {
		return false
	}
	enumerate := func(ctx uintptr, sid *uint16, index uintptr) (uintptr, string, uint32) {
		var got [39]uint16
		var context uint32
		var retSid [192]uint16
		capacity := uint32(len(retSid))
		rc, _, _ := enum.Call(uintptr(unsafe.Pointer(utf(p.product))), uintptr(unsafe.Pointer(sid)), ctx, index,
			uintptr(unsafe.Pointer(&got[0])), uintptr(unsafe.Pointer(&context)), uintptr(unsafe.Pointer(&retSid[0])), uintptr(unsafe.Pointer(&capacity)))
		return rc, syscall.UTF16ToString(got[:]), context
	}
	rc, code, c := enumerate(4, nil, 0)
	if rc != 0 || !strings.EqualFold(code, p.product) || c != 4 {
		return false
	}
	rc, _, _ = enumerate(4, nil, 1)
	if rc != 259 {
		return false
	}
	rc, _, _ = enumerate(3, utf("S-1-1-0"), 0) // all managed/unmanaged per-user MSI contexts
	if rc != 259 {
		return false
	}
	for _, property := range []struct{ key, exact string }{
		{"State", "5"}, {"InstalledProductName", "ProxiFyre"}, {"Publisher", "NT KERNEL"}, {"VersionString", p.version}, {"PackageCode", msiPackage},
	} {
		var got [1024]uint16
		n := uint32(len(got))
		rc, _, _ := query.Call(uintptr(unsafe.Pointer(utf(p.product))), 0, 4, uintptr(unsafe.Pointer(utf(property.key))),
			uintptr(unsafe.Pointer(&got[0])), uintptr(unsafe.Pointer(&n)))
		if rc != 0 || n >= uint32(len(got)) {
			return false
		}
		value := syscall.UTF16ToString(got[:])
		if value != property.exact && (property.key != "VersionString" || !externalFilterVersionMatches(value, property.exact)) {
			return false
		}
	}
	return true
}

func legacyProxiPackage(key string) (externalFilterPackage, bool) {
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		if key == p.bundle {
			return p, true
		}
	}
	return externalFilterPackage{}, false
}

// Cache paths are OS-derived, not whatever an ARP entry requests. A read
// cache or network blob is treated only as data before checking pinned bytes.
func legacyProxiPayload(ctx context.Context, p externalFilterPackage) ([]byte, error) {
	programData, e := legacyProgramData()
	if e == nil {
		root := filepath.Join(programData, "Package Cache")
		dir := filepath.Join(root, p.bundle)
		if nonReparse(root, true) && nonReparse(dir, true) {
			file := filepath.Join(dir, p.filename())
			if data, e := appUpdateReadLocal(file, p.size); e == nil && int64(len(data)) == p.size &&
				filterFingerprintBytes(data) == p.digest {
				return data, nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	data, err := readComponentResponse(ctx, githubComponentClient(true), p.url(), p.size, false)
	if err != nil || int64(len(data)) != p.size || filterFingerprintBytes(data) != p.digest {
		return nil, errors.New("Официальный пакет ProxiFyre не удалось подготовить или проверить")
	}
	return data, nil
}

func legacyVendorStage() (string, error) {
	base, err := appUpdateBasePath()
	if err != nil {
		return "", err
	}
	root := filepath.Join(filepath.Dir(base), legacyVendorDirectory)
	if err := appUpdateProtectedDir(root, true); err != nil {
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
	data, err := legacyProxiPayload(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	dir, err := legacyVendorStage()
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dir, p.filename())
	logDir := filepath.Join(dir, legacyVendorPrivateLogs)
	cleanup := func() {
		if appUpdateProtectedDir(dir, false) != nil {
			return
		}
		if appUpdatePathCheck(path, false) == nil {
			_ = os.Remove(path)
		}
		if filterUpdatePrivateDir(logDir, false) == nil {
			_ = os.Remove(logDir) // Remove only an empty private directory; preserve diagnostic logs.
		}
		_ = os.Remove(dir) // Never recursively delete diagnostic data or third-party files.
	}
	// The package stage permits BUILTIN Users to read its signed EXE.
	// Burn opens logs with inherited permissions; create a protected
	// SYSTEM/Administrators-only child from the start, not after writing.
	if err := filterUpdatePrivateDir(logDir, true); err != nil {
		return nil, cleanup, errors.New("╨Э╨╡ ╤Г╨┤╨░╨╗╨╛╤Б╤М ╤Б╨╛╨╖╨┤╨░╤В╤М ╨┐╤А╨╕╨▓╨░╤В╨╜╤Л╨╣ ╨║╨░╤В╨░╨╗╨╛╨│ ╨╢╤Г╤А╨╜╨░╨╗╨░ ProxiFyre")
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
		return legacyProxiRemoveStaged(ctx, p, dir)
	}, cleanup, nil
}

func legacyProxiVerifyStaged(p externalFilterPackage, dir string) error {
	if appUpdateProtectedDir(filepath.Dir(dir), false) != nil || appUpdateProtectedDir(dir, false) != nil {
		return errors.New("Не подтверждён защищённый каталог пакета ProxiFyre")
	}
	path := filepath.Join(dir, p.filename())
	if err := appSetupCheckExecutable(path); err != nil {
		return err
	}
	b, err := appUpdateReadLocal(path, p.size)
	if err != nil || int64(len(b)) != p.size || filterFingerprintBytes(b) != p.digest {
		return errors.New("Содержимое защищённого установщика ProxiFyre изменилось")
	}
	return nil
}

// Execution is deliberately local-only. There is no invocation of the
// downloader after the app has changed its own components or connection.
func legacyProxiRemoveStaged(ctx context.Context, p externalFilterPackage, dir string) (bool, []string, error) {
	if err := legacyVendorCheckIdle(); err != nil {
		return false, nil, err
	}
	_, before, err := legacyProxiInventory()
	if err != nil {
		return false, nil, err
	}
	s, err := legacyProxiObserve()
	if err != nil || !s.eligible || s.key != p.bundle {
		return false, nil, errors.New("Пакет ProxiFyre изменился перед запуском официального удаления")
	}
	if err := legacyProxiVerifyStaged(p, dir); err != nil {
		return false, nil, err
	}
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	path := filepath.Join(dir, p.filename())
	logDir := filepath.Join(dir, legacyVendorPrivateLogs)
	if err := filterUpdatePrivateDir(logDir, false); err != nil {
		return false, nil, errors.New("╨Э╨╡ ╨┐╨╛╨┤╤В╨▓╨╡╤А╨╢╨┤╤С╨╜ ╨┐╤А╨╕╨▓╨░╤В╨╜╤Л╨╣ ╨║╨░╤В╨░╨╗╨╛╨│ ╨╢╤Г╤А╨╜╨░╨╗╨░ ProxiFyre")
	}
	logPath := filepath.Join(logDir, legacyVendorLogName)
	if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
		return false, nil, errors.New("╨Я╤Г╤В╤М ╨┐╤А╨╕╨▓╨░╤В╨╜╨╛╨│╨╛ ╨╢╤Г╤А╨╜╨░╨╗╨░ ProxiFyre ╤Г╨╢╨╡ ╨╖╨░╨╜╤П╤В ╨╕╨╗╨╕ ╨╜╨╡ ╨┐╨╛╨┤╤В╨▓╨╡╤А╨╢╨┤╤С╨╜")
	}
	// Do not terminate an elevated MSI/Burn transaction on cancellation.
	job := hidden(context.Background(), path, "/uninstall", "/quiet", "/norestart", "/log", logPath)
	job.Dir = dir
	err = job.Run()
	var e *exec.ExitError
	if errors.As(err, &e) {
		if uint32(e.ExitCode()) == 1641 {
			return true, []string{"Поставщик ProxiFyre сообщил о начале перезагрузки (1641). Удаление NDISRD не продолжено."}, errors.New("ProxiFyre: возврат 1641")
		}
		result := externalFilterExit(uint32(e.ExitCode()))
		if errors.Is(result, errExternalFilterReboot) {
			return true, nil, nil
		}
		if result != nil {
			return false, nil, result
		}
	}
	if err != nil {
		return false, nil, errors.New("Штатное удаление ProxiFyre не подтвердило завершение")
	}
	_, after, err := legacyProxiInventory()
	if err != nil || before.facts.Net != after.facts.Net || before.facts.UCRT != after.facts.UCRT ||
		strings.Join(before.facts.VC, "|") != strings.Join(after.facts.VC, "|") ||
		before.facts.DriverImage != after.facts.DriverImage || before.facts.DriverVersion != after.facts.DriverVersion {
		return false, nil, errors.New("После удаления ProxiFyre не подтверждена сохранность драйвера или общих библиотек; дальнейшая очистка остановлена")
	}
	var notes []string
	if _, err := os.Lstat(filepath.Join(filepath.Dir(dir), "..", "ProxiFyre")); err == nil {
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
