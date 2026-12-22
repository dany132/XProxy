//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const appSpecialNDISName = "Windows Packet Filter (NDISRD 3.6.2.1)"
const appSpecialNDISID = "nt_ndisrd"
const appSpecialNDISAsset = "Windows.Packet.Filter.3.6.2.1.x64.msi"
const appSpecialNDISURL = "https://github.com/wiresock/ndisapi/releases/download/v3.6.2/" + appSpecialNDISAsset
const appSpecialNDISSHA = "9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c"
const appSpecialNDISSize int64 = 819200

type appSpecialNDISDriver struct {
	image, fingerprint string
	kind, start, state uint32
	dependents         bool
}
type appSpecialNDISBinding struct{ instance, class syscall.GUID }
type appSpecialNDISObservation struct {
	product                       *appSpecialNDISReceipt
	alternate                     bool
	driver                        *appSpecialNDISDriver
	driverFile                    bool
	binding                       *appSpecialNDISBinding
	activeClient, recoveryPending bool
}

type appSpecialNDISMode uint8

const (
	appSpecialNDISMsi appSpecialNDISMode = iota + 1
	appSpecialNDISOrphan
)

type appSpecialNDISProof struct {
	mode    appSpecialNDISMode
	product *appSpecialNDISReceipt
	driver  appSpecialNDISDriver
	binding appSpecialNDISBinding
}

type appSpecialNDISPlanState struct {
	Remove, Retain []string
	Absent         bool
	proof          *appSpecialNDISProof
}

type appSpecialNDISResult struct {
	Removed, PackageRemoved, RestartRequired bool
	Remnants                                 []string
}

type appSpecialNDISBackend struct {
	scan         func(context.Context) (appSpecialNDISObservation, error)
	stageMSI     func(context.Context) (string, func(), error)
	removeMSI    func(string) (int, error)
	removeOrphan func() (int, error)
}

// These identities come from the pinned official x64 package's Win10 INF.
// Only an exact, uniquely observed stock NetService instance is eligible.
var appSpecialNDISInstance = syscall.GUID{Data1: 0xcd75c963, Data2: 0xe19f, Data3: 0x4139, Data4: [8]byte{0xbc, 0x3b, 0x14, 0x01, 0x9e, 0xf7, 0x2f, 0x19}}
var appSpecialNDISClass = syscall.GUID{Data1: 0x4d36e974, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

var appSpecialNDISDriverPins = map[string]uint64{
	"e7b4cbf2bb75dd9eb6205cc4d9d3f91f56f37828d9e7e7bcf3d6171e3b141253": 60328,
	"16f563dbc5072fbd1f45b3186d1e5cebc35894cb70bf60302ba07ef45de97c0f": 60328,
	"8623a9c34531cf73de4286ad518b84af03a331c78959769a1ca38723e3258984": 71024,
}

func appSpecialNDISPlanFrom(ob appSpecialNDISObservation, probeErr error) (r appSpecialNDISPlanState) {
	retain := func(s string) appSpecialNDISPlanState {
		r.Retain = []string{appSpecialNDISName + ": " + s}
		return r
	}
	if probeErr != nil {
		return retain("Windows не подтвердила состояние или источник; компонент оставлен. " + probeErr.Error())
	}
	if ob.alternate {
		return retain("есть другая зарегистрированная установка Windows Packet Filter или пакет не является штатным.")
	}
	if ob.product == nil && ob.driver == nil && ob.binding == nil && !ob.driverFile {
		r.Absent = true
		return r
	}
	if ob.driver == nil || !ob.driverFile || ob.driver.kind != 1 || ob.driver.start != 1 ||
		ob.driver.image == "" || appSpecialNDISDriverPins[ob.driver.fingerprint] == 0 {
		return retain("не подтверждены штатные байты, служба и путь системного драйвера NDISRD.")
	}
	if ob.binding == nil || ob.binding.instance != appSpecialNDISInstance || ob.binding.class != appSpecialNDISClass {
		return retain("не подтверждён точный экземпляр nt_ndisrd в Windows; неизвестные сетевые объекты не изменены.")
	}
	mode := appSpecialNDISOrphan
	if ob.product != nil {
		if !ob.product.identity.valid() || ob.product.localPackage == "" || !filterComponentHash.MatchString(ob.product.localSHA) {
			return retain("не подтверждена точная регистрация системного MSI Windows Packet Filter.")
		}
		mode = appSpecialNDISMsi
	}
	r.proof = &appSpecialNDISProof{mode: mode, product: ob.product, driver: *ob.driver, binding: *ob.binding}
	if ob.recoveryPending {
		return retain("сначала требуется восстановить прежнее подключение XProxy.")
	}
	if ob.activeClient {
		return retain("обнаружен запущенный ProxiFyre или WireSock; сетевой компонент не останавливался.")
	}
	if ob.driver.dependents {
		return retain("остались зарегистрированные зависимые службы; драйвер не изменён.")
	}
	if ob.driver.state != 1 && ob.driver.state != 4 {
		return retain("драйвер в переходном или неподдерживаемом состоянии; повторите проверку позже.")
	}
	if mode == appSpecialNDISMsi {
		r.Remove = []string{appSpecialNDISName + ": штатное удаление подтверждённого MSI."}
	} else {
		r.Remove = []string{appSpecialNDISName + ": штатное удаление только проверенного осиротевшего nt_ndisrd средствами Windows; MSI не зарегистрирован."}
	}
	return r
}

func appSpecialNDISPlan() (appSpecialNDISPlanState, error) {
	return appSpecialNDISProbe(context.Background(), appSpecialNDISWindowsBackend())
}

func appSpecialNDISProbe(ctx context.Context, b appSpecialNDISBackend) (appSpecialNDISPlanState, error) {
	ob, err := b.scan(ctx)
	if ctx.Err() != nil {
		return appSpecialNDISPlanState{}, ctx.Err()
	}
	return appSpecialNDISPlanFrom(ob, err), nil
}

func appSpecialNDISSameCandidate(before, after appSpecialNDISPlanState) bool {
	if before.proof == nil || after.proof == nil {
		return false
	}
	a, b := *before.proof, *after.proof
	// Normal teardown of the approved ProxiFyre does not alter identity.
	a.driver.state, b.driver.state = 0, 0
	a.driver.dependents, b.driver.dependents = false, false
	return reflect.DeepEqual(a, b)
}

// Prefetch before any network change. ProxiFyre may temporarily block the
// approved driver, but its exact stock identity must already be known. A
// staged package never grants permission to bypass the final live checks.
func appSpecialNDISPrepare(ctx context.Context, p appSpecialNDISPlanState) (func(context.Context) (appSpecialNDISResult, error), func(), error) {
	if p.proof != nil {
		if _, err := appSpecialNDISTrustedStage(); err != nil {
			return nil, nil, err
		}
	}
	return appSpecialNDISPrepareWith(ctx, p, appSpecialNDISWindowsBackend())
}

func appSpecialNDISPrepareWith(ctx context.Context, p appSpecialNDISPlanState, b appSpecialNDISBackend) (func(context.Context) (appSpecialNDISResult, error), func(), error) {
	noop := func() {}
	if p.proof == nil {
		return func(context.Context) (appSpecialNDISResult, error) {
			return appSpecialNDISResult{Remnants: p.Retain}, nil
		}, noop, nil
	}
	fresh, err := appSpecialNDISProbe(ctx, b)
	if err != nil {
		return nil, nil, err
	}
	if !appSpecialNDISSameCandidate(p, fresh) {
		return nil, nil, errors.New("До подготовки изменилась подтверждённая конфигурация Windows Packet Filter")
	}
	cleanup := noop
	switch p.proof.mode {
	case appSpecialNDISMsi:
		path, closeFile, err := b.stageMSI(ctx)
		if err != nil {
			return nil, nil, err
		}
		cleanup = closeFile
		b.stageMSI = func(context.Context) (string, func(), error) { return path, noop, nil }
	case appSpecialNDISOrphan:
		// NetCfg is built into Windows. No vendor package is fetched.
	default:
		return nil, nil, errors.New("Не подтверждён способ удаления Windows Packet Filter")
	}
	var mu sync.Mutex
	closed, used := false, false
	apply := func(ctx context.Context) (appSpecialNDISResult, error) {
		mu.Lock()
		defer mu.Unlock()
		if closed || used {
			return appSpecialNDISResult{}, errors.New("Подготовка Windows Packet Filter уже закрыта или использована")
		}
		used = true
		now, err := appSpecialNDISProbe(ctx, b)
		if err != nil {
			return appSpecialNDISResult{}, err
		}
		if !appSpecialNDISSameCandidate(p, now) {
			return appSpecialNDISResult{Remnants: now.Retain}, errors.New("Перед удалением изменилась подтверждённая конфигурация Windows Packet Filter")
		}
		return appSpecialNDISExecuteWith(ctx, now, b)
	}
	return apply, func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			closed = true
			cleanup()
		}
	}, nil
}

func appSpecialNDISExecute(ctx context.Context, p appSpecialNDISPlanState) (appSpecialNDISResult, error) {
	if p.Absent || p.proof == nil || len(p.Remove) == 0 {
		return appSpecialNDISResult{Remnants: p.Retain}, nil
	}
	if _, err := appSpecialNDISTrustedStage(); err != nil {
		return appSpecialNDISResult{}, err
	}
	return appSpecialNDISExecuteWith(ctx, p, appSpecialNDISWindowsBackend())
}

func appSpecialNDISExecuteWith(ctx context.Context, p appSpecialNDISPlanState, b appSpecialNDISBackend) (appSpecialNDISResult, error) {
	out := appSpecialNDISResult{}
	if p.Absent || p.proof == nil || len(p.Remove) == 0 {
		out.Remnants = p.Retain
		return out, nil
	}
	verify := func() error {
		fresh, err := appSpecialNDISProbe(ctx, b)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(fresh, p) || len(fresh.Remove) == 0 {
			out.Remnants = fresh.Retain
			return errors.New("Состояние, версия или принадлежность Windows Packet Filter изменились; ничего не запущено")
		}
		return nil
	}
	if err := verify(); err != nil {
		return out, err
	}
	var path string
	if p.proof.mode == appSpecialNDISMsi {
		var close func()
		var err error
		path, close, err = b.stageMSI(ctx)
		if err != nil {
			return out, err
		}
		defer close()
	}
	// The package download may have taken time. Reconfirm exact ownership
	// and that no live clients, journals or dependencies have appeared.
	if err := verify(); err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	var code int
	var err error
	switch p.proof.mode {
	case appSpecialNDISMsi:
		code, err = b.removeMSI(path)
	case appSpecialNDISOrphan:
		code, err = b.removeOrphan()
	default:
		return out, errors.New("Не подтверждён штатный способ удаления Windows Packet Filter")
	}
	if err != nil {
		return out, err
	}
	out.RestartRequired = code == 3010 || code == 1641
	after, obsErr := b.scan(ctx)
	out.PackageRemoved = p.proof.mode == appSpecialNDISMsi && obsErr == nil && after.product == nil && !after.alternate
	if after.product != nil || after.alternate {
		out.Remnants = append(out.Remnants, "Зарегистрированный пакет Windows Packet Filter остался.")
	}
	if after.binding != nil {
		out.Remnants = append(out.Remnants, "Осталась сетевая привязка nt_ndisrd.")
	}
	if after.driver != nil {
		out.Remnants = append(out.Remnants, "Осталась служба драйвера NDISRD.")
	}
	if after.driverFile {
		out.Remnants = append(out.Remnants, "Остался системный файл ndisrd.sys; вручную он не удалялся.")
	}
	if obsErr != nil {
		out.Remnants = append(out.Remnants, "Windows не подтвердила отсутствие пакета или сетевого компонента.")
	}
	if code == 1641 {
		out.Remnants = append(out.Remnants, "Windows Installer сообщил о начале перезагрузки (1641) вопреки запрету; скрипт не запускал перезагрузку.")
		return out, errors.New("Штатный установщик вернул код 1641")
	}
	if code != 0 && code != 3010 {
		return out, fmt.Errorf("Штатное удаление Windows Packet Filter вернуло код %d; принудительные действия не выполнялись", code)
	}
	out.Removed = obsErr == nil && len(out.Remnants) == 0
	return out, nil
}

// The signed special helper performs origin/authentication and process
// locking before reaching this module. Independently enforce the exact
// protected stage layout; normal Setup and normal uninstall cannot call it.
func appSpecialNDISTrustedStage() (string, error) {
	if !admin() {
		return "", errors.New("Специальное удаление драйвера требует подтверждённых прав администратора")
	}
	base, err := appUpdateBasePath()
	if err != nil {
		return "", err
	}
	root := filepath.Join(filepath.Dir(base), "XProxyCleanup")
	dir := filepath.Dir(ownExe)
	if !strings.EqualFold(filepath.Dir(dir), root) || !appUpdateStagePattern.MatchString(filepath.Base(dir)) ||
		!strings.EqualFold(filepath.Base(ownExe), "XProxyCleanup.exe") ||
		appUpdateProtectedDir(root, false) != nil || appUpdateProtectedDir(dir, false) != nil ||
		appUpdateVerifyPortableFile(ownExe) != nil {
		return "", errors.New("Не подтверждён защищённый помощник специального BAT")
	}
	return dir, nil
}

func appSpecialNDISSystemTool(tool string) (string, error) {
	sys, err := externalFilterSystemDir()
	if err != nil {
		return "", err
	}
	exe := filepath.Join(sys, tool)
	if err := appUpdatePathCheck(exe, false); err != nil {
		return "", err
	}
	return exe, nil
}

// A started vendor uninstaller is not killed on cancellation; Windows owns
// its transaction. The caller cancels during read-only verification only.
func appSpecialNDISRun(tool string, args ...string) (int, error) {
	path, err := appSpecialNDISSystemTool(tool)
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	err = cmd.Run()
	var e *exec.ExitError
	if errors.As(err, &e) {
		return e.ExitCode(), nil
	}
	return 0, err
}

func appSpecialNDISWindowsBackend() appSpecialNDISBackend {
	return appSpecialNDISBackend{
		scan: appSpecialNDISObserve, stageMSI: appSpecialNDISStageMSI,
		removeMSI: func(path string) (int, error) {
			return appSpecialNDISRun("msiexec.exe", "/x", path, "/qn", "/norestart", "REBOOT=ReallySuppress", "MSIRESTARTMANAGERCONTROL=Disable")
		},
		removeOrphan: func() (int, error) {
			// This is the exact component removed by the official pinned
			// MSI. Never use global netcfg reset, pnputil or sc delete.
			return appSpecialNDISRun("netcfg.exe", "/u", appSpecialNDISID)
		},
	}
}

func appSpecialNDISStageMSI(ctx context.Context) (string, func(), error) {
	stage, err := appSpecialNDISTrustedStage()
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(stage, appSpecialNDISAsset)
	f, err := appUpdateCreatePortableFile(path)
	if err != nil {
		return "", nil, err
	}
	timeout, cancel := context.WithTimeout(ctx, 60*time.Second)
	downloadErr := appUpdateBinaryRequest(timeout, appUpdateBinaryClient(), appSpecialNDISURL, f, appSpecialNDISSize, appUpdateBinaryIdle, nil)
	cancel()
	if downloadErr == nil {
		downloadErr = f.Sync()
	}
	if closeErr := f.Close(); downloadErr == nil {
		downloadErr = closeErr
	}
	if downloadErr != nil {
		_ = os.Remove(path)
		return "", nil, downloadErr
	}
	// The pinned package has an explicit locked-down ACL. Hold read/share-
	// read only through Windows Installer so no writer/rename/replacement
	// can intervene between hashing and executing the exact local source.
	h, err := syscall.CreateFile(utf(path), syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	f = os.NewFile(uintptr(h), path)
	closeFile := func() { f.Close(); _ = os.Remove(path) }
	raw, err := io.ReadAll(io.LimitReader(f, appSpecialNDISSize+1))
	if err != nil || int64(len(raw)) != appSpecialNDISSize || hash(raw) != appSpecialNDISSHA || appUpdateVerifyPortableFile(path) != nil {
		closeFile()
		return "", nil, errors.New("SHA-256 официального MSI Windows Packet Filter не подтверждён")
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		closeFile()
		return "", nil, err
	}
	id, err := appSpecialNDISMsiSource(sys, path)
	if err != nil || !id.valid() {
		closeFile()
		return "", nil, errors.New("Идентичность официального MSI Windows Packet Filter не подтверждена")
	}
	return path, closeFile, nil
}

func appSpecialNDISLoadedClient() (bool, error) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false, err
	}
	defer syscall.CloseHandle(h)
	e := syscall.ProcessEntry32{Size: uint32(unsafe.Sizeof(syscall.ProcessEntry32{}))}
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		name := strings.ToLower(syscall.UTF16ToString(e.ExeFile[:]))
		if strings.HasPrefix(name, "proxifyre") || strings.HasPrefix(name, "wiresock") {
			return true, nil
		}
	}
	if !errors.Is(err, syscall.Errno(18)) {
		return false, err
	}
	return false, nil
}

func appSpecialNDISObserve(ctx context.Context) (ob appSpecialNDISObservation, err error) {
	if err := ctx.Err(); err != nil {
		return ob, err
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		return ob, err
	}
	base, err := appUpdateBasePath()
	if err != nil {
		return ob, err
	}
	root := filepath.Join(filepath.Dir(base), "XProxy")
	ob.recoveryPending = hasBrowserProxyJournal()
	for _, p := range []string{filepath.Join(root, "session.json"), filterUpdateJournalPath(root), externalFilterJournal(root)} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			ob.recoveryPending = true
		}
	}
	ob.activeClient, err = appSpecialNDISLoadedClient()
	if err != nil {
		return ob, err
	}
	ob.product, ob.alternate, err = appSpecialNDISInstalledMsi(sys)
	if err != nil {
		return ob, err
	}
	ob.driver, ob.driverFile, err = appSpecialNDISObserveDriver(sys)
	if err != nil {
		return ob, err
	}
	ob.binding, err = appSpecialNDISNetCfg()
	return ob, err
}

func appSpecialNDISObserveDriver(sys string) (*appSpecialNDISDriver, bool, error) {
	path := filepath.Join(sys, "drivers", "ndisrd.sys")
	fileExists := false
	proof := appSpecialNDISDriver{}
	if _, err := os.Lstat(path); err == nil {
		fileExists = true
		h, info, closeFile, err := appFullUninstallCoreOpenAccess(path, false, false, true, true)
		if err != nil {
			return nil, true, err
		}
		defer closeFile()
		if err := appSetupCommonDirectoryACL(path, true); err != nil {
			return nil, true, errors.New("Не подтверждена защита системного файла NDISRD от замены")
		}
		size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
		// Read only this bounded known-size object while its handle is held.
		if size == 60328 || size == 71024 {
			raw := make([]byte, size)
			var n uint32
			if err := syscall.ReadFile(h, raw, &n, nil); err != nil || uint64(n) != size {
				return nil, true, errors.New("Не прочитан точный системный файл NDISRD")
			}
			proof.fingerprint = hash(raw)
		}
	} else if !os.IsNotExist(err) {
		return nil, false, err
	}
	manager, err := fullFilterOpenSCM(1)
	if err != nil {
		return nil, fileExists, err
	}
	defer fullFilterCloseSCMHandle(manager)
	h, _, openErr := scm.NewProc("OpenServiceW").Call(manager, uintptr(unsafe.Pointer(utf(driverName))), fullFilterSCMQuery)
	if h == 0 {
		if errors.Is(openErr, syscall.Errno(1060)) {
			return nil, fileExists, nil
		}
		return nil, fileExists, openErr
	}
	defer fullFilterCloseSCMHandle(h)
	if err := fullFilterServiceACL(h); err != nil {
		return nil, fileExists, err
	}
	query := scm.NewProc("QueryServiceConfigW")
	b, n, err := fullFilterSCMBuffer(func(out, capacity uintptr, count *uint32) (uintptr, error) {
		rc, _, err := query.Call(h, out, capacity, uintptr(unsafe.Pointer(count)))
		return rc, err
	})
	if err != nil || n < unsafe.Sizeof(scmConfig{}) {
		return nil, fileExists, errors.New("Не подтверждена штатная конфигурация NDISRD")
	}
	cfg := (*scmConfig)(unsafe.Pointer(&b[0]))
	image, ok := fullFilterSCMString(cfg.binaryPath, b, n, false)
	proof.kind, proof.start = cfg.serviceType, cfg.startType
	runtime.KeepAlive(b)
	if !ok || !appSpecialNDISImage(image, path) {
		return nil, fileExists, errors.New("NDISRD указывает не на точный системный файл")
	}
	proof.image = path
	var bytesNeeded, returned uint32
	rc, _, err := scm.NewProc("EnumDependentServicesW").Call(h, 3, 0, 0, uintptr(unsafe.Pointer(&bytesNeeded)), uintptr(unsafe.Pointer(&returned)))
	if rc == 0 && !errors.Is(err, syscall.Errno(234)) {
		return nil, fileExists, err
	}
	proof.dependents = rc == 0 || bytesNeeded != 0 || returned != 0
	proof.state, err = fullFilterServiceState(h)
	return &proof, fileExists, err
}

func appSpecialNDISImage(image, path string) bool {
	return strings.EqualFold(image, path) ||
		strings.EqualFold(image, "\x5cSystemRoot\x5csystem32\x5cdrivers\x5cndisrd.sys") ||
		strings.EqualFold(image, "system32\x5cdrivers\x5cndisrd.sys")
}

// Read-only INetCfg: never acquire its write lock or call Apply.
func appSpecialNDISNetCfg() (*appSpecialNDISBinding, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	init, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2)
	if int32(init) < 0 && uint32(init) != 0x80010106 {
		return nil, fmt.Errorf("Не подтверждён доступ к сетевой конфигурации (0x%08x)", uint32(init))
	}
	if int32(init) >= 0 {
		defer appUpdateOle.NewProc("CoUninitialize").Call()
	}
	cls := syscall.GUID{Data1: 0x5b035261, Data2: 0x40f9, Data3: 0x11d1, Data4: [8]byte{0xaa, 0xec, 0, 0x80, 0x5f, 0xc1, 0x27, 0x0e}}
	iid := syscall.GUID{Data1: 0xc0e8ae93, Data2: 0x306e, Data3: 0x11d1, Data4: [8]byte{0xaa, 0xcf, 0, 0x80, 0x5f, 0xc1, 0x27, 0x0e}}
	var obj, component uintptr
	rc, _, _ := appUpdateOle.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&cls)), 0, 1, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&obj)))
	if rc != 0 || obj == 0 {
		return nil, fmt.Errorf("Не удалось открыть сетевую конфигурацию (0x%08x)", uint32(rc))
	}
	defer appSetupCOM(obj, 2)
	if rc := appSetupCOM(obj, 3, 0); rc != 0 {
		return nil, fmt.Errorf("Не удалось прочитать сетевую конфигурацию (0x%08x)", uint32(rc))
	}
	defer appSetupCOM(obj, 4)
	rc = appSetupCOM(obj, 8, uintptr(unsafe.Pointer(utf(appSpecialNDISID))), uintptr(unsafe.Pointer(&component)))
	if component != 0 {
		defer appSetupCOM(component, 2)
	}
	if rc == 1 && component == 0 {
		return nil, nil
	}
	if rc != 0 || component == 0 {
		return nil, fmt.Errorf("Не подтверждён компонент nt_ndisrd (0x%08x)", uint32(rc))
	}
	b := appSpecialNDISBinding{}
	if appSetupCOM(component, 8, uintptr(unsafe.Pointer(&b.instance))) != 0 ||
		appSetupCOM(component, 10, uintptr(unsafe.Pointer(&b.class))) != 0 {
		return nil, errors.New("Не подтверждён экземпляр сетевого компонента nt_ndisrd")
	}
	return &b, nil
}
