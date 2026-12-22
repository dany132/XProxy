//go:build windows

package main

import (
	"context"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	driverName        = "NDISRD"
	idCheckComponents = 224
)

var scm = syscall.NewLazyDLL("advapi32.dll")
var lastComponentCheck time.Time
var componentWarning string

type scmConfig struct {
	serviceType, startType, errorControl uint32
	binaryPath, loadOrderGroup           *uint16
	tagID                                uint32
	dependencies, startName, displayName *uint16
}

func inspectService(name string) (service, bool, error) {
	manager, _, err := scm.NewProc("OpenSCManagerW").Call(0, 0, 1)
	if manager == 0 {
		return service{}, false, err
	}
	closeService := scm.NewProc("CloseServiceHandle")
	defer closeService.Call(manager)
	handle, _, err := scm.NewProc("OpenServiceW").Call(manager, uintptr(unsafe.Pointer(utf(name))), 0x05)
	if handle == 0 {
		if errors.Is(err, syscall.Errno(1060)) {
			return service{}, false, nil
		}
		return service{}, false, err
	}
	defer closeService.Call(handle)
	var status [7]uint32
	ok, _, err := scm.NewProc("QueryServiceStatus").Call(handle, uintptr(unsafe.Pointer(&status[0])))
	if ok == 0 {
		return service{}, false, err
	}
	query := scm.NewProc("QueryServiceConfigW")
	var size uint32
	_, _, err = query.Call(handle, 0, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 || !errors.Is(err, syscall.Errno(122)) {
		return service{}, false, err
	}
	buffer := make([]uintptr, (int(size)+int(unsafe.Sizeof(uintptr(0)))-1)/int(unsafe.Sizeof(uintptr(0))))
	base := unsafe.Pointer(&buffer[0])
	capacity := size
	ok, _, err = query.Call(handle, uintptr(base), uintptr(capacity), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return service{}, false, err
	}
	c := (*scmConfig)(base)
	startModes := [...]string{"Boot", "System", "Auto", "Manual", "Disabled"}
	states := [...]string{"Unknown", "Stopped", "Start Pending", "Stop Pending", "Running", "Continue Pending", "Pause Pending", "Paused"}
	m, state := "Unknown", "Unknown"
	if int(c.startType) < len(startModes) {
		m = startModes[c.startType]
	}
	if int(status[1]) < len(states) {
		state = states[status[1]]
	}
	readSCMString := func(value *uint16) string {
		ptr, begin := uintptr(unsafe.Pointer(value)), uintptr(base)
		if ptr >= begin && ptr < begin+uintptr(capacity) {
			return syscall.UTF16ToString(unsafe.Slice(value, int(begin+uintptr(capacity)-ptr)/2))
		}
		return ""
	}
	result := service{State: state, StartMode: m, PathName: readSCMString(c.binaryPath),
		DisplayName: readSCMString(c.displayName), Win32ExitCode: status[3], ServiceExitCode: status[4]}
	runtime.KeepAlive(buffer)
	return result, true, nil
}

type filterCheck struct {
	filter, driver               service
	filterPresent, driverPresent bool
	filterImageProblem           error
}

func readFilterCheck() (filterCheck, error) {
	var c filterCheck
	var err error
	c.filter, c.filterPresent, err = inspectService(svcName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	if c.filterPresent {
		_, c.filterImageProblem = serviceConfig(c.filter)
	}
	c.driver, c.driverPresent, err = inspectService(driverName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить драйвер Windows Packet Filter: %w", err)
	}
	return c, nil
}

const filterBootstrapReadyDir = "filter-bootstrap-repair-ready"

func ownsBootstrapFilter(root string, s service) bool {
	return managedFilterExactImage(root, s) && s.DisplayName == "XProxy Network Filter"
}

// Only managed installations are eligible for automatic repair. Missing files
// and failed identity checks are findings; an unsafe path or denied read is a
// blocker, not permission to replace a different installation.
func managedFilterPackageProblem(root string) (repair bool, problem error) {
	tx := newFilterComponentUpdate(root)
	dir := tx.live()
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return true, fmt.Errorf("Каталог штатного ProxiFyre отсутствует")
	} else if err != nil || !nonReparse(dir, true) {
		return false, fmt.Errorf("Не удалось подтвердить штатный каталог ProxiFyre")
	}
	marker := filepath.Join(dir, filterComponentMarker)
	if _, err := os.Lstat(marker); err == nil {
		if !nonReparse(marker, false) || tx.secure(dir) != nil {
			return false, fmt.Errorf("Права или тип записи установленного ProxiFyre не подтверждены")
		}
		if m, err := tx.marker(dir); err != nil || !tx.matchesFiles(dir, m, true) {
			return true, fmt.Errorf("Файлы штатного ProxiFyre не совпали с ранее проверенным пакетом")
		}
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("Не удалось проверить запись установленного ProxiFyre")
	}
	// A legacy 2.10.1 installation has no marker. Look for actual missing,
	// unreadable or malformed members, without fetching a ZIP to check status.
	for _, name := range filterManagedFiles {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return true, fmt.Errorf("В штатном ProxiFyre отсутствует %s", name)
		}
		if err != nil || !nonReparse(path, false) {
			return false, fmt.Errorf("Не удалось подтвердить файл штатного ProxiFyre: %s", name)
		}
		if info.Size() <= 0 || info.Size() > maxFilterMemberBytes {
			return true, fmt.Errorf("Файл штатного ProxiFyre повреждён: %s", name)
		}
	}
	exe, err := pe.Open(filepath.Join(dir, "ProxiFyre.exe"))
	if errors.Is(err, os.ErrPermission) {
		return false, fmt.Errorf("Windows отказала в чтении штатного ProxiFyre.exe")
	}
	if err != nil {
		return true, fmt.Errorf("Штатный ProxiFyre.exe повреждён или недоступен")
	}
	_ = exe.Close()
	return false, nil
}

func filterConnectRepairPlan(c filterCheck) (bool, error) {
	if !c.filterPresent {
		return false, nil // Initial registration follows the existing setup prompt.
	}
	root, rootErr := managedFilterRoot()
	owned := rootErr == nil && ownsBootstrapFilter(root, c.filter)
	if c.filterImageProblem != nil && (!owned || !errors.Is(c.filterImageProblem, errFilterServiceImageMissing)) {
		return false, c.filterImageProblem
	}
	if !owned {
		return false, nil
	}
	repair, problem := managedFilterPackageProblem(root)
	if problem == nil {
		return false, nil
	}
	if repair && c.filter.State == "Stopped" && c.filter.StartMode == "Manual" {
		return true, nil
	}
	return false, problem
}

func bootstrapFilterGuard(root string, expected *service) error {
	actual, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(root, actual) || anyFilterComponentUpdatePending() || hasJournal() {
		return fmt.Errorf("Сначала завершите восстановление прежнего сеанса или обновления ProxiFyre")
	}
	s, present, err := inspectService(svcName)
	if err != nil {
		return fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	if expected == nil {
		if present {
			return fmt.Errorf("Появилась другая служба ProxiFyre; её файлы не изменены")
		}
		return nil
	}
	if !present || !ownsBootstrapFilter(root, s) || s.State != "Stopped" || s.StartMode != "Manual" ||
		!strings.EqualFold(s.PathName, expected.PathName) {
		return fmt.Errorf("Служба ProxiFyre изменилась или не принадлежит XProxy; её файлы не изменены")
	}
	return nil
}

func replaceBootstrapFilter(root, stage, prior string, guard func() error, move func(string, string) error) error {
	live := filepath.Join(root, managedFilterDirName)
	if !strings.EqualFold(filepath.Dir(stage), root) || !strings.EqualFold(filepath.Dir(prior), root) ||
		strings.EqualFold(stage, prior) || strings.EqualFold(stage, live) || strings.EqualFold(prior, live) {
		return fmt.Errorf("Недопустимый путь восстановления штатного ProxiFyre")
	}
	if err := guard(); err != nil {
		return err
	}
	moved := false
	if _, err := os.Lstat(live); err == nil {
		if !nonReparse(live, true) {
			return fmt.Errorf("Каталог штатного ProxiFyre изменился; файлы оставлены на месте")
		}
		if err := move(live, prior); err != nil {
			return fmt.Errorf("Не удалось сохранить прежний каталог ProxiFyre: %w", err)
		}
		moved = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("Не удалось подтвердить прежний каталог ProxiFyre")
	}
	err := guard()
	if err == nil {
		err = move(stage, live)
	}
	if err != nil {
		if moved {
			if restore := move(prior, live); restore != nil {
				return errors.Join(err, fmt.Errorf("Не удалось вернуть прежний каталог ProxiFyre; резервная копия сохранена: %w", restore))
			}
		}
		return fmt.Errorf("Не удалось применить проверенный пакет ProxiFyre: %w", err)
	}
	return nil
}

func readyBootstrapFilterPackage(root string, tx *filterComponentUpdate, identity filterComponentIdentity, files map[string][]byte) (string, error) {
	stage := filepath.Join(root, filterBootstrapReadyDir)
	if !tx.absent(stage) {
		if !tx.matchesFiles(stage, identity, true) {
			return "", fmt.Errorf("Оставшийся после прерывания пакет восстановления ProxiFyre не подтверждён; файлы сохранены")
		}
		return stage, nil
	}
	work := filepath.Join(root, "filter-bootstrap-repair-stage-"+id())
	if err := filterUpdatePrivateDir(work, true); err != nil {
		return "", fmt.Errorf("Не удалось подготовить защищённую папку ProxiFyre: %w", err)
	}
	defer func() {
		// If there was a handled failure before publishing the ready folder,
		// clean only the exact files created by this worker, without recursion.
		if nonReparse(work, true) && filterUpdatePrivateDir(work, false) == nil {
			for _, name := range filterManagedFiles {
				_ = os.Remove(filepath.Join(work, name))
			}
			_ = os.Remove(filepath.Join(work, filterComponentMarker))
			_ = os.Remove(work)
		}
	}()
	for _, name := range filterManagedFiles {
		if err := atomicWrite(filepath.Join(work, name), files[name]); err != nil {
			return "", fmt.Errorf("Не удалось подготовить файл ProxiFyre: %w", err)
		}
	}
	if err := atomicWrite(filepath.Join(work, filterComponentMarker), jsonBytes(identity)); err != nil {
		return "", fmt.Errorf("Не удалось сохранить сведения о пакете ProxiFyre: %w", err)
	}
	if !tx.matchesFiles(work, identity, true) {
		return "", fmt.Errorf("Подготовленный пакет ProxiFyre не прошёл контрольную проверку")
	}
	if err := filterComponentMove(work, stage); err != nil {
		return "", fmt.Errorf("Не удалось сохранить подготовленный пакет ProxiFyre: %w", err)
	}
	return stage, nil
}

// Repair uses the pinned baseline, not a possibly incompatible latest release.
// The confirmed SCM registration is left in place. A complete candidate and its
// copied configuration survive a process exit between the two rename calls.
func stageManagedFilterBootstrap(ctx context.Context, expected *service) error {
	root, err := managedFilterRoot()
	if err != nil {
		return err
	}
	tx := newFilterComponentUpdate(root)
	guard := func() error { return bootstrapFilterGuard(root, expected) }
	if err := guard(); err != nil {
		return err
	}
	if expected == nil {
		// No SCM entry: keep an intact, previously verified installation.
		if m, err := tx.marker(tx.live()); err == nil && tx.matchesFiles(tx.live(), m, true) {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	archive, err := dependencyPayload(ctx, dependencies.filter, filterArchive)
	if err != nil {
		return fmt.Errorf("Не удалось получить штатный пакет ProxiFyre %s: %w", embeddedFilterVersion, err)
	}
	files, err := readManagedFilterZIP(archive)
	if err != nil {
		return fmt.Errorf("Штатный архив ProxiFyre не прошёл проверку состава: %w", err)
	}
	identity := identifyFilterPackage(embeddedFilterVersion, archive, files)
	stage, err := readyBootstrapFilterPackage(root, tx, identity, files)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(tx.live()); err == nil {
		if !nonReparse(tx.live(), true) {
			return fmt.Errorf("Небезопасный путь штатного ProxiFyre; файлы не изменены")
		}
		// If live is already absent after an interruption, keep the already
		// copied original config in the otherwise verified ready directory.
		saved, readErr := tx.read(filepath.Join(tx.live(), filterConfigFile), 16<<20)
		dest := filepath.Join(stage, filterConfigFile)
		if _, e := os.Lstat(dest); e == nil && !nonReparse(dest, false) || e != nil && !os.IsNotExist(e) {
			return fmt.Errorf("Недопустимый тип подготовленной конфигурации ProxiFyre")
		}
		switch {
		case readErr == nil:
			defer clear(saved)
			if err := atomicWrite(dest, saved); err != nil {
				return fmt.Errorf("Не удалось сохранить прежнюю конфигурацию ProxiFyre: %w", err)
			}
		case os.IsNotExist(readErr):
			if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("Не удалось подготовить исходную конфигурацию ProxiFyre: %w", err)
			}
		default:
			return fmt.Errorf("Не удалось безопасно прочитать прежнюю конфигурацию ProxiFyre: %w", readErr)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("Не удалось проверить прежний каталог ProxiFyre")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !tx.matchesFiles(stage, identity, true) {
		return fmt.Errorf("Проверенный пакет ProxiFyre изменился перед установкой")
	}
	prior := filepath.Join(root, "filter-bootstrap-repair-previous-"+id())
	return replaceBootstrapFilter(root, stage, prior, guard, filterComponentMove)
}

func repairManagedFilterBootstrap(ctx context.Context, expected service) error {
	return stageManagedFilterBootstrap(ctx, &expected)
}

func (c filterCheck) disabledNames() []string {
	var names []string
	if c.filterPresent && c.filter.StartMode == "Disabled" {
		names = append(names, "служба ProxiFyre")
	}
	if c.driverPresent && c.driver.StartMode == "Disabled" {
		names = append(names, "драйвер Windows Packet Filter")
	}
	return names
}

func (c filterCheck) loadProblem() string {
	switch {
	case !c.filterPresent:
		return "Служба ProxiFyre отсутствует"
	case c.filterImageProblem != nil:
		return c.filterImageProblem.Error()
	case c.filter.StartMode == "Disabled":
		return "Служба ProxiFyre отключена"
	case c.filter.State != "Running":
		return "Служба ProxiFyre остановлена"
	case !c.driverPresent:
		return "Драйвер Windows Packet Filter отсутствует"
	case c.driver.StartMode == "Disabled":
		return "Драйвер Windows Packet Filter отключён"
	case c.driver.State != "Running":
		return "Драйвер Windows Packet Filter остановлен"
	}
	return ""
}

func repairDisabledComponents() error {
	c, err := readFilterCheck()
	if err != nil {
		return err
	}
	if c.driverPresent && c.driver.StartMode == "Disabled" {
		p := strings.Trim(strings.TrimSpace(c.driver.PathName), `"`)
		if !strings.EqualFold(filepath.Base(p), "ndisrd.sys") {
			return fmt.Errorf("Системный путь драйвера NDISRD не совпадает с Windows Packet Filter")
		}
		if err := enableService(driverName, "system"); err != nil {
			return err
		}
	}
	if c.filterPresent && c.filter.StartMode == "Disabled" {
		if _, err := serviceConfig(c.filter); err != nil {
			return err
		}
		if err := enableService(svcName, "demand"); err != nil {
			return err
		}
	}
	return nil
}

func enableService(name, mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := hidden(ctx, systemExe("sc.exe"), "config", name, "start=", mode).Run(); err != nil {
		return fmt.Errorf("Не удалось включить службу %s: %w", name, err)
	}
	return nil
}

func otherProxyRunning() string {
	paths, _ := runningExecutables()
	for _, path := range paths {
		name := filepath.Base(path)
		switch strings.ToLower(name) {
		case "proxifier.exe", "proxyfilter.exe":
			return name
		}
	}
	return ""
}

func checkComponentsInJournal() {
	if active != nil && active.alive() && active.sitePort != 0 && len(state.Rules) == 0 {
		log("Проверка компонентов · Xray работает. Режим сайтов не использует сетевой фильтр.")
		return
	}
	c, err := readFilterCheck()
	if err != nil {
		journalLine("Проверка компонентов · "+err.Error(), true)
		return
	}
	if c.filterPresent && c.filterImageProblem == nil {
		if root, err := managedFilterRoot(); err == nil && ownsBootstrapFilter(root, c.filter) {
			_, c.filterImageProblem = managedFilterPackageProblem(root)
		}
	}
	var status string
	switch {
	case c.filterImageProblem != nil:
		journalLine("Проверка компонентов · "+c.filterImageProblem.Error()+". Запись службы Windows есть, но фильтр не готов.", true)
	case len(c.disabledNames()) != 0:
		status = "Отключены компоненты: " + strings.Join(c.disabledNames(), ", ") + ". XProxy предложит включить их при подключении."
		journalLine(status, true)
	case !c.filterPresent || !c.driverPresent:
		log("Проверка компонентов · отсутствующий фильтр или драйвер будет настроен при подключении.")
	case active != nil && active.alive():
		if problem := c.loadProblem(); problem != "" {
			journalLine("Проверка компонентов · "+problem, true)
		} else {
			log("Проверка компонентов · Xray, ProxiFyre и Windows Packet Filter работают.")
		}
	case c.filter.State != "Stopped":
		journalLine("Проверка компонентов · служба ProxiFyre запущена вне текущего подключения XProxy.", true)
	case c.filter.StartMode != "Manual":
		journalLine("Проверка компонентов · служба ProxiFyre должна запускаться вручную.", true)
	default:
		log("Проверка компонентов · ProxiFyre и драйвер доступны. Xray запустится при подключении.")
	}
	if name := otherProxyRunning(); name != "" {
		journalLine("Запущен "+name+". Если он фильтрует ту же программу, правила могут пересекаться с XProxy.", true)
	}
}

func watchFilter() {
	if active == nil || busy || (active.sitePort != 0 && len(state.Rules) == 0) {
		componentWarning = ""
		lastComponentCheck = time.Time{}
		return
	}
	if time.Since(lastComponentCheck) < 3*time.Second {
		return
	}
	lastComponentCheck = time.Now()
	c, err := readFilterCheck()
	problem := ""
	if err != nil {
		problem = err.Error()
	} else {
		problem = c.loadProblem()
	}
	if problem != "" && problem != componentWarning {
		kind := diagComponentCheck
		if err == nil {
			kind = diagFilterHealth
			if c.filterPresent && c.filter.State == "Running" && c.filter.StartMode != "Disabled" {
				kind = diagDriverHealth
			}
		}
		active.recordDiagnostic(kind, diagUnknown, diagNoTransport, diagRouteUnknown)
		journalLine(problem+". Нажмите «Отключить», затем «Подключить».", true)
	}
	componentWarning = problem
}
