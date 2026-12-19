//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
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
	path := ""
	ptr, begin := uintptr(unsafe.Pointer(c.binaryPath)), uintptr(base)
	if ptr >= begin && ptr < begin+uintptr(capacity) {
		path = syscall.UTF16ToString(unsafe.Slice(c.binaryPath, int(begin+uintptr(capacity)-ptr)/2))
	}
	runtime.KeepAlive(buffer)
	return service{State: state, StartMode: m, PathName: path}, true, nil
}

type filterCheck struct {
	filter, driver               service
	filterPresent, driverPresent bool
}

func readFilterCheck() (filterCheck, error) {
	var c filterCheck
	var err error
	c.filter, c.filterPresent, err = inspectService(svcName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	c.driver, c.driverPresent, err = inspectService(driverName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить драйвер Windows Packet Filter: %w", err)
	}
	return c, nil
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
	var status string
	switch {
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
