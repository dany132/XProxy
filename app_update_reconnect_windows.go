//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Only this domain-separated digest goes through the two private anonymous
// pipes. Neither profile ID, password, URL, nor a Windows proxy setting is
// placed on the command line, written to disk, or logged.
type appUpdateResume [sha256.Size]byte

func appUpdateRouteDigest(version string, s State, before *browserProxyState, filter *appUpdateFilterBaseline) (appUpdateResume, error) {
	s = withGlobalServer(s, globalServer(s))
	raw, err := json.Marshal(struct {
		Version string
		State   State
		Browser *browserProxyState
		Filter  *appUpdateFilterBaseline
	}{version, s, before, filter})
	if err != nil {
		return appUpdateResume{}, err
	}
	defer clear(raw)
	h := sha256.New()
	h.Write([]byte("XProxy update reconnect v1\x00"))
	h.Write(raw)
	var out appUpdateResume
	h.Sum(out[:0])
	return out, nil
}

func appUpdateResumePipe(data appUpdateResume) (read syscall.Handle, err error) {
	if data == (appUpdateResume{}) {
		return 0, nil
	}
	var w syscall.Handle
	if err := syscall.CreatePipe(&read, &w, nil, 4096); err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(w) // The writer is never inherited.
	out := read
	defer func() {
		if err != nil {
			syscall.CloseHandle(out)
		}
	}()
	if err := syscall.SetHandleInformation(read, 1, 1); err != nil { // HANDLE_FLAG_INHERIT
		return 0, err
	}
	var n uint32
	if err := syscall.WriteFile(w, data[:], &n, nil); err != nil {
		return 0, err
	}
	if n != uint32(len(data)) {
		return 0, errors.New("не удалось передать запрос на переподключение")
	}
	return read, nil
}

func appendAppUpdateResumeHandle(args []string, handles []syscall.Handle, h syscall.Handle) ([]string, []syscall.Handle) {
	if h != 0 {
		return append(args, strconv.FormatUint(uint64(h), 10)), append(handles, h)
	}
	return args, handles
}

func consumeAppUpdateResume(raw string, exclude syscall.Handle) (data appUpdateResume) {
	h, err := parseAppUpdateHandle(raw)
	if err != nil || h == exclude {
		return data
	}
	kind, err := syscall.GetFileType(h)
	if err != nil || kind != 3 { // FILE_TYPE_PIPE; do not close unrelated standard handles.
		return data
	}
	defer syscall.CloseHandle(h)
	if err := syscall.SetHandleInformation(h, 1, 0); err != nil {
		return data
	}
	// A genuine writer has written the entire fixed record and already
	// closed. Never block startup reading a supplied, empty pipe.
	var n uint32
	ok, _, _ := kernel.NewProc("PeekNamedPipe").Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if ok == 0 || n != uint32(len(data)) {
		return data
	}
	if err := syscall.ReadFile(h, data[:], &n, nil); err != nil || n != uint32(len(data)) {
		return appUpdateResume{}
	}
	return data
}

type appUpdateOrigin struct {
	run       *coreRun
	config    appUpdateResume
	resume    appUpdateResume
	integrity appUpdateProfileIntegrity
}

var errAppUpdateSessionChanged = errors.New("сеанс или настройки изменились во время загрузки. Повторите обновление вручную")
var errAppUpdateInactive = errors.New("текущий сеанс требует восстановления. Сначала штатно отключите XProxy")
var errAppUpdateComponentRecovery = errors.New("обнаружено незавершённое обновление ProxiFyre. Сначала завершите восстановление компонентов")

// An active session has its own recovery journal by design. A component
// transaction is different: never overlap it with application replacement.
// When disconnected, even a browser-only recovery journal blocks the update.
func appUpdateRecoveryGuard(connected, journal, componentPending bool) error {
	if componentPending {
		return errAppUpdateComponentRecovery
	}
	if !connected && journal {
		return errAppUpdateInactive
	}
	return nil
}

func captureAppUpdateOrigin(version string) (appUpdateOrigin, error) {
	if _, err := checkRuntimeWorkspace(false); err != nil {
		return appUpdateOrigin{}, err
	}
	if busy || locked || exitRequested || pendingUpdateStartupCopy.pending() || browserProxyShuttingDown.Load() || !appIsNewer(version, appVersion) {
		return appUpdateOrigin{}, errors.New("XProxy сейчас выполняет другую операцию или недоступен для обновления")
	}
	if err := appUpdateRecoveryGuard(active != nil, hasJournal(), anyFilterComponentUpdatePending()); err != nil {
		return appUpdateOrigin{}, err
	}
	digest, err := appUpdateRouteDigest(version, state, nil, nil)
	if err != nil {
		return appUpdateOrigin{}, errAppUpdateSessionChanged
	}
	integrity, err := captureAppUpdateProfileIntegrity()
	if err != nil {
		return appUpdateOrigin{}, err
	}
	disk, loadErr := loadState()
	saved, hashErr := appUpdateRouteDigest(version, disk, nil, nil)
	if loadErr != nil || hashErr != nil || saved != digest || validateAppUpdateProfileIntegrity(integrity) != nil {
		return appUpdateOrigin{}, errAppUpdateSessionChanged
	}
	origin := appUpdateOrigin{run: active, config: digest, integrity: integrity}
	if active == nil {
		if err := appUpdateRecoveryGuard(false, hasJournal(), anyFilterComponentUpdatePending()); err != nil {
			return origin, err
		}
		return origin, nil
	}
	id := globalServer(state)
	if id == "" || !state.hasRoutes() || !active.alive() || active.ports[id] == 0 || active.updateResumeFailed {
		return origin, errAppUpdateInactive
	}
	var filter *appUpdateFilterBaseline
	if len(state.Rules) > 0 {
		c, err := readFilterCheck()
		if err != nil || c.loadProblem() != "" {
			return origin, errAppUpdateInactive
		}
		path, pathErr := serviceConfig(c.filter)
		if pathErr != nil {
			return origin, errAppUpdateInactive
		}
		f, e := appUpdateSavedFilterBaseline(path)
		if e != nil {
			return origin, errAppUpdateInactive
		}
		filter = &f
	} else if _, err := os.Lstat(journalPath()); !os.IsNotExist(err) {
		return origin, errAppUpdateInactive
	}
	var before *browserProxyState
	if state.Sites.Enabled && state.Sites.AutoBrowser {
		t := liveBrowserTxn()
		j, err := t.journal.load()
		current, currentErr := t.backend.current()
		if !active.browserLease || err != nil || j == nil || currentErr != nil || current != j.Applied {
			return origin, errAppUpdateInactive
		}
		before = &j.Before
	} else if hasBrowserProxyJournal() {
		return origin, errAppUpdateInactive
	}
	if err := appUpdateRecoveryGuard(true, false, anyFilterComponentUpdatePending()); err != nil {
		return origin, err
	}
	if validateAppUpdateProfileIntegrity(integrity) != nil {
		return origin, errAppUpdateSessionChanged
	}
	origin.resume, err = appUpdateRouteDigest(version, state, before, filter)
	return origin, err
}

func appUpdateSameOrigin(captured, current appUpdateOrigin) bool {
	return captured.run == current.run && captured.config == current.config && captured.resume == current.resume &&
		captured.integrity == current.integrity
}

func appUpdateReadyToResume(s State, wanted appUpdateResume, version string, before *browserProxyState, filter *appUpdateFilterBaseline) bool {
	if wanted == (appUpdateResume{}) || !s.hasRoutes() || globalServer(s) == "" {
		return false
	}
	if (s.Sites.Enabled && s.Sites.AutoBrowser) != (before != nil) || (len(s.Rules) > 0) != (filter != nil) {
		return false
	}
	current, err := appUpdateRouteDigest(version, s, before, filter)
	return err == nil && current == wanted
}

func startAppUpdateResume(s State, wanted appUpdateResume) taskResult {
	unclean := func() taskResult {
		return taskResult{err: errors.New("XProxy обновлён, но переподключение пропущено: настройки или состояние системы изменились. Проверьте их и нажмите «Подключить».")}
	}
	if appUpdateRecoveryGuard(false, hasJournal(), anyFilterComponentUpdatePending()) != nil || browserProxyShuttingDown.Load() {
		return unclean()
	}
	disk, e := loadState()
	if e != nil {
		return unclean()
	}
	var before *browserProxyState
	if s.Sites.Enabled && s.Sites.AutoBrowser {
		current, e := (winInetBrowserProxy{}).current()
		if e != nil {
			return unclean()
		}
		before = &current
	}
	var filter *appUpdateFilterBaseline
	if len(s.Rules) > 0 {
		cur, err := appUpdateCurrentFilterBaseline()
		if err != nil {
			return unclean()
		}
		filter = &cur
	}
	if !appUpdateReadyToResume(s, wanted, appVersion, before, filter) || !appUpdateReadyToResume(disk, wanted, appVersion, before, filter) {
		return unclean()
	}
	result := startConnectionsExisting(s, before, filter)
	if result.err != nil {
		if result.run != nil {
			result.run.updateResumeFailed = true
			result.err = fmt.Errorf("XProxy обновлён, но прежнее подключение не восстановилось. Нажмите «Отключить» для восстановления, затем «Подключить».")
		} else {
			result.err = fmt.Errorf("XProxy обновлён, но прежнее подключение не восстановилось. Проверьте компоненты и нажмите «Подключить».")
		}
	} else {
		result.msg = "После обновления восстановлено подключение к прежнему серверу."
	}
	return result
}

// A driver or filter having disappeared or changed mode is a manual recovery,
// never an invitation for the updater to install or enable software.
func appUpdateExistingFilterReady() (service, error) {
	c, err := readFilterCheck()
	if err != nil {
		return service{}, err
	}
	if !c.filterPresent || c.filter.State != "Stopped" || c.filter.StartMode != "Manual" ||
		!c.driverPresent || c.driver.State != "Running" || c.driver.StartMode == "Disabled" {
		return service{}, errors.New("не готовы ранее настроенные сетевой фильтр и драйвер")
	}
	return c.filter, nil
}

type appUpdateFilterBaseline struct {
	Path   string
	Exists bool
	Hash   [32]byte
}

func appUpdateFilterDigest(path string, exists bool, data []byte) appUpdateFilterBaseline {
	return appUpdateFilterBaseline{strings.ToLower(filepath.Clean(path)), exists, sha256.Sum256(data)}
}

func appUpdateSavedFilterBaseline(path string) (appUpdateFilterBaseline, error) {
	raw, err := appUpdateReadLocal(journalPath(), 16<<20)
	if err != nil {
		return appUpdateFilterBaseline{}, err
	}
	defer clear(raw)
	var j journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return appUpdateFilterBaseline{}, err
	}
	defer clear(j.Old)
	if !strings.EqualFold(j.ConfigPath, path) || j.NewHash == "" {
		return appUpdateFilterBaseline{}, errAppUpdateInactive
	}
	return appUpdateFilterDigest(path, j.OldExists, j.Old), nil
}

func appUpdateCurrentFilterBaseline() (appUpdateFilterBaseline, error) {
	s, err := appUpdateExistingFilterReady()
	if err != nil {
		return appUpdateFilterBaseline{}, err
	}
	path, err := serviceConfig(s)
	if err != nil {
		return appUpdateFilterBaseline{}, err
	}
	b, err := appUpdateReadLocal(path, 16<<20)
	if err != nil && !os.IsNotExist(err) {
		return appUpdateFilterBaseline{}, err
	}
	defer clear(b)
	return appUpdateFilterDigest(path, err == nil, b), nil
}

func appUpdateCorePresent(binary string) error {
	if _, err := os.Stat(binary); err != nil {
		return errors.New("не найдено ранее настроенное ядро Xray")
	}
	return appUpdatePathCheck(binary, false)
}
