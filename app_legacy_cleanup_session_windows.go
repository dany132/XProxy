//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const wmLegacyCleanupExit = 0x806a
const wmLegacyCleanupFinish = 0x806b

var (
	errLegacyCleanupLiveUnknown      = errors.New("Не удалось подтвердить работающий XProxy для безопасного завершения")
	errLegacyCleanupFilterPending    = errors.New("Остался журнал соединения ProxiFyre; автоматическая очистка сохранит возможность восстановления")
	errLegacyCleanupComponentPending = errors.New("Обновление компонентов XProxy не завершено; штатное восстановление требуется до удаления")
	errLegacyCleanupBrowserPending   = errors.New("Не удалось безопасно восстановить прокси Windows текущей учётной записи")
)

type appLegacyCleanupVerifiedProcess struct {
	Path   string
	Size   int64
	SHA256 string
}

func appLegacyCleanupWindowPID(h uintptr) uint32 {
	var pid uint32
	call("GetWindowThreadProcessId", h, uintptr(unsafe.Pointer(&pid)))
	return pid
}

func appLegacyCleanupProcessSession(pid uint32) (uint32, bool) {
	var session uint32
	r, _, _ := kernel.NewProc("ProcessIdToSessionId").Call(uintptr(pid), uintptr(unsafe.Pointer(&session)))
	return session, r != 0
}

func appLegacyCleanupVerifyProcessUser(h syscall.Handle, pid uint32, sid string) bool {
	actual, err := startupTokenSID(h)
	a, ok := appLegacyCleanupProcessSession(pid)
	b, ok2 := appLegacyCleanupProcessSession(uint32(os.Getpid()))
	if err != nil || actual != sid || !ok || !ok2 || a != b || a == 0 {
		return false
	}
	var token syscall.Token
	if syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	var elevated, n uint32
	return syscall.GetTokenInformation(token, 20 /* TokenElevation */, (*byte)(unsafe.Pointer(&elevated)), 4, &n) == nil && elevated == 1
}

func appLegacyCleanupWindowsMessage(hwnd uintptr, msg uint32, w uintptr) uintptr {
	var result uintptr
	if call("SendMessageTimeoutW", hwnd, uintptr(msg), w, 0,
		3 /* SMTO_BLOCK|SMTO_ABORTIFHUNG */, 2500, uintptr(unsafe.Pointer(&result))) == 0 {
		return 0
	}
	return result
}

func appLegacyCleanupOpenRunningGUI(base, stage, sid string, allowTerminate bool) (uintptr, uint32, syscall.Handle, appReleaseManifest, appLegacyCleanupVerifiedProcess, func(), error) {
	var m appReleaseManifest
	var verified appLegacyCleanupVerifiedProcess
	hwnd := call("FindWindowW", uintptr(unsafe.Pointer(utf(mainWindowClass))), 0)
	if hwnd == 0 {
		return 0, 0, 0, m, verified, nil, errLegacyCleanupLiveUnknown
	}
	pid := appLegacyCleanupWindowPID(hwnd)
	if pid == 0 || pid == uint32(os.Getpid()) {
		return 0, 0, 0, m, verified, nil, errLegacyCleanupLiveUnknown
	}
	access := uint32(0x00101000) // SYNCHRONIZE|QUERY_LIMITED_INFORMATION
	if allowTerminate {
		access |= 1
	}
	process, err := syscall.OpenProcess(access, false, pid)
	if err != nil {
		return 0, 0, 0, m, verified, nil, errLegacyCleanupLiveUnknown
	}
	fail := func() (uintptr, uint32, syscall.Handle, appReleaseManifest, appLegacyCleanupVerifiedProcess, func(), error) {
		syscall.CloseHandle(process)
		return 0, 0, 0, m, verified, nil, errLegacyCleanupLiveUnknown
	}
	if !appLegacyCleanupVerifyProcessUser(process, pid, sid) {
		return fail()
	}
	path, err := appUpdatePortableParentPath(process)
	if err != nil || strings.EqualFold(path, ownExe) || strings.EqualFold(filepath.Base(path), appLegacyCleanupExeName) {
		return fail()
	}
	fh, info, closeImage, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
	if err != nil {
		return fail()
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		closeImage()
		return fail()
	}
	current := appLegacyCleanupCurrentStartupProof(base, stage)
	for _, proof := range append([]appSetupProof{current}, appLegacyCleanupHistoricalStartupProofs()...) {
		got, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		if err != nil || got.Version != appVersion && got.Version != "0.7.33" && got.Version != "0.7.32" && got.Version != "0.7.30" && got.Version != "0.7.29" {
			continue
		}
		if appLegacyCleanupStartupFileMatches(fh, info, got) {
			m = got
			break
		}
	}
	now, err := appUpdatePortableParentPath(process)
	if m.Version == "" || err != nil || !strings.EqualFold(now, path) || appLegacyCleanupWindowPID(hwnd) != pid {
		closeImage()
		return fail()
	}
	verified = appLegacyCleanupVerifiedProcess{Path: path, Size: m.Size, SHA256: m.SHA256}
	return hwnd, pid, process, m, verified, func() { closeImage(); syscall.CloseHandle(process) }, nil
}

func appLegacyCleanupPendingMachine(paths appFullUninstallCorePaths) error {
	if appFullUninstallCoreBlockJournal(filterUpdateJournalPath(paths.root), externalFilterJournal(paths.root)) != nil {
		return errLegacyCleanupComponentPending
	}
	if appFullUninstallCoreBlockJournal(filepath.Join(paths.root, "session.json")) != nil {
		return errLegacyCleanupFilterPending
	}
	return nil
}

func appLegacyCleanupAllJournalsIdle(paths appFullUninstallCorePaths) error {
	if err := appLegacyCleanupPendingMachine(paths); err != nil {
		return err
	}
	if appFullUninstallCoreBlockJournal(filepath.Join(paths.local, "browser-proxy-recovery.dpapi")) != nil {
		return errLegacyCleanupBrowserPending
	}
	return nil
}

// In these pinned GUI versions a hidden Stop button means no active Xray
// or restored lease. Its local style works even when the tray window is
// hidden. Do not terminate an in-progress setup merely because it has not
// created a journal yet. A locked dashboard cannot start setup.
func appLegacyCleanupGUIIdle(hwnd uintptr, pid uint32) bool {
	stop := call("GetDlgItem", hwnd, uintptr(idStop))
	add := call("GetDlgItem", hwnd, uintptr(idAdd))
	if stop == 0 || add == 0 || appLegacyCleanupWindowPID(stop) != pid || appLegacyCleanupWindowPID(add) != pid {
		return false
	}
	style := call("GetWindowLongPtrW", stop, ^uintptr(15)) // GWL_STYLE = -16
	if style == 0 || style&0x10000000 != 0 {
		return false
	} // WS_VISIBLE
	if call("IsWindowEnabled", add) != 0 {
		return true
	}
	locked := call("FindWindowExW", hwnd, 0, uintptr(unsafe.Pointer(utf("Static"))),
		uintptr(unsafe.Pointer(utf("Запуск заблокирован. См. журнал"))))
	return locked != 0 && appLegacyCleanupWindowPID(locked) == pid
}

func appLegacyCleanupEndLive(base, stage string, paths appFullUninstallCorePaths) (appLegacyCleanupVerifiedProcess, error) {
	if appFullUninstallCoreBlockJournal(filterUpdateJournalPath(paths.root), externalFilterJournal(paths.root)) != nil {
		return appLegacyCleanupVerifiedProcess{}, errLegacyCleanupComponentPending
	}
	hwnd, pid, process, m, verified, close, err := appLegacyCleanupOpenRunningGUI(base, stage, paths.sid, true)
	if err != nil {
		return appLegacyCleanupVerifiedProcess{}, err
	}
	defer close()
	paired := m.Version == appVersion
	if !paired {
		// The old GUI can restore an unbound machine WAL from its
		// generic Stop handler. No remote Stop in that case.
		if err := appLegacyCleanupAllJournalsIdle(paths); err != nil {
			return appLegacyCleanupVerifiedProcess{}, err
		}
	}
	exited := func() bool {
		state, err := syscall.WaitForSingleObject(process, 0)
		return err == nil && state == 0
	}
	sameWindow := func() bool {
		return appLegacyCleanupWindowPID(hwnd) == pid && appLegacyCleanupVerifyProcessUser(process, pid, paths.sid)
	}
	ready := func() error {
		if err := appLegacyCleanupAllJournalsIdle(paths); err != nil {
			return err
		}
		if !paired && (!sameWindow() || !appLegacyCleanupGUIIdle(hwnd, pid)) {
			return errLegacyCleanupLiveBlocked
		}
		return nil
	}
	err = appLegacyCleanupEndLiveWith(appLegacyCleanupLiveOps{
		requestExit: func() uintptr {
			if sameWindow() {
				return appLegacyCleanupWindowsMessage(hwnd, wmLegacyCleanupExit, uintptr(os.Getpid()))
			}
			return 0
		},
		requestStop: func() {
			if sameWindow() {
				if appLegacyCleanupAllJournalsIdle(paths) == nil {
					appLegacyCleanupWindowsMessage(hwnd, 0x111, uintptr(idStop))
				}
			}
		},
		exited: exited,
		ready:  ready,
		force: func() error {
			if exited() {
				return nil
			}
			// A confirmed quiescent process may already have destroyed
			// its window. Use the same still-held process, not its PID.
			if !paired || !appLegacyCleanupVerifyProcessUser(process, pid, paths.sid) {
				return errLegacyCleanupLiveUnknown
			}
			if err := appLegacyCleanupAllJournalsIdle(paths); err != nil {
				return err
			}
			if err := syscall.TerminateProcess(process, 0); err != nil && !exited() {
				return errLegacyCleanupLiveBlocked
			}
			if state, err := syscall.WaitForSingleObject(process, 5000); err != nil || state != 0 {
				return errLegacyCleanupLiveBlocked
			}
			return nil
		},
		now: time.Now, wait: time.Sleep,
	}, paired)
	if err != nil {
		return appLegacyCleanupVerifiedProcess{}, err
	}
	return verified, nil
}

// Parameter is only a PID, not a path or a command. The only supported
// sender is the matching signed BAT helper in its protected release stage.
func appLegacyCleanupAcceptExit(pid uintptr) bool {
	if pid == 0 || pid > 0xffffffff || pid == uintptr(os.Getpid()) || appUpdateStopping != nil {
		return false
	}
	sid, err := startupUser()
	if err != nil {
		return false
	}
	process, err := syscall.OpenProcess(0x1000, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(process)
	if !appLegacyCleanupVerifyProcessUser(process, uint32(pid), sid) {
		return false
	}
	path, err := appUpdatePortableParentPath(process)
	if err != nil {
		return false
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return false
	}
	_, err = appLegacyCleanupVerifyOrigin(base, path)
	return err == nil
}

var appLegacyCleanupExitRequested bool // main UI thread only
var appLegacyCleanupExitQuiescent bool
var appLegacyCleanupRequestPID uintptr

func appLegacyCleanupBeginExit(hwnd, pid uintptr) uintptr {
	if appLegacyCleanupExitRequested {
		if pid != appLegacyCleanupRequestPID {
			return 0
		}
		if appLegacyCleanupExitQuiescent {
			return legacyCleanupExitAck
		}
		return legacyCleanupExitQueued
	}
	if hwnd != win || busy || appUpdatePromptOpen || componentCheckPending || appUpdateCheckPending ||
		appUpdateDownloadCancel != nil || pendingUpdateStartupCopy.pending() || anyFilterComponentUpdatePending() ||
		call("IsWindowEnabled", hwnd) == 0 || call("GetLastActivePopup", hwnd) != hwnd || !appLegacyCleanupAcceptExit(pid) {
		return 0
	}
	run := active
	if run == nil && hasJournal() {
		return 0
	}
	if run != nil {
		if _, err := captureRouteRuleBaseline(run, state, state); err != nil {
			return 0
		}
	}
	appLegacyCleanupExitRequested, appLegacyCleanupRequestPID = true, pid
	if run == nil {
		appLegacyCleanupExitQuiescent = true
		call("PostMessageW", hwnd, wmLegacyCleanupFinish, 0, 0)
		return legacyCleanupExitAck
	}
	busy = true
	go func() {
		results <- stopCurrentSession(run, false)
		call("PostMessageW", hwnd, wmResult, 0, 0)
	}()
	return legacyCleanupExitQueued
}

func appLegacyCleanupFinishOwnStop(hwnd uintptr, result taskResult) {
	busy = false
	if result.stopped {
		active = nil
	}
	if result.err != nil || !result.stopped || active != nil || hasJournal() || anyFilterComponentUpdatePending() {
		// No quiescent acknowledgement was emitted. Let the original user
		// use the ordinary recovery controls; the helper cannot force exit.
		appLegacyCleanupExitRequested = false
		appLegacyCleanupRequestPID = 0
		journalLine("Очистка не начала удаление: прежний сеанс требует восстановления.", true)
		status()
		return
	}
	appLegacyCleanupExitQuiescent = true
	call("PostMessageW", hwnd, wmLegacyCleanupFinish, 0, 0)
}

// BAT only. Hold the distribution lock before the stop request so no
// update worker can start while this path waits. Ordinary Setup is unchanged.
func appLegacyCleanupAcquireIdle(base, stage string, paths appFullUninstallCorePaths) (func(), appLegacyCleanupVerifiedProcess, error) {
	var verified appLegacyCleanupVerifiedProcess
	closeSetup, err := appSetupLock()
	if err != nil {
		return nil, verified, fmt.Errorf("%w: %v", errLegacyCleanupComponentPending, err)
	}
	h, err := mutex()
	if errors.Is(err, errXProxyAlreadyRunning) {
		verified, err = appLegacyCleanupEndLive(base, stage, paths)
		if err == nil {
			h, err = mutex()
		}
	}
	if err != nil {
		closeSetup()
		return nil, verified, err
	}
	close := func() { syscall.CloseHandle(syscall.Handle(h)); closeSetup() }
	// A legacy filter journal does not carry a user SID. Do not recover
	// it from a different process based on a matching directory alone.
	// Do not reopen an orphaned DPAPI journal by path in the BAT:
	// there is no held recovery transaction binding its read and removal.
	err = appLegacyCleanupAllJournalsIdle(paths)
	if err != nil {
		close()
		return nil, verified, err
	}
	return close, verified, nil
}
