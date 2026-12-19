//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

func startConnections(s State, installed bool) taskResult {
	return startConnectionsMode(s, installed, false, nil, nil)
}

func startConnectionsExisting(s State, before *browserProxyState, filter *appUpdateFilterBaseline) taskResult {
	return startConnectionsMode(s, true, true, before, filter)
}

func startConnectionsMode(s State, installed, existingOnly bool, before *browserProxyState, filter *appUpdateFilterBaseline) taskResult {
	auto := s.Sites.Enabled && s.Sites.AutoBrowser
	if auto {
		if e := preflightBrowserProxy(); e != nil {
			if len(s.Rules) > 0 {
				e = fmt.Errorf("Подключение не началось: правила сайтов и программ не применены. %w", e)
			}
			return taskResult{err: e}
		}
	}
	result := startConnectionsCoreMode(s, installed, existingOnly, filter)
	if result.err != nil || result.run == nil {
		return result
	}
	if !auto {
		result.run.diagnosticStarted()
		return result
	}
	if e := activateBrowserProxyExpected(result.run, before); e != nil {
		result.run.recordDiagnostic(diagBrowserApplyFailed, diagUnknown, diagNoTransport, diagRouteUnknown)
		if restore := recoverSession(); restore != nil {
			result.run.recordDiagnostic(diagRecoveryFailed, diagUnknown, diagNoTransport, diagRouteUnknown)
			result.run.updateResumeFailed = true
			result.err = fmt.Errorf("%v; не удалось полностью восстановить прежние настройки: %w", e, restore)
			return result
		}
		result.run.recordDiagnostic(diagRecoverySucceeded, diagUnknown, diagNoTransport, diagRouteUnknown)
		result.run.stop()
		cleanupRuntime()
		return taskResult{err: e, stopped: true, programPaths: result.programPaths}
	}
	result.run.diagnosticStarted()
	result.msg = "Правила сайтов применяются в браузерах, использующих прокси Windows."
	if result.run.updateFallback != "" {
		result.msg += " Новый Xray не прошёл запуск; используется встроенное ядро."
	}
	if len(s.Rules) > 0 {
		result.msg += " Правила EXE продолжают работать."
		if hasBrowserEXERule(s.Rules) {
			result.msg += " Браузер, заданный отдельным правилом EXE, по-прежнему может проксироваться целиком."
		}
	}
	return result
}
func hasBrowserEXERule(rules []Rule) bool {
	for _, r := range rules {
		switch strings.ToLower(filepath.Base(r.Path)) {
		case "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe", "waterfox.exe", "librewolf.exe", "tor.exe", "chromium.exe", "floorp.exe":
			return true
		}
	}
	return false
}
func recoverLostBrowserProxy() {
	if busy || active == nil || !active.browserLease || active.alive() || active.browserRecoveryAttempted {
		return
	}
	active.browserRecoveryAttempted = true
	finishStop(false)
}
