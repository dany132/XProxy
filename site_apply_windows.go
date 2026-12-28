//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
)

var siteApplyCancel context.CancelFunc // Owned only by the window thread.
var siteApplyStopRequested bool
var siteApplyOperation string // Active reconnect description, owned by the window thread.

func equalSiteRules(a, b SiteRules) bool {
	return a.Enabled == b.Enabled && a.AutoBrowser == b.AutoBrowser && a.Port == b.Port &&
		a.Password == b.Password && slices.Equal(a.Categories, b.Categories) &&
		slices.Equal(a.Domains, b.Domains) && slices.Equal(a.IPGroups, b.IPGroups)
}

func canEditSiteRules() bool {
	if busy || locked || exitRequested || browserProxyShuttingDown.Load() {
		return false
	}
	if active != nil {
		return active.alive() && !active.updateResumeFailed
	}
	return !hasJournal()
}

type siteRuleBaseline struct {
	browser *browserProxyState
	filter  *appUpdateFilterBaseline
}

// Hold the same external-settings baseline for both attempts. In particular,
// never restart over Windows proxy or ProxiFyre settings another tool changed.
func captureSiteRuleBaseline(current *coreRun, previous, next State) (siteRuleBaseline, error) {
	if globalServer(previous) != globalServer(next) {
		return siteRuleBaseline{}, errors.New("выбранный сервер изменился")
	}
	return captureRouteRuleBaseline(current, previous, next)
}
func captureRouteRuleBaseline(current *coreRun, previous, next State) (siteRuleBaseline, error) {
	out := siteRuleBaseline{}
	id := globalServer(previous)
	if id == "" || !current.alive() || current.ports[id] == 0 || current.updateResumeFailed {
		return out, errors.New("прежнее подключение больше не активно")
	}
	if len(previous.Rules) != 0 {
		c, err := readFilterCheck()
		if err != nil || c.loadProblem() != "" {
			return out, errors.New("сетевой фильтр недоступен")
		}
		path, err := serviceConfig(c.filter)
		if err != nil {
			return out, err
		}
		f, err := activeRuleFilterBaseline(path)
		if err != nil {
			return out, err
		}
		out.filter = &f
	} else if _, err := os.Lstat(journalPath()); !os.IsNotExist(err) {
		return out, errors.New("прежний сеанс сетевого фильтра требует восстановления")
	} else if len(next.Rules) != 0 {
		f, err := appUpdateCurrentFilterBaseline()
		if err != nil {
			return out, err
		}
		out.filter = &f
	}
	if previous.Sites.Enabled && previous.Sites.AutoBrowser {
		t := liveBrowserTxn()
		j, err := t.journal.load()
		currentValue, currentErr := t.backend.current()
		if !current.browserLease || err != nil || j == nil || currentErr != nil || currentValue != j.Applied {
			return out, errors.New("параметры прокси Windows изменились или требуют восстановления")
		}
		out.browser = &j.Before
	} else {
		if hasBrowserProxyJournal() {
			return out, errors.New("прежние параметры прокси Windows требуют восстановления")
		}
		if next.Sites.Enabled && next.Sites.AutoBrowser {
			// Preflight while the app-only connection is still running.
			if err := preflightBrowserProxy(); err != nil {
				return out, err
			}
			currentValue, err := (winInetBrowserProxy{}).current()
			if err != nil {
				return out, err
			}
			out.browser = &currentValue
		}
	}
	return out, nil
}

// Before restoring Windows proxy or stopping anything, ensure the running
// ProxiFyre config still belongs to this session. recoverSession checks again
// at the write boundary, preserving legitimate normalization and legacy WALs.
func activeRuleFilterBaseline(path string) (appUpdateFilterBaseline, error) {
	raw, err := appUpdateReadLocal(journalPath(), 16<<20)
	if err != nil {
		return appUpdateFilterBaseline{}, fmt.Errorf("не удалось прочитать журнал сетевого фильтра: %w", err)
	}
	defer clear(raw)
	var j journal
	if json.Unmarshal(raw, &j) != nil || !strings.EqualFold(j.ConfigPath, path) || j.NewHash == "" {
		return appUpdateFilterBaseline{}, errors.New("журнал сетевого фильтра не соответствует текущему сеансу")
	}
	defer clear(j.Old)
	live, err := appUpdateReadLocal(path, 16<<20)
	if err != nil {
		return appUpdateFilterBaseline{}, fmt.Errorf("не удалось проверить текущие настройки сетевого фильтра: %w", err)
	}
	defer clear(live)
	normalized := comparableFilterConfig(live)
	if (normalized == nil || hash(normalized) != j.NormalizedHash) && !matchesSessionConfig(path, live, j.NewHash) {
		return appUpdateFilterBaseline{}, errors.New("настройки сетевого фильтра изменились извне")
	}
	return appUpdateFilterDigest(path, j.OldExists, j.Old), nil
}

type siteRuleApplyOps struct {
	preflight func() error
	stop      func(*coreRun) taskResult
	start     func(State) taskResult
	persist   func(State) error
	ready     func(*coreRun) bool
	verify    func(State, *coreRun) error // Optional candidate-only route check.
	pending   func() bool
	cancelled func() bool
}

func (op siteRuleApplyOps) readyError(r taskResult) error {
	if r.err != nil {
		return r.err
	}
	if r.run == nil || !op.ready(r.run) {
		return errors.New("новый сеанс не запустился")
	}
	return nil
}

type ruleChangeLabels struct {
	unchanged, cancelled, committed, disconnected string
}

func applyConnectedSiteRules(current *coreRun, previous, next State, op siteRuleApplyOps) taskResult {
	return applyConnectedRouteRules(current, previous, next, op, ruleChangeLabels{
		unchanged:    "Правила сайтов не изменены",
		cancelled:    "Применение правил сайтов отменено; изменения не сохранены.",
		committed:    "Правила сайтов сохранены. Выполнено переподключение к тому же серверу.",
		disconnected: "Правила сайтов сохранены. Подключение отключено: активных правил больше нет.",
	})
}

// The disk still contains previous until a tentative connection is ready.
// If anything fails, stop and clean up the tentative attempt before trying
// the previous routes. A manual stop or exit always takes precedence.
func applyConnectedRouteRules(current *coreRun, previous, next State, op siteRuleApplyOps, labels ruleChangeLabels) taskResult {
	var incident [8]byte
	if current != nil && current.diagnosticSession != ([8]byte{}) {
		incident = newDiagIncident()
	}
	record := func(kind diagKind, code diagCode, r *coreRun) {
		if incident == ([8]byte{}) {
			return
		}
		var session [8]byte
		if r != nil {
			session = r.diagnosticSession
		}
		recordSessionDiagnostic(kind, code, diagNoTransport, diagRouteUnknown, session, incident)
	}
	cancelled := func(stopped bool) taskResult {
		record(diagRouteCancelled, diagCancelled, current)
		return taskResult{stopped: stopped, msg: labels.cancelled}
	}
	if op.cancelled() {
		return cancelled(false)
	}
	checkErr := op.preflight()
	if op.cancelled() {
		return cancelled(false)
	}
	if checkErr != nil {
		record(diagRouteApplyFailed, diagUnknown, current)
		return taskResult{err: fmt.Errorf("%s: %w", labels.unchanged, checkErr)}
	}
	if r := op.stop(current); r.err != nil || !r.stopped {
		if r.err == nil {
			r.err = errors.New("прежний сеанс не остановился")
		}
		record(diagRouteRollbackFailed, diagUnknown, current)
		return taskResult{siteRecoveryNeeded: true, err: fmt.Errorf("%s. Восстановление прежнего сеанса завершилось ошибкой: %w. Нажмите «Отключить».", labels.unchanged, r.err)}
	}

	rollback := func(attempt taskResult, cause error) taskResult {
		if !op.cancelled() {
			record(diagRouteApplyFailed, diagUnknown, attempt.run)
		}
		if attempt.run != nil || op.pending() {
			if r := op.stop(attempt.run); r.err != nil || !r.stopped {
				if r.err == nil {
					r.err = errors.New("не удалось остановить пробное подключение")
				}
				if attempt.run != nil {
					attempt.run.updateResumeFailed = true
				}
				record(diagRouteRollbackFailed, diagUnknown, attempt.run)
				return taskResult{stopped: true, run: attempt.run,
					err: fmt.Errorf("Изменения не сохранены: %v. Не удалось завершить восстановление: %w. Нажмите «Отключить».", cause, r.err)}
			}
		}
		if op.cancelled() {
			return cancelled(true)
		}
		r := op.start(previous)
		r.stopped = true
		if op.cancelled() && (r.run != nil || op.pending()) {
			cleanup := op.stop(r.run)
			if cleanup.err == nil && cleanup.stopped {
				return cancelled(true)
			}
			if cleanup.err == nil {
				cleanup.err = errors.New("прежний сеанс не остановился")
			}
			if r.run != nil {
				r.run.updateResumeFailed = true
			}
			record(diagRouteCancelled, diagCancelled, current)
			record(diagRouteRollbackFailed, diagUnknown, r.run)
			return taskResult{stopped: true, run: r.run, err: fmt.Errorf("Изменения не сохранены. Не удалось завершить отключение: %w", cleanup.err)}
		}
		if err := op.readyError(r); err != nil {
			if r.run != nil {
				r.run.updateResumeFailed = true
			}
			record(diagRouteRollbackFailed, diagUnknown, r.run)
			r.err = fmt.Errorf("Изменения не сохранены: %v. Прежние правила остались в настройках, но подключение не восстановилось: %w", cause, err)
		} else {
			record(diagRouteRollbackSucceeded, diagUnknown, r.run)
			r.err = fmt.Errorf("Изменения не сохранены: %w. Прежний сеанс восстановлен локально; доступность сервера отдельно не проверялась.", cause)
		}
		return r
	}

	if op.cancelled() {
		return cancelled(true)
	}
	if !next.hasRoutes() {
		if err := op.persist(next); err != nil {
			return rollback(taskResult{}, fmt.Errorf("не удалось сохранить настройки: %w", err))
		}
		record(diagRouteApplied, diagUnknown, current)
		return taskResult{stopped: true, newState: &next, msg: labels.disconnected}
	}
	r := op.start(next)
	if err := op.readyError(r); err != nil {
		return rollback(r, err)
	}
	if op.cancelled() {
		return rollback(r, errors.New("применение отменено"))
	}
	if op.verify != nil {
		if err := op.verify(next, r.run); err != nil {
			return rollback(r, err)
		}
		if op.cancelled() {
			return rollback(r, errors.New("применение отменено"))
		}
	}
	if err := op.persist(next); err != nil {
		return rollback(r, fmt.Errorf("не удалось сохранить настройки: %w", err))
	}
	r.stopped = true
	r.newState = &next
	r.msg = labels.committed
	record(diagRouteApplied, diagUnknown, r.run)
	if r.run.updateFallback != "" {
		r.msg += " Новый Xray не запустился; используется встроенное ядро."
	}
	return r
}

func startSiteRuleApply(current *coreRun, previous, next State) {
	ctx, cancel := context.WithCancel(context.Background())
	siteApplyCancel = cancel
	siteApplyStopRequested = false
	siteApplyOperation = "Применяем правила сайтов…"
	log(siteApplyOperation)
	task(func() taskResult {
		var baseline siteRuleBaseline
		op := ruleSessionApplyOps(ctx, &baseline)
		op.preflight = func() (err error) {
			baseline, err = captureSiteRuleBaseline(current, previous, next)
			return err
		}
		return applyConnectedSiteRules(current, previous, next, op)
	})
}

// All reconnect attempts share this external-settings baseline. The start path
// checks it again immediately before writing WinINet or ProxiFyre settings.
func ruleSessionApplyOps(ctx context.Context, baseline *siteRuleBaseline) siteRuleApplyOps {
	return siteRuleApplyOps{
		stop: func(r *coreRun) taskResult { return stopCurrentSession(r, false) },
		start: func(s State) taskResult {
			if hasJournal() || browserProxyShuttingDown.Load() {
				return taskResult{err: errors.New("настройки прежнего сеанса требуют восстановления")}
			}
			var expected *browserProxyState
			if s.Sites.Enabled && s.Sites.AutoBrowser {
				expected = baseline.browser
			}
			return startConnectionsExisting(s, expected, baseline.filter)
		},
		persist: saveState,
		ready:   func(r *coreRun) bool { return r.alive() },
		verify:  func(s State, r *coreRun) error { return verifyAppliedRouteOwnership(s, r, *baseline) },
		pending: hasJournal,
		cancelled: func() bool {
			return ctx.Err() != nil || browserProxyShuttingDown.Load()
		},
	}
}

// The UI integration can supply the optional real-route diagnostic. Without
// opt-in the regular switch performs local preflight only and makes no probes
// to an outside service. Snapshot the option on the window thread.
var selectedRuleRouteProbeSnapshot = func() func(context.Context, int) bool {
	if prefs.CheckRoute {
		return probeSelectedHTTPS
	}
	return nil
}

func sameRouteApplyOptional[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func preflightProgramRuleCandidate(ctx context.Context, s State, probe func(context.Context, int) bool) error {
	if !s.hasRoutes() {
		return nil
	}
	id := globalServer(s)
	if id == "" || s.SelectedProfileID != id {
		return errors.New("выбранный сервер недоступен в настройках")
	}
	s = withGlobalServer(s, id)
	var err error
	s, err = resolveStateProgramRules(s, windowsProgramRuleResolver()).effectiveAvailable(s)
	if err != nil {
		return err
	}
	// A legacy manual site listener may still occupy the user's fixed port.
	// The preview binds an ephemeral local port instead; the actual connection
	// must subsequently bind the saved port to be accepted.
	if s.Sites.Enabled && !s.Sites.AutoBrowser {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return errors.New("временный локальный порт недоступен")
		}
		s.Sites.Port = l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// This just prepares an isolated Xray on new loopback ports. No persistent
	// settings, Windows proxy, driver, or filter service are touched.
	preview, _, err := startCoreWithMode(s, []string{id}, [8]byte{}, true)
	if err != nil {
		return err
	}
	defer preview.stop()
	if err := ctx.Err(); err != nil {
		return err
	}
	if probe != nil && !probe(ctx, preview.ports[id]) {
		return errors.New("проверочный HTTPS-запрос через выбранный сервер не прошёл")
	}
	if !preview.alive() {
		return errors.New("пробное ядро Xray остановилось")
	}
	return ctx.Err()
}

func verifyAppliedRouteOwnership(s State, r *coreRun, before siteRuleBaseline) error {
	// This is an ownership check, not an external network request. Recheck
	// at commit after optional HTTPS, rather than trusting an old lease bit.
	after, err := captureRouteRuleBaseline(r, s, s)
	if err != nil {
		return err
	}
	if len(s.Rules) != 0 && !sameRouteApplyOptional(before.filter, after.filter) {
		return errors.New("параметры сетевого фильтра изменились перед сохранением")
	}
	if s.Sites.Enabled && s.Sites.AutoBrowser &&
		(!sameRouteApplyOptional(before.browser, after.browser) || !observeBrowserLease(liveBrowserTxn(), r.sitePort)) {
		return errors.New("параметры прокси Windows изменились перед сохранением")
	}
	return nil
}

func startProgramRuleApply(current *coreRun, previous, next State, msg, path string) {
	ctx, cancel := context.WithCancel(context.Background())
	siteApplyCancel = cancel
	siteApplyStopRequested = false
	siteApplyOperation = "Применяем настройки подключения…"
	log(siteApplyOperation)
	var probe func(context.Context, int) bool
	if globalServer(previous) != globalServer(next) {
		probe = selectedRuleRouteProbeSnapshot()
	}
	task(func() taskResult {
		var baseline siteRuleBaseline
		op := ruleSessionApplyOps(ctx, &baseline)
		op.preflight = func() error {
			var err error
			baseline, err = captureRouteRuleBaseline(current, previous, next)
			if err != nil {
				return err
			}
			if err := preflightProgramRuleCandidate(ctx, next, probe); err != nil {
				return err
			}
			// Do not tear down the old connection if someone changed settings while
			// Xray or the opt-in route check was running.
			after, err := captureRouteRuleBaseline(current, previous, next)
			if err != nil {
				return err
			}
			if !sameRouteApplyOptional(baseline.filter, after.filter) || !sameRouteApplyOptional(baseline.browser, after.browser) {
				return errors.New("параметры сетевого фильтра или прокси Windows изменились")
			}
			return nil
		}
		op.verify = func(s State, r *coreRun) error {
			port := r.ports[s.SelectedProfileID]
			if port == 0 || !socksReady(port) ||
				(s.Sites.Enabled && s.Sites.AutoBrowser && !r.browserLease) {
				return errors.New("новый сеанс не готов")
			}
			if probe != nil && !probe(ctx, port) {
				return errors.New("проверочный HTTPS-запрос через новый сеанс не прошёл")
			}
			if !r.alive() {
				return errors.New("новое ядро Xray остановилось")
			}
			return verifyAppliedRouteOwnership(s, r, baseline)
		}
		committed := msg + " · новый сеанс запущен локально; сервер отдельно не проверялся"
		if probe != nil {
			committed = msg + " · HTTPS через новый сеанс подтверждён"
		}
		result := applyConnectedRouteRules(current, previous, next, op, ruleChangeLabels{
			unchanged:    "Настройки подключения не изменены",
			cancelled:    "Изменение подключения отменено; настройки не сохранены.",
			committed:    committed,
			disconnected: msg + " · подключение отключено: активных правил больше нет.",
		})
		if result.newState != nil {
			result.selectPath = path
		}
		return result
	})
}
