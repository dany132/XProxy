//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// The UI owns these fields. The task worker only observes its context and
// captured state, never live UI state or the installed rules global.
var componentInstallInProgress bool
var componentInstallCancel context.CancelFunc
var componentInstallGate *componentPreparationGate

const wmComponentInstallPhase = 0x8069

var componentInstallOverviewStatus string

func componentInstallAllowed() bool {
	return !appLegacyCleanupExitRequested && !locked && !busy && !exitRequested && !componentCheckPending &&
		appUpdateDownloadCancel == nil && appUpdateStopping == nil && !pendingUpdateStartupCopy.pending() &&
		!browserProxyShuttingDown.Load() && !anyFilterComponentUpdatePending() &&
		(active != nil && active.alive() && !active.updateResumeFailed || active == nil && !hasJournal())
}

func anyFilterComponentUpdatePending() bool {
	if !runtimeWorkspaceReadable() {
		return false
	}
	return filterComponentUpdatePending() || externalFilterComponentUpdatePending()
}

func recoverPendingFilterComponentUpdates() error {
	ready, err := checkRuntimeWorkspace(false)
	if err != nil || !ready {
		return err
	}
	managed, external := filterComponentUpdatePending(), externalFilterComponentUpdatePending()
	if !managed && !external {
		return nil
	}
	observe := newComponentLifecycleObserver(recordComponentUpdateDiagnostic)
	switch {
	case managed && external:
		observe.emit(diagUpdateTransaction, diagUpdateRecovery, diagUpdateDeferred)
		return errors.New("обнаружены два незавершённых обновления ProxiFyre; автоматическое восстановление остановлено")
	case external:
		// In the external branch the updater deliberately does not run
		// another installer on an unverified journal.
		err := recoverExternalFilterComponentUpdate()
		if err != nil {
			observe.emit(diagUpdateExternalFilter, diagUpdateRecovery, diagUpdateDeferred)
		}
		return err
	default:
		return observe.perform(diagUpdateManagedFilter, diagUpdateRecovery, diagUpdateSucceeded, recoverFilterComponentUpdate)
	}
}

// The only entry point is the Components window. Its warning is already
// visible next to this explicit action; never start from launch/check alone.
var componentRate, componentETA atomic.Int32
var componentDownloadPercent, componentPreparingRow atomic.Int32
var componentSelectedRows componentInstallPlan

func componentChoice(plan componentInstallPlan, id int) componentInstallPlan {
	switch id {
	case idComponentOverviewCore:
		return componentInstallPlan{xray: plan.xray}
	case idComponentOverviewFilter:
		return componentInstallPlan{filter: plan.filter, externalFilter: plan.externalFilter}
	case idComponentOverviewInstall:
		return plan
	}
	return componentInstallPlan{}
}
func startComponentInstall(plan componentInstallPlan, id int) {
	owner, current := componentOverviewWindow, active
	if owner == 0 || call("IsWindowVisible", owner) == 0 || componentOverviewWarnedRun != current ||
		!componentInstallAllowed() || !plan.available() || plan != componentOverviewRenderedPlan ||
		componentPlanForOverview(componentOverviewResult, componentOverviewHasFilterSession()) != plan {
		renderComponentOverview()
		return
	}
	plan = componentChoice(plan, id)
	if !plan.available() {
		return
	}
	componentSelectedRows = plan
	componentPreparingRow.Store(0)
	componentDownloadPercent.Store(-1)
	ctx, cancel := context.WithCancel(context.Background())
	saved := cloneState()
	gate := &componentPreparationGate{}
	target := win
	ctx = context.WithValue(ctx, transferStatsKey{}, func(bytes, left int64, elapsed time.Duration) {
		if elapsed < time.Second || bytes <= 0 {
			componentRate.Store(0)
			componentETA.Store(0)
			return
		}
		rate := float64(bytes) / elapsed.Seconds()
		componentRate.Store(int32(rate / 1024))
		componentETA.Store(int32(float64(left) / rate))
	})
	ctx = context.WithValue(ctx, downloadCallbackKey{}, func(p int32) {
		if componentDownloadPercent.Swap(p) != p {
			call("PostMessageW", target, wmComponentInstallPhase, 0, 0)
		}
	})
	componentInstallInProgress = true
	componentInstallGate = gate
	componentInstallCancel = cancel
	componentInstallOverviewStatus = "Подготовка проверенных пакетов…"
	// Stop/Exit must cancel the worker, then apply their ordinary behaviour
	// after any tentative session has been stopped and files restored.
	siteApplyCancel = cancel
	siteApplyStopRequested = false
	siteApplyOperation = "Обновляем компоненты…"
	if current != nil {
		componentInstallOverviewStatus = "Загрузка через XProxy. После проверки пакетов соединение перезапустится."
		siteApplyOperation = componentInstallOverviewStatus
	}
	log(siteApplyOperation)
	checkHTTPS := prefs.CheckRoute
	task(func() taskResult { return runComponentInstall(ctx, current, saved, gate, target, plan, checkHTTPS) })
	renderComponentOverview()
}

func finishComponentInstallUI(result taskResult) bool {
	if !componentInstallInProgress {
		return false
	}
	componentInstallInProgress = false
	componentInstallGate = nil
	componentInstallCancel = nil  // The regular task result path cancels siteApplyCancel.
	componentOverviewResult = nil // Never allow a second install from the consumed offer.
	componentInstallOverviewStatus = result.msg
	if result.err != nil {
		componentInstallOverviewStatus = "Обновление не завершено: " + strings.ReplaceAll(result.err.Error(), "\n", "\r\n")
	}
	if result.err == nil && result.msg == "" {
		componentInstallOverviewStatus = "Обновление завершено. Можно проверить версии."
	}
	if result.err == nil && result.componentResumeReady && componentOverviewWindow != 0 && !exitRequested {
		// Show the actually installed versions after the successful restart;
		// never reuse the pre-update offer or report the intended version.
		startComponentUpdateCheck(true)
	} else {
		renderComponentOverview()
	}
	return result.err == nil && componentOverviewWindow != 0
}

func cancelComponentInstallFromOverview() {
	if componentInstallCancel != nil && componentInstallGate != nil && componentInstallGate.cancelPreparation() {
		componentInstallCancel()
		componentInstallOverviewStatus = "Отмена обновления…"
		renderComponentOverview()
	}
}

func runComponentInstall(ctx context.Context, current *coreRun, saved State, gate *componentPreparationGate, target uintptr, plan componentInstallPlan, checkHTTPS bool) taskResult {
	if err := requireRuntimeWorkspace(); err != nil {
		return taskResult{err: err}
	}
	observe := newComponentLifecycleObserver(recordComponentUpdateDiagnostic)
	ctx = withComponentLifecycle(ctx, observe)
	observe.emit(diagUpdateTransaction, diagUpdatePreflight, diagUpdateStarted)
	outcome := diagUpdateFailed
	defer func() { observe.emit(diagUpdateTransaction, diagUpdateCompleted, outcome) }()
	cancelResult := func() taskResult {
		outcome = diagUpdateCancelled
		return taskResult{msg: "Обновление компонентов отменено."}
	}
	cancelled := func() bool {
		return ctx.Err() != nil || browserProxyShuttingDown.Load() || gate.phase.Load() == componentPhaseCancelled
	}
	if cancelled() {
		return cancelResult()
	}
	var baseline siteRuleBaseline
	routeDigest, err := appUpdateRouteDigest("component-update", saved, nil, nil)
	if err != nil {
		return taskResult{err: errors.New("не удалось подтвердить снимок текущих настроек")}
	}
	checkSavedState := func() error {
		disk, loadErr := loadState()
		if loadErr != nil {
			return errors.New("не удалось подтвердить сохранённые настройки")
		}
		now, hashErr := appUpdateRouteDigest("component-update", disk, nil, nil)
		if hashErr != nil || now != routeDigest {
			return errors.New("сохранённые настройки изменились во время обновления")
		}
		return nil
	}
	selectedBinary := func() string {
		if _, selected, ok := selectedCoreUpdate(); ok {
			return filepath.Clean(selected)
		}
		return filepath.Clean(coreExe())
	}
	var oldBinary string
	if current != nil {
		if current.cmd == nil || current.cmd.Path == "" {
			return taskResult{err: errors.New("не удалось подтвердить путь запущенного Xray")}
		}
		port := current.ports[globalServer(saved)]
		if !current.alive() || port < 1 || port > 65535 {
			return taskResult{err: errors.New("У выбранного сервера нет активного SOCKS-порта. Загрузка остановлена, подключение не менялось.")}
		}
		ctx = context.WithValue(ctx, componentPortKey{}, port)
		oldBinary = filepath.Clean(current.cmd.Path)
		if !strings.EqualFold(oldBinary, selectedBinary()) {
			return taskResult{err: errors.New("запущенное ядро Xray отличается от выбранного; сначала отключите XProxy и проверьте выбранное ядро")}
		}
		baseline, err = captureRouteRuleBaseline(current, saved, saved)
		if err != nil {
			return taskResult{err: fmt.Errorf("сначала восстановите прежний сеанс: %w", err)}
		}
		if err := checkSavedState(); err != nil {
			return taskResult{err: err}
		}
	}
	// Use precisely the versions and digest the user saw. The stagers
	// independently recheck source, installed version and package bytes.
	xray, filter, externalFilter := plan.xray, plan.filter, plan.externalFilter
	filterSession := current != nil && baseline.filter != nil && len(saved.Rules) != 0
	if !plan.available() || xray.Found && !verifiedComponentCoreOffer(xray) ||
		filter.Found && (!validFilterZipMetadata(filter) || !filterSession || externalFilter.Found) ||
		externalFilter.Found && (!externalFilterOffer(externalFilter) || !filterSession || !externalFilterBundleEligible()) {
		observe.emit(diagUpdateTransaction, diagUpdatePreflight, diagUpdateBlocked)
		return taskResult{err: errors.New("предложение или сеанс изменились; повторите проверку компонентов")}
	}
	observe.emit(diagUpdateTransaction, diagUpdatePreflight, diagUpdateVerified)

	var steps []componentUpdateStep
	defer func() {
		for _, step := range steps {
			if step.discard != nil {
				step.discard()
			}
		}
	}()
	var live = current
	var last taskResult
	var stopped, recoveryNeeded, sessionVerified bool
	if xray.installable() {
		componentPreparingRow.Store(1)
		call("PostMessageW", target, wmComponentInstallPhase, 0, 0)
		candidate, err := prepareComponentCore(ctx, xray, saved.Sites)
		if err == nil && candidate != nil && current != nil && !cancelled() {
			if err = candidate.testLiveConfig(ctx, current); err != nil {
				candidate.Discard()
				candidate = nil
			}
		}
		if cancelled() {
			if candidate != nil {
				candidate.Discard()
			}
			return cancelResult()
		}
		if err != nil {
			return taskResult{err: fmt.Errorf("Xray, GeoSite и GeoIP не подготовлены; подключение не менялось: %w", err)}
		}
		if candidate == nil {
			return taskResult{err: errors.New("Xray не подготовлен; подключение не менялось")}
		}
		steps = append(steps, componentUpdateStep{
			name: "Xray " + xray.Latest + " (GeoSite и GeoIP)", component: diagUpdateCore,
			activate: candidate.Activate, rollback: candidate.Rollback,
			commit: candidate.Commit, discard: candidate.Discard,
			verify: func() error { return candidate.Verify(live) },
		})
	}
	if filter.Found {
		componentPreparingRow.Store(2)
		call("PostMessageW", target, wmComponentInstallPhase, 0, 0)
		candidate, err := stageFilterComponentUpdateContext(ctx, filter)
		if cancelled() {
			if candidate != nil {
				candidate.discard()
			}
			return cancelResult()
		}
		if err != nil {
			return taskResult{err: fmt.Errorf("ProxiFyre не подготовлен; подключение не менялось: %w", err)}
		}
		if candidate == nil {
			return taskResult{err: errors.New("ProxiFyre не подготовлен; подключение не менялось")}
		}
		// Commit ProxiFyre last. The earlier, durable Xray selection is
		// still reversible if the final commit fails.
		steps = append(steps, componentUpdateStep{
			name: "ProxiFyre " + filter.Latest, component: diagUpdateManagedFilter, activate: candidate.activate,
			rollback: candidate.rollback, commit: candidate.commit, discard: candidate.discard,
		})
	}
	if externalFilter.Found {
		componentPreparingRow.Store(2)
		call("PostMessageW", target, wmComponentInstallPhase, 0, 0)
		candidate, err := stageExternalFilterComponentUpdate(ctx, externalFilter)
		if cancelled() {
			if candidate != nil {
				candidate.discard()
			}
			return cancelResult()
		}
		if err != nil {
			return taskResult{err: fmt.Errorf("установщик ProxiFyre не подготовлен; подключение не менялось: %w", err)}
		}
		if candidate == nil {
			return taskResult{err: errors.New("установщик ProxiFyre не подготовлен; подключение не менялось")}
		}
		steps = append(steps, componentUpdateStep{
			name: "ProxiFyre " + externalFilter.Latest + " (установщик издателя)", component: diagUpdateExternalFilter,
			activate: candidate.activate, rollback: candidate.rollback, commit: candidate.commit, discard: candidate.discard,
		})
	}
	hooks := componentTransactionHooks{
		cancelled: cancelled,
		observe:   observe,
		preflight: func() error {
			if anyFilterComponentUpdatePending() {
				return errors.New("сначала восстановите незавершённое обновление ProxiFyre")
			}
			if externalFilter.Found && !externalFilterBundleEligible() {
				observe.emit(diagUpdateExternalFilter, diagUpdateCompatibility, diagUpdateBlocked)
				return errors.New("отдельная установка ProxiFyre изменилась во время подготовки")
			}
			if filter.Found {
				if err := checkManagedFilterCompatibilityContext(ctx, filter.Latest); err != nil {
					return err
				}
			}
			if current == nil {
				if hasJournal() {
					return errors.New("появился незавершённый сеанс")
				}
				return nil
			}
			if err := checkSavedState(); err != nil {
				return err
			}
			if !strings.EqualFold(oldBinary, selectedBinary()) {
				return errors.New("выбранное ядро Xray изменилось во время скачивания")
			}
			after, err := captureRouteRuleBaseline(current, saved, saved)
			if err != nil {
				return err
			}
			if !sameRouteApplyOptional(baseline.filter, after.filter) || !sameRouteApplyOptional(baseline.browser, after.browser) {
				return errors.New("Windows-прокси или параметры сетевого фильтра изменились во время скачивания")
			}
			return nil
		},
		stop: func() error {
			if live == nil && !hasJournal() {
				return nil
			}
			r := stopCurrentSession(live, false)
			sessionVerified = false
			if r.err != nil || !r.stopped {
				recoveryNeeded = live != nil
				if r.err == nil {
					r.err = errors.New("сеанс не остановился")
				}
				return r.err
			}
			stopped, recoveryNeeded, live = true, false, nil
			return nil
		},
		start: func() error {
			if hasJournal() || browserProxyShuttingDown.Load() {
				return errors.New("настройки прежнего сеанса требуют восстановления")
			}
			if err := checkSavedState(); err != nil {
				return err
			}
			last = startConnectionsExisting(saved, baseline.browser, baseline.filter)
			live = last.run
			if last.err != nil {
				return last.err
			}
			if live == nil || !live.alive() {
				return errors.New("ядро не запустилось")
			}
			return nil
		},
		verify: func() error {
			if live == nil || !live.alive() {
				return errors.New("сеанс не запустился")
			}
			if componentCoreOverride.Load() == nil &&
				(live.cmd == nil || !strings.EqualFold(filepath.Clean(live.cmd.Path), oldBinary)) {
				return errors.New("не запустилась прежняя версия Xray")
			}
			if err := checkSavedState(); err != nil {
				return err
			}
			if e := verifyAppliedRouteOwnership(saved, live, baseline); e != nil {
				return e
			}
			sessionVerified = true
			return nil
		},
	}
	if !gate.beginSwitch() || cancelled() {
		return cancelResult()
	}
	call("PostMessageW", target, wmComponentInstallPhase, 0, 0)
	err = applyComponentTransaction(steps, current != nil, hooks)
	result := taskResult{stopped: stopped, siteRecoveryNeeded: recoveryNeeded}
	if stopped {
		result.run, result.programPaths = live, last.programPaths
	}
	result.componentResumeReady = stopped && sessionVerified && !recoveryNeeded
	if err != nil {
		if err == errComponentUpdateCancelled {
			outcome = diagUpdateCancelled
			result.msg = "Обновление компонентов отменено."
		} else {
			// A joined cancellation and failed recovery is not a successful
			// cancellation. Individual stages describe the actual causes.
			if errors.Is(err, errExternalFilterReboot) {
				outcome = diagUpdateRebootRequired
			}
			result.err = err
		}
		return result
	}
	outcome = diagUpdateSucceeded
	names := make([]string, 0, len(steps))
	for _, step := range steps {
		names = append(names, step.name)
	}
	result.msg = "Компоненты обновлены: " + strings.Join(names, ", ") + "."
	if current != nil {
		result.msg += " Соединение с прежним сервером запущено и проверено локально."
		if checkHTTPS && live != nil && live.ports[globalServer(saved)] > 0 {
			if probeSelectedHTTPS(ctx, live.ports[globalServer(saved)]) {
				result.msg += " HTTPS через выбранный сервер работает."
			} else {
				result.msg += " Проверка HTTPS через выбранный сервер не прошла. Проверьте доступность сервера."
			}
		}
	}
	return result
}
