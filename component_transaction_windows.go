//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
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
	return !locked && !busy && !exitRequested && !componentCheckPending &&
		appUpdateDownloadCancel == nil && appUpdateStopping == nil && !pendingUpdateStartupCopy.pending() &&
		!browserProxyShuttingDown.Load() && !filterComponentUpdatePending() &&
		(active != nil && active.alive() && !active.updateResumeFailed || active == nil && !hasJournal())
}

func startComponentInstall() {
	if !componentInstallAllowed() {
		return
	}
	prompt := "Скачать, проверить и установить доступные обновления Xray, GeoSite / GeoIP и ProxiFyre?\n\nКаталоги обновляются вместе с Xray. Драйвер Windows и сторонние установки не заменяются."
	if active != nil {
		prompt += "\n\nСначала XProxy подготовит файлы. Затем соединение на время прервётся: некоторые программы могут выйти в сеть напрямую, поскольку блокировки трафика нет. Текущие звонки могут оборваться."
	}
	if message(prompt, 0x124) != 6 || !componentInstallAllowed() {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	current, saved := active, cloneState()
	gate := &componentPreparationGate{}
	target := win
	componentInstallInProgress = true
	componentInstallGate = gate
	componentInstallCancel = cancel
	componentInstallOverviewStatus = "Подготовка проверенных пакетов…"
	componentOverviewResult = nil
	// Stop/Exit must cancel the worker, then apply their ordinary behaviour
	// after any tentative session has been stopped and files restored.
	siteApplyCancel = cancel
	siteApplyStopRequested = false
	siteApplyOperation = "Обновляем компоненты…"
	log(siteApplyOperation)
	task(func() taskResult { return runComponentInstall(ctx, current, saved, gate, target) })
}

func finishComponentInstallUI(result taskResult) {
	if !componentInstallInProgress {
		return
	}
	componentInstallInProgress = false
	componentInstallGate = nil
	componentInstallCancel = nil // The regular task result path cancels siteApplyCancel.
	componentInstallOverviewStatus = result.msg
	if result.err != nil {
		componentInstallOverviewStatus = "Обновление не завершено. Подробности в журнале."
	}
	if result.err == nil && result.msg == "" {
		componentInstallOverviewStatus = "Обновление завершено. Можно проверить версии."
	}
	renderComponentOverview()
}

func cancelComponentInstallFromOverview() {
	if componentInstallCancel != nil && componentInstallGate != nil && componentInstallGate.cancelPreparation() {
		componentInstallCancel()
		componentInstallOverviewStatus = "Отмена обновления…"
		renderComponentOverview()
	}
}

func runComponentInstall(ctx context.Context, current *coreRun, saved State, gate *componentPreparationGate, target uintptr) taskResult {
	cancelled := func() bool {
		return ctx.Err() != nil || browserProxyShuttingDown.Load() || gate.phase.Load() == componentPhaseCancelled
	}
	if cancelled() {
		return taskResult{msg: "Обновление компонентов отменено."}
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
	probeCtx, cancelProbe := context.WithTimeout(ctx, 15*time.Second)
	client := githubComponentClient(false)
	xrayOffers := make(chan componentUpdate, 1)
	go func() { xrayOffers <- getComponentUpdate(probeCtx, client, xrayRepo, coreVersionForUpdate()) }()
	var notes []string
	var filter componentUpdate
	filterService, filterPresent, serviceErr := inspectService(svcName)
	switch {
	case serviceErr != nil:
		notes = append(notes, "состояние ProxiFyre не подтверждено")
	case !filterPresent:
		notes = append(notes, "ProxiFyre ещё не установлен")
	case current == nil || baseline.filter == nil || len(saved.Rules) == 0:
		// Commit only after the actual candidate service can be exercised
		// by reopening the same filtered-program session.
		notes = append(notes, "для обновления ProxiFyre с проверкой запуска сначала подключите правило программы")
	default:
		version, owned := managedFilterVersionForUpdate(filterService)
		if !owned {
			notes = append(notes, "сторонняя установка ProxiFyre оставлена без изменений")
		} else if version == "" {
			notes = append(notes, "ProxiFyre пропущен: текущая установка требует проверки или восстановления")
		} else {
			var err error
			filter, err = officialFilterZip(probeCtx, client, version)
			if err != nil {
				filter = componentUpdate{}
				notes = append(notes, "ProxiFyre пропущен: "+err.Error())
			}
		}
	}
	xray := <-xrayOffers
	cancelProbe()
	if cancelled() {
		return taskResult{msg: "Обновление компонентов отменено."}
	}
	switch {
	case xray.Issue != "":
		notes = append(notes, "Xray пропущен: "+xray.Issue)
	case xray.Found && !xray.installable():
		notes = append(notes, "Xray пропущен: нет проверяемого пакета Windows x64")
	}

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
		candidate, err := prepareComponentCore(ctx, xray, saved.Sites)
		if cancelled() {
			if candidate != nil {
				candidate.Discard()
			}
			return taskResult{msg: "Обновление компонентов отменено."}
		}
		if err != nil {
			return taskResult{err: fmt.Errorf("Xray, GeoSite и GeoIP не подготовлены; подключение не менялось: %w", err)}
		}
		if candidate == nil {
			return taskResult{err: errors.New("Xray не подготовлен; подключение не менялось")}
		}
		steps = append(steps, componentUpdateStep{
			name:     "Xray " + xray.Latest + " (GeoSite и GeoIP)",
			activate: candidate.Activate, rollback: candidate.Rollback,
			commit: candidate.Commit, discard: candidate.Discard,
			verify: func() error { return candidate.Verify(live) },
		})
	}
	if filter.Found {
		candidate, err := stageFilterComponentUpdateContext(ctx, filter)
		if cancelled() {
			if candidate != nil {
				candidate.discard()
			}
			return taskResult{msg: "Обновление компонентов отменено."}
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
			name: "ProxiFyre " + filter.Latest, activate: candidate.activate,
			rollback: candidate.rollback, commit: candidate.commit, discard: candidate.discard,
		})
	}
	if len(steps) == 0 {
		// Restore only a missing baseline catalog set when disconnected.
		// This fixed/pinned bootstrap never overwrites an active Xray.
		if current == nil && !hasJournal() && !cancelled() && !xray.Found {
			dir := filepath.Dir(coreExe())
			if _, selected, ok := selectedCoreUpdate(); ok {
				dir = filepath.Dir(selected)
			}
			if componentGeoFileState(dir, "geosite.dat", maxSiteCatalogBytes) == "Не подготовлен" ||
				componentGeoFileState(dir, "geoip.dat", maxGeoIPCatalogBytes) == "Не подготовлен" {
				geoCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
				catalog := prepareSiteCatalogs(geoCtx)
				cancel()
				if cancelled() {
					return taskResult{msg: "Обновление компонентов отменено."}
				}
				if catalog.err != nil {
					notes = append(notes, "каталоги не подготовлены: "+catalog.err.Error())
				} else {
					notes = append(notes, "каталоги GeoSite и GeoIP подготовлены")
				}
			}
		}
		msg := "Нет подтверждённых обновлений для автоматической установки."
		if len(notes) != 0 {
			msg += " " + strings.Join(notes, "; ") + "."
		}
		return taskResult{msg: msg}
	}
	hooks := componentTransactionHooks{
		cancelled: cancelled,
		preflight: func() error {
			if filterComponentUpdatePending() {
				return errors.New("сначала восстановите незавершённое обновление ProxiFyre")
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
		return taskResult{msg: "Обновление компонентов отменено."}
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
			result.msg = "Обновление компонентов отменено."
		} else {
			result.err = err
		}
		return result
	}
	names := make([]string, 0, len(steps))
	for _, step := range steps {
		names = append(names, step.name)
	}
	result.msg = "Компоненты обновлены: " + strings.Join(names, ", ") + "."
	if current != nil {
		result.msg += " Соединение с прежним сервером запущено и проверено локально."
	}
	if len(notes) != 0 {
		result.msg += " " + strings.Join(notes, "; ") + "."
	}
	return result
}
