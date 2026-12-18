//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
)

var siteApplyCancel context.CancelFunc // Owned only by the window thread.
var siteApplyStopRequested bool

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
	out := siteRuleBaseline{}
	id := globalServer(previous)
	if id == "" || globalServer(next) != id || !current.alive() || current.ports[id] == 0 || current.updateResumeFailed {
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
		f, err := appUpdateSavedFilterBaseline(path)
		if err != nil {
			return out, err
		}
		out.filter = &f
	} else if _, err := os.Lstat(journalPath()); !os.IsNotExist(err) {
		return out, errors.New("прежний сеанс сетевого фильтра требует восстановления")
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

type siteRuleApplyOps struct {
	preflight func() error
	stop      func(*coreRun) taskResult
	start     func(State) taskResult
	persist   func(State) error
	ready     func(*coreRun) bool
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

// The disk still contains previous until a tentative connection is ready.
// If anything fails, stop and clean up the tentative attempt before trying
// the previous routes. A manual stop or exit always takes precedence.
func applyConnectedSiteRules(current *coreRun, previous, next State, op siteRuleApplyOps) taskResult {
	cancelled := func(stopped bool) taskResult {
		return taskResult{stopped: stopped, msg: "Применение правил сайтов отменено; изменения не сохранены."}
	}
	if op.cancelled() {
		return cancelled(false)
	}
	if err := op.preflight(); err != nil {
		return taskResult{err: fmt.Errorf("Правила сайтов не изменены: %w", err)}
	}
	if op.cancelled() {
		return cancelled(false)
	}
	if r := op.stop(current); r.err != nil || !r.stopped {
		if r.err == nil {
			r.err = errors.New("прежний сеанс не остановился")
		}
		return taskResult{siteRecoveryNeeded: true, err: fmt.Errorf("Правила сайтов не изменены. Восстановление прежнего сеанса завершилось ошибкой: %w. Нажмите «Отключить».", r.err)}
	}

	rollback := func(attempt taskResult, cause error) taskResult {
		if attempt.run != nil || op.pending() {
			if r := op.stop(attempt.run); r.err != nil || !r.stopped {
				if r.err == nil {
					r.err = errors.New("не удалось остановить пробное подключение")
				}
				if attempt.run != nil {
					attempt.run.updateResumeFailed = true
				}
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
			return taskResult{stopped: true, run: r.run, err: fmt.Errorf("Изменения не сохранены. Не удалось завершить отключение: %w", cleanup.err)}
		}
		if err := op.readyError(r); err != nil {
			if r.run != nil {
				r.run.updateResumeFailed = true
			}
			r.err = fmt.Errorf("Изменения не сохранены: %v. Прежние правила остались в настройках, но подключение не восстановилось: %w", cause, err)
		} else {
			r.err = fmt.Errorf("Изменения не сохранены: %w. Подключение с прежними правилами восстановлено.", cause)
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
		return taskResult{stopped: true, newState: &next, msg: "Правила сайтов сохранены. Подключение отключено: активных правил больше нет."}
	}
	r := op.start(next)
	if err := op.readyError(r); err != nil {
		return rollback(r, err)
	}
	if op.cancelled() {
		return rollback(r, errors.New("применение отменено"))
	}
	if err := op.persist(next); err != nil {
		return rollback(r, fmt.Errorf("не удалось сохранить настройки: %w", err))
	}
	r.stopped = true
	r.newState = &next
	r.msg = "Правила сайтов сохранены. Выполнено переподключение к тому же серверу."
	if r.run.updateFallback != "" {
		r.msg += " Новый Xray не запустился; используется встроенное ядро."
	}
	return r
}

func startSiteRuleApply(current *coreRun, previous, next State) {
	ctx, cancel := context.WithCancel(context.Background())
	siteApplyCancel = cancel
	siteApplyStopRequested = false
	log("Применяем правила сайтов…")
	task(func() taskResult {
		var baseline siteRuleBaseline
		return applyConnectedSiteRules(current, previous, next, siteRuleApplyOps{
			preflight: func() (err error) {
				baseline, err = captureSiteRuleBaseline(current, previous, next)
				return err
			},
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
			pending: hasJournal,
			cancelled: func() bool {
				return ctx.Err() != nil || browserProxyShuttingDown.Load()
			},
		})
	})
}
