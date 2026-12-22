package main

import (
	"errors"
	"fmt"
	"sync/atomic"
)

var errComponentUpdateCancelled = errors.New("обновление компонентов отменено")

// Download cancellation wins before the switch, or has no effect after it.
// The ordinary Stop/Exit path has its own independent session cancellation.
type componentPreparationGate struct{ phase atomic.Uint32 }

const (
	componentPhasePreparing uint32 = iota
	componentPhaseSwitching
	componentPhaseCancelled
)

func (g *componentPreparationGate) cancelPreparation() bool {
	return g.phase.CompareAndSwap(componentPhasePreparing, componentPhaseCancelled)
}

func (g *componentPreparationGate) beginSwitch() bool {
	return g.phase.CompareAndSwap(componentPhasePreparing, componentPhaseSwitching)
}

// All packages are staged and verified before the first active-session stop.
// A step must support rollback after a partially failed activation; commit
// errors must leave rollback possible. Put irreversible cleanup last and do
// not report harmless cleanup failures as a failed commit.
type componentUpdateStep struct {
	name      string
	component diagUpdateComponent
	activate  func() error
	rollback  func() error
	commit    func() error
	verify    func() error
	discard   func()
}

type componentTransactionHooks struct {
	preflight func() error
	stop      func() error
	start     func() error
	verify    func() error
	cancelled func() bool
	observe   componentLifecycleObserver
}

// This stage is intentionally independent of Windows, files, downloads and
// UI. No caller may bring up the previous connection if its files could not
// be restored or the candidate may still own live system settings.
func applyComponentTransaction(steps []componentUpdateStep, wasActive bool, hooks componentTransactionHooks) error {
	cancelled := func() bool { return hooks.cancelled != nil && hooks.cancelled() }
	observe := hooks.observe
	session := func(stage diagUpdateStage, success diagUpdateResult, fn func() error) error {
		return observe.perform(diagUpdateTransaction, stage, success, fn)
	}
	if cancelled() {
		return errComponentUpdateCancelled
	}
	if len(steps) == 0 {
		return nil
	}
	if wasActive && (hooks.stop == nil || hooks.start == nil) {
		return errors.New("не заданы операции управления текущим сеансом")
	}
	for _, step := range steps {
		if step.activate == nil || step.rollback == nil {
			return errors.New("не задана обратимая операция установки компонента")
		}
	}
	if hooks.preflight != nil {
		if err := session(diagUpdatePreflight, diagUpdateVerified, hooks.preflight); err != nil {
			return fmt.Errorf("прежний сеанс не изменён: %w", err)
		}
	}
	if cancelled() {
		return errComponentUpdateCancelled
	}
	if wasActive {
		if err := session(diagUpdateStopPrevious, diagUpdateSucceeded, hooks.stop); err != nil {
			return fmt.Errorf("компоненты не установлены: не удалось штатно отключить прежний сеанс: %w", err)
		}
	}

	applied := 0
	startAttempted := false
	recover := func(cause error) error {
		if startAttempted {
			if err := session(diagUpdateStopCandidate, diagUpdateSucceeded, hooks.stop); err != nil {
				observe.emit(diagUpdateTransaction, diagUpdateRollback, diagUpdateDeferred)
				return errors.Join(cause, fmt.Errorf("пробный сеанс не удалось штатно остановить; откат отложен: %w", err))
			}
		}
		var failed error
		for i := applied - 1; i >= 0; i-- {
			if err := observe.perform(steps[i].component, diagUpdateRollback, diagUpdateSucceeded, steps[i].rollback); err != nil {
				failed = errors.Join(failed, fmt.Errorf("%s: %w", steps[i].name, err))
			}
		}
		if failed != nil {
			return errors.Join(cause, fmt.Errorf("компоненты восстановлены не полностью; переподключение пропущено: %w", failed))
		}
		if cancelled() {
			return errComponentUpdateCancelled
		}
		if !wasActive {
			if applied != 0 {
				return fmt.Errorf("%w. Прежние компоненты восстановлены", cause)
			}
			return cause
		}
		if err := session(diagUpdateReconnectPrevious, diagUpdateSucceeded, hooks.start); err != nil {
			stopErr := session(diagUpdateStopPrevious, diagUpdateSucceeded, hooks.stop)
			if stopErr != nil {
				err = errors.Join(err, fmt.Errorf("не удалось завершить восстановление сеанса: %w", stopErr))
			}
			return errors.Join(cause, fmt.Errorf("прежние компоненты восстановлены, но подключение не восстановилось: %w", err))
		}
		if cancelled() {
			if err := session(diagUpdateStopPrevious, diagUpdateSucceeded, hooks.stop); err != nil {
				return errors.Join(errComponentUpdateCancelled, fmt.Errorf("не удалось завершить отключение: %w", err))
			}
			return errComponentUpdateCancelled
		}
		if hooks.verify != nil {
			if err := session(diagUpdateVerifyPrevious, diagUpdateVerified, hooks.verify); err != nil {
				stopErr := session(diagUpdateStopPrevious, diagUpdateSucceeded, hooks.stop)
				if stopErr != nil {
					err = errors.Join(err, stopErr)
				}
				return errors.Join(cause, fmt.Errorf("прежние компоненты восстановлены, но сеанс не прошёл проверку: %w", err))
			}
		}
		if cancelled() {
			if err := session(diagUpdateStopPrevious, diagUpdateSucceeded, hooks.stop); err != nil {
				return errors.Join(errComponentUpdateCancelled, fmt.Errorf("не удалось завершить отключение: %w", err))
			}
			return errComponentUpdateCancelled
		}
		return fmt.Errorf("%w. Прежние компоненты и подключение восстановлены локально", cause)
	}
	for _, step := range steps {
		if cancelled() {
			return recover(errComponentUpdateCancelled)
		}
		applied++
		if err := observe.perform(step.component, diagUpdateActivate, diagUpdateSucceeded, step.activate); err != nil {
			return recover(fmt.Errorf("не удалось установить %s: %w", step.name, err))
		}
	}
	if cancelled() {
		return recover(errComponentUpdateCancelled)
	}
	if wasActive {
		startAttempted = true
		if err := session(diagUpdateReconnectCandidate, diagUpdateSucceeded, hooks.start); err != nil {
			return recover(fmt.Errorf("новый сеанс не запустился: %w", err))
		}
		if cancelled() {
			return recover(errComponentUpdateCancelled)
		}
		if hooks.verify != nil {
			if err := session(diagUpdateVerifyCandidate, diagUpdateVerified, hooks.verify); err != nil {
				return recover(fmt.Errorf("новый сеанс не прошёл проверку: %w", err))
			}
		}
		for _, step := range steps {
			if cancelled() {
				return recover(errComponentUpdateCancelled)
			}
			if step.verify != nil {
				if err := observe.perform(step.component, diagUpdateVerifyCandidate, diagUpdateVerified, step.verify); err != nil {
					return recover(fmt.Errorf("проверка %s не прошла: %w", step.name, err))
				}
			}
		}
	}
	for _, step := range steps {
		if cancelled() {
			return recover(errComponentUpdateCancelled)
		}
		if step.commit != nil {
			if err := observe.perform(step.component, diagUpdateCommit, diagUpdateSucceeded, step.commit); err != nil {
				return recover(fmt.Errorf("не удалось закрепить обновление %s: %w", step.name, err))
			}
		}
	}
	return nil
}
