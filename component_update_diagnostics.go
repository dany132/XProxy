package main

import (
	"context"
	"crypto/rand"
	"errors"
)

// Updaters hand the diagnostics recorder only allowlisted enum values.
// Correlation is a fresh random operation ID, not a local path, account,
// package URL, credential, saved-state digest or vendor error.
type componentLifecycleObserver func(diagUpdateComponent, diagUpdateStage, diagUpdateResult)
type componentLifecycleContextKey struct{}

func newComponentLifecycleObserver(save func(diagUpdateComponent, diagUpdateStage, diagUpdateResult, [8]byte)) componentLifecycleObserver {
	if save == nil {
		return nil
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil || id == ([8]byte{}) {
		return nil // Measurement failure never blocks an update.
	}
	return func(component diagUpdateComponent, stage diagUpdateStage, result diagUpdateResult) {
		save(component, stage, result, id)
	}
}

func withComponentLifecycle(ctx context.Context, observe componentLifecycleObserver) context.Context {
	if observe == nil {
		return ctx
	}
	return context.WithValue(ctx, componentLifecycleContextKey{}, observe)
}

func componentLifecycle(ctx context.Context) componentLifecycleObserver {
	observe, _ := ctx.Value(componentLifecycleContextKey{}).(componentLifecycleObserver)
	return observe
}

func (observe componentLifecycleObserver) emit(component diagUpdateComponent, stage diagUpdateStage, result diagUpdateResult) {
	if observe == nil {
		return
	}
	if component == 0 {
		component = diagUpdateTransaction
	}
	observe(component, stage, result)
}

func (observe componentLifecycleObserver) perform(component diagUpdateComponent, stage diagUpdateStage, success diagUpdateResult, fn func() error) error {
	observe.emit(component, stage, diagUpdateStarted)
	err := fn()
	observe.finish(component, stage, success, err)
	return err
}

func (observe componentLifecycleObserver) finish(component diagUpdateComponent, stage diagUpdateStage, success diagUpdateResult, err error) {
	if err != nil {
		success = componentLifecycleFailure(err)
	}
	observe.emit(component, stage, success)
}

type componentLifecycleProblem struct {
	message string
	reason  diagUpdateResult
}

func (p componentLifecycleProblem) Error() string { return p.message }

func componentLifecycleFailure(err error) diagUpdateResult {
	var problem componentLifecycleProblem
	switch {
	case errors.Is(err, errExternalFilterReboot):
		return diagUpdateRebootRequired
	case err == errComponentUpdateCancelled || errors.Is(err, context.Canceled):
		return diagUpdateCancelled
	case errors.Is(err, context.DeadlineExceeded):
		return diagUpdateTimedOut
	case errors.As(err, &problem):
		return problem.reason
	default:
		return diagUpdateFailed
	}
}

func componentCheckOutcome(u componentUpdate, ready bool) diagUpdateResult {
	switch {
	case u.Issue != "":
		return diagUpdateFailed
	case u.Found && ready:
		return diagUpdateOffered
	case u.Found:
		return diagUpdatePackageUnproven
	}
	if _, ok := parseReleaseVersion(u.Latest); !ok {
		return diagUpdateUnavailable
	}
	if _, ok := parseReleaseVersion(u.Current); !ok {
		return diagUpdateUnavailable
	}
	return diagUpdateCurrent
}
