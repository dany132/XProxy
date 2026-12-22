package main

import (
	"errors"
	"time"
)

const legacyCleanupWait = 26 * time.Second
const legacyCleanupExitAck = 0x5850434c
const legacyCleanupExitQueued = 0x58504351

var errLegacyCleanupLiveBlocked = errors.New("Подтверждённый XProxy не успел отключиться; настройки и восстановление сохранены")
var errLegacyCleanupLegacyExit = errors.New("Старая версия XProxy не умеет подтверждать автоматический выход; выйдите через меню значка рядом с часами")

type appLegacyCleanupLiveOps struct {
	requestExit func() uintptr
	requestStop func()
	exited      func() bool
	ready       func() error
	force       func() error
	now         func() time.Time
	wait        func(time.Duration)
}

// An old GUI's ordinary Stop button is not a quiescence protocol. A
// disappearance or an authenticated, permanently gated acknowledgement
// from the matching GUI is required; a running old GUI never authorizes force.
func appLegacyCleanupEndLiveWith(ops appLegacyCleanupLiveOps, paired bool) error {
	var phase uintptr
	if paired {
		phase = ops.requestExit()
		if phase != legacyCleanupExitQueued && phase != legacyCleanupExitAck {
			if ops.exited() {
				return nil
			}
			return errLegacyCleanupLiveBlocked
		}
	} else {
		ops.requestStop()
	}
	first := ops.now()
	deadline := first.Add(legacyCleanupWait)
	for {
		if ops.exited() {
			return nil
		}
		canStop, now := ops.ready(), ops.now()
		if paired && canStop == nil {
			if phase == legacyCleanupExitQueued && ops.requestExit() == legacyCleanupExitAck {
				phase = legacyCleanupExitAck
			}
			if phase == legacyCleanupExitAck && !now.Before(first.Add(4*time.Second)) {
				return ops.force()
			}
		}
		if !paired && canStop == nil && !now.Before(first.Add(4*time.Second)) {
			return errLegacyCleanupLegacyExit
		}
		if !now.Before(deadline) {
			return errors.Join(errLegacyCleanupLiveBlocked, canStop)
		}
		ops.wait(200 * time.Millisecond)
	}
}
