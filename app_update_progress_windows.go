//go:build windows

package main

import (
	"context"
	"errors"
	"time"
)

const appUpdateProgressTimerID = 14
const appUpdateProgressTickMS = 500

type appUpdateProgressUI struct {
	transfer *appUpdateTransfer
	row      journalLiveRow
}

var appUpdateProgress *appUpdateProgressUI

func beginAppUpdateProgress(owner uintptr, size int64, now time.Time) *appUpdateTransfer {
	t := &appUpdateTransfer{total: size}
	t.meter.observe(now, 0)
	appUpdateProgress = &appUpdateProgressUI{transfer: t}
	appUpdateProgress.row.update(t.text(now, appUpdateProgressLoading), false)
	if owner != 0 {
		// If a dedicated timer cannot be allocated, the ordinary one-second
		// housekeeping timer also samples the active transfer.
		call("SetTimer", owner, appUpdateProgressTimerID, appUpdateProgressTickMS, 0)
	}
	return t
}

func appUpdateCurrentProgressPhase() appUpdateProgressPhase {
	switch {
	case appUpdateDownloadCancelRequested || exitRequested:
		return appUpdateProgressCancelling
	case appUpdateDownloadVerifying:
		return appUpdateProgressVerifying
	default:
		return appUpdateProgressLoading
	}
}

func tickAppUpdateProgress(now time.Time) {
	p := appUpdateProgress
	if p == nil || appUpdateDownloadCancel == nil {
		return
	}
	phase := appUpdateCurrentProgressPhase()
	if phase == appUpdateProgressLoading || phase == appUpdateProgressVerifying {
		p.transfer.meter.observe(now, p.transfer.written.Load())
		appUpdateDownloadBytes = p.transfer.meter.bytes
	}
	p.row.update(p.transfer.text(now, phase), false)
}

// The terminal result replaces, rather than appends to, the progress row.
// Returns false only if a caller did not create an actual transfer UI.
func finishAppUpdateProgress(owner uintptr, err error) bool {
	p := appUpdateProgress
	if p == nil {
		return false
	}
	now := time.Now()
	p.transfer.meter.observe(now, p.transfer.written.Load())
	phase := appUpdateProgressReady
	if errors.Is(err, context.Canceled) {
		phase = appUpdateProgressCancelled
	} else if err != nil {
		phase = appUpdateProgressFailed
	}
	raw := p.transfer.text(now, phase)
	if phase == appUpdateProgressFailed && err != nil {
		raw += ": " + err.Error()
	}
	p.row.update(raw, phase == appUpdateProgressFailed)
	p.row.finish()
	appUpdateProgress = nil
	if owner != 0 {
		call("KillTimer", owner, appUpdateProgressTimerID)
	}
	return true
}
