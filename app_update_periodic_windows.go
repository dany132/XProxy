//go:build windows

package main

import "time"

const appUpdateMetadataInterval = 15 * time.Minute

// Owned only by the UI thread, alongside the update-check state. A blocked
// tick remains due: when the UI is eligible again it starts one request, not
// a backlog of requests. The startup check remains a separate one-shot.
type appUpdatePeriodicCheck struct {
	next time.Time
}

var periodicAppUpdateMetadata appUpdatePeriodicCheck

func (p *appUpdatePeriodicCheck) step(now time.Time, eligible bool, check func()) bool {
	if p.next.IsZero() {
		p.next = now.Add(appUpdateMetadataInterval)
		return false
	}
	if !eligible || now.Before(p.next) || check == nil {
		return false
	}
	p.next = now.Add(appUpdateMetadataInterval)
	check()
	return true
}
