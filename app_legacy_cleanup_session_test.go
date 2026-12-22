package main

import (
	"errors"
	"testing"
	"time"
)

func TestAppLegacyCleanupLiveWaitAndNeverForceAnUnrestoredSession(t *testing.T) {
	leftJournal := errors.New("fixture: recovery journal")
	for _, tt := range []struct {
		name                                 string
		paired                               bool
		initial                              uintptr
		exitAfter, idleAfter, quiescentAfter time.Duration
		wantForce                            bool
		wantErr                              error
	}{
		{"paired-exits-before-force", true, legacyCleanupExitQueued, 800 * time.Millisecond, 200 * time.Millisecond, 200 * time.Millisecond, false, nil},
		{"paired-unsupported-never-sends-legacy-stop", true, 0, 0, 0, 0, false, errLegacyCleanupLiveBlocked},
		{"old-gui-can-exit-manually-but-never-forces", false, 0, 0, 3500 * time.Millisecond, 0, false, errLegacyCleanupLegacyExit},
		{"old-gui-user-exits-during-wait", false, 0, 800 * time.Millisecond, 200 * time.Millisecond, 0, false, nil},
		{"paired-verified-quiescent-after-grace", true, legacyCleanupExitQueued, 0, 800 * time.Millisecond, 1200 * time.Millisecond, true, nil},
		{"paired-queued-does-not-confirm-quiescence", true, legacyCleanupExitQueued, 0, 800 * time.Millisecond, 40 * time.Second, false, errLegacyCleanupLiveBlocked},
		{"paired-ack-but-recovery-not-confirmed", true, legacyCleanupExitAck, 0, 40 * time.Second, 0, false, leftJournal},
		{"active-old-unrestored-never-force", false, 0, 0, 40 * time.Second, 0, false, leftJournal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(1, 0)
			elapsed := time.Duration(0)
			var asked, stops int
			forced := false
			out := appLegacyCleanupEndLiveWith(appLegacyCleanupLiveOps{
				requestExit: func() uintptr {
					asked++
					if asked == 1 {
						return tt.initial
					}
					if elapsed >= tt.quiescentAfter {
						return legacyCleanupExitAck
					}
					return legacyCleanupExitQueued
				},
				requestStop: func() { stops++ },
				exited:      func() bool { return tt.exitAfter > 0 && elapsed >= tt.exitAfter },
				ready: func() error {
					if elapsed < tt.idleAfter {
						return leftJournal
					}
					return nil
				},
				force: func() error {
					forced = true
					if elapsed < 4*time.Second || elapsed < tt.idleAfter || elapsed < tt.quiescentAfter {
						t.Fatal("termination before grace or recovery")
					}
					return nil
				},
				now:  func() time.Time { return now.Add(elapsed) },
				wait: func(d time.Duration) { elapsed += d },
			}, tt.paired)
			if (tt.paired && (stops != 0 || asked < 1)) || (!tt.paired && (stops != 1 || asked != 0)) ||
				forced != tt.wantForce || !errors.Is(out, tt.wantErr) || elapsed > legacyCleanupWait+time.Second {
				t.Fatalf("exit requests=%d stops=%d forced=%v err=%v elapsed=%s", asked, stops, forced, out, elapsed)
			}
		})
	}
}
