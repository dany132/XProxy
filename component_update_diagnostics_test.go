package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type componentLifecycleTestEvent struct {
	component diagUpdateComponent
	stage     diagUpdateStage
	result    diagUpdateResult
}

func TestComponentUpdateLifecycleTransactionOutcomes(t *testing.T) {
	ok := func() error { return nil }
	rejected := errors.New("private url https://example.invalid/path?secret=must-not-be-recorded")
	started, succeeded := diagUpdateStarted, diagUpdateSucceeded
	tx, filter := diagUpdateTransaction, diagUpdateExternalFilter
	for _, tc := range []struct {
		name      string
		deferred  bool
		reboot    bool
		failStart bool
		expect    []componentLifecycleTestEvent
	}{
		{
			name: "success",
			expect: []componentLifecycleTestEvent{
				{tx, diagUpdatePreflight, diagUpdateVerified},
				{tx, diagUpdateStopPrevious, succeeded},
				{filter, diagUpdateActivate, succeeded},
				{tx, diagUpdateReconnectCandidate, succeeded},
				{tx, diagUpdateVerifyCandidate, diagUpdateVerified},
				{filter, diagUpdateCommit, succeeded},
			},
		},
		{
			name: "reconnect-failed-previous-restored", failStart: true,
			expect: []componentLifecycleTestEvent{
				{tx, diagUpdatePreflight, diagUpdateVerified},
				{tx, diagUpdateStopPrevious, succeeded},
				{filter, diagUpdateActivate, succeeded},
				{tx, diagUpdateReconnectCandidate, diagUpdateFailed},
				{tx, diagUpdateStopCandidate, succeeded},
				{filter, diagUpdateRollback, succeeded},
				{tx, diagUpdateReconnectPrevious, succeeded},
				{tx, diagUpdateVerifyPrevious, diagUpdateVerified},
			},
		},
		{
			name: "unreleased-candidate-prevents-rollback", failStart: true, deferred: true,
			expect: []componentLifecycleTestEvent{
				{tx, diagUpdatePreflight, diagUpdateVerified},
				{tx, diagUpdateStopPrevious, succeeded},
				{filter, diagUpdateActivate, succeeded},
				{tx, diagUpdateReconnectCandidate, diagUpdateFailed},
				{tx, diagUpdateStopCandidate, diagUpdateFailed},
				{tx, diagUpdateRollback, diagUpdateDeferred},
			},
		},
		{
			name: "reboot-aborts-without-false-reconnect", reboot: true,
			expect: []componentLifecycleTestEvent{
				{tx, diagUpdatePreflight, diagUpdateVerified},
				{tx, diagUpdateStopPrevious, succeeded},
				{filter, diagUpdateActivate, diagUpdateRebootRequired},
				{filter, diagUpdateRollback, diagUpdateRebootRequired},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []componentLifecycleTestEvent
			starts, stops := 0, 0
			step := componentUpdateStep{component: filter, name: "secret filename is not a diagnostic field", activate: ok, rollback: ok, commit: ok}
			if tc.reboot {
				step.activate = func() error { return fmt.Errorf("wrapped: %w", errExternalFilterReboot) }
				step.rollback = step.activate
			}
			hooks := componentTransactionHooks{
				preflight: ok,
				stop: func() error {
					stops++
					if stops > 1 && tc.deferred {
						return rejected
					}
					return nil
				},
				start: func() error {
					starts++
					if starts == 1 && tc.failStart {
						return rejected
					}
					return nil
				},
				verify: ok,
				observe: func(c diagUpdateComponent, s diagUpdateStage, r diagUpdateResult) {
					events = append(events, componentLifecycleTestEvent{c, s, r})
				},
			}
			err := applyComponentTransaction([]componentUpdateStep{step}, true, hooks)
			if (err != nil) != (tc.failStart || tc.reboot) {
				t.Fatalf("changed actual outcome: %v", err)
			}
			var want []componentLifecycleTestEvent
			for _, e := range tc.expect {
				if e.result != diagUpdateDeferred {
					want = append(want, componentLifecycleTestEvent{e.component, e.stage, started})
				}
				want = append(want, e)
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatalf("events %v, want %v", events, want)
			}
		})
	}
}

func TestComponentUpdateLifecycleObservationIsScopedAndTyped(t *testing.T) {
	var ids [][8]byte
	save := func(_ diagUpdateComponent, _ diagUpdateStage, _ diagUpdateResult, id [8]byte) { ids = append(ids, id) }
	a, b := newComponentLifecycleObserver(save), newComponentLifecycleObserver(save)
	ctx := withComponentLifecycle(context.Background(), a)
	componentLifecycle(ctx).emit(diagUpdateCore, diagUpdateCheck, diagUpdateOffered)
	componentLifecycle(ctx).emit(diagUpdateCore, diagUpdateCheck, diagUpdateOffered)
	b.emit(diagUpdateCore, diagUpdateCheck, diagUpdateOffered)
	componentLifecycle(context.Background()).emit(diagUpdateCore, diagUpdateCheck, diagUpdateOffered)
	if len(ids) != 3 || ids[0] == ([8]byte{}) || ids[0] != ids[1] || ids[1] == ids[2] {
		t.Fatalf("unexpected operation isolation: %v", ids)
	}
	for _, tc := range []struct {
		err  error
		want diagUpdateResult
	}{
		{fmt.Errorf("private URL: %w", context.DeadlineExceeded), diagUpdateTimedOut},
		{fmt.Errorf("private error: %w", context.Canceled), diagUpdateCancelled},
		{errComponentUpdateCancelled, diagUpdateCancelled},
		{errors.Join(errComponentUpdateCancelled, errors.New("rollback failed")), diagUpdateFailed},
		{fmt.Errorf("private path: %w", componentLifecycleProblem{"private path", diagUpdateDriverBlocked}), diagUpdateDriverBlocked},
		{errors.New("cancelled reboot timeout are raw text, not typed causes"), diagUpdateFailed},
	} {
		if got := componentLifecycleFailure(tc.err); got != tc.want {
			t.Fatalf("classification %v, want %v", got, tc.want)
		}
	}
}

func TestComponentUpdateLifecycleDownloadDoesNotClaimPackageVerified(t *testing.T) {
	release := releaseFixture(t, xrayRepo, "v27.1.1", xrayWindowsAsset, []byte("signed bytes"))
	u := componentUpdate{Current: embeddedXrayVersion, Latest: "27.1.1", Found: true, Package: release.Assets[0]}
	for _, tc := range []struct {
		name     string
		body     string
		readErr  error
		expected []componentLifecycleTestEvent
	}{
		{
			name: "transfer-completed-checksum-rejected", body: "wrong bytes!",
			expected: []componentLifecycleTestEvent{
				{diagUpdateCore, diagUpdateDownload, diagUpdateStarted},
				{diagUpdateCore, diagUpdateDownload, diagUpdateSucceeded},
				{diagUpdateCore, diagUpdatePackageVerify, diagUpdatePackageUnproven},
			},
		},
		{
			name: "transfer-timed-out", readErr: context.DeadlineExceeded,
			expected: []componentLifecycleTestEvent{
				{diagUpdateCore, diagUpdateDownload, diagUpdateStarted},
				{diagUpdateCore, diagUpdateDownload, diagUpdateTimedOut},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []componentLifecycleTestEvent
			observe := func(c diagUpdateComponent, s diagUpdateStage, r diagUpdateResult) {
				got = append(got, componentLifecycleTestEvent{c, s, r})
			}
			ctx := withComponentLifecycle(context.Background(), observe)
			client := &http.Client{Transport: updatesFixture(func(*http.Request) (*http.Response, error) {
				if tc.readErr != nil {
					return nil, tc.readErr
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			if _, err := fetchVerifiedCore(ctx, client, u); err == nil {
				t.Fatal("negative test fixture unexpectedly accepted")
			}
			if !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("events %v, want %v", got, tc.expected)
			}
		})
	}
}

func TestComponentUpdateLifecycleReachesRedactedUnifiedReport(t *testing.T) {
	now := time.Date(2026, 12, 21, 21, 30, 0, 0, time.UTC)
	d := diagLog{read: func() ([]byte, error) { return []byte("[]"), nil }, scheduled: true}
	observe := newComponentLifecycleObserver(func(c diagUpdateComponent, s diagUpdateStage, r diagUpdateResult, id [8]byte) {
		d.recordComponentUpdate(c, s, r, diagScope{incident: id, version: "0.7.27"}, now)
	})
	err := observe.perform(diagUpdateExternalFilter, diagUpdateDownload, diagUpdateSucceeded, func() error {
		return fmt.Errorf("private URL https://example.invalid/path?secret=must-not-be-recorded: %w", context.DeadlineExceeded)
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("observation changed the operation's error")
	}
	rows, _ := d.snapshot(now, time.Hour, "")
	if len(rows) != 2 {
		t.Fatalf("diagnostic report dropped typed events: got %d", len(rows))
	}
	row, valid := reportDiag(rows[1])
	if !valid || row.UpdateComponent != "proxifyre_external" || row.UpdateStage != "download" || row.UpdateResult != "timed_out" ||
		row.Incident == "" || !strings.EqualFold(row.Incident, hex.EncodeToString(rows[0].Incident[:])) {
		t.Fatalf("wrong report event: %+v", row)
	}
	body, err := json.Marshal(row)
	if err != nil || strings.Contains(string(body), "example.invalid") || strings.Contains(string(body), "must-not-be-recorded") {
		t.Fatalf("raw error leaked or output failed: %s (%v)", body, err)
	}
}
