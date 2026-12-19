//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestSubscriptionsEncryptedState(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	src, e := newSubscription("Test", "https://example.invalid/feed?token=PRIVATE_TEST_TOKEN")
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := parseSubscription([]byte(vless + "type=tcp#Server"))
	if e != nil {
		t.Fatal(e)
	}
	next, _, e := applySubscription(State{}, src, profiles, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = saveState(next); e != nil {
		t.Fatal(e)
	}
	onDisk, e := os.ReadFile(filepath.Join(localDir(), "profiles.dpapi"))
	if e != nil || strings.Contains(string(onDisk), "PRIVATE_TEST_TOKEN") {
		t.Fatal("secret saved in plain text")
	}
	saved, e := loadState()
	if e != nil || len(saved.Subscriptions) != 1 || saved.Subscriptions[0].URL != src.URL || saved.Profiles[0].SubscriptionID != src.ID {
		t.Fatalf("subscription did not survive load: %v", e)
	}
	restored, _, e := mergeBackup(State{}, saved)
	if e != nil || len(restored.Subscriptions) != 1 || restored.Profiles[0].SubscriptionID != restored.Subscriptions[0].ID {
		t.Fatal("backup references not preserved")
	}
}

func TestSubscriptionDialogControls(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldState := state
	state = State{
		SelectedProfileID: "DE-server",
		Profiles:          []Profile{{ID: "DE-server", SubscriptionID: "test"}},
		Subscriptions: []Subscription{
			{ID: "other", Name: "Other", URL: "https://other.invalid/feed"},
			{ID: "test", Name: "DE", URL: "https://example.invalid/?token=PRIVATE"},
		},
	}
	defer func() { state = oldState }()
	if !createSubscriptionsWindow() {
		t.Fatal("dialog was not created")
	}
	defer call("DestroyWindow", subscriptionWindow)
	var bounds windowRect
	call("GetClientRect", subscriptionWindow, uintptr(unsafe.Pointer(&bounds)))
	if bounds.bottom < int32(scaleMain(508)) {
		t.Fatal("bottom controls exceed client area")
	}
	for _, h := range []uintptr{subscriptionList, subscriptionName, subscriptionLink, subscriptionNote, subscriptionAddButton, subscriptionUpdateButton, subscriptionDeleteButton, subscriptionDirectButton, subscriptionEditButton, subscriptionAllButton, subscriptionAllDirectButton, subscriptionCancelButton} {
		if h == 0 {
			t.Fatal("missing control")
		}
	}
	if textOf(subscriptionLink) != "" {
		t.Fatal("saved secret should not be placed in link field")
	}
	if s, ok := selectedSubscription(); !ok || s.ID != "test" {
		t.Fatal("subscription row cannot be selected")
	}
	if port, e := subscriptionPort(state, nil, true); e == nil || port != 0 {
		t.Fatal("recovery state allowed direct fallback")
	}
}

func subscriptionWindowForTest(t *testing.T, initial State, core *coreRun) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	previous, previousCore, previousLocked, previousBusy := state, active, locked, busy
	previousFetcher := fetchSubscriptionForDialog
	t.Cleanup(func() {
		if subscriptionWindow != 0 {
			call("DestroyWindow", subscriptionWindow)
		}
		state, active, locked, busy = previous, previousCore, previousLocked, previousBusy
		fetchSubscriptionForDialog = previousFetcher
	})
	state, active, locked, busy = initial, core, false, false
	if !createSubscriptionsWindow() {
		t.Fatal("dialog was not created")
	}
}

func finishMockSubscription(t *testing.T) {
	t.Helper()
	req := subscriptionActiveRequest
	if req == nil {
		t.Fatal("expected a pending subscription request")
	}
	select {
	case result := <-req.result:
		req.result <- result
	case <-time.After(5 * time.Second):
		t.Fatal("test response not received")
	}
	finishSubscription(subscriptionWindowGeneration, req.serial)
}

func TestSubscriptionPreviewNeedsConfirmationOnWindows(t *testing.T) {
	subscriptionWindowForTest(t, State{}, nil)
	feed, err := parseSubscriptionFeed([]byte("socks5://example.test:1080#Office\nsocks4://example.test:1081"))
	if err != nil {
		t.Fatal(err)
	}
	fetchSubscriptionForDialog = func(_ context.Context, _ string, route int) (subscriptionFeed, error) {
		if route != 0 {
			return subscriptionFeed{}, errors.New("test selected unexpected route")
		}
		return feed, nil
	}
	setText(subscriptionName, "Dummy")
	setText(subscriptionLink, "https://example.test/feed?token=TEST_ONLY")
	send(subscriptionWindow, 0x111, idSubscriptionAdd, 0)
	finishMockSubscription(t)
	if subscriptionPreview == nil || len(state.Subscriptions) != 0 || len(state.Profiles) != 0 ||
		!strings.Contains(textOf(subscriptionNote), "Поддержано серверов: 1") ||
		!strings.Contains(textOf(subscriptionNote), "Пропущено: 1") {
		t.Fatal("preliminary result did not wait for explicit saving")
	}
	if _, err := os.Stat(filepath.Join(localDir(), "profiles.dpapi")); !os.IsNotExist(err) {
		t.Fatal("preview must not create persistent settings")
	}
	send(subscriptionWindow, 0x111, idSubscriptionAdd, 0)
	if subscriptionPreview != nil || len(state.Subscriptions) != 1 || len(state.Profiles) != 1 ||
		state.Profiles[0].SubscriptionID != state.Subscriptions[0].ID {
		t.Fatal("explicit confirmation did not save the preview")
	}
	raw, err := os.ReadFile(filepath.Join(localDir(), "profiles.dpapi"))
	if err != nil || strings.Contains(string(raw), "TEST_ONLY") || textOf(subscriptionLink) != "" {
		t.Fatal("confirmed source must be protected and not left in the editable link field", err)
	}
}

func TestSubscriptionEditDoesNotRevealURLOnWindows(t *testing.T) {
	source, err := newSubscription("Saved", "https://example.test/old?token=OLD_TEST_ONLY")
	if err != nil {
		t.Fatal(err)
	}
	source.UpdatedAt = time.Now()
	subscriptionWindowForTest(t, State{Subscriptions: []Subscription{source}}, nil)
	send(subscriptionWindow, 0x111, idSubscriptionEdit, 0)
	if subscriptionEditor == nil || textOf(subscriptionName) != "Saved" || textOf(subscriptionLink) != "" {
		t.Fatal("editing must not prefill the stored URL")
	}
	setText(subscriptionName, "Renamed")
	send(subscriptionWindow, 0x111, idSubscriptionAdd, 0)
	if subscriptionEditor != nil || state.Subscriptions[0].Name != "Renamed" ||
		state.Subscriptions[0].URL != source.URL || !state.Subscriptions[0].UpdatedAt.Equal(source.UpdatedAt) {
		t.Fatal("name-only edit changed the stored URL, server list, or refresh timestamp")
	}
	send(subscriptionWindow, 0x111, idSubscriptionEdit, 0)
	setText(subscriptionLink, "https://example.test/new?token=NEW_TEST_ONLY")
	fetchSubscriptionForDialog = func(context.Context, string, int) (subscriptionFeed, error) {
		return subscriptionFeed{}, errors.New("synthetic HTTPS failure")
	}
	send(subscriptionWindow, 0x111, idSubscriptionAdd, 0)
	finishMockSubscription(t)
	if state.Subscriptions[0].URL != source.URL || subscriptionPreview != nil {
		t.Fatal("a URL whose verification failed replaced the working source")
	}
	var nextFeed subscriptionFeed
	if nextFeed, err = parseSubscriptionFeed([]byte("socks5://example.test:1080#Office")); err != nil {
		t.Fatal(err)
	}
	fetchSubscriptionForDialog = func(context.Context, string, int) (subscriptionFeed, error) {
		return nextFeed, nil
	}
	send(subscriptionWindow, 0x111, idSubscriptionAdd, 0)
	finishMockSubscription(t)
	if state.Subscriptions[0].URL != source.URL || subscriptionPreview == nil {
		t.Fatal("verified replacement was saved without explicit confirmation")
	}
	send(subscriptionWindow, 0x111, idSubscriptionCancel, 0)
	if state.Subscriptions[0].URL != source.URL || subscriptionPreview != nil || textOf(subscriptionLink) != "" {
		t.Fatal("canceling an edited preview changed or exposed the stored source")
	}
}

func TestSubscriptionBulkKeepsInitialRouteAndOldFailedDataOnWindows(t *testing.T) {
	first, err := newSubscription("First", "https://example.test/first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := newSubscription("Second", "https://example.test/second")
	if err != nil {
		t.Fatal(err)
	}
	oldFeed, err := parseSubscriptionFeed([]byte("socks5://example.test:1080#Office"))
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := applySubscriptionFeed(State{}, first, oldFeed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	secondOldFeed, err := parseSubscriptionFeed([]byte("socks5://example.test:1080#Office"))
	if err != nil {
		t.Fatal(err)
	}
	before, _, err = applySubscriptionFeed(before, second, secondOldFeed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	firstID, secondID := before.Profiles[0].ID, before.Profiles[1].ID
	if firstID == secondID {
		t.Fatal("fixture must model separately parsed subscriptions")
	}
	before.SelectedProfileID = firstID
	core := &coreRun{done: make(chan struct{}), ports: map[string]int{firstID: 23101}}
	subscriptionWindowForTest(t, before, core)
	newFeed, err := parseSubscriptionFeed([]byte("socks5://example.test:2080#Office"))
	if err != nil {
		t.Fatal(err)
	}
	type callRecord struct {
		source string
		route  int
	}
	calls := make(chan callRecord, 2)
	fetchSubscriptionForDialog = func(_ context.Context, source string, route int) (subscriptionFeed, error) {
		calls <- callRecord{source, route}
		if source == second.URL {
			return subscriptionFeed{}, errors.New("synthetic broken source")
		}
		return newFeed, nil
	}
	send(subscriptionWindow, 0x111, idSubscriptionAll, 0)
	select {
	case call := <-calls:
		if call.source != first.URL || call.route != 23101 {
			t.Fatal("bulk refresh used the wrong first source or route")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first test request was not started")
	}
	select {
	case <-calls:
		t.Fatal("a second request started before the first result was processed")
	default:
	}
	finishMockSubscription(t)
	select {
	case call := <-calls:
		if call.source != second.URL || call.route != 23101 {
			t.Fatal("bulk refresh changed route or ordering between sources")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second test request was not started")
	}
	finishMockSubscription(t)
	if subscriptionActiveRequest != nil || active != core || globalServer(state) != firstID ||
		state.Subscriptions[1] != before.Subscriptions[1] || len(state.Profiles) != 2 {
		t.Fatal("bulk refresh changed the active core or the failed source")
	}
	ports := map[string]int{}
	for _, p := range state.Profiles {
		ports[p.ID] = p.Port
	}
	if ports[firstID] != 2080 || ports[secondID] != 1080 ||
		!strings.Contains(textOf(subscriptionNote), "обновлено: 1; с ошибкой: 1") {
		t.Fatal("partial bulk success or final counts were lost")
	}
}

func TestSubscriptionBulkStopsOnRouteChangeAndDirectIsExplicitOnWindows(t *testing.T) {
	first, err := newSubscription("First", "https://example.test/first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := newSubscription("Second", "https://example.test/second")
	if err != nil {
		t.Fatal(err)
	}
	before := State{
		SelectedProfileID: "original",
		Profiles:          []Profile{{ID: "original"}},
		Subscriptions:     []Subscription{first, second},
	}
	port := 23102
	original := &coreRun{done: make(chan struct{}), ports: map[string]int{"original": port}}
	subscriptionWindowForTest(t, before, original)
	bulkFeed, err := parseSubscriptionFeed([]byte("socks5://example.test:1080#Synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	routes := make(chan int, 3)
	fetchSubscriptionForDialog = func(_ context.Context, _ string, route int) (subscriptionFeed, error) {
		routes <- route
		if route == 0 {
			return subscriptionFeed{}, errors.New("synthetic HTTPS failure")
		}
		return bulkFeed, nil
	}
	send(subscriptionWindow, 0x111, idSubscriptionAll, 0)
	// A different Xray instance may acquire the same local port. An unchanged
	// port number is not sufficient to continue the batch through it.
	current := &coreRun{done: make(chan struct{}), ports: map[string]int{"original": port}}
	active = current
	finishMockSubscription(t)
	if subscriptionActiveRequest != nil || len(state.Profiles) != 1 || active != current ||
		!strings.Contains(textOf(subscriptionNote), "не обработано: 2") {
		t.Fatal("a changed route did not stop the batch before saving")
	}
	if len(routes) != 1 || <-routes != port {
		t.Fatal("bulk refresh retried or silently switched route")
	}
	send(subscriptionWindow, 0x111, idSubscriptionAllDirect, 0)
	finishMockSubscription(t)
	finishMockSubscription(t)
	if len(routes) != 2 || <-routes != 0 || <-routes != 0 ||
		!strings.Contains(textOf(subscriptionNote), "с ошибкой: 2") || active != current {
		t.Fatal("explicit direct batch did not stay direct or changed the connection")
	}
}
