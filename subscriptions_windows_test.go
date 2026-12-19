//go:build windows

package main

import (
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
	if bounds.bottom < int32(scaleMain(454)) {
		t.Fatal("bottom controls exceed client area")
	}
	for _, h := range []uintptr{subscriptionList, subscriptionName, subscriptionLink, subscriptionNote, subscriptionAddButton, subscriptionUpdateButton, subscriptionDeleteButton, subscriptionDirectButton} {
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
