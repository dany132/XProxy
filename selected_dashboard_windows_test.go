//go:build windows

package main

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func demoDashboardState() State {
	return State{Profiles: []Profile{{ID: "a", Name: "Twin"}, {ID: "b", Name: "Twin"}, {ID: "c", Name: "Third"}},
		SelectedProfileID: "a", Rules: []Rule{{Path: "fixture.exe", ProfileID: "a"}}, Sites: SiteRules{Enabled: true}, Subscriptions: []Subscription{{ID: "sub"}}}
}

// Real Win32 list selection, identical command IDs to both dashboard paths.
// Only the transport and journal are replaced; the test cannot open a socket,
// touch real profile storage, or display a window.
func TestSelectedDashboardNativeProbe(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	prevState, prevControls, prevMetrics, prevActive := state, controls, metrics, active
	defer func() { state, controls, metrics, active = prevState, prevControls, prevMetrics, prevActive }()
	state = demoDashboardState()
	active = &coreRun{ports: map[string]int{"a": 12001}}
	h := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("LISTBOX"))), 0, 0x80800000, 0, 0, 200, 100, 0, 0, moduleHandle(), 0)
	if h == 0 {
		t.Fatal("hidden native list not created")
	}
	defer call("DestroyWindow", h)
	controls = map[int]uintptr{idProfiles: h}
	fill(idProfiles, []string{"Twin", "Twin", "Third"}, 1)
	for _, item := range serverCheckItems() {
		check := item.id
		{ // All native list messages run on the window-owning OS thread.
			send(h, 0x186, 1, 0)
			initial := serverMetrics{"old tcp", "old get", "old speed"}
			metrics = map[string]serverMetrics{"a": initial, "b": initial, "c": initial}
			p := dashboardProbeRequest(check)
			send(h, 0x186, 2, 0) // user moved after click; do not redirect this job
			p.queue(updateProbe)
			wantIDs := []string{"b"}
			if check == idCheckAll {
				wantIDs = []string{"a", "b", "c"}
			}
			for _, id := range []string{"a", "b", "c"} {
				for col, old := range initial {
					want := old
					if check == idCheckAll || id == "b" && col == selectedServerProbeSteps(check)[0].column {
						want = "В очереди"
					}
					if metrics[id][col] != want {
						t.Fatalf("queue %s:%d = %q want %q", id, col, metrics[id][col], want)
					}
				}
			}
			n := len(wantIDs) * len(selectedServerProbeSteps(check))
			var calls []string
			measure := func(p Profile, c int) (string, string, error) {
				calls = append(calls, fmt.Sprintf("%s/%d", p.ID, c))
				return "ok", "fake", nil
			}
			result := p.run(measure, func(u probeUpdate) { u.detail = ""; updateProbe(u) }, func(int, error) {})
			var wantCalls []string
			for _, id := range wantIDs {
				for _, c := range selectedServerProbeSteps(check) {
					wantCalls = append(wantCalls, fmt.Sprintf("%s/%d", id, c.id))
				}
			}
			if !reflect.DeepEqual(calls, wantCalls) || !strings.HasSuffix(result, fmt.Sprintf("%d из %d", n, n)) {
				t.Fatalf("calls=%v result=%s", calls, result)
			}
			for _, id := range []string{"a", "b", "c"} {
				for col, old := range initial {
					want := old
					if check == idCheckAll || id == "b" && col == selectedServerProbeSteps(check)[0].column {
						want = "ok"
					}
					if metrics[id][col] != want {
						t.Fatalf("wrong result %s:%d", id, col)
					}
				}
			}
			if state.SelectedProfileID != "a" || active.ports["a"] != 12001 {
				t.Fatal("live session changed")
			}
		}
	}
	send(h, 0x186, ^uintptr(0), 0)
	for _, c := range []int{idTCP, idTest, idSpeed, 999} {
		if len(dashboardProbeRequest(c).profiles) != 0 {
			t.Fatal("invalid selection or ID ran")
		}
	}
	if len(dashboardProbeRequest(idCheckAll).profiles) != 3 {
		t.Fatal("all requires no highlighted row")
	}
	old := busy
	busy = true
	defer func() { busy = old }()
	if len(dashboardProbeRequest(idCheckAll).profiles) != 0 {
		t.Fatal("overlapping operation accepted")
	}
}

func TestSelectedDashboardRemoveGuards(t *testing.T) {
	s := demoDashboardState()
	live := &coreRun{ports: map[string]int{"a": 1, "c": 2}}
	dead := &coreRun{done: make(chan struct{}), ports: map[string]int{"a": 1}}
	close(dead.done)
	for _, tc := range []struct {
		name, id           string
		r                  *coreRun
		rec, blocked, want bool
	}{
		{"standby with journal", "b", live, true, false, true}, {"standby without journal", "b", live, false, false, true},
		{"active", "a", live, true, false, false}, {"extra backend", "c", live, true, false, false}, {"starting", "b", live, false, true, false},
		{"offline recovery", "b", nil, true, false, false}, {"dead", "b", dead, true, false, false}, {"partial", "b", &coreRun{updateResumeFailed: true, ports: live.ports}, true, false, false},
		{"ambiguous current", "c", &coreRun{ports: map[string]int{"b": 2}}, true, false, false}, {"offline default", "a", nil, false, false, true},
		{"unknown", "other", nil, false, false, false}, {"no selection", "", nil, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if removableProfile(s, tc.id, tc.r, tc.rec, tc.blocked) != tc.want {
				t.Fatal("incorrect removal policy")
			}
		})
	}
	s.Rules = append(s.Rules, Rule{"other.exe", "b"})
	if removableProfile(s, "b", live, true, false) {
		t.Fatal("referenced standby removed")
	}
	s.Profiles = append(s.Profiles, Profile{ID: "b"})
	if removableProfile(s, "b", nil, false, false) {
		t.Fatal("ambiguous ID removed")
	}
}

func TestSelectedDashboardRemoveAndRecheck(t *testing.T) {
	for _, tc := range []string{"live", "decline", "failed save", "became active", "selected different row", "default changed during confirmation", "offline default", "offline last"} {
		t.Run(tc, func(t *testing.T) {
			s := demoDashboardState()
			r := &coreRun{ports: map[string]int{"a": 1000}}
			id := "b"
			if strings.HasPrefix(tc, "offline") {
				id = "a"
				r = nil
				if tc == "offline last" {
					s.Profiles = s.Profiles[:1]
				}
			}
			if tc == "default changed during confirmation" {
				r = nil
			}
			before := append([]Profile(nil), s.Profiles...)
			beforeRules := append([]Rule(nil), s.Rules...)
			writes := 0
			current := func() (State, string, bool) { return s, id, removableProfile(s, id, r, r != nil, false) }
			ask := func(string) bool {
				switch tc {
				case "decline":
					return false
				case "became active":
					r.ports["b"] = 2000
				case "default changed during confirmation":
					s.SelectedProfileID = id
				case "selected different row":
					id = "c"
				}
				return true
			}
			persist := func(next State) bool {
				writes++
				if tc == "failed save" {
					return false
				}
				s = next
				return true
			}
			ok := removeConfirmedProfile(current, ask, persist)
			switch tc {
			case "live":
				if !ok || writes != 1 || len(s.Profiles) != 2 || s.Profiles[0].ID != "a" || s.Profiles[1].ID != "c" || s.SelectedProfileID != "a" || r.ports["a"] != 1000 ||
					!reflect.DeepEqual(s.Rules, beforeRules) || !s.Sites.Enabled || len(s.Subscriptions) != 1 {
					t.Fatal("unrelated state or session changed")
				}
			case "offline default", "offline last":
				want := "b"
				if tc == "offline last" {
					want = ""
				}
				if !ok || writes != 1 || s.SelectedProfileID != want || s.Rules[0].ProfileID != want {
					t.Fatal("offline replacement broken")
				}
			default:
				if ok || !reflect.DeepEqual(s.Profiles, before) {
					t.Fatal("unexpected deletion")
				}
				want := 0
				if tc == "failed save" {
					want = 1
				}
				if writes != want {
					t.Fatalf("writes=%d", writes)
				}
			}
		})
	}
}
