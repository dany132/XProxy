//go:build windows

package main

// During a session the selected dashboard row is not necessarily the global
// route. A live core and its actual bound profiles, not row positions/names,
// determine which profiles must be retained.
func removableProfile(s State, id string, r *coreRun, recovery, blocked bool) bool {
	if blocked || id == "" {
		return false
	}
	count := 0
	for _, p := range s.Profiles {
		if p.ID == id {
			count++
		}
	}
	if count != 1 {
		return false
	}
	if r == nil {
		return !recovery
	}
	g := globalServer(s)
	if !r.alive() || r.updateResumeFailed || g == "" || r.ports[g] <= 0 || id == g {
		return false
	}
	if _, bound := r.ports[id]; bound {
		return false
	}
	for _, rule := range s.Rules {
		if rule.ProfileID == id {
			return false
		}
	}
	return true
}

func canRemoveDashboardProfile(id string, recovery bool) bool {
	return removableProfile(state, id, active, recovery, busy || locked || settingsCheckpointBlocked ||
		exitRequested || appLegacyCleanupExitRequested || browserProxyShuttingDown.Load())
}

// Confirmation runs a nested message loop: re-read both identity and safety
// before saving, and derive the change from the newest state. No runtime
// reconnect, rule reload or subscription edit is part of catalog deletion.
func removeConfirmedProfile(current func() (State, string, bool), ask func(string) bool, persist func(State) bool) bool {
	s, id, ok := current()
	if !ok {
		return false
	}
	prompt := deleteServerPrompt(s, id)
	if !ask(prompt) {
		return false
	}
	s, now, ok := current()
	if !ok || now != id || deleteServerPrompt(s, id) != prompt {
		return false
	}
	next := s
	next.Profiles = make([]Profile, 0, len(s.Profiles)-1)
	for _, p := range s.Profiles {
		if p.ID != id {
			next.Profiles = append(next.Profiles, p)
		}
	}
	if globalServer(s) == id {
		replacement := ""
		if len(next.Profiles) > 0 {
			replacement = next.Profiles[0].ID
		}
		next = withGlobalServer(next, replacement)
	}
	return persist(next)
}
