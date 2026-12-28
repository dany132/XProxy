package main

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

var dashboardPinned bool

func togglePinned() {
	after := ^uintptr(0)
	if dashboardPinned {
		after = ^uintptr(1)
	}
	if call("SetWindowPos", win, after, 0, 0, 0, 0, 0x13) != 0 {
		dashboardPinned = !dashboardPinned
	}
}
func canQuickSwitch() bool {
	return !busy && !locked && !exitRequested && !settingsCheckpointBlocked && !appLegacyCleanupExitRequested && ((active == nil && !hasJournal() && !hasBrowserProxyJournal()) || (active != nil && active.alive()))
}
func quickSwitch(id string) {
	if !canQuickSwitch() {
		return
	}
	for i, p := range state.Profiles {
		if p.ID == id && !p.SubscriptionStale {
			send(controls[idProfiles], 0x186, uintptr(i), 0)
			status()
			handle(idSwitch)
			return
		}
	}
}

var metricHistory = map[string][]string{}
var getMeasured = map[string]time.Time{}

func measurement(s string) (float64, bool) {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(fields[0], ",", "."), 64)
	return n, err == nil && n >= 0 && !math.IsInf(n, 0)
}
func rememberMetric(u probeUpdate) {
	if u.column == serverMetricGET {
		delete(getMeasured, u.id)
		if _, ok := measurement(u.value); ok {
			getMeasured[u.id] = time.Now()
		}
	}
	if u.detail == "" {
		return
	}
	h := append(metricHistory[u.id], time.Now().Format("15:04:05")+"    "+serverProbeSteps[u.column].label+"    "+u.value)
	metricHistory[u.id] = h[max(0, len(h)-12):]
}
func showMetricHistory(p Profile) {
	h := metricHistory[p.ID]
	if len(h) == 0 {
		message("Для этого сервера ещё нет замеров в текущем сеансе.", 0x40)
		return
	}
	message(p.Name+"\n\n"+strings.Join(h, "\n"), 0x40)
}
func pickBestGET() {
	if !canQuickSwitch() {
		return
	}
	best := math.Inf(1)
	var chosenID string
	for _, p := range state.Profiles {
		n, ok := measurement(metrics[p.ID][serverMetricGET])
		if ok && !p.SubscriptionStale && time.Since(getMeasured[p.ID]) < 15*time.Minute && n < best {
			best = n
			chosenID = p.ID
		}
	}
	if chosenID == "" {
		message("Сначала выполните GET-проверки. Учитываются результаты за последние 15 минут.", 0x40)
		return
	}
	quickSwitch(chosenID)
}
func sortServers(column, index int) {
	if busy || locked || active != nil || settingsCheckpointBlocked || hasJournal() || hasBrowserProxyJournal() {
		message("Сортировка доступна при отключённом соединении.", 0x40)
		return
	}
	next := cloneState()
	selected := next.Profiles[index].ID
	sort.SliceStable(next.Profiles, func(i, j int) bool {
		a, b := next.Profiles[i], next.Profiles[j]
		if column < 0 {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		x, ok := measurement(metrics[a.ID][column])
		y, valid := measurement(metrics[b.ID][column])
		if ok != valid {
			return ok
		}
		if column == serverMetricSpeed {
			return x > y
		}
		return x < y
	})
	if save(next) {
		for i, p := range state.Profiles {
			if p.ID == selected {
				send(controls[idProfiles], 0x186, uintptr(i), 0)
				break
			}
		}
		status()
	}
}
