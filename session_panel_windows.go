package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

var childRouting atomic.Bool

type byteCounts struct{ Uplink, Downlink uint64 }
type reading struct {
	run   *coreRun
	at    time.Time
	total byteCounts
	ok    bool
}
type panelState struct {
	run                        *coreRun
	started, next, scan, retry time.Time
	prev                       reading
	rate                       byteCounts
	warn                       string
	unavailable                bool
}

var panel panelState
var readings = make(chan reading, 1)
var scanResult = make(chan string, 1)

func configureMeter(x obj, port int) {
	x["stats"] = obj{}
	x["policy"] = obj{"system": obj{"statsInboundUplink": true, "statsInboundDownlink": true}}
	x["metrics"] = obj{"tag": "xp-meter", "listen": fmt.Sprintf("127.0.0.1:%d", port)}
}
func readCounts(port int) (byteCounts, bool) {
	var total byteCounts
	if port < 1 || port > 65535 {
		return total, false
	}
	c := http.Client{Timeout: 1200 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := c.Get(fmt.Sprintf("http://127.0.0.1:%d/debug/vars", port))
	if e != nil {
		return total, false
	}
	defer res.Body.Close()
	var doc struct {
		Stats struct{ Inbound map[string]byteCounts }
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&doc) != nil || doc.Stats.Inbound == nil {
		return total, false
	}
	for _, v := range doc.Stats.Inbound {
		total.Uplink += v.Uplink
		total.Downlink += v.Downlink
	}
	return total, true
}
func (p *panelState) accept(r reading) {
	if r.run != p.run {
		return
	}
	p.unavailable = !r.ok
	if !r.ok {
		return
	}
	a := p.prev
	if a.ok && r.at.After(a.at) && r.total.Uplink >= a.total.Uplink && r.total.Downlink >= a.total.Downlink {
		d := r.at.Sub(a.at).Seconds()
		p.rate = byteCounts{uint64(float64(r.total.Uplink-a.total.Uplink) / d), uint64(float64(r.total.Downlink-a.total.Downlink) / d)}
	}
	p.prev = r
}
func panelLine(now time.Time) string {
	if panel.run == nil || !panel.run.alive() {
		return "Нет активного сеанса"
	}
	elapsed := now.Sub(panel.started).Truncate(time.Second)
	if panel.unavailable || !panel.prev.ok {
		return fmt.Sprintf("%s · статистика недоступна", elapsed)
	}
	return panel.trafficLine(elapsed)
}
func (p panelState) trafficLine(elapsed time.Duration) string {
	return fmt.Sprintf("%s · ↑ %s ↓ %s · всего %s", elapsed,
		sessionQuantity(p.rate.Uplink, 0, 1<<10, "Кбайт/с", "Мбайт/с"),
		sessionQuantity(p.rate.Downlink, 0, 1<<10, "Кбайт/с", "Мбайт/с"),
		sessionQuantity(p.prev.total.Uplink, p.prev.total.Downlink, 1<<20, "МБ", "ГБ"))
}

// Combine counters after division: the sum of two uint64 byte counts need not fit
// in a uint64. Pick the unit from the exact amount, not the rounded display.
func sessionQuantity(a, b, unit uint64, small, large string) string {
	whole, rem := a/unit+b/unit, a%unit+b%unit
	whole, rem = whole+rem/unit, rem%unit
	low := whole < 1024
	label := small
	if !low {
		label = large
		rem += (whole % 1024) * unit
		whole /= 1024
		unit *= 1024
	}
	tenth := (rem*10 + unit/2) / unit
	if tenth == 10 {
		if low && whole == 1023 {
			tenth = 9
		} else {
			whole++
			tenth = 0
		}
	}
	if tenth == 0 {
		if whole == 0 && rem != 0 {
			return "<0,1 " + label
		}
		return fmt.Sprintf("%d %s", whole, label)
	}
	return fmt.Sprintf("%d,%d %s", whole, tenth, label)
}

func conflictNames(paths []string) string {
	names := map[string]bool{}
	for _, path := range paths {
		n := strings.ToLower(filepath.Base(path))
		switch n {
		case "proxifier.exe", "proxyfilter.exe", "clash.exe", "clash-verge.exe", "sing-box.exe", "mihomo.exe", "nekoray.exe", "v2rayn.exe", "wireguard.exe", "openvpn.exe", "tun2socks.exe":
			names[n] = true
		}
	}
	var out []string
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
func pollSessionPanel(now time.Time) {
	if active != panel.run {
		panel = panelState{run: active, started: now, warn: panel.warn, retry: panel.retry}
		if h := controls[idRules]; h != 0 && prefs.HiddenMetrics&8 != 0 {
			call("InvalidateRect", h, 0, 1)
		}
		setText(win, mainWindowTitle())
	}
	select {
	case r := <-readings:
		panel.accept(r)
	default:
	}
	select {
	case s := <-scanResult:
		if s != "" && s != panel.warn {
			log("Возможное пересечение сетевых правил · " + s)
		}
		panel.warn = s
	default:
	}
	if now.After(panel.scan) && !busy {
		panel.scan = now.Add(time.Minute)
		go func() {
			paths, e := runningExecutables()
			if e == nil {
				select {
				case scanResult <- conflictNames(paths):
				default:
				}
			}
		}()
	}
	if active == nil {
		return
	}
	if now.After(panel.next) {
		panel.next = now.Add(2 * time.Second)
		setText(win, mainWindowTitle()+"   ·   "+panelLine(now))
		if h := controls[idRules]; h != 0 && prefs.HiddenMetrics&8 != 0 {
			call("InvalidateRect", h, 0, 0)
		}
		if active.alive() && active.meterPort > 0 {
			go func(r *coreRun) {
				v, ok := readCounts(r.meterPort)
				select {
				case readings <- reading{r, time.Now(), v, ok}:
				default:
				}
			}(active)
		}
	}
	if active != nil && activeRouteProbe.key.run == active && backupDue(now, panel.retry, prefs, globalServer(state), activeRouteProbe.failures) && canQuickSwitch() && dashboardSessionActive() {
		panel.retry = now.Add(3 * time.Minute)
		quickSwitch(prefs.BackupID)
	}
}
func backupDue(now, retry time.Time, p preferences, current string, failures int) bool {
	return p.CheckRoute && p.BackupID != "" && current != "" && p.BackupID != current && failures >= 2 && now.After(retry)
}
func routeEvidence(r *coreRun, path string) string {
	if r == nil || r.activity == nil || !r.alive() {
		return "нет активного сеанса"
	}
	a, ok := r.routePaths[activityKey(path)]
	if !ok {
		return "правило не активно"
	}
	if at, found := r.activity.observed.Load(a.tag); found {
		return "Xray выбрал прокси в " + at.(time.Time).Format("15:04:05")
	}
	return "нет наблюдений Xray"
}
func sessionReport() string {
	s := panelLine(time.Now())
	if panel.warn != "" {
		s += "\r\nВозможное пересечение правил · " + panel.warn
	}
	if prefs.BackupID != "" {
		s += "\r\nРезервный сервер назначен"
		if !prefs.CheckRoute {
			s += " · проверка отключена"
		}
	}
	s += "\r\nВыбор маршрута не подтверждает доставку данных."
	counts := map[string]int{}
	for _, r := range state.Rules {
		p := displayedRulePaths.lookup(r.Path).path
		if p == "" {
			p = r.Path
		}
		result := routeEvidence(active, p)
		if strings.HasPrefix(result, "Xray") {
			result = "Xray выбрал прокси"
		}
		counts[result]++
	}
	for k, n := range counts {
		s += fmt.Sprintf("\r\n%s — %d", k, n)
	}
	return s
}
func showSessionMenu(x, y int32) {
	items := []menuItem{item(841, "Состояние и конфликты"), item(842, "Проверить выбранную программу"), checked(843, "Дочерние процессы", prefs.Children), item(844, "Выделенный сервер в резерв"), item(845, "Убрать резерв"), checked(853, "Маршрут вместо пути EXE", prefs.HiddenMetrics&8 != 0)}
	for i, s := range serverTableHeadings[1:] {
		items = append(items, checked(850+i, "Столбец · "+s, prefs.HiddenMetrics&(1<<i) == 0))
	}
	id := openMenuAligned(x, y, 8, items)
	if busy || locked || exitRequested || settingsCheckpointBlocked {
		return
	}
	next := prefs
	switch id {
	case 841:
		message(sessionReport(), 0x40)
		return
	case 842:
		i := selectedRuleIndex()
		if i < 0 || i >= len(state.Rules) {
			message("Выберите правило программы.", 0x40)
			return
		}
		p := state.Rules[i].Path
		if got := displayedRulePaths.lookup(p); got.path != "" {
			p = got.path
		}
		message(filepath.Base(p)+"\n"+routeEvidence(active, p)+"\nВыбор маршрута не подтверждает доставку данных.", 0x40)
		return
	case 843:
		if active != nil || hasJournal() {
			message("Сначала отключите соединение.", 0x40)
			return
		}
		next.Children = !next.Children
	case 844:
		p, ok := chosen()
		if !ok || p.SubscriptionStale || p.ID == globalServer(state) {
			message("Выберите другой доступный сервер.", 0x40)
			return
		}
		if !next.CheckRoute {
			message("Сначала включите проверку маршрута в фоне.", 0x40)
			return
		}
		if !confirm("После двух сбоев HTTPS переключить все правила на " + p.Name + "?") {
			return
		}
		next.BackupID = p.ID
	case 845:
		next.BackupID = ""
	case 850, 851, 852, 853:
		next.HiddenMetrics ^= 1 << (id - 850)
	default:
		return
	}
	if err := savePreferences(next); err != nil {
		message(err.Error(), 0x10)
		return
	}
	prefs = next
	childRouting.Store(next.Children)
	invalidateServerTableHeader()
	call("InvalidateRect", controls[idProfiles], 0, 1)
	updateDashboardProgramHeadings()
	if h := controls[idRules]; h != 0 {
		call("InvalidateRect", h, 0, 1)
	}
}
