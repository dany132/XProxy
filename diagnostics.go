package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// A diagnostic event deliberately accepts no free-form source text. Both the
// local file and export use the same allowlisted categories.
type diagKind uint8

const (
	diagXrayOutbound diagKind = iota + 1
	diagXrayExit
	diagXrayStartup
	diagFilterLog
	diagFilterStart
	diagFilterHealth
	diagDriverHealth
	diagComponentCheck
	diagDriverStart
	diagRecoveryFailed
	diagRecoverySucceeded
	diagRuleMissing
)

type diagCode uint8

const (
	diagUnknown diagCode = iota
	diagRefused
	diagServerRefused
	diagTimeout
	diagReset
	diagDNS
	diagAuth
	diagTLS
	diagHandshake
	diagUnreachable
)

type diagTransport uint8

const (
	diagNoTransport diagTransport = iota
	diagTCP
	diagUDP
)

type diagRoute uint8

const (
	diagRouteUnknown diagRoute = iota
	diagRouteProgram
	diagRouteSiteProxy
	diagRouteSiteDirect
	diagRouteLocal
)

var diagRoutes = [...]string{"unknown", "program_via_proxy", "site_via_proxy", "site_direct", "local_check_or_block"}
var diagRouteText = [...]string{"маршрут не определён", "правило программы, через сервер", "правило сайта, через сервер", "правило сайта, напрямую", "локальная проверка или блокировка"}

type diagEvent struct {
	First     time.Time     `json:"first"`
	Last      time.Time     `json:"last"`
	Kind      diagKind      `json:"kind"`
	Code      diagCode      `json:"code"`
	Transport diagTransport `json:"transport"`
	Incident  [8]byte       `json:"incident"`
	Route     diagRoute     `json:"route,omitempty"`
	Count     uint32        `json:"count"`
}

func newDiagIncident() (incident [8]byte) { _, _ = rand.Read(incident[:]); return }

type diagDefinition struct{ component, stage, severity, code, message string }

var diagDefinitions = [...]diagDefinition{
	{},
	{"Xray", "outbound", "error", "outbound_failed", "Ошибка исходящего соединения"},
	{"Xray", "runtime", "error", "process_exit", "Процесс Xray неожиданно завершился"},
	{"Xray", "startup", "error", "startup_failed", "Не удалось запустить Xray"},
	{"ProxiFyre", "runtime", "warning", "filter_warning", "Предупреждение сетевого фильтра"},
	{"ProxiFyre", "startup", "error", "startup_failed", "Не удалось подготовить или запустить фильтр"},
	{"ProxiFyre", "health", "error", "filter_unavailable", "Служба фильтра недоступна или отключена"},
	{"Windows Packet Filter", "health", "error", "driver_unavailable", "Драйвер недоступен или отключён"},
	{"XProxy", "health", "warning", "health_check_failed", "Не удалось проверить компоненты"},
	{"Windows Packet Filter", "startup", "error", "driver_start_failed", "Не удалось подготовить драйвер"},
	{"XProxy", "restore", "error", "restore_failed", "Не удалось восстановить конфигурацию фильтра"},
	{"XProxy", "restore", "info", "restore_succeeded", "Конфигурация фильтра восстановлена"},
	{"XProxy", "rules", "error", "executable_missing", "Исполняемый файл из правила не найден"},
}
var diagConnectionCodes = [...]string{"", "connection_refused", "server_refused", "timeout", "connection_reset", "dns_failed", "authentication_failed", "tls_certificate_failed", "handshake_failed", "address_unreachable"}
var diagConnectionText = [...]string{"", "Соединение отклонено", "Соединение отклонено сервером", "Истекло время ожидания", "Соединение сброшено", "Адрес не найден", "Ошибка авторизации", "Ошибка сертификата TLS", "Ошибка согласования соединения", "Адрес недоступен"}

const diagMaxEvents = 512
const diagDiskLimit = 200 << 10
const diagMaxAge = 30 * 24 * time.Hour

type diagLog struct {
	mu                                    sync.Mutex
	read                                  func() ([]byte, error)
	save                                  func([]byte) error
	loaded, dirty, scheduled, writeFailed bool
	events                                []diagEvent
}

func (d *diagLog) load() {
	if d.loaded {
		return
	}
	d.loaded = true
	b, err := d.read()
	if err != nil {
		d.writeFailed = !os.IsNotExist(err)
		return
	}
	var events []diagEvent
	if len(b) > diagDiskLimit || json.Unmarshal(b, &events) != nil {
		d.writeFailed = true
		return
	}
	for _, e := range events {
		if len(d.events) >= diagMaxEvents {
			break
		}
		if validDiagEvent(e) {
			d.events = append(d.events, e)
		}
	}
}
func validDiagEvent(e diagEvent) bool {
	return e.Kind > 0 && int(e.Kind) < len(diagDefinitions) && int(e.Code) < len(diagConnectionCodes) && e.Transport <= diagUDP && int(e.Route) < len(diagRoutes) && (e.Route == diagRouteUnknown || e.Kind == diagXrayOutbound) && e.Count > 0 && !e.First.IsZero() && !e.Last.Before(e.First)
}
func (d *diagLog) record(kind diagKind, code diagCode, protocol diagTransport, incident [8]byte, now time.Time) {
	d.recordRouted(kind, code, protocol, diagRouteUnknown, incident, now)
}
func (d *diagLog) recordRouted(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, incident [8]byte, now time.Time) {
	e := diagEvent{First: now, Last: now, Kind: kind, Code: code, Transport: protocol, Route: route, Incident: incident, Count: 1}
	if !validDiagEvent(e) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.load()
	d.dirty = true
	// Coalesce bursts for the same incident and code, even when other errors
	// interleave. Store the recent occurrence count and first/last timestamps.
	n := len(d.events)
	for i := n - 1; i >= max(0, n-32); i-- {
		old := &d.events[i]
		delta := now.Sub(old.Last)
		if old.Kind == kind && old.Code == code && old.Transport == protocol && old.Route == route && old.Incident == incident && delta >= 0 && now.Sub(old.First) < 5*time.Minute {
			old.Last = now
			if old.Count < ^uint32(0) {
				old.Count++
			}
			d.schedule()
			return
		}
	}
	if n >= diagMaxEvents {
		copy(d.events, d.events[1:])
		d.events = d.events[:n-1]
	}
	d.events = append(d.events, e)
	d.schedule()
}
func (d *diagLog) schedule() {
	if d.scheduled {
		return
	}
	d.scheduled = true
	time.AfterFunc(750*time.Millisecond, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.scheduled = false
		d.flushLocked()
	})
}
func (d *diagLog) flush() { d.mu.Lock(); defer d.mu.Unlock(); d.flushLocked() }
func (d *diagLog) flushLocked() {
	if !d.dirty {
		return
	}
	b, err := json.Marshal(d.events)
	if err == nil {
		err = d.save(b)
	}
	d.writeFailed = err != nil
	if err == nil {
		d.dirty = false
	}
}
func (d *diagLog) snapshot(now time.Time, period time.Duration, kind string) ([]diagEvent, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.load()
	var events []diagEvent
	for _, e := range d.events {
		if e.Last.Before(now.Add(-period)) {
			continue
		}
		if kind != "" && diagDefinitions[e.Kind].component != kind {
			continue
		}
		events = append(events, e)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Last.Before(events[j].Last) })
	return events, d.writeFailed
}

type diagReportEvent struct {
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Component   string    `json:"component"`
	Stage       string    `json:"stage"`
	Severity    string    `json:"severity"`
	Code        string    `json:"code"`
	Description string    `json:"description"`
	Protocol    string    `json:"protocol,omitempty"`
	Route       string    `json:"route,omitempty"`
	Incident    string    `json:"incident,omitempty"`
	Count       uint32    `json:"count"`
}

func reportDiag(e diagEvent) (diagReportEvent, bool) {
	if !validDiagEvent(e) {
		return diagReportEvent{}, false
	}
	def := diagDefinitions[e.Kind]
	code, description := def.code, def.message
	if e.Code != diagUnknown {
		code += ":" + diagConnectionCodes[e.Code]
		description += ". " + diagConnectionText[e.Code]
	}
	proto := [...]string{"", "TCP", "UDP"}[e.Transport]
	incident := ""
	if e.Incident != ([8]byte{}) {
		incident = hex.EncodeToString(e.Incident[:])
	}
	route := ""
	if e.Kind == diagXrayOutbound {
		route = diagRoutes[e.Route]
		description += " (" + diagRouteText[e.Route] + ")"
	}
	return diagReportEvent{e.First, e.Last, def.component, def.stage, def.severity, code, description, proto, route, incident, e.Count}, true
}

type diagReportInfo struct {
	Generated          time.Time `json:"generated"`
	XProxy             string    `json:"xproxy"`
	Windows            string    `json:"windows"`
	Architecture       string    `json:"architecture"`
	BundledXray        string    `json:"bundled_xray"`
	BundledProxiFyre   string    `json:"bundled_proxifyre"`
	InstalledProxiFyre string    `json:"installed_proxifyre,omitempty"`
}

func writeDiagZIP(w io.Writer, info diagReportInfo, events []diagEvent) error {
	z := zip.NewWriter(w)
	summary := fmt.Sprintf("Диагностика XProxy %s\nСоздано: %s\nWindows: %s (%s)\nВерсии в комплекте: Xray %s; ProxiFyre %s.\n\nЖурнал содержит только диагностические категории, без адресов, имён программ, путей и учётных данных.\nОшибки исходящего соединения относятся к отдельным запросам или проверкам Xray и не означают, что весь сеанс прервался.\n\n", info.XProxy, info.Generated.Format(time.RFC3339), info.Windows, info.Architecture, info.BundledXray, info.BundledProxiFyre)
	if info.InstalledProxiFyre != "" {
		summary += fmt.Sprintf("Установленная служба ProxiFyre: %s.\n\n", info.InstalledProxiFyre)
	}
	rows := make([]diagReportEvent, 0, len(events))
	var lines strings.Builder
	for _, e := range events {
		if row, ok := reportDiag(e); ok {
			rows = append(rows, row)
			fmt.Fprintf(&lines, "%s | %s | %s | %s (×%d)\n", row.Last.Format(time.RFC3339), row.Component, row.Code, row.Description, row.Count)
		}
	}
	if len(rows) == 0 {
		lines.WriteString("Событий за выбранный период нет.\n")
	}
	b, err := json.MarshalIndent(struct {
		Schema int               `json:"schema"`
		Info   diagReportInfo    `json:"info"`
		Events []diagReportEvent `json:"events"`
	}{1, info, rows}, "", "  ")
	if err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"summary.txt", []byte(summary + lines.String())},
		{"events.json", b},
	} {
		f, err := z.Create(file.name)
		if err != nil {
			return err
		}
		if _, err = f.Write(file.data); err != nil {
			return err
		}
	}
	return z.Close()
}
func buildDiagZIP(info diagReportInfo, events []diagEvent) ([]byte, error) {
	var b bytes.Buffer
	err := writeDiagZIP(&b, info, events)
	return b.Bytes(), err
}
