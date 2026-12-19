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
	"regexp"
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
	diagRuleAmbiguous
	diagRuleAccessDenied
	diagRuleRejected
	diagSessionStarted
	diagSessionStopped
	diagSessionStopUnknown
	diagBrowserApplyFailed
	diagCoreFallback
	diagRouteApplied
	diagRouteApplyFailed
	diagRouteCancelled
	diagRouteRollbackSucceeded
	diagRouteRollbackFailed
	diagManualTCPOK
	diagManualTCPFailed
	diagManualHTTPSOK
	diagManualHTTPSFailed
	diagFilterError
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
	diagCancelled
	diagProbeUnexpectedStatus
	diagCoreNotReady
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
	Session   string        `json:"session,omitempty"`
	Version   string        `json:"version,omitempty"`
}

var validDiagnosticID = regexp.MustCompile(`^[a-f0-9]{16}$`)
var validDiagnosticVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-preview\.[0-9]{1,6})?$`)

type diagScope struct {
	session  [8]byte
	incident [8]byte
	version  string
}

func diagnosticHexID(id [8]byte) string {
	if id == ([8]byte{}) {
		return ""
	}
	return hex.EncodeToString(id[:])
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
	{"XProxy", "restore", "error", "restore_failed", "Не удалось восстановить прежние сетевые настройки"},
	{"XProxy", "restore", "info", "restore_succeeded", "Прежние сетевые настройки восстановлены"},
	{"XProxy", "rules", "error", "executable_missing", "Исполняемый файл из правила не найден"},
	{"XProxy", "rules", "error", "executable_ambiguous", "Найдено несколько подходящих процессов; правило не применено"},
	{"XProxy", "rules", "error", "executable_access_denied", "Windows отказала в доступе к исполняемому файлу; правило не применено"},
	{"XProxy", "rules", "error", "rule_rejected", "Не удалось подтвердить исполняемый файл или применимость правила"},
	{"XProxy", "session_start", "info", "session_started", "Локальный сеанс запущен; доступность сервера этим не проверена"},
	{"XProxy", "session_stop", "info", "session_stopped", "Локальный сеанс остановлен"},
	{"XProxy", "session_stop", "warning", "session_stop_unconfirmed", "Остановка локального сеанса не подтверждена"},
	{"XProxy", "browser_apply", "error", "browser_proxy_apply_failed", "Не удалось применить правила к прокси Windows"},
	{"Xray", "startup", "warning", "core_fallback", "После ошибки запуска выбрано встроенное ядро Xray"},
	{"XProxy", "route_apply", "info", "route_applied", "Настройки подключения применены"},
	{"XProxy", "route_apply", "error", "route_not_applied", "Настройки подключения не применены"},
	{"XProxy", "route_apply", "info", "route_apply_cancelled", "Применение настроек подключения отменено"},
	{"XProxy", "route_restore", "info", "route_rollback_succeeded", "Предыдущий локальный сеанс восстановлен; сервер этим не проверен"},
	{"XProxy", "route_restore", "error", "route_rollback_failed", "Не удалось полностью восстановить предыдущий сеанс"},
	{"XProxy", "manual_tcp", "info", "tcp_probe_ok", "Ручная проверка: TCP до сервера подтверждён; HTTPS и правило EXE не проверены"},
	{"XProxy", "manual_tcp", "error", "tcp_probe_failed", "Ручная проверка: TCP до сервера не подтверждён"},
	{"XProxy", "manual_https", "info", "https_probe_ok", "Ручная проверка: тестовый HTTPS-запрос через прокси подтверждён; правило EXE не проверено"},
	{"XProxy", "manual_https", "error", "https_probe_failed", "Ручная проверка: тестовый HTTPS-запрос через прокси не подтверждён"},
	{"ProxiFyre", "runtime", "error", "filter_error", "Ошибка сетевого фильтра"},
}
var diagConnectionCodes = [...]string{"", "connection_refused", "server_refused", "timeout", "connection_reset", "dns_failed", "authentication_failed", "tls_certificate_failed", "handshake_failed", "address_unreachable", "cancelled", "unexpected_status", "local_proxy_not_ready"}
var diagConnectionText = [...]string{"", "Соединение отклонено", "Соединение отклонено сервером", "Истекло время ожидания", "Соединение сброшено", "Адрес не найден", "Ошибка авторизации", "Ошибка сертификата TLS", "Ошибка согласования соединения", "Адрес недоступен", "Действие отменено", "Тестовый сервер вернул неожиданный HTTP-статус", "Локальный прокси для проверки не запущен"}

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
	return e.Kind > 0 && int(e.Kind) < len(diagDefinitions) && int(e.Code) < len(diagConnectionCodes) && e.Transport <= diagUDP && int(e.Route) < len(diagRoutes) && (e.Route == diagRouteUnknown || e.Kind == diagXrayOutbound) && e.Count > 0 && !e.First.IsZero() && !e.Last.Before(e.First) &&
		(e.Session == "" || validDiagnosticID.MatchString(e.Session)) &&
		(e.Version == "" || validDiagnosticVersion.MatchString(e.Version))
}
func (d *diagLog) record(kind diagKind, code diagCode, protocol diagTransport, incident [8]byte, now time.Time) {
	d.recordRouted(kind, code, protocol, diagRouteUnknown, incident, now)
}
func (d *diagLog) recordRouted(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, incident [8]byte, now time.Time) {
	d.recordScoped(kind, code, protocol, route, diagScope{incident: incident}, now)
}

func (d *diagLog) recordScoped(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, scope diagScope, now time.Time) {
	e := diagEvent{First: now, Last: now, Kind: kind, Code: code, Transport: protocol, Route: route,
		Incident: scope.incident, Count: 1, Session: diagnosticHexID(scope.session), Version: scope.version}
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
		if old.Kind == kind && old.Code == code && old.Transport == protocol && old.Route == route && old.Incident == e.Incident && old.Session == e.Session && old.Version == e.Version && delta >= 0 && now.Sub(old.First) < 5*time.Minute {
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
	Session     string    `json:"session"`
	Version     string    `json:"xproxy_version"`
	Source      string    `json:"source"`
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
	route, source := "", "component"
	stage := def.stage
	switch e.Kind {
	case diagXrayOutbound:
		route = diagRoutes[e.Route]
		description += " (" + diagRouteText[e.Route] + ")"
		source = [...]string{"unknown", "program_traffic", "site_traffic", "site_traffic", "local_probe_or_block"}[e.Route]
		// Old rows retain their historical scope. A generic timeout or reset
		// gives no evidence about the exact step within the outbound leg.
		if e.Version != "" {
			switch e.Code {
			case diagDNS:
				stage = "dns_resolution"
			case diagAuth:
				stage = "authentication"
			case diagTLS:
				stage = "tls_certificate"
			case diagHandshake:
				stage = "handshake"
			case diagRefused, diagServerRefused:
				stage = "connection_rejected"
			}
		}
	case diagManualTCPOK, diagManualTCPFailed, diagManualHTTPSOK, diagManualHTTPSFailed:
		source = "manual_check"
	case diagSessionStarted, diagSessionStopped, diagSessionStopUnknown, diagBrowserApplyFailed:
		source = "session"
	case diagRouteApplied, diagRouteApplyFailed, diagRouteCancelled, diagRouteRollbackSucceeded, diagRouteRollbackFailed:
		source = "route_change"
	case diagRuleMissing, diagRuleAmbiguous, diagRuleAccessDenied, diagRuleRejected:
		source = "program_rule"
	}
	session, version := e.Session, e.Version
	if session == "" {
		session = "unknown"
	}
	if version == "" {
		version = "unknown"
	}
	return diagReportEvent{
		First: e.First, Last: e.Last, Component: def.component, Stage: stage, Severity: def.severity,
		Code: code, Description: description, Protocol: proto, Route: route, Incident: diagnosticHexID(e.Incident),
		Count: e.Count, Session: session, Version: version, Source: source,
	}, true
}

type diagReportInfo struct {
	Generated          time.Time  `json:"generated"`
	XProxy             string     `json:"xproxy"`
	Windows            string     `json:"windows"`
	Architecture       string     `json:"architecture"`
	BundledXray        string     `json:"bundled_xray"`
	BundledProxiFyre   string     `json:"bundled_proxifyre"`
	InstalledProxiFyre string     `json:"installed_proxifyre,omitempty"`
	SnapshotAt         *time.Time `json:"snapshot_at,omitempty"`
	PeriodHours        int        `json:"period_hours,omitempty"`
	ComponentFilter    string     `json:"component_filter,omitempty"`
}

type diagReportTally struct {
	Groups      int        `json:"groups"`
	Occurrences uint64     `json:"occurrences"`
	LastEvent   *time.Time `json:"last_event,omitempty"`
}

func writeDiagZIP(w io.Writer, info diagReportInfo, events []diagEvent) error {
	z := zip.NewWriter(w)
	summary := fmt.Sprintf("Диагностика XProxy %s\nСоздано: %s\nWindows: %s (%s)\nВерсии в комплекте: Xray %s; ProxiFyre %s.\n\nЖурнал содержит только диагностические категории, без адресов, имён программ, путей и учётных данных.\nОшибки исходящего соединения относятся к отдельным запросам или проверкам Xray и не означают, что весь сеанс прервался.\n\n", info.XProxy, info.Generated.Format(time.RFC3339), info.Windows, info.Architecture, info.BundledXray, info.BundledProxiFyre)
	if info.InstalledProxiFyre != "" {
		summary += fmt.Sprintf("Установленная служба ProxiFyre: %s.\n\n", info.InstalledProxiFyre)
	}
	if info.SnapshotAt != nil {
		summary += fmt.Sprintf("Снимок прочитан: %s. Период: последние %d ч.\n", info.SnapshotAt.Format(time.RFC3339), info.PeriodHours)
	}
	if info.ComponentFilter != "" {
		summary += "Компонент: " + info.ComponentFilter + ".\n"
	}
	rows := make([]diagReportEvent, 0, len(events))
	tally := diagReportTally{}
	var lines strings.Builder
	for _, e := range events {
		if row, ok := reportDiag(e); ok {
			rows = append(rows, row)
			tally.Groups++
			tally.Occurrences += uint64(row.Count)
			if tally.LastEvent == nil || row.Last.After(*tally.LastEvent) {
				stamp := row.Last
				tally.LastEvent = &stamp
			}
			fmt.Fprintf(&lines, "%s | %s | %s · %s | %s (×%d)\n", row.Last.Format(time.RFC3339), row.Component, row.Stage, row.Code, row.Description, row.Count)
		}
	}
	summary += fmt.Sprintf("Групп: %d; отдельных событий с учётом повторов: %d. Это не доля отказов.\n", tally.Groups, tally.Occurrences)
	if tally.LastEvent != nil {
		summary += fmt.Sprintf("Последнее событие в снимке: %s.\n", tally.LastEvent.Format(time.RFC3339))
	}
	summary += "\n"
	if len(rows) == 0 {
		lines.WriteString("Событий за выбранный период нет.\n")
	}
	b, err := json.MarshalIndent(struct {
		Schema int               `json:"schema"`
		Info   diagReportInfo    `json:"info"`
		Events []diagReportEvent `json:"events"`
		Tally  diagReportTally   `json:"tally"`
	}{1, info, rows, tally}, "", "  ")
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
