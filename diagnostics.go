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
	diagComponentUpdateLifecycle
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
	diagUnexpectedEOF
)

// A phase records only positive evidence from the source, not a phase
// guessed from a generic timeout, reset or EOF.
type diagPhase uint8

const (
	diagPhaseUnknown diagPhase = iota
	diagPhaseConnect
	diagPhaseRead
	diagPhaseWrite
	diagPhaseTransfer
	diagPhaseTLS
	diagPhaseDNS
)

var diagPhaseNames = [...]string{"unknown", "connecting", "reading", "writing", "transferring", "tls_verification", "dns_resolution"}
var diagPhaseText = [...]string{"этап не определён", "при установлении соединения", "при чтении", "при записи", "при передаче данных", "при проверке TLS", "при разрешении DNS"}

type diagUpdateComponent uint8

const (
	_ diagUpdateComponent = iota
	diagUpdateCore
	diagUpdateManagedFilter
	diagUpdateExternalFilter
	diagUpdateUnclassifiedFilter
	diagUpdateTransaction
)

type diagUpdateStage uint8

const (
	_ diagUpdateStage = iota
	diagUpdateCheck
	diagUpdateCompatibility
	diagUpdateDownload
	diagUpdatePackageVerify
	diagUpdatePreflight
	diagUpdateStopPrevious
	diagUpdateActivate
	diagUpdateReconnectCandidate
	diagUpdateVerifyCandidate
	diagUpdateCommit
	diagUpdateStopCandidate
	diagUpdateRollback
	diagUpdateReconnectPrevious
	diagUpdateVerifyPrevious
	diagUpdateRecovery
	diagUpdateCompleted
)

type diagUpdateResult uint8

const (
	_ diagUpdateResult = iota
	diagUpdateUnavailable
	diagUpdateOffered
	diagUpdateCurrent
	diagUpdateBlocked
	diagUpdateFailed
	diagUpdateCancelled
	diagUpdateVerified
	diagUpdateSucceeded
	diagUpdateStarted
	diagUpdateRebootRequired
	diagUpdateDeferred
	diagUpdateDriverBlocked
	diagUpdateRuntimeBlocked
	diagUpdatePackageUnproven
	diagUpdateTimedOut
)

var diagUpdateComponentNames = [...]string{"", "xray_geo", "proxifyre_managed", "proxifyre_external", "proxifyre_unclassified", "transaction"}
var diagUpdateComponentText = [...]string{"", "Xray, GeoSite и GeoIP", "штатный ProxiFyre", "отдельный ProxiFyre", "ProxiFyre (тип установки не определён)", "обновление компонентов"}
var diagUpdateStageNames = [...]string{"", "check", "compatibility", "download", "package_verify", "preflight", "stop_previous", "activate", "reconnect_candidate", "verify_candidate", "commit", "stop_candidate", "rollback", "reconnect_previous", "verify_previous", "recovery", "completed"}
var diagUpdateStageText = [...]string{"", "проверка обновлений", "проверка совместимости", "загрузка пакета", "проверка пакета", "проверки перед переключением", "остановка прежнего сеанса", "установка компонента", "переподключение", "проверка нового сеанса", "завершение установки", "остановка пробного сеанса", "откат компонента", "перезапуск прежнего сеанса", "проверка прежнего сеанса", "восстановление", "итог"}
var diagUpdateResultNames = [...]string{"", "unavailable", "offered", "current", "blocked", "failed", "cancelled", "verified", "succeeded", "started", "reboot_required", "deferred", "driver_blocked", "runtime_blocked", "package_unproven", "timed_out"}
var diagUpdateResultText = [...]string{"", "недоступно", "обновление доступно", "более новый подходящий пакет не найден", "проверка не разрешила продолжить", "не удалось", "отменено", "подтверждено", "выполнено", "начато", "требуется перезагрузка", "отложено", "драйвер не готов или несовместим", "библиотеки Windows не готовы", "не удалось подтвердить пакет", "истекло время ожидания"}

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
	First           time.Time           `json:"first"`
	Last            time.Time           `json:"last"`
	Kind            diagKind            `json:"kind"`
	Code            diagCode            `json:"code"`
	Transport       diagTransport       `json:"transport"`
	Incident        [8]byte             `json:"incident"`
	Route           diagRoute           `json:"route,omitempty"`
	Phase           diagPhase           `json:"phase,omitempty"`
	UpdateComponent diagUpdateComponent `json:"update_component,omitempty"`
	UpdateStage     diagUpdateStage     `json:"update_stage,omitempty"`
	UpdateResult    diagUpdateResult    `json:"update_result,omitempty"`
	Count           uint32              `json:"count"`
	Session         string              `json:"session,omitempty"`
	Version         string              `json:"version,omitempty"`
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
	{"XProxy", "manual_tcp", "info", "tcp_probe_ok", "Ручная проверка: TCP до сервера подтверждён; GET-пинг через прокси и правило EXE не проверены"},
	{"XProxy", "manual_tcp", "error", "tcp_probe_failed", "Ручная проверка: TCP до сервера не подтверждён"},
	{"XProxy", "manual_https", "info", "https_probe_ok", "Ручная проверка: тестовый GET-запрос HTTPS через прокси подтверждён; правило EXE не проверено"},
	{"XProxy", "manual_https", "error", "https_probe_failed", "Ручная проверка: тестовый GET-запрос HTTPS через прокси не подтверждён"},
	{"ProxiFyre", "runtime", "error", "filter_error", "Ошибка сетевого фильтра"},
	{"XProxy", "component_update", "info", "component_update", "Обновление компонентов"},
}
var diagConnectionCodes = [...]string{"", "connection_refused", "server_refused", "timeout", "connection_reset", "dns_failed", "authentication_failed", "tls_certificate_failed", "handshake_failed", "address_unreachable", "cancelled", "unexpected_status", "local_proxy_not_ready", "unexpected_eof"}
var diagConnectionText = [...]string{"", "Соединение отклонено", "Соединение отклонено сервером", "Истекло время ожидания", "Соединение сброшено", "Адрес не найден", "Ошибка авторизации", "Ошибка сертификата TLS", "Ошибка согласования соединения", "Адрес недоступен", "Действие отменено", "Тестовый сервер вернул неожиданный HTTP-статус", "Локальный прокси для проверки не запущен", "Данные закончились раньше ожидаемого"}

const diagMaxEvents = 512
const diagDiskLimit = 200 << 10
const diagMaxAge = 30 * 24 * time.Hour

type diagLog struct {
	mu                                    sync.Mutex
	read                                  func() ([]byte, error)
	save                                  func([]byte) error
	loaded, dirty, scheduled, writeFailed bool
	readFailed                            bool
	events                                []diagEvent
	omittedStored                         int
	retentionBound                        bool
}

func (d *diagLog) load() {
	if d.loaded {
		return
	}
	d.loaded = true
	b, err := d.read()
	if err != nil {
		d.readFailed = !os.IsNotExist(err)
		return
	}
	// Isolate a malformed or unknown row instead of losing previously stored
	// events. Decode only into the fixed schema; never retain raw row data.
	var rows []json.RawMessage
	if len(b) > diagDiskLimit || json.Unmarshal(b, &rows) != nil {
		d.readFailed = true
		return
	}
	d.retentionBound = len(rows) >= diagMaxEvents
	if len(rows) > diagMaxEvents {
		d.omittedStored = len(rows) - diagMaxEvents
		rows = rows[len(rows)-diagMaxEvents:]
	}
	for _, raw := range rows {
		var e diagEvent
		if json.Unmarshal(raw, &e) != nil || !validDiagEvent(e) {
			d.omittedStored++
			continue
		}
		d.events = append(d.events, e)
	}
}

func validDiagEvent(e diagEvent) bool {
	if e.Kind == 0 || int(e.Kind) >= len(diagDefinitions) || int(e.Code) >= len(diagConnectionCodes) ||
		e.Transport > diagUDP || int(e.Route) >= len(diagRoutes) || int(e.Phase) >= len(diagPhaseNames) ||
		(e.Route != diagRouteUnknown || e.Phase != diagPhaseUnknown) && e.Kind != diagXrayOutbound ||
		e.Count == 0 || e.First.IsZero() || e.Last.Before(e.First) || e.Last.Year() > 9999 || e.First.Year() < 1 ||
		e.Session != "" && !validDiagnosticID.MatchString(e.Session) ||
		e.Version != "" && !validDiagnosticVersion.MatchString(e.Version) {
		return false
	}
	if e.Kind == diagComponentUpdateLifecycle {
		return e.Code == diagUnknown && e.Transport == diagNoTransport &&
			e.UpdateComponent != 0 && int(e.UpdateComponent) < len(diagUpdateComponentNames) &&
			e.UpdateStage != 0 && int(e.UpdateStage) < len(diagUpdateStageNames) &&
			e.UpdateResult != 0 && int(e.UpdateResult) < len(diagUpdateResultNames)
	}
	return e.UpdateComponent == 0 && e.UpdateStage == 0 && e.UpdateResult == 0
}
func (d *diagLog) record(kind diagKind, code diagCode, protocol diagTransport, incident [8]byte, now time.Time) {
	d.recordRouted(kind, code, protocol, diagRouteUnknown, incident, now)
}
func (d *diagLog) recordRouted(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, incident [8]byte, now time.Time) {
	d.recordScoped(kind, code, protocol, route, diagScope{incident: incident}, now)
}

func (d *diagLog) recordScoped(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, scope diagScope, now time.Time) {
	d.recordScopedPhase(kind, code, protocol, route, diagPhaseUnknown, scope, now)
}

func (d *diagLog) recordScopedPhase(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, phase diagPhase, scope diagScope, now time.Time) {
	d.appendEvent(diagEvent{First: now, Last: now, Kind: kind, Code: code, Transport: protocol, Route: route, Phase: phase,
		Incident: scope.incident, Count: 1, Session: diagnosticHexID(scope.session), Version: scope.version})
}

func (d *diagLog) recordComponentUpdate(component diagUpdateComponent, stage diagUpdateStage, result diagUpdateResult, scope diagScope, now time.Time) {
	d.appendEvent(diagEvent{First: now, Last: now, Kind: diagComponentUpdateLifecycle,
		UpdateComponent: component, UpdateStage: stage, UpdateResult: result,
		Incident: scope.incident, Count: 1, Session: diagnosticHexID(scope.session), Version: scope.version})
}

func (d *diagLog) appendEvent(e diagEvent) {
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
		delta := e.Last.Sub(old.Last)
		if old.Kind == e.Kind && old.Code == e.Code && old.Transport == e.Transport && old.Route == e.Route && old.Phase == e.Phase &&
			old.UpdateComponent == e.UpdateComponent && old.UpdateStage == e.UpdateStage && old.UpdateResult == e.UpdateResult &&
			old.Incident == e.Incident && old.Session == e.Session && old.Version == e.Version && delta >= 0 && e.Last.Sub(old.First) < 5*time.Minute {
			old.Last = e.Last
			if old.Count < ^uint32(0) {
				old.Count++
			}
			d.schedule()
			return
		}
	}
	if n >= diagMaxEvents {
		d.retentionBound = true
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
	// The reader's byte limit is also a writer invariant. Under the fixed
	// event schema 512 rows normally fit; do not make a future schema change
	// silently render the whole local file unreadable on restart.
	for err == nil && len(b) > diagDiskLimit && len(d.events) > 0 {
		d.retentionBound = true
		d.events = d.events[1:]
		b, err = json.Marshal(d.events)
	}
	if err == nil {
		err = d.save(b)
	}
	d.writeFailed = err != nil
	if err == nil {
		d.dirty = false
	}
}

type diagHistoryCoverage struct {
	readIncomplete bool
	omittedStored  int
	retentionBound bool
}

func (d *diagLog) snapshot(now time.Time, period time.Duration, kind string) ([]diagEvent, bool) {
	events, coverage := d.snapshotWithCoverage(now, period, kind)
	return events, coverage.readIncomplete
}

func (d *diagLog) snapshotWithCoverage(now time.Time, period time.Duration, kind string) ([]diagEvent, diagHistoryCoverage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.load()
	var events []diagEvent
	for _, e := range d.events {
		if e.Last.Before(now.Add(-period)) || e.Last.After(now) {
			continue
		}
		if kind != "" && diagEventComponent(e) != kind {
			continue
		}
		events = append(events, e)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Last.Before(events[j].Last) })
	return events, diagHistoryCoverage{d.readFailed || d.writeFailed, d.omittedStored, d.retentionBound || len(d.events) >= diagMaxEvents}
}

type diagReportEvent struct {
	First           time.Time `json:"first"`
	Last            time.Time `json:"last"`
	Component       string    `json:"component"`
	Stage           string    `json:"stage"`
	Severity        string    `json:"severity"`
	Code            string    `json:"code"`
	Description     string    `json:"description"`
	Protocol        string    `json:"protocol,omitempty"`
	Route           string    `json:"route,omitempty"`
	Phase           string    `json:"connection_phase,omitempty"`
	Reason          string    `json:"connection_reason,omitempty"`
	UpdateComponent string    `json:"update_component,omitempty"`
	UpdateStage     string    `json:"update_stage,omitempty"`
	UpdateResult    string    `json:"update_result,omitempty"`
	Incident        string    `json:"incident,omitempty"`
	Count           uint32    `json:"count"`
	Session         string    `json:"session"`
	Version         string    `json:"xproxy_version"`
	Source          string    `json:"source"`
}

// Classify a typed update consistently in the component filter and report.
// GeoSite and GeoIP share the Xray package and there is no separate filter
// for them. A transaction spanning several components remains XProxy.
func diagEventComponent(e diagEvent) string {
	if e.Kind == diagComponentUpdateLifecycle {
		switch e.UpdateComponent {
		case diagUpdateCore:
			return "Xray"
		case diagUpdateManagedFilter, diagUpdateExternalFilter, diagUpdateUnclassifiedFilter:
			return "ProxiFyre"
		}
	}
	return diagDefinitions[e.Kind].component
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
	stage, severity := def.stage, def.severity
	phase, reason := "", ""
	updateComponent, updateStage, updateResult := "", "", ""
	switch e.Kind {
	case diagXrayOutbound:
		route, phase, reason = diagRoutes[e.Route], diagPhaseNames[e.Phase], diagReason(e.Code)
		if e.Code == diagCancelled {
			severity, description = "info", "Исходящая операция отменена"
		}
		if e.Phase != diagPhaseUnknown {
			description += " · " + diagPhaseText[e.Phase]
		}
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
	case diagComponentUpdateLifecycle:
		source = "component_update"
		updateComponent, updateStage, updateResult = diagUpdateComponentNames[e.UpdateComponent], diagUpdateStageNames[e.UpdateStage], diagUpdateResultNames[e.UpdateResult]
		description = diagUpdateComponentText[e.UpdateComponent] + " · " + diagUpdateStageText[e.UpdateStage] + ": " + diagUpdateResultText[e.UpdateResult]
		switch e.UpdateResult {
		case diagUpdateFailed, diagUpdateTimedOut:
			severity = "error"
		case diagUpdateBlocked, diagUpdateUnavailable, diagUpdateDriverBlocked, diagUpdateRuntimeBlocked, diagUpdatePackageUnproven, diagUpdateRebootRequired, diagUpdateDeferred:
			severity = "warning"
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
		First: e.First, Last: e.Last, Component: diagEventComponent(e), Stage: stage, Severity: severity,
		Code: code, Description: description, Protocol: proto, Route: route, Phase: phase, Reason: reason,
		UpdateComponent: updateComponent, UpdateStage: updateStage, UpdateResult: updateResult, Incident: diagnosticHexID(e.Incident),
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
	history            diagHistoryCoverage
}

type diagReportTally struct {
	Groups      int        `json:"groups"`
	Occurrences uint64     `json:"occurrences"`
	LastEvent   *time.Time `json:"last_event,omitempty"`
}

// Additive fields keep existing schema 1 consumers working, and legacy
// rows lacking version, route or phase remain explicit unknowns.
const diagReportSchema = 1

type diagReportCount struct {
	Groups      int    `json:"groups"`
	Occurrences uint64 `json:"occurrences"`
}

func (c *diagReportCount) add(n uint32) {
	c.Groups++
	c.Occurrences += uint64(n)
}

type diagReportBreakdown struct {
	Name string `json:"name"`
	diagReportCount
}

type diagReportVersionRoute struct {
	Version string `json:"xproxy_version"`
	Route   string `json:"route"`
	diagReportCount
	Reasons []diagReportBreakdown `json:"reasons"`
	Phases  []diagReportBreakdown `json:"phases"`
}

type diagReportOutbound struct {
	Tally          diagReportCount          `json:"tally"`
	Cancellations  diagReportCount          `json:"cancellations"`
	ByRoute        []diagReportBreakdown    `json:"by_route"`
	ByReason       []diagReportBreakdown    `json:"by_reason"`
	ByPhase        []diagReportBreakdown    `json:"by_phase"`
	ByVersionRoute []diagReportVersionRoute `json:"by_version_route"`
}

type diagReportCoverage struct {
	MaxStoredGroups        int    `json:"max_stored_groups"`
	HistoryMayBeIncomplete bool   `json:"history_may_be_incomplete"`
	RetentionBound         bool   `json:"retention_bound"`
	OmittedStoredRows      int    `json:"omitted_stored_rows"`
	OmittedReportRows      int    `json:"omitted_report_rows"`
	BoundaryGroups         int    `json:"boundary_groups"`
	Window                 string `json:"window_selection"`
}

type diagOutboundSlice struct {
	diagReportCount
	reasons [len(diagConnectionCodes)]diagReportCount
	phases  [len(diagPhaseNames)]diagReportCount
}

type diagVersionRoute struct {
	version string
	route   diagRoute
}

type diagOutboundTally struct {
	diagOutboundSlice
	routes [len(diagRoutes)]diagReportCount
	slices map[diagVersionRoute]*diagOutboundSlice
}

func diagReason(code diagCode) string {
	if code == diagUnknown {
		return "unknown"
	}
	return diagConnectionCodes[code]
}

func (s *diagOutboundSlice) add(e diagEvent) {
	s.diagReportCount.add(e.Count)
	s.reasons[e.Code].add(e.Count)
	s.phases[e.Phase].add(e.Count)
}

func (t *diagOutboundTally) add(e diagEvent) {
	t.diagOutboundSlice.add(e)
	t.routes[e.Route].add(e.Count)
	version := e.Version
	if version == "" {
		version = "unknown"
	}
	if t.slices == nil {
		t.slices = make(map[diagVersionRoute]*diagOutboundSlice)
	}
	key := diagVersionRoute{version, e.Route}
	slice := t.slices[key]
	if slice == nil {
		slice = &diagOutboundSlice{}
		t.slices[key] = slice
	}
	slice.add(e)
}

func diagBreakdown(counts []diagReportCount, name func(int) string, includeZeros bool) []diagReportBreakdown {
	out := make([]diagReportBreakdown, 0)
	for i, count := range counts {
		if includeZeros || count.Groups != 0 {
			out = append(out, diagReportBreakdown{name(i), count})
		}
	}
	return out
}

func (t *diagOutboundTally) report() diagReportOutbound {
	reason := func(i int) string { return diagReason(diagCode(i)) }
	phase := func(i int) string { return diagPhaseNames[i] }
	r := diagReportOutbound{
		Tally:          t.diagReportCount,
		Cancellations:  t.reasons[diagCancelled],
		ByRoute:        diagBreakdown(t.routes[:], func(i int) string { return diagRoutes[i] }, true),
		ByReason:       diagBreakdown(t.reasons[:], reason, true),
		ByPhase:        diagBreakdown(t.phases[:], phase, true),
		ByVersionRoute: make([]diagReportVersionRoute, 0, len(t.slices)),
	}
	keys := make([]diagVersionRoute, 0, len(t.slices))
	for key := range t.slices {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].version == keys[j].version {
			return keys[i].route < keys[j].route
		}
		if keys[i].version == "unknown" {
			return false
		}
		if keys[j].version == "unknown" {
			return true
		}
		return keys[i].version > keys[j].version
	})
	for _, key := range keys {
		s := t.slices[key]
		r.ByVersionRoute = append(r.ByVersionRoute, diagReportVersionRoute{
			Version: key.version, Route: diagRoutes[key.route], diagReportCount: s.diagReportCount,
			Reasons: diagBreakdown(s.reasons[:], reason, false), Phases: diagBreakdown(s.phases[:], phase, false),
		})
	}
	return r
}

func diagLabel(name string, ids, labels []string, unknown string) string {
	for i, id := range ids {
		if name == id && labels[i] != "" {
			return labels[i]
		}
	}
	return unknown
}

func diagWriteBreakdown(w io.Writer, name string, buckets []diagReportBreakdown, ids, labels []string, unknown string) {
	count := 0
	for _, bucket := range buckets {
		if bucket.Groups != 0 {
			if count == 0 {
				fmt.Fprint(w, name+": ")
			} else {
				fmt.Fprint(w, "; ")
			}
			fmt.Fprintf(w, "%s — %d", diagLabel(bucket.Name, ids, labels, unknown), bucket.Occurrences)
			count++
		}
	}
	if count != 0 {
		fmt.Fprintln(w, ".")
	}
}

const diagCountsWarning = "Это количество записанных наблюдений с повторами, а не число отдельных запросов и не доля отказов."

func diagWriteOutboundSummary(w io.Writer, outbound diagReportOutbound, versionLimit int) {
	fmt.Fprintf(w, "Исходящие события Xray: %d групп, %d наблюдений. %s\n", outbound.Tally.Groups, outbound.Tally.Occurrences, diagCountsWarning)
	if outbound.Cancellations.Occurrences != 0 {
		fmt.Fprintf(w, "Отмены (не ошибки): %d.\n", outbound.Cancellations.Occurrences)
	}
	if outbound.Tally.Groups == 0 {
		return
	}
	// Show zero as well, so unavailable attribution isn't confused with a
	// successful test or silently assigned to direct/proxy.
	fmt.Fprintf(w, "Маршруты: через сервер — %d; сайты напрямую — %d; маршрут не определён — %d; локальная проверка или блокировка — %d.\n",
		outbound.ByRoute[diagRouteProgram].Occurrences+outbound.ByRoute[diagRouteSiteProxy].Occurrences,
		outbound.ByRoute[diagRouteSiteDirect].Occurrences, outbound.ByRoute[diagRouteUnknown].Occurrences, outbound.ByRoute[diagRouteLocal].Occurrences)
	diagWriteBreakdown(w, "Причины", outbound.ByReason, diagConnectionCodes[:], diagConnectionText[:], "причина не определена")
	diagWriteBreakdown(w, "Этапы соединения", outbound.ByPhase, diagPhaseNames[:], diagPhaseText[:], "этап не определён")
	if versionLimit > 0 && len(outbound.ByVersionRoute) != 0 {
		fmt.Fprintln(w, "По версии XProxy и маршруту:")
		for i, group := range outbound.ByVersionRoute {
			if i >= versionLimit {
				fmt.Fprintf(w, "  Ещё групп по версии и маршруту в events.json: %d.\n", len(outbound.ByVersionRoute)-i)
				break
			}
			version := group.Version
			if version == "unknown" {
				version = "не определена"
			}
			fmt.Fprintf(w, "  %s · %s — %d.\n", version, diagLabel(group.Route, diagRoutes[:], diagRouteText[:], diagRouteText[0]), group.Occurrences)
		}
	}
}

func diagSanitizeInfo(info diagReportInfo) diagReportInfo {
	version := func(s string) string {
		if validDiagnosticVersion.MatchString(s) {
			return s
		}
		return "не определена"
	}
	info.XProxy = version(info.XProxy)
	info.Windows = version(info.Windows)
	info.BundledXray = version(info.BundledXray)
	info.BundledProxiFyre = version(info.BundledProxiFyre)
	if info.InstalledProxiFyre != "" {
		info.InstalledProxiFyre = version(info.InstalledProxiFyre)
	}
	switch info.Architecture {
	case "386", "amd64", "arm", "arm64":
	default:
		info.Architecture = "не определена"
	}
	switch info.ComponentFilter {
	case "", "XProxy", "Xray", "ProxiFyre", "Windows Packet Filter":
	default:
		info.ComponentFilter = ""
	}
	if info.PeriodHours < 1 || info.PeriodHours > int(diagMaxAge/time.Hour) || info.SnapshotAt == nil || info.SnapshotAt.IsZero() {
		info.PeriodHours, info.SnapshotAt = 0, nil
	}
	return info
}

func writeDiagZIP(w io.Writer, info diagReportInfo, events []diagEvent) error {
	info = diagSanitizeInfo(info)
	z := zip.NewWriter(w)
	summary := fmt.Sprintf("Диагностика XProxy %s\nСоздано: %s\nWindows: %s (%s)\nXray на момент снимка: %s; ProxiFyre в комплекте: %s.\n\nЖурнал содержит только диагностические категории, без адресов, имён программ, путей и учётных данных.\nОшибки исходящего соединения относятся к отдельным запросам или проверкам Xray и не означают, что весь сеанс прервался.\n\n", info.XProxy, info.Generated.Format(time.RFC3339), info.Windows, info.Architecture, info.BundledXray, info.BundledProxiFyre)
	if info.InstalledProxiFyre != "" {
		summary += fmt.Sprintf("Установленная служба ProxiFyre на момент экспорта: %s.\n\n", info.InstalledProxiFyre)
	}
	if info.SnapshotAt != nil {
		summary += fmt.Sprintf("Снимок прочитан: %s. Период: последние %d ч.\n", info.SnapshotAt.Format(time.RFC3339), info.PeriodHours)
	}
	if info.ComponentFilter != "" {
		summary += "Компонент: " + info.ComponentFilter + ".\n"
	}
	coverage := diagReportCoverage{
		MaxStoredGroups:        diagMaxEvents,
		HistoryMayBeIncomplete: info.history.readIncomplete,
		RetentionBound:         info.history.retentionBound,
		OmittedStoredRows:      info.history.omittedStored,
		Window:                 "provided_rows_including_all_repeats",
	}
	if len(events) > diagMaxEvents {
		coverage.OmittedReportRows = len(events) - diagMaxEvents
		coverage.RetentionBound = true
		events = events[len(events)-diagMaxEvents:]
	}
	var cutoff time.Time
	if info.SnapshotAt != nil {
		coverage.Window = "group_last_within_snapshot_including_all_repeats"
		cutoff = info.SnapshotAt.Add(-time.Duration(info.PeriodHours) * time.Hour)
	}
	rows := make([]diagReportEvent, 0, len(events))
	tally := diagReportTally{}
	var outbound diagOutboundTally
	var lines strings.Builder
	for _, e := range events {
		if row, ok := reportDiag(e); ok {
			if info.SnapshotAt != nil && (e.Last.Before(cutoff) || e.Last.After(*info.SnapshotAt)) {
				coverage.OmittedReportRows++
				continue
			}
			rows = append(rows, row)
			if !cutoff.IsZero() && e.First.Before(cutoff) {
				coverage.BoundaryGroups++
			}
			if e.Kind == diagXrayOutbound {
				outbound.add(e)
			}
			tally.Groups++
			tally.Occurrences += uint64(row.Count)
			if tally.LastEvent == nil || row.Last.After(*tally.LastEvent) {
				stamp := row.Last
				tally.LastEvent = &stamp
			}
			fmt.Fprintf(&lines, "%s | %s | %s · %s | %s (×%d)\n", row.Last.Format(time.RFC3339), row.Component, row.Stage, row.Code, row.Description, row.Count)
		} else {
			coverage.OmittedReportRows++
		}
	}
	summary += fmt.Sprintf("Формат отчёта: %d. Групп: %d; наблюдений с учётом повторов: %d.\n", diagReportSchema, tally.Groups, tally.Occurrences)
	summary += fmt.Sprintf("Журнал хранит до %d последних групп. Для периода берётся время последней записи каждой группы; её повторы учитываются целиком.\n", coverage.MaxStoredGroups)
	coverage.HistoryMayBeIncomplete = coverage.HistoryMayBeIncomplete || coverage.RetentionBound || coverage.OmittedStoredRows > 0 || coverage.OmittedReportRows > 0
	if coverage.HistoryMayBeIncomplete {
		summary += fmt.Sprintf("История может быть неполной. Пропущено строк в локальном файле: %d; при формировании отчёта: %d.\n", coverage.OmittedStoredRows, coverage.OmittedReportRows)
	}
	if coverage.BoundaryGroups > 0 {
		summary += fmt.Sprintf("Групп, начавшихся до выбранного периода: %d; их более ранние повторы нельзя отделить.\n", coverage.BoundaryGroups)
	}
	result := outbound.report()
	var breakdown strings.Builder
	diagWriteOutboundSummary(&breakdown, result, 12)
	summary += "\n" + breakdown.String()
	if tally.LastEvent != nil {
		summary += fmt.Sprintf("Последнее событие в снимке: %s.\n", tally.LastEvent.Format(time.RFC3339))
	}
	summary += "\n"
	if len(rows) == 0 {
		lines.WriteString("Событий за выбранный период нет.\n")
	}
	b, err := json.MarshalIndent(struct {
		Schema   int                `json:"schema"`
		Info     diagReportInfo     `json:"info"`
		Events   []diagReportEvent  `json:"events"`
		Tally    diagReportTally    `json:"tally"`
		Outbound diagReportOutbound `json:"outbound"`
		Coverage diagReportCoverage `json:"coverage"`
	}{diagReportSchema, info, rows, tally, result, coverage}, "", "  ")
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
