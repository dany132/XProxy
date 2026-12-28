//go:build windows

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const wmProbe = 0x8002
const idTCP = 310

const (
	serverMetricTCP = iota
	serverMetricGET
	serverMetricSpeed
	serverMetricCount
)

const serverMetricSuccess = 0x94d48a // #8AD494; keep other graphite UI accents neutral.

type serverMetrics [serverMetricCount]string

type probeUpdate struct {
	id            string
	column        int
	value, detail string
}

type serverProbeStep struct {
	id, column int
	label      string
}

var serverProbeSteps = [...]serverProbeStep{
	{idTCP, serverMetricTCP, "TCP"},
	{idTest, serverMetricGET, "GET-пинг"},
	{idSpeed, serverMetricSpeed, "Скорость загрузки"},
}

var metrics = map[string]serverMetrics{}
var probeResults = make(chan probeUpdate, 1)

func updateProbe(u probeUpdate) {
	rememberMetric(u)
	r := metrics[u.id]
	r[u.column] = u.value
	metrics[u.id] = r
	if h := controls[idProfiles]; h != 0 {
		call("InvalidateRect", h, 0, 0)
	}
	if u.detail != "" {
		journalLine(u.detail, u.value == "Ошибка")
	}
}

func postProbe(u probeUpdate) {
	probeResults <- u
	call("PostMessageW", win, wmProbe, 0, 0)
}

func selectedServerProbeSteps(check int) []serverProbeStep {
	if check == idCheckAll {
		return serverProbeSteps[:]
	}
	for i, s := range serverProbeSteps {
		if s.id == check {
			return serverProbeSteps[i : i+1]
		}
	}
	return nil
}

type probeDiagnosticError struct {
	message string
	code    diagCode
}

func (e probeDiagnosticError) Error() string { return e.message }

func classifyProbeError(err error) diagCode {
	var classified probeDiagnosticError
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	var recordHeader tls.RecordHeaderError
	var timeout net.Error
	switch {
	case err == nil:
		return diagUnknown
	case errors.As(err, &classified):
		return classified.code
	case errors.Is(err, context.Canceled):
		return diagCancelled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.Errno(10060)),
		errors.As(err, &timeout) && timeout.Timeout():
		return diagTimeout
	case errors.As(err, &dns):
		return diagDNS
	case errors.As(err, &certificate), errors.As(err, &unknownCA),
		errors.As(err, &hostname), errors.As(err, &invalidCert):
		return diagTLS
	case errors.As(err, &recordHeader):
		return diagHandshake
	case errors.Is(err, syscall.Errno(10061)):
		return diagRefused
	case errors.Is(err, syscall.Errno(10054)):
		return diagReset
	case errors.Is(err, syscall.Errno(10051)), errors.Is(err, syscall.Errno(10065)):
		return diagUnreachable
	default:
		// In particular, do not classify by text that can contain a user URL.
		return diagUnknown
	}
}

func manualProbeDiagnostic(check int, err error) (diagKind, diagCode) {
	switch check {
	case idTCP:
		if err == nil {
			return diagManualTCPOK, diagUnknown
		}
		return diagManualTCPFailed, classifyProbeError(err)
	case idTest:
		if err == nil {
			return diagManualHTTPSOK, diagUnknown
		}
		return diagManualHTTPSFailed, classifyProbeError(err)
	default:
		return 0, diagUnknown
	}
}

type dashboardProbePlan struct {
	profiles []Profile
	steps    []serverProbeStep
	label    string
}

func newDashboardProbePlan(profiles []Profile, row, check int) dashboardProbePlan {
	steps := selectedServerProbeSteps(check)
	if len(steps) == 0 || len(profiles) == 0 {
		return dashboardProbePlan{}
	}
	label := steps[0].label
	if check == idCheckAll {
		label = "Общая проверка"
	} else {
		if row < 0 || row >= len(profiles) {
			return dashboardProbePlan{}
		}
		profiles = profiles[row : row+1]
	}
	return dashboardProbePlan{append([]Profile(nil), profiles...), steps, label}
}

func (p dashboardProbePlan) queue(emit func(probeUpdate)) {
	for _, target := range p.profiles {
		for _, c := range p.steps {
			emit(probeUpdate{id: target.ID, column: c.column, value: "В очереди"})
		}
	}
}

func (p dashboardProbePlan) run(measure func(Profile, int) (string, string, error), emit func(probeUpdate), record func(int, error)) string {
	passed := 0
	for _, target := range p.profiles {
		for _, c := range p.steps {
			emit(probeUpdate{id: target.ID, column: c.column, value: "…"})
			value, details, err := measure(target, c.id)
			record(c.id, err)
			if err != nil {
				value, details = "Ошибка", c.label+": "+err.Error()
			} else {
				passed++
			}
			emit(probeUpdate{id: target.ID, column: c.column, value: value, detail: target.Name + " · " + details})
		}
	}
	return fmt.Sprintf("%s — успешно %d из %d", p.label, passed, len(p.profiles)*len(p.steps))
}

func dashboardProbeRequest(check int) dashboardProbePlan {
	if busy || locked || settingsCheckpointBlocked || appLegacyCleanupExitRequested || controls[idProfiles] == 0 {
		return dashboardProbePlan{}
	}
	return newDashboardProbePlan(state.Profiles, sel(idProfiles), check)
}

var dashboardCancel context.CancelFunc

func chooseSpeedSize() {
	h := controls[idSpeed]
	if h == 0 || busy || locked {
		return
	}
	var r windowRect
	call("GetWindowRect", h, uintptr(unsafe.Pointer(&r)))
	mb := openMenuAligned(r.right, r.bottom+4, 0x08, []menuItem{item(5, "5 МБ"), item(25, "25 МБ"), item(100, "100 МБ")})
	if mb == 5 || mb == 25 || mb == 100 {
		probeServersLimit(idSpeed, mb)
	}
}
func probeServers(check int) { probeServersLimit(check, 100) }
func probeServersLimit(check, mb int) {
	plan := dashboardProbeRequest(check)
	if check == 825 || check == 826 {
		plan = dashboardProbeRequest(idCheckAll)
		if check == 825 {
			plan.steps = selectedServerProbeSteps(idTCP)
			plan.label = "TCP"
		} else {
			plan.steps = selectedServerProbeSteps(idTest)
			plan.label = "GET"
		}
	}
	if len(plan.profiles) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	dashboardCancel = cancel
	plan.queue(updateProbe)
	task(func() taskResult {
		attempt := newDiagIncident()
		defer cancel()
		measure := func(p Profile, id int) (string, string, error) {
			if ctx.Err() != nil {
				return "", "", ctx.Err()
			}
			if id == idTCP {
				return tcpDelayCtx(ctx, p)
			}
			if id == idSpeed {
				return probeServerIsolated(p, startCore, func(port int) (string, string, error) { return downloadSpeedLimit(ctx, port, mb) })
			}
			return probeServer(p, id)
		}
		emit := func(u probeUpdate) {
			if ctx.Err() != nil {
				u.value = "Отмена"
				u.detail = ""
			}
			postProbe(u)
		}
		record := func(id int, err error) {
			if ctx.Err() != nil {
				return
			}
			if kind, code := manualProbeDiagnostic(id, err); kind != 0 {
				recordSessionDiagnostic(kind, code, diagTCP, diagRouteUnknown, [8]byte{}, attempt)
			}
		}
		var msg string
		if check == 825 {
			msg = parallelTCP(ctx, plan.profiles, measure, emit, record)
		} else {
			msg = plan.run(measure, emit, record)
		}
		if ctx.Err() != nil {
			msg = "Проверка остановлена"
		}
		return taskResult{msg: msg}
	})
}

func probeServer(p Profile, check int) (string, string, error) {
	switch check {
	case idTCP:
		return tcpDelay(p)
	case idTest:
		return probeServerGET(p, startCore, proxyGETDelay)
	case idSpeed:
		return probeServerIsolated(p, startCore, downloadSpeed)
	default:
		return "", "", fmt.Errorf("неподдерживаемая проверка")
	}
}

// GET and speed measure the saved row even when its subscription has changed.
func probeServerGET(p Profile, start func(State, []string) (*coreRun, obj, error), measure func(int) (string, string, error)) (string, string, error) {
	return probeServerIsolated(p, start, measure)
}

// Never reuse an active session's port just because its profile ID matches:
// a refreshed subscription can retain that ID while changing its connection.
func probeServerIsolated(p Profile, start func(State, []string) (*coreRun, obj, error), measure func(int) (string, string, error)) (string, string, error) {
	temporary, _, err := start(State{Profiles: []Profile{p}}, []string{p.ID})
	if err != nil {
		return "", "", probeDiagnosticError{err.Error(), diagCoreNotReady}
	}
	defer temporary.stop()
	if temporary == nil || !temporary.alive() {
		return "", "", probeDiagnosticError{"локальный прокси для проверки не запущен", diagCoreNotReady}
	}
	port := temporary.ports[p.ID]
	if port < 1 || port > 65535 {
		return "", "", probeDiagnosticError{"локальный прокси для проверки не запущен", diagCoreNotReady}
	}
	return measure(port)
}
