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
	reset         bool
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
	if u.reset {
		for _, p := range state.Profiles {
			r := metrics[p.ID]
			r[u.column] = "В очереди"
			metrics[p.ID] = r
		}
	} else {
		r := metrics[u.id]
		r[u.column] = u.value
		metrics[u.id] = r
	}
	call("InvalidateRect", controls[idProfiles], 0, 0)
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

func probeServers(check int) {
	s := cloneState()
	pending := selectedServerProbeSteps(check)
	if len(s.Profiles) == 0 || len(pending) == 0 || busy {
		return
	}
	running := active
	for _, c := range pending {
		updateProbe(probeUpdate{column: c.column, reset: true})
	}
	label := pending[0].label
	if check == idCheckAll {
		label = "Общая проверка"
	}
	task(func() taskResult {
		attempt := newDiagIncident()
		passed := 0
		for _, p := range s.Profiles {
			for _, c := range pending {
				postProbe(probeUpdate{id: p.ID, column: c.column, value: "…"})
				value, details, err := probeServer(p, running, c.id)
				if kind, code := manualProbeDiagnostic(c.id, err); kind != 0 {
					// GET uses an isolated core with the saved profile, not the
					// running application's session (which may be outdated).
					recordSessionDiagnostic(kind, code, diagTCP, diagRouteUnknown, [8]byte{}, attempt)
				}
				if err != nil {
					value, details = "Ошибка", c.label+": "+err.Error()
				} else {
					passed++
				}
				postProbe(probeUpdate{id: p.ID, column: c.column, value: value, detail: p.Name + " · " + details})
			}
		}
		return taskResult{msg: fmt.Sprintf("%s — успешно %d из %d", label, passed, len(s.Profiles)*len(pending))}
	})
}

func probeServer(p Profile, active *coreRun, check int) (string, string, error) {
	switch check {
	case idTCP:
		return tcpDelay(p)
	case idTest:
		return probeServerGET(p, startCore, proxyGETDelay)
	case idSpeed:
	default:
		return "", "", fmt.Errorf("неподдерживаемая проверка")
	}
	port := 0
	if active != nil && active.alive() {
		port = active.ports[p.ID]
	}
	if port == 0 {
		temporary, _, err := startCore(State{Profiles: []Profile{p}}, []string{p.ID})
		if err != nil {
			return "", "", err
		}
		defer temporary.stop()
		port = temporary.ports[p.ID]
	}
	return downloadSpeed(port)
}

// Never reuse an active session's port just because its profile ID matches:
// a refreshed subscription can retain that ID while changing its connection.
func probeServerGET(p Profile, start func(State, []string) (*coreRun, obj, error), measure func(int) (string, string, error)) (string, string, error) {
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
