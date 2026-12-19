//go:build windows

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

type activityEvent struct {
	text  string
	error bool
}

type activitySession struct {
	target, label string
	protocol      diagTransport
	route         diagRoute
	expires       time.Time
}

type activityWriter struct {
	rules      map[string]string
	sessions   map[string]activitySession
	events     chan activityEvent
	line       []byte
	oversized  bool
	diagnostic func(diagCode, diagTransport, diagRoute)
}

var xrayRouteLine = regexp.MustCompile(`\[(\d+)\] app/dispatcher: Hit route rule: \[([^\]\s]{1,80})\] so taking detour \[[^]]+\] for \[(([a-z0-9-]{1,12}):.+)\]\s*$`)
var xrayFailureLine = regexp.MustCompile(`\[(\d+)\] app/proxyman/outbound: (?:app/proxyman/outbound: )?failed to process outbound traffic\b`)

func newActivityWriter(routes map[string]activityRoute) *activityWriter {
	a := &activityWriter{rules: map[string]string{}, sessions: map[string]activitySession{}, events: make(chan activityEvent, 512)}
	for _, v := range routes {
		a.rules[v.tag] = v.label
	}
	return a
}

func (a *activityWriter) Write(data []byte) (int, error) {
	n := len(data)
	for len(data) != 0 {
		before, after, end := bytes.Cut(data, []byte{'\n'})
		if !a.oversized && len(a.line)+len(before) <= 8192 {
			a.line = append(a.line, before...)
		} else {
			a.oversized = true
		}
		if !end {
			break
		}
		if !a.oversized {
			a.consume(string(bytes.TrimSpace(a.line)))
		}
		a.line, a.oversized = a.line[:0], false
		data = after
	}
	return n, nil
}

func (a *activityWriter) emit(text string, failed bool) {
	select {
	case a.events <- activityEvent{text, failed}:
	default:
	}
}

func (a *activityWriter) consume(line string) {
	if m := xrayRouteLine.FindStringSubmatch(line); m != nil {
		name, route := a.rules[m[2]], diagRouteUnknown
		if name != "" {
			route = diagRouteProgram
		} else {
			switch m[2] {
			case siteDomainProxyRuleTag, siteIPProxyRuleTag:
				route = diagRouteSiteProxy
			case siteDirectTag:
				route = diagRouteSiteDirect
			case siteAutoCheckTag, siteLoopbackRuleTag, siteLocalhostRuleTag:
				route = diagRouteLocal
			}
		}
		// A second dispatcher line for the same ID supersedes its earlier
		// attribution. Keep no guess when its route or transport is unknown.
		if route == diagRouteUnknown || (m[4] != "tcp" && m[4] != "udp") {
			delete(a.sessions, m[1])
			return
		}
		now := time.Now()
		if len(a.sessions) >= 4096 {
			for key, existing := range a.sessions {
				if now.After(existing.expires) {
					delete(a.sessions, key)
				}
			}
			if len(a.sessions) >= 4096 {
				for key := range a.sessions {
					delete(a.sessions, key)
					break
				}
			}
		}
		proto := strings.ToUpper(m[4])
		target := strings.TrimPrefix(m[3], m[4]+":")
		protocol := diagTCP
		if m[4] == "udp" {
			protocol = diagUDP
		}
		e := activitySession{protocol: protocol, route: route, expires: now.Add(30 * time.Minute)}
		if route == diagRouteProgram {
			e.target, e.label = target, name
			a.emit(fmt.Sprintf("%s → %s · %s · Маршрут: прокси", name, target, proto), false)
		}
		a.sessions[m[1]] = e
		return
	}
	if m := xrayFailureLine.FindStringSubmatch(line); m != nil {
		code := connectionFailureCode(line)
		protocol := diagNoTransport
		route := diagRouteUnknown
		if e, ok := a.sessions[m[1]]; ok {
			delete(a.sessions, m[1])
			if time.Now().Before(e.expires) {
				protocol, route = e.protocol, e.route
				if route == diagRouteProgram {
					proto := "TCP"
					if protocol == diagUDP {
						proto = "UDP"
					}
					a.emit(fmt.Sprintf("%s → %s · %s · Ошибка: %s", e.label, e.target, proto, outboundFailureText(code)), true)
				}
			}
		}
		if a.diagnostic != nil {
			a.diagnostic(code, protocol, route)
		}
	}
}

func outboundFailureText(code diagCode) string {
	if code == diagUnknown {
		return "сбой исходящего соединения"
	}
	return diagConnectionText[code]
}

func connectionFailureCode(line string) diagCode {
	s := strings.ToLower(line)
	// Recognize wording from the error chain, not naked numbers that can
	// also be request IDs, port numbers, versions or parts of names.
	for _, condition := range []struct {
		indicator string
		reason    diagCode
	}{
		{"context canceled", diagCancelled},
		{"no such host", diagDNS},
		{"failed to resolve", diagDNS},
		{"actively refused", diagRefused},
		{"connection refused", diagRefused},
		{"wsaeconnrefused", diagRefused},
		{"server rejects request: 5", diagServerRefused},
		{"context deadline exceeded", diagTimeout},
		{"i/o timeout", diagTimeout},
		{"timed out", diagTimeout},
		{"wsaetimedout", diagTimeout},
		{"connection reset", diagReset},
		{"forcibly closed by the remote host", diagReset},
		{"wsaeconnreset", diagReset},
		{"authentication failed", diagAuth},
		{"authentication rejected", diagAuth},
		{"failed to authenticate", diagAuth},
		{"x509:", diagTLS},
		{"bad certificate", diagTLS},
		{"certificate verify failed", diagTLS},
		{"failed to verify certificate", diagTLS},
		{"handshake failed", diagHandshake},
		{"failed to handshake", diagHandshake},
		{"unreachable network", diagUnreachable},
		{"network is unreachable", diagUnreachable},
		{"host is unreachable", diagUnreachable},
	} {
		if strings.Contains(s, condition.indicator) {
			return condition.reason
		}
	}
	return diagUnknown
}

type filterTail struct {
	path       string
	info       os.FileInfo
	offset     int64
	remainder  string
	lastReport time.Time
	lastReason string
}

func newFilterTail(path string) *filterTail {
	t := &filterTail{path: path}
	if info, err := os.Stat(path); err == nil {
		t.info, t.offset = info, info.Size()
	}
	return t
}

func (t *filterTail) poll(r *coreRun) {
	f, err := os.Open(t.path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	if t.info == nil || !os.SameFile(t.info, info) || info.Size() < t.offset {
		t.offset, t.remainder = 0, ""
	}
	t.info = info
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, 32768))
	if err != nil || len(data) == 0 {
		return
	}
	t.offset += int64(len(data))
	lines := strings.Split(t.remainder+string(data), "\n")
	t.remainder = lines[len(lines)-1]
	if len(t.remainder) > 8192 {
		t.remainder = ""
	}
	for _, line := range lines[:len(lines)-1] {
		parts := strings.SplitN(line, "|", 4)
		if len(parts) != 4 || parts[1] != "WARN" && parts[1] != "ERROR" && parts[1] != "FATAL" {
			continue
		}
		code := connectionFailureCode(parts[3])
		what := "сбой сетевого фильтра"
		if code != diagUnknown {
			what = outboundFailureText(code)
		}
		kind := diagFilterLog
		if parts[1] == "ERROR" || parts[1] == "FATAL" {
			kind = diagFilterError
		}
		r.recordDiagnostic(kind, code, diagNoTransport, diagRouteUnknown)
		if what != t.lastReason || time.Since(t.lastReport) >= 5*time.Second {
			journalLine("Сетевой фильтр · "+what, true)
			t.lastReason, t.lastReport = what, time.Now()
		}
	}
}

func pollActivity(r *coreRun) {
	if r == nil {
		return
	}
	if !busy && !r.alive() && !r.exitReported {
		r.exitReported = true
		r.recordDiagnostic(diagXrayExit, diagUnknown, diagNoTransport, diagRouteUnknown)
		journalLine("Xray остановился. Отключите фильтр перед повторным запуском.", true)
	}
	if r.filterLog != nil {
		r.filterLog.poll(r)
	}
	if r.activity == nil {
		return
	}
	for range 100 {
		select {
		case e := <-r.activity.events:
			journalLine(e.text, e.error)
		default:
			return
		}
	}
}
