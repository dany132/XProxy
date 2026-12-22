//go:build windows

package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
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
	rules         map[string]string
	sessions      map[string]activitySession
	events        chan activityEvent
	siteRecent    [2]map[siteActivityKey]time.Time
	nextSiteSweep time.Time
	now           func() time.Time
	line          []byte
	oversized     bool
	diagnostic    func(diagCode, diagTransport, diagRoute)
}

const xrayLinePrefix = `^(?:\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})? )?(?:\[(?:Debug|Info|Warning|Error)\] )?\[(\d{1,10})\] `
const xrayRoutePrefix = xrayLinePrefix + `app/dispatcher: Hit route rule: `

var xrayRouteLine = regexp.MustCompile(xrayRoutePrefix + `\[([^\]\s]{1,80})\] so taking detour \[([a-zA-Z0-9_.-]{1,160})\] for \[([a-z0-9-]{1,12}):(.+)\]\s*$`)
var xrayRouteAttempt = regexp.MustCompile(xrayRoutePrefix)
var xrayFailureLine = regexp.MustCompile(xrayLinePrefix + `app/proxyman/outbound: (?:app/proxyman/outbound: )?failed to process outbound traffic\b`)

func newActivityWriter(routes map[string]activityRoute) *activityWriter {
	a := &activityWriter{rules: map[string]string{}, sessions: map[string]activitySession{},
		events:     make(chan activityEvent, 512),
		siteRecent: [2]map[siteActivityKey]time.Time{{}, {}}, now: time.Now}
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
		now := a.now()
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
		target := m[5]
		protocol := diagTCP
		if m[4] == "udp" {
			protocol = diagUDP
		}
		e := activitySession{protocol: protocol, route: route, expires: now.Add(30 * time.Minute)}
		if route == diagRouteProgram {
			e.target, e.label = target, name
			a.emit(fmt.Sprintf("%s → %s · %s · Маршрут: прокси", name, target, proto), false)
		} else if siteActivityRouteMatches(route, m[3]) {
			e.target = siteJournalDestination(target)
			a.emitSite(e, now, diagUnknown, false)
		}
		a.sessions[m[1]] = e
		return
	}
	if m := xrayRouteAttempt.FindStringSubmatch(line); m != nil {
		// If Xray emits a new route for the same ID in a format we cannot
		// verify, never attach a later error to the previous destination.
		delete(a.sessions, m[1])
		return
	}
	if m := xrayFailureLine.FindStringSubmatch(line); m != nil {
		code := connectionFailureCode(line)
		protocol := diagNoTransport
		route := diagRouteUnknown
		if e, ok := a.sessions[m[1]]; ok {
			delete(a.sessions, m[1])
			now := a.now()
			if now.Before(e.expires) {
				protocol, route = e.protocol, e.route
				if route == diagRouteProgram {
					proto := "TCP"
					if protocol == diagUDP {
						proto = "UDP"
					}
					a.emit(fmt.Sprintf("%s → %s · %s · Ошибка: %s", e.label, e.target, proto, outboundFailureText(code)), true)
				} else if e.route == diagRouteSiteProxy || e.route == diagRouteSiteDirect {
					a.emitSite(e, now, code, true)
				}
			}
		}
		if a.diagnostic != nil {
			a.diagnostic(code, protocol, route)
		}
	}
}

const (
	siteActivityLabel   = "Правила сайтов"
	siteActivityWindow  = 3 * time.Second
	siteActivityMaxKeys = 256
)

type siteActivityKey struct {
	target   string
	route    diagRoute
	protocol diagTransport
	code     diagCode
}

func siteActivityRouteMatches(route diagRoute, outbound string) bool {
	switch route {
	case diagRouteSiteDirect:
		return outbound == siteDirectTag
	case diagRouteSiteProxy:
		// The site routing builder only chooses the configured profile's
		// outbound. Do not treat a block, local check or conflicting tag as traffic.
		return strings.HasPrefix(outbound, "out-") && len(outbound) > len("out-")
	default:
		return false
	}
}

// A destination is an endpoint, not a URL or an arbitrary fragment of a
// logfile. Never resolve it or guess another destination from DNS history.
func siteJournalDestination(raw string) string {
	if len(raw) > 262 {
		return ""
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil || len(portText) == 0 || len(portText) > 5 {
		return ""
	}
	for i := range len(portText) {
		if portText[i] < '0' || portText[i] > '9' {
			return ""
		}
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || port == 53 || port == 853 {
		return ""
	}
	bracketed := strings.HasPrefix(raw, "[")
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || bracketed != ip.Is6() {
			return ""
		}
		ip = ip.Unmap()
		// Those addresses are local, synthetic or infrastructure rather
		// than a website flow. Do not put them in the user's site journal.
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || siteCarrierLocal.Contains(ip) {
			return ""
		}
		host = ip.String()
	} else {
		if bracketed {
			return ""
		}
		// Reject IPv4 spellings accepted only by other parsers, and any
		// missing/invalid domain labels. Punycode remains ASCII and valid.
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		i := strings.LastIndexByte(host, '.')
		if len(host) > 253 || i < 1 || i == len(host)-1 || host == siteAutoCheckHost ||
			strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".lan") || host == "home.arpa" || strings.HasSuffix(host, ".home.arpa") ||
			strings.Trim(host[i+1:], "0123456789") == "" {
			return ""
		}
		for _, label := range strings.Split(host, ".") {
			if !siteLabel.MatchString(label) {
				return ""
			}
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(port, 10))
}

var siteCarrierLocal = netip.MustParsePrefix("100.64.0.0/10")

func (a *activityWriter) emitSite(e activitySession, now time.Time, code diagCode, failed bool) {
	if e.target == "" {
		return
	}
	// The first row is immediate; identical endpoints for the same route
	// and protocol share it for three seconds. Errors use their own budget
	// so a burst of successful route choices cannot hide a known failure.
	i := 0
	if failed {
		i = 1
	}
	if !now.Before(a.nextSiteSweep) {
		for _, recent := range a.siteRecent {
			for key, until := range recent {
				if !now.Before(until) {
					delete(recent, key)
				}
			}
		}
		a.nextSiteSweep = now.Add(siteActivityWindow)
	}
	key := siteActivityKey{e.target, e.route, e.protocol, code}
	recent := a.siteRecent[i]
	if now.Before(recent[key]) {
		return
	}
	if len(recent) >= siteActivityMaxKeys {
		if _, exists := recent[key]; !exists {
			return
		}
	}
	recent[key] = now.Add(siteActivityWindow)
	protocol := "TCP"
	if e.protocol == diagUDP {
		protocol = "UDP"
	}
	route := "через прокси"
	if e.route == diagRouteSiteDirect {
		route = "напрямую"
	}
	text := fmt.Sprintf("%s → %s · %s · Маршрут: %s", siteActivityLabel, e.target, protocol, route)
	if failed {
		a.emit(text+" · Ошибка: "+outboundFailureText(code), true)
		return
	}
	// Keep most of the queue available for program events and failures,
	// while preserving the original order in the single UI stream.
	if len(a.events) < 128 {
		a.emit(text, false)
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
