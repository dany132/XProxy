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
	"sync"
	"syscall"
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
	observed           sync.Map
	rules              map[string]string
	sessions           map[string]activitySession
	events             chan activityEvent
	siteRecent         [2]map[siteActivityKey]time.Time
	nextSiteSweep      time.Time
	now                func() time.Time
	line               []byte
	oversized          bool
	diagnostic         func(diagCode, diagTransport, diagRoute)
	outboundDiagnostic func(diagCode, diagTransport, diagRoute, diagPhase)
	expectedOutbounds  map[string]string // nil only for isolated writer fixtures
}

const xrayLinePrefix = `^(?:\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})? )?(?:\[(?:Debug|Info|Warning|Error)\] )?\[(\d{1,10})\] `
const xrayRoutePrefix = xrayLinePrefix + `app/dispatcher: Hit route rule: `

var xrayRouteLine = regexp.MustCompile(xrayRoutePrefix + `\[([^\]\s]{1,80})\] so taking detour \[([a-zA-Z0-9_.-]{1,160})\] for \[([a-z0-9-]{1,12}):(.+)\]\s*$`)
var xrayRouteAttempt = regexp.MustCompile(xrayRoutePrefix)
var xrayPhysicalPrefix = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})? \[(?:Debug|Info|Warning|Error)\] \[\d{1,10}\] `)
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

func newActivityWriterWithConfig(routes map[string]activityRoute, config obj) *activityWriter {
	a := newActivityWriter(routes)
	a.expectedOutbounds = make(map[string]string)
	routing, _ := config["routing"].(obj)
	rules, _ := routing["rules"].([]obj)
	for _, rule := range rules {
		tag, _ := rule["ruleTag"].(string)
		outbound, _ := rule["outboundTag"].(string)
		if tag == "" {
			continue
		}
		if _, exists := a.expectedOutbounds[tag]; exists {
			outbound = "" // duplicate/ambiguous: refuse to attribute
		}
		a.expectedOutbounds[tag] = outbound
	}
	return a
}

func (a *activityWriter) verifiedOutbound(rule string, route diagRoute, outbound string) bool {
	if a.expectedOutbounds != nil && a.expectedOutbounds[rule] != outbound {
		return false
	}
	// In addition to matching the generated config, ensure the pair has
	// the expected meaning for the route reported to the user.
	switch route {
	case diagRouteProgram:
		return outbound == appDNSOutbound || siteActivityRouteMatches(diagRouteSiteProxy, outbound)
	case diagRouteSiteProxy:
		return outbound == siteDNSOutbound || siteActivityRouteMatches(route, outbound)
	case diagRouteLocal:
		return (rule == siteAutoCheckTag && outbound == siteAutoCheckTag) ||
			((rule == siteLoopbackRuleTag || rule == siteLocalhostRuleTag) && outbound == "blocked")
	}
	return siteActivityRouteMatches(route, outbound)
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
			a.consume(string(bytes.TrimSuffix(a.line, []byte{'\r'})))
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
	// Pinned Xray prints a date and severity on physical log records.
	// An embedded new line in upstream text is not an engine record.
	if a.expectedOutbounds != nil && !xrayPhysicalPrefix.MatchString(line) {
		return
	}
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
		if route == diagRouteUnknown || (m[4] != "tcp" && m[4] != "udp") || !a.verifiedOutbound(m[2], route, m[3]) {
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
			e.target, e.label = activityEndpoint(target, false), name
			if e.target != "" {
				a.observed.Store(m[2], now)
			}
			if e.target != "" {
				a.emit(fmt.Sprintf("%s → %s · %s · Маршрут: прокси", name, e.target, proto), false)
			}
		} else if route == diagRouteSiteProxy || route == diagRouteSiteDirect {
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
	if m := xrayFailureLine.FindStringSubmatchIndex(line); m != nil {
		evidence := classifyXrayFailure(line[m[1]:])
		code := evidence.code
		id := line[m[2]:m[3]]
		protocol := diagNoTransport
		route := diagRouteUnknown
		if e, ok := a.sessions[id]; ok {
			delete(a.sessions, id)
			now := a.now()
			if now.Before(e.expires) {
				protocol, route = e.protocol, e.route
				if code == diagCancelled {
					// Cancellation is retained as a neutral typed observation.
					// It is not a red connection-failure journal row.
				} else if route == diagRouteProgram && e.target != "" {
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
		if a.outboundDiagnostic != nil {
			a.outboundDiagnostic(code, protocol, route, evidence.phase)
		} else if a.diagnostic != nil {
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
	return activityEndpoint(raw, true)
}

func activityEndpoint(raw string, site bool) string {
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
	if err != nil || port == 0 || (site && (port == 53 || port == 853)) {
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
		if site && (!ip.IsGlobalUnicast() || ip.IsPrivate() || siteCarrierLocal.Contains(ip)) {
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
		if len(host) > 253 || i == len(host)-1 || strings.Trim(host[i+1:], "0123456789") == "" ||
			(site && (i < 1 || host == siteAutoCheckHost || strings.HasSuffix(host, ".localhost") ||
				strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") ||
				host == "home.arpa" || strings.HasSuffix(host, ".home.arpa"))) {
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
	if code == diagUnknown || int(code) >= len(diagConnectionText) {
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

type xrayFailureEvidence struct {
	code  diagCode
	phase diagPhase
}

const xrayRetrySuffix = " > common/retry: all retry attempts failed"
const xrayTCPDialCause = "transport/internet/tcp: failed to dial to dest"

var xrayRetryBoundary = regexp.MustCompile(` (?:transport/internet/tcp: failed to dial to dest > |dial (?:tcp|udp)[46]? |(?:read|write) (?:tcp|udp)[46]? |lookup |context canceled)`)
var xrayLookupFailure = regexp.MustCompile(`^lookup ([a-z0-9._-]{1,253})(?: on ([^ ]{1,262}))?: (.+)$`)

// Classify the causal portion of the pinned Xray log, not arbitrary
// substrings elsewhere in a line. Only allowlisted facts leave this parser.
func classifyXrayFailure(tail string) xrayFailureEvidence {
	tail, ok := strings.CutPrefix(tail, " > ")
	if !ok || len(tail) > 8192 || strings.ContainsAny(tail, "\t\r\n\x00") {
		return xrayFailureEvidence{}
	}
	remaining := strings.ToLower(tail)
	var phase diagPhase
	var evidence xrayEvidenceSet
	for depth := 0; remaining != "" && depth < 16; depth++ {
		var part string
		var more bool
		retry := strings.TrimPrefix(remaining, "common/retry: ")
		if strings.HasPrefix(retry, "[") {
			// Xray's retry layer uses fmt's []error format. Trust only an
			// exactly delimited, supported attempt list, never a partial one.
			body, bounded := strings.CutSuffix(retry, "]"+xrayRetrySuffix)
			if !bounded || evidence.code != diagUnknown {
				return xrayFailureEvidence{phase: phase}
			}
			return classifyXrayRetries(body[1:]).result(phase)
		}
		part, remaining, more = strings.Cut(remaining, " > ")
		if p := xrayCauseWrapper(part); p != diagPhaseUnknown {
			// A wrapper after a terminal reason is not a traceable chain.
			if evidence.code != diagUnknown {
				return xrayFailureEvidence{phase: phase}
			}
			phase = p
			continue
		}
		value, recognized := xrayTerminalEvidence(part)
		if !recognized {
			// An unknown component or an arbitrary upstream response may
			// include fake delimiter strings. Do not look past it.
			if evidence.code != diagUnknown || more {
				return xrayFailureEvidence{phase: phase}
			}
			break
		}
		evidence.add(value)
	}
	if remaining != "" {
		return xrayFailureEvidence{phase: phase}
	}
	return evidence.result(phase)
}

func xrayCauseWrapper(s string) diagPhase {
	if s == xrayTCPDialCause {
		return diagPhaseConnect
	}
	component, msg, ok := strings.Cut(s, ": ")
	if !ok {
		return diagPhaseUnknown
	}
	switch component {
	case "proxy/freedom":
		if addr, ok := strings.CutPrefix(msg, "failed to open connection to "); ok {
			network, endpoint, ok := strings.Cut(addr, ":")
			if ok && (network == "tcp" || network == "udp") && activityEndpoint(endpoint, false) != "" {
				return diagPhaseConnect
			}
			return diagPhaseUnknown
		}
		switch msg {
		case "connection ends", "failed to process request", "failed to process response":
			return diagPhaseTransfer // these copy loops can fail on either side
		}
	case "proxy/http", "proxy/socks", "proxy/vless/outbound", "proxy/vmess/outbound", "proxy/trojan":
		switch msg {
		case "failed to find an available destination", "failed to establish connection to server", "failed to create udp connection":
			return diagPhaseConnect
		case "connection ends", "failed to transfer request payload", "failed to transfer response payload":
			return diagPhaseTransfer
		case "failed to decode response header":
			return diagPhaseRead
		case "failed to write a request payload":
			return diagPhaseWrite
		}
	}
	return diagPhaseUnknown
}

func classifyXrayRetries(body string) xrayEvidenceSet {
	start := 0
	var seen xrayEvidenceSet
	matches := xrayRetryBoundary.FindAllStringIndex(body, 19)
	if len(matches) > 18 {
		return seen
	}
	splits := matches[:0]
	for _, m := range matches {
		// In the pinned Windows build, a retry entry can be
		// "transport/internet/tcp: … > dial tcp …". The inner
		// dial is not a second retry.
		if m[0] > 0 && body[m[0]-1] != '>' {
			splits = append(splits, m)
		}
	}
	if len(splits) > 8 {
		return seen
	}
	for i := 0; i <= len(splits); i++ {
		end := len(body)
		if i < len(splits) {
			end = splits[i][0]
		}
		attempt := strings.TrimPrefix(body[start:end], xrayTCPDialCause+" > ")
		value, ok := xrayTerminalEvidence(attempt)
		if !ok || value.code == diagUnknown {
			return xrayEvidenceSet{}
		}
		seen.add(value)
		start = end + 1
	}
	return seen
}

type xrayEvidenceSet struct {
	xrayFailureEvidence
	causeConflict, phaseConflict bool
}

func (s *xrayEvidenceSet) add(e xrayFailureEvidence) {
	switch {
	case s.code == diagUnknown || (s.code == diagCancelled && e.code != diagCancelled):
		s.xrayFailureEvidence = e
	case e.code != diagUnknown && (e.code != diagCancelled || s.code == diagCancelled):
		s.causeConflict = s.causeConflict || s.code != e.code
		if s.phase == diagPhaseUnknown {
			s.phase = e.phase
		} else if e.phase != diagPhaseUnknown && s.phase != e.phase {
			s.phaseConflict = true
		}
	}
}

func (s xrayEvidenceSet) result(outer diagPhase) xrayFailureEvidence {
	e := s.xrayFailureEvidence
	if s.causeConflict {
		e.code = diagUnknown
	}
	if s.phaseConflict {
		e.phase = diagPhaseUnknown
	} else if e.phase == diagPhaseUnknown {
		e.phase = outer
	}
	return e
}

func xrayTerminalEvidence(s string) (e xrayFailureEvidence, ok bool) {
	switch s {
	case "context canceled":
		return xrayFailureEvidence{code: diagCancelled}, true
	case "unexpected eof":
		return xrayFailureEvidence{diagUnexpectedEOF, diagPhaseRead}, true
	case "eof", "io: read/write on closed pipe":
		// In the pinned Xray's normal handler, plain EOF/closed pipe are
		// filtered out. A logged wrapper is not evidence of a fault's actor.
		return xrayFailureEvidence{}, false
	case "authentication failed", "authentication rejected", "failed to authenticate":
		return xrayFailureEvidence{code: diagAuth}, true
	case "tls: handshake failure", "remote error: tls: handshake failure":
		return xrayFailureEvidence{diagHandshake, diagPhaseTLS}, true
	case "net/http: tls handshake timeout", "tls handshake timeout":
		return xrayFailureEvidence{diagTimeout, diagPhaseTLS}, true
	case "tls: bad certificate", "remote error: tls: bad certificate":
		return xrayFailureEvidence{diagTLS, diagPhaseTLS}, true
	}
	if code := xraySocketReason(s); code != diagUnknown {
		return xrayFailureEvidence{code: code}, true
	}
	if value, ok := strings.CutPrefix(s, "proxy/socks: server rejects account: "); ok {
		n, err := strconv.ParseUint(value, 10, 8)
		if err == nil && n > 0 && strconv.FormatUint(n, 10) == value {
			return xrayFailureEvidence{code: diagAuth}, true
		}
		return xrayFailureEvidence{}, false
	}
	if s == "proxy/socks: server rejects request: 5" || s == "server rejects request: 5" {
		return xrayFailureEvidence{diagServerRefused, diagPhaseConnect}, true
	}
	cert := strings.TrimPrefix(s, "tls: failed to verify certificate: ")
	if strings.HasPrefix(cert, "x509: ") {
		switch {
		case cert == "x509: certificate signed by unknown authority",
			strings.HasPrefix(cert, "x509: certificate signed by unknown authority ("),
			strings.HasPrefix(cert, "x509: certificate has expired or is not yet valid"),
			strings.HasPrefix(cert, "x509: certificate is valid for "),
			strings.HasPrefix(cert, "x509: certificate relies on legacy common name field"),
			strings.HasPrefix(cert, "x509: cannot validate certificate for "):
			return xrayFailureEvidence{diagTLS, diagPhaseTLS}, true
		}
	}
	if m := xrayLookupFailure.FindStringSubmatch(s); m != nil && (m[2] == "" || activityEndpoint(m[2], false) != "") {
		switch code := xraySocketReason(m[3]); code {
		case diagDNS, diagTimeout, diagUnreachable:
			return xrayFailureEvidence{code, diagPhaseDNS}, true
		}
		if m[3] == "server misbehaving" || m[3] == "no suitable address found" || m[3] == "temporary failure in name resolution" {
			return xrayFailureEvidence{diagDNS, diagPhaseDNS}, true
		}
	}
	for _, op := range []struct {
		word, sys string
		phase     diagPhase
	}{
		{"dial", "connectex: ", diagPhaseConnect},
		{"read", "wsarecv: ", diagPhaseRead},
		{"write", "wsasend: ", diagPhaseWrite},
	} {
		head, value, ok := strings.Cut(s, ": ")
		if !ok || !strings.HasPrefix(head, op.word+" ") {
			continue
		}
		fields := strings.Fields(head)
		if len(fields) == 2 && op.word == "dial" && xraySocketNetwork(fields[1]) && strings.HasPrefix(value, "lookup ") {
			return xrayTerminalEvidence(value)
		}
		if len(fields) != 3 || !xraySocketNetwork(fields[1]) || !xraySocketEndpoints(fields[2]) {
			return xrayFailureEvidence{}, false
		}
		if strings.HasPrefix(value, "lookup ") {
			return xrayTerminalEvidence(value)
		}
		if osValue, ok := strings.CutPrefix(value, op.sys); ok {
			value = osValue
		} else if op.word != "dial" {
			// Go can produce a bare timeout/read or write error.
			switch value {
			case "i/o timeout", "connection reset by peer":
			default:
				return xrayFailureEvidence{}, false
			}
		}
		if code := xraySocketReason(value); code != diagUnknown {
			return xrayFailureEvidence{code, op.phase}, true
		}
	}
	return xrayFailureEvidence{}, false
}

func xraySocketNetwork(s string) bool {
	switch s {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		return true
	}
	return false
}

func xraySocketEndpoints(s string) bool {
	first, second, pair := strings.Cut(s, "->")
	return activityEndpoint(first, false) != "" && (!pair || activityEndpoint(second, false) != "")
}

// Use exact error messages, including Go's actual Windows FormatMessage
// output, never a bare WinSock number that can also be a port or request ID.
var xrayWinsockReasons = func() map[string]diagCode {
	m := make(map[string]diagCode)
	for n, code := range map[syscall.Errno]diagCode{10060: diagTimeout, 10065: diagUnreachable, 10051: diagUnreachable, 10061: diagRefused, 10054: diagReset, 11001: diagDNS} {
		s := strings.TrimSuffix(strings.ToLower(n.Error()), ".")
		if s != "" && !strings.HasPrefix(s, "winapi error #") {
			m[s] = code
		}
	}
	return m
}()

func xraySocketReason(value string) diagCode {
	value = strings.TrimSuffix(value, ".")
	switch value {
	case "context deadline exceeded", "i/o timeout", "connection timed out", "wsaetimedout",
		"a connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond",
		"a connection attempt failed because the connected party did not properly respond after a period of time, or the established connection failed because the connected host has failed to respond":
		return diagTimeout
	case "network is unreachable", "host is unreachable", "no route to host", "wsaehostunreach", "wsaenetunreach",
		"a socket operation was attempted to an unreachable host":
		return diagUnreachable
	case "connection refused", "wsaeconnrefused":
		return diagRefused
	case "connection reset by peer", "connection reset", "wsaeconnreset":
		return diagReset
	case "no such host", "no such host is known":
		return diagDNS
	default:
		return xrayWinsockReasons[value]
	}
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
