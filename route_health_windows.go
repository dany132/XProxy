//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// An opt-in probe uses the same fixed address as the manual HTTPS check. It
// never includes a user's URLs, profile credentials, or diagnostic contents
// in the request, and only considers an actual HTTPS 204 a success.
const serverProbeHostPath = "www.gstatic.com/generate_204"

const (
	routeProbeTimeout   = 5 * time.Second
	routeProbeRetry     = 15 * time.Second
	routeProbeInterval  = 90 * time.Second
	routeProbeFreshness = 2 * time.Minute
	routeProbeAcceptFor = 12 * time.Second
)

const (
	routeStatusConnected      = "Подключено"
	routeStatusUnverified     = "Канал не проверен"
	routeStatusChecking       = "Проверяем канал…"
	routeStatusWindowsPending = "Проверяем прокси Windows…"
	routeStatusProbeFailed    = "Нет ответа от проверочного сайта"
)

func newRouteProbeTransport(port int) (*http.Transport, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid XProxy loopback port")
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dialer := net.Dialer{Timeout: routeProbeTimeout}
	return &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5h", Host: address}),
		DialContext: func(ctx context.Context, network, requested string) (net.Conn, error) {
			// Defense in depth: even a changed Proxy setting must not let this
			// client send the probe directly or use a system proxy/DNS lookup.
			if requested != address {
				return nil, fmt.Errorf("the XProxy probe requires its loopback SOCKS port")
			}
			return dialer.DialContext(ctx, "tcp4", address)
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   routeProbeTimeout,
		ResponseHeaderTimeout: routeProbeTimeout,
	}, nil
}

func routeHTTPS204(ctx context.Context, transport *http.Transport, target string) bool {
	ctx, cancel := context.WithTimeout(ctx, routeProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return false
	}
	c := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == http.StatusNoContent
}

func probeSelectedHTTPS(ctx context.Context, port int) bool {
	t, err := newRouteProbeTransport(port)
	if err != nil {
		return false
	}
	defer t.CloseIdleConnections()
	return routeHTTPS204(ctx, t, "https://"+serverProbeHostPath)
}

// Controller fields are owned by the UI thread, not the probe worker. A worker
// only receives the loopback port and writes once to its own buffered mailbox.
// Switching the session, pausing, or opting out cancels and invalidates any
// outstanding result. A new goroutine is not started until the old one exits.
type routeProbeKey struct {
	run  *coreRun
	port int
}
type routeProbeFlight struct {
	cancel   context.CancelFunc
	result   chan bool
	started  time.Time
	obsolete bool
}
type routeProbeController struct {
	key            routeProbeKey
	flight         *routeProbeFlight
	next, verified time.Time
	failures       int
}

var activeRouteProbe routeProbeController

func (c *routeProbeController) pause() {
	if f := c.flight; f != nil && !f.obsolete {
		f.obsolete = true
		f.cancel()
	}
}

func (c *routeProbeController) bind(key routeProbeKey) {
	if c.key == key {
		return
	}
	c.pause()
	c.key = key
	c.next, c.verified = time.Time{}, time.Time{}
	c.failures = 0
}

func (c *routeProbeController) step(now time.Time, key routeProbeKey, allow bool, probe func(context.Context, int) bool) {
	c.bind(key)
	if !allow {
		c.pause()
	}
	if f := c.flight; f != nil {
		select {
		case ok := <-f.result:
			f.cancel()
			c.flight = nil
			age := now.Sub(f.started)
			if !f.obsolete && age >= 0 && age < routeProbeAcceptFor {
				if ok {
					c.verified = now
					c.failures = 0
					c.next = now.Add(routeProbeInterval)
				} else {
					c.failures = min(c.failures+1, 2)
					c.next = now.Add(routeProbeRetry)
					if c.failures >= 2 {
						c.next = now.Add(routeProbeInterval)
					}
				}
			}
		default:
			return
		}
	}
	if !allow || key.run == nil || key.port < 1 || key.port > 65535 || now.Before(c.next) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeProbeTimeout)
	f := &routeProbeFlight{cancel: cancel, result: make(chan bool, 1), started: now}
	c.flight = f
	c.next = now.Add(routeProbeRetry)
	go func(port int, done chan<- bool) { done <- probe(ctx, port) }(key.port, f.result)
}

func (c *routeProbeController) status(now time.Time, key routeProbeKey) string {
	if key.run == nil {
		return routeStatusUnverified
	}
	if key != c.key {
		return routeStatusChecking
	}
	if c.failures >= 2 {
		return routeStatusProbeFailed
	}
	if c.failures == 0 && !c.verified.IsZero() && now.Sub(c.verified) >= 0 && now.Sub(c.verified) < routeProbeFreshness {
		return routeStatusConnected
	}
	return routeStatusChecking
}

func selectedRouteProbeKey() routeProbeKey {
	r := active
	if !prefs.CheckRoute || locked || exitRequested || browserProxyShuttingDown.Load() ||
		r == nil || !r.alive() || r.updateResumeFailed || !activeBrowserLease.usable(r) || componentWarning != "" {
		return routeProbeKey{}
	}
	if p := r.ports[globalServer(state)]; p > 0 && p <= 65535 {
		return routeProbeKey{run: r, port: p}
	}
	return routeProbeKey{}
}

func toggleRouteProbe() {
	if busy || locked {
		return
	}
	next := prefs
	next.CheckRoute = !next.CheckRoute
	if next.CheckRoute && !confirm("Проверять маршрут? Пока XProxy подключён, он будет выполнять один HTTPS-запрос к www.gstatic.com через выбранный сервер примерно раз в полторы минуты. После сбоя повторит запрос с задержкой. Адреса посещённых сайтов и журнал не отправляются. Проверку можно выключить здесь же.") {
		return
	}
	if err := atomicWrite(preferencesPath(), jsonBytes(next)); err != nil {
		message(err.Error(), 0x10)
		return
	}
	prefs = next
	activeRouteProbe.bind(routeProbeKey{})
	status()
}

// Compare the complete applied WinINet snapshot instead of only the localhost
// port. This is observational: another application's setting is never written.
func observeBrowserLease(t browserProxyTxn, port int) bool {
	j, err := t.journal.load()
	if err != nil || j == nil || !j.valid() || j.Applied.Server != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
		return false
	}
	current, err := t.backend.current()
	return err == nil && current == j.Applied
}

type browserLeaseMonitor struct {
	run      *coreRun
	checked  time.Time
	observed bool
	lost     bool
	inFlight <-chan bool
}

var activeBrowserLease browserLeaseMonitor

func (m *browserLeaseMonitor) step(now time.Time, r *coreRun, allow bool, read func(int) bool) {
	if !allow {
		// Any competing command may have restored or replaced WinINet options.
		// Discard its result without allowing concurrent reads from this monitor.
		r = nil
	}
	if r != m.run {
		m.run = r
		m.checked = time.Time{}
		m.observed = false
		m.lost = false
	}
	if !m.checked.IsZero() && now.Sub(m.checked) >= routeProbeAcceptFor {
		m.observed = false
	}
	// This mailbox belongs to the old observation until it is drained.
	if m.inFlight != nil {
		select {
		case ok := <-m.inFlight:
			if m.run != nil && !m.checked.IsZero() {
				age := now.Sub(m.checked)
				if age >= 0 && age < routeProbeAcceptFor {
					m.observed = true
					m.lost = !ok
					m.checked = now
				} else {
					m.observed = false
					m.checked = time.Time{}
				}
			}
			m.inFlight = nil
		default:
			return
		}
	}
	if r == nil || r.sitePort == 0 || !m.checked.IsZero() && now.Sub(m.checked) < 5*time.Second {
		return
	}
	m.checked = now
	done := make(chan bool, 1)
	m.inFlight = done
	go func(port int) { done <- read(port) }(r.sitePort)
}
func (m *browserLeaseMonitor) usable(r *coreRun) bool {
	return r == nil || !r.siteAuto || r.browserLease && r == m.run && m.observed && !m.lost
}
func (m *browserLeaseMonitor) failed(r *coreRun) bool {
	return r != nil && r.siteAuto && (!r.browserLease || r == m.run && m.observed && m.lost)
}
func checkActiveBrowserLease(now time.Time) {
	r := active
	if r == nil || !r.siteAuto || !r.browserLease || !r.alive() || r.updateResumeFailed || locked || exitRequested || browserProxyShuttingDown.Load() {
		r = nil
	}
	activeBrowserLease.step(now, r, !busy, func(port int) bool { return observeBrowserLease(liveBrowserTxn(), port) })
}
