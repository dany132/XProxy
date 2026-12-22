//go:build windows

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRouteProbeControllerDebouncesAndCancels(t *testing.T) {
	type request struct {
		ctx    context.Context
		port   int
		answer chan bool
	}
	started := make(chan request, 4)
	probe := func(ctx context.Context, p int) bool {
		a := make(chan bool, 1)
		started <- request{ctx, p, a}
		select {
		case b := <-a:
			return b
		case <-ctx.Done():
			return false
		}
	}
	get := func(port int) request {
		t.Helper()
		select {
		case r := <-started:
			if r.port != port {
				t.Fatalf("port %d, want %d", r.port, port)
			}
			return r
		case <-time.After(time.Second):
			t.Fatal("probe did not start")
			return request{}
		}
	}
	c := routeProbeController{}
	k := routeProbeKey{&coreRun{}, 1080}
	now := time.Unix(1000, 0)
	waitResult := func() {
		t.Helper()
		flight := c.flight
		if flight == nil {
			t.Fatal("missing probe")
		}
		select {
		case ok := <-flight.result:
			flight.result <- ok
		case <-time.After(time.Second):
			t.Fatal("no worker result")
		}
	}
	answer := func(r request, good bool, at time.Time) {
		r.answer <- good
		waitResult()
		c.step(at, k, true, probe)
	}
	c.step(now, routeProbeKey{}, true, probe)
	c.step(now, k, false, probe)
	if len(started) != 0 || c.flight != nil {
		t.Fatal("disconnected or paused controller initiated a probe")
	}
	c.step(now, k, true, probe)
	first := get(k.port)
	if s := c.status(now, k); s != routeStatusChecking {
		t.Fatal(s)
	}
	c.step(now, k, true, probe)
	if c.flight == nil || len(started) != 0 {
		t.Fatal("duplicate worker")
	}
	answer(first, true, now)
	if s := c.status(now, k); s != routeStatusConnected {
		t.Fatal(s)
	}
	if s := c.status(now.Add(routeProbeFreshness), k); s != routeStatusChecking {
		t.Fatal("expired verification shown as connected", s)
	}
	c.step(now.Add(routeProbeInterval-time.Second), k, true, probe)
	if c.flight != nil {
		t.Fatal("normal interval not respected")
	}
	now = now.Add(routeProbeInterval)
	c.step(now, k, true, probe)
	answer(get(k.port), false, now)
	if s := c.status(now, k); s != routeStatusChecking {
		t.Fatal("one miss must not be a persistent failure", s)
	}
	c.step(now.Add(routeProbeRetry-time.Second), k, true, probe)
	if c.flight != nil {
		t.Fatal("no retry debounce")
	}
	now = now.Add(routeProbeRetry)
	c.step(now, k, true, probe)
	answer(get(k.port), false, now)
	if s := c.status(now, k); s != routeStatusProbeFailed {
		t.Fatal(s)
	}
	now = now.Add(routeProbeInterval)
	c.step(now, k, true, probe)
	answer(get(k.port), true, now)
	if s := c.status(now, k); s != routeStatusConnected {
		t.Fatal("success did not restore status", s)
	}
	now = now.Add(routeProbeInterval)
	c.step(now, k, true, probe)
	stopped := get(k.port)
	c.step(now, routeProbeKey{}, false, probe)
	select {
	case <-stopped.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("manual stop failed to cancel")
	}
	// Cancellation and result collection can both complete during step.
	if c.flight != nil {
		waitResult()
	}
	c.step(now, routeProbeKey{}, true, probe)
	if c.flight != nil || c.status(now, routeProbeKey{}) != routeStatusUnverified ||
		!c.verified.IsZero() || !c.next.IsZero() || c.failures != 0 {
		t.Fatal("old result changed disconnected session")
	}
}

func TestRouteProbeControllerRejectsStaleAfterSwitchAndSleep(t *testing.T) {
	results := make(chan chan bool, 2)
	probe := func(_ context.Context, _ int) bool { ch := make(chan bool, 1); results <- ch; return <-ch }
	var c routeProbeController
	old, next := routeProbeKey{&coreRun{}, 1}, routeProbeKey{&coreRun{}, 2}
	now := time.Unix(1000, 0)
	receive := func() chan bool {
		t.Helper()
		select {
		case x := <-results:
			return x
		case <-time.After(time.Second):
			t.Fatal("no worker")
			return nil
		}
	}
	finish := func(wait chan bool) {
		t.Helper()
		wait <- true
		f := c.flight
		select {
		case x := <-f.result:
			f.result <- x
		case <-time.After(time.Second):
			t.Fatal("no result")
		}
	}
	c.step(now, old, true, probe)
	oldReply := receive()
	c.step(now, next, true, probe)
	if len(results) > 0 {
		t.Fatal("failed to serialize workers")
	}
	finish(oldReply)
	c.step(now, next, true, probe)
	nextReply := receive()
	if c.status(now, next) != routeStatusChecking {
		t.Fatal("old session result accepted")
	}
	finish(nextReply)
	now = now.Add(routeProbeInterval) // result from before sleep is no longer evidence
	c.step(now, next, true, probe)
	fresh := receive()
	if c.status(now, next) != routeStatusChecking {
		t.Fatal("long-stale result accepted")
	}
	finish(fresh)
	c.step(now, next, true, probe)
	if c.status(now, next) != routeStatusConnected {
		t.Fatal("fresh result refused")
	}
}

func TestRouteProbeUsesSOCKSAndNeverRetriesDirectOrFollowsRedirect(t *testing.T) {
	var count atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://probe.test/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	target := strings.TrimPrefix(origin.URL, "https://")
	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	observed := make(chan string, 4)
	go func() {
		for {
			p, e := socks.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				var greeting [3]byte
				if _, e := io.ReadFull(c, greeting[:]); e != nil || greeting != [3]byte{5, 1, 0} {
					return
				}
				if _, e := c.Write([]byte{5, 0}); e != nil {
					return
				}
				var h [5]byte
				if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 || h[1] != 1 || h[3] != 3 {
					return
				}
				b := make([]byte, int(h[4])+2)
				if _, e := io.ReadFull(c, b); e != nil {
					return
				}
				observed <- string(b[:len(b)-2])
				peer, e := net.DialTimeout("tcp4", target, time.Second)
				if e != nil {
					return
				}
				defer peer.Close()
				_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
				if _, e := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); e != nil {
					return
				}
				sent := make(chan struct{})
				go func() { _, _ = io.Copy(peer, c); close(sent) }()
				_, _ = io.Copy(c, peer)
				_ = c.Close()
				_ = peer.Close()
				<-sent
			}(p)
		}
	}()
	x, err := newRouteProbeTransport(socks.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer x.CloseIdleConnections()
	x.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	x.TLSClientConfig.ServerName = "127.0.0.1" // fixture certificate only
	if !routeHTTPS204(context.Background(), x, "https://probe.test/ok") {
		t.Fatal("SOCKS+TLS+204 failed")
	}
	if routeHTTPS204(context.Background(), x, "https://probe.test/redirect") {
		t.Fatal("followed a redirect")
	}
	if count.Load() != 2 || len(observed) != 2 || <-observed != "probe.test" || <-observed != "probe.test" {
		t.Fatal("wrong number of HTTPS requests or domain not sent only through SOCKS")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if routeHTTPS204(ctx, x, "https://probe.test/ok") {
		t.Fatal("cancelled request passed")
	}
	if err := socks.Close(); err != nil {
		t.Fatal(err)
	}
	if routeHTTPS204(context.Background(), x, origin.URL) || count.Load() != 2 {
		t.Fatal("dead proxy fell back directly")
	}
	x.Proxy = nil // even a future code mistake must not use a direct socket
	if routeHTTPS204(context.Background(), x, origin.URL) || count.Load() != 2 {
		t.Fatal("transport permitted direct dial")
	}
}

func TestObserveBrowserLeaseIsReadOnlyAndMatchesFullSnapshot(t *testing.T) {
	b := &fakeBrowserProxy{state: browserProxyState{Flags: browserProxyDirect}}
	j := &fakeBrowserJournal{}
	tx := browserProxyTxn{backend: b, journal: j}
	const port = 19382
	if err := tx.start(port); err != nil {
		t.Fatal(err)
	}
	if !observeBrowserLease(tx, port) || observeBrowserLease(tx, port+1) {
		t.Fatal("wrong lease ownership")
	}
	before := b.writes
	b.state.BypassHash = headerMask("fresh external list")
	if observeBrowserLease(tx, port) || b.writes != before || j.saved == nil {
		t.Fatal("reader ignored third-party change or wrote to registry")
	}
	j.saved = nil
	if observeBrowserLease(tx, port) {
		t.Fatal("missing journal presented as owned")
	}
}

func TestBrowserLeaseMonitorNeverCertifiesPreviousSession(t *testing.T) {
	var m browserLeaseMonitor
	start := time.Unix(1000, 0)
	entered := make(chan chan bool, 2)
	read := func(_ int) bool { reply := make(chan bool, 1); entered <- reply; return <-reply }
	waiting := func() chan bool {
		t.Helper()
		select {
		case r := <-entered:
			return r
		case <-time.After(time.Second):
			t.Fatal("no browser observation")
			return nil
		}
	}
	finish := func(reply chan bool, ok bool) {
		t.Helper()
		reply <- ok
		end := time.Now().Add(time.Second)
		for len(m.inFlight) == 0 && time.Now().Before(end) {
			time.Sleep(time.Millisecond)
		}
		if len(m.inFlight) == 0 {
			t.Fatal("browser observation did not finish")
		}
	}
	a := &coreRun{siteAuto: true, browserLease: true, sitePort: 10000}
	b := &coreRun{siteAuto: true, browserLease: true, sitePort: 10001}
	if m.usable(a) || m.failed(a) {
		t.Fatal("new lease not pending")
	}
	m.step(start, a, true, read)
	old := waiting()
	m.step(start, b, true, read)
	finish(old, true)
	m.step(start, b, true, read)
	current := waiting()
	if m.usable(b) || m.failed(b) {
		t.Fatal("previous owner's observation certified another port")
	}
	finish(current, false)
	m.step(start, b, true, read)
	if m.usable(b) || !m.failed(b) {
		t.Fatal("lost lease was not reported")
	}
	m.step(start.Add(5*time.Second), b, true, read)
	finish(waiting(), true)
	m.step(start.Add(5*time.Second), b, true, read)
	if !m.usable(b) || m.failed(b) {
		t.Fatal("read-only fresh observation did not restore status")
	}
}
