//go:build windows

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestJournalReportsRoutedAppAndFailure(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go testSOCKSServer(conn)
		}
	}()
	profile, err := parseProfile("socks5://" + upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{profile}, Rules: []Rule{
		{Path: `C:\Apps\Browser.exe`, ProfileID: profile.ID},
		{Path: `C:\Apps\Chat.exe`, ProfileID: profile.ID},
	}}
	run, filter, err := startCore(s, []string{profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer run.stop()
	rules := filter["proxies"].([]obj)
	endpoint := func(index int) string { return rules[index]["socks5ProxyEndpoint"].(string) }
	contact := func(index, port int) error {
		proxy := &url.URL{Scheme: "socks5h", Host: endpoint(index)}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		c := &http.Client{Transport: transport, Timeout: 9 * time.Second}
		res, err := c.Get("http://198.51.100.18:" + strconv.Itoa(port))
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 204 {
			return fmt.Errorf("HTTP %d", res.StatusCode)
		}
		return nil
	}
	if err := contact(0, 8080); err != nil {
		t.Fatal(err)
	}
	if err := contact(1, 8081); err == nil {
		t.Fatal("expected second request to fail")
	}
	seenGood, seenFailure := false, false
	deadline := time.After(4 * time.Second)
	for !seenGood || !seenFailure {
		select {
		case e := <-run.activity.events:
			if strings.Contains(e.text, "Browser.exe → 198.51.100.18:8080") && strings.Contains(e.text, "TCP · Маршрут: прокси") && !e.error {
				seenGood = true
			}
			if strings.Contains(e.text, "Chat.exe → 198.51.100.18:8081") && strings.Contains(e.text, "TCP · Ошибка:") && e.error {
				seenFailure = true
			}
		case <-deadline:
			t.Fatalf("journal lost events: successful request=%v, attributed failure=%v", seenGood, seenFailure)
		}
	}
}

func testSOCKSServer(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [3]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [10]byte
	if _, err := io.ReadFull(c, request[:]); err != nil {
		return
	}
	response := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	if request[9] == 145 { // port 8081
		response[1] = 5
	}
	if _, err := c.Write(response); err != nil || response[1] != 0 {
		return
	}
	if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
		_ = req.Body.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	}
}

// Exercise the same parser and typed hand-off as the embedded Xray writer.
func TestActivityDiagnosticsDoNotPersistSourceSecrets(t *testing.T) {
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	w := newActivityWriter(map[string]activityRoute{"private": {tag: "xproxy-app-1", label: "SecretApp.exe"}})
	id := [8]byte{0x42}
	w.diagnostic = func(code diagCode, protocol diagTransport, route diagRoute) {
		d.recordRouted(diagXrayOutbound, code, protocol, route, id, time.Now())
	}
	_, _ = io.WriteString(w, "[901] app/dispatcher: Hit route rule: [xproxy-app-1] so taking detour [tag] for [udp:private-server.example:5341]\n")
	_, _ = io.WriteString(w, `[901] app/proxyman/outbound: failed to process outbound traffic > authentication failed vless://SecretToken@private-server.example:5341 C:\Users\PrivateUser\SecretApp.exe`+"\n")
	d.flush()
	rows, _ := d.snapshot(time.Now(), time.Hour, "Xray")
	if len(rows) != 1 || rows[0].Code != diagAuth || rows[0].Transport != diagUDP || rows[0].Route != diagRouteProgram {
		t.Fatalf("expected attributed UDP authentication failure; got %+v", rows)
	}
	b, err := buildDiagZIP(diagReportInfo{Generated: time.Now()}, rows)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	content := string(saved)
	for _, file := range z.File {
		f, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		s, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		content += string(s)
	}
	for _, secret := range []string{"SecretApp", "SecretToken", "private-server.example", "PrivateUser", "vless://", ":5341"} {
		if strings.Contains(content, secret) {
			t.Fatalf("persisted diagnostic includes test secret %s", secret)
		}
	}
}

func TestActivityDiagnosticsAllowlistedSiteRoute(t *testing.T) {
	var rows []diagEvent
	w := newActivityWriter(nil)
	w.diagnostic = func(code diagCode, protocol diagTransport, route diagRoute) {
		rows = append(rows, diagEvent{First: time.Now(), Last: time.Now(), Kind: diagXrayOutbound, Code: code, Transport: protocol, Route: route, Count: 1})
	}
	cases := []struct {
		tag, word string
		route     diagRoute
		transport diagTransport
	}{
		{siteDomainProxyRuleTag, "tcp", diagRouteSiteProxy, diagTCP},
		{siteIPProxyRuleTag, "tcp", diagRouteSiteProxy, diagTCP},
		{siteDirectTag, "tcp", diagRouteSiteDirect, diagTCP},
		{siteLoopbackRuleTag, "tcp", diagRouteLocal, diagTCP},
		{"unknown-parse-tag", "udp", diagRouteUnknown, diagNoTransport},
		{siteDomainProxyRuleTag, "not-tcp", diagRouteUnknown, diagNoTransport},
	}
	for i, c := range cases {
		fmt.Fprintf(w, "[42] app/dispatcher: Hit route rule: [%s] so taking detour [generated] for [%s:private.test:8000]\n", c.tag, c.word)
		fmt.Fprintf(w, "[42] app/proxyman/outbound: failed to process outbound traffic > connection refused > private.test\n")
		if len(rows) != i+1 {
			t.Fatalf("failure row %d not captured", i)
		}
		got := rows[i]
		if got.Route != c.route || got.Transport != c.transport {
			t.Fatalf("%s scope %d transport %d", c.tag, got.Route, got.Transport)
		}
		report, ok := reportDiag(got)
		if !ok || report.Route != diagRoutes[c.route] || strings.Contains(fmt.Sprint(report), "private.test") {
			t.Fatalf("bad redacted report")
		}
	}
	fmt.Fprintf(w, "[55] app/dispatcher: Hit route rule: [%s] so taking detour [tag] for [tcp:private.test:8000]\n", siteDirectTag)
	fmt.Fprintf(w, "[55] app/dispatcher: Hit route rule: [unknown-route] so taking detour [tag] for [tcp:private.test:8000]\n")
	fmt.Fprintln(w, "[55] app/proxyman/outbound: failed to process outbound traffic")
	if last := rows[len(rows)-1]; last.Route != diagRouteUnknown || last.Transport != diagNoTransport {
		t.Fatal("mixed logs retained stale attribution on a replaced route")
	}
	fmt.Fprintf(w, "[56] app/dispatcher: Hit route rule: [%s] so taking detour [tag] for [tcp:private.test:8000]\n", siteDirectTag)
	fmt.Fprintf(w, "[56] app/dispatcher: Hit route rule: [%s] so taking detour [tag] for [not-tcp:private.test:8000]\n", siteDirectTag)
	fmt.Fprintln(w, "[56] app/proxyman/outbound: failed to process outbound traffic")
	if last := rows[len(rows)-1]; last.Route != diagRouteUnknown || last.Transport != diagNoTransport {
		t.Fatal("unknown protocol retained stale attribution")
	}
	if len(w.events) != 0 {
		t.Fatal("unverified synthetic detour unexpectedly added to the activity feed")
	}
}

func TestSiteOnlyDiagnosticsOverRealLocalXray(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_ = req.Body.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			}
			c.Close()
		}
	}()
	prof, err := parseProfile("http://" + upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := sitePassword()
	if err != nil {
		t.Fatal(err)
	}
	specs := State{Profiles: []Profile{prof}, SelectedProfileID: prof.ID, Sites: SiteRules{Enabled: true, Domains: []string{"mock-proxied.invalid"}, Port: availableTestPort(t), Password: p}}
	id := newDiagIncident()
	run, _, err := startCoreWithMode(specs, []string{prof.ID}, id, false)
	if err != nil {
		t.Fatal(err)
	}
	defer run.stop()
	if run.activity == nil {
		t.Fatal("site-only mode did not capture events")
	}
	httpProxy := &url.URL{Scheme: "http", Host: specs.Sites.address(), User: url.UserPassword(siteUser, p)}
	tr := &http.Transport{Proxy: http.ProxyURL(httpProxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	// The .invalid name is only sent to a synthetic loopback upstream and
	// receives a fixture refusal; it is not resolved by Windows or Xray.
	// The direct case is a local unused TCP port, never an outside endpoint.
	for _, target := range []string{"http://mock-proxied.invalid", "http://127.0.0.1:" + strconv.Itoa(availableTestPort(t))} {
		if resp, err := cl.Get(target); err == nil {
			_ = resp.Body.Close()
		}
	}
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		rows, _ := appDiagnostics.snapshot(time.Now(), time.Hour, "Xray")
		scopes := make(map[diagRoute]diagTransport)
		for _, row := range rows {
			if row.Incident == id {
				scopes[row.Route] = row.Transport
			}
		}
		if scopes[diagRouteSiteProxy] == diagTCP && scopes[diagRouteSiteDirect] == diagTCP {
			appDiagnostics.flush()
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	appDiagnostics.flush()
	t.Fatal("no confidently attributed site direct/proxied TCP failures from local Xray fixture")
}

func TestActivityFailureClassificationAvoidsIDsAndNames(t *testing.T) {
	for _, tt := range []struct {
		input string
		code  diagCode
	}{
		{"[10061] failed outbound to authentication-timeout-certificate.example:10054", diagUnknown},
		{"failed outbound > failed to resolve synthetic.invalid", diagDNS},
		{"failed outbound > i/o timeout", diagTimeout},
		{"failed outbound > connection reset by peer", diagReset},
		{"failed outbound > authentication failed", diagAuth},
		{"failed outbound > tls: failed to verify certificate", diagTLS},
		{"failed outbound > context canceled", diagCancelled},
	} {
		if got := connectionFailureCode(tt.input); got != tt.code {
			t.Errorf("%q: code %d, want %d", tt.input, got, tt.code)
		}
	}
}

func writeSiteJournalRoute(w io.Writer, id int, rule, outbound, protocol, destination string) {
	fmt.Fprintf(w, "2026/12/21 01:02:03.123456 [Info] [%d] app/dispatcher: Hit route rule: [%s] so taking detour [%s] for [%s:%s]\r\n",
		id, rule, outbound, protocol, destination)
}

func writeSiteJournalFailure(w io.Writer, id int, reason string) {
	fmt.Fprintf(w, "2026/12/21 01:02:04.123456 [Info] [%d] app/proxyman/outbound: failed to process outbound traffic > %s\r\n", id, reason)
}

func siteJournalFixtureEvents(w *activityWriter) []activityEvent {
	var events []activityEvent
	for {
		select {
		case e := <-w.events:
			events = append(events, e)
		default:
			return events
		}
	}
}

func TestSiteJournalValidatesEndpointAndRoute(t *testing.T) {
	w := newActivityWriter(nil)
	for _, raw := range []string{
		"https://user:SecretPassword@private.example:443/a?secret=yes",
		"user@private.example:443", "private.example:443/path", "private.example:443?key=secret",
		"private.example:443#fragment", "private.example:0", "private.example:+443", "private.example:65536",
		"private.example:443\tHeader=secret", "private.example%2fother.example:443",
		"private.example.:", "malformed:443", "-private.example:443", "example..org:443", ".example.org:443",
		"[private.example]:443", "[203.0.113.1]:443", "203.0.113.999:443",
		"127.0.0.1:443", "192.168.10.1:443", "100.72.2.3:443", "169.254.10.1:443",
		"[::1]:443", "[::ffff:127.0.0.1]:443", "[fe80::1%private]:443", "[fd00::1]:443",
		"localhost:443", "chat.localhost:443", "machine.local:443", "machine.lan:443", "router.home.arpa:443",
		"xproxy-readiness.invalid:443", "resolver.example:53", "resolver.example:853",
	} {
		writeSiteJournalRoute(w, 1, siteDomainProxyRuleTag, "out-fixture", "tcp", raw)
		writeSiteJournalFailure(w, 1, "connection refused; Password=PrivateExampleToken")
		if e := siteJournalFixtureEvents(w); len(e) != 0 {
			t.Fatalf("invalid destination disclosed: %q %+v", raw, e)
		}
	}
	for i, x := range []struct{ rule, outbound, protocol, destination string }{
		{"unknown-rule", "out-fixture", "tcp", "example.org:443"},
		{siteDirectTag, "out-fixture", "tcp", "example.org:443"},
		{siteIPProxyRuleTag, siteDirectTag, "tcp", "198.51.100.22:443"},
		{siteIPProxyRuleTag, "blocked", "tcp", "198.51.100.22:443"},
		{siteAutoCheckTag, "out-fixture", "tcp", "example.org:443"},
		{siteLoopbackRuleTag, "out-fixture", "tcp", "example.org:443"},
		{siteLocalhostRuleTag, "out-fixture", "tcp", "example.org:443"},
		{dnsQueryTag, "out-fixture", "udp", "example.org:443"},
		{siteDomainProxyRuleTag, "out-fixture", "unknown", "example.org:443"},
	} {
		writeSiteJournalRoute(w, i+2, x.rule, x.outbound, x.protocol, x.destination)
		writeSiteJournalFailure(w, i+2, "connection refused")
	}
	if e := siteJournalFixtureEvents(w); len(e) != 0 {
		t.Fatalf("unverified route emitted: %+v", e)
	}
	writeSiteJournalRoute(w, 32, siteDomainProxyRuleTag, "out-fixture", "tcp", "EXAMPLE.ORG.:0443")
	writeSiteJournalFailure(w, 32, "connection refused https://me:PrivateToken@example.org/x?c=secret")
	writeSiteJournalRoute(w, 33, siteDirectTag, siteDirectTag, "udp", "[2001:0DB8::5]:443")
	writeSiteJournalRoute(w, 34, siteIPProxyRuleTag, "out-fixture", "tcp", "198.51.100.42:443")
	want := []activityEvent{
		{"Правила сайтов → example.org:443 · TCP · Маршрут: через прокси", false},
		{"Правила сайтов → example.org:443 · TCP · Маршрут: через прокси · Ошибка: " + outboundFailureText(diagRefused), true},
		{"Правила сайтов → [2001:db8::5]:443 · UDP · Маршрут: напрямую", false},
		{"Правила сайтов → 198.51.100.42:443 · TCP · Маршрут: через прокси", false},
	}
	if got := siteJournalFixtureEvents(w); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected journal:\n got %+v\nwant %+v", got, want)
	}
}

func TestSiteJournalDoesNotGuessAnErrorAfterAttributionChanges(t *testing.T) {
	w := newActivityWriter(nil)
	writeSiteJournalRoute(w, 12, siteDirectTag, siteDirectTag, "tcp", "first.example:443")
	siteJournalFixtureEvents(w)
	// Malformed replacement record must evict the earlier ID even without
	// a parsable destination; no error should now refer to first.example.
	fmt.Fprintf(w, "[12] app/dispatcher: Hit route rule: [%s] malformed replacement\n", siteIPProxyRuleTag)
	fmt.Fprintf(w, "unrelated text [12] app/dispatcher: Hit route rule: [%s] so taking detour [out-fixture] for [tcp:forged.example:443]\n", siteDomainProxyRuleTag)
	writeSiteJournalFailure(w, 12, "connection refused")
	if e := siteJournalFixtureEvents(w); len(e) != 0 {
		t.Fatalf("stale or guessed attribution: %+v", e)
	}
}

func TestSiteJournalGroupsBurstsWithoutCrowdingOutFailures(t *testing.T) {
	w := newActivityWriter(nil)
	now := time.Unix(1_000, 0)
	w.now = func() time.Time { return now }
	for i := 1; i <= 500; i++ {
		writeSiteJournalRoute(w, i, siteDomainProxyRuleTag, "out-fixture", "tcp", "repeat.example:443")
		writeSiteJournalFailure(w, i, "i/o timeout")
	}
	writeSiteJournalRoute(w, 600, siteDirectTag, siteDirectTag, "tcp", "repeat.example:443")
	writeSiteJournalRoute(w, 601, siteDomainProxyRuleTag, "out-fixture", "udp", "repeat.example:443")
	if got := siteJournalFixtureEvents(w); len(got) != 4 || !got[1].error {
		t.Fatalf("time window collapsed different routes/protocol/failure or missed repeats: %+v", got)
	}
	now = now.Add(2 * time.Second)
	writeSiteJournalRoute(w, 700, siteDomainProxyRuleTag, "out-fixture", "tcp", "repeat.example:443")
	if got := siteJournalFixtureEvents(w); len(got) != 0 {
		t.Fatalf("repeat before three seconds: %+v", got)
	}
	now = now.Add(time.Second)
	writeSiteJournalRoute(w, 701, siteDomainProxyRuleTag, "out-fixture", "tcp", "repeat.example:443")
	if got := siteJournalFixtureEvents(w); len(got) != 1 {
		t.Fatalf("same endpoint after three seconds was not shown: %+v", got)
	}
	for i := 1; i <= 900; i++ {
		writeSiteJournalRoute(w, 800+i, siteDomainProxyRuleTag, "out-fixture", "tcp", fmt.Sprintf("host%d.example:443", i))
	}
	writeSiteJournalFailure(w, 1700, "authentication failed > secret credentials")
	got := siteJournalFixtureEvents(w)
	if len(got) != 129 || !got[len(got)-1].error || len(w.siteRecent[0]) > siteActivityMaxKeys || len(w.sessions) > 4096 {
		t.Fatalf("burst breached bounds or hid failure: queue=%d, map=%d, sessions=%d", len(got), len(w.siteRecent[0]), len(w.sessions))
	}
}

func TestSiteJournalDiagnosticsNeverPersistDestination(t *testing.T) {
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	w := newActivityWriter(nil)
	now := time.Now()
	w.diagnostic = func(code diagCode, protocol diagTransport, route diagRoute) {
		d.recordRouted(diagXrayOutbound, code, protocol, route, [8]byte{0x42}, now)
	}
	writeSiteJournalRoute(w, 51, siteDomainProxyRuleTag, "out-fixture", "tcp", "private.example:8443")
	writeSiteJournalFailure(w, 51, "authentication failed https://user:PasswordSecret@private.example:8443/secret-path?CookieSecret")
	if got := siteJournalFixtureEvents(w); len(got) != 2 || !got[1].error || strings.Contains(got[1].text, "PasswordSecret") {
		t.Fatalf("unsafe visible activity or missing error: %+v", got)
	}
	d.flush()
	rows, _ := d.snapshot(now, time.Hour, "Xray")
	if len(rows) != 1 || rows[0].Route != diagRouteSiteProxy || rows[0].Transport != diagTCP || rows[0].Code != diagAuth {
		t.Fatalf("existing anonymous diagnostics changed: %+v", rows)
	}
	b, err := buildDiagZIP(diagReportInfo{Generated: now}, rows)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	plain := string(saved)
	for _, member := range z.File {
		r, err := member.Open()
		if err != nil {
			t.Fatal(err)
		}
		memberBytes, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		plain += string(memberBytes)
	}
	for _, s := range []string{"private.example", "8443", "PasswordSecret", "secret-path", "CookieSecret"} {
		if strings.Contains(plain, s) {
			t.Fatalf("address or secret leaked to persisted diagnostics: %q", s)
		}
	}
}
