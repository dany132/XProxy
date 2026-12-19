package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscriptionPlainAndBase64(t *testing.T) {
	source := "\ufeff# servers\r\n" + vless + "type=tcp#First\r\nss://ignored\n" + vless + "type=ws&path=%2Fa#Second\n"
	for _, tc := range []string{source, base64.StdEncoding.EncodeToString([]byte(source)), base64.RawURLEncoding.EncodeToString([]byte(source))} {
		list, e := parseSubscription([]byte(tc))
		if e != nil {
			t.Fatal(e)
		}
		if len(list) != 2 || list[0].Name != "First" || list[1].Name != "Second" {
			t.Fatal("parsed subscriptions do not match")
		}
	}
	for _, bad := range []string{"<html>not a feed</html>", vless + "type=tcp#First\nvless://invalid-secret?url=private", "ss://only", strings.Repeat("x", subscriptionMaxResponse+1)} {
		profiles, e := parseSubscription([]byte(bad))
		if e == nil || len(profiles) != 0 {
			t.Fatal("accepted invalid feed")
		}
		if strings.Contains(e.Error(), "private") || strings.Contains(e.Error(), "invalid-secret") {
			t.Fatal("leaked feed content")
		}
	}
}

func TestSubscriptionUpdateAndRemoval(t *testing.T) {
	src, e := newSubscription("Feed", "https://example.test/secret?token=redacted")
	if e != nil {
		t.Fatal(e)
	}
	first, e := parseSubscription([]byte(vless + "type=tcp#Same\n" + vless + "type=ws&path=%2Fb#Remove"))
	if e != nil {
		t.Fatal(e)
	}
	manual, e := parseProfile("socks5://127.0.0.1:8080")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	s, _, e := applySubscription(State{Profiles: []Profile{manual}}, src, first, now)
	if e != nil {
		t.Fatal(e)
	}
	if s.Subscriptions[0].UpdatedAt != now {
		t.Fatal("missing timestamp")
	}
	chosen := s.Profiles[1].ID
	s.SelectedProfileID = chosen
	s.Rules = []Rule{{Path: "app.exe", ProfileID: chosen}}
	changed, e := parseSubscription([]byte(strings.Replace(vless, ":443", ":8443", 1) + "type=tcp#Same"))
	if e != nil {
		t.Fatal(e)
	}
	next, retained, e := applySubscription(s, src, changed, now.Add(time.Hour))
	if e != nil || retained != 0 {
		t.Fatal("could not update")
	}
	if len(s.Profiles) != 3 || len(next.Profiles) != 2 || next.Profiles[0].ID != manual.ID || next.Profiles[1].Port != 8443 || next.Profiles[1].ID != chosen || next.Rules[0].ProfileID != chosen {
		t.Fatal("correct ID or existing profile not carried forward")
	}
	replaced, e := parseSubscription([]byte(vless + "type=ws&path=%2Fc#Different"))
	if e != nil {
		t.Fatal(e)
	}
	next, retained, e = applySubscription(next, src, replaced, now)
	if e != nil || retained != 1 || len(next.Profiles) != 3 || next.Profiles[2].ID != chosen || !next.Profiles[2].SubscriptionStale {
		t.Fatal("pinned profile not retained")
	}
	if _, _, e = applySubscription(s, src, nil, now); e == nil {
		t.Fatal("empty refresh was accepted")
	}
	next = removeSubscription(next, src.ID)
	if len(next.Profiles) != 2 || len(next.Subscriptions) != 0 || next.Profiles[1].ID != chosen || next.Profiles[1].SubscriptionID != "" || next.Rules[0].ProfileID != chosen {
		t.Fatal("remove did not detach pinned profile")
	}
}

func TestSubscriptionHTTPSRefreshErrorsAndNoFallback(t *testing.T) {
	var requestCount atomic.Int64
	var attempts atomic.Int64
	var target *httptest.Server
	target = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		switch r.URL.Path {
		case "/feed":
			n := attempts.Add(1)
			host := "old.example.test"
			if n > 1 {
				host = "new.example.test"
			}
			text := strings.Replace(vless, "example.org", host, 1) + "type=tcp#VLESS"
			fmt.Fprint(w, base64.RawStdEncoding.EncodeToString([]byte(text)))
		case "/error":
			w.WriteHeader(http.StatusBadGateway)
		case "/malformed":
			fmt.Fprint(w, "vless://PRIVATE_RESPONSE_TOKEN")
		case "/too-long":
			fmt.Fprint(w, strings.Repeat("A", subscriptionMaxResponse+1))
		case "/hop":
			http.Redirect(w, r, "https://localhost:"+r.URL.Query().Get("port")+"/leak", http.StatusFound)
		case "/local-hop":
			http.Redirect(w, r, "/feed", http.StatusFound)
		case "/leak":
			t.Error("a cross-host redirect must not be followed")
		}
	}))
	defer target.Close()
	transport := target.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	src, e := newSubscription("TLS", target.URL+"/feed?token=PRIVATE_QUERY_TOKEN")
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := fetchSubscriptionWith(context.Background(), src.URL, transport)
	if e != nil || len(profiles) != 1 || profiles[0].Host != "old.example.test" {
		t.Fatalf("first HTTPS import: %v", e)
	}
	s, _, e := applySubscription(State{}, src, profiles, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	profiles, e = fetchSubscriptionWith(context.Background(), src.URL, transport)
	if e != nil || len(profiles) != 1 || profiles[0].Host != "new.example.test" {
		t.Fatalf("HTTPS refresh: %v", e)
	}
	s, _, e = applySubscription(s, src, profiles, time.Now())
	if e != nil || s.Profiles[0].Host != "new.example.test" {
		t.Fatal("did not apply refresh")
	}
	port := strings.Split(target.URL, ":")[2]
	for _, path := range []string{"/error?token=PRIVATE_QUERY_TOKEN", "/malformed", "/too-long", "/hop?port=" + port} {
		profiles, e := fetchSubscriptionWith(context.Background(), target.URL+path, transport)
		if e == nil || len(profiles) != 0 || strings.Contains(e.Error(), "PRIVATE") {
			t.Fatalf("invalid result for failure: %v", e)
		}
	}
	if _, e = fetchSubscriptionWith(context.Background(), target.URL+"/local-hop", transport); e != nil {
		t.Fatalf("same-origin redirect: %v", e)
	}
	endpoint, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	// This broken proxy deliberately accepts then closes. The direct HTTPS server is reachable.
	go func() {
		c, e := endpoint.Accept()
		if e == nil {
			c.Close()
		}
	}()
	defer endpoint.Close()
	before := requestCount.Load()
	proxyTransport := subscriptionTransport(endpoint.Addr().(*net.TCPAddr).Port)
	proxyTransport.TLSClientConfig = transport.TLSClientConfig.Clone()
	defer proxyTransport.CloseIdleConnections()
	_, e = fetchSubscriptionWith(context.Background(), src.URL, proxyTransport)
	if e == nil || requestCount.Load() != before || strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("proxy failure silently fell back to direct")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = fetchSubscriptionWith(ctx, src.URL, transport); e == nil {
		t.Fatal("canceled request succeeded")
	}
	for _, bad := range []string{"http://example.test", "https://user:pass@example.test", "https://example.test#secret", "https://example.test:0"} {
		if _, e = newSubscription("TLS", bad); e == nil || strings.Contains(e.Error(), "pass") {
			t.Fatal("invalid URL accepted or leaked")
		}
	}
}

func TestSubscriptionMixedProtocols(t *testing.T) {
	links := []string{
		vless + "type=tcp#Common",
		"SOCKS5://demo:demo@127.0.0.1:1080#Common",
		"trojan://demo@example.test:443?security=tls#Trojan",
		"http://example.test:3128#HTTP",
		"https://example.test:443#HTTPS",
		"socks4://example.test:1080#Unsupported",
		"ss://unsupported",
		"socks5h://demo:demo@127.0.0.1:1080#Duplicate",
	}
	input := strings.Join(links, "\r\n")
	for _, raw := range []string{input, base64.StdEncoding.EncodeToString([]byte(input)), base64.RawURLEncoding.EncodeToString([]byte(input))} {
		got, err := parseSubscriptionFeed([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.profiles) != 5 || got.unsupported != 2 {
			t.Fatalf("got %d usable and %d skipped", len(got.profiles), got.unsupported)
		}
		for i, protocol := range []string{"vless", "socks", "trojan", "http", "http"} {
			if got.profiles[i].Outbound["protocol"] != protocol {
				t.Fatalf("unexpected outbound at index %d", i)
			}
		}
		if got.profiles[3].Kind != "HTTP" || got.profiles[4].Kind != "HTTPS" {
			t.Fatal("HTTP and HTTPS were conflated")
		}
	}
	got, err := parseSubscriptionFeed([]byte(input + "\nsocks5://sensitive-demo@host:99999"))
	if err == nil || len(got.profiles) != 0 || strings.Contains(err.Error(), "sensitive-demo") {
		t.Fatal("invalid supported link should reject the feed without exposing its contents")
	}
}

func TestSubscriptionNameDoesNotSwitchProtocol(t *testing.T) {
	src, err := newSubscription("Feed", "https://example.test/feed")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{vless + "type=tcp#Same", "socks5://example.test:1080#Same"},
		{"https://example.test:443#Same", "http://example.test:443#Same"},
		{vless + "type=tcp#Same", strings.Replace(vless, "example.org", "different.example.org", 1) + "type=tcp#Same"},
	} {
		before, err := parseSubscription([]byte(tc[0]))
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := applySubscription(State{}, src, before, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		oldID := s.Profiles[0].ID
		s.SelectedProfileID = oldID
		after, err := parseSubscription([]byte(tc[1]))
		if err != nil {
			t.Fatal(err)
		}
		got, retained, err := applySubscription(s, src, after, time.Now())
		if err != nil || len(got.Profiles) != 2 || retained != 1 || got.Profiles[0].ID == oldID ||
			got.Profiles[1].ID != oldID || !got.Profiles[1].SubscriptionStale || globalServer(got) != oldID {
			t.Fatal("same name from another protocol changed the selected profile")
		}
	}
}

func TestSubscriptionMixedHTTPSFeed(t *testing.T) {
	body := strings.Join([]string{
		vless + "type=tcp#VLESS",
		"socks5://127.0.0.1:1080#SOCKS5",
		"trojan://demo@example.test:443?security=tls#Trojan",
		"socks4://example.test:1080#Unsupported",
	}, "\n")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(body)))
	}))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	got, err := fetchSubscriptionFeedWith(context.Background(), server.URL+"/feed", transport)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.profiles) != 3 || got.unsupported != 1 || got.profiles[1].Kind != "SOCKS5" || !strings.HasPrefix(got.profiles[2].Kind, "TROJAN") {
		t.Fatal("mixed HTTPS feed lost supported profiles or skip count")
	}
}

func TestSubscriptionRefreshChangedPort(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Error("manual refresh did not request fresh subscription data")
		}
		port := 20001
		if requests.Add(1) > 1 {
			port = 20009
		}
		fmt.Fprintf(w, "vless://11111111-2222-4333-8444-555555555555@example.test:%d?type=tcp#DE", port)
	}))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	src, err := newSubscription("DE", server.URL+"/feed")
	if err != nil {
		t.Fatal(err)
	}
	first, err := fetchSubscriptionFeedWith(context.Background(), src.URL, transport)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := applySubscription(State{}, src, first.profiles, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id := s.Profiles[0].ID
	s.SelectedProfileID = id
	s.Rules = []Rule{{Path: "test.exe", ProfileID: id}}
	later, err := fetchSubscriptionFeedWith(context.Background(), src.URL, transport)
	if err != nil {
		t.Fatal(err)
	}
	next, retained, err := applySubscription(s, src, later.profiles, time.Now())
	if err != nil || retained != 0 || len(next.Profiles) != 1 || next.Profiles[0].Port != 20009 ||
		s.Profiles[0].Port != 20001 || next.Profiles[0].ID != id || globalServer(next) != id ||
		next.Rules[0].ProfileID != id || subscriptionForProfile(next, id) != src.ID {
		t.Fatal("refresh did not update only the saved port while retaining selection and rules")
	}
	if oldPort, newPort, ok := selectedSubscriptionPortChange(s, next, src.ID); !ok || oldPort != 20001 || newPort != 20009 {
		t.Fatal("port change was not identified for the confirmation text")
	}
	if subscriptionForProfile(next, "missing") != "" {
		t.Fatal("nonexistent profile must not select a subscription")
	}
}

func TestSubscriptionMixedBackupRoundTrip(t *testing.T) {
	src, err := newSubscription("DE", "https://example.test/feed")
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := parseSubscription([]byte(vless + "type=tcp#DE\nsocks5://127.0.0.1:1080#SOCKS\ntrojan://demo@example.test:443?security=tls#Trojan\nhttps://example.test:443#HTTPS"))
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := applySubscription(State{}, src, profiles, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encodeBackup(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openBackup(raw)
	if err != nil || len(got.Profiles) != len(profiles) {
		t.Fatalf("mixed backup failed round-trip: %v", err)
	}
	for i, p := range got.Profiles {
		if p.SubscriptionID != src.ID || subscriptionFingerprint(p) != subscriptionFingerprint(profiles[i]) {
			t.Fatal("mixed backup dropped subscription binding or changed profile")
		}
	}
	got.Profiles[1].SubscriptionID = "missing"
	if validateBackup(got) == nil {
		t.Fatal("backup accepted a non-existing subscription")
	}
}

func TestSubscriptionPartialFeedKeepsPriorEntries(t *testing.T) {
	src, err := newSubscription("DE", "https://example.test/feed")
	if err != nil {
		t.Fatal(err)
	}
	first, err := parseSubscriptionFeed([]byte(vless + "type=tcp#DE\nsocks5://127.0.0.1:1080#Other"))
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := applySubscriptionFeed(State{}, src, first, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otherID := s.Profiles[1].ID
	s.SelectedProfileID = s.Profiles[0].ID
	partial, err := parseSubscriptionFeed([]byte(vless + "type=tcp#DE\nsocks4://example.test:1080#Ignored"))
	if err != nil {
		t.Fatal(err)
	}
	got, retained, err := applySubscriptionFeed(s, src, partial, time.Now())
	if err != nil || len(got.Profiles) != 2 || retained != 1 || got.Profiles[1].ID != otherID || !got.Profiles[1].SubscriptionStale {
		t.Fatal("partial feed removed a previously saved entry")
	}
	complete, err := parseSubscriptionFeed([]byte(vless + "type=tcp#DE"))
	if err != nil {
		t.Fatal(err)
	}
	got, retained, err = applySubscriptionFeed(got, src, complete, time.Now())
	if err != nil || len(got.Profiles) != 1 || retained != 0 {
		t.Fatal("a full later response should remove the unpinned stale entry")
	}
}

func TestSubscriptionUnnamedIPv6PortChange(t *testing.T) {
	src, err := newSubscription("DE", "https://example.test/feed")
	if err != nil {
		t.Fatal(err)
	}
	first, err := parseSubscriptionFeed([]byte("socks5://[2001:db8::1]:20001"))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := parseSubscriptionFeed([]byte("socks5://[2001:db8::1]:20009"))
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := applySubscriptionFeed(State{}, src, first, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id := before.Profiles[0].ID
	before.SelectedProfileID = id
	after, retained, err := applySubscriptionFeed(before, src, updated, time.Now())
	if err != nil || len(after.Profiles) != 1 || retained != 0 || globalServer(after) != id ||
		after.Profiles[0].Name != "[2001:db8::1]:20009" || after.Profiles[0].Port != 20009 {
		t.Fatal("address-derived name should not prevent a port-only refresh")
	}
}

func TestSubscriptionEditNameOrHTTPSURL(t *testing.T) {
	source, err := newSubscription("Saved", "https://example.test/old?token=OLD_TEST_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	source.UpdatedAt = time.Now()
	other, err := newSubscription("Another", "https://example.test/other?token=OTHER_TEST_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	s := State{Subscriptions: []Subscription{source, other}}
	renamed, err := editSubscriptionSource(s, source, " New name ", "")
	if err != nil {
		t.Fatal(err)
	}
	next, err := saveSubscriptionName(s, source, renamed)
	if err != nil || len(next.Subscriptions) != 2 || next.Subscriptions[0].ID != source.ID ||
		next.Subscriptions[0].URL != source.URL || !next.Subscriptions[0].UpdatedAt.Equal(source.UpdatedAt) ||
		next.Subscriptions[0].Name != "New name" || s.Subscriptions[0] != source {
		t.Fatal("rename altered the source identity, timestamp, or stored URL", err)
	}
	for _, invalid := range []string{"http://example.test/feed", "https://u:PRIVATE@example.test/feed", other.URL} {
		if _, err := editSubscriptionSource(s, source, "Name", invalid); err == nil || strings.Contains(err.Error(), "TEST_TOKEN") || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("accepted invalid or duplicate edit, or exposed a credential")
		}
	}
	replaced, err := editSubscriptionSource(s, source, "Edited", "https://example.test/new?token=NEW_TEST_TOKEN")
	if err != nil || replaced.ID != source.ID || replaced.URL == source.URL || !replaced.UpdatedAt.Equal(source.UpdatedAt) {
		t.Fatal("a validated URL replacement lost the source identity", err)
	}
	if _, err := saveSubscriptionName(s, source, replaced); err == nil {
		t.Fatal("URL changes must require a checked feed, not the name-only commit path")
	}
	if _, err := editSubscriptionSource(next, source, "Conflict", ""); err == nil {
		t.Fatal("stale edit overwrote a newer source")
	}
}

func TestSubscriptionPreviewMasksCopiedSecrets(t *testing.T) {
	source, err := newSubscription("Demo", "https://example.test/feed?token=HIDDEN_SOURCE_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	other, err := newSubscription("Another", "https://other.invalid/feed?token=PREVIOUS_SOURCE_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	feed, err := parseSubscriptionFeed([]byte(
		"socks5://example.test:1001#Office\n" +
			"socks5://demo:PROFILE_CREDENTIAL@example.test:1002#PROFILE_CREDENTIAL\n" +
			"socks5://example.test:1003#HIDDEN_SOURCE_TOKEN\n" +
			"socks5://example.test:1004#PREVIOUS_SOURCE_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	rows := subscriptionPreviewRows(State{Subscriptions: []Subscription{other}}, source, feed)
	if len(rows) != 4 || !strings.Contains(rows[0], "Office") || !strings.Contains(rows[0], "SOCKS5") ||
		!strings.Contains(rows[0], "example.test:1001") {
		t.Fatal("preview dropped ordinary display data")
	}
	for _, row := range rows[1:] {
		if !strings.Contains(row, inventoryHidden) || strings.Contains(row, "TOKEN") || strings.Contains(row, "CREDENTIAL") {
			t.Fatal("preview exposed a copied credential")
		}
	}
}

func TestSubscriptionChangesCountOnlyRealDifferences(t *testing.T) {
	source, err := newSubscription("Demo", "https://example.test/feed")
	if err != nil {
		t.Fatal(err)
	}
	old, err := parseSubscriptionFeed([]byte(
		"socks5://example.test:1001#Stable\n" +
			"socks5://example.test:1002#Move\n" +
			"socks5://example.test:1003#Disappeared"))
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := applySubscriptionFeed(State{}, source, old, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before.SelectedProfileID = before.Profiles[2].ID
	fresh, err := parseSubscriptionFeed([]byte(
		"socks5://example.test:1001#Stable\n" +
			"socks5://example.test:2002#Move\n" +
			"socks5://example.test:3003#New\n" +
			"socks5://example.test:3003#Duplicate\n" +
			"socks4://example.test:3004"))
	if err != nil {
		t.Fatal(err)
	}
	next, retained, err := applySubscriptionFeed(before, source, fresh, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := compareSubscription(before, next, source.ID, fresh, retained)
	want := subscriptionChanges{added: 1, updated: 1, disappeared: 1, unchanged: 1, unsupported: 1, duplicates: 1, retained: 1}
	if got != want || globalServer(next) != globalServer(before) {
		t.Fatalf("incorrect refresh counts or selected server: got %+v, want %+v", got, want)
	}
	again, moreRetained, err := applySubscriptionFeed(next, source, fresh, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := compareSubscription(next, again, source.ID, fresh, moreRetained); got.disappeared != 0 || got.updated != 0 || got.added != 0 || got.unchanged != 3 {
		t.Fatalf("the same stale record must not be reported as disappeared twice: %+v", got)
	}
}
