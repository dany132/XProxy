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
	changed, e := parseSubscription([]byte(strings.Replace(vless, "example.org", "updated.example.org", 1) + "type=tcp#Same"))
	if e != nil {
		t.Fatal(e)
	}
	next, retained, e := applySubscription(s, src, changed, now.Add(time.Hour))
	if e != nil || retained != 0 {
		t.Fatal("could not update")
	}
	if len(s.Profiles) != 3 || len(next.Profiles) != 2 || next.Profiles[0].ID != manual.ID || next.Profiles[1].Host != "updated.example.org" || next.Profiles[1].ID != chosen || next.Rules[0].ProfileID != chosen {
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
