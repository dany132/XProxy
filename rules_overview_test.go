package main

import (
	"strings"
	"testing"
)

func TestSiteOverviewShowsOnlyRulesAndConfiguredState(t *testing.T) {
	if got := siteOverviewText(SiteRules{}); !strings.Contains(got, "не добавлены") {
		t.Fatalf("no empty state: %q", got)
	}
	s := SiteRules{Categories: []string{"youtube", "google"}, Domains: []string{"example.org", "example.net", "example.com"}, Password: "example-secret", Port: 18088}
	got := siteOverviewText(s)
	if !strings.Contains(got, "Выключены") || !strings.Contains(got, siteCategoryTitle("youtube")) ||
		!strings.Contains(got, "example.org") || !strings.Contains(got, "ещё 1") ||
		strings.Contains(got, s.Password) || strings.Contains(got, "18088") {
		t.Fatalf("unexpected summary: %q", got)
	}
	s.Enabled = true
	s.AutoBrowser = true
	if got = siteOverviewText(s); !strings.Contains(got, "Авто при подключении") {
		t.Fatalf("bad configured state: %q", got)
	}
}

func TestSiteOverviewShowsIPOnlyRules(t *testing.T) {
	got := siteOverviewText(SiteRules{Enabled: true, AutoBrowser: true, IPGroups: []string{"private", "us"}})
	if !strings.Contains(got, "Авто") || !strings.Contains(got, "GeoIP: 2") {
		t.Fatalf("IP-only rules hidden: %q", got)
	}
}
