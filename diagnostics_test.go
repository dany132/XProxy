package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticReportContainsOnlyAllowlistedFields(t *testing.T) {
	now := time.Date(2026, 12, 17, 17, 0, 0, 0, time.FixedZone("local", 5*3600))
	incident := [8]byte{1, 2, 3}
	valid := diagEvent{First: now, Last: now, Kind: diagXrayOutbound, Code: diagTLS, Transport: diagTCP, Incident: incident, Count: 2}
	invalid := valid
	invalid.Kind = 255
	b, err := buildDiagZIP(diagReportInfo{Generated: now, XProxy: "dev", Windows: "10.0.123", Architecture: "amd64", BundledXray: "26.11.9", BundledProxiFyre: "2.10.1", InstalledProxiFyre: "2.11.0"}, []diagEvent{valid, invalid})
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 2 {
		t.Fatalf("report members: %v", err)
	}
	wantFiles := []string{"summary.txt", "events.json"}
	for i, file := range z.File {
		if file.Name != wantFiles[i] {
			t.Fatalf("unexpected file %s", file.Name)
		}
		f, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if !strings.Contains(s, "2.11.0") || !strings.Contains(s, "2.10.1") {
			t.Fatalf("installed and reference versions must be separate in %s", file.Name)
		}
		for _, want := range []string{"Xray", "outbound_failed:tls_certificate_failed", "2026-12-17T17:00:00+05:00"} {
			if !strings.Contains(s, want) {
				t.Fatalf("%s missing from %s", want, file.Name)
			}
		}
		for _, bad := range []string{"target", "secret", "password", "vless://", "C:\\Users", "invalid"} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s leaked into %s", bad, file.Name)
			}
		}
	}
}
func TestDiagnosticJournalCoalescesBoundsAndRestores(t *testing.T) {
	var saved []byte
	read := func() ([]byte, error) {
		if saved == nil {
			return nil, os.ErrNotExist
		}
		return saved, nil
	}
	save := func(b []byte) error { saved = b; return nil }
	d := diagLog{read: read, save: save, scheduled: true}
	now := time.Now()
	for i := range diagMaxEvents + 15 {
		d.record(diagFilterLog, diagDNS, diagUDP, [8]byte{byte(i), byte(i >> 8)}, now.Add(time.Duration(i)*time.Second))
	}
	id := [8]byte{17, 17}
	d.record(diagXrayOutbound, diagTLS, diagTCP, id, now.Add(time.Hour))
	d.record(diagXrayOutbound, diagTLS, diagTCP, id, now.Add(time.Hour+time.Second))
	d.flush()
	if len(saved) == 0 || len(saved) > diagDiskLimit {
		t.Fatalf("invalid persisted size: %d", len(saved))
	}
	restarted := diagLog{read: read, save: save, scheduled: true}
	got, failed := restarted.snapshot(now.Add(time.Hour+time.Minute), diagMaxAge, "Xray")
	if failed || len(got) != 1 || got[0].Count != 2 || got[0].Incident != id || got[0].Last.Sub(got[0].First) != time.Second {
		t.Fatalf("wrong restored data: %+v", got)
	}
	all, _ := restarted.snapshot(now.Add(time.Hour+time.Minute), diagMaxAge, "")
	if len(all) != diagMaxEvents {
		t.Fatalf("retention bound broken: %d", len(all))
	}
	recent, _ := restarted.snapshot(now.Add(time.Hour+time.Minute), time.Second, "")
	if len(recent) != 0 {
		t.Fatalf("period filter failed: %+v", recent)
	}
}

func TestDiagnosticsReadsLegacyEventsAndKeepsSchema(t *testing.T) {
	// Exact shape of a local schema before the optional route field.
	legacy := []byte(`[{"first":"2026-12-18T12:00:00Z","last":"2026-12-18T12:01:00Z","kind":1,"code":5,"transport":0,"incident":[4,3,2,1,0,0,0,0],"count":3}]`)
	now := time.Date(2026, 12, 18, 12, 1, 1, 0, time.UTC)
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return legacy, nil }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	rows, bad := d.snapshot(now, time.Hour, "Xray")
	if bad || len(rows) != 1 || rows[0].Route != diagRouteUnknown || rows[0].Count != 3 {
		t.Fatalf("legacy data loss: %+v", rows)
	}
	id := rows[0].Incident
	d.recordRouted(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, id, now)
	d.recordRouted(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteProxy, id, now)
	d.recordRouted(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, id, now)
	d.flush()
	if len(saved) == 0 {
		t.Fatal("mixed data not persisted")
	}
	rows, _ = d.snapshot(now, time.Hour, "Xray")
	if len(rows) != 3 || rows[1].Count != 2 || rows[2].Count != 1 {
		t.Fatalf("mixed routes improperly coalesced: %+v", rows)
	}
	b, err := buildDiagZIP(diagReportInfo{Generated: now}, rows)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.Open("events.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A previous schema 1 consumer accepts additive JSON fields unchanged.
	var oldReader struct {
		Schema int
		Events []struct {
			Code, Protocol string
			Count          int
		}
	}
	if err := json.NewDecoder(f).Decode(&oldReader); err != nil || oldReader.Schema != 1 ||
		len(oldReader.Events) != 3 || oldReader.Events[0].Code != "outbound_failed:dns_failed" ||
		oldReader.Events[0].Protocol != "" || oldReader.Events[1].Protocol != "TCP" || oldReader.Events[1].Count != 2 {
		t.Fatalf("report schema incompatibility: %+v %v", oldReader, err)
	}
}

func TestDiagnosticSessionsStagesAndSnapshotTally(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.FixedZone("local", 5*3600))
	read := func() ([]byte, error) { return nil, os.ErrNotExist }
	d := diagLog{read: read, scheduled: true}
	session, next, incident := [8]byte{1}, [8]byte{2}, [8]byte{3}
	first := diagScope{session: session, incident: incident, version: "0.7.12"}
	otherSession := diagScope{session: next, incident: incident, version: "0.7.12"}
	otherVersion := diagScope{session: session, incident: incident, version: "0.7.13"}
	d.recordScoped(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, first, now)
	d.recordScoped(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, first, now.Add(time.Second))
	d.recordScoped(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, otherSession, now.Add(2*time.Second))
	d.recordScoped(diagXrayOutbound, diagDNS, diagTCP, diagRouteSiteDirect, otherVersion, now.Add(3*time.Second))
	d.recordScoped(diagXrayOutbound, diagTimeout, diagTCP, diagRouteSiteProxy, first, now.Add(4*time.Second))
	d.recordScoped(diagXrayOutbound, diagReset, diagNoTransport, diagRouteUnknown, first, now.Add(5*time.Second))
	d.recordScoped(diagXrayExit, diagUnknown, diagNoTransport, diagRouteUnknown, first, now.Add(6*time.Second))
	d.recordScoped(diagRouteCancelled, diagCancelled, diagNoTransport, diagRouteUnknown, first, now.Add(7*time.Second))
	d.recordScoped(diagManualHTTPSOK, diagUnknown, diagTCP, diagRouteUnknown, first, now.Add(8*time.Second))
	d.record(diagXrayOutbound, diagDNS, diagNoTransport, incident, now.Add(9*time.Second))
	snapshot, generated := now.Add(10*time.Second), now.Add(time.Minute)
	rows, _ := d.snapshot(snapshot, time.Hour, "")
	if len(rows) != 9 || rows[0].Count != 2 || rows[1].Session == rows[0].Session || rows[2].Version == rows[0].Version {
		t.Fatalf("diagnostic groups did not separate sessions and versions: %+v", rows)
	}
	b, err := buildDiagZIP(diagReportInfo{Generated: generated, XProxy: "0.7.13", SnapshotAt: &snapshot, PeriodHours: 1}, rows)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.Open("events.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var report struct {
		Schema int               `json:"schema"`
		Info   diagReportInfo    `json:"info"`
		Events []diagReportEvent `json:"events"`
		Tally  diagReportTally   `json:"tally"`
	}
	if err := json.NewDecoder(f).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != 1 || report.Info.SnapshotAt == nil || !report.Info.SnapshotAt.Equal(snapshot) ||
		!report.Info.Generated.Equal(generated) || report.Info.PeriodHours != 1 ||
		report.Tally.Groups != 9 || report.Tally.Occurrences != 10 ||
		report.Tally.LastEvent == nil || !report.Tally.LastEvent.Equal(now.Add(9*time.Second)) {
		t.Fatalf("incorrect diagnostic snapshot metadata: %+v", report)
	}
	e := report.Events
	if e[0].Stage != "dns_resolution" || e[0].Source != "site_traffic" || e[0].Route != "site_direct" ||
		e[3].Stage != "outbound" || e[3].Code != "outbound_failed:timeout" || e[3].Route != "site_via_proxy" ||
		e[4].Route != "unknown" || e[4].Source != "unknown" || e[4].Code != "outbound_failed:connection_reset" ||
		e[5].Code != "process_exit" || e[6].Code != "route_apply_cancelled:cancelled" ||
		e[7].Stage != "manual_https" || e[7].Source != "manual_check" || e[7].Route != "" ||
		e[8].Version != "unknown" || e[8].Session != "unknown" || e[8].Route != "unknown" || e[8].Stage != "outbound" {
		t.Fatalf("incorrect classification or legacy attribution: %+v", e)
	}
	bad := rows[0]
	bad.Session, bad.Version = "private-path", "vless://test-secret@example.invalid"
	if _, ok := reportDiag(bad); ok {
		t.Fatal("invalid free-form diagnostic identity was accepted")
	}
}
