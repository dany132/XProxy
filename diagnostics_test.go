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
	valid := diagEvent{now, now, diagXrayOutbound, diagTLS, diagTCP, incident, diagRouteUnknown, 2}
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
