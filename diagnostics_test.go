package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticReportContainsOnlyAllowlistedFields(t *testing.T) {
	now := time.Date(2026, 12, 17, 17, 0, 0, 0, time.FixedZone("local", 5*3600))
	incident := [8]byte{1, 2, 3}
	valid := diagEvent{now, now, diagXrayOutbound, diagTLS, diagTCP, incident, 2}
	invalid := valid
	invalid.Kind = 255
	b, err := buildDiagZIP(diagReportInfo{now, "dev", "10.0.123", "amd64", "26.11.9", "2.10.1"}, []diagEvent{valid, invalid})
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
