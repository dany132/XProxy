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

func TestDiagnosticPhaseAndUpdateAreIndependentCoalescingDimensions(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 20, 0, 0, time.UTC)
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	scope := diagScope{version: "0.7.27", session: [8]byte{12}, incident: [8]byte{34}}
	for _, phase := range []diagPhase{diagPhaseConnect, diagPhaseRead, diagPhaseConnect, diagPhaseUnknown} {
		d.recordScopedPhase(diagXrayOutbound, diagUnexpectedEOF, diagTCP, diagRouteSiteProxy, phase, scope, now)
	}
	for _, result := range []diagUpdateResult{diagUpdateVerified, diagUpdateVerified, diagUpdateDriverBlocked} {
		d.recordComponentUpdate(diagUpdateManagedFilter, diagUpdateCompatibility, result, scope, now)
	}
	d.recordComponentUpdate(diagUpdateExternalFilter, diagUpdateCompatibility, diagUpdateVerified, scope, now)
	d.recordComponentUpdate(diagUpdateManagedFilter, diagUpdatePreflight, diagUpdateVerified, scope, now)
	d.recordComponentUpdate(diagUpdateManagedFilter, diagUpdatePreflight, diagUpdateResult(255), scope, now)
	d.recordScopedPhase(diagXrayExit, diagUnknown, diagNoTransport, diagRouteUnknown, diagPhaseTLS, scope, now)
	d.flush()
	restart := diagLog{read: func() ([]byte, error) { return saved, nil }}
	rows, incomplete := restart.snapshot(now, time.Hour, "")
	if incomplete || len(rows) != 7 || rows[0].Count != 2 || rows[1].Phase != diagPhaseRead || rows[2].Phase != diagPhaseUnknown ||
		rows[3].Count != 2 || rows[4].UpdateResult != diagUpdateDriverBlocked || rows[5].UpdateComponent != diagUpdateExternalFilter ||
		rows[6].UpdateStage != diagUpdatePreflight {
		t.Fatalf("unexpected coalescing or checked readback: %+v", rows)
	}
	first, ok := reportDiag(rows[0])
	if !ok || first.Phase != "connecting" || first.Reason != "unexpected_eof" || first.Code != "outbound_failed:unexpected_eof" {
		t.Fatalf("phase/reason conflated: %+v", first)
	}
	update, ok := reportDiag(rows[4])
	if !ok || update.UpdateComponent != "proxifyre_managed" || update.UpdateStage != "compatibility" || update.UpdateResult != "driver_blocked" ||
		update.Source != "component_update" || update.Severity != "warning" || update.Phase != "" || update.Route != "" {
		t.Fatalf("wrong update report: %+v", update)
	}
	legacy, ok := reportDiag(rows[2])
	if !ok || legacy.Phase != "unknown" {
		t.Fatalf("unproven phase not explicit: %+v", legacy)
	}

	for _, bad := range []diagEvent{
		{Kind: diagXrayOutbound, Code: diagCode(255)},
		{Kind: diagXrayOutbound, Phase: diagPhase(255)},
		{Kind: diagXrayOutbound, UpdateResult: diagUpdateVerified},
		{Kind: diagXrayOutbound, Route: diagRoute(255)},
		{Kind: diagManualHTTPSFailed, Phase: diagPhaseTransfer},
		{Kind: diagComponentUpdateLifecycle, UpdateComponent: diagUpdateComponent(255), UpdateStage: diagUpdateCheck, UpdateResult: diagUpdateStarted},
		{Kind: diagComponentUpdateLifecycle, UpdateComponent: diagUpdateCore, UpdateStage: diagUpdateStage(255), UpdateResult: diagUpdateStarted},
		{Kind: diagComponentUpdateLifecycle, UpdateComponent: diagUpdateCore, UpdateStage: diagUpdateCheck, UpdateResult: 0},
		{Kind: diagComponentUpdateLifecycle, Code: diagRefused, UpdateComponent: diagUpdateCore, UpdateStage: diagUpdateCheck, UpdateResult: diagUpdateStarted},
	} {
		bad.First, bad.Last, bad.Count = now, now, 1
		if validDiagEvent(bad) {
			t.Fatalf("allowed non-schema event: %+v", bad)
		}
	}
}

func TestDiagnosticLegacySurvivesMalformedNeighbourRows(t *testing.T) {
	legacy := `{"first":"2026-12-18T12:00:00Z","last":"2026-12-18T12:01:00Z","kind":1,"code":5,"transport":0,"incident":[4,3,2,1,0,0,0,0],"count":3}`
	legacyExtra := strings.TrimSuffix(legacy, "}") + `,"extra_untrusted":"vless://private-source-credential@example.invalid"}`
	malformed := []string{
		strings.Replace(legacy, `"code":5`, `"code":3000`, 1),
		strings.Replace(legacy, `"code":5`, `"code":"credential-containing-field"`, 1),
		strings.Replace(legacy, `"code":5`, `"code":250`, 1),
		strings.Replace(legacy, `"code":5`, `"code":5,"phase":244`, 1),
		`null`,
	}
	rows := append([]string{legacy}, malformed...)
	rows = append(rows, legacyExtra)
	d := diagLog{read: func() ([]byte, error) { return []byte("[" + strings.Join(rows, ",") + "]"), nil }}
	now := time.Date(2026, 12, 18, 12, 5, 0, 0, time.UTC)
	events, coverage := d.snapshotWithCoverage(now, time.Hour, "")
	if len(events) != 2 || coverage.omittedStored != len(malformed) || coverage.readIncomplete {
		t.Fatalf("old rows lost: events=%+v coverage=%+v", events, coverage)
	}
	report, ok := reportDiag(events[1])
	if !ok || report.Count != 3 || report.Route != "unknown" || report.Phase != "unknown" || report.Version != "unknown" || report.Session != "unknown" {
		t.Fatalf("changed legacy metadata: %+v", report)
	}
	buf, err := json.Marshal(events)
	if err != nil || bytes.Contains(buf, []byte("private-source")) {
		t.Fatal("unreviewed legacy fields retained")
	}
}

type diagnosticSchemaPatchReport struct {
	Schema   int                `json:"schema"`
	Info     diagReportInfo     `json:"info"`
	Events   []diagReportEvent  `json:"events"`
	Tally    diagReportTally    `json:"tally"`
	Outbound diagReportOutbound `json:"outbound"`
	Coverage diagReportCoverage `json:"coverage"`
}

func diagnosticSchemaPatchMember(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDiagnosticReportBoundsMetadataPhaseAndVersionRouteSummary(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 20, 0, 0, time.UTC)
	e := diagEvent{First: now.Add(-time.Hour - time.Second), Last: now.Add(-time.Second), Kind: diagXrayOutbound, Code: diagTimeout,
		Version: "0.7.27", Route: diagRouteSiteDirect, Phase: diagPhaseRead, Count: 7}
	p := e
	p.First, p.Version, p.Route, p.Code, p.Phase, p.Count = now.Add(-time.Minute), "0.7.26", diagRouteSiteProxy, diagUnexpectedEOF, diagPhaseUnknown, 2
	l := p
	l.First, l.Version, l.Route, l.Code, l.Count = now.Add(-time.Minute), "", diagRouteUnknown, diagCancelled, 1
	m := l
	m.Kind, m.Code, m.Count = diagManualHTTPSFailed, diagTimeout, 11
	bad := e
	bad.Code, bad.Version = diagCode(255), "vless://malformed-event-secret@private.example/hidden"
	future := e
	future.Last = now.Add(time.Hour)
	unsafe := "https://login:metadata-secret@private.example/C:/Users/Private"
	info := diagReportInfo{Generated: now, XProxy: unsafe, Windows: unsafe, Architecture: unsafe, BundledXray: unsafe,
		BundledProxiFyre: unsafe, InstalledProxiFyre: unsafe, ComponentFilter: unsafe, SnapshotAt: &now, PeriodHours: 1,
		history: diagHistoryCoverage{omittedStored: 5}}
	data, err := buildDiagZIP(info, []diagEvent{e, p, l, m, bad, future})
	if err != nil {
		t.Fatal(err)
	}
	events := diagnosticSchemaPatchMember(t, data, "events.json")
	summary := diagnosticSchemaPatchMember(t, data, "summary.txt")
	for _, word := range []string{"metadata-secret", "malformed-event-secret", "private.example", "/hidden", "C:/Users/Private", "https://", "vless://"} {
		if bytes.Contains(events, []byte(word)) || bytes.Contains(summary, []byte(word)) {
			t.Fatalf("untrusted data escaped: %s", word)
		}
	}
	var out diagnosticSchemaPatchReport
	if err := json.Unmarshal(events, &out); err != nil {
		t.Fatal(err)
	}
	if out.Schema != 1 || out.Info.XProxy != "не определена" || out.Info.ComponentFilter != "" ||
		out.Tally.Groups != 4 || out.Tally.Occurrences != 21 || out.Outbound.Tally != (diagReportCount{3, 10}) ||
		out.Outbound.Cancellations != (diagReportCount{1, 1}) || out.Events[2].Severity != "info" {
		t.Fatalf("wrong report or misleading aggregate: %+v", out)
	}
	if !out.Coverage.HistoryMayBeIncomplete || out.Coverage.OmittedStoredRows != 5 || out.Coverage.OmittedReportRows != 2 || out.Coverage.BoundaryGroups != 1 {
		t.Fatalf("wrong coverage: %+v", out.Coverage)
	}
	if out.Outbound.ByRoute[diagRouteSiteDirect].Occurrences != 7 || out.Outbound.ByRoute[diagRouteSiteProxy].Occurrences != 2 ||
		out.Outbound.ByRoute[diagRouteUnknown].Occurrences != 1 || len(out.Outbound.ByVersionRoute) != 3 ||
		out.Outbound.ByVersionRoute[0].Version != "0.7.27" || out.Outbound.ByVersionRoute[0].Reasons[0].Name != "timeout" ||
		out.Outbound.ByVersionRoute[0].Phases[0].Name != "reading" || out.Outbound.ByVersionRoute[2].Version != "unknown" {
		t.Fatalf("missing breakdown: %+v", out.Outbound)
	}
	for _, want := range []string{"не доля отказов", "Отмены (не ошибки): 1", "Групп, начавшихся до выбранного периода: 1", "По версии XProxy и маршруту:"} {
		if !bytes.Contains(summary, []byte(want)) {
			t.Fatalf("summary missing %q", want)
		}
	}
}

func TestDiagnosticExtendedRowsFitReaderAndBoundReport(t *testing.T) {
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	now := time.Date(2026, 12, 21, 18, 20, 0, 987654321, time.FixedZone("local", 5*3600))
	scope := diagScope{version: "999999.999999.999999-preview.999999", session: [8]byte{255, 255, 255, 255, 255, 255, 255, 255}}
	for i := range diagMaxEvents + 1 {
		scope.incident = [8]byte{byte(i), byte(i >> 8), 255, 255, 255, 255, 255, 255}
		at := now.Add(time.Duration(i) * time.Millisecond)
		if i%2 == 0 {
			d.recordComponentUpdate(diagUpdateUnclassifiedFilter, diagUpdateVerifyPrevious, diagUpdatePackageUnproven, scope, at)
		} else {
			d.recordScopedPhase(diagXrayOutbound, diagUnexpectedEOF, diagUDP, diagRouteSiteDirect, diagPhaseTransfer, scope, at)
		}
	}
	d.flush()
	if len(saved) == 0 || len(saved) > diagDiskLimit {
		t.Fatalf("reader cannot recover writer bytes: %d", len(saved))
	}
	restart := diagLog{read: func() ([]byte, error) { return saved, nil }}
	rows, coverage := restart.snapshotWithCoverage(now.Add(time.Minute), time.Hour, "")
	if len(rows) != diagMaxEvents || !coverage.retentionBound || coverage.readIncomplete || coverage.omittedStored != 0 {
		t.Fatalf("wrong retention/readback: rows=%d, coverage=%+v", len(rows), coverage)
	}
	data, err := buildDiagZIP(diagReportInfo{Generated: now, history: coverage}, rows)
	if err != nil {
		t.Fatal(err)
	}
	var report diagnosticSchemaPatchReport
	if err := json.Unmarshal(diagnosticSchemaPatchMember(t, data, "events.json"), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Events) != diagMaxEvents || !report.Coverage.HistoryMayBeIncomplete ||
		report.Outbound.Tally.Groups != diagMaxEvents/2 || len(report.Outbound.ByVersionRoute) != 1 {
		t.Fatalf("wrong aggregate: data=%d, tally=%+v, outbound=%+v", len(data), report.Tally, report.Outbound.Tally)
	}
}

func TestDiagnosticFailedReadRemainsVisibleAfterSuccessfulSave(t *testing.T) {
	now := time.Now()
	saves := 0
	d := diagLog{read: func() ([]byte, error) { return []byte("not an event array"), nil },
		save: func([]byte) error { saves++; return nil }, scheduled: true}
	d.record(diagXrayOutbound, diagTimeout, diagTCP, [8]byte{1}, now)
	d.flush()
	rows, coverage := d.snapshotWithCoverage(now, time.Hour, "")
	if len(rows) != 1 || saves != 1 || !coverage.readIncomplete {
		t.Fatalf("lost history warning after successful save: rows=%d, saves=%d, coverage=%+v", len(rows), saves, coverage)
	}
}

func TestDiagnosticComponentUpdateUsesTheSameComponentForFilterAndReport(t *testing.T) {
	now := time.Date(2026, 12, 21, 17, 0, 0, 0, time.UTC)
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, scheduled: true}
	scope := diagScope{version: "0.7.27", incident: [8]byte{12}}
	for _, component := range []diagUpdateComponent{diagUpdateCore, diagUpdateManagedFilter,
		diagUpdateExternalFilter, diagUpdateUnclassifiedFilter, diagUpdateTransaction} {
		d.recordComponentUpdate(component, diagUpdateCheck, diagUpdateOffered, scope, now)
	}
	d.recordScoped(diagFilterError, diagUnknown, diagNoTransport, diagRouteUnknown, scope, now)
	d.recordScoped(diagXrayOutbound, diagTimeout, diagTCP, diagRouteUnknown, scope, now)
	d.recordScoped(diagSessionStarted, diagUnknown, diagNoTransport, diagRouteUnknown, scope, now)

	for _, test := range []struct {
		component string
		want      []string
	}{
		{"Xray", []string{"xray_geo", ""}},
		{"ProxiFyre", []string{"proxifyre_managed", "proxifyre_external", "proxifyre_unclassified", ""}},
		{"XProxy", []string{"transaction", ""}},
		{"Windows Packet Filter", nil},
	} {
		t.Run(test.component, func(t *testing.T) {
			rows, failed := d.snapshot(now, time.Hour, test.component)
			if failed || len(rows) != len(test.want) {
				t.Fatalf("component filtered wrong rows: %d want %d", len(rows), len(test.want))
			}
			b, err := buildDiagZIP(diagReportInfo{Generated: now, SnapshotAt: &now, PeriodHours: 1, ComponentFilter: test.component}, rows)
			if err != nil {
				t.Fatal(err)
			}
			var out diagnosticSchemaPatchReport
			if err := json.Unmarshal(diagnosticSchemaPatchMember(t, b, "events.json"), &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Events) != len(test.want) || out.Info.ComponentFilter != test.component {
				t.Fatalf("export diverged from snapshot for %s", test.component)
			}
			for i, want := range test.want {
				row := out.Events[i]
				if row.Component != test.component || row.UpdateComponent != want || (want != "" && row.Source != "component_update") {
					t.Fatalf("wrong component/source mapping: %+v", row)
				}
			}
		})
	}
}
