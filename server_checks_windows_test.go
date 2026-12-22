//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestServerProbeAllUsesTCPGETAndSpeed(t *testing.T) {
	got := selectedServerProbeSteps(idCheckAll)
	want := []int{idTCP, idTest, idSpeed}
	if len(got) != len(want) {
		t.Fatalf("all has %d checks", len(got))
	}
	for i, id := range want {
		if got[i].id != id || got[i].column != i {
			t.Fatalf("step %d: %+v", i, got[i])
		}
	}
	if got[1].label != "GET-пинг" || serverTableHeadings[2] != "GET" || serverCheckItems()[1].label != "GET-пинг" {
		t.Fatal("manual GET label mismatch")
	}
	if steps := selectedServerProbeSteps(207); len(steps) != 0 {
		t.Fatal("obsolete plain HTTP check is still available")
	}
	if _, _, e := probeServer(Profile{}, nil, 207); e == nil {
		t.Fatal("obsolete ID was accepted")
	}
}

func TestServerMetricCellsClipAndRepaint(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldState, oldMetrics, oldScale, oldFont, oldFonts := state, metrics, mainUIScale, actionFont, mainFonts
	defer func() {
		state, metrics, mainUIScale, actionFont, mainFonts = oldState, oldMetrics, oldScale, oldFont, oldFonts
	}()
	mainUIScale = 1000
	f := uiFont(15, 400)
	if f == 0 {
		t.Fatal("no font")
	}
	defer gdi.NewProc("DeleteObject").Call(f)
	actionFont, mainFonts[2] = f, f
	row := windowRect{left: 9, top: 6, right: 310, bottom: 54}
	all := windowRect{right: 340, bottom: 80}
	s := makeTestSurface(t, int(all.right), int(all.bottom))
	defer s.close()
	clean := makeTestSurface(t, int(all.right), int(all.bottom))
	defer clean.close()
	sentinel := uintptr(0xd13391)
	outlineFill(s.dc, all, sentinel)
	outlineFill(clean.dc, all, sentinel)
	state = State{Profiles: []Profile{{ID: "test", Name: "Long synthetic server", Host: "test.example", Kind: "VLESS", Port: 443}}}
	metrics = map[string]serverMetrics{"test": {"10000000 мс", "99999999 мс · 3/3", "999999999 Мбит/с"}}
	drawServerRow(&drawItem{dc: s.dc, rect: row})
	green := func(c uintptr) bool {
		r, g, b := int(c&255), int(c>>8&255), int(c>>16&255)
		return g > 100 && g > r+15 && g > b+15
	}
	pixel := func(s testSurface, x, y int32) uintptr {
		p, _, _ := gdi.NewProc("GetPixel").Call(s.dc, uintptr(x), uintptr(y))
		return p
	}
	for i := 0; i < serverMetricCount; i++ {
		cell := serverMetricCell(row, i)
		n := 0
		for y := cell.top; y < cell.bottom; y++ {
			for x := cell.left; x < cell.right; x++ {
				if green(pixel(s, x, y)) {
					n++
				}
			}
		}
		if n == 0 {
			t.Errorf("cell %d did not paint successful measurement green", i)
		}
		if i+1 < serverMetricCount {
			next := serverMetricCell(row, i+1)
			for y := cell.top; y < cell.bottom; y++ {
				for x := cell.right; x < next.left; x++ {
					if green(pixel(s, x, y)) {
						t.Errorf("metric %d bled into gutter at %d,%d", i, x, y)
						break
					}
				}
			}
		}
	}
	if pixel(s, row.left-1, row.top+3) != sentinel || pixel(s, row.right, row.top+3) != sentinel {
		t.Error("row painted beyond native bounds")
	}
	metrics["test"] = serverMetrics{"12 мс", "", ""}
	drawServerRow(&drawItem{dc: s.dc, rect: row})
	drawServerRow(&drawItem{dc: clean.dc, rect: row})
	for y := row.top; y < row.bottom; y++ {
		for x := row.left; x < row.right; x++ {
			if pixel(s, x, y) != pixel(clean, x, y) {
				t.Fatalf("stale pixel %d,%d after shorter row content", x, y)
			}
		}
	}
	if a, c := serverMetricText("Ошибка"); !strings.Contains(a, "Ошибка") || c != errorText {
		t.Fatalf("error text=%q color=%x", a, c)
	}
	if a, c := serverMetricText("В очереди"); !strings.Contains(a, "ожидание") || c != mutedText {
		t.Fatalf("waiting text=%q color=%x", a, c)
	}
}

func TestManualProbeDiagnosticUsesTypedCausesWithoutDestination(t *testing.T) {
	for _, tt := range []struct {
		check int
		err   error
		kind  diagKind
		code  diagCode
	}{
		{idTCP, nil, diagManualTCPOK, diagUnknown},
		{idTest, nil, diagManualHTTPSOK, diagUnknown},
		{idTCP, &net.DNSError{Err: "no such host", Name: "synthetic-private.example"}, diagManualTCPFailed, diagDNS},
		{idTCP, fmt.Errorf("private endpoint: %w", syscall.Errno(10061)), diagManualTCPFailed, diagRefused},
		{idTest, probeDiagnosticError{"private endpoint", diagCoreNotReady}, diagManualHTTPSFailed, diagCoreNotReady},
		{idTest, context.DeadlineExceeded, diagManualHTTPSFailed, diagTimeout},
		{idTest, context.Canceled, diagManualHTTPSFailed, diagCancelled},
		{idTest, fmt.Errorf("synthetic-private-timeout.example"), diagManualHTTPSFailed, diagUnknown},
		{idSpeed, nil, 0, diagUnknown},
	} {
		if kind, code := manualProbeDiagnostic(tt.check, tt.err); kind != tt.kind || code != tt.code {
			t.Errorf("%d: kind=%d code=%d; want %d/%d", tt.check, kind, code, tt.kind, tt.code)
		}
	}
}

func TestManualGETStartsFreshProfileAndClosesCore(t *testing.T) {
	p, err := parseProfile("socks5://new-user:new-password@example.invalid:23456#Refreshed")
	if err != nil {
		t.Fatal(err)
	}
	p.ID = "unchanged-subscription-id"
	p.SubscriptionID = "subscription"
	dir := filepath.Join(t.TempDir(), "synthetic-core")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	started, measured := 0, 0
	start := func(s State, ids []string) (*coreRun, obj, error) {
		started++
		if len(s.Profiles) != 1 || len(s.Rules) != 0 || len(ids) != 1 || ids[0] != p.ID || s.Profiles[0].ID != p.ID ||
			s.Profiles[0].Host != p.Host || s.Profiles[0].Port != 23456 || s.Profiles[0].SubscriptionID != p.SubscriptionID || !reflect.DeepEqual(s.Profiles[0].Outbound, p.Outbound) {
			t.Fatal("GET did not receive the freshly saved profile")
		}
		return &coreRun{dir: dir, ports: map[string]int{p.ID: 19003}}, nil, nil
	}
	measure := func(port int) (string, string, error) {
		measured++
		if port != 19003 {
			t.Fatalf("GET used the wrong loopback port: %d", port)
		}
		return "42 мс", "GET-пинг: 42 мс (HTTP 204)", nil
	}
	value, detail, err := probeServerGET(p, start, measure)
	if err != nil || value != "42 мс" || !strings.Contains(detail, "HTTP 204") || started != 1 || measured != 1 {
		t.Fatalf("unexpected GET outcome: %q, %q, %v; starts=%d measurements=%d", value, detail, err, started, measured)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("isolated core was not cleaned: %v", err)
	}
}

func TestManualGETRejectsMissingCoreOrPort(t *testing.T) {
	profile := Profile{ID: "fresh"}
	for _, tc := range []struct {
		name string
		core *coreRun
		err  error
	}{
		{name: "start failed", err: fmt.Errorf("synthetic core unavailable")},
		{name: "nil core"},
		{name: "missing port", core: &coreRun{}},
		{name: "wrong profile", core: &coreRun{ports: map[string]int{"previous": 8080}}},
		{name: "invalid port", core: &coreRun{ports: map[string]int{profile.ID: 65536}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.core != nil {
				tc.core.dir = t.TempDir()
			}
			value, _, err := probeServerGET(profile, func(State, []string) (*coreRun, obj, error) {
				return tc.core, nil, tc.err
			}, func(int) (string, string, error) {
				t.Fatal("invalid core/port must not issue a GET")
				return "", "", nil
			})
			if value != "" || classifyProbeError(err) != diagCoreNotReady {
				t.Fatalf("unexpected outcome: %q, %v", value, err)
			}
		})
	}
}
