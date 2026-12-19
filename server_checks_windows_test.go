//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestServerProbeAllUsesTCPHTTPSAndSpeed(t *testing.T) {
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
