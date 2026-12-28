package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundedTCP040(t *testing.T) {
	var live, peak atomic.Int32
	measure := func(p Profile, id int) (string, string, error) {
		n := live.Add(1)
		defer live.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		return "1 мс", "ok", nil
	}
	n := 0
	parallelTCP(context.Background(), make([]Profile, 11), measure, func(u probeUpdate) {
		if u.value == "1 мс" {
			n++
		}
	}, func(int, error) {})
	if n != 11 || peak.Load() < 2 || peak.Load() > 4 {
		t.Fatalf("results %d peak %d", n, peak.Load())
	}
}
func TestCoreSummary040(t *testing.T) {
	var b coreDiagnosticBuffer
	b.Write([]byte("invalid uuid SECRET-KEY"))
	if b.reason() == "" || strings.Contains(b.reason(), "SECRET") {
		t.Fatal("diagnostic disclosure")
	}
}
