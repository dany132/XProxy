//go:build windows

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDownloadReportsOnlyMeasuredBytes(t *testing.T) {
	const warmup, sample, block = 100_000, 300_000, 150_000
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
		if err != nil || n > block || n < 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/short" {
			n--
		}
		_, _ = w.Write(bytes.Repeat([]byte{0xab}, n))
	}))
	defer s.Close()
	speed, details, err := measureDownload(s.Client(), s.URL, warmup, warmup+sample, block, time.Second)
	if err != nil || speed == "" || !strings.Contains(details, "0.3 МБ") {
		t.Fatalf("unexpected measurement: %q, %q, %v", speed, details, err)
	}
	if _, _, err := measureDownload(s.Client(), s.URL+"/short", warmup, warmup+sample, block, time.Second); err == nil {
		t.Fatal("a truncated transfer looked like a complete experiment")
	}
	if _, _, err := measureDownload(s.Client(), s.URL, warmup, warmup+sample, warmup+sample, time.Second); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("403 was not surfaced: %v", err)
	}
}
