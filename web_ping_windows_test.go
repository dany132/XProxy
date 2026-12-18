//go:build windows

package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestWebPingUsesStatusWithoutRedirect(t *testing.T) {
	var hits atomic.Int32
	h := http.NewServeMux()
	h.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusNoContent) })
	h.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/generate_204", http.StatusFound) })
	clear := httptest.NewServer(h)
	defer clear.Close()
	encrypted := httptest.NewTLSServer(h)
	defer encrypted.Close()
	for i, server := range []*httptest.Server{clear, encrypted} {
		c := server.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if _, ok := pingResponse(c, server.URL+"/generate_204"); !ok {
			t.Errorf("valid sample %d failed", i)
		}
		if _, ok := pingResponse(c, server.URL+"/redirect"); ok {
			t.Errorf("redirect counted as sample %d", i)
		}
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("redirect reached measurement endpoint: %d", n)
	}
}
