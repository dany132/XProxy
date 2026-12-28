package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTransferPartial(t *testing.T) {
	for _, mode := range []string{"resume", "restart", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Content-Length", "6")
					w.Write([]byte("abc"))
					return
				}
				if r.Header.Get("Range") != "bytes=3-" {
					t.Error("wrong offset")
				}
				if mode == "restart" {
					w.Write([]byte("abcdef"))
					return
				}
				span := "bytes 3-5/6"
				if mode == "invalid" {
					span = "bytes 2-4/6"
				}
				w.Header().Set("Content-Range", span)
				w.WriteHeader(206)
				w.Write([]byte("def"))
			}))
			defer s.Close()
			b, e := transferComponent(context.Background(), s.Client(), s.URL, 6)
			if calls.Load() != 2 || (mode == "invalid" && e == nil) || (mode != "invalid" && (e != nil || string(b) != "abcdef")) {
				t.Fatalf("%q %v", b, e)
			}
		})
	}
}
