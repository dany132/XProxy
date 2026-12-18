package main

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestManualSOCKSCheck(t *testing.T) {
	for _, tc := range []struct {
		name             string
		auth             bool
		welcome, verdict byte
		wantError        bool
	}{
		{"no auth", false, 0, 0, false}, {"with auth", true, 2, 0, false}, {"bad password", true, 2, 1, true}, {"unsupported", false, 255, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			seen := make(chan bool, 1)
			go func() {
				c, e := l.Accept()
				if e != nil {
					seen <- false
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
				b := make([]byte, 3)
				_, e = io.ReadFull(c, b)
				if e != nil || b[0] != 5 || b[1] != 1 || (tc.auth && b[2] != 2) || (!tc.auth && b[2] != 0) {
					seen <- false
					return
				}
				if _, e = c.Write([]byte{5, tc.welcome}); e != nil {
					seen <- false
					return
				}
				if tc.welcome == 2 {
					b = make([]byte, 5)
					_, e = io.ReadFull(c, b)
					if e != nil || string(b) != "\x01\x01u\x01p" {
						seen <- false
						return
					}
					if _, e = c.Write([]byte{1, tc.verdict}); e != nil {
						seen <- false
						return
					}
				}
				seen <- true
			}()
			p, e := manualSOCKS5("", "127.0.0.1", strconv.Itoa(l.Addr().(*net.TCPAddr).Port), tc.auth, "u", "p")
			if e != nil {
				t.Fatal(e)
			}
			e = checkManualSOCKS(p, tc.auth, "u", "p")
			if (e != nil) != tc.wantError {
				t.Errorf("unexpected result: %v", e)
			}
			if !<-seen {
				t.Error("wrong wire bytes")
			}
		})
	}
}
