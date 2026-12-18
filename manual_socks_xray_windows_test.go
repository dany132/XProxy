//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestManualSOCKS5ThroughEmbeddedXray(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	for _, auth := range []bool{false, true} {
		t.Run(strconv.FormatBool(auth), func(t *testing.T) {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			go func() {
				c, e := l.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tr := bufio.NewReader(c)
				var head [2]byte
				if _, e = io.ReadFull(tr, head[:]); e != nil || head[0] != 5 {
					return
				}
				methods := make([]byte, head[1])
				if _, e = io.ReadFull(tr, methods); e != nil {
					return
				}
				method := byte(0)
				if auth {
					method = 2
				}
				supported := false
				for _, m := range methods {
					if m == method {
						supported = true
					}
				}
				if !supported {
					_, _ = c.Write([]byte{5, 255})
					return
				}
				if _, e = c.Write([]byte{5, method}); e != nil {
					return
				}
				if auth {
					if _, e = io.ReadFull(tr, head[:]); e != nil || head[0] != 1 {
						return
					}
					u := make([]byte, head[1])
					if _, e = io.ReadFull(tr, u); e != nil {
						return
					}
					n, e := tr.ReadByte()
					if e != nil {
						return
					}
					p := make([]byte, n)
					if _, e = io.ReadFull(tr, p); e != nil {
						return
					}
					if string(u) != "u@a" || string(p) != "p:#%" {
						_, _ = c.Write([]byte{1, 1})
						return
					}
					if _, e = c.Write([]byte{1, 0}); e != nil {
						return
					}
				}
				var conn [4]byte
				if _, e = io.ReadFull(tr, conn[:]); e != nil || conn != [4]byte{5, 1, 0, 1} {
					return
				}
				var target [6]byte
				if _, e = io.ReadFull(tr, target[:]); e != nil || target != [6]byte{198, 51, 100, 12, 0, 80} {
					return
				}
				if _, e = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); e != nil {
					return
				}
				req, e := http.ReadRequest(tr)
				if e != nil {
					return
				}
				req.Body.Close()
				if req.URL.Path == "/manual-socks-test" {
					_, _ = fmt.Fprint(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
				}
			}()
			profile, e := manualSOCKS5("local test", "127.0.0.1", strconv.Itoa(l.Addr().(*net.TCPAddr).Port), auth, "u@a", "p:#%")
			if e != nil {
				t.Fatal(e)
			}
			run, _, e := startCore(State{Profiles: []Profile{profile}}, []string{profile.ID})
			if e != nil {
				t.Fatal(e)
			}
			defer run.stop()
			u := &url.URL{Scheme: "socks5", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(run.ports[profile.ID]))}
			tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
			resp, e := client.Get("http://198.51.100.12/manual-socks-test")
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("status %d", resp.StatusCode)
			}
		})
	}
}
