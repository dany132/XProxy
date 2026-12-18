//go:build windows

package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Probe only Xray authentication. A request without credentials cannot initiate
// an external connection, and this checks that we haven't exposed an open proxy.
func siteHTTPReady(port int) bool {
	c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if e != nil {
		return false
	}
	defer c.Close()
	if e = c.SetDeadline(time.Now().Add(400 * time.Millisecond)); e != nil {
		return false
	}
	if _, e = fmt.Fprint(c, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n"); e != nil {
		return false
	}
	r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if e != nil {
		return false
	}
	return r.StatusCode == http.StatusProxyAuthRequired && r.Header.Get("Proxy-Authenticate") != ""
}

// Probe a locally generated refusal. The reserved name is never resolved or
// contacted: the auto-mode routing table sends it straight to HTTP blackhole.
func siteAutoHTTPReady(port int) bool {
	c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if e != nil {
		return false
	}
	defer c.Close()
	if e = c.SetDeadline(time.Now().Add(400 * time.Millisecond)); e != nil {
		return false
	}
	if _, e = fmt.Fprintf(c, "GET http://%s/ready HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", siteAutoCheckHost, siteAutoCheckHost); e != nil {
		return false
	}
	r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if e != nil {
		return false
	}
	_ = r.Body.Close()
	return r.StatusCode == http.StatusForbidden
}
