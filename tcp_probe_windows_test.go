//go:build windows

package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestRestoredTCPProbeUsesServerPort(t *testing.T) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_ = l.SetDeadline(time.Now().Add(2 * time.Second))
	accepted := make(chan bool, 1)
	go func() {
		c, e := l.Accept()
		if e == nil {
			c.Close()
		}
		accepted <- e == nil
	}()
	p := Profile{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	short, detail, err := probeServer(p, nil, idTCP)
	if err != nil || !strings.Contains(short, "мс") || !strings.HasPrefix(detail, "TCP до сервера:") {
		t.Fatalf("unexpected TCP result %q %q %v", short, detail, err)
	}
	if !<-accepted {
		t.Fatal("the test TCP listener did not receive the probe")
	}
}
