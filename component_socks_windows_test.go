//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestComponentSOCKSHandshake(t *testing.T) {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, componentPortKey{}, ln.Addr().(*net.TCPAddr).Port)
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 260)
		if _, err = io.ReadFull(conn, b[:3]); err != nil || b[0] != 5 || b[1] != 1 || b[2] != 0 {
			done <- fmt.Errorf("SOCKS greeting")
			return
		}
		conn.Write([]byte{5, 0})
		if _, err = io.ReadFull(conn, b[:5]); err != nil || b[3] != 3 {
			done <- fmt.Errorf("expected remote DNS")
			return
		}
		n := int(b[4])
		if _, err = io.ReadFull(conn, b[:n+2]); err != nil || string(b[:n]) != "github.com" || b[n] != 1 || b[n+1] != 187 {
			done <- fmt.Errorf("wrong destination")
			return
		}
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		done <- nil
	}()
	_, e = readComponentResponse(ctx, routedComponentClient(ctx, true), "https://github.com/", 1024, false)
	if e == nil {
		t.Fatal("proxy failure ignored")
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
