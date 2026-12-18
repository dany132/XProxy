//go:build windows

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestJournalReportsRoutedAppAndFailure(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go testSOCKSServer(conn)
		}
	}()
	profile, err := parseProfile("socks5://" + upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := State{Profiles: []Profile{profile}, Rules: []Rule{
		{Path: `C:\Apps\Browser.exe`, ProfileID: profile.ID},
		{Path: `C:\Apps\Chat.exe`, ProfileID: profile.ID},
	}}
	run, filter, err := startCore(s, []string{profile.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer run.stop()
	rules := filter["proxies"].([]obj)
	endpoint := func(index int) string { return rules[index]["socks5ProxyEndpoint"].(string) }
	contact := func(index, port int) error {
		proxy := &url.URL{Scheme: "socks5h", Host: endpoint(index)}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		c := &http.Client{Transport: transport, Timeout: 9 * time.Second}
		res, err := c.Get("http://198.51.100.18:" + strconv.Itoa(port))
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 204 {
			return fmt.Errorf("HTTP %d", res.StatusCode)
		}
		return nil
	}
	if err := contact(0, 8080); err != nil {
		t.Fatal(err)
	}
	if err := contact(1, 8081); err == nil {
		t.Fatal("expected second request to fail")
	}
	seenGood, seenFailure := false, false
	deadline := time.After(4 * time.Second)
	for !seenGood || !seenFailure {
		select {
		case e := <-run.activity.events:
			if strings.Contains(e.text, "Browser.exe → 198.51.100.18:8080") && strings.Contains(e.text, "TCP · Маршрут: прокси") && !e.error {
				seenGood = true
			}
			if strings.Contains(e.text, "Chat.exe → 198.51.100.18:8081") && strings.Contains(e.text, "TCP · Ошибка:") && e.error {
				seenFailure = true
			}
		case <-deadline:
			t.Fatalf("journal lost events: successful request=%v, attributed failure=%v", seenGood, seenFailure)
		}
	}
}

func testSOCKSServer(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [3]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [10]byte
	if _, err := io.ReadFull(c, request[:]); err != nil {
		return
	}
	response := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	if request[9] == 145 { // port 8081
		response[1] = 5
	}
	if _, err := c.Write(response); err != nil || response[1] != 0 {
		return
	}
	if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
		_ = req.Body.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	}
}

// Exercise the same parser and typed hand-off as the embedded Xray writer.
func TestActivityDiagnosticsDoNotPersistSourceSecrets(t *testing.T) {
	var saved []byte
	d := diagLog{read: func() ([]byte, error) { return nil, os.ErrNotExist }, save: func(b []byte) error { saved = b; return nil }, scheduled: true}
	w := newActivityWriter(map[string]activityRoute{"private": {tag: "xproxy-app-1", label: "SecretApp.exe"}})
	id := [8]byte{0x42}
	w.diagnostic = func(code diagCode, protocol diagTransport) {
		d.record(diagXrayOutbound, code, protocol, id, time.Now())
	}
	_, _ = io.WriteString(w, "[901] app/dispatcher: Hit route rule: [xproxy-app-1] so taking detour [tag] for [udp:private-server.example:5341]\n")
	_, _ = io.WriteString(w, `[901] app/proxyman/outbound: failed to process outbound traffic > authentication failed vless://SecretToken@private-server.example:5341 C:\Users\PrivateUser\SecretApp.exe`+"\n")
	d.flush()
	rows, _ := d.snapshot(time.Now(), time.Hour, "Xray")
	if len(rows) != 1 || rows[0].Code != diagAuth || rows[0].Transport != diagUDP {
		t.Fatalf("expected attributed UDP authentication failure; got %+v", rows)
	}
	b, err := buildDiagZIP(diagReportInfo{Generated: time.Now()}, rows)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	content := string(saved)
	for _, file := range z.File {
		f, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		s, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		content += string(s)
	}
	for _, secret := range []string{"SecretApp", "SecretToken", "private-server.example", "PrivateUser", "vless://", ":5341"} {
		if strings.Contains(content, secret) {
			t.Fatalf("persisted diagnostic includes test secret %s", secret)
		}
	}
}
