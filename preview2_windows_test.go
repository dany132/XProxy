package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreview2Meter(t *testing.T) {
	if len(xrayArchive) == 0 {
		t.Skip("requires pinned Xray")
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if err := os.Mkdir(protectedDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureXray(); err != nil {
		t.Fatal(err)
	}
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
		c.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 1024)
		if _, e = c.Read(b); e != nil {
			return
		}
		c.Write([]byte{5, 0})
		c.Read(b)
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 0})
		io.Copy(c, c)
	}()
	p, e := parseProfile("socks5://" + l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "example.exe")
	s := State{Profiles: []Profile{p}, SelectedProfileID: p.ID, Rules: []Rule{{Path: path, ProfileID: p.ID}}}
	childRouting.Store(true)
	defer childRouting.Store(false)
	r, f, e := startCoreWithMode(s, []string{p.ID}, [8]byte{1}, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.stop()
	if f["proxies"].([]obj)[0]["includeChildren"] != true {
		t.Fatal("child flag")
	}
	a := r.routePaths[activityKey(path)]
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", a.port), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 128)
	if _, e = io.ReadFull(c, b[:2]); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte{5, 1, 0, 1, 192, 0, 2, 4, 0, 80})
	if _, e = io.ReadFull(c, b[:10]); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte("preview2"))
	if _, e = io.ReadFull(c, b[:8]); e != nil || string(b[:8]) != "preview2" {
		t.Fatal(e)
	}
	c.Close()
	for i := 0; i < 20; i++ {
		v, ok := readCounts(r.meterPort)
		if ok && v.Uplink >= 8 && v.Downlink >= 8 {
			t.Log(v, routeEvidence(r, path))
			if !strings.Contains(routeEvidence(r, path), "Xray выбрал") {
				t.Fatal("no verified route")
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("missing counters", r.meterPort)
}
func TestPreview2Cache(t *testing.T) {
	c := partialPackage{filepath.Join(t.TempDir(), "demo.partial"), 9}
	c.save([]byte("piece"))
	after := partialPackage{c.path, c.size}
	if string(after.load()) != "piece" {
		t.Fatal("resume")
	}
	after.save([]byte("123456789"))
	if _, e := os.Lstat(c.path); !os.IsNotExist(e) {
		t.Fatal("leftover")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("x")) }))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := transferComponent(ctx, srv.Client(), srv.URL, 10); e == nil {
		t.Fatal("cancel")
	}
}
func TestPreview2Retention(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	var all []installedCoreUpdate
	for i := 1; i <= 5; i++ {
		c := installedCoreUpdate{Version: fmt.Sprintf("26.1.%d", i), Digest: hash([]byte{byte(i)})}
		all = append(all, c)
		dir := c.componentDir(root)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for _, n := range coreComponentFiles {
			if e := os.WriteFile(filepath.Join(dir, n), []byte("test"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if e := recordVerifiedCore(root, c); e != nil {
			t.Fatal(e)
		}
		past := now.AddDate(0, -2, i)
		os.Chtimes(receiptName(root, c), past, past)
	}
	os.WriteFile(filepath.Join(all[0].componentDir(root), "xray.exe"), []byte("evil"), 0600)
	if verifyReceipt(root, all[0]) == nil {
		t.Fatal("missed corruption")
	}
	os.WriteFile(filepath.Join(all[1].componentDir(root), "user.txt"), []byte("x"), 0600)
	pruneCoreFiles(root, all[4], now)
	for i, c := range all {
		_, e := os.Stat(c.componentDir(root))
		if os.IsNotExist(e) != (i == 2) {
			t.Fatalf("bad retention %d %v", i, e)
		}
	}
}
func TestPreview2Panel(t *testing.T) {
	p := panelState{}
	now := time.Now()
	p.accept(reading{nil, now, byteCounts{10, 20}, true})
	p.accept(reading{nil, now.Add(time.Second * 2), byteCounts{30, 60}, true})
	if p.rate != (byteCounts{10, 20}) {
		t.Fatal(p.rate)
	}
	if conflictNames([]string{"xproxy.exe", "openvpn.exe", "OpenVPN.exe"}) != "openvpn.exe" {
		t.Fatal("conflicts")
	}
	rules := []Rule{{Path: "app foo.exe"}, {Path: "app bar.exe"}}
	paths := programRulePaths{"app foo.exe": {path: "app foo.exe"}, "app bar.exe": {}}
	if len(matchingProgramRulesWithPaths(rules, "app -bar :есть", paths)) != 1 || len(matchingProgramRulesWithPaths(rules, ":нет", paths)) != 1 {
		t.Fatal("filter")
	}
	defer func() { prefs.HiddenMetrics = 0 }()
	for i := 0; i < 8; i++ {
		prefs.HiddenMetrics = i
		cells := serverTableCells(windowRect{0, 0, 600, 30})
		for j, c := range cells[1:] {
			if (c.left == c.right) != (i&(1<<j) != 0) {
				t.Fatal(i, j, c)
			}
		}
	}
}

func TestLegacySelectionArchive042(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, componentCoreSelection)
	if err := archiveLegacySelection(root, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("malformed"), 0600); err != nil {
		t.Fatal(err)
	}
	if archiveLegacySelection(root, "") == nil {
		t.Fatal("accepted unverified selection")
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "malformed" {
		t.Fatal("modified original")
	}
}
