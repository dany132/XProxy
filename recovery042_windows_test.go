package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupGate042(t *testing.T) {
	now := time.Now()
	p := preferences{BackupID: "reserve", CheckRoute: true}
	if backupDue(now, time.Time{}, p, "main", 1) || !backupDue(now, time.Time{}, p, "main", 2) || backupDue(now, time.Time{}, p, "reserve", 2) || backupDue(now, now.Add(time.Minute), p, "main", 2) {
		t.Fatal("threshold or cooldown")
	}
	p.CheckRoute = false
	if backupDue(now, time.Time{}, p, "main", 2) {
		t.Fatal("disabled")
	}
}
func TestPowerLoss042(t *testing.T) {
	if os.Getenv("XPROXY_042_FIXTURE") == "worker" {
		p := partialPackage{filepath.Join(os.Getenv("XPROXY_042_TEMP"), "fixture.partial"), 32}
		p.save([]byte("checkpoint"))
		os.Exit(17)
	}
	root := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPowerLoss042$")
	cmd.Env = append(os.Environ(), "XPROXY_042_FIXTURE=worker", "XPROXY_042_TEMP="+root)
	if e := cmd.Run(); e == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 17 {
		t.Fatal(e)
	}
	p := partialPackage{filepath.Join(root, "fixture.partial"), 32}
	if string(p.load()) != "checkpoint" {
		t.Fatal("lost partial after exit")
	}
}
func TestFilterCleanup042(t *testing.T) {
	tx, _ := filterTransactionFixture(t, nil)
	if e := tx.activate(); e != nil {
		t.Fatal(e)
	}
	if e := tx.commit(); e != nil {
		t.Fatal(e)
	}
	initial := tx.prior()
	var paths []string
	for i := 1; i <= 3; i++ {
		tx.plan.Token = fmt.Sprintf("%024x", i)
		dir := tx.prior()
		paths = append(paths, dir)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for _, n := range filterManagedFiles {
			b, e := os.ReadFile(filepath.Join(initial, n))
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dir, n), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
		tx.rememberPrior()
		d := time.Now().AddDate(0, -2, i)
		if e := os.Chtimes(filepath.Join(tx.control(), "prior-"+tx.plan.Token+".json"), d, d); e != nil {
			t.Fatal(e)
		}
	}
	tx.prunePrior(time.Now())
	if !tx.absent(paths[0]) || !tx.absent(paths[1]) || tx.absent(paths[2]) || tx.absent(filepath.Join(initial, "custom-log.txt")) {
		t.Fatal("cleanup scope")
	}
}
func TestResumeRange042(t *testing.T) {
	var rangeSeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rangeSeen = r.Header.Get("Range")
		w.Header().Set("Content-Range", "bytes 3-5/6")
		w.WriteHeader(206)
		io.WriteString(w, "def")
	}))
	defer srv.Close()
	p := &partialPackage{filepath.Join(t.TempDir(), "x.partial"), 6}
	p.save([]byte("abc"))
	data, e := transferWithCache(context.Background(), srv.Client(), srv.URL, 6, p)
	if e != nil || rangeSeen != "bytes=3-" || !strings.EqualFold(string(data), "abcdef") || p.load() != nil {
		t.Fatal(e, rangeSeen)
	}
}
