//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifiedCoreArchiveAndGeodata(t *testing.T) {
	dir := t.TempDir()
	archive := xrayArchive
	if path := os.Getenv("XPROXY_TEST_PINNED_XRAY_ZIP"); path != "" {
		var err error
		archive, err = os.ReadFile(path)
		if err != nil || hash(archive) != dependencies.core.sha256 {
			t.Fatalf("fixture is not the pinned Xray ZIP: %v", err)
		}
	}
	if len(archive) == 0 {
		t.Skip("verified Xray ZIP fixture not supplied")
	}
	if e := unpackVerifiedXray(archive, dir); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if e := validateStagedXray(ctx, dir, embeddedXrayVersion); e != nil {
		t.Fatal(e)
	}
	if e := validateStagedXray(ctx, dir, "1.2.3"); e == nil {
		t.Fatal("accepted a different executable version")
	}
	if e := os.Remove(filepath.Join(dir, "geosite.dat")); e != nil {
		t.Fatal(e)
	}
	if e := validateStagedXray(ctx, dir, embeddedXrayVersion); e == nil {
		t.Fatal("accepted incomplete geodata")
	}
}

func TestVerifyCoreArchiveRejectsTraversalAndMissingAssets(t *testing.T) {
	for _, name := range []string{"../outside.exe", "C:\\Windows\\xray.exe", "xray.exe"} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		f, e := z.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write([]byte("test")); e != nil {
			t.Fatal(e)
		}
		if e = z.Close(); e != nil {
			t.Fatal(e)
		}
		if e = unpackVerifiedXray(b.Bytes(), t.TempDir()); e == nil {
			t.Errorf("unexpected success for %q", name)
		}
	}
}

func TestComponentGeoFileStateDistinguishesSeparatePreparedFiles(t *testing.T) {
	dir := t.TempDir()
	if got := componentGeoFileState(dir, "geosite.dat", 1024); got != "Не подготовлен" {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := componentGeoFileState(dir, "geosite.dat", 1024); !strings.Contains(got, "отдельная версия не определена") {
		t.Fatal(got)
	}
	if got := componentGeoFileState(dir, "geoip.dat", 1024); got != "Не подготовлен" {
		t.Fatal(got)
	}
	if got := componentGeoFileState(dir, "geosite.dat", 2); got != "Не удалось подтвердить файл" {
		t.Fatal(got)
	}
}

func TestComponentOverviewActionsRespectVerifiedOffersAndSession(t *testing.T) {
	r := &componentCheckResult{local: componentLocalOverview{geosite: "Не подготовлен", geoip: "Не подготовлен"}}
	r.xray = componentUpdate{Found: true, Package: componentAsset{Name: xrayWindowsAsset, Size: 4096, Digest: "sha256:" + strings.Repeat("a", 64)}}
	r.filter.FilterZIPReady = true
	if got := overviewActions(r, false, false, true, true); !got.xray || !got.filter || !got.geo {
		t.Fatalf("available actions not shown: %+v", got)
	}
	if got := overviewActions(r, false, false, false, true); got.xray || got.geo || !got.filter {
		t.Fatalf("connected session policy: %+v", got)
	}
	if got := overviewActions(r, true, false, true, true); got != (componentOverviewActions{}) {
		t.Fatalf("an action was offered during a check: %+v", got)
	}
	if got := overviewActions(r, false, true, true, true); got != (componentOverviewActions{}) {
		t.Fatalf("an action was offered while busy: %+v", got)
	}
}

func componentCoreTestTransaction(t *testing.T, previous []byte) *componentCoreTransaction {
	t.Helper()
	root := t.TempDir()
	c := installedCoreUpdate{Version: "99.1.2", Digest: strings.Repeat("a", 64)}
	dir := c.componentDir(root)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range coreComponentFiles {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if previous != nil {
		if err := os.WriteFile(filepath.Join(root, componentCoreSelection), previous, 0600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := readComponentCoreSelection(root)
	if err != nil {
		t.Fatal(err)
	}
	tx := &componentCoreTransaction{root: root, candidate: c, previous: snap}
	t.Cleanup(tx.Discard)
	return tx
}

func TestCoreUpdateTrialKeepsDurableSelectionUntilCommit(t *testing.T) {
	tx := componentCoreTestTransaction(t, []byte(`{"version":"98.1.2","digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`))
	if err := tx.Activate(); err != nil {
		t.Fatal(err)
	}
	if componentCoreOverride.Load() != tx || tx.requireSelection(tx.previous) != nil {
		t.Fatal("activating a trial changed the durable selection")
	}
	candidate, ok := componentCoreBinary(tx.root, tx.candidate)
	if !ok {
		t.Fatal("candidate is absent")
	}
	cmd := &exec.Cmd{Path: candidate, Process: &os.Process{Pid: 1}}
	run := &coreRun{cmd: cmd, done: make(chan struct{})}
	run.updateFallback = tx.candidate.Version
	if err := tx.Verify(run); err == nil {
		t.Fatal("reported success while the trial fell back")
	}
	run.updateFallback = ""
	cmd.Path = filepath.Join(tx.root, "old-xray.exe")
	if err := tx.Verify(run); err == nil {
		t.Fatal("a different executable was accepted as the trial")
	}
	cmd.Path = candidate
	if err := tx.Verify(run); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if componentCoreOverride.Load() != nil || tx.requireSelection(tx.candidateSelection()) != nil {
		t.Fatal("committing a trial did not save its selection")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if tx.requireSelection(tx.previous) != nil {
		t.Fatal("rollback did not restore the previous saved selection")
	}
}

func TestCoreUpdateRollbackRestoresUnsetSelection(t *testing.T) {
	tx := componentCoreTestTransaction(t, nil)
	if err := tx.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil || componentCoreOverride.Load() != nil || tx.requireSelection(tx.previous) != nil {
		t.Fatalf("aborting a trial changed the saved selection: %v", err)
	}
	if err := tx.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(tx.root, componentCoreSelection)); !os.IsNotExist(err) {
		t.Fatal("rollback did not restore absence of the selection file")
	}
}

func TestCoreUpdateDoesNotOverwriteChangedSelection(t *testing.T) {
	tx := componentCoreTestTransaction(t, nil)
	if err := tx.Activate(); err != nil {
		t.Fatal(err)
	}
	foreign := componentCoreSelectionSnapshot{present: true, body: []byte("{}")}
	if err := atomicWrite(filepath.Join(tx.root, componentCoreSelection), foreign.body); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("allowed commit after a change outside the updater")
	}
	if err := tx.Rollback(); err == nil || componentCoreOverride.Load() != nil || tx.requireSelection(foreign) != nil {
		t.Fatal("rollback hid the foreign change or left the trial selected")
	}
	if err := tx.Activate(); err == nil {
		t.Fatal("activated a stale transaction")
	}
}

func TestCoreUpdateRejectsIncompleteCandidateBeforeSelection(t *testing.T) {
	tx := componentCoreTestTransaction(t, nil)
	if err := os.Remove(filepath.Join(tx.candidate.componentDir(tx.root), "geoip.dat")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Activate(); err == nil {
		t.Fatal("activated an incomplete bundle")
	}
	if err := tx.Rollback(); err != nil || componentCoreOverride.Load() != nil || tx.requireSelection(tx.previous) != nil {
		t.Fatalf("rejected activation changed the previous state: %v", err)
	}
}
