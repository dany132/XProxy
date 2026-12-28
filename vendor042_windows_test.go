package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOfficialFresh042(t *testing.T) {
	if os.Getenv("XPROXY_TEST_042_FRESH") != "1" {
		t.Skip("requires vendor access")
	}
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	offer, e := officialFilterZip(ctx, githubComponentClient(false), embeddedFilterVersion)
	if e != nil {
		t.Fatal(e)
	}
	if !validFilterZipMetadata(offer) {
		t.Fatal("no newer valid package")
	}
	raw, e := fetchVerifiedFilterZip(ctx, githubComponentClient(true), offer)
	if e != nil {
		t.Fatal(e)
	}
	t.Log("ProxiFyre", offer.Latest, "bytes", len(raw), hash(raw))
	files, e := readManagedFilterZIP(raw)
	if e != nil {
		t.Fatal(e)
	}
	old, e := os.ReadFile(os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP"))
	if e != nil || hash(old) != dependencies.filter.sha256 {
		t.Fatal("old archive")
	}
	previous, e := readManagedFilterZIP(old)
	if e != nil {
		t.Fatal(e)
	}
	for _, commit := range []bool{false, true} {
		tx, _ := filterTransactionFixture(t, nil)
		tx.plan.Previous = identifyFilterPackage(embeddedFilterVersion, old, previous)
		tx.plan.Next = identifyFilterPackage(offer.Latest, raw, files)
		for name, data := range previous {
			if e := tx.write(filepath.Join(tx.live(), name), data); e != nil {
				t.Fatal(e)
			}
		}
		if e := tx.write(filepath.Join(tx.live(), filterComponentMarker), jsonBytes(tx.plan.Previous)); e != nil {
			t.Fatal(e)
		}
		if e := tx.saveStage(files); e != nil {
			t.Fatal(e)
		}
		if e := tx.activate(); e != nil {
			t.Fatal(e)
		}
		if commit {
			if e := tx.commit(); e != nil {
				t.Fatal(e)
			}
		} else {
			if e := tx.rollback(); e != nil || !tx.matchesFiles(tx.live(), tx.plan.Previous, true) {
				t.Fatal("rollback", e)
			}
		}
	}
}
