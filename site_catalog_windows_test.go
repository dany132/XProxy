//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSiteCatalogPackaged(t *testing.T) {
	c, e := readBundledSiteCatalog()
	if len(xrayArchive) == 0 {
		// public_release intentionally contains no third-party binaries.
		// A clean offline launch must report the missing catalog, not
		// silently acquire it before a connection or explicit preparation.
		if e == nil || len(c) != 0 {
			t.Fatal("package-only catalog unexpectedly available without archive")
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	if len(c) < 50 || !c["youtube"] || !c["telegram"] {
		t.Fatalf("unexpected packaged catalogue size or titles: %d", len(c))
	}
	res := c.search("ютуб")
	if len(res) == 0 || res[0] != "youtube" {
		t.Fatalf("popular search: %v", res)
	}
	if res = c.search("geosite:youtube"); len(res) == 0 || res[0] != "youtube" {
		t.Fatalf("tag search: %v", res)
	}
	t.Logf("available categories in bundled geosite.dat: %d", len(c))
}

func TestSiteCatalogMalformedAndSelection(t *testing.T) {
	for _, raw := range [][]byte{{}, {0x0a, 0xff}, {0x0a, 0x04, 0x0a, 0x81, 0x01, 0x41}, {0x00}, {0x0b}} {
		if _, e := readSiteCatalog(raw); e == nil {
			t.Fatalf("invalid input accepted: %x", raw)
		}
	}
	c := siteCatalog{"youtube": true, "github": true}
	next, e := addSiteSelections([]string{"youtube", "gone"}, []string{"youtube", "github"})
	if e != nil || strings.Join(next, ",") != "youtube,gone,github" {
		t.Fatalf("deduplication: %v %v", next, e)
	}
	if c.validate(SiteRules{Enabled: true, Categories: next}) == nil {
		t.Fatal("missing tag passed when enabled")
	}
	if c.validate(SiteRules{Enabled: false, Categories: next}) != nil {
		t.Fatal("missing tag prevents disabling rules")
	}
	if c.validate(SiteRules{Enabled: true, Categories: []string{"youtube", "github"}}) != nil {
		t.Fatal("valid selection rejected")
	}
	if c.validate(SiteRules{Enabled: true, Domains: []string{"example.com"}}) != nil {
		t.Fatal("domain-only rule requires catalog")
	}
	if c.validate(SiteRules{Enabled: true, Categories: []string{"invalid!"}}) == nil {
		t.Fatal("invalid tag accepted")
	}
}

func TestSiteCatalogChoosesRuntimeFile(t *testing.T) {
	pf := t.TempDir()
	t.Setenv("ProgramFiles", pf)
	dir := t.TempDir()
	filename := filepath.Join(dir, "geosite.dat")
	if e := fixtureGeoSite(filename); e != nil {
		t.Fatal(e)
	}
	fake := &coreRun{cmd: &exec.Cmd{Dir: dir}, done: make(chan struct{})}
	c, e := loadSiteCatalog(fake)
	if e != nil || len(c) != 1 || !c["test-fixture"] {
		t.Fatalf("did not use active file: %v %v", c, e)
	}
	if e = os.WriteFile(filename, []byte{0x0a, 0xff}, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = loadSiteCatalog(fake); e == nil {
		t.Fatal("did not report corrupt active file")
	}
	c, e = loadSiteCatalog(nil)
	if len(xrayArchive) == 0 {
		if e == nil || len(c) != 0 {
			t.Fatal("clean public release unexpectedly provided an unprepared catalog")
		}
		// Model the catalog after an explicitly requested preparation. All
		// files here are synthetic and stay within the test Program Files.
		core := filepath.Join(pf, "XProxy", "core-v26.11.9")
		if filepath.Dir(coreExe()) != core {
			t.Fatal("fixture is not using isolated Program Files")
		}
		if e := os.MkdirAll(core, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(core, "geosite.dat"), stagedGeoSiteFixture("YOUTUBE", "TELEGRAM"), 0600); e != nil {
			t.Fatal(e)
		}
		c, e = loadSiteCatalog(nil)
	}
	if e != nil || !c["youtube"] {
		t.Fatal("available prepared or bundled fallback did not load", e)
	}
}
