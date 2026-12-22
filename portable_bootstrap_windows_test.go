package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortablePreparation(t *testing.T) {
	if !portableNeedsUpdate("2.10.1") || portableNeedsUpdate("2.11.0") || portableNeedsUpdate("2.12.0") || portableNeedsUpdate("") {
		t.Fatal("version")
	}
	if len(filterArchive) != 0 {
		if hash(filterArchive) != dependencies.filter.sha256 || hash(xrayArchive) != dependencies.core.sha256 || embeddedFilterVersion != "2.11.0" {
			t.Fatal("embedded")
		}
		f, e := readManagedFilterZIP(filterArchive)
		if e != nil || !identifyFilterPackage(embeddedFilterVersion, filterArchive, f).valid() {
			t.Fatal("filter", e)
		}
		if hash(embeddedPrerequisite(true)) != "9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c" || hash(embeddedPrerequisite(false)) != "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b" {
			t.Fatal("prerequisites")
		}
	}
	if !appReleaseIsGitHubPortable(appVersion) || !appIsNewer(appVersion, "0.7.34") {
		t.Fatal("stable release")
	}
	if p := os.Getenv("XPROXY_CHECK_LOCAL_BACKUP"); p != "" {
		b, e := os.ReadFile(filepath.Clean(p))
		if e != nil {
			t.Fatal("file")
		}
		defer clear(b)
		s, e := openBackup(b)
		if e != nil {
			t.Fatal("decode")
		}
		if _, _, e = mergeFullSettings(State{}, s); e != nil {
			t.Fatal("merge")
		}
		t.Log("import verified in memory")
	}
}
func TestLocalReadOnlyCompatibility(t *testing.T) {
	if os.Getenv("XPROXY_CHECK_LOCAL_BACKUP") == "" {
		t.Skip()
	}
	if err := checkManagedFilterCompatibility(embeddedFilterVersion); err != nil {
		t.Fatal(err)
	}
}
