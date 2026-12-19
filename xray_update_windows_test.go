//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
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
