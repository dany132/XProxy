//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifiedCoreArchiveAndGeodata(t *testing.T) {
	dir := t.TempDir()
	if e := unpackVerifiedXray(xrayArchive, dir); e != nil {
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
