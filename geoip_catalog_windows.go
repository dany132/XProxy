//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

func loadGeoIPCatalog(run *coreRun) (geoIPCatalog, error) {
	if run != nil && run.alive() && run.cmd != nil && run.cmd.Dir != "" {
		return readGeoIPCatalogFile(filepath.Join(run.cmd.Dir, "geoip.dat"))
	}
	if _, binary, ok := selectedCoreUpdate(); ok {
		return readGeoIPCatalogFile(filepath.Join(filepath.Dir(binary), "geoip.dat"))
	}
	c, err := readGeoIPCatalogFile(filepath.Join(filepath.Dir(coreExe()), "geoip.dat"))
	if !os.IsNotExist(err) {
		return c, err
	}
	return readBundledGeoIPCatalog()
}

func readGeoIPCatalogFile(path string) (geoIPCatalog, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readGeoIPCatalog(f)
}

func readBundledGeoIPCatalog() (geoIPCatalog, error) {
	if len(xrayArchive) == 0 {
		return nil, fmt.Errorf("Каталог появится после первого подключения, когда XProxy подготовит Xray.")
	}
	zr, err := zip.NewReader(bytes.NewReader(xrayArchive), int64(len(xrayArchive)))
	if err != nil {
		return nil, fmt.Errorf("Не удалось прочитать встроенную базу GeoIP")
	}
	for _, f := range zr.File {
		if f.Name != "geoip.dat" {
			continue
		}
		if f.UncompressedSize64 > maxGeoIPCatalogBytes || !f.Mode().IsRegular() {
			break
		}
		r, err := f.Open()
		if err != nil {
			break
		}
		defer r.Close()
		return readGeoIPCatalog(r)
	}
	return nil, fmt.Errorf("Встроенная база GeoIP не найдена")
}
