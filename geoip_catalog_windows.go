//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

func (s geoCatalogSource) ip() (geoIPCatalog, error) {
	c, err := readGeoIPCatalogFile(filepath.Join(s.dir, "geoip.dat"))
	if s.bundledFallback && os.IsNotExist(err) {
		return readBundledGeoIPCatalog()
	}
	return c, err
}

func loadGeoIPCatalog(run *coreRun) (geoIPCatalog, error) {
	return currentGeoCatalogSource(run).ip()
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
