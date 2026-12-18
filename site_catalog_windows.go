//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func loadSiteCatalog(run *coreRun) (siteCatalog, error) {
	switch {
	case run != nil && run.alive() && run.cmd != nil && run.cmd.Dir != "":
		return readSiteCatalogFile(filepath.Join(run.cmd.Dir, "geosite.dat"))
	default:
		if _, binary, ok := selectedCoreUpdate(); ok {
			return readSiteCatalogFile(filepath.Join(filepath.Dir(binary), "geosite.dat"))
		}
		c, e := readSiteCatalogFile(filepath.Join(filepath.Dir(coreExe()), "geosite.dat"))
		if !os.IsNotExist(e) {
			return c, e
		}
		return readBundledSiteCatalog()
	}
}

func readSiteCatalogFile(path string) (siteCatalog, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return readSiteCatalogBounded(f)
}

func readSiteCatalogBounded(r io.Reader) (siteCatalog, error) {
	b, e := io.ReadAll(io.LimitReader(r, maxSiteCatalogBytes+1))
	if e != nil {
		return nil, fmt.Errorf("Не удалось прочитать базу готовых наборов")
	}
	return readSiteCatalog(b)
}

func readBundledSiteCatalog() (siteCatalog, error) {
	if len(xrayArchive) == 0 {
		return nil, fmt.Errorf("Каталог появится после первого подключения, когда XProxy подготовит Xray.")
	}
	zr, e := zip.NewReader(bytes.NewReader(xrayArchive), int64(len(xrayArchive)))
	if e != nil {
		return nil, fmt.Errorf("Не удалось прочитать встроенную базу готовых наборов")
	}
	for _, f := range zr.File {
		if f.Name != "geosite.dat" {
			continue
		}
		if f.UncompressedSize64 > maxSiteCatalogBytes || !f.Mode().IsRegular() {
			break
		}
		r, e := f.Open()
		if e != nil {
			break
		}
		defer r.Close()
		return readSiteCatalogBounded(r)
	}
	return nil, fmt.Errorf("Встроенная база готовых наборов не найдена")
}
