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

// Keep the pair tied to one immutable Xray directory. In particular, a
// connected session keeps using its own previous assets during staging.
type geoCatalogSource struct {
	dir             string
	bundledFallback bool
}

func currentGeoCatalogSource(run *coreRun) geoCatalogSource {
	if run != nil && run.alive() && run.cmd != nil && run.cmd.Dir != "" {
		return geoCatalogSource{dir: run.cmd.Dir}
	}
	if _, binary, ok := selectedCoreUpdate(); ok {
		return geoCatalogSource{dir: filepath.Dir(binary)}
	}
	return geoCatalogSource{dir: filepath.Dir(coreExe()), bundledFallback: true}
}

func (s geoCatalogSource) site() (siteCatalog, error) {
	c, err := readSiteCatalogFile(filepath.Join(s.dir, "geosite.dat"))
	if s.bundledFallback && os.IsNotExist(err) {
		return readBundledSiteCatalog()
	}
	return c, err
}

func loadSiteCatalog(run *coreRun) (siteCatalog, error) {
	return currentGeoCatalogSource(run).site()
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
