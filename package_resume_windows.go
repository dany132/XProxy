package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type packageHashKey struct{}

func packageContext(ctx context.Context, digest string) context.Context {
	return context.WithValue(ctx, packageHashKey{}, digest)
}

type partialPackage struct {
	path string
	size int64
}

func resumePackage(ctx context.Context, url string, size int64) *partialPackage {
	digest, _ := ctx.Value(packageHashKey{}).(string)
	if !strings.HasPrefix(digest, "sha256:") || !strings.HasPrefix(url, "https://github.com/") {
		return nil
	}
	root, e := trustedComponentRoot()
	if e != nil {
		return nil
	}
	return &partialPackage{filepath.Join(root, fmt.Sprintf("download-%x.partial", sha256.Sum256([]byte(url+digest)))), size}
}
func (c *partialPackage) load() []byte {
	if !nonReparse(c.path, false) {
		return nil
	}
	st, e := os.Stat(c.path)
	if e != nil || st.Size() >= c.size {
		return nil
	}
	data, e := readFixedSize(c.path, st.Size())
	if e != nil {
		return nil
	}
	return data
}
func (c *partialPackage) save(b []byte) {
	if _, e := os.Lstat(c.path); !os.IsNotExist(e) && !nonReparse(c.path, false) {
		return
	}
	if int64(len(b)) >= c.size || len(b) == 0 {
		if nonReparse(c.path, false) {
			_ = os.Remove(c.path)
		}
		return
	}
	_ = atomicWrite(c.path, b)
}

type checkpointReader struct {
	src   io.Reader
	buf   *bytes.Buffer
	cache *partialPackage
	last  int64
}

func (r *checkpointReader) Read(p []byte) (int, error) {
	if n := int64(r.buf.Len()); n-r.last >= 8<<20 {
		r.cache.save(r.buf.Bytes())
		r.last = n
	}
	return r.src.Read(p)
}

type coreReceipt struct {
	Core  installedCoreUpdate
	Files map[string]string
}

func receiptName(root string, c installedCoreUpdate) string {
	return filepath.Join(root, "verified-"+c.Digest+".json")
}
func fingerprintCore(root string, c installedCoreUpdate) (coreReceipt, error) {
	out := coreReceipt{c, map[string]string{}}
	if _, ok := componentCoreBinary(root, c); !ok {
		return out, errors.New("Не подтверждены файлы ядра")
	}
	for _, name := range coreComponentFiles {
		f, e := os.Open(filepath.Join(c.componentDir(root), name))
		if e != nil {
			return out, e
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(f, 256<<20))
		f.Close()
		if e != nil || n == 0 || n >= 256<<20 {
			return out, errors.New("Недопустимый размер файла Xray")
		}
		out.Files[name] = fmt.Sprintf("%x", h.Sum(nil))
	}
	return out, nil
}
func recordVerifiedCore(root string, c installedCoreUpdate) error {
	r, e := fingerprintCore(root, c)
	if e != nil {
		return e
	}
	return atomicWrite(receiptName(root, c), jsonBytes(r))
}
func verifyReceipt(root string, c installedCoreUpdate) error {
	p := receiptName(root, c)
	if _, e := os.Lstat(p); os.IsNotExist(e) {
		return nil
	} // legacy selection
	if !nonReparse(p, false) {
		return errors.New("Недопустимый файл контрольных сумм")
	}
	r, e := fingerprintCore(root, c)
	if e != nil {
		return e
	}
	b, e := readFixedSize(p, int64(len(jsonBytes(r))))
	if e != nil || !bytes.Equal(b, jsonBytes(r)) {
		return errors.New("Файлы обновления Xray изменены")
	}
	return nil
}
func pruneVerifiedCores() {
	root, e := trustedComponentRoot()
	if e != nil {
		return
	}
	snap, e := readComponentCoreSelection(root)
	if e != nil {
		return
	}
	current, _, ok := selectedCoreFromSnapshot(root, snap)
	if !ok || verifyReceipt(root, current) != nil {
		return
	}
	pruneCoreFiles(root, current, time.Now())
}
func pruneCoreFiles(root string, current installedCoreUpdate, now time.Time) {
	type old struct {
		c installedCoreUpdate
		t time.Time
	}
	var candidates []old
	var previous installedCoreUpdate
	p := filepath.Join(root, "previous-xray.json")
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		if !nonReparse(p, false) {
			return
		}
		raw, e := os.ReadFile(p)
		if e != nil || json.Unmarshal(raw, &previous) != nil || !previous.valid() {
			return
		}
	}
	entries, _ := os.ReadDir(root)
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(root, name)
		if !strings.HasPrefix(name, "verified-") || !strings.HasSuffix(name, ".json") || !nonReparse(path, false) {
			continue
		}
		st, e := entry.Info()
		if e != nil || st.Size() > 4096 {
			continue
		}
		var r coreReceipt
		b, e := os.ReadFile(path)
		if e != nil || json.Unmarshal(b, &r) != nil || !r.Core.valid() || r.Core == previous || r.Core == current || receiptName(root, r.Core) != path || verifyReceipt(root, r.Core) != nil {
			continue
		}
		candidates = append(candidates, old{r.Core, st.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].t.After(candidates[j].t) })
	for i, v := range candidates {
		if i == 0 || now.Sub(v.t) < 30*24*time.Hour {
			continue
		}
		dir := v.c.componentDir(root)
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != len(coreComponentFiles) || !nonReparse(receiptName(root, v.c), false) || verifyReceipt(root, v.c) != nil {
			continue
		}
		for _, n := range coreComponentFiles {
			if os.Remove(filepath.Join(dir, n)) != nil {
				break
			}
		}
		if os.Remove(dir) == nil {
			_ = os.Remove(receiptName(root, v.c))
		}
	}
}
