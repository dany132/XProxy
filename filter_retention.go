package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type priorRecord struct {
	Token   string
	Package filterComponentIdentity
	Config  string
}

func (u *filterComponentUpdate) rememberPrior() {
	if !u.plan.valid() || !u.matchesFiles(u.prior(), u.plan.Previous, false) {
		return
	}
	r := priorRecord{Token: u.plan.Token, Package: u.plan.Previous}
	b, e := u.read(filepath.Join(u.prior(), filterConfigFile), 4<<20)
	if e == nil {
		r.Config = filterFingerprintBytes(b)
	} else if !os.IsNotExist(e) {
		return
	}
	raw, e := json.Marshal(r)
	if e == nil {
		_ = u.write(filepath.Join(u.control(), "prior-"+r.Token+".json"), raw)
	}
}
func (u *filterComponentUpdate) prunePrior(now time.Time) {
	if !u.absent(u.journal()) || !u.node(u.control(), true) || u.secure(u.control()) != nil || u.installedVersion(fullFilterLegacyPackage) == "" {
		return
	}
	type item struct {
		r    priorRecord
		at   time.Time
		path string
	}
	var list []item
	entries, e := os.ReadDir(u.control())
	if e != nil {
		return
	}
	for _, f := range entries {
		token := strings.TrimSuffix(strings.TrimPrefix(f.Name(), "prior-"), ".json")
		if !filterComponentToken.MatchString(token) || f.Name() != "prior-"+token+".json" {
			continue
		}
		path := filepath.Join(u.control(), f.Name())
		b, e := u.read(path, 64<<10)
		var r priorRecord
		if e != nil || json.Unmarshal(b, &r) != nil || r.Token != token || !r.Package.valid() {
			continue
		}
		if st, e := f.Info(); e == nil {
			list = append(list, item{r, st.ModTime(), path})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].at.After(list[j].at) })
	keep := true
	for _, v := range list {
		dir := filepath.Join(u.root, filterComponentPriorPrefix+v.r.Token)
		if !u.node(dir, true) || u.secure(dir) != nil || !u.matchesFiles(dir, v.r.Package, false) {
			continue
		}
		names := append([]string(nil), filterManagedFiles[:]...)
		if !u.absent(filepath.Join(dir, filterComponentMarker)) {
			names = append(names, filterComponentMarker)
		}
		if v.r.Config != "" {
			b, e := u.read(filepath.Join(dir, filterConfigFile), 4<<20)
			if e != nil || filterFingerprintBytes(b) != v.r.Config {
				continue
			}
			names = append(names, filterConfigFile)
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != len(names) {
			continue
		}
		if keep {
			keep = false
			continue
		}
		if now.Sub(v.at) < 30*24*time.Hour || !u.absent(u.journal()) {
			continue
		}
		for _, n := range names {
			if os.Remove(filepath.Join(dir, n)) != nil {
				break
			}
		}
		if os.Remove(dir) == nil {
			_ = os.Remove(v.path)
		}
	}
}
