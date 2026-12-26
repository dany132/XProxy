//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRevision37FilterUpgrade(t *testing.T) {
	if os.Getenv("XPROXY_TEST_212") == "" || os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP") == "" {
		t.Skip("official archives required")
	}
	read := func(env, sum string) ([]byte, map[string][]byte) {
		b, e := os.ReadFile(os.Getenv(env))
		if e != nil || hash(b) != sum {
			t.Fatal("unverified fixture")
		}
		files, e := readManagedFilterZIP(b)
		if e != nil {
			t.Fatal(e)
		}
		return b, files
	}
	old, a := read("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP", "bfa21ffb13a5bf6af9c304d276988b5df0e31ec6f829c87512c4eb88330c7150")
	next, b := read("XPROXY_TEST_212", "183487eb09737e3bf460aaa0f02d46d32c2011e97662efd263bf23d7753ecc5c")
	for _, commit := range []bool{false, true} {
		tx, _ := filterTransactionFixture(t, nil)
		tx.plan.Previous = identifyFilterPackage("2.11.0", old, a)
		tx.plan.Next = identifyFilterPackage("2.12.0", next, b)
		for n, data := range a {
			if e := tx.write(filepath.Join(tx.live(), n), data); e != nil {
				t.Fatal(e)
			}
		}
		marker, _ := json.Marshal(tx.plan.Previous)
		if e := tx.write(filepath.Join(tx.live(), filterComponentMarker), marker); e != nil {
			t.Fatal(e)
		}
		if e := tx.saveStage(b); e != nil {
			t.Fatal(e)
		}
		if e := tx.activate(); e != nil {
			t.Fatal(e)
		}
		if !tx.matchesFiles(tx.live(), tx.plan.Next, true) {
			t.Fatal("not 2.12")
		}
		if commit {
			if e := tx.commit(); e != nil {
				t.Fatal(e)
			}
		} else {
			if e := tx.rollback(); e != nil {
				t.Fatal(e)
			}
			if !tx.matchesFiles(tx.live(), tx.plan.Previous, true) {
				t.Fatal("not restored")
			}
		}
	}
}
func TestRevision37Wrap(t *testing.T) {
	d := "Новый сеанс не запустился. " + strings.Repeat("Пример", 75) + " Проверьте параметры."
	row := journalTableLine(journalEntry{details: d, failed: true}, 0, journalTableColumns(750))
	if !strings.Contains(row, "\r\n") || strings.Join(strings.Fields(strings.Replace(row, "—", "", 1)), "") != strings.Join(strings.Fields(d), "") {
		t.Fatal(row)
	}
}
func TestRevision37Choice(t *testing.T) {
	p := componentInstallPlan{xray: componentUpdate{Found: true}, filter: componentUpdate{Found: true}}
	if componentChoice(p, idComponentOverviewFilter).xray.Found || componentChoice(p, idComponentOverviewCore).filter.Found || componentChoice(p, idComponentOverviewInstall) != p {
		t.Fatal("unrequested package")
	}
}
func TestRevision37Rebind(t *testing.T) {
	dir := t.TempDir()
	newPath := filepath.Join(dir, "client.exe")
	if err := os.WriteFile(newPath, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old", "client.exe")
	s := State{Rules: []Rule{{Path: old, ProfileID: "keep"}}}
	probes := []programPathWatchProbe{{anchor: old, applied: old, expected: newPath}}
	paths := programRulePaths{activityKey(old): rulePathResult{path: newPath}}
	if !refreshMovedRules(&s, probes, paths) || s.Rules[0].ProfileID != "keep" || s.Rules[0].Path != newPath {
		t.Fatal("rebind")
	}
}
