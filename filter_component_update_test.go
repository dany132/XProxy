package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func filterTransactionFixture(t *testing.T, official []byte) (*filterComponentUpdate, *bool) {
	t.Helper()
	root := t.TempDir()
	stopped := true
	node := func(p string, dir bool) bool {
		i, e := os.Lstat(p)
		return e == nil && (dir && i.IsDir() || !dir && i.Mode().IsRegular())
	}
	tx := &filterComponentUpdate{
		root: root, node: node,
		ready: func(requireStopped bool) error {
			if requireStopped && !stopped {
				return errors.New("fixture: service is running")
			}
			return nil
		},
		secure: func(p string) error {
			if !node(p, true) {
				return os.ErrInvalid
			}
			return nil
		},
		write: func(p string, b []byte) error { return os.WriteFile(p, b, 0600) },
		move: func(old, next string) error {
			if _, e := os.Lstat(next); !os.IsNotExist(e) {
				return os.ErrExist
			}
			return os.Rename(old, next)
		},
	}
	old, next := map[string][]byte{}, map[string][]byte{}
	for _, name := range filterManagedFiles {
		old[name], next[name] = []byte(name+"-legacy"), []byte(name+"-updated")
	}
	nextArchive := []byte("fixture-new-ZIP")
	if len(official) != 0 {
		var err error
		next, err = readManagedFilterZIP(official)
		if err != nil {
			t.Fatal(err)
		}
		nextArchive = official
	}
	tx.plan = filterComponentPlan{
		Token:    "0123456789abcdef01234567",
		Previous: identifyFilterPackage("2.10.1", []byte("fixture-old-ZIP"), old),
		Next:     identifyFilterPackage("2.11.0", nextArchive, next),
	}
	// Match the synthetic marker-less package only for this serial fixture.
	originalLegacy := fullFilterLegacyPackage
	fullFilterLegacyPackage = tx.plan.Previous
	t.Cleanup(func() { fullFilterLegacyPackage = originalLegacy })
	if err := os.Mkdir(tx.live(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tx.stage(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tx.control(), 0700); err != nil {
		t.Fatal(err)
	}
	for name, payload := range old {
		if err := tx.write(filepath.Join(tx.live(), name), payload); err != nil {
			t.Fatal(err)
		}
	}
	for name, payload := range map[string]string{filterConfigFile: "pre-session config", "custom-log.txt": "retained log"} {
		if err := tx.write(filepath.Join(tx.live(), name), []byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.saveStage(next); err != nil {
		t.Fatal(err)
	}
	return tx, &stopped
}

func filterReadText(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func verifyFilterBaseline(t *testing.T, tx *filterComponentUpdate) {
	t.Helper()
	if !tx.matchesFiles(tx.live(), tx.plan.Previous, false) || !tx.absent(tx.journal()) ||
		filterReadText(t, filepath.Join(tx.live(), filterConfigFile)) != "pre-session config" ||
		filterReadText(t, filepath.Join(tx.live(), "custom-log.txt")) != "retained log" {
		t.Fatal("baseline was not restored")
	}
}

func TestManagedFilterUpdateKeepsConfigAndOldInstallation(t *testing.T) {
	tx, stopped := filterTransactionFixture(t, nil)
	*stopped = false
	if err := tx.activate(); err == nil || !tx.absent(tx.journal()) {
		t.Fatal("updating a running service must stop before any on-disk changes")
	}
	*stopped = true
	if err := tx.activate(); err != nil {
		t.Fatal(err)
	}
	if !tx.matchesFiles(tx.prior(), tx.plan.Previous, false) || !tx.matchesFiles(tx.live(), tx.plan.Next, true) ||
		filterReadText(t, filepath.Join(tx.live(), filterConfigFile)) != "pre-session config" ||
		filterReadText(t, filepath.Join(tx.prior(), "custom-log.txt")) != "retained log" {
		t.Fatal("new and previous installations or preserved config are incorrect")
	}
	*stopped = false
	if err := tx.commit(); err != nil {
		t.Fatal(err)
	}
	tx.discard()
	if err := tx.rollback(); err != nil || !tx.absent(tx.journal()) || !tx.matchesFiles(tx.live(), tx.plan.Next, true) {
		t.Fatalf("committed update rolled back: %v", err)
	}
}

func TestManagedFilterUpdateRollsBackFailedDirectorySwap(t *testing.T) {
	tx, _ := filterTransactionFixture(t, nil)
	move := tx.move
	tx.move = func(old, next string) error {
		if old == tx.stage() {
			return errors.New("simulated sharing violation")
		}
		return move(old, next)
	}
	if err := tx.activate(); err == nil {
		t.Fatal("failed activation incorrectly reported success")
	}
	verifyFilterBaseline(t, tx)
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	tx.discard()
	if !tx.absent(tx.stage()) {
		t.Fatal("unused stage left behind")
	}
}

func TestManagedFilterUpdateCrashRecovery(t *testing.T) {
	for n, name := range []string{"before-first-move", "between-moves", "after-both-moves", "during-rollback"} {
		t.Run(name, func(t *testing.T) {
			tx, stopped := filterTransactionFixture(t, nil)
			if n < 2 {
				b, e := json.Marshal(tx.plan)
				if e != nil {
					t.Fatal(e)
				}
				if e := tx.write(tx.journal(), b); e != nil {
					t.Fatal(e)
				}
				if n == 1 {
					if e := tx.move(tx.live(), tx.prior()); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				if e := tx.activate(); e != nil {
					t.Fatal(e)
				}
				if n == 3 {
					if e := tx.move(tx.live(), tx.rejected()); e != nil {
						t.Fatal(e)
					}
				}
			}
			crashPlan, e := tx.readPlan()
			if e != nil || !reflect.DeepEqual(crashPlan, tx.plan) {
				t.Fatalf("journal no longer identifies recovery: %v", e)
			}
			*stopped = false
			if e = tx.rollback(); e == nil || tx.absent(tx.journal()) {
				t.Fatal("rollback is unsafe while a service is running")
			}
			*stopped = true
			if e = tx.rollback(); e != nil {
				t.Fatal(e)
			}
			verifyFilterBaseline(t, tx)
		})
	}
}

func TestManagedFilterUpdateDeclinesTamperedFiles(t *testing.T) {
	t.Run("published bytes changed", func(t *testing.T) {
		tx, _ := filterTransactionFixture(t, nil)
		if e := tx.write(filepath.Join(tx.stage(), "NLog.dll"), []byte("tampered")); e != nil {
			t.Fatal(e)
		}
		if e := tx.activate(); e == nil {
			t.Fatal("unsafe update accepted")
		}
		verifyFilterBaseline(t, tx)
	})
	t.Run("backup changed", func(t *testing.T) {
		tx, _ := filterTransactionFixture(t, nil)
		if e := tx.activate(); e != nil {
			t.Fatal(e)
		}
		if e := tx.write(filepath.Join(tx.prior(), "NLog.dll"), []byte("tampered")); e != nil {
			t.Fatal(e)
		}
		if e := tx.rollback(); e == nil {
			t.Fatal("tampered backup restored")
		}
		if tx.absent(tx.journal()) || tx.absent(tx.prior()) || !tx.matchesFiles(tx.live(), tx.plan.Next, true) {
			t.Fatal("rollback changed files despite an invalid backup")
		}
	})
}

func TestManagedFilterUpdateWithOfficialZIP(t *testing.T) {
	path := os.Getenv("XPROXY_TEST_OFFICIAL_PROXIFYRE_ZIP")
	if path == "" {
		t.Skip("verified official x64 fixture not supplied")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if filterFingerprintBytes(b) != "bfa21ffb13a5bf6af9c304d276988b5df0e31ec6f829c87512c4eb88330c7150" {
		t.Fatal("fixture is not the published 2.11.0 x64 ZIP")
	}
	tx, _ := filterTransactionFixture(t, b)
	if e := tx.activate(); e != nil {
		t.Fatal(e)
	}
	if !tx.matchesFiles(tx.live(), tx.plan.Next, true) {
		t.Fatal("verified ZIP was not activated")
	}
	if e := tx.rollback(); e != nil {
		t.Fatal(e)
	}
	verifyFilterBaseline(t, tx)
}

func TestManagedFilterUpdateMissingExecutableRollsBackFromUpdateAction(t *testing.T) {
	tx, stopped := filterTransactionFixture(t, nil)
	*stopped = false
	starts := 0
	if err := applyComponentTransaction([]componentUpdateStep{{
		name: "ProxiFyre", activate: tx.activate, rollback: tx.rollback, commit: tx.commit,
	}}, true, componentTransactionHooks{
		stop: func() error { *stopped = true; return nil },
		start: func() error {
			starts++
			if starts == 1 {
				if !tx.matchesFiles(tx.live(), tx.plan.Next, true) {
					t.Fatal("candidate is not installed")
				}
				if err := tx.write(filepath.Join(tx.live(), "new-log.txt"), []byte("failed-start log")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(tx.live(), "ProxiFyre.exe")); err != nil {
					t.Fatal(err)
				}
				return os.ErrNotExist
			}
			verifyFilterBaseline(t, tx)
			*stopped = false
			return nil
		},
	}); !errors.Is(err, os.ErrNotExist) || starts != 2 || *stopped {
		t.Fatalf("want failure reported with previous connection restored, got %v; starts=%d; stopped=%t", err, starts, *stopped)
	}
	if filterReadText(t, filepath.Join(tx.rejected(), "new-log.txt")) != "failed-start log" {
		t.Fatal("failed candidate log was not preserved")
	}
}

func TestManagedFilterUpdateMissingExecutableStillRequiresOwnership(t *testing.T) {
	for _, changed := range []string{"NLog.dll", filterComponentMarker, "ProxiFyre.exe"} {
		t.Run(changed, func(t *testing.T) {
			tx, _ := filterTransactionFixture(t, nil)
			if err := tx.activate(); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(tx.live(), "ProxiFyre.exe")
			if err := os.Remove(exe); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(tx.live(), changed)
			if changed == "ProxiFyre.exe" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := tx.write(path, []byte("not part of target package")); err != nil {
				t.Fatal(err)
			}
			if err := tx.rollback(); err == nil || tx.absent(tx.journal()) || !tx.absent(tx.rejected()) || !tx.matchesFiles(tx.prior(), tx.plan.Previous, false) {
				t.Fatalf("unexpected rollback of unverified candidate: %v", err)
			}
		})
	}
}

func TestManagedFilterUpdateRollbackRenameFailureKeepsRegisteredPath(t *testing.T) {
	tx, _ := filterTransactionFixture(t, nil)
	if err := tx.activate(); err != nil {
		t.Fatal(err)
	}
	blocked := true
	locked := errors.New("temporary sharing violation on backup")
	realMove := tx.move
	tx.move = func(from, to string) error {
		if blocked && from == tx.prior() && to == tx.live() {
			return locked
		}
		return realMove(from, to)
	}
	if err := tx.rollback(); !errors.Is(err, locked) {
		t.Fatalf("rollback failure not reported: %v", err)
	}
	if !tx.matchesFiles(tx.live(), tx.plan.Next, true) || !tx.matchesFiles(tx.prior(), tx.plan.Previous, false) ||
		tx.absent(tx.journal()) || !tx.absent(tx.rejected()) {
		t.Fatal("registered service path, verified backup or retryable journal lost")
	}
	blocked = false
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	verifyFilterBaseline(t, tx)
}

func TestManagedFilterVersionRequiresMatchingFilesAndNoPendingUpdate(t *testing.T) {
	tx, _ := filterTransactionFixture(t, nil)
	legacy := tx.plan.Previous
	if got := tx.installedVersion(legacy); got != legacy.Version {
		t.Fatalf("known marker-less package not identified: %q", got)
	}
	engine := filepath.Join(tx.live(), "ProxiFyre.exe")
	old, err := os.ReadFile(engine)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engine, []byte("different engine"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := tx.installedVersion(legacy); got != "" {
		t.Fatalf("legacy directory name was mistaken for a verified version: %s", got)
	}
	if err := os.WriteFile(engine, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.activate(); err != nil {
		t.Fatal(err)
	}
	if got := tx.installedVersion(legacy); got != "" {
		t.Fatalf("unfinished update was shown as already installed: %s", got)
	}
	if err := tx.commit(); err != nil {
		t.Fatal(err)
	}
	if got := tx.installedVersion(legacy); got != tx.plan.Next.Version {
		t.Fatalf("committed 2.11.0 at the original executable path was not identified: %q", got)
	}
}
