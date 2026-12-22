//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

type appLegacyProfileOutcome string

const (
	appLegacyProfileUnknown  appLegacyProfileOutcome = "Профили XProxy: очистка не подтверждена."
	appLegacyProfileAbsent   appLegacyProfileOutcome = "Профили XProxy: не найдены."
	appLegacyProfileRemoved  appLegacyProfileOutcome = "Профили XProxy: удалены."
	appLegacyProfileRetained appLegacyProfileOutcome = "Профили XProxy: сохранены."
)

var errLegacyCleanupProfileRemaining = errors.New("Очистка локальных данных XProxy не подтверждена: известные данные профиля сохранены")

type appLegacyProfileInventory struct {
	items   []appFullUninstallCoreItem
	known   int
	primary bool
}

type appLegacyProfileOps struct {
	guard, disarmStartup func() error
	scan                 func() (appLegacyProfileInventory, error)
	remove               func(appFullUninstallCoreItem) error
}

// Accept case aliases only for the existing ASCII allowlist. On an NTFS
// directory with case sensitivity enabled, the canonical production lookup
// and actual leaf must still resolve to the same verified file identity.
func appLegacyProfileCanonicalLeaf(name string) string {
	for i := range len(name) {
		if name[i] >= 128 {
			return ""
		}
	}
	name = strings.ToLower(name)
	if appFullUninstallCoreLocalFile(name) {
		return name
	}
	return ""
}

func appLegacyProfileScan(p appFullUninstallCorePaths) (appLegacyProfileInventory, error) {
	var out appLegacyProfileInventory
	h, dir, closeAll, err := appFullUninstallCoreOpenAccess(p.local, true, false, true, false)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer closeAll()
	if err := appLegacyCleanupProfileOwner(h, p.sid); err != nil {
		return out, err
	}
	entries, err := os.ReadDir(p.local)
	if err != nil {
		return out, err
	}
	folded := make(map[string]int)
	for _, e := range entries {
		if leaf := appLegacyProfileCanonicalLeaf(e.Name()); leaf != "" {
			folded[leaf]++
		}
	}
	for _, e := range entries {
		leaf := appLegacyProfileCanonicalLeaf(e.Name())
		if leaf == "" {
			continue
		}
		out.known++
		// A retained automatic profile snapshot can restore credentials and
		// rules even if the primary file has gone. Do not report the profiles
		// absent/removed while that snapshot survives.
		isProfile := leaf == "profiles.dpapi" || leaf == "profiles.previous.dpapi" ||
			leaf == "profiles.rejected.dpapi" || leaf == "settings.pre-update.dpapi"
		out.primary = out.primary || isProfile
		if folded[leaf] != 1 {
			continue
		}
		path := filepath.Join(p.local, e.Name())
		if appLegacyCleanupCheckProfileOwner(path, false, p.sid) != nil {
			continue
		}
		item, err := appFullUninstallCoreCapture(path, false)
		if err != nil {
			continue
		}
		canonical, err := appFullUninstallCoreCapture(filepath.Join(p.local, leaf), false)
		if err != nil || item.info != canonical.info {
			continue
		}
		item.ownerSID = p.sid
		if isProfile {
			out.items = append([]appFullUninstallCoreItem{item}, out.items...)
		} else {
			out.items = append(out.items, item)
		}
	}
	if len(entries) > 0 && len(out.items) == len(entries) {
		out.items = append(out.items, appFullUninstallCoreItem{
			path: p.local, dir: true, info: appFullUninstallCoreIdentity(dir, true), ownerSID: p.sid,
		})
	}
	return out, nil
}

// Operate on the verified current user's profile only, before any vendor
// network prefetch or machine-wide removal. The outer caller holds both idle
// locks throughout. Recovery files are not cleanup targets.
func appLegacyProfileExecute(ops appLegacyProfileOps) (appLegacyProfileOutcome, error) {
	if err := ops.guard(); err != nil {
		return appLegacyProfileUnknown, err
	}
	before, err := ops.scan()
	if err != nil {
		return appLegacyProfileUnknown, err
	}
	if before.known == 0 {
		return appLegacyProfileAbsent, nil
	}
	retained := appLegacyProfileUnknown
	if before.primary {
		retained = appLegacyProfileRetained
	}
	if len(before.items) == 0 {
		return retained, errLegacyCleanupProfileRemaining
	}
	if err = ops.disarmStartup(); err != nil {
		return retained, err
	}
	if err = ops.guard(); err != nil {
		return appLegacyProfileUnknown, err
	}
	fresh, err := ops.scan()
	if err != nil {
		return appLegacyProfileUnknown, err
	}
	if !reflect.DeepEqual(fresh, before) {
		return appLegacyProfileUnknown, errors.New("Локальные данные профиля XProxy изменились; повторите очистку")
	}
	var deletionErr error
	for _, item := range before.items {
		if err := ops.guard(); err != nil {
			return appLegacyProfileUnknown, err
		}
		if err := ops.remove(item); err != nil {
			deletionErr = err
			break
		}
	}
	if err := ops.guard(); err != nil {
		return appLegacyProfileUnknown, errors.Join(deletionErr, err)
	}
	after, err := ops.scan()
	if err != nil {
		return appLegacyProfileUnknown, errors.Join(deletionErr, err)
	}
	status := appLegacyProfileAbsent
	if after.primary {
		status = appLegacyProfileRetained
	} else if before.primary {
		status = appLegacyProfileRemoved
	}
	if after.known != 0 {
		if !before.primary && !after.primary {
			status = appLegacyProfileUnknown
		}
		return status, errors.Join(errLegacyCleanupProfileRemaining, deletionErr)
	}
	return status, deletionErr
}

func appLegacyProfileDisarmStartup(sid string) error {
	// ConfirmTask validates the exact task name, action, principal and
	// single logon trigger; a foreign or unrecognized task is not modified.
	// Enabled but already launched is also unsafe, even while we own the
	// XProxy idle mutex. Recheck the instances after disabling in place.
	b, err := appFullUninstallCoreStartupPS(sid,
		"$stage = 'validate'\n"+
			"if ($task -and $task.GetInstances(0).Count -ne 0) { throw 'XProxy startup is running' }\n"+
			startupPSDisable+
			"if ($task -and $task.GetInstances(0).Count -ne 0) { throw 'XProxy startup is running' }\n"+
			"'off'\n")
	if err != nil || strings.TrimSpace(string(b)) != "off" {
		return errors.New("Перед очисткой профиля не удалось подтвердить, что автозапуск XProxy отключён и не выполняется")
	}
	return nil
}

func appLegacyProfileGuard(want appFullUninstallCorePaths) error {
	now, err := appLegacyCleanupCorePaths()
	if err != nil {
		return err
	}
	if now != want {
		return errStartupIdentityMismatch
	}
	return appFullUninstallCoreBlockJournal(filepath.Join(now.local, "browser-proxy-recovery.dpapi"),
		filepath.Join(now.root, "session.json"), filterUpdateJournalPath(now.root), externalFilterJournal(now.root))
}

func appLegacyCleanupRunProfileThenMachine(profiles func() (appLegacyProfileOutcome, error), machine func() (string, error)) (appLegacyProfileOutcome, string, error) {
	outcome, err := profiles()
	if err != nil {
		return outcome, "", err
	}
	text, err := machine()
	return outcome, text, err
}
