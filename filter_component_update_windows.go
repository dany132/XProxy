//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const filterUpdatePrivateSD = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func managedFilterRoot() (string, error) {
	// appUpdateBasePath derives real Program Files x64 from the operating
	// system and rejects network drives and any reparse-point ancestor.
	base, err := appUpdateBasePath()
	if err != nil {
		return "", err
	}
	root := filepath.Join(filepath.Dir(base), "XProxy")
	if !strings.EqualFold(filepath.Clean(protectedDir()), root) || !nonReparse(root, true) {
		return "", fmt.Errorf("не подтверждена защищённая папка XProxy для обновления ProxiFyre")
	}
	return root, nil
}

func filterUpdatePrivateDir(path string, create bool) error {
	var expected uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(filterUpdatePrivateSD))), 1, uintptr(unsafe.Pointer(&expected)), 0)
	if ok == 0 || expected == 0 {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(expected)
	if create {
		attr := syscall.SecurityAttributes{SecurityDescriptor: expected}
		attr.Length = uint32(unsafe.Sizeof(attr))
		ok, _, err := kernel.NewProc("CreateDirectoryW").Call(uintptr(unsafe.Pointer(utf(path))), uintptr(unsafe.Pointer(&attr)))
		if ok == 0 {
			return err
		}
	}
	if !nonReparse(path, true) {
		return fmt.Errorf("каталог ProxiFyre не является обычной локальной папкой")
	}
	var actual uintptr
	code, _, _ := appUpdateSecurity.NewProc("GetNamedSecurityInfoW").Call(
		uintptr(unsafe.Pointer(utf(path))), 1, 0x5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&actual)))
	if code != 0 || actual == 0 {
		return fmt.Errorf("не удалось проверить права каталога ProxiFyre")
	}
	defer kernel.NewProc("LocalFree").Call(actual)
	owner, dacl, protected := appUpdateACLParts(actual)
	wantOwner, wantDACL, _ := appUpdateACLParts(expected)
	if owner == 0 || wantOwner == 0 || !protected || !bytes.Equal(dacl, wantDACL) {
		return fmt.Errorf("каталог ProxiFyre не защищён от записи обычными пользователями")
	}
	ok, _, _ = appUpdateSecurity.NewProc("EqualSid").Call(owner, wantOwner)
	if ok == 0 {
		return fmt.Errorf("неверный владелец каталога ProxiFyre")
	}
	return nil
}

func managedFilterExactImage(root string, s service) bool {
	exe := filepath.Join(root, managedFilterDirName, "ProxiFyre.exe")
	return strings.EqualFold(s.PathName, "\""+exe+"\"")
}

func filterComponentMove(old, next string) error {
	// Same parent, atomic and no overwrite. Flush the move before the next
	// filesystem operation so the journal is sufficient across process loss.
	ok, _, err := kernel.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(utf(old))),
		uintptr(unsafe.Pointer(utf(next))), 8 /* MOVEFILE_WRITE_THROUGH */)
	if ok == 0 {
		return err
	}
	return nil
}

func newFilterComponentUpdate(root string) *filterComponentUpdate {
	return &filterComponentUpdate{
		root: root, node: nonReparse, write: atomicWrite, move: filterComponentMove,
		secure: func(path string) error { return filterUpdatePrivateDir(path, false) },
		ready: func(stopped bool) error {
			actual, err := managedFilterRoot()
			if err != nil || !strings.EqualFold(root, actual) {
				return fmt.Errorf("папка XProxy изменилась во время обновления ProxiFyre")
			}
			s, present, err := inspectService(svcName)
			if err != nil || !present || !managedFilterExactImage(root, s) || s.StartMode != "Manual" {
				return fmt.Errorf("служба ProxiFyre не принадлежит штатной установке XProxy или была изменена")
			}
			if !stopped && s.State != "Running" && s.State != "Stopped" {
				return fmt.Errorf("служба ProxiFyre находится в переходном состоянии")
			}
			if stopped {
				if s.State != "Stopped" {
					return fmt.Errorf("не удалось подтвердить остановку службы ProxiFyre")
				}
				if _, err := os.Lstat(journalPath()); !os.IsNotExist(err) {
					return fmt.Errorf("сначала завершите восстановление прежней конфигурации ProxiFyre")
				}
			}
			return nil
		},
	}
}

func managedFilterVersionForUpdate(s service) (string, bool) {
	root, err := managedFilterRoot()
	if err != nil || !managedFilterExactImage(root, s) {
		return "", false
	}
	u := newFilterComponentUpdate(root)
	legacy := fullFilterLegacyPackage
	if legacy.Version != embeddedFilterVersion || legacy.Archive != dependencies.filter.sha256 {
		legacy = filterComponentIdentity{}
	}
	return u.installedVersion(legacy), true
}

func checkManagedFilterCompatibility(target string) error {
	return checkManagedFilterCompatibilityContext(context.Background(), target)
}

func checkManagedFilterCompatibilityContext(ctx context.Context, target string) (err error) {
	observe := componentLifecycle(ctx)
	reason := diagUpdateDriverBlocked
	defer func() {
		if err == nil {
			if target == externalFilterToVersion {
				reason = diagUpdateVerified
			} else {
				// A known driver is not certification of an unknown release.
				reason = diagUpdateUnavailable
			}
		}
		observe.emit(diagUpdateManagedFilter, diagUpdateCompatibility, reason)
	}()
	// The driver is managed separately. Never silently uninstall or alter it.
	driver, present, err := inspectService(driverName)
	if err != nil {
		return fmt.Errorf("не удалось прочитать состояние драйвера Windows Packet Filter")
	}
	if !present || driver.StartMode == "Disabled" {
		return fmt.Errorf("сначала отдельно настройте драйвер Windows Packet Filter")
	}
	// The official 2.11.0 release checks 3.6.1 <= NDISRD < 4.0, and a
	// closed set of x64 runtime DLLs. Do not extrapolate these constraints
	// to other releases that may have a different published floor.
	if target != externalFilterToVersion {
		return nil
	}
	sys, err := externalFilterSystemDir()
	if err != nil {
		return fmt.Errorf("не удалось подтвердить системный каталог драйвера Windows Packet Filter")
	}
	path := filepath.Join(sys, "drivers", "ndisrd.sys")
	image := strings.TrimSpace(driver.PathName)
	if len(image) >= 2 && image[0] == '"' && image[len(image)-1] == '"' {
		image = image[1 : len(image)-1]
	}
	if !(appSpecialNDISImage(image, path) || strings.EqualFold(image, `\??\`+path) ||
		strings.EqualFold(image, `%SystemRoot%\System32\drivers\ndisrd.sys`)) ||
		!nonReparse(filepath.Dir(path), true) || !nonReparse(path, false) {
		return fmt.Errorf("не подтверждён системный файл драйвера Windows Packet Filter")
	}
	version, _ := componentNativeVersions(path)
	if issue := filter211DriverIssue(version); issue != "" {
		return fmt.Errorf("%s", issue)
	}
	reason = diagUpdateRuntimeBlocked
	net, found, err := browserProxyPolicyDWORD(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, "Release")
	if err != nil || !found || net < 461808 {
		return fmt.Errorf("для ProxiFyre 2.11.0 нужна .NET Framework 4.7.2 или новее")
	}
	for _, name := range []string{"ucrtbase.dll", "msvcp140.dll", "msvcp140_atomic_wait.dll", "vcruntime140.dll", "vcruntime140_1.dll"} {
		path := filepath.Join(sys, name)
		if nonReparse(path, false) {
			file, _ := componentNativeVersions(path)
			if name == "ucrtbase.dll" || filterVersionAtLeast(file, [4]uint32{14, 44, 35211, 0}) {
				continue
			}
		}
		return fmt.Errorf("для ProxiFyre 2.11.0 нужен полный комплект Microsoft Visual C++ x64 14.44.35211 или новее")
	}
	return nil
}

func stageFilterComponentUpdate(u componentUpdate) (*filterComponentUpdate, error) {
	return stageFilterComponentUpdateContext(context.Background(), u)
}

func stageFilterComponentUpdateContext(ctx context.Context, u componentUpdate) (_ *filterComponentUpdate, preparationErr error) {
	root, err := managedFilterRoot()
	if err != nil {
		return nil, err
	}
	tx := newFilterComponentUpdate(root)
	if !tx.absent(tx.journal()) {
		return nil, fmt.Errorf("сначала восстановите незавершённое обновление ProxiFyre")
	}
	if err := tx.ready(false); err != nil {
		return nil, err
	}
	if err := checkManagedFilterCompatibilityContext(ctx, u.Latest); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	if !nonReparse(tx.live(), true) {
		return nil, fmt.Errorf("не подтверждён локальный каталог установленного ProxiFyre")
	}
	previous, err := tx.marker(tx.live())
	if os.IsNotExist(err) {
		base, err := dependencyPayload(ctx, dependencies.filter, filterArchive)
		if err != nil {
			return nil, fmt.Errorf("не удалось подтвердить штатный пакет ProxiFyre для отката: %w", err)
		}
		files, err := readManagedFilterZIP(base)
		if err != nil {
			return nil, fmt.Errorf("не удалось проверить состав штатного пакета ProxiFyre: %w", err)
		}
		previous = identifyFilterPackage(embeddedFilterVersion, base, files)
	} else if err != nil {
		return nil, err
	}
	if previous.Version != u.Current || !tx.matchesFiles(tx.live(), previous, false) {
		return nil, fmt.Errorf("текущая установка ProxiFyre не совпала с проверенной поставкой; файлы не изменены")
	}

	// Overview may display an MSI from the release. Never run or install it.
	// Resolve the exact official ZIP; reject any change to the offered version.
	if !validFilterZipMetadata(u) {
		if !u.Found || !u.FilterZIPReady {
			return nil, fmt.Errorf("для установки нужен официальный архив ProxiFyre Windows x64 с SHA-256")
		}
		offer, err := officialFilterZip(ctx, githubComponentClient(false), previous.Version)
		if err != nil {
			return nil, err
		}
		if !offer.Found || offer.Latest != u.Latest {
			return nil, fmt.Errorf("релиз ProxiFyre изменился; сначала повторите проверку компонентов")
		}
		u = offer
	}
	b, err := fetchVerifiedFilterZip(ctx, githubComponentClient(true), u)
	if err != nil {
		return nil, err
	}
	observe := componentLifecycle(ctx)
	observe.emit(diagUpdateManagedFilter, diagUpdatePackageVerify, diagUpdateStarted)
	defer func() {
		observe.finish(diagUpdateManagedFilter, diagUpdatePackageVerify, diagUpdateVerified, preparationErr)
	}()
	files, err := readManagedFilterZIP(b)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tx.plan = filterComponentPlan{Token: id(), Previous: previous, Next: identifyFilterPackage(u.Latest, b, files)}
	if err := filterUpdatePrivateDir(tx.control(), tx.absent(tx.control())); err != nil {
		return nil, fmt.Errorf("не удалось защитить журнал ProxiFyre: %w", err)
	}
	if !tx.plan.valid() || filterUpdatePrivateDir(tx.stage(), true) != nil {
		return nil, fmt.Errorf("не удалось создать защищённую папку ProxiFyre")
	}
	if err := tx.saveStage(files); err != nil {
		tx.discard()
		return nil, err
	}
	return tx, nil
}

// A manual SCM removal does not invalidate a previously verified package.
// Register it again without replacing its files or losing version provenance.
func stageFilterForServiceRegistration(dir string) error {
	if filterComponentUpdatePending() {
		return fmt.Errorf("сначала завершите восстановление обновления ProxiFyre")
	}
	if _, err := os.Lstat(filepath.Join(dir, filterComponentMarker)); os.IsNotExist(err) {
		return stageFilter(dir)
	} else if err != nil {
		return fmt.Errorf("не удалось проверить установленную версию ProxiFyre: %w", err)
	}
	root, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(dir, filepath.Join(root, managedFilterDirName)) || !nonReparse(dir, true) {
		return fmt.Errorf("не подтверждён локальный каталог обновлённого ProxiFyre")
	}
	tx := newFilterComponentUpdate(root)
	m, err := tx.marker(dir)
	if err != nil || !tx.matchesFiles(dir, m, true) {
		return fmt.Errorf("пакет обновлённого ProxiFyre отличается от проверенного; файлы оставлены без изменений")
	}
	return nil
}

func filterComponentUpdatePending() bool {
	_, err := os.Lstat(filterUpdateJournalPath(protectedDir()))
	return !os.IsNotExist(err)
}

func recoverFilterComponentUpdate() error {
	if !filterComponentUpdatePending() {
		return nil
	}
	root, err := managedFilterRoot()
	if err != nil {
		return err
	}
	tx := newFilterComponentUpdate(root)
	tx.plan, err = tx.readPlan()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	err = tx.rollback()
	if err == nil {
		tx.discard()
	}
	return err
}
