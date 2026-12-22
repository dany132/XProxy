//go:build windows

package main

import (
	"bytes"
	"context"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	driverName        = "NDISRD"
	idCheckComponents = 224
)

var scm = syscall.NewLazyDLL("advapi32.dll")
var lastComponentCheck time.Time
var componentWarning string

type scmConfig struct {
	serviceType, startType, errorControl uint32
	binaryPath, loadOrderGroup           *uint16
	tagID                                uint32
	dependencies, startName, displayName *uint16
}

func inspectService(name string) (service, bool, error) {
	manager, _, err := scm.NewProc("OpenSCManagerW").Call(0, 0, 1)
	if manager == 0 {
		return service{}, false, err
	}
	closeService := scm.NewProc("CloseServiceHandle")
	defer closeService.Call(manager)
	handle, _, err := scm.NewProc("OpenServiceW").Call(manager, uintptr(unsafe.Pointer(utf(name))), 0x05)
	if handle == 0 {
		if errors.Is(err, syscall.Errno(1060)) {
			return service{}, false, nil
		}
		return service{}, false, err
	}
	defer closeService.Call(handle)
	var status [7]uint32
	ok, _, err := scm.NewProc("QueryServiceStatus").Call(handle, uintptr(unsafe.Pointer(&status[0])))
	if ok == 0 {
		return service{}, false, err
	}
	query := scm.NewProc("QueryServiceConfigW")
	var size uint32
	_, _, err = query.Call(handle, 0, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 || !errors.Is(err, syscall.Errno(122)) {
		return service{}, false, err
	}
	buffer := make([]uintptr, (int(size)+int(unsafe.Sizeof(uintptr(0)))-1)/int(unsafe.Sizeof(uintptr(0))))
	base := unsafe.Pointer(&buffer[0])
	capacity := size
	ok, _, err = query.Call(handle, uintptr(base), uintptr(capacity), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return service{}, false, err
	}
	c := (*scmConfig)(base)
	startModes := [...]string{"Boot", "System", "Auto", "Manual", "Disabled"}
	states := [...]string{"Unknown", "Stopped", "Start Pending", "Stop Pending", "Running", "Continue Pending", "Pause Pending", "Paused"}
	m, state := "Unknown", "Unknown"
	if int(c.startType) < len(startModes) {
		m = startModes[c.startType]
	}
	if int(status[1]) < len(states) {
		state = states[status[1]]
	}
	readSCMString := func(value *uint16) string {
		ptr, begin := uintptr(unsafe.Pointer(value)), uintptr(base)
		if ptr >= begin && ptr < begin+uintptr(capacity) {
			return syscall.UTF16ToString(unsafe.Slice(value, int(begin+uintptr(capacity)-ptr)/2))
		}
		return ""
	}
	result := service{State: state, StartMode: m, PathName: readSCMString(c.binaryPath),
		DisplayName: readSCMString(c.displayName), Win32ExitCode: status[3], ServiceExitCode: status[4]}
	runtime.KeepAlive(buffer)
	return result, true, nil
}

type filterCheck struct {
	filter, driver               service
	filterPresent, driverPresent bool
	filterImageProblem           error
}

func readFilterCheck() (filterCheck, error) {
	var c filterCheck
	var err error
	c.filter, c.filterPresent, err = inspectService(svcName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	if c.filterPresent {
		_, c.filterImageProblem = serviceConfig(c.filter)
	}
	c.driver, c.driverPresent, err = inspectService(driverName)
	if err != nil {
		return c, fmt.Errorf("Не удалось проверить драйвер Windows Packet Filter: %w", err)
	}
	return c, nil
}

const filterBootstrapReadyDir = "filter-bootstrap-repair-ready"

func ownsBootstrapFilter(root string, s service) bool {
	return managedFilterExactImage(root, s) && s.DisplayName == "XProxy Network Filter"
}

// Only managed installations are eligible for automatic repair. Missing files
// and failed identity checks are findings; an unsafe path or denied read is a
// blocker, not permission to replace a different installation.
func managedFilterPackageProblem(root string) (repair bool, problem error) {
	tx := newFilterComponentUpdate(root)
	dir := tx.live()
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return true, fmt.Errorf("Каталог штатного ProxiFyre отсутствует")
	} else if err != nil || !nonReparse(dir, true) {
		return false, fmt.Errorf("Не удалось подтвердить штатный каталог ProxiFyre")
	}
	marker := filepath.Join(dir, filterComponentMarker)
	if _, err := os.Lstat(marker); err == nil {
		if !nonReparse(marker, false) || tx.secure(dir) != nil {
			return false, fmt.Errorf("Права или тип записи установленного ProxiFyre не подтверждены")
		}
		if m, err := tx.marker(dir); err != nil || !tx.matchesFiles(dir, m, true) {
			return true, fmt.Errorf("Файлы штатного ProxiFyre не совпали с ранее проверенным пакетом")
		}
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("Не удалось проверить запись установленного ProxiFyre")
	}
	// A legacy 2.10.1 installation has no marker. Look for actual missing,
	// unreadable or malformed members, without fetching a ZIP to check status.
	for _, name := range filterManagedFiles {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return true, fmt.Errorf("В штатном ProxiFyre отсутствует %s", name)
		}
		if err != nil || !nonReparse(path, false) {
			return false, fmt.Errorf("Не удалось подтвердить файл штатного ProxiFyre: %s", name)
		}
		if info.Size() <= 0 || info.Size() > maxFilterMemberBytes {
			return true, fmt.Errorf("Файл штатного ProxiFyre повреждён: %s", name)
		}
	}
	exe, err := pe.Open(filepath.Join(dir, "ProxiFyre.exe"))
	if errors.Is(err, os.ErrPermission) {
		return false, fmt.Errorf("Windows отказала в чтении штатного ProxiFyre.exe")
	}
	if err != nil {
		return true, fmt.Errorf("Штатный ProxiFyre.exe повреждён или недоступен")
	}
	_ = exe.Close()
	return false, nil
}

func filterConnectRepairPlan(c filterCheck) (bool, error) {
	if !c.filterPresent {
		return false, nil // Initial registration follows the existing setup prompt.
	}
	root, rootErr := managedFilterRoot()
	owned := rootErr == nil && ownsBootstrapFilter(root, c.filter)
	if c.filterImageProblem != nil && (!owned || !errors.Is(c.filterImageProblem, errFilterServiceImageMissing)) {
		return false, c.filterImageProblem
	}
	if !owned {
		return false, nil
	}
	repair, problem := managedFilterPackageProblem(root)
	if problem == nil {
		return false, nil
	}
	if repair && c.filter.State == "Stopped" && c.filter.StartMode == "Manual" {
		return true, nil
	}
	return false, problem
}

func bootstrapTrustedSID(sid []byte) bool {
	// S-1-5-18 (SYSTEM) and S-1-5-32-544 (built-in Administrators).
	return bytes.Equal(sid, []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}) ||
		bytes.Equal(sid, []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0})
}

func bootstrapACLIsPrivate(acl []byte) bool {
	// File and directory write/append/EA/delete-child/attribute rights, plus
	// DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED and generic write/all.
	const write = 0x00000156 | 0x000d0000 | 0x02000000 | 0x50000000
	if len(acl) < 8 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return false
		}
		size := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if size < 16 || off+size > len(acl) {
			return false
		}
		switch acl[off] {
		case 0: // ACCESS_ALLOWED_ACE: ordinary read-only grants are fine.
			if binary.LittleEndian.Uint32(acl[off+4:off+8])&write != 0 && !bootstrapTrustedSID(acl[off+8:off+size]) {
				return false
			}
		case 1: // ACCESS_DENIED_ACE never grants permission.
		default:
			return false
		}
		off += size
	}
	return true
}

func bootstrapRootPrivate(owner uintptr, acl []byte, protected bool) bool {
	return protected && bootstrapOwnerTrusted(owner) && bootstrapACLIsPrivate(acl)
}

func bootstrapOwnerTrusted(owner uintptr) bool {
	if owner == 0 {
		return false
	}
	n, _, _ := appUpdateSecurity.NewProc("GetLengthSid").Call(owner)
	return (n == 12 || n == 16) && bootstrapTrustedSID(unsafe.Slice((*byte)(unsafe.Pointer(owner)), int(n)))
}

func verifyBootstrapFilterRoot(root string) error {
	var descriptor uintptr
	code, _, _ := appUpdateSecurity.NewProc("GetNamedSecurityInfoW").Call(
		uintptr(unsafe.Pointer(utf(root))), 1, 0x5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&descriptor)))
	if code != 0 || descriptor == 0 {
		return fmt.Errorf("Не удалось подтвердить права защищённой папки XProxy (код Windows %d)", code)
	}
	defer kernel.NewProc("LocalFree").Call(descriptor)
	if bootstrapRootPrivate(appUpdateACLParts(descriptor)) {
		return nil
	}
	return fmt.Errorf("Папка XProxy допускает неподтверждённое изменение прав или запись без повышения. Обратитесь к администратору; файлы и журналы сохранены")
}

func legacyBootstrapACL(acl, currentUser []byte) bool {
	// Recognize only one exact harmless-to-tighten legacy layout: SYSTEM
	// and built-in Administrators with inherited FullControl, plus the
	// explicitly granted FullControl of the current account. No other ACE.
	if len(acl) < 8 || len(currentUser) < 8 || bootstrapTrustedSID(currentUser) ||
		binary.LittleEndian.Uint16(acl[4:6]) != 3 {
		return false
	}
	var system, admins, user int
	for off, i := 8, 0; i < 3; i++ {
		if off > len(acl)-8 || acl[off] != 0 {
			return false
		}
		size := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if size < 16 || off+size > len(acl) || binary.LittleEndian.Uint32(acl[off+4:off+8]) != 0x001f01ff {
			return false
		}
		sid := acl[off+8 : off+size]
		switch {
		case bootstrapTrustedSID(sid) && acl[off+1] == 3:
			if len(sid) == 12 {
				system++
			} else {
				admins++
			}
		case bytes.Equal(sid, currentUser) && (acl[off+1] == 0 || acl[off+1] == 3):
			user++
		default:
			return false
		}
		off += size
	}
	return system == 1 && admins == 1 && user == 1
}

func currentBootstrapUserSID() ([]byte, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil || u.User.Sid == nil {
		return nil, fmt.Errorf("Не удалось подтвердить текущую учётную запись Windows")
	}
	n, _, _ := appUpdateSecurity.NewProc("GetLengthSid").Call(uintptr(unsafe.Pointer(u.User.Sid)))
	if n < 8 || n > 68 {
		return nil, fmt.Errorf("Не удалось проверить SID текущей учётной записи Windows")
	}
	id := append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(u.User.Sid)), int(n))...)
	runtime.KeepAlive(u)
	return id, nil
}

func openBootstrapRootForACL(root string) (syscall.Handle, error) {
	const readControl, writeDACL, readAttributes = 0x20000, 0x40000, 0x80
	const backupSemantics, openReparsePoint = 0x02000000, 0x00200000
	// Do not share DELETE: hold the exact directory throughout recognition
	// and migration. Never follow a final reparse point.
	h, err := syscall.CreateFile(utf(root), readControl|writeDACL|readAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil, syscall.OPEN_EXISTING, backupSemantics|openReparsePoint, 0)
	if err != nil {
		return 0, err
	}
	var info syscall.ByHandleFileInformation
	path := make([]uint16, 32768)
	n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0)
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&0x10 == 0 ||
		info.FileAttributes&(0x400|0x40) != 0 || n == 0 || n >= uintptr(len(path)) ||
		!strings.EqualFold(strings.TrimPrefix(syscall.UTF16ToString(path[:n]), "\\\\?\\"), root) {
		_ = syscall.CloseHandle(h)
		return 0, fmt.Errorf("Не удалось подтвердить точную системную папку XProxy по дескриптору")
	}
	return h, nil
}

func bootstrapRootSecurity(h syscall.Handle) (uintptr, error) {
	var sd uintptr
	code, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(
		uintptr(h), 1, 0x5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if code != 0 || sd == 0 {
		return 0, fmt.Errorf("Не удалось проверить защищённые права XProxy (код Windows %d)", code)
	}
	return sd, nil
}

func migrateConfirmedBootstrapRoot(root string, expected service) error {
	// This function is called only from the user's explicitly confirmed
	// Connect repair, not by startup, package checks or background recovery.
	s, present, err := inspectService(svcName)
	if err != nil || !present || !ownsBootstrapFilter(root, s) || !strings.EqualFold(s.PathName, expected.PathName) ||
		s.State != "Stopped" || s.StartMode != "Manual" || hasJournal() || anyFilterComponentUpdatePending() {
		return fmt.Errorf("Не подтверждена остановленная штатная служба; права XProxy не изменены")
	}
	userSID, err := currentBootstrapUserSID()
	if err != nil {
		return err
	}
	h, err := openBootstrapRootForACL(root)
	if err != nil {
		return fmt.Errorf("Не удалось проверить папку XProxy: %w", err)
	}
	defer syscall.CloseHandle(h)
	return tightenLegacyBootstrapACL(h, userSID)
}

func tightenLegacyBootstrapACL(h syscall.Handle, userSID []byte) error {
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, protected := appUpdateACLParts(sd)
	if bootstrapRootPrivate(owner, acl, protected) {
		return nil
	}
	if !protected || !bootstrapOwnerTrusted(owner) || !legacyBootstrapACL(acl, userSID) {
		return fmt.Errorf("Права папки XProxy не совпали с известной старой схемой; они не изменены")
	}
	var desired uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(filterUpdatePrivateSD))), 1, uintptr(unsafe.Pointer(&desired)), 0)
	if ok == 0 || desired == 0 {
		return fmt.Errorf("Не удалось подготовить безопасные права XProxy: %w", err)
	}
	defer kernel.NewProc("LocalFree").Call(desired)
	_, target, _ := appUpdateACLParts(desired)
	if len(target) == 0 {
		return fmt.Errorf("Не удалось подготовить защищённый список доступа XProxy")
	}
	fresh, err := bootstrapRootSecurity(h)
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(fresh)
	freshOwner, freshACL, freshProtected := appUpdateACLParts(fresh)
	if !freshProtected || !bootstrapOwnerTrusted(freshOwner) || !bytes.Equal(acl, freshACL) {
		return fmt.Errorf("Права папки XProxy изменились; они не перезаписаны")
	}
	code, _, _ := appUpdateSecurity.NewProc("SetSecurityInfo").Call(uintptr(h), 1, 0x80000004, 0, 0,
		uintptr(unsafe.Pointer(&target[0])), 0) // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
	if code != 0 {
		return fmt.Errorf("Не удалось защитить штатную папку XProxy (код Windows %d)", code)
	}
	verified, err := bootstrapRootSecurity(h)
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(verified)
	if !bootstrapRootPrivate(appUpdateACLParts(verified)) {
		return fmt.Errorf("Не удалось подтвердить защищённые права после миграции")
	}
	return nil
}

func bootstrapFilterGuard(root string, expected *service) error {
	actual, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(root, actual) || anyFilterComponentUpdatePending() || hasJournal() {
		return fmt.Errorf("Сначала завершите восстановление прежнего сеанса или обновления ProxiFyre")
	}
	if err := verifyBootstrapFilterRoot(root); err != nil {
		return err
	}
	s, present, err := inspectService(svcName)
	if err != nil {
		return fmt.Errorf("Не удалось проверить службу ProxiFyre: %w", err)
	}
	if expected == nil {
		if present {
			return fmt.Errorf("Появилась другая служба ProxiFyre; её файлы не изменены")
		}
		return nil
	}
	if !present || !ownsBootstrapFilter(root, s) || s.State != "Stopped" || s.StartMode != "Manual" ||
		!strings.EqualFold(s.PathName, expected.PathName) {
		return fmt.Errorf("Служба ProxiFyre изменилась или не принадлежит XProxy; её файлы не изменены")
	}
	return nil
}

// An absent live directory is not an excuse to drop either recovery record.
// If an update is pending, restore only an independently confirmed prior
// package whose config matches the original session snapshot byte for byte.
func restoreMissingManagedFilterDirectory(s service, session journal, rawSession []byte) (string, error) {
	root, err := managedFilterRoot()
	if err != nil || !ownsBootstrapFilter(root, s) || s.State != "Stopped" || s.StartMode != "Manual" {
		return "", errFilterServiceImageMissing
	}
	tx := newFilterComponentUpdate(root)
	config := filepath.Join(tx.live(), filterConfigFile)
	if !tx.absent(tx.live()) {
		return "", errFilterServiceImageMissing
	}
	if !strings.EqualFold(config, session.ConfigPath) || !filterComponentHash.MatchString(session.NewHash) ||
		len(session.Old) > 16<<20 || !session.OldExists && len(session.Old) != 0 {
		return "", fmt.Errorf("Не удалось подтвердить исходную конфигурацию исчезнувшего ProxiFyre; журнал сохранён")
	}
	if err := verifyBootstrapFilterRoot(root); err != nil {
		return "", err
	}
	checkUnchanged := func() error {
		current, present, err := inspectService(svcName)
		liveRecord, readErr := appUpdateReadLocal(journalPath(), 24<<20)
		defer clear(liveRecord)
		if err != nil || !present || !ownsBootstrapFilter(root, current) || current.State != "Stopped" ||
			current.StartMode != "Manual" || !tx.absent(tx.live()) || readErr != nil || !bytes.Equal(liveRecord, rawSession) {
			return fmt.Errorf("Служба или журнал ProxiFyre изменились; восстановление отменено")
		}
		return verifyBootstrapFilterRoot(root)
	}
	baselineMatches := func(dir string) bool {
		b, err := tx.read(filepath.Join(dir, filterConfigFile), 16<<20)
		defer clear(b)
		return session.OldExists && err == nil && bytes.Equal(b, session.Old) ||
			!session.OldExists && os.IsNotExist(err)
	}
	if externalFilterComponentUpdatePending() {
		return "", fmt.Errorf("Обнаружен незавершённый сторонний ProxiFyre; штатные файлы и журналы сохранены")
	}
	if filterComponentUpdatePending() {
		plan, err := tx.readPlan()
		if err != nil {
			return "", fmt.Errorf("Не удалось проверить резервную копию обновления ProxiFyre: %w", err)
		}
		tx.plan = plan
		if !tx.matchesFiles(tx.prior(), plan.Previous, false) || !baselineMatches(tx.prior()) {
			return "", fmt.Errorf("Резервная папка ProxiFyre не совпала с исходной конфигурацией; оба журнала сохранены")
		}
		if err := checkUnchanged(); err != nil {
			return "", err
		}
		fresh, err := tx.readPlan()
		if err != nil || !fresh.matches(plan) || externalFilterComponentUpdatePending() {
			return "", fmt.Errorf("Журнал обновления ProxiFyre изменился; файлы не тронуты")
		}
		if err := filterComponentMove(tx.prior(), tx.live()); err != nil {
			return "", fmt.Errorf("Не удалось вернуть проверенную резервную папку ProxiFyre: %w", err)
		}
		if !tx.matchesFiles(tx.live(), plan.Previous, false) || !baselineMatches(tx.live()) {
			return "", fmt.Errorf("Возвращённая папка ProxiFyre не прошла проверку; оба журнала сохранены")
		}
		return config, nil
	}
	if err := checkUnchanged(); err != nil {
		return "", err
	}
	if !session.OldExists {
		// The original config did not exist, and verified absence is enough.
		// Normal session restoration will remove only its own journal.
		return config, nil
	}
	// There is no update journal. Restore only the connection's config in
	// a fresh private directory; manual Connect can then restore verified binaries.
	stage := filepath.Join(root, "filter-bootstrap-config-"+id())
	if err := filterUpdatePrivateDir(stage, true); err != nil {
		return "", err
	}
	defer func() {
		if nonReparse(stage, true) && filterUpdatePrivateDir(stage, false) == nil {
			_ = os.Remove(filepath.Join(stage, filterConfigFile))
			_ = os.Remove(stage)
		}
	}()
	if err := atomicWrite(filepath.Join(stage, filterConfigFile), session.Old); err != nil {
		return "", err
	}
	if err := checkUnchanged(); err != nil {
		return "", err
	}
	if anyFilterComponentUpdatePending() {
		return "", fmt.Errorf("Появилось незавершённое обновление ProxiFyre; конфигурация не заменена")
	}
	if err := filterComponentMove(stage, tx.live()); err != nil {
		return "", fmt.Errorf("Не удалось вернуть исходную конфигурацию ProxiFyre: %w", err)
	}
	if !baselineMatches(tx.live()) {
		return "", fmt.Errorf("Возвращённая конфигурация ProxiFyre не совпала со слепком; журнал сохранён")
	}
	return config, nil
}

func replaceBootstrapFilter(root, stage, prior string, guard func() error, move func(string, string) error) error {
	live := filepath.Join(root, managedFilterDirName)
	if !strings.EqualFold(filepath.Dir(stage), root) || !strings.EqualFold(filepath.Dir(prior), root) ||
		strings.EqualFold(stage, prior) || strings.EqualFold(stage, live) || strings.EqualFold(prior, live) {
		return fmt.Errorf("Недопустимый путь восстановления штатного ProxiFyre")
	}
	if err := guard(); err != nil {
		return err
	}
	moved := false
	if _, err := os.Lstat(live); err == nil {
		if !nonReparse(live, true) {
			return fmt.Errorf("Каталог штатного ProxiFyre изменился; файлы оставлены на месте")
		}
		if err := move(live, prior); err != nil {
			return fmt.Errorf("Не удалось сохранить прежний каталог ProxiFyre: %w", err)
		}
		moved = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("Не удалось подтвердить прежний каталог ProxiFyre")
	}
	err := guard()
	if err == nil {
		err = move(stage, live)
	}
	if err != nil {
		if moved {
			if restore := move(prior, live); restore != nil {
				return errors.Join(err, fmt.Errorf("Не удалось вернуть прежний каталог ProxiFyre; резервная копия сохранена: %w", restore))
			}
		}
		return fmt.Errorf("Не удалось применить проверенный пакет ProxiFyre: %w", err)
	}
	return nil
}

func readyBootstrapFilterPackage(root string, tx *filterComponentUpdate, identity filterComponentIdentity, files map[string][]byte) (string, error) {
	stage := filepath.Join(root, filterBootstrapReadyDir)
	if !tx.absent(stage) {
		if !tx.matchesFiles(stage, identity, true) {
			return "", fmt.Errorf("Оставшийся после прерывания пакет восстановления ProxiFyre не подтверждён; файлы сохранены")
		}
		return stage, nil
	}
	work := filepath.Join(root, "filter-bootstrap-repair-stage-"+id())
	if err := filterUpdatePrivateDir(work, true); err != nil {
		return "", fmt.Errorf("Не удалось подготовить защищённую папку ProxiFyre: %w", err)
	}
	defer func() {
		// If there was a handled failure before publishing the ready folder,
		// clean only the exact files created by this worker, without recursion.
		if nonReparse(work, true) && filterUpdatePrivateDir(work, false) == nil {
			for _, name := range filterManagedFiles {
				_ = os.Remove(filepath.Join(work, name))
			}
			_ = os.Remove(filepath.Join(work, filterComponentMarker))
			_ = os.Remove(work)
		}
	}()
	for _, name := range filterManagedFiles {
		if err := atomicWrite(filepath.Join(work, name), files[name]); err != nil {
			return "", fmt.Errorf("Не удалось подготовить файл ProxiFyre: %w", err)
		}
	}
	if err := atomicWrite(filepath.Join(work, filterComponentMarker), jsonBytes(identity)); err != nil {
		return "", fmt.Errorf("Не удалось сохранить сведения о пакете ProxiFyre: %w", err)
	}
	if !tx.matchesFiles(work, identity, true) {
		return "", fmt.Errorf("Подготовленный пакет ProxiFyre не прошёл контрольную проверку")
	}
	if err := filterComponentMove(work, stage); err != nil {
		return "", fmt.Errorf("Не удалось сохранить подготовленный пакет ProxiFyre: %w", err)
	}
	return stage, nil
}

// Repair uses the pinned baseline, not a possibly incompatible latest release.
// The confirmed SCM registration is left in place. A complete candidate and its
// copied configuration survive a process exit between the two rename calls.
func stageManagedFilterBootstrap(ctx context.Context, expected *service) error {
	root, err := managedFilterRoot()
	if err != nil {
		return err
	}
	tx := newFilterComponentUpdate(root)
	guard := func() error { return bootstrapFilterGuard(root, expected) }
	if err := guard(); err != nil {
		return err
	}
	if expected == nil {
		// No SCM entry: keep an intact, previously verified installation.
		if m, err := tx.marker(tx.live()); err == nil && tx.matchesFiles(tx.live(), m, true) && !portableNeedsUpdate(m.Version) {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	archive, err := dependencyPayload(ctx, dependencies.filter, filterArchive)
	if err != nil {
		return fmt.Errorf("Не удалось получить штатный пакет ProxiFyre %s: %w", embeddedFilterVersion, err)
	}
	files, err := readManagedFilterZIP(archive)
	if err != nil {
		return fmt.Errorf("Штатный архив ProxiFyre не прошёл проверку состава: %w", err)
	}
	identity := identifyFilterPackage(embeddedFilterVersion, archive, files)
	stage, err := readyBootstrapFilterPackage(root, tx, identity, files)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(tx.live()); err == nil {
		if !nonReparse(tx.live(), true) {
			return fmt.Errorf("Небезопасный путь штатного ProxiFyre; файлы не изменены")
		}
		// If live is already absent after an interruption, keep the already
		// copied original config in the otherwise verified ready directory.
		saved, readErr := tx.read(filepath.Join(tx.live(), filterConfigFile), 16<<20)
		dest := filepath.Join(stage, filterConfigFile)
		if _, e := os.Lstat(dest); e == nil && !nonReparse(dest, false) || e != nil && !os.IsNotExist(e) {
			return fmt.Errorf("Недопустимый тип подготовленной конфигурации ProxiFyre")
		}
		switch {
		case readErr == nil:
			defer clear(saved)
			if err := atomicWrite(dest, saved); err != nil {
				return fmt.Errorf("Не удалось сохранить прежнюю конфигурацию ProxiFyre: %w", err)
			}
		case os.IsNotExist(readErr):
			if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("Не удалось подготовить исходную конфигурацию ProxiFyre: %w", err)
			}
		default:
			return fmt.Errorf("Не удалось безопасно прочитать прежнюю конфигурацию ProxiFyre: %w", readErr)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("Не удалось проверить прежний каталог ProxiFyre")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !tx.matchesFiles(stage, identity, true) {
		return fmt.Errorf("Проверенный пакет ProxiFyre изменился перед установкой")
	}
	prior := filepath.Join(root, "filter-bootstrap-repair-previous-"+id())
	return replaceBootstrapFilter(root, stage, prior, guard, filterComponentMove)
}

func repairManagedFilterBootstrap(ctx context.Context, expected service) error {
	root, err := managedFilterRoot()
	if err != nil {
		return err
	}
	if err := verifyBootstrapFilterRoot(root); err != nil {
		if migrateErr := migrateConfirmedBootstrapRoot(root, expected); migrateErr != nil {
			return errors.Join(err, migrateErr)
		}
	}
	return stageManagedFilterBootstrap(ctx, &expected)
}

func (c filterCheck) disabledNames() []string {
	var names []string
	if c.filterPresent && c.filter.StartMode == "Disabled" {
		names = append(names, "служба ProxiFyre")
	}
	if c.driverPresent && c.driver.StartMode == "Disabled" {
		names = append(names, "драйвер Windows Packet Filter")
	}
	return names
}

func (c filterCheck) loadProblem() string {
	switch {
	case !c.filterPresent:
		return "Служба ProxiFyre отсутствует"
	case c.filterImageProblem != nil:
		return c.filterImageProblem.Error()
	case c.filter.StartMode == "Disabled":
		return "Служба ProxiFyre отключена"
	case c.filter.State != "Running":
		return "Служба ProxiFyre остановлена"
	case !c.driverPresent:
		return "Драйвер Windows Packet Filter отсутствует"
	case c.driver.StartMode == "Disabled":
		return "Драйвер Windows Packet Filter отключён"
	case c.driver.State != "Running":
		return "Драйвер Windows Packet Filter остановлен"
	}
	return ""
}

func repairDisabledComponents() error {
	c, err := readFilterCheck()
	if err != nil {
		return err
	}
	if c.driverPresent && c.driver.StartMode == "Disabled" {
		p := strings.Trim(strings.TrimSpace(c.driver.PathName), `"`)
		if !strings.EqualFold(filepath.Base(p), "ndisrd.sys") {
			return fmt.Errorf("Системный путь драйвера NDISRD не совпадает с Windows Packet Filter")
		}
		if err := enableService(driverName, "system"); err != nil {
			return err
		}
	}
	if c.filterPresent && c.filter.StartMode == "Disabled" {
		if _, err := serviceConfig(c.filter); err != nil {
			return err
		}
		if err := enableService(svcName, "demand"); err != nil {
			return err
		}
	}
	return nil
}

func enableService(name, mode string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := hidden(ctx, systemExe("sc.exe"), "config", name, "start=", mode).Run(); err != nil {
		return fmt.Errorf("Не удалось включить службу %s: %w", name, err)
	}
	return nil
}

func otherProxyRunning() string {
	paths, _ := runningExecutables()
	for _, path := range paths {
		name := filepath.Base(path)
		switch strings.ToLower(name) {
		case "proxifier.exe", "proxyfilter.exe":
			return name
		}
	}
	return ""
}

func checkComponentsInJournal() {
	if _, err := checkRuntimeWorkspace(false); err != nil {
		journalLine("Проверка компонентов · "+err.Error(), true)
		return
	}
	if active != nil && active.alive() && active.sitePort != 0 && len(state.Rules) == 0 {
		log("Проверка компонентов · Xray работает. Режим сайтов не использует сетевой фильтр.")
		return
	}
	c, err := readFilterCheck()
	if err != nil {
		journalLine("Проверка компонентов · "+err.Error(), true)
		return
	}
	if c.filterPresent && c.filterImageProblem == nil {
		if root, err := managedFilterRoot(); err == nil && ownsBootstrapFilter(root, c.filter) {
			_, c.filterImageProblem = managedFilterPackageProblem(root)
		}
	}
	var status string
	switch {
	case c.filterImageProblem != nil:
		journalLine("Проверка компонентов · "+c.filterImageProblem.Error()+". Запись службы Windows есть, но фильтр не готов.", true)
	case len(c.disabledNames()) != 0:
		status = "Отключены компоненты: " + strings.Join(c.disabledNames(), ", ") + ". XProxy предложит включить их при подключении."
		journalLine(status, true)
	case !c.filterPresent || !c.driverPresent:
		log("Проверка компонентов · отсутствующий фильтр или драйвер будет настроен при подключении.")
	case active != nil && active.alive():
		if problem := c.loadProblem(); problem != "" {
			journalLine("Проверка компонентов · "+problem, true)
		} else {
			log("Проверка компонентов · Xray, ProxiFyre и Windows Packet Filter работают.")
		}
	case c.filter.State != "Stopped":
		journalLine("Проверка компонентов · служба ProxiFyre запущена вне текущего подключения XProxy.", true)
	case c.filter.StartMode != "Manual":
		journalLine("Проверка компонентов · служба ProxiFyre должна запускаться вручную.", true)
	default:
		log("Проверка компонентов · ProxiFyre и драйвер доступны. Xray запустится при подключении.")
	}
	if name := otherProxyRunning(); name != "" {
		journalLine("Запущен "+name+". Если он фильтрует ту же программу, правила могут пересекаться с XProxy.", true)
	}
}

func watchFilter() {
	if active == nil || busy || (active.sitePort != 0 && len(state.Rules) == 0) {
		componentWarning = ""
		lastComponentCheck = time.Time{}
		return
	}
	if time.Since(lastComponentCheck) < 3*time.Second {
		return
	}
	lastComponentCheck = time.Now()
	c, err := readFilterCheck()
	problem := ""
	if err != nil {
		problem = err.Error()
	} else {
		problem = c.loadProblem()
	}
	if problem != "" && problem != componentWarning {
		kind := diagComponentCheck
		if err == nil {
			kind = diagFilterHealth
			if c.filterPresent && c.filter.State == "Running" && c.filter.StartMode != "Disabled" {
				kind = diagDriverHealth
			}
		}
		active.recordDiagnostic(kind, diagUnknown, diagNoTransport, diagRouteUnknown)
		journalLine(problem+". Нажмите «Отключить», затем «Подключить».", true)
	}
	componentWarning = problem
}
