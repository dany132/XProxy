//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const fullFilterSCMQuery = 0x2000d // READ_CONTROL|QUERY_CONFIG|QUERY_STATUS|ENUMERATE_DEPENDENTS
const fullFilterSCMDelete = fullFilterSCMQuery | 0x10000

type fullFilterServiceProof struct {
	Image, Display, Account, Description, Dependency string
	Kind, Start, State                               uint32
	Dependents                                       bool
}

func fullFilterServiceLayout(root string, s fullFilterServiceProof) bool {
	return strings.EqualFold(s.Image, `"`+fullFilterExecutable(root)+`"`) &&
		s.Display == "XProxy Network Filter" && strings.EqualFold(s.Account, "LocalSystem") &&
		s.Kind == 0x10 && s.Start == 3 && strings.EqualFold(s.Dependency, driverName)
}

func fullFilterOpenSCM(access uintptr) (uintptr, error) {
	h, _, err := scm.NewProc("OpenSCManagerW").Call(0, 0, access)
	if h == 0 {
		return 0, err
	}
	return h, nil
}

func fullFilterOpenService(manager, access uintptr) (uintptr, error) {
	h, _, err := scm.NewProc("OpenServiceW").Call(manager, uintptr(unsafe.Pointer(utf(svcName))), access)
	if h == 0 {
		return 0, err
	}
	return h, nil
}

func fullFilterCloseSCMHandle(h uintptr) {
	if h != 0 {
		scm.NewProc("CloseServiceHandle").Call(h)
	}
}

// Query native buffers with a strict limit. Callers parse pointers while
// retaining the actual aligned Go buffer.
func fullFilterSCMBuffer(call func(uintptr, uintptr, *uint32) (uintptr, error)) ([]uintptr, uintptr, error) {
	var n uint32
	_, err := call(0, 0, &n)
	if !errors.Is(err, syscall.Errno(122)) || n == 0 || n > 65536 {
		return nil, 0, errors.New("не удалось подтвердить размер записи ProxiFyre в SCM")
	}
	capacity := uintptr(n)
	width := unsafe.Sizeof(uintptr(0))
	b := make([]uintptr, (capacity+width-1)/width)
	ok, err := call(uintptr(unsafe.Pointer(&b[0])), capacity, &n)
	if ok == 0 {
		return nil, 0, err
	}
	return b, capacity, nil
}

func fullFilterSCMString(value *uint16, b []uintptr, cb uintptr, multi bool) (string, bool) {
	if value == nil {
		return "", true
	}
	start, p := uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(value))
	if p < start || p >= start+cb || (p-start)%2 != 0 {
		return "", false
	}
	data := unsafe.Slice(value, (start+cb-p)/2)
	for i, w := range data {
		if w == 0 {
			if multi && (i+1 == len(data) || data[i+1] != 0) {
				return "", false // Only one named dependency is allowed.
			}
			return syscall.UTF16ToString(data[:i]), true
		}
	}
	return "", false
}

func fullFilterServiceACL(h uintptr) error {
	query := scm.NewProc("QueryServiceObjectSecurity")
	b, _, err := fullFilterSCMBuffer(func(out, capacity uintptr, count *uint32) (uintptr, error) {
		ok, _, err := query.Call(h, 5, out, capacity, uintptr(unsafe.Pointer(count)))
		return ok, err
	})
	if err != nil {
		return err
	}
	owner, acl, _ := appUpdateACLParts(uintptr(unsafe.Pointer(&b[0])))
	if !bootstrapOwnerTrusted(owner) || len(acl) < 8 {
		return errors.New("владелец или права службы ProxiFyre не подтверждены")
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	// CHANGE_CONFIG, START/STOP/PAUSE, DELETE, WRITE_DAC/OWNER,
	// MAXIMUM_ALLOWED, GENERIC_WRITE/EXECUTE/ALL.
	const mutate = 0x00000072 | 0x000d0000 | 0x02000000 | 0x70000000
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return errors.New("повреждены права службы ProxiFyre")
		}
		size := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if size < 16 || off+size > len(acl) {
			return errors.New("повреждены права службы ProxiFyre")
		}
		if acl[off] > 1 || acl[off] == 0 && binary.LittleEndian.Uint32(acl[off+4:off+8])&mutate != 0 &&
			!bootstrapTrustedSID(acl[off+8:off+size]) {
			return errors.New("служба ProxiFyre допускает неподтверждённое изменение записи")
		}
		off += size
	}
	runtime.KeepAlive(b)
	return nil
}

func fullFilterServiceState(h uintptr) (uint32, error) {
	var state [7]uint32
	ok, _, err := scm.NewProc("QueryServiceStatus").Call(h, uintptr(unsafe.Pointer(&state[0])))
	if ok == 0 {
		return 0, err
	}
	return state[1], nil
}

func fullFilterSCMFacts(h uintptr) (fullFilterServiceProof, error) {
	var f fullFilterServiceProof
	if err := fullFilterServiceACL(h); err != nil {
		return f, err
	}
	query := scm.NewProc("QueryServiceConfigW")
	b, cb, err := fullFilterSCMBuffer(func(out, capacity uintptr, count *uint32) (uintptr, error) {
		ok, _, err := query.Call(h, out, capacity, uintptr(unsafe.Pointer(count)))
		return ok, err
	})
	if err != nil || cb < unsafe.Sizeof(scmConfig{}) {
		return f, errors.New("не подтверждена конфигурация службы ProxiFyre")
	}
	cfg := (*scmConfig)(unsafe.Pointer(&b[0]))
	f.Kind, f.Start = cfg.serviceType, cfg.startType
	for _, item := range []struct {
		dst   *string
		value *uint16
		multi bool
	}{{&f.Image, cfg.binaryPath, false}, {&f.Display, cfg.displayName, false},
		{&f.Account, cfg.startName, false}, {&f.Dependency, cfg.dependencies, true}} {
		v, ok := fullFilterSCMString(item.value, b, cb, item.multi)
		if !ok {
			return f, errors.New("не подтверждены поля и зависимости службы ProxiFyre")
		}
		*item.dst = v
	}
	runtime.KeepAlive(b)
	query2 := scm.NewProc("QueryServiceConfig2W")
	data, cb, err := fullFilterSCMBuffer(func(out, capacity uintptr, count *uint32) (uintptr, error) {
		ok, _, err := query2.Call(h, 1 /* SERVICE_CONFIG_DESCRIPTION */, out, capacity, uintptr(unsafe.Pointer(count)))
		return ok, err
	})
	if err != nil || cb < unsafe.Sizeof(uintptr(0)) {
		return f, errors.New("не подтверждено описание службы ProxiFyre")
	}
	var descriptionOK bool
	f.Description, descriptionOK = fullFilterSCMString(*(**uint16)(unsafe.Pointer(&data[0])), data, cb, false)
	if !descriptionOK {
		return f, errors.New("не подтверждено описание службы ProxiFyre")
	}
	runtime.KeepAlive(data)
	var required, returned uint32
	ok, _, err := scm.NewProc("EnumDependentServicesW").Call(h, 3 /* SERVICE_STATE_ALL */, 0, 0,
		uintptr(unsafe.Pointer(&required)), uintptr(unsafe.Pointer(&returned)))
	if ok == 0 && !errors.Is(err, syscall.Errno(234)) {
		return f, fmt.Errorf("не удалось проверить зависимости ProxiFyre: %w", err)
	}
	f.Dependents = required != 0 || returned != 0 || ok == 0
	f.State, err = fullFilterServiceState(h)
	return f, err
}

func fullFilterInspectSCM() (*fullFilterServiceProof, error) {
	manager, err := fullFilterOpenSCM(1)
	if err != nil {
		return nil, err
	}
	defer fullFilterCloseSCMHandle(manager)
	h, err := fullFilterOpenService(manager, fullFilterSCMQuery)
	if errors.Is(err, syscall.Errno(1060)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer fullFilterCloseSCMHandle(h)
	f, err := fullFilterSCMFacts(h)
	return &f, err
}

func fullFilterDeleteSCM(p fullFilterUninstallProof) error {
	root, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(root, p.Root) || verifyBootstrapFilterRoot(root) != nil ||
		hasJournal() || anyFilterComponentUpdatePending() || p.Service == nil || p.Service.State != 1 {
		return errors.New("путь или состояние XProxy не подтверждены перед остановкой ProxiFyre")
	}
	if !fullFilterNoVendorFootprint() {
		return errors.New("появилась отдельная установка ProxiFyre или Windows не подтвердила её отсутствие")
	}
	manager, err := fullFilterOpenSCM(1)
	if err != nil {
		return err
	}
	defer fullFilterCloseSCMHandle(manager)
	h, err := fullFilterOpenService(manager, fullFilterSCMDelete)
	if err != nil {
		return err
	}
	defer func() { fullFilterCloseSCMHandle(h) }()
	packageProof, err := fullFilterPackage(root)
	if err != nil || !reflect.DeepEqual(packageProof, p.Package) {
		return errors.New("проверенный комплект ProxiFyre изменился перед удалением службы")
	}
	receipt, err := fullFilterReadReceipt(root)
	if err != nil || !reflect.DeepEqual(receipt, p.Receipt) || hasJournal() || anyFilterComponentUpdatePending() {
		return errors.New("запись или сетевой сеанс XProxy изменились перед удалением службы")
	}
	actual, err := fullFilterSCMFacts(h)
	if err != nil || actual != *p.Service || actual.State != 1 || actual.Dependents || !fullFilterServiceLayout(root, actual) {
		return errors.New("регистрация, права или зависимости службы ProxiFyre изменились")
	}
	ok, _, err := scm.NewProc("DeleteService").Call(h)
	if ok == 0 {
		return fmt.Errorf("не удалось удалить регистрацию ProxiFyre: %w", err)
	}
	fullFilterCloseSCMHandle(h)
	h = 0
	end := time.Now().Add(10 * time.Second)
	for {
		reopened, err := fullFilterOpenService(manager, fullFilterSCMQuery)
		fullFilterCloseSCMHandle(reopened)
		if errors.Is(err, syscall.Errno(1060)) {
			return nil
		}
		if reopened != 0 || !errors.Is(err, syscall.Errno(1072)) || time.Now().After(end) {
			return errors.New("удаление регистрации ProxiFyre не завершено; файлы фильтра сохранены")
		}
		time.Sleep(150 * time.Millisecond)
	}
}
