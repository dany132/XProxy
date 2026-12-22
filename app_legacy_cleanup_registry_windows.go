//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

type appLegacyCleanupRegistration struct {
	version string
	proof   appSetupProof
	stamp   syscall.Filetime
}

func appLegacyCleanupRegistryACL(acl []byte) bool {
	return appLegacyCleanupRegistryACLWith(acl, bootstrapTrustedSID)
}

func appLegacyCleanupRegistryACLWith(acl []byte, trusted func([]byte) bool) bool {
	// KEY_SET_VALUE / KEY_CREATE_SUB_KEY / KEY_CREATE_LINK, DELETE,
	// WRITE_DAC / OWNER, MAXIMUM_ALLOWED and GENERIC_WRITE / ALL.
	const unsafeMask = 0x00000026 | 0x000d0000 | 0x02000000 | 0x50000000
	if len(acl) < 8 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return false
		}
		sz := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if sz < 16 || off+sz > len(acl) || acl[off] > 1 {
			return false
		}
		if acl[off] == 0 && binary.LittleEndian.Uint32(acl[off+4:off+8])&unsafeMask != 0 &&
			!trusted(acl[off+8:off+sz]) {
			return false
		}
		off += sz
	}
	return true
}

func appLegacyCleanupRegistryHandlePrivate(key syscall.Handle, parent bool) error {
	var sd uintptr
	r, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(key),
		4 /* SE_REGISTRY_KEY */, 5 /* OWNER_AND_DACL_SECURITY_INFORMATION */, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 || sd == 0 {
		return errors.New("Права записи XProxy в реестре Windows не подтверждены")
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	if owner == 0 {
		return errors.New("Не подтверждён владелец записи XProxy в реестре")
	}
	// The native Uninstall container can be maintained by TrustedInstaller.
	// The actual XProxy leaf must be owned/writable by BA/SYSTEM only.
	ti, err := syscall.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	if err != nil {
		return err
	}
	trusted := func(sid []byte) bool {
		if bootstrapTrustedSID(sid) {
			return true
		}
		if !parent || len(sid) != 32 || sid[0] != 1 || sid[1] != 6 {
			return false
		}
		ok, _, _ := appUpdateSecurity.NewProc("EqualSid").Call(uintptr(unsafe.Pointer(&sid[0])), uintptr(unsafe.Pointer(ti)))
		runtime.KeepAlive(ti)
		runtime.KeepAlive(sid)
		return ok != 0
	}
	n, _, _ := appUpdateSecurity.NewProc("GetLengthSid").Call(owner)
	if n < 8 || n > 68 || !trusted(unsafe.Slice((*byte)(unsafe.Pointer(owner)), int(n))) ||
		!appLegacyCleanupRegistryACLWith(acl, trusted) {
		return errors.New("Не подтверждён защищённый владелец записи XProxy в реестре")
	}
	return nil
}

func appLegacyCleanupRegistryNtDLL() (*syscall.LazyDLL, error) {
	system, err := externalFilterSystemDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(system, "ntdll.dll")
	if err := appUpdatePathCheck(path, false); err != nil {
		return nil, err
	}
	return syscall.NewLazyDLL(path), nil
}

func appLegacyCleanupRegistryIdentity(query *syscall.LazyProc, key syscall.Handle, expected string) error {
	// Opening a link is distinct from opening its target. Check the link's
	// reserved value, then require the actual native key path of this handle.
	var valueType, valueSize uint32
	if err := syscall.RegQueryValueEx(key, utf("SymbolicLinkValue"), nil, &valueType, nil, &valueSize); !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return errors.New("Символическая или неподтверждённая ссылка реестра оставлена без изменений")
	}
	var out [4096]uint16
	var used uint32
	status, _, _ := query.Call(uintptr(key), 3 /* KeyNameInformation */, uintptr(unsafe.Pointer(&out[0])),
		unsafe.Sizeof(out), uintptr(unsafe.Pointer(&used)))
	if status != 0 || used < 4 || used > uint32(unsafe.Sizeof(out)) {
		return errors.New("Физический путь ключа XProxy не подтверждён")
	}
	n := uint32(out[0]) | uint32(out[1])<<16
	if n == 0 || n%2 != 0 || n > used-4 || !strings.EqualFold(syscall.UTF16ToString(out[2:2+n/2]), expected) {
		return errors.New("Конечный ключ реестра не совпадает с зарегистрированным путём XProxy")
	}
	return nil
}

func appLegacyCleanupOpenRegistryLeaf(deleteAccess bool) (syscall.Handle, *syscall.LazyDLL, error) {
	nt, err := appLegacyCleanupRegistryNtDLL()
	if err != nil {
		return 0, nil, err
	}
	query := nt.NewProc("NtQueryKey")
	if err := query.Find(); err != nil {
		return 0, nil, errors.New("Windows не поддерживает проверку физического пути ключа XProxy")
	}
	const openLink = uint32(8) // REG_OPTION_OPEN_LINK
	const readControl = uint32(0x20000)
	const deleteRight = uint32(0x10000)
	keys := strings.Split(appSetupRegPath, `\`)
	parent := syscall.Handle(syscall.HKEY_LOCAL_MACHINE)
	closeParent := func() {
		if parent != syscall.HKEY_LOCAL_MACHINE && parent != 0 {
			_ = syscall.RegCloseKey(parent)
			parent = 0
		}
	}
	defer closeParent()
	for i, name := range keys {
		access := uint32(syscall.KEY_QUERY_VALUE | syscall.KEY_ENUMERATE_SUB_KEYS | syscall.KEY_WOW64_64KEY)
		if i >= len(keys)-2 {
			access |= readControl
		}
		if deleteAccess && i == len(keys)-1 {
			access |= deleteRight
		}
		var h syscall.Handle
		err := syscall.RegOpenKeyEx(parent, utf(name), openLink, access, &h)
		if err != nil {
			return 0, nil, err
		}
		if err := appLegacyCleanupRegistryIdentity(query, h, `\REGISTRY\MACHINE\`+strings.Join(keys[:i+1], `\`)); err != nil {
			_ = syscall.RegCloseKey(h)
			return 0, nil, err
		}
		if i >= len(keys)-2 {
			if err := appLegacyCleanupRegistryHandlePrivate(h, i == len(keys)-2); err != nil {
				_ = syscall.RegCloseKey(h)
				return 0, nil, err
			}
		}
		if i == len(keys)-1 {
			return h, nt, nil
		}
		closeParent()
		parent = h
	}
	return 0, nil, errors.New("Не подтверждён точный ключ XProxy")
}

func appLegacyCleanupReadRegistrationHandle(key syscall.Handle, base string) (appLegacyCleanupRegistration, error) {
	var result appLegacyCleanupRegistration
	var subkeys, values uint32
	n, _, _ := appUpdateSecurity.NewProc("RegQueryInfoKeyW").Call(uintptr(key), 0, 0, 0,
		uintptr(unsafe.Pointer(&subkeys)), 0, 0, uintptr(unsafe.Pointer(&values)), 0, 0, 0, uintptr(unsafe.Pointer(&result.stamp)))
	if n != 0 || subkeys != 0 || values != 9 {
		return result, errors.New("Запись XProxy содержит неизвестные разделы или поля реестра")
	}
	expect := map[string]string{
		"XProxyOwner": appSetupOwner, "InstallLocation": base, "UninstallString": appSetupUninstallString(base),
		"DisplayName": "XProxy", "Publisher": "dany132", "DisplayIcon": filepath.Join(base, appUpdateInstalledName),
	}
	for name, want := range expect {
		if got, err := appSetupReadString(key, name); err != nil || got != want {
			return result, errors.New("Данные подтверждённой записи XProxy в реестре не совпали")
		}
	}
	if _, err := appSetupReadString(key, "StartLinkProof"); err != nil {
		return result, err
	}
	version, err := appSetupReadString(key, "DisplayVersion")
	if err != nil {
		return result, err
	}
	encoded, err := appSetupReadString(key, "BinaryProof")
	if err != nil {
		return result, err
	}
	proof, err := appSetupDecodeProof(encoded)
	if err != nil {
		return result, err
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return result, err
	}
	m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
	if err != nil || m.Version != version {
		return result, errors.New("Не совпала подписанная версия записи XProxy")
	}
	result.version, result.proof = version, proof
	return result, nil
}

func appLegacyCleanupReadRegistration(base string) (appLegacyCleanupRegistration, error) {
	h, _, err := appLegacyCleanupOpenRegistryLeaf(false)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return appLegacyCleanupRegistration{}, nil
	}
	if err != nil {
		return appLegacyCleanupRegistration{}, err
	}
	defer syscall.RegCloseKey(h)
	return appLegacyCleanupReadRegistrationHandle(h, base)
}

func appLegacyCleanupRemoveRegistration(base string, expected appLegacyCleanupRegistration) error {
	if expected.version == "" {
		return errors.New("Нет подтверждённой записи XProxy для удаления")
	}
	h, nt, err := appLegacyCleanupOpenRegistryLeaf(true)
	if err != nil {
		return err
	}
	defer func() {
		if h != 0 {
			_ = syscall.RegCloseKey(h)
		}
	}()
	actual, err := appLegacyCleanupReadRegistrationHandle(h, base)
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.New("Подтверждённая запись XProxy изменилась и оставлена в реестре")
	}
	deleteKey := nt.NewProc("NtDeleteKey")
	if err := deleteKey.Find(); err != nil {
		return errors.New("Windows не поддерживает удаление проверенного ключа по дескриптору")
	}
	// NtDeleteKey takes a key handle, not a string. A replaced same-name
	// key is never reached. There is deliberately no path-delete fallback.
	status, _, _ := deleteKey.Call(uintptr(h))
	if status != 0 {
		return fmt.Errorf("Windows не удалила подтверждённую запись XProxy (0x%08X)", uint32(status))
	}
	_ = syscall.RegCloseKey(h)
	h = 0
	if now, err := appLegacyCleanupReadRegistration(base); err != nil || now.version != "" {
		return errors.New("Windows ещё не подтвердила отсутствие очищенной записи XProxy")
	}
	return nil
}
