//go:build windows

package main

import (
	"bytes"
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
	version        string
	proof          appSetupProof
	stamp          syscall.Filetime
	stockInherited bool
}

type appLegacyCleanupRegistryScope uint8

const (
	appLegacyCleanupRegistryProtectedLeaf appLegacyCleanupRegistryScope = iota
	appLegacyCleanupRegistryWindowsParent
	appLegacyCleanupRegistryProvedInstalledLeaf
)

var (
	errLegacyCleanupRegistryPath   = errors.New("не подтверждён физический путь записи XProxy в реестре")
	errLegacyCleanupRegistryParent = errors.New("не подтверждена защита раздела установленных приложений Windows")
	errLegacyCleanupRegistryACL    = errors.New("не подтверждены владелец или права записи XProxy в реестре")
	errLegacyCleanupRegistryProof  = errors.New("поля или подписанное подтверждение записи XProxy в реестре не совпали")
)

func appLegacyCleanupRegistryACL(acl []byte) bool {
	return appLegacyCleanupRegistryACLWith(acl, bootstrapTrustedSID)
}

func appLegacyCleanupRegistryACLWith(acl []byte, trusted func([]byte) bool) bool {
	return appLegacyCleanupRegistryNamespaceACL(acl, trusted, appLegacyCleanupRegistryProtectedLeaf)
}

func appLegacyCleanupRegistryNamespaceACL(acl []byte, trusted func([]byte) bool, scope appLegacyCleanupRegistryScope) bool {
	// KEY_SET_VALUE / KEY_CREATE_SUB_KEY / KEY_CREATE_LINK, DELETE,
	// WRITE_DAC / OWNER, MAXIMUM_ALLOWED and GENERIC_WRITE / ALL.
	const unsafeMask = 0x00000026 | 0x000d0000 | 0x02000000 | 0x50000000
	const inheritOnly = 0x08 // INHERIT_ONLY_ACE; not effective on this key.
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
		// Evaluate both the container and actual leaf independently. An
		// inherit-only grant (e.g. CREATOR OWNER) does not give access to
		// this key. An inherited grant effective on this key still does.
		mask := binary.LittleEndian.Uint32(acl[off+4 : off+8])
		sid := acl[off+8 : off+sz]
		if acl[off] == 0 && acl[off+1]&inheritOnly == 0 && mask&unsafeMask != 0 && !trusted(sid) {
			// Allow only the stock exact Terminal Server User grant,
			// non-inheriting at the Windows namespace itself or effective
			// but inherited on an independently verified installed app's
			// leaf. It is not a trusted writer on a stale or unknown key.
			const inheritedACE = 0x10
			expectedFlags := (scope == appLegacyCleanupRegistryWindowsParent && acl[off+1] == 0) ||
				(scope == appLegacyCleanupRegistryProvedInstalledLeaf && acl[off+1] == inheritedACE)
			stockACE := expectedFlags && mask == 0x0003001f &&
				bytes.Equal(sid, []byte{1, 1, 0, 0, 0, 0, 0, 5, 13, 0, 0, 0})
			if !stockACE {
				return false
			}
		}
		off += sz
	}
	return true
}

func appLegacyCleanupRegistryHandlePrivate(key syscall.Handle, scope appLegacyCleanupRegistryScope) error {
	parent := scope == appLegacyCleanupRegistryWindowsParent
	problem := errLegacyCleanupRegistryACL
	if parent {
		problem = errLegacyCleanupRegistryParent
	}
	var sd uintptr
	r, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(key),
		4 /* SE_REGISTRY_KEY */, 5 /* OWNER_AND_DACL_SECURITY_INFORMATION */, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 || sd == 0 {
		return problem
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	if owner == 0 {
		return problem
	}
	// The native Uninstall container can be maintained by TrustedInstaller.
	// The actual XProxy leaf must be owned by BA/SYSTEM. It must not
	// grant writes beyond the narrowly scoped ACL rule checked below.
	ti, err := syscall.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	if err != nil {
		return fmt.Errorf("%w: %w", problem, err)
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
		!appLegacyCleanupRegistryNamespaceACL(acl, trusted, scope) {
		return problem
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
		return errLegacyCleanupRegistryPath
	}
	var out [4096]uint16
	var used uint32
	status, _, _ := query.Call(uintptr(key), 3 /* KeyNameInformation */, uintptr(unsafe.Pointer(&out[0])),
		unsafe.Sizeof(out), uintptr(unsafe.Pointer(&used)))
	if status != 0 || used < 4 || used > uint32(unsafe.Sizeof(out)) {
		return errLegacyCleanupRegistryPath
	}
	n := uint32(out[0]) | uint32(out[1])<<16
	if n == 0 || n%2 != 0 || n > used-4 || !strings.EqualFold(syscall.UTF16ToString(out[2:2+n/2]), expected) {
		return errLegacyCleanupRegistryPath
	}
	return nil
}

func appLegacyCleanupOpenRegistryLeaf(deleteAccess bool, leafScope appLegacyCleanupRegistryScope) (syscall.Handle, *syscall.LazyDLL, error) {
	nt, err := appLegacyCleanupRegistryNtDLL()
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", errLegacyCleanupRegistryPath, err)
	}
	query := nt.NewProc("NtQueryKey")
	if err := query.Find(); err != nil {
		return 0, nil, fmt.Errorf("%w: %v", errLegacyCleanupRegistryPath, err)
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
			return 0, nil, fmt.Errorf("%w: %w", errLegacyCleanupRegistryPath, err)
		}
		if err := appLegacyCleanupRegistryIdentity(query, h, `\REGISTRY\MACHINE\`+strings.Join(keys[:i+1], `\`)); err != nil {
			_ = syscall.RegCloseKey(h)
			return 0, nil, err
		}
		if i >= len(keys)-2 {
			scope := leafScope
			if i == len(keys)-2 {
				scope = appLegacyCleanupRegistryWindowsParent
			}
			if err := appLegacyCleanupRegistryHandlePrivate(h, scope); err != nil {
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
	return 0, nil, errLegacyCleanupRegistryPath
}

func appLegacyCleanupReadRegistrationHandle(key syscall.Handle, base string) (appLegacyCleanupRegistration, error) {
	var result appLegacyCleanupRegistration
	var subkeys, values uint32
	n, _, _ := appUpdateSecurity.NewProc("RegQueryInfoKeyW").Call(uintptr(key), 0, 0, 0,
		uintptr(unsafe.Pointer(&subkeys)), 0, 0, uintptr(unsafe.Pointer(&values)), 0, 0, 0, uintptr(unsafe.Pointer(&result.stamp)))
	if n != 0 || subkeys != 0 || values != 9 {
		return result, errLegacyCleanupRegistryProof
	}
	expect := map[string]string{
		"XProxyOwner": appSetupOwner, "InstallLocation": base, "UninstallString": appSetupUninstallString(base),
		"DisplayName": "XProxy", "Publisher": "dany132", "DisplayIcon": filepath.Join(base, appUpdateInstalledName),
	}
	for name, want := range expect {
		if got, err := appSetupReadString(key, name); err != nil || got != want {
			return result, errLegacyCleanupRegistryProof
		}
	}
	if _, err := appSetupReadString(key, "StartLinkProof"); err != nil {
		return result, errLegacyCleanupRegistryProof
	}
	version, err := appSetupReadString(key, "DisplayVersion")
	if err != nil {
		return result, errLegacyCleanupRegistryProof
	}
	encoded, err := appSetupReadString(key, "BinaryProof")
	if err != nil {
		return result, errLegacyCleanupRegistryProof
	}
	proof, err := appSetupDecodeProof(encoded)
	if err != nil {
		return result, errLegacyCleanupRegistryProof
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return result, errLegacyCleanupRegistryProof
	}
	m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
	if err != nil || m.Version != version {
		return result, errLegacyCleanupRegistryProof
	}
	result.version, result.proof = version, proof
	return result, nil
}

func appLegacyCleanupReadRegistration(base string, installed bool) (appLegacyCleanupRegistration, error) {
	scope := appLegacyCleanupRegistryProtectedLeaf
	if installed {
		scope = appLegacyCleanupRegistryProvedInstalledLeaf
	}
	h, _, err := appLegacyCleanupOpenRegistryLeaf(false, scope)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return appLegacyCleanupRegistration{}, nil
	}
	if err != nil {
		return appLegacyCleanupRegistration{}, err
	}
	defer syscall.RegCloseKey(h)
	reg, err := appLegacyCleanupReadRegistrationHandle(h, base)
	if err != nil {
		return appLegacyCleanupRegistration{}, err
	}
	if appLegacyCleanupRegistryHandlePrivate(h, appLegacyCleanupRegistryProtectedLeaf) != nil {
		if !installed || !appLegacyCleanupKnownStockRegistryVersion(reg.version) ||
			appLegacyCleanupRegistryHandlePrivate(h, appLegacyCleanupRegistryProvedInstalledLeaf) != nil {
			return appLegacyCleanupRegistration{}, errLegacyCleanupRegistryACL
		}
		reg.stockInherited = true
	}
	return reg, nil
}

// .43 also shipped the signed Setup and created its exact ARP leaf with
// inherited Windows ACLs. The same independently signed EXE anchor, exact
// SID/ACL/identity and registration checks apply; portable releases do not.
func appLegacyCleanupKnownStockRegistryVersion(version string) bool {
	switch version {
	case "0.7.21", "0.7.22", "0.7.23", "0.7.24", "0.7.25", "0.7.26", "0.7.27", "0.7.28", "0.7.29", "0.7.30", "0.7.31", "0.7.32", "0.7.33", "0.7.43":
		return true
	default:
		return false
	}
}

// An independently signed, protected, ordinary installed EXE is an anchor
// for the old stock Windows ACL (the mutable registry claim is not). Hold
// the complete path against rename and the file against writes/delete until
// NtDeleteKey returns. The normal worker removes that EXE after this call.
func appLegacyCleanupHoldInstalledRegistrationAnchor(base string, expected appLegacyCleanupRegistration) (func(), error) {
	if !appLegacyCleanupKnownStockRegistryVersion(expected.version) {
		return nil, errLegacyCleanupRegistryACL
	}
	want, err := appSetupInstalledBasePath()
	if err != nil || !strings.EqualFold(base, want) || appUpdateProtectedDir(want, false) != nil {
		return nil, errLegacyCleanupRegistryACL
	}
	target := filepath.Join(want, appUpdateInstalledName)
	_, _, closeFile, err := appFullUninstallCoreOpenAccess(target, false, false, false, true)
	if err != nil {
		return nil, errLegacyCleanupRegistryACL
	}
	m, err := appSetupVerifyFileProof(target, expected.proof)
	if err != nil || m.Version != expected.version {
		closeFile()
		return nil, errLegacyCleanupRegistryProof
	}
	return closeFile, nil
}

func appLegacyCleanupRemoveRegistration(base string, expected appLegacyCleanupRegistration, installed bool) error {
	if expected.version == "" {
		return errors.New("Нет подтверждённой записи XProxy для удаления")
	}
	scope := appLegacyCleanupRegistryProtectedLeaf
	if expected.stockInherited {
		if !installed {
			return errLegacyCleanupRegistryACL
		}
		closeFile, err := appLegacyCleanupHoldInstalledRegistrationAnchor(base, expected)
		if err != nil {
			return err
		}
		defer closeFile()
		scope = appLegacyCleanupRegistryProvedInstalledLeaf
	}
	h, nt, err := appLegacyCleanupOpenRegistryLeaf(true, scope)
	if err != nil {
		return err
	}
	defer func() {
		if h != 0 {
			_ = syscall.RegCloseKey(h)
		}
	}()
	actual, err := appLegacyCleanupReadRegistrationHandle(h, base)
	if err != nil {
		return err
	}
	actual.stockInherited = appLegacyCleanupRegistryHandlePrivate(h, appLegacyCleanupRegistryProtectedLeaf) != nil
	if !reflect.DeepEqual(actual, expected) {
		return errLegacyCleanupRegistryProof
	}
	if err := appLegacyCleanupRegistryHandlePrivate(h, scope); err != nil {
		return err
	}
	query := nt.NewProc("NtQueryKey")
	if err := appLegacyCleanupRegistryIdentity(query, h, `\REGISTRY\MACHINE\`+appSetupRegPath); err != nil {
		return err
	}
	deleteKey := nt.NewProc("NtDeleteKey")
	if err := deleteKey.Find(); err != nil {
		return errors.New("Windows не поддерживает удаление проверенного ключа по дескриптору")
	}
	// NtDeleteKey takes a key handle, not a string. A replaced same-name
	// key is never reached. There is deliberately no path-delete fallback.
	// An existing third-party registry write handle is not revoked. Even
	// in that case we only touch this proven XProxy object, never a subtree,
	// and never use any registration value as an executable command.
	status, _, _ := deleteKey.Call(uintptr(h))
	if status != 0 {
		return fmt.Errorf("Windows не удалила подтверждённую запись XProxy (0x%08X)", uint32(status))
	}
	_ = syscall.RegCloseKey(h)
	h = 0
	if now, err := appLegacyCleanupReadRegistration(base, false); err != nil || now.version != "" {
		return errors.New("Windows ещё не подтвердила отсутствие очищенной записи XProxy")
	}
	return nil
}
