//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var errPortableShellToken = errors.New("не удалось подтвердить ограниченные права текущего рабочего стола Windows")

func portableTokenDWORD(token syscall.Token, class uint32) (uint32, error) {
	var v, length uint32
	err := syscall.GetTokenInformation(token, class, (*byte)(unsafe.Pointer(&v)), 4, &length)
	if err != nil {
		return 0, err
	}
	if length != 4 {
		return 0, errPortableShellToken
	}
	return v, nil
}

func portableTokenBytes(token syscall.Token, class uint32) ([]byte, error) {
	var length uint32
	err := syscall.GetTokenInformation(token, class, nil, 0, &length)
	if !errors.Is(err, syscall.ERROR_INSUFFICIENT_BUFFER) || length < 4 || length > 65536 {
		return nil, errPortableShellToken
	}
	buf := make([]byte, length)
	err = syscall.GetTokenInformation(token, class, &buf[0], length, &length)
	if err != nil || length < 4 || length > uint32(len(buf)) {
		return nil, errPortableShellToken
	}
	return buf[:length], nil
}

func portableTokenIntegrity(token syscall.Token) (string, error) {
	buf, err := portableTokenBytes(token, syscall.TokenIntegrityLevel)
	if err != nil || len(buf) < int(unsafe.Sizeof(syscall.SIDAndAttributes{})) {
		return "", errPortableShellToken
	}
	l := (*syscall.SIDAndAttributes)(unsafe.Pointer(&buf[0]))
	start := uintptr(unsafe.Pointer(&buf[0]))
	ptr := uintptr(unsafe.Pointer(l.Sid))
	if ptr < start || ptr-start > uintptr(len(buf)-8) {
		return "", errPortableShellToken
	}
	off := int(ptr - start)
	size := 8 + 4*int(buf[off+1])
	if size > 68 || off+size > len(buf) {
		return "", errPortableShellToken
	}
	v, err := l.Sid.String()
	runtime.KeepAlive(buf)
	return v, err
}

func portableTokenOrdinaryPrivileges(token syscall.Token) bool {
	b, err := portableTokenBytes(token, syscall.TokenPrivileges)
	if err != nil {
		return false
	}
	n := binary.LittleEndian.Uint32(b)
	if n > uint32((len(b)-4)/12) {
		return false
	}
	// The enabled-privilege set of a normal interactive desktop token may
	// contain these ordinary user rights. Reject all other enabled
	// privileges rather than trying to strip them or change Windows policy.
	names := [...]string{
		"SeChangeNotifyPrivilege", "SeUndockPrivilege", "SeIncreaseWorkingSetPrivilege",
		"SeTimeZonePrivilege", "SeShutdownPrivilege",
	}
	var allowed [len(names)]uint64
	for i, name := range names {
		var luid uint64
		ok, _, _ := appUpdateSecurity.NewProc("LookupPrivilegeValueW").Call(0,
			uintptr(unsafe.Pointer(utf(name))), uintptr(unsafe.Pointer(&luid)))
		if ok != 0 {
			allowed[i] = luid
		}
	}
	for i := uint32(0); i < n; i++ {
		p := b[4+i*12:]
		if binary.LittleEndian.Uint32(p[8:])&2 == 0 { // SE_PRIVILEGE_ENABLED
			continue
		}
		luid := binary.LittleEndian.Uint64(p)
		found := false
		for _, v := range allowed {
			found = found || v != 0 && v == luid
		}
		if !found {
			return false
		}
	}
	return true
}

func portableReadShellTokenClaims(t syscall.Token, duplicated bool) (portableShellTokenClaims, error) {
	var c portableShellTokenClaims
	var err error
	c.sid, err = appUpdatePortableTokenSID(t)
	if err != nil {
		return c, errPortableShellToken
	}
	// TokenIsAppContainer is the Win32 TOKEN_INFORMATION_CLASS value 29.
	for _, f := range []struct {
		id uint32
		to *uint32
	}{
		{syscall.TokenSessionId, &c.session}, {syscall.TokenType, &c.tokenType},
		{syscall.TokenElevation, &c.elevation}, {syscall.TokenElevationType, &c.elevationType},
		{syscall.TokenUIAccess, &c.uiAccess}, {29, &c.appContainer},
	} {
		*f.to, err = portableTokenDWORD(t, f.id)
		if err != nil {
			return c, errPortableShellToken
		}
	}
	c.integrity, err = portableTokenIntegrity(t)
	if err != nil {
		return c, errPortableShellToken
	}
	c.ordinaryPrivileges = portableTokenOrdinaryPrivileges(t)
	if duplicated {
		c.level, err = portableTokenDWORD(t, syscall.TokenImpersonationLevel)
		if err != nil {
			return c, errPortableShellToken
		}
		admins, err := syscall.StringToSid("S-1-5-32-544")
		if err != nil {
			return c, errPortableShellToken
		}
		var member uint32
		ok, _, _ := appUpdateSecurity.NewProc("CheckTokenMembership").Call(uintptr(t),
			uintptr(unsafe.Pointer(admins)), uintptr(unsafe.Pointer(&member)))
		runtime.KeepAlive(admins)
		if ok == 0 {
			return c, errPortableShellToken
		}
		c.adminChecked, c.adminMember = true, member != 0
	}
	return c, nil
}

func appUpdatePortableDesktopShell() portableShellObservation {
	var s portableShellObservation
	s.window = call("GetShellWindow")
	if s.window == 0 || call("GetWindowThreadProcessId", s.window, uintptr(unsafe.Pointer(&s.pid))) == 0 {
		return portableShellObservation{}
	}
	return s
}

// Obtain only the regular primary token of the built-in Explorer controlling
// this desktop. Never enumerate processes, use user-supplied executables,
// request trusted-system privileges, or upgrade a linked identify-only token.
func appUpdatePortableShellToken(sid string) (syscall.Token, error) {
	current, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return 0, errPortableShellToken
	}
	defer current.Close()
	got, err := appUpdatePortableTokenSID(current)
	if err != nil || got != sid {
		return 0, errPortableShellToken
	}
	session, err := portableTokenDWORD(current, syscall.TokenSessionId)
	if err != nil || session == 0 {
		return 0, errPortableShellToken
	}
	s := appUpdatePortableDesktopShell()
	if !portableShellUnchanged(s, s) {
		return 0, errPortableShellToken
	}
	const processQueryLimited = 0x1000
	p, err := syscall.OpenProcess(processQueryLimited|appUpdateSynchronize, false, s.pid)
	if err != nil {
		return 0, errPortableShellToken
	}
	defer syscall.CloseHandle(p)
	system := pickerSystemWindowsDirectory()
	path, err := appUpdatePortableParentPath(p) // QueryFullProcessImageNameW, no module enumeration.
	if err != nil || !appFullUninstallCorePathValid(system) ||
		!strings.EqualFold(path, filepath.Join(system, "explorer.exe")) {
		return 0, errPortableShellToken
	}
	// Validate the real Windows namespace, not just a path with the right
	// spelling. Windows may hard-link its own executables; the common ACL
	// check verifies who can replace them without changing any file.
	if appUpdatePathCheck(path, false) != nil || appSetupCommonDirectoryACL(path, true) != nil {
		return 0, errPortableShellToken
	}
	_, _, unlockSystem, err := appFullUninstallCoreOpenAccess(system, true, false, false, false)
	if err != nil {
		return 0, errPortableShellToken
	}
	defer unlockSystem()
	for dir := system; ; dir = filepath.Dir(dir) {
		if appUpdatePathCheck(dir, true) != nil || appSetupCommonDirectoryACL(dir, dir == system) != nil {
			return 0, errPortableShellToken
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	var primary syscall.Token
	if err := syscall.OpenProcessToken(p, syscall.TOKEN_QUERY|syscall.TOKEN_DUPLICATE, &primary); err != nil {
		return 0, errPortableShellToken
	}
	defer primary.Close()
	claims, err := portableReadShellTokenClaims(primary, false)
	if err != nil || !portableShellTokenAllowed(claims, sid, session, false) {
		return 0, errPortableShellToken
	}
	var scoped syscall.Token
	ok, _, _ := appUpdateSecurity.NewProc("DuplicateTokenEx").Call(uintptr(primary),
		syscall.TOKEN_QUERY|syscall.TOKEN_IMPERSONATE, 0, portableSecurityImpersonation,
		portableImpersonationToken, uintptr(unsafe.Pointer(&scoped)))
	if ok == 0 || scoped == 0 {
		return 0, errPortableShellToken
	}
	claims, err = portableReadShellTokenClaims(scoped, true)
	wait, waitErr := syscall.WaitForSingleObject(p, 0)
	if err != nil || !portableShellTokenAllowed(claims, sid, session, true) ||
		waitErr != nil || wait != 258 || !portableShellUnchanged(s, appUpdatePortableDesktopShell()) {
		scoped.Close()
		return 0, errPortableShellToken
	}
	return scoped, nil
}

// Verify the token actually applied to this locked OS thread before allowing
// any filesystem action. OpenAsSelf asks Windows to check access against our
// process token, but the inspected object remains the thread's limited token.
func portableEffectiveShellTokenAllowed(sid string, session uint32) bool {
	thread, _, _ := kernel.NewProc("GetCurrentThread").Call()
	var token syscall.Token
	ok, _, _ := appUpdateSecurity.NewProc("OpenThreadToken").Call(thread, syscall.TOKEN_QUERY,
		1, uintptr(unsafe.Pointer(&token)))
	if ok == 0 || token == 0 {
		return false
	}
	defer token.Close()
	claims, err := portableReadShellTokenClaims(token, true)
	return err == nil && portableShellTokenAllowed(claims, sid, session, true)
}

// Restricted to the updater and exact, signed, current-user portable EXEs.
// The BAT machine cleanup remains on its original token path.
func appUpdateWithPortableUpdaterToken(expectedSID string, fn func(string) error) error {
	sid, err := startupUser()
	if err != nil {
		return err
	}
	if expectedSID != "" && sid != expectedSID {
		return errors.New("учётная запись обновления изменилась")
	}
	return portableTryAlternateToken(func() (bool, error) {
		token, got, err := appUpdatePortableLinkedToken()
		if err != nil {
			return errors.Is(err, errStartupIdentityMismatch) || errors.Is(err, errStartupIdentityUnknown) || errors.Is(err, errPortableLinkedWrongUser), err
		}
		defer token.Close()
		if got != sid {
			return true, fmt.Errorf("%w: учётная запись обновления изменилась", errPortableShellToken)
		}
		return appUpdateRunWithPortableToken(token, sid, fn)
	}, func() error {
		token, err := appUpdatePortableShellToken(sid)
		if err != nil {
			return err
		}
		defer token.Close()
		session, err := portableTokenDWORD(token, syscall.TokenSessionId)
		if err != nil {
			return errPortableShellToken
		}
		_, err = appUpdateRunWithPortableToken(token, sid, func(actualSID string) error {
			if !portableEffectiveShellTokenAllowed(actualSID, session) {
				return errPortableShellToken
			}
			return fn(actualSID)
		})
		return err
	})
}
