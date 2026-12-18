//go:build windows

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Microsoft WinINet docs: INTERNET_OPTION_PER_CONNECTION_OPTION (75) with
// a NULL connection name manages the current user's LAN profile. FLAGS_UI
// is for reads; writes use FLAGS. The strings returned by QueryOption are
// owned by WinINet and freed with GlobalFree.
// https://learn.microsoft.com/windows/win32/wininet/setting-and-retrieving-internet-options
// https://learn.microsoft.com/windows/win32/api/wininet/ns-wininet-internet_per_conn_optionw
const (
	wiPerConnection        = 75
	wiRefresh              = 37
	wiProxySettingsChanged = 95
	wiConnFlags            = 1
	wiConnProxy            = 2
	wiConnBypass           = 3
	wiConnAutoURL          = 4
	wiConnFlagsUI          = 10
)

type wiOption struct {
	option uint32
	value  uintptr // union: DWORD, WCHAR* or FILETIME; Windows x64 only
}
type wiOptions struct {
	size     uint32
	name     *uint16
	count    uint32
	errIndex uint32
	array    *wiOption
}
type winInetBrowserProxy struct{}

var winInetBrowserDLL = syscall.NewLazyDLL("wininet.dll")

func winQueryBrowserProxy(flags uint32) (browserProxyState, error) {
	var s browserProxyState
	opts := [4]wiOption{{option: flags}, {option: wiConnProxy}, {option: wiConnBypass}, {option: wiConnAutoURL}}
	list := wiOptions{name: nil, count: uint32(len(opts)), array: &opts[0]}
	list.size = uint32(unsafe.Sizeof(list))
	size := list.size
	r, _, _ := winInetBrowserDLL.NewProc("InternetQueryOptionW").Call(0, wiPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	defer func() {
		for i := 1; i < len(opts); i++ {
			if opts[i].value != 0 {
				kernel.NewProc("GlobalFree").Call(opts[i].value)
			}
		}
	}()
	if r == 0 {
		return s, fmt.Errorf("Не удалось прочитать системный прокси Windows")
	}
	s.Flags = uint32(opts[0].value)
	server, e := wiQueryString(opts[1].value)
	if e != nil {
		return s, e
	}
	bypass, e := wiQueryString(opts[2].value)
	if e != nil {
		return s, e
	}
	pac, e := wiQueryString(opts[3].value)
	if e != nil {
		return s, e
	}
	s.Server, s.BypassHash, s.PACHash = server, headerMask(bypass), headerMask(pac)
	return s, nil
}

func wiQueryString(p uintptr) (string, error) {
	if p == 0 {
		return "", nil
	}
	const maxChars = 32768
	u := (*uint16)(unsafe.Pointer(p))
	for n := 0; n < maxChars; n++ {
		if *(*uint16)(unsafe.Add(unsafe.Pointer(u), n*2)) == 0 {
			return syscall.UTF16ToString(unsafe.Slice(u, n)), nil
		}
	}
	return "", fmt.Errorf("Значение системного прокси слишком длинное")
}

func (winInetBrowserProxy) current() (browserProxyState, error) {
	s, e := winQueryBrowserProxy(wiConnFlagsUI)
	if e != nil {
		return winQueryBrowserProxy(wiConnFlags)
	}
	return s, nil
}
func (winInetBrowserProxy) change(flags uint32, server string) error {
	if err := inspectBrowserProxyPolicies(); err != nil {
		return err
	}
	u, e := syscall.UTF16PtrFromString(server)
	if e != nil {
		return fmt.Errorf("Недопустимый адрес системного прокси")
	}
	// Do not touch the user's PAC URL or proxy bypass list.
	opts := [2]wiOption{{option: wiConnProxy, value: uintptr(unsafe.Pointer(u))}, {option: wiConnFlags, value: uintptr(flags)}}
	list := wiOptions{count: uint32(len(opts)), array: &opts[0]}
	list.size = uint32(unsafe.Sizeof(list))
	r, _, _ := winInetBrowserDLL.NewProc("InternetSetOptionW").Call(0, wiPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(list.size))
	runtime.KeepAlive(u)
	if r == 0 {
		return fmt.Errorf("Windows отказала в изменении системного прокси")
	}
	return nil
}
func (winInetBrowserProxy) notify() {
	set := winInetBrowserDLL.NewProc("InternetSetOptionW")
	set.Call(0, wiProxySettingsChanged, 0, 0)
	set.Call(0, wiRefresh, 0, 0)
}

func browserProxyPolicyDWORD(hive syscall.Handle, path, name string) (uint32, bool, error) {
	const keyQuery = 1
	var key syscall.Handle
	e := syscall.RegOpenKeyEx(hive, utf(path), 0, keyQuery, &key)
	if e == syscall.ERROR_FILE_NOT_FOUND {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	defer syscall.RegCloseKey(key)
	var typ, n uint32
	var v uint32
	n = 4
	e = syscall.RegQueryValueEx(key, utf(name), nil, &typ, (*byte)(unsafe.Pointer(&v)), &n)
	if e == syscall.ERROR_FILE_NOT_FOUND {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	if typ != 4 || n != 4 {
		return 0, false, fmt.Errorf("неизвестный тип политики")
	}
	return v, true, nil
}

func inspectBrowserProxyPolicies() error {
	const netSettings = `Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	const iePanel = `Software\Policies\Microsoft\Internet Explorer\Control Panel`
	for _, check := range []struct {
		hive       syscall.Handle
		path, name string
		restrict   func(uint32) bool
	}{
		{syscall.HKEY_LOCAL_MACHINE, netSettings, "ProxySettingsPerUser", func(v uint32) bool { return v != 1 }},
		{syscall.HKEY_CURRENT_USER, iePanel, "Proxy", func(v uint32) bool { return v != 0 }},
		{syscall.HKEY_LOCAL_MACHINE, iePanel, "Proxy", func(v uint32) bool { return v != 0 }},
	} {
		v, found, e := browserProxyPolicyDWORD(check.hive, check.path, check.name)
		if e != nil || (found && check.restrict(v)) {
			return fmt.Errorf("Системный прокси управляется политикой Windows. XProxy не изменил его")
		}
	}
	return nil
}

func browserProxyOwnUser() error {
	// Do not apply a per-user change to an alternate account supplied at UAC.
	deny := fmt.Errorf("Запустите XProxy из той же учётной записи Windows, что и браузер")
	h := call("GetShellWindow")
	if h == 0 {
		return deny
	}
	var pid uint32
	if call("GetWindowThreadProcessId", h, uintptr(unsafe.Pointer(&pid))) == 0 || pid == 0 {
		return deny
	}
	const processQueryLimited = 0x1000
	const tokenQuery = 8
	shell, e := syscall.OpenProcess(processQueryLimited, false, pid)
	if e != nil {
		return deny
	}
	defer syscall.CloseHandle(shell)
	current, e := syscall.GetCurrentProcess()
	if e != nil {
		return deny
	}
	tokenSID := func(h syscall.Handle) (string, error) {
		var token syscall.Token
		if e := syscall.OpenProcessToken(h, tokenQuery, &token); e != nil {
			return "", e
		}
		defer token.Close()
		info, e := token.GetTokenUser()
		if e != nil {
			return "", e
		}
		return info.User.Sid.String()
	}
	mine, e := tokenSID(current)
	if e != nil {
		return deny
	}
	explorer, e := tokenSID(shell)
	if e != nil || mine == "" || mine != explorer {
		return deny
	}
	return nil
}
