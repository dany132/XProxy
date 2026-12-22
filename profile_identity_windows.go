//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	errProfileIdentityMismatch = errors.New("XProxy запущен от имени другой учётной записи Windows. Настройки не открыты и не изменены. Войдите в Windows под той же учётной записью администратора, с которой вы настраивали XProxy")
	errProfileIdentityUnknown  = errors.New("Не удалось подтвердить учётную запись Windows текущего рабочего стола. Настройки не открыты и не изменены. Запустите XProxy с рабочего стола")
	errProfileLocalRoot        = errors.New("Не подтверждена локальная папка настроек Windows. Настройки не открыты и не изменены. Проверьте параметр LOCALAPPDATA и запустите XProxy снова из той же учётной записи")
)

type profileIdentitySession struct {
	sid, root string
}

// Set once before the ordinary application's first profile access. It never
// changes while the application is running. Non-GUI installer/cleanup modes
// have their own identity and path validation.
var confirmedProfileIdentity profileIdentitySession

func validatedProfileLocalDir() string {
	return confirmedProfileIdentity.root
}

func verifiedStateIdentity() (sid, root string, err error) {
	identity := confirmedProfileIdentity
	if identity.sid == "" || identity.root == "" {
		return "", "", errProfileIdentityUnknown
	}
	return identity.sid, identity.root, nil
}

func confirmProfileIdentity(readSID func() (string, string, error),
	readKnown func() (string, error), env string,
	pin func(string, string) (func(), error)) (profileIdentitySession, func(), error) {
	var zero profileIdentitySession
	sid, err := checkedStartupSID(readSID)
	if err != nil {
		if errors.Is(err, errStartupIdentityMismatch) {
			return zero, nil, errProfileIdentityMismatch
		}
		return zero, nil, errProfileIdentityUnknown
	}
	known, err := readKnown()
	// Do not silently adopt a changed inherited environment or accept an
	// empty/relative path. The Windows known folder is bound to the current
	// (already matched) user token, not to the location of the executable.
	if err != nil || !appFullUninstallCorePathValid(known) ||
		filepath.Dir(known) == known || !appFullUninstallCorePathValid(env) ||
		!strings.EqualFold(known, env) {
		return zero, nil, errProfileLocalRoot
	}
	root := filepath.Join(known, "XProxy")
	release, err := pin(known, root)
	if err != nil || release == nil {
		if release != nil {
			release()
		}
		return zero, nil, errProfileLocalRoot
	}
	return profileIdentitySession{sid: sid, root: root}, release, nil
}

func profileKnownLocalAppData() (string, error) {
	// FOLDERID_LocalAppData, current process token, without creating anything.
	id := syscall.GUID{Data1: 0xf1b32785, Data2: 0x6fba, Data3: 0x4fcf, Data4: [8]byte{0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91}}
	var p *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&id)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if rc != 0 || p == nil {
		return "", errProfileLocalRoot
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return "", errProfileLocalRoot
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n)), nil
}

// Validate and hold the directory chain against renaming/removal for the
// session. Never follow a junction, symlink, or unconfirmed normalized path.
// A new XProxy directory is created only after the account and known folder
// have been matched and the parent chain is pinned. No profile contents are
// read or modified here.
func pinProfileRoot(known, root string) (func(), error) {
	if root != filepath.Join(known, "XProxy") {
		return nil, errProfileLocalRoot
	}
	closeKnown, err := profileOpenDirectoryChain(known)
	if err != nil {
		return nil, err
	}
	defer closeKnown()
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	closeRoot, err := profileOpenDirectoryChain(root)
	return closeRoot, err
}

func initializeProfileIdentity() (func(), error) {
	identity, release, err := confirmProfileIdentity(startupInteractiveSIDs,
		profileKnownLocalAppData, os.Getenv("LOCALAPPDATA"), pinProfileRoot)
	if err != nil {
		return nil, err
	}
	confirmedProfileIdentity = identity
	return release, nil
}

// Win32's FILE_READ_ATTRIBUTES alone does not enforce a deny-delete share
// reservation. Use FILE_LIST_DIRECTORY as well, so each directory handle
// participates in file sharing, and retain every verified ancestor.
func profileOpenDirectoryChain(path string) (func(), error) {
	if !appFullUninstallCorePathValid(path) {
		return nil, errProfileLocalRoot
	}
	var handles []syscall.Handle
	closeAll := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = syscall.CloseHandle(handles[i])
		}
		handles = nil
	}
	var chain []string
	for p := path; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		const dirAccess = 0x1 | 0x80             // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
		const dirFlags = 0x02000000 | 0x00200000 // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
		h, err := syscall.CreateFile(utf(p), dirAccess, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, dirFlags, 0)
		if err != nil {
			closeAll()
			return nil, err
		}
		handles = append(handles, h)
		var info syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
			closeAll()
			return nil, err
		}
		if info.FileAttributes&(0x400|0x40) != 0 || info.FileAttributes&0x10 == 0 {
			closeAll()
			return nil, errProfileLocalRoot
		}
		b := make([]uint16, 32768)
		n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
		if n == 0 || n >= uintptr(len(b)) || !strings.EqualFold(strings.TrimPrefix(syscall.UTF16ToString(b[:n]), `\\?\`), p) {
			closeAll()
			return nil, errProfileLocalRoot
		}
	}
	return closeAll, nil
}

// The scheduled task can begin before the desktop shell exists at logon.
// Retry only unknown desktop identity, never an identity mismatch or an
// unconfirmed path. The identity guard still precedes all profile access.
func waitForProfileStartupIdentity(startup bool, initialize func() (func(), error),
	wait func(), attempts int) (func(), error) {
	for n := 0; ; n++ {
		release, err := initialize()
		if !startup || !errors.Is(err, errProfileIdentityUnknown) || n+1 >= attempts {
			return release, err
		}
		wait()
	}
}

func initializeProfileIdentityForStartup(startup bool) (func(), error) {
	return waitForProfileStartupIdentity(startup, initializeProfileIdentity,
		func() { time.Sleep(250 * time.Millisecond) }, 81)
}
