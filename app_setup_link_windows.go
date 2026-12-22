//go:build windows

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var appSetupCommonPrograms = syscall.GUID{Data1: 0x0139d44e, Data2: 0x6afe, Data3: 0x49f2, Data4: [8]byte{0x86, 0x90, 0x3d, 0xaf, 0xca, 0xe6, 0xff, 0xb8}}
var appSetupCLSIDLink = syscall.GUID{Data1: 0x00021401, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
var appSetupIIDLinkW = syscall.GUID{Data1: 0x000214f9, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
var appSetupIIDPersistFile = syscall.GUID{Data1: 0x0000010b, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}

func appSetupCommonLinkFolder(flags uintptr) (string, error) {
	var result *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&appSetupCommonPrograms)), flags, 0, uintptr(unsafe.Pointer(&result)))
	if rc != 0 || result == nil {
		return "", fmt.Errorf("Не удалось найти меню «Пуск» (0x%08x)", uint32(rc))
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(result)))
	name := make([]uint16, 0, 260)
	for i := 0; i < 32768; i++ {
		v := *(*uint16)(unsafe.Add(unsafe.Pointer(result), i*2))
		if v == 0 {
			return filepath.Clean(syscall.UTF16ToString(name)), nil
		}
		name = append(name, v)
	}
	return "", fmt.Errorf("Некорректный путь меню «Пуск»")
}

func appSetupTrustedSID(p uintptr) bool {
	if p == 0 {
		return false
	}
	s, err := (*syscall.SID)(unsafe.Pointer(p)).String()
	if err != nil {
		return false
	}
	switch s {
	case "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return true // LocalSystem, builtin Administrators, Windows TrustedInstaller.
	}
	return false
}

// Only privileged trustees may replace path components, change their ACL
// or set reparse data. For the leaf, regular users cannot add any entry.
// Ignore inherit-only ACEs: descendant paths are independently checked.
func appSetupCommonDirectoryACL(dir string, leaf bool) error {
	var sd uintptr
	rc, _, _ := appUpdateSecurity.NewProc("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(utf(dir))), 1, 5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	unsafeACL := fmt.Errorf("Установщик не подтвердил защиту каталога меню «Пуск»")
	if rc != 0 || sd == 0 {
		return unsafeACL
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	if !appSetupTrustedSID(owner) || len(acl) < 8 {
		return unsafeACL
	}
	mask := uint32(0x000d0150 | 0x50000000)
	if leaf {
		mask |= 0x6
	} // add file and directory
	count := int(*(*uint16)(unsafe.Pointer(&acl[4])))
	offset := 8
	for i := 0; i < count; i++ {
		if offset+4 > len(acl) {
			return unsafeACL
		}
		p := acl[offset:]
		n := int(*(*uint16)(unsafe.Pointer(&p[2])))
		if n < 4 || n > len(p) {
			return unsafeACL
		}
		offset += n
		if p[1]&8 != 0 {
			continue
		}
		switch p[0] {
		case 1: // Deny ACE: never opens a write path.
			continue
		case 0:
			if n < 16 {
				return unsafeACL
			}
			access := *(*uint32)(unsafe.Pointer(&p[4]))
			if access&mask != 0 && !appSetupTrustedSID(uintptr(unsafe.Pointer(&p[8]))) {
				return unsafeACL
			}
		default:
			return unsafeACL // unusual or conditional ACL: fail closed.
		}
	}
	return nil
}

func appSetupStartLink() (string, error) {
	dir, err := appSetupCommonLinkFolder(0)
	if err != nil {
		return "", err
	}
	ordinary, err := appSetupCommonLinkFolder(0x400 | 0x200) // KF_FLAG_DEFAULT_PATH | KF_FLAG_NOT_PARENT_RELATIVE
	if err != nil {
		return "", err
	}
	vol := filepath.VolumeName(dir)
	if !strings.EqualFold(dir, ordinary) || !filepath.IsAbs(dir) || len(vol) != 2 || vol[1] != ':' {
		return "", fmt.Errorf("Установщик не записывает ярлыки в перенаправленное меню «Пуск»")
	}
	for p := dir; ; p = filepath.Dir(p) {
		if err := appUpdatePathCheck(p, true); err != nil {
			return "", err
		}
		if err := appSetupCommonDirectoryACL(p, p == dir); err != nil {
			return "", err
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return filepath.Join(dir, "XProxy.lnk"), nil
}

//go:uintptrescapes
func appSetupCOM(obj uintptr, index uintptr, args ...uintptr) uintptr {
	vtable := *(*uintptr)(unsafe.Pointer(obj))
	f := *(*uintptr)(unsafe.Pointer(vtable + index*unsafe.Sizeof(obj)))
	r, _, _ := syscall.SyscallN(f, append([]uintptr{obj}, args...)...)
	return r
}

// Read or create a shell link through Windows COM. Loading does not resolve or
// execute it. The uninstall checks both the exact target and empty arguments.
func appSetupShellLink(path, dest string, write bool) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	status, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2)
	if int32(status) < 0 {
		return false, fmt.Errorf("COM initialization (0x%08x)", uint32(status))
	}
	defer appUpdateOle.NewProc("CoUninitialize").Call()
	var link, persist uintptr
	status, _, _ = appUpdateOle.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&appSetupCLSIDLink)), 0, 1, uintptr(unsafe.Pointer(&appSetupIIDLinkW)), uintptr(unsafe.Pointer(&link)))
	if int32(status) < 0 || link == 0 {
		return false, fmt.Errorf("IShellLinkW (0x%08x)", uint32(status))
	}
	defer appSetupCOM(link, 2)
	status = appSetupCOM(link, 0, uintptr(unsafe.Pointer(&appSetupIIDPersistFile)), uintptr(unsafe.Pointer(&persist)))
	if int32(status) < 0 || persist == 0 {
		return false, fmt.Errorf("IPersistFile (0x%08x)", uint32(status))
	}
	defer appSetupCOM(persist, 2)
	// IPersistFile indices: Load=5, Save=6.
	// IShellLinkW indices follow the Windows SDK shobjidl_core interface.
	if write {
		for _, x := range []struct {
			index uintptr
			value string
		}{{20, dest}, {9, filepath.Dir(dest)}, {7, "XProxy"}} {
			if rc := appSetupCOM(link, x.index, uintptr(unsafe.Pointer(utf(x.value)))); int32(rc) < 0 {
				return false, fmt.Errorf("shortcut property (0x%08x)", uint32(rc))
			}
		}
		if rc := appSetupCOM(persist, 6, uintptr(unsafe.Pointer(utf(path))), 1); int32(rc) < 0 {
			return false, fmt.Errorf("shortcut save (0x%08x)", uint32(rc))
		}
		return true, nil
	}
	if err := appUpdatePathCheck(path, false); err != nil {
		return false, err
	}
	if rc := appSetupCOM(persist, 5, uintptr(unsafe.Pointer(utf(path))), 0); int32(rc) < 0 {
		return false, fmt.Errorf("shortcut read (0x%08x)", uint32(rc))
	}
	var target [32768]uint16
	var args [1024]uint16
	if rc := appSetupCOM(link, 3, uintptr(unsafe.Pointer(&target[0])), uintptr(len(target)), 0, 4); rc != 0 {
		return false, nil
	}
	if rc := appSetupCOM(link, 10, uintptr(unsafe.Pointer(&args[0])), uintptr(len(args))); int32(rc) < 0 {
		return false, nil
	}
	return args[0] == 0 && strings.EqualFold(syscall.UTF16ToString(target[:]), dest), nil
}

// A name or target alone does not establish ownership. Store a digest
// and actual NTFS file identity in our protected HKLM registration.
func appSetupLinkProof(path string) (string, error) {
	exists, err := appSetupIsOrdinary(path)
	if err != nil || !exists {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return "", err
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow == 0 || info.FileSizeLow > 64<<10 {
		return "", fmt.Errorf("Неподтверждённый тип файла ярлыка")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (64<<10)+1))
	if err != nil || n != int64(info.FileSizeLow) {
		return "", fmt.Errorf("Не удалось подтвердить файл ярлыка")
	}
	return fmt.Sprintf("%08x:%08x%08x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, h.Sum(nil)), nil
}
