//go:build windows

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const appSpecialNDISProduct = "{4EC4289E-7F4B-424C-8EA9-B7AC9850FFBE}"
const appSpecialNDISPackage = "{1BC332AE-8F52-4165-A529-66C1121CB507}"
const appSpecialNDISUpgrade = "{74C235C7-5053-4EAD-8E9B-8B41131ACEB3}"
const appSpecialNDISManufacturer = "NT KERNEL"
const appSpecialNDISVersion = "3.6.2.1"
const appSpecialNDISMsiTitle = "Windows Packet Filter x64"
const appSpecialNDISMsiMachine = 4

type appSpecialNDISMsiIdentity struct {
	product, packageID, maker, version, title, template, allUsers, upgrade string
}

func (m appSpecialNDISMsiIdentity) valid() bool {
	return strings.EqualFold(m.product, appSpecialNDISProduct) && strings.EqualFold(m.packageID, appSpecialNDISPackage) &&
		m.maker == appSpecialNDISManufacturer && m.version == appSpecialNDISVersion && m.title == appSpecialNDISMsiTitle &&
		m.template == "x64;1033" && m.allUsers == "1" && strings.EqualFold(m.upgrade, appSpecialNDISUpgrade)
}

type appSpecialNDISReceipt struct {
	identity               appSpecialNDISMsiIdentity
	localPackage, localSHA string
}

func appSpecialNDISMsiDLL(sys string) (*syscall.LazyDLL, error) {
	path := filepath.Join(sys, "msi.dll")
	if err := appUpdatePathCheck(path, false); err != nil {
		return nil, err
	}
	return syscall.NewLazyDLL(path), nil
}

func appSpecialNDISMsiText(get func(*uint16, *uint32) uintptr) (string, error) {
	var b [4096]uint16
	n := uint32(len(b))
	if c := get(&b[0], &n); c != 0 {
		return "", syscall.Errno(c)
	}
	if n >= uint32(len(b)) {
		return "", errors.New("Не подтверждена длина значения Windows Installer")
	}
	return syscall.UTF16ToString(b[:n]), nil
}

func appSpecialNDISMsiClose(msi *syscall.LazyDLL, h uint32) {
	if h != 0 {
		msi.NewProc("MsiCloseHandle").Call(uintptr(h))
	}
}

// This opens only the verified download or protected Windows Installer cache
// read-only. It never uses MsiOpenPackage, evaluation, repair, or Win32_Product.
func appSpecialNDISMsiSource(sys, path string) (appSpecialNDISMsiIdentity, error) {
	var id appSpecialNDISMsiIdentity
	msi, err := appSpecialNDISMsiDLL(sys)
	if err != nil {
		return id, err
	}
	var db uint32
	rc, _, _ := msi.NewProc("MsiOpenDatabaseW").Call(uintptr(unsafe.Pointer(utf(path))), 0, uintptr(unsafe.Pointer(&db)))
	if rc != 0 || db == 0 {
		return id, fmt.Errorf("Не открыт проверочный MSI (%d)", rc)
	}
	defer appSpecialNDISMsiClose(msi, db)
	for _, p := range []struct {
		name  string
		value *string
	}{
		{"ProductCode", &id.product}, {"Manufacturer", &id.maker}, {"ProductVersion", &id.version},
		{"ProductName", &id.title}, {"ALLUSERS", &id.allUsers}, {"UpgradeCode", &id.upgrade},
	} {
		*p.value, err = appSpecialNDISMsiDBProperty(msi, db, p.name)
		if err != nil {
			return id, err
		}
	}
	var summary uint32
	rc, _, _ = msi.NewProc("MsiGetSummaryInformationW").Call(uintptr(db), 0, 0, uintptr(unsafe.Pointer(&summary)))
	if rc != 0 || summary == 0 {
		return id, fmt.Errorf("Не открыты сведения проверочного MSI (%d)", rc)
	}
	defer appSpecialNDISMsiClose(msi, summary)
	for _, p := range []struct {
		id    uintptr
		value *string
	}{{7, &id.template}, {9, &id.packageID}} {
		var kind uint32
		*p.value, err = appSpecialNDISMsiText(func(s *uint16, n *uint32) uintptr {
			c, _, _ := msi.NewProc("MsiSummaryInfoGetPropertyW").Call(uintptr(summary), p.id, uintptr(unsafe.Pointer(&kind)), 0, 0, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(n)))
			return c
		})
		if err != nil || kind != 30 {
			return id, errors.New("Не подтверждена архитектура или PackageCode проверочного MSI")
		}
	}
	return id, nil
}

func appSpecialNDISMsiDBProperty(msi *syscall.LazyDLL, db uint32, name string) (string, error) {
	// All callers use fixed property names listed above, not external input.
	query := "SELECT `Value` FROM `Property` WHERE `Property`='" + name + "'"
	var view, rec uint32
	rc, _, _ := msi.NewProc("MsiDatabaseOpenViewW").Call(uintptr(db), uintptr(unsafe.Pointer(utf(query))), uintptr(unsafe.Pointer(&view)))
	if rc != 0 || view == 0 {
		return "", fmt.Errorf("Не открыто поле проверочного MSI (%d)", rc)
	}
	defer appSpecialNDISMsiClose(msi, view)
	if rc, _, _ := msi.NewProc("MsiViewExecute").Call(uintptr(view), 0); rc != 0 {
		return "", syscall.Errno(rc)
	}
	if rc, _, _ := msi.NewProc("MsiViewFetch").Call(uintptr(view), uintptr(unsafe.Pointer(&rec))); rc != 0 || rec == 0 {
		return "", fmt.Errorf("Отсутствует поле проверочного MSI (%d)", rc)
	}
	defer appSpecialNDISMsiClose(msi, rec)
	value, err := appSpecialNDISMsiText(func(s *uint16, n *uint32) uintptr {
		c, _, _ := msi.NewProc("MsiRecordGetStringW").Call(uintptr(rec), 1, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(n)))
		return c
	})
	if err != nil {
		return "", err
	}
	var extra uint32
	rc, _, _ = msi.NewProc("MsiViewFetch").Call(uintptr(view), uintptr(unsafe.Pointer(&extra)))
	appSpecialNDISMsiClose(msi, extra)
	if rc != 259 {
		return "", errors.New("Неоднозначное поле проверочного MSI")
	}
	return value, nil
}

func appSpecialNDISMsiMachineInfo(msi *syscall.LazyDLL, product, name string) (string, error) {
	return appSpecialNDISMsiText(func(s *uint16, n *uint32) uintptr {
		c, _, _ := msi.NewProc("MsiGetProductInfoExW").Call(uintptr(unsafe.Pointer(utf(product))), 0, appSpecialNDISMsiMachine,
			uintptr(unsafe.Pointer(utf(name))), uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(n)))
		return c
	})
}

var appSpecialNDISCachedName = regexp.MustCompile("(?i)^[0-9a-f]{1,24}[.]msi$")

func appSpecialNDISInstalledMsi(sys string) (*appSpecialNDISReceipt, bool, error) {
	msi, err := appSpecialNDISMsiDLL(sys)
	if err != nil {
		return nil, false, err
	}
	code, err := appSpecialNDISMsiMachineInfo(msi, appSpecialNDISProduct, "PackageCode")
	absent := errors.Is(err, syscall.Errno(1605))
	if err != nil && !absent {
		return nil, false, err
	}
	alternate, err := appSpecialNDISAlternateMsi(msi)
	if err != nil || alternate {
		return nil, alternate, err
	}
	if absent {
		return nil, false, nil
	}
	if !strings.EqualFold(code, appSpecialNDISPackage) {
		return nil, true, nil
	}
	for _, p := range []struct{ name, want string }{
		{"State", "5"}, {"Transforms", ""}, {"InstalledProductName", appSpecialNDISMsiTitle},
		{"Publisher", appSpecialNDISManufacturer}, {"VersionString", appSpecialNDISVersion},
	} {
		got, err := appSpecialNDISMsiMachineInfo(msi, appSpecialNDISProduct, p.name)
		if err != nil {
			return nil, false, err
		}
		if got != p.want {
			return nil, true, nil
		}
	}
	// Reject patches of any state. ProductCode/PackageCode may otherwise
	// still name the unpatched base while Windows would execute a transform.
	var patch, product [39]uint16
	var context uint32
	rc, _, _ := msi.NewProc("MsiEnumPatchesExW").Call(uintptr(unsafe.Pointer(utf(appSpecialNDISProduct))), 0, appSpecialNDISMsiMachine,
		15, 0, uintptr(unsafe.Pointer(&patch[0])), uintptr(unsafe.Pointer(&product[0])), uintptr(unsafe.Pointer(&context)), 0, 0)
	if rc == 0 {
		return nil, true, nil
	}
	if rc != 259 {
		return nil, false, syscall.Errno(rc)
	}

	cache, err := appSpecialNDISMsiMachineInfo(msi, appSpecialNDISProduct, "LocalPackage")
	if err != nil {
		return nil, false, err
	}
	cacheDir := filepath.Join(filepath.Dir(sys), "Installer")
	if cache != filepath.Clean(cache) || !strings.EqualFold(filepath.Dir(cache), cacheDir) || !appSpecialNDISCachedName.MatchString(filepath.Base(cache)) {
		return nil, false, errors.New("Штатная запись MSI Windows Packet Filter не указывает в системный кэш Windows Installer")
	}
	if err := appUpdatePathCheck(cacheDir, true); err != nil {
		return nil, false, err
	}
	// Windows Installer can strip cabinets in its cache. Never use that
	// filename as the uninstall source. Require its exact MSI identity and
	// stable protected bytes while independently staging the original MSI.
	if err := appSetupCommonDirectoryACL(cache, true); err != nil {
		return nil, false, err
	}
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(cache, false, false, true, true)
	if err != nil {
		return nil, false, err
	}
	defer closeFile()
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if size == 0 || size > 2<<20 {
		return nil, false, errors.New("Неподтверждённый системный MSI Windows Packet Filter")
	}
	bytes := make([]byte, size)
	var n uint32
	if err := syscall.ReadFile(h, bytes, &n, nil); err != nil || uint64(n) != size {
		return nil, false, errors.New("Не подтверждены файлы кэша установки Windows Packet Filter")
	}
	id, err := appSpecialNDISMsiSource(sys, cache)
	if err != nil || !id.valid() {
		return nil, false, errors.New("Системный кэш MSI не соответствует исходному Windows Packet Filter")
	}
	return &appSpecialNDISReceipt{identity: id, localPackage: cache, localSHA: hash(bytes)}, false, nil
}

// Reject any other release in the official upgrade family or another
// registered machine MSI that names this packet filter. No other product is
// inspected beyond its product name; no raw installation paths are followed.
func appSpecialNDISAlternateMsi(msi *syscall.LazyDLL) (bool, error) {
	// Each Windows Installer enumeration must stay on the same thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for index := uintptr(0); index < 32; index++ {
		var id [39]uint16
		rc, _, _ := msi.NewProc("MsiEnumRelatedProductsW").Call(uintptr(unsafe.Pointer(utf(appSpecialNDISUpgrade))), 0, index, uintptr(unsafe.Pointer(&id[0])))
		if rc == 259 {
			break
		}
		if rc != 0 {
			return false, syscall.Errno(rc)
		}
		if !strings.EqualFold(syscall.UTF16ToString(id[:]), appSpecialNDISProduct) {
			return true, nil
		}
		if index == 31 {
			return false, errors.New("Слишком много регистраций Windows Packet Filter")
		}
	}
	// Exact ID cannot be concurrently registered in a user context; the
	// vendor's supported package is ALLUSERS=1.
	var userID [39]uint16
	var context uint32
	var sid [184]uint16
	n := uint32(len(sid))
	rc, _, _ := msi.NewProc("MsiEnumProductsExW").Call(uintptr(unsafe.Pointer(utf(appSpecialNDISProduct))),
		uintptr(unsafe.Pointer(utf("S-1-1-0"))), 3, 0, uintptr(unsafe.Pointer(&userID[0])), uintptr(unsafe.Pointer(&context)),
		uintptr(unsafe.Pointer(&sid[0])), uintptr(unsafe.Pointer(&n)))
	if rc == 0 {
		return true, nil
	}
	if rc != 259 {
		return false, syscall.Errno(rc)
	}
	for index := uintptr(0); index < 4096; index++ {
		var id [39]uint16
		var scope uint32
		rc, _, _ := msi.NewProc("MsiEnumProductsExW").Call(0, 0, appSpecialNDISMsiMachine, index, uintptr(unsafe.Pointer(&id[0])), uintptr(unsafe.Pointer(&scope)), 0, 0)
		if rc == 259 {
			return false, nil
		}
		if rc != 0 {
			return false, syscall.Errno(rc)
		}
		code := syscall.UTF16ToString(id[:])
		if scope != appSpecialNDISMsiMachine || code == "" {
			return false, errors.New("Неподтверждённый контекст Windows Installer")
		}
		if strings.EqualFold(code, appSpecialNDISProduct) {
			continue
		}
		name, e := appSpecialNDISMsiMachineInfo(msi, code, "InstalledProductName")
		if e != nil {
			name, e = appSpecialNDISMsiMachineInfo(msi, code, "ProductName")
		}
		if e != nil {
			return false, errors.New("Неполная проверка альтернативных пакетов Windows Packet Filter")
		}
		if appSpecialNDISMsiLooksLikeFilter(name) {
			return true, nil
		}
	}
	return false, errors.New("Не завершилась проверка регистрации Windows Packet Filter")
}

func appSpecialNDISMsiLooksLikeFilter(name string) bool {
	s := strings.ToLower(name)
	return strings.Contains(s, "windows packet filter") || strings.Contains(s, "winpkfilter")
}
