//go:build windows

package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

const appModelInsufficientBuffer = 122

var (
	rulePackageFamilyFromFullName = kernel.NewProc("PackageFamilyNameFromFullName")
	rulePackagesByFamily          = kernel.NewProc("GetPackagesByPackageFamily")
	rulePackagePathByFullName     = kernel.NewProc("GetPackagePathByFullName")
)

func rulePackageFamily(fullName string) string {
	if rulePackageFamilyFromFullName.Find() != nil {
		return ""
	}
	name, err := syscall.UTF16PtrFromString(fullName)
	if err != nil {
		return ""
	}
	family := make([]uint16, 512)
	size := uint32(len(family))
	if rc, _, _ := rulePackageFamilyFromFullName.Call(
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&family[0]))); rc != 0 || size == 0 || int(size) > len(family) {
		return ""
	}
	return syscall.UTF16ToString(family[:size])
}

// registeredRulePackages asks Windows for the current user's registered
// versions. It does not enumerate WindowsApps or guess from a directory name.
func registeredRulePackages(oldFullName string) []registeredAppPackage {
	return registeredRulePackageFamily(rulePackageFamily(oldFullName))
}

func registeredRulePackageFamily(familyName string) []registeredAppPackage {
	if familyName == "" || rulePackagesByFamily.Find() != nil || rulePackagePathByFullName.Find() != nil {
		return nil
	}
	family, err := syscall.UTF16PtrFromString(familyName)
	if err != nil {
		return nil
	}
	for i := 0; i < 2; i++ { // bounded retry if registration changes concurrently
		var count, bufferLen uint32
		rc, _, _ := rulePackagesByFamily.Call(
			uintptr(unsafe.Pointer(family)), uintptr(unsafe.Pointer(&count)), 0,
			uintptr(unsafe.Pointer(&bufferLen)), 0)
		if rc != appModelInsufficientBuffer || count == 0 || count > 64 || bufferLen == 0 || bufferLen > 32768 {
			return nil
		}
		names := make([]*uint16, count)
		buffer := make([]uint16, bufferLen)
		rc, _, _ = rulePackagesByFamily.Call(
			uintptr(unsafe.Pointer(family)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&names[0])),
			uintptr(unsafe.Pointer(&bufferLen)), uintptr(unsafe.Pointer(&buffer[0])))
		if rc == appModelInsufficientBuffer {
			continue
		}
		if rc != 0 || int(count) > len(names) || int(bufferLen) > len(buffer) {
			return nil
		}
		out := make([]registeredAppPackage, 0, count)
		base := uintptr(unsafe.Pointer(&buffer[0]))
		end := base + uintptr(bufferLen)*2
		for _, wide := range names[:count] {
			p := uintptr(unsafe.Pointer(wide))
			if p < base || p >= end || (p-base)%2 != 0 {
				continue
			}
			name := syscall.UTF16ToString(buffer[(p-base)/2 : bufferLen])
			if name != "" {
				out = append(out, registeredAppPackage{name, packagePathForRule(wide)})
			}
		}
		runtime.KeepAlive(buffer)
		return out
	}
	return nil
}

func packagePathForRule(name *uint16) string {
	var size uint32
	rc, _, _ := rulePackagePathByFullName.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&size)), 0)
	if rc != appModelInsufficientBuffer || size == 0 || size > 32768 {
		return ""
	}
	buf := make([]uint16, size)
	rc, _, _ = rulePackagePathByFullName.Call(
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf[0])))
	if rc != 0 || size == 0 || int(size) > len(buf) {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}
