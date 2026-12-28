//go:build windows

package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var errStartupLaunchMoved = errors.New("Не удалось подтвердить, где сейчас находится запущенный XProxy.exe. Полностью закройте XProxy, откройте переносной EXE из его текущей папки и снова включите автозапуск. Удалять настройки и прежнюю задачу не нужно")

type startupLaunchImage struct {
	original string
	file     *os.File
	id       syscall.ByHandleFileInformation
}

// Immutable after initialization, before GUI workers start. An attributes-only
// handle with DELETE sharing does not prevent moving or updating the portable.
var startupManualLaunch *startupLaunchImage

func rememberStartupLaunchImage(path string) func() {
	path = strings.TrimPrefix(path, `\\?\`)
	base, err := appUpdateBasePath()
	if err != nil || appUpdatePortableOriginPath != "" || !portableStartupOriginShape(base, path) {
		return func() {}
	}
	im, err := openStartupLaunchImage(path)
	if err != nil {
		return func() {}
	}
	// The separate restricted-user update identity, when available, must
	// agree with the object we just opened. No filename search or fallback.
	if id := appUpdatePortableLaunchIdentity; id != nil &&
		(id.Volume != im.id.VolumeSerialNumber || id.High != im.id.FileIndexHigh || id.Low != im.id.FileIndexLow) {
		im.file.Close()
		return func() {}
	}
	startupManualLaunch = im
	return func() { im.file.Close() }
}

func sameStartupLaunchFile(a, b syscall.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber != 0 && (a.FileIndexHigh != 0 || a.FileIndexLow != 0) &&
		a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh && a.FileIndexLow == b.FileIndexLow
}

func openStartupLaunchImage(path string) (*startupLaunchImage, error) {
	_, original, unlock, err := appFullUninstallCoreOpenAccess(path, false, false, false, false)
	if err != nil {
		return nil, errStartupLaunchMoved
	}
	defer unlock()
	const fileReadAttributes = 0x80
	h, err := syscall.CreateFile(utf(path), fileReadAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errStartupLaunchMoved
	}
	var inf syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &inf) != nil || !sameStartupLaunchFile(original, inf) {
		syscall.CloseHandle(h)
		return nil, errStartupLaunchMoved
	}
	f := os.NewFile(uintptr(h), "XProxy launch image")
	if f == nil {
		syscall.CloseHandle(h)
		return nil, errStartupLaunchMoved
	}
	return &startupLaunchImage{path, f, inf}, nil
}

// Resolve only the retained object, never its stale launch path, a guessed
// replacement, siblings, a directory scan, or a filename supplied by a task.
// The consuming read checks the ID of its held handle and the release digest.
func checkedStartupLaunchSource(base, original string, image *startupLaunchImage) (string, *syscall.ByHandleFileInformation, error) {
	if image == nil || !strings.EqualFold(original, image.original) || !portableStartupOriginShape(base, original) {
		return "", nil, errStartupLaunchMoved
	}
	var path string
	raw, err := image.file.SyscallConn()
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			buf := make([]uint16, 32768)
			n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(fd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
			if n > 0 && n < uintptr(len(buf)) {
				path = strings.TrimPrefix(syscall.UTF16ToString(buf[:n]), `\\?\`)
			}
		})
	}
	if err != nil || !portableStartupOriginShape(base, path) {
		return "", nil, errStartupLaunchMoved
	}
	return path, &image.id, nil
}
