//go:build windows

package main

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

// Exercise the real Windows file-save dialog object, but not Show: this test
// neither opens a window nor writes to the real Desktop. The Shell's GetFolder
// contract before Show identifies the folder that would be opened. Independently
// resolve the user's actual Desktop, rather than assuming %USERPROFILE%\Desktop
// (which may be wrong with OneDrive, Group Policy or folder redirection).
func TestBackupSaveDialogResolvesWindowsDesktopBeforeShow(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rc, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2) // COINIT_APARTMENTTHREADED
	if int32(rc) < 0 {
		t.Fatalf("initializing COM: HRESULT 0x%08x", uint32(rc))
	}
	defer appUpdateOle.NewProc("CoUninitialize").Call()

	desktopID := syscall.GUID{Data1: 0xb4bfcc3a, Data2: 0xdb2c, Data3: 0x424c, Data4: [8]byte{0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41}}
	itemIID := syscall.GUID{Data1: 0x43826d1e, Data2: 0xe718, Data3: 0x42ee, Data4: [8]byte{0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe}}
	var desktop uintptr
	rc, _, _ = shell.NewProc("SHGetKnownFolderItem").Call(uintptr(unsafe.Pointer(&desktopID)), 0, 0,
		uintptr(unsafe.Pointer(&itemIID)), uintptr(unsafe.Pointer(&desktop)))
	if int32(rc) < 0 || desktop == 0 {
		t.Fatalf("resolving Desktop shell item: HRESULT 0x%08x", uint32(rc))
	}
	defer appSetupCOM(desktop, 2) // IUnknown::Release

	dialog := newBackupSaveDialog()
	if dialog == 0 {
		t.Fatal("could not create and configure IFileSaveDialog")
	}
	defer appSetupCOM(dialog, 2)

	var options uint32
	if rc = appSetupCOM(dialog, 10, uintptr(unsafe.Pointer(&options))); int32(rc) < 0 { // IFileDialog::GetOptions
		t.Fatalf("reading Save As options: HRESULT 0x%08x", uint32(rc))
	}
	const required = 0x2 | 0x8 | 0x40 | 0x800 | 0x02000000 // overwrite, cwd, filesystem, existing folder, no Recent item
	if options&required != required {
		t.Fatalf("missing required Save As options: 0x%08x", required&^options)
	}

	var initial uintptr
	if rc = appSetupCOM(dialog, 13, uintptr(unsafe.Pointer(&initial))); int32(rc) < 0 || initial == 0 { // IFileDialog::GetFolder
		t.Fatalf("reading initial folder: HRESULT 0x%08x", uint32(rc))
	}
	defer appSetupCOM(initial, 2)

	var order int32
	const sichintCanonical = 0x10000000
	rc = appSetupCOM(initial, 7, desktop, sichintCanonical, uintptr(unsafe.Pointer(&order))) // IShellItem::Compare
	if int32(rc) < 0 || order != 0 {
		t.Fatalf("initial folder is not the Windows Desktop: HRESULT 0x%08x, order %d", uint32(rc), order)
	}
}
