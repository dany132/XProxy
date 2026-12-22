//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const vendorDesktopShortcutName = "ProxiFyre.lnk"
const vendorDesktopShortcutDescription = "Configure and manage ProxiFyre"
const vendorDesktopLinkLimit = 32 << 10

// FOLDERID_PublicDesktop, used by the per-machine MSI's DesktopFolder.
// This is neither the personal desktop nor the Start menu.
var vendorPublicDesktopID = syscall.GUID{
	Data1: 0xc4aa340d, Data2: 0xf20f, Data3: 0x4863,
	Data4: [8]byte{0xaf, 0xef, 0xf8, 0x7e, 0xf2, 0xe6, 0xba, 0x25},
}

type vendorDesktopShortcut struct {
	dir         string
	volume      uint32
	indexHi     uint32
	indexLo     uint32
	snapshotUTC time.Time
}

func vendorPublicDesktop(flags uintptr) string {
	var p *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(
		uintptr(unsafe.Pointer(&vendorPublicDesktopID)), flags, 0, uintptr(unsafe.Pointer(&p)))
	if rc != 0 || p == nil {
		return ""
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return ""
	}
	return filepath.Clean(syscall.UTF16ToString(unsafe.Slice(p, n)))
}

func stockVendorPublicDesktop() string {
	dir := vendorPublicDesktop(0)
	def := vendorPublicDesktop(0x400 /* KF_FLAG_DEFAULT_PATH */)
	// Do not change files in redirected or uncertain destinations.
	if dir == "" || !strings.EqualFold(dir, def) {
		return ""
	}
	return dir
}

func vendorShortcutHandlePath(h syscall.Handle) string {
	p := make([]uint16, 32768)
	n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(
		uintptr(h), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), 0)
	if n == 0 || n >= uintptr(len(p)) {
		return ""
	}
	s := syscall.UTF16ToString(p[:n])
	return filepath.Clean(strings.TrimPrefix(s, "\\\\?\\"))
}

func openVendorDesktop(path string) (syscall.Handle, syscall.ByHandleFileInformation, bool) {
	var info syscall.ByHandleFileInformation
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' {
		return 0, info, false
	}
	drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(volume + "\\"))))
	if drive != 3 { // Only local fixed drives.
		return 0, info, false
	}
	for q := path; ; q = filepath.Dir(q) {
		if !nonReparse(q, true) {
			return 0, info, false
		}
		if filepath.Dir(q) == q {
			break
		}
	}
	h, err := syscall.CreateFile(utf(path), 0x80 /* FILE_READ_ATTRIBUTES */, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, 0x02000000|0x00200000 /* BACKUP_SEMANTICS|OPEN_REPARSE_POINT */, 0)
	if err != nil {
		return 0, info, false
	}
	if syscall.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&0x410 != syscall.FILE_ATTRIBUTE_DIRECTORY ||
		!strings.EqualFold(vendorShortcutHandlePath(h), path) {
		_ = syscall.CloseHandle(h)
		return 0, info, false
	}
	return h, info, true
}

func captureVendorDesktopShortcut() vendorDesktopShortcut {
	return captureVendorDesktopShortcutAt(stockVendorPublicDesktop())
}

func captureVendorDesktopShortcutAt(dir string) vendorDesktopShortcut {
	h, info, ok := openVendorDesktop(dir)
	if !ok {
		return vendorDesktopShortcut{}
	}
	defer syscall.CloseHandle(h)
	if _, err := os.Lstat(filepath.Join(dir, vendorDesktopShortcutName)); !os.IsNotExist(err) {
		return vendorDesktopShortcut{}
	}
	return vendorDesktopShortcut{dir, info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, time.Now().UTC()}
}

func (s vendorDesktopShortcut) removeNew(appDir string) {
	s.removeNewAt(stockVendorPublicDesktop(), appDir)
}

func (s vendorDesktopShortcut) removeNewAt(dir, appDir string) bool {
	if dir == "" || !strings.EqualFold(dir, s.dir) || s.snapshotUTC.IsZero() {
		return false
	}
	parent, info, ok := openVendorDesktop(dir)
	if !ok {
		return false
	}
	defer syscall.CloseHandle(parent)
	if info.VolumeSerialNumber != s.volume || info.FileIndexHigh != s.indexHi || info.FileIndexLow != s.indexLo {
		return false
	}
	path := filepath.Join(dir, vendorDesktopShortcutName)
	// Deny writers and renames throughout validation and deletion. Delete via
	// this same handle, not by opening the path a second time.
	h, err := syscall.CreateFile(utf(path), syscall.GENERIC_READ|0x10000 /* DELETE */, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, 0x00200000 /* OPEN_REPARSE_POINT */, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if syscall.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&0x410 != 0 ||
		info.NumberOfLinks != 1 || info.VolumeSerialNumber != s.volume ||
		info.FileSizeHigh != 0 || info.FileSizeLow > vendorDesktopLinkLimit ||
		!strings.EqualFold(vendorShortcutHandlePath(h), path) {
		return false
	}
	// A creation marked earlier than our pre-install snapshot is not ours.
	if time.Unix(0, info.CreationTime.Nanoseconds()).UTC().Before(s.snapshotUTC) {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, vendorDesktopLinkLimit+1))
	if err != nil || len(b) != int(info.FileSizeLow) || !matchesVendorDesktopLink(b, dir, appDir) {
		return false
	}
	var remove byte = 1 // FILE_DISPOSITION_INFO.DeleteFile is a Win32 BOOLEAN.
	rc, _, _ := kernel.NewProc("SetFileInformationByHandle").Call(
		uintptr(h), 4 /* FileDispositionInfo */, uintptr(unsafe.Pointer(&remove)), unsafe.Sizeof(remove))
	return rc != 0
}

var vendorShellLinkClass = []byte{0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}

func vendorShortcutString(b []byte, wide, terminated bool) (string, bool) {
	if len(b) == 0 {
		return "", !terminated
	}
	if wide {
		if len(b)%2 != 0 && !terminated {
			return "", false
		}
		r := make([]uint16, 0, len(b)/2)
		for len(b) >= 2 {
			w := binary.LittleEndian.Uint16(b)
			if w == 0 {
				if !terminated {
					return "", false
				}
				return string(utf16.Decode(r)), true
			}
			r = append(r, w)
			b = b[2:]
		}
		return string(utf16.Decode(r)), !terminated
	}
	if terminated {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return "", false
		}
		b = b[:i]
	}
	// Do not guess the encoding of an ANSI-only non-ASCII path.
	for _, c := range b {
		if c == 0 || c >= 128 {
			return "", false
		}
	}
	return string(b), true
}

func sameVendorShortcutPath(got, want string) bool {
	return filepath.IsAbs(got) && strings.EqualFold(filepath.Clean(got), filepath.Clean(want))
}

// Read chosen MS-SHLLINK fields without invoking ShellLink.Resolve, opening
// the target, evaluating environment variables or querying a network path.
func matchesVendorDesktopLink(b []byte, desktop, appDir string) bool {
	if len(b) < 76 || len(b) > vendorDesktopLinkLimit ||
		binary.LittleEndian.Uint32(b) != 76 || !bytes.Equal(b[4:20], vendorShellLinkClass) || !filepath.IsAbs(appDir) {
		return false
	}
	target := filepath.Join(appDir, "ProxiFyreUI.exe")
	flags := binary.LittleEndian.Uint32(b[20:])
	if flags&0x16 != 0x16 || flags&(0x100|0x200|0x1000|0x02000000) != 0 {
		// Require local LinkInfo, description, working directory. Reject
		// exp-string/advertised or alternative environment targets.
		return false
	}
	b = b[76:]
	if flags&1 != 0 {
		if len(b) < 2 {
			return false
		}
		n := int(binary.LittleEndian.Uint16(b)) + 2
		if n > len(b) {
			return false
		}
		b = b[n:]
	}
	if len(b) < 0x1c {
		return false
	}
	size := int(binary.LittleEndian.Uint32(b))
	head := int(binary.LittleEndian.Uint32(b[4:]))
	if size > len(b) || head > size || (head != 0x1c && head < 0x24) ||
		binary.LittleEndian.Uint32(b[8:]) != 1 || binary.LittleEndian.Uint32(b[20:]) != 0 {
		return false
	}
	info := b[:size]
	first, last, wide := 16, 24, false
	if head >= 0x24 && binary.LittleEndian.Uint32(info[28:]) != 0 && binary.LittleEndian.Uint32(info[32:]) != 0 {
		first, last, wide = 28, 32, true
	}
	at := func(idx int) (string, bool) {
		offset := int(binary.LittleEndian.Uint32(info[idx:]))
		if offset < head || offset >= len(info) {
			return "", false
		}
		return vendorShortcutString(info[offset:], wide, true)
	}
	base, baseOK := at(first)
	suffix, suffixOK := at(last)
	if !baseOK || !suffixOK || !filepath.IsAbs(base) ||
		suffix != "" && !filepath.IsLocal(suffix) ||
		!sameVendorShortcutPath(filepath.Join(base, suffix), target) {
		return false
	}
	b = b[size:]
	wide = flags&0x80 != 0
	for _, flag := range [...]uint32{4, 8, 16, 32, 64} {
		if flags&flag == 0 {
			continue
		}
		if len(b) < 2 {
			return false
		}
		n := int(binary.LittleEndian.Uint16(b))
		if wide {
			n *= 2
		}
		if n > len(b)-2 {
			return false
		}
		value, ok := vendorShortcutString(b[2:2+n], wide, false)
		if !ok {
			return false
		}
		switch flag {
		case 4:
			if value != vendorDesktopShortcutDescription {
				return false
			}
		case 8:
			if value != "" {
				// RelativePath is optional; when present it may not name a
				// different target. Join only against the captured desktop.
				if filepath.IsAbs(value) || filepath.VolumeName(value) != "" ||
					!sameVendorShortcutPath(filepath.Join(desktop, value), target) {
					return false
				}
			}
		case 16:
			if !sameVendorShortcutPath(value, appDir) {
				return false
			}
		case 32:
			if value != "" {
				return false
			}
		}
		b = b[2+n:]
	}
	for len(b) >= 4 {
		n := int(binary.LittleEndian.Uint32(b))
		if n == 0 {
			return len(b) == 4
		}
		if n < 8 || n > len(b) {
			return false
		}
		switch binary.LittleEndian.Uint32(b[4:]) {
		case 0xa0000003, 0xa0000005, 0xa0000009, 0xa000000b: // ordinary local/tracker properties
		case 0xa0000007: // IconEnvironmentDataBlock affects only the displayed icon.
			if n != 0x314 {
				return false
			}
		default:
			return false // Unknown or alternate target data.
		}
		b = b[n:]
	}
	return false
}
