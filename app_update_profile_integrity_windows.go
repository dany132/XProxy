//go:build windows

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// This domain-separated, fixed-size fingerprint covers the verified Windows
// account, exact local settings directory, and existence and bytes of the two
// live settings files. Only the fingerprint is inherited by the update helper.
// No paths, settings, or credentials are passed in command arguments.
type appUpdateProfileIntegrity [sha256.Size]byte

var errAppUpdateProfileIntegrity = errors.New("Не подтверждена сохранность настроек XProxy. Обновление отменено")

func captureAppUpdateProfileIntegrity() (appUpdateProfileIntegrity, error) {
	sid, root, err := verifiedStateIdentity()
	if err != nil {
		return appUpdateProfileIntegrity{}, errAppUpdateProfileIntegrity
	}
	return appUpdateProfileIntegrityAt(sid, root)
}

func appUpdateProfileIntegrityAt(sid, root string) (appUpdateProfileIntegrity, error) {
	if !startupSIDPattern.MatchString(sid) || !filepath.IsAbs(root) || filepath.Clean(root) != root ||
		filepath.Base(root) != "XProxy" {
		return appUpdateProfileIntegrity{}, errAppUpdateProfileIntegrity
	}
	h := sha256.New()
	io.WriteString(h, "XProxy update settings integrity v1\x00")
	io.WriteString(h, sid)
	io.WriteString(h, "\x00")
	io.WriteString(h, root)
	io.WriteString(h, "\x00")
	for _, f := range []struct {
		name  string
		limit int64
	}{
		{"profiles.dpapi", 64 << 20},
		{"preferences.json", 1 << 20},
	} {
		io.WriteString(h, f.name)
		io.WriteString(h, "\x00")
		present, digest, err := appUpdateProfileFileFingerprint(filepath.Join(root, f.name), f.limit)
		if err != nil {
			return appUpdateProfileIntegrity{}, fmt.Errorf("%w (%s)", errAppUpdateProfileIntegrity, f.name)
		}
		if present {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		h.Write(digest[:])
	}
	var out appUpdateProfileIntegrity
	h.Sum(out[:0])
	if out == (appUpdateProfileIntegrity{}) {
		return out, errAppUpdateProfileIntegrity
	}
	return out, nil
}

// Open the exact leaf without following reparse points, and deny concurrent
// writers/deletion while reading. The verified profile root is held by the
// caller's profile identity guard. Neither plaintext nor raw encrypted bytes
// leave this function.
func appUpdateProfileFileFingerprint(path string, limit int64) (bool, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	const openReparsePoint = 0x00200000
	h, err := syscall.CreateFile(utf(path), syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil,
		syscall.OPEN_EXISTING, openReparsePoint, 0)
	if os.IsNotExist(err) {
		return false, zero, nil
	}
	if err != nil {
		return false, zero, err
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		syscall.CloseHandle(h)
		return false, zero, errAppUpdateProfileIntegrity
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	kind, err := syscall.GetFileType(h)
	if err != nil || kind != 1 || syscall.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.NumberOfLinks != 1 {
		return false, zero, errAppUpdateProfileIntegrity
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if size > uint64(limit) {
		return false, zero, errAppUpdateProfileIntegrity
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, limit+1))
	if err != nil || n < 0 || uint64(n) != size {
		return false, zero, errAppUpdateProfileIntegrity
	}
	var out [sha256.Size]byte
	hash.Sum(out[:0])
	return true, out, nil
}

func validateAppUpdateProfileIntegrity(wanted appUpdateProfileIntegrity) error {
	if wanted == (appUpdateProfileIntegrity{}) {
		return errAppUpdateProfileIntegrity
	}
	current, err := captureAppUpdateProfileIntegrity()
	if err != nil || current != wanted {
		return errAppUpdateProfileIntegrity
	}
	return nil
}

// The resume pipe implementation accepts only a fixed-size record, checks
// the handle kind, consumes without blocking and closes it. Keep the existing
// route resume format untouched; pass this independent digest in its own pipe.
func appUpdateProfileIntegrityPipe(v appUpdateProfileIntegrity) (syscall.Handle, error) {
	if v == (appUpdateProfileIntegrity{}) {
		return 0, errAppUpdateProfileIntegrity
	}
	return appUpdateResumePipe(appUpdateResume(v))
}

func consumeAppUpdateProfileIntegrity(raw string, exclude ...syscall.Handle) (appUpdateProfileIntegrity, error) {
	h, err := parseAppUpdateHandle(raw)
	if err != nil {
		return appUpdateProfileIntegrity{}, errAppUpdateProfileIntegrity
	}
	for _, reserved := range exclude {
		if h == reserved {
			return appUpdateProfileIntegrity{}, errAppUpdateProfileIntegrity
		}
	}
	v := appUpdateProfileIntegrity(consumeAppUpdateResume(raw, 0))
	if v == (appUpdateProfileIntegrity{}) {
		return v, errAppUpdateProfileIntegrity
	}
	return v, nil
}
