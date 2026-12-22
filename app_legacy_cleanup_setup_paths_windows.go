//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

type appLegacyCleanupSetupFile struct {
	leaf     string
	identity syscall.ByHandleFileInformation
	proof    appSetupProof
}

type appLegacyCleanupSetupOpen func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error)

func appLegacyCleanupSetupReleasePath(base, leaf string) string {
	switch leaf {
	case appUpdateInstalledName, appUpdatePreviousName:
		return filepath.Join(base, leaf)
	default:
		return ""
	}
}

// Only fixed filenames inside XProxyApp are considered. For a known file
// without its ARP entry, the independently signed release and the protected,
// native installation path are both required. Do not follow hint paths from
// registry strings, shortcuts, directory scans or untrusted exports.
func appLegacyCleanupScanSetupReleaseFile(base, leaf string, trust appUpdateTrust, proofs []appSetupProof, open appLegacyCleanupSetupOpen) (appLegacyCleanupSetupFile, bool) {
	var zero appLegacyCleanupSetupFile
	path := appLegacyCleanupSetupReleasePath(base, leaf)
	if path == "" {
		return zero, true
	}
	h, info, closeFile, err := open(path, false)
	if os.IsNotExist(err) {
		return zero, false
	}
	if err != nil {
		return zero, true
	}
	defer closeFile()
	for _, proof := range proofs {
		manifest, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		if err == nil && appLegacyCleanupStartupFileMatches(h, info, manifest) {
			return appLegacyCleanupSetupFile{leaf: leaf, identity: info, proof: proof}, false
		}
	}
	return zero, true
}

func appLegacyCleanupRemoveSetupReleaseFile(base string, f appLegacyCleanupSetupFile, trust appUpdateTrust, open appLegacyCleanupSetupOpen) error {
	path := appLegacyCleanupSetupReleasePath(base, f.leaf)
	if path == "" {
		return errors.New("Имя файла установки XProxy не относится к штатным")
	}
	manifest, err := verifyAppRelease(trust, f.proof.manifest, f.proof.signature)
	if err != nil {
		return errors.New("Подпись файла установки XProxy больше не подтверждается")
	}
	h, info, closeFile, err := open(path, true)
	if err != nil {
		return err
	}
	defer func() {
		if closeFile != nil {
			closeFile()
		}
	}()
	if info != f.identity || !appLegacyCleanupStartupFileMatches(h, info, manifest) {
		return errors.New("Файл установки XProxy изменился во время очистки и сохранён")
	}
	yes := byte(1) // FILE_DISPOSITION_INFO.DeleteFile, Win32 BOOLEAN.
	ok, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
	if ok == 0 {
		return winErr
	}
	closeFile()
	closeFile = nil
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("Windows ещё не подтвердила удаление файла установки XProxy")
	}
	return nil
}
