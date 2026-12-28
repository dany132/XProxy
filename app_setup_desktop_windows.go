//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unsafe"
)

const appSetupDesktopLeaf = "XProxy.lnk"
const appSetupDesktopReceipt = "setup-desktop-v1.txt"
const appSetupMaxLink = 64 << 10

var errSetupDesktopUnsafe = errors.New("Не подтверждён ярлык XProxy на рабочем столе")
var appSetupDesktopProofPattern = regexp.MustCompile("^[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{64}$")

type appSetupDesktopClaim struct{ sid, desktop, proof string }

func appSetupParseDesktopClaim(b []byte) (appSetupDesktopClaim, error) {
	sid, rest, foundSID := strings.Cut(string(b), "\n")
	desktop, proof, foundPath := strings.Cut(rest, "\n")
	if !foundSID || !foundPath || len(sid) > 184 || !startupSIDPattern.MatchString(sid) ||
		!appUpdateDigestPattern.MatchString(desktop) || !appSetupDesktopProofPattern.MatchString(proof) {
		return appSetupDesktopClaim{}, errSetupDesktopUnsafe
	}
	return appSetupDesktopClaim{sid, desktop, proof}, nil
}

// Use the actual known folder, not the default path or Public Desktop.
// Supplying the explicitly verified linked token selects the same user's
// profile even when the wizard itself is running with an elevated token.
func appSetupDesktopFolder(token syscall.Token) (string, error) {
	var path *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&appLegacyPortableDesktop)), 0x4000,
		uintptr(token), uintptr(unsafe.Pointer(&path))) // KF_FLAG_DONT_VERIFY.
	if rc != 0 || path == nil {
		return "", errSetupDesktopUnsafe
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(path)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(path), 2*n)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return "", errSetupDesktopUnsafe
	}
	dir := syscall.UTF16ToString(unsafe.Slice(path, n))
	// The pinned-path helper below additionally rejects volume roots,
	// mounted/reparse directories and noncanonical aliases.
	if !appFullUninstallCorePathValid(dir) || filepath.Dir(dir) == dir {
		return "", errSetupDesktopUnsafe
	}
	return dir, nil
}

func appSetupWithDesktopPath(expectedSID string, mutate func(string, string, string, []syscall.Handle) error) error {
	token, sid, err := appUpdatePortableLinkedToken()
	if err != nil {
		return err
	}
	defer token.Close()
	if sid != expectedSID || sid == "" {
		return errStartupIdentityMismatch
	}
	_, err = appUpdateRunWithPortableToken(token, sid, func(actualSID string) error {
		dir, err := appSetupDesktopFolder(token)
		if err != nil {
			return err
		}
		// Pin the entire actual folder; the helper's EXE-only syntax checks
		// apply to a synthetic last component which is never accessed.
		pin, err := appUpdatePortablePinParents(filepath.Join(dir, appUpdateInstalledName))
		if err != nil {
			return err
		}
		defer appUpdatePortableCloseParents(pin)
		// The ancestor pins don't request READ_CONTROL. Open the same
		// already pinned leaf with just the rights to verify its owner/DACL.
		parent, _, closeParent, err := appFullUninstallCoreOpenAccess(dir, true, false, true, false)
		if err != nil {
			return err
		}
		defer closeParent()
		if appFullUninstallCoreOwner(parent, actualSID) != nil || appLegacyCleanupProfileOwner(parent, actualSID) != nil {
			return errSetupDesktopUnsafe
		}
		physical, err := appUpdatePortablePhysicalParent(pin)
		if err != nil {
			return err
		}
		return mutate(actualSID, filepath.Join(dir, appSetupDesktopLeaf), physical, pin)
	})
	return err
}

func appSetupDesktopFileProof(f *os.File, expectedPath, sid string, pin []syscall.Handle) (string, error) {
	h := syscall.Handle(f.Fd())
	var info syscall.ByHandleFileInformation
	if !appUpdatePortableCanonicalDOS(h, expectedPath) || !appUpdatePortableParentsStillPlain(pin) ||
		syscall.GetFileInformationByHandle(h, &info) != nil || appFullUninstallCoreOwner(h, sid) != nil ||
		appLegacyCleanupProfileOwner(h, sid) != nil || info.NumberOfLinks != 1 || info.FileSizeHigh != 0 ||
		info.FileSizeLow == 0 || info.FileSizeLow > appSetupMaxLink ||
		info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT|0x40) != 0 {
		return "", errSetupDesktopUnsafe
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, appSetupMaxLink+1))
	if err != nil || n != int64(info.FileSizeLow) {
		return "", errSetupDesktopUnsafe
	}
	return fmt.Sprintf("%08x:%08x%08x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, digest.Sum(nil)), nil
}

// Called with restricted rights and pinned local parent. Never overwrite an
// existing file, even if its name or target looks like XProxy. Use an
// exclusive newly created handle and rename that exact handle without replace.
func appSetupPublishDesktopShortcut(sid, path, physical string, pin []syscall.Handle, payload []byte, prior string) (string, error) {
	if len(payload) == 0 || len(payload) > appSetupMaxLink || filepath.Base(path) != appSetupDesktopLeaf {
		return "", errSetupDesktopUnsafe
	}
	link := physical + "\\" + appSetupDesktopLeaf
	old, err := appUpdatePortableOpenOriginal(link, false)
	if err == nil {
		defer old.Close()
		proof, e := appSetupDesktopFileProof(old, path, sid, pin)
		if prior != "" && e == nil && proof == prior {
			return proof, nil // already our unchanged shortcut.
		}
		return "", errSetupDesktopUnsafe
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "", err
	}
	leaf := fmt.Sprintf(".xproxy-link-%x.tmp", nonce)
	name := physical + "\\" + leaf
	h, err := syscall.CreateFile(utf(name), syscall.GENERIC_READ|syscall.GENERIC_WRITE|appUpdateDelete,
		syscall.FILE_SHARE_READ, nil, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(h), name)
	keep := false
	defer func() {
		if !keep {
			_ = appUpdatePortableDeleteFile(f)
		}
		_ = f.Close()
	}()
	if _, err := f.Write(payload); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	expected := filepath.Join(filepath.Dir(path), leaf)
	proof, err := appSetupDesktopFileProof(f, expected, sid, pin)
	if err != nil {
		return "", err
	}
	if err := appUpdatePortableRename(f, link); err != nil {
		return "", err // also handles a competing creation without overwrite.
	}
	check, err := appSetupDesktopFileProof(f, path, sid, pin)
	if err != nil || check != proof {
		return "", errSetupDesktopUnsafe
	}
	keep = true
	return proof, nil
}

func appSetupDesktopPathDigest(path string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(path))))
}

func appSetupDeleteDesktopLinkAt(claim appSetupDesktopClaim, sid, path, physical string, pin []syscall.Handle) error {
	if sid != claim.sid || filepath.Base(path) != appSetupDesktopLeaf || appSetupDesktopPathDigest(path) != claim.desktop {
		return errSetupDesktopUnsafe
	}
	f, err := appUpdatePortableOpenOriginal(physical+"\\"+appSetupDesktopLeaf, true)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	proof, err := appSetupDesktopFileProof(f, path, sid, pin)
	if err != nil || proof != claim.proof {
		return errSetupDesktopUnsafe
	}
	return appUpdatePortableDeleteFile(f)
}

func appSetupDeleteDesktopShortcut(claim appSetupDesktopClaim) error {
	return appSetupWithDesktopPath(claim.sid, func(sid, path, physical string, pin []syscall.Handle) error {
		return appSetupDeleteDesktopLinkAt(claim, sid, path, physical, pin)
	})
}

func appSetupReadDesktopClaim(base string) (appSetupDesktopClaim, error) {
	path := filepath.Join(base, appSetupDesktopReceipt)
	if err := appSetupCheckExecutable(path); err != nil {
		if os.IsNotExist(err) {
			return appSetupDesktopClaim{}, nil
		}
		return appSetupDesktopClaim{}, err
	}
	b, err := appUpdateReadLocal(path, 512)
	if err != nil {
		return appSetupDesktopClaim{}, err
	}
	return appSetupParseDesktopClaim(b)
}

func appSetupWriteDesktopClaim(base string, claim appSetupDesktopClaim, replace bool) error {
	f, err := os.CreateTemp(base, "setup-desktop-proof-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, writeErr := io.WriteString(f, claim.sid+"\n"+claim.desktop+"\n"+claim.proof)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err := appSetupProtectExecutable(tmp); err != nil {
		return err
	}
	return appUpdateMove(tmp, filepath.Join(base, appSetupDesktopReceipt), replace)
}

func appSetupCreateDesktopShortcut(base string, expected appReleaseManifest) error {
	canonical, err := appSetupInstalledBasePath()
	if err != nil || base != canonical || appUpdateProtectedDir(base, false) != nil {
		return errSetupDesktopUnsafe
	}
	sid, err := startupUser()
	if err != nil {
		return err
	}
	prior, err := appSetupReadDesktopClaim(base)
	if err != nil || prior.sid != "" && prior.sid != sid {
		return errSetupDesktopUnsafe
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	installed, err := appSetupVerifyInstalledFile(dest)
	if err != nil || installed != expected {
		return errSetupDesktopUnsafe
	}
	// COM never receives a user-controlled write path. Generate a direct
	// link with no arguments in the existing protected application folder.
	tmp, err := os.CreateTemp(base, "setup-desktop-link-*.lnk")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Close(); err != nil {
		return err
	}
	if ok, err := appSetupShellLink(name, dest, true); !ok || err != nil {
		return errSetupDesktopUnsafe
	}
	if ok, err := appSetupShellLink(name, dest, false); !ok || err != nil {
		return errSetupDesktopUnsafe
	}
	payload, err := appUpdateReadLocal(name, appSetupMaxLink)
	if err != nil {
		return err
	}
	claim := appSetupDesktopClaim{sid: sid}
	err = appSetupWithDesktopPath(sid, func(sid, path, physical string, pin []syscall.Handle) error {
		var e error
		claim.desktop = appSetupDesktopPathDigest(path)
		var proof string
		if prior.desktop == claim.desktop {
			proof = prior.proof
		} else if prior.proof != "" {
			// Don't discard the old Desktop's receipt after redirection.
			return errSetupDesktopUnsafe
		}
		claim.proof, e = appSetupPublishDesktopShortcut(sid, path, physical, pin, payload, proof)
		return e
	})
	if err != nil || claim == prior {
		return err
	}
	if err := appSetupWriteDesktopClaim(base, claim, prior.proof != ""); err != nil {
		// The limitation is that interruption may leave an unclaimed link.
		// Never guess its ownership or delete a subsequent replacement.
		return errors.Join(err, appSetupDeleteDesktopShortcut(claim))
	}
	return nil
}

// Shared by ordinary uninstall and the special BAT installed-app path. Only
// after canonical XProxy ownership and actual removal were confirmed. Unknown,
// edited, nonlocal or foreign-SID shortcuts are left untouched.
func appSetupRemoveDesktopShortcut(base string) error {
	canonical, err := appSetupInstalledBasePath()
	if err != nil || base != canonical || appUpdateProtectedDir(base, false) != nil {
		return errSetupDesktopUnsafe
	}
	claim, err := appSetupReadDesktopClaim(base)
	if err != nil || claim.proof == "" {
		return err
	}
	if err := appSetupDeleteDesktopShortcut(claim); err != nil {
		return err
	}
	return os.Remove(filepath.Join(base, appSetupDesktopReceipt))
}
