//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type appLegacyPortableRunningHint struct {
	Path   string
	Size   int64
	SHA256 string
}

type appLegacyPortableRemovalResult struct {
	Removed         int
	Preserved       int
	UnverifiedScope bool
}

type appLegacyPortableCandidate struct {
	path   string
	proofs []appReleaseManifest
}

var appLegacyPortableDesktop = syscall.GUID{Data1: 0xb4bfcc3a, Data2: 0xdb2c, Data3: 0x424c, Data4: [8]byte{0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41}}
var appLegacyPortableDownloads = syscall.GUID{Data1: 0x374de290, Data2: 0x123f, Data3: 0x4565, Data4: [8]byte{0x91, 0x64, 0x39, 0xc4, 0x92, 0x5e, 0x46, 0x7b}}

func appLegacyPortableKnownFolder(id *syscall.GUID) (string, error) {
	var p *uint16
	// Read the actual user folder, including supported in-profile moves. Do
	// not create it or silently substitute a default if redirected.
	const dontVerify = 0x4000
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(id)), dontVerify, 0, uintptr(unsafe.Pointer(&p)))
	if rc != 0 || p == nil {
		return "", errors.New("Не подтверждена штатная папка переносных копий XProxy")
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return "", errors.New("Не подтверждён путь папки переносных копий XProxy")
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n)), nil
}

func appLegacyPortableInside(path, profile string) bool {
	if !appFullUninstallCorePathValid(path) || !appFullUninstallCorePathValid(profile) {
		return false
	}
	relative, err := filepath.Rel(profile, path)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func appLegacyPortableCandidates(profile string, dirs []string, hints []appLegacyPortableRunningHint, signed []appReleaseManifest) ([]appLegacyPortableCandidate, bool) {
	var candidates []appLegacyPortableCandidate
	seen := make(map[string]int)
	unverified := false
	add := func(path string, proofs ...appReleaseManifest) {
		if !appUpdatePortablePathSyntax(path) || !appLegacyPortableInside(path, profile) {
			unverified = true
			return
		}
		key := strings.ToLower(path)
		if i, ok := seen[key]; ok {
			candidates[i].proofs = append(candidates[i].proofs, proofs...)
			return
		}
		seen[key] = len(candidates)
		candidates = append(candidates, appLegacyPortableCandidate{path: path, proofs: proofs})
	}
	for _, dir := range dirs {
		if !appLegacyPortableInside(dir, profile) {
			unverified = true
			continue
		}
		add(filepath.Join(dir, "XProxy.exe"), signed...)
		for _, m := range signed {
			// A versioned filename in a standard folder must match that
			// version's exact bytes, not a local version-resource claim.
			add(filepath.Join(dir, appReleaseAssetName(m.Version)), m)
		}
	}
	// The stopped app path is an additional exact hint from the same-SID
	// process guard, not a path decoded from registry/profile or BAT input.
	// Retain copies outside this Windows profile, even if a name is known.
	for _, hint := range hints {
		found := false
		for _, m := range signed {
			if hint.Size == m.Size && hint.SHA256 == m.SHA256 {
				add(hint.Path, m)
				found = true
				break
			}
		}
		if !found {
			unverified = true
		}
	}
	return candidates, unverified
}

func appLegacyPortableRemoveOne(c appLegacyPortableCandidate, sid string) (removed, preserved bool) {
	pin, err := appUpdatePortablePinParents(c.path)
	if os.IsNotExist(err) {
		return false, false
	}
	if err != nil {
		return false, true
	}
	defer appUpdatePortableCloseParents(pin)
	parent, err := appUpdatePortablePhysicalParent(pin)
	if err != nil {
		return false, true
	}
	physical := parent + "\\" + filepath.Base(c.path)
	f, err := appUpdatePortableOpenOriginal(physical, true)
	if os.IsNotExist(err) {
		return false, false
	}
	if err != nil {
		return false, true
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	h := syscall.Handle(f.Fd())
	var info syscall.ByHandleFileInformation
	if !appUpdatePortableCanonicalDOS(h, c.path) || !appUpdatePortableParentsStillPlain(pin) ||
		syscall.GetFileInformationByHandle(h, &info) != nil ||
		appFullUninstallCoreOwner(h, sid) != nil || appLegacyCleanupProfileOwner(h, sid) != nil {
		return false, true
	}
	known := false
	for _, m := range c.proofs {
		if appLegacyCleanupStartupFileMatches(h, info, m) {
			known = true
			break
		}
	}
	if !known {
		return false, true
	}
	var checked syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &checked) != nil || appFullUninstallCoreIdentity(checked, false) != appFullUninstallCoreIdentity(info, false) ||
		!appUpdatePortableParentsStillPlain(pin) || !appUpdatePortableCanonicalDOS(h, c.path) ||
		appFullUninstallCoreOwner(h, sid) != nil || appLegacyCleanupProfileOwner(h, sid) != nil ||
		appUpdatePortableDeleteFile(f) != nil {
		return false, true
	}
	err = f.Close()
	f = nil
	if err != nil {
		return false, true
	}
	// A late replacement is not deleted. Windows may defer deletion until
	// open read handles close; do not report completion unless absent.
	if _, err := os.Lstat(physical); !os.IsNotExist(err) {
		return false, true
	}
	return true, false
}

// The signed special BAT caller must hold the global XProxy idle guard and
// finish normal journal recovery before calling. Interactive identity,
// manifest and release hashes corroborate file ownership; no live app,
// local settings, network path or Windows installation root is managed here.
func appLegacyCleanupRemoveUserPortableCopies(base, stage, sid string, hints []appLegacyPortableRunningHint) (appLegacyPortableRemovalResult, error) {
	var out appLegacyPortableRemovalResult
	if sid == "" || len(hints) > 1 {
		return out, errors.New("Не подтверждена учётная запись или исходный путь переносной копии XProxy")
	}
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return out, err
	}
	defer token.Close()
	got, err := appUpdatePortableTokenSID(token)
	if err != nil || got != sid {
		return out, errStartupIdentityMismatch
	}
	profile, err := appFullUninstallCoreTokenProfile(token)
	if err != nil || !appFullUninstallCorePathValid(profile) {
		return out, errors.New("Не подтверждена папка текущего профиля Windows")
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return out, err
	}
	proofs := appLegacyCleanupHistoricalStartupProofs()
	proofs = append(proofs, appLegacyCleanupCurrentStartupProof(base, stage))
	signed := make([]appReleaseManifest, 0, len(proofs))
	for _, p := range proofs {
		m, err := verifyAppRelease(trust, p.manifest, p.signature)
		if err == nil {
			signed = append(signed, m)
		}
	}
	if len(signed) == 0 {
		return out, errors.New("Нет подтверждённых подписей штатных переносных копий XProxy")
	}
	var dirs []string
	for _, id := range []*syscall.GUID{&appLegacyPortableDesktop, &appLegacyPortableDownloads} {
		dir, err := appLegacyPortableKnownFolder(id)
		if err != nil {
			out.UnverifiedScope = true
		} else {
			dirs = append(dirs, dir)
		}
	}
	candidates, unverified := appLegacyPortableCandidates(profile, dirs, hints, signed)
	out.UnverifiedScope = out.UnverifiedScope || unverified
	err = appUpdateWithPortableUpdaterToken(sid, func(confirmed string) error {
		if confirmed != sid {
			return errStartupIdentityMismatch
		}
		for _, c := range candidates {
			removed, preserved := appLegacyPortableRemoveOne(c, sid)
			if removed {
				out.Removed++
			}
			if preserved {
				out.Preserved++
			}
		}
		return nil
	})
	return out, err
}
