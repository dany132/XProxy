//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"xproxy/internal/setupbundle"
)

const (
	appUpdateInstalledDir  = "XProxyApp"
	appUpdateInstalledName = "XProxy.exe"
	appUpdateStagedName    = "payload.exe"
	appUpdateSetupPartial  = "setup.download"
	appUpdatePreviousName  = "XProxy.previous.exe"
	appUpdateMode          = "--xproxy-apply-release"
	appUpdateReadyMode     = "--xproxy-update-restarted"
	// The directory can be read/executed by standard users, but only
	// Administrators and LocalSystem can write files or modify its ACL.
	appUpdateACL         = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	appUpdateSynchronize = 0x00100000
)

var (
	appUpdateStagePattern = regexp.MustCompile("^stage-[a-f0-9]{32}$")
	appUpdateSecurity     = syscall.NewLazyDLL("advapi32.dll")
	appUpdateOle          = syscall.NewLazyDLL("ole32.dll")
)

func appUpdatePathCheck(p string, dir bool) error {
	a, err := syscall.GetFileAttributes(utf(p))
	if err != nil {
		return err
	}
	if a&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (a&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return errors.New("путь обновления не является обычным локальным каталогом или файлом")
	}
	return nil
}

func appUpdateBasePath() (string, error) {
	// FOLDERID_ProgramFilesX64. Do not trust inherited environment variables
	// for any directory from which the elevated updater executes code.
	id := syscall.GUID{Data1: 0x6d809377, Data2: 0x6af0, Data3: 0x444b, Data4: [8]byte{0x89, 0x57, 0xa3, 0x77, 0x3f, 0x02, 0x20, 0x0e}}
	var p *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&id)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if rc != 0 || p == nil {
		return "", errors.New("не удалось найти системный каталог Program Files")
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	var units []uint16
	for addr := uintptr(unsafe.Pointer(p)); len(units) < 32768; addr += 2 {
		u := *(*uint16)(unsafe.Pointer(addr))
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	s := filepath.Clean(syscall.UTF16ToString(units))
	vol := filepath.VolumeName(s)
	if !filepath.IsAbs(s) || len(vol) != 2 || vol[1] != ':' {
		return "", errors.New("Program Files находится не на локальном диске")
	}
	typeValue, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(vol + "\\"))))
	if typeValue != 3 { // DRIVE_FIXED
		return "", errors.New("для обновления требуется локальный стационарный диск")
	}
	for q := s; ; q = filepath.Dir(q) {
		if err := appUpdatePathCheck(q, true); err != nil {
			return "", err
		}
		if filepath.Dir(q) == q {
			break
		}
	}
	return filepath.Join(s, appUpdateInstalledDir), nil
}

// Keep the existing Task Scheduler command stable. Once the scheduled copy is
// update-aware, it forwards its requested startup mode to the actual updater
// target. An arbitrary portable EXE cannot forward with elevated permissions.
func appUpdateScheduledCopy(base string) string {
	return filepath.Join(filepath.Dir(base), "XProxy", "startup", "XProxy.exe")
}

func forwardAppUpdateStartup() bool {
	base, err := appUpdateBasePath()
	if err != nil {
		return false
	}
	return forwardAppUpdateStartupWith(base, ownExe, restorePortableStartupOrigin, func() bool {
		if !admin() || appUpdateProtectedDir(base, false) != nil {
			return false
		}
		trust, err := configuredAppUpdate()
		if err != nil {
			return false
		}
		installedProof, _ := appSetupReadBinaryProof()
		proofs := append([]appSetupProof{installedProof}, appLegacyCleanupHistoricalStartupProofs()...)
		return forwardVerifiedLegacyStartup(base, appVersion, trust, proofs, appLegacyCleanupOpenStartupCopy,
			appUpdateOpenProtectedLegacyTarget, func(target string) bool {
				cmd := exec.Command(target, "--startup")
				cmd.Dir = base
				if err := cmd.Start(); err != nil {
					return false
				}
				_ = cmd.Process.Release()
				return true
			})
	})
}

func forwardAppUpdateStartupWith(base, source string, restorePortable func() bool, forwardLegacy func() bool) bool {
	if !isStartupScheduledCopy(base, source) {
		return false
	}
	// A valid portable receipt sets the restricted-token update origin.
	// An invalid receipt also suppresses legacy forwarding; keep running
	// this scheduled copy rather than silently starting an older product.
	if restorePortable() {
		return false
	}
	// Only the old fixed scheduler path ever supported forwarding to a
	// legacy installed copy; a missing receipt at the new path never does.
	if !strings.EqualFold(source, appUpdateScheduledCopy(base)) {
		return false
	}
	return forwardLegacy()
}

func appUpdateOpenProtectedLegacyTarget(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	releaseDir, err := profileOpenDirectoryChain(filepath.Dir(path))
	if err != nil {
		return 0, syscall.ByHandleFileInformation{}, nil, err
	}
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(path, false, deleting, true, true)
	if err != nil {
		releaseDir()
		return 0, info, nil, err
	}
	closeAll := func() { closeFile(); releaseDir() }
	if !appFullUninstallCorePrivateHandle(h) || appUpdateProtectedDir(filepath.Dir(path), false) != nil {
		closeAll()
		return 0, info, nil, errors.New("Исполняемый файл XProxy для автозапуска не защищён")
	}
	return h, appFullUninstallCoreIdentity(info, false), closeAll, nil
}

// Only the canonical protected legacy target with EXACTLY the same signed
// current-release bytes may be executed elevated. Hold both leaf and ancestor
// handles without write/delete sharing through process creation. If no proof
// is available, simply run the scheduled copy already started by Windows.
func forwardVerifiedLegacyStartup(base, version string, trust appUpdateTrust, proofs []appSetupProof,
	openSource, openTarget func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error),
	start func(string) bool) bool {
	source, target := appUpdateScheduledCopy(base), filepath.Join(base, appUpdateInstalledName)
	s, si, closeSource, err := openSource(source, false)
	if err != nil {
		return false
	}
	defer closeSource()
	d, di, closeTarget, err := openTarget(target, false)
	if err != nil {
		return false
	}
	defer closeTarget()
	if si.FileSizeHigh != di.FileSizeHigh || si.FileSizeLow != di.FileSizeLow {
		return false
	}
	for _, proof := range proofs {
		m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		if err == nil && m.Version == version && appLegacyCleanupStartupFileMatches(s, si, m) &&
			appLegacyCleanupStartupFileMatches(d, di, m) {
			return start(target)
		}
	}
	return false
}

func appUpdateSDDL() (uintptr, error) {
	var sd uintptr
	r, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(appUpdateACL))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 || sd == 0 {
		return 0, err
	}
	return sd, nil
}

func appUpdateACLParts(sd uintptr) (owner uintptr, dacl []byte, protected bool) {
	var present, def uint32
	var acl uintptr
	var control uint16
	var revision uint32
	getOwner, _, _ := appUpdateSecurity.NewProc("GetSecurityDescriptorOwner").Call(sd, uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&def)))
	getDACL, _, _ := appUpdateSecurity.NewProc("GetSecurityDescriptorDacl").Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&acl)), uintptr(unsafe.Pointer(&def)))
	getControl, _, _ := appUpdateSecurity.NewProc("GetSecurityDescriptorControl").Call(sd, uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&revision)))
	if getOwner == 0 || getDACL == 0 || getControl == 0 || owner == 0 || present == 0 || acl == 0 {
		return 0, nil, false
	}
	const aclLengthOffset = 2
	n := int(*(*uint16)(unsafe.Pointer(acl + aclLengthOffset)))
	if n < 8 || n > 4096 {
		return 0, nil, false
	}
	return owner, unsafe.Slice((*byte)(unsafe.Pointer(acl)), n), control&0x1000 != 0
}

func appUpdateProtectedDir(path string, create bool) error {
	exp, err := appUpdateSDDL()
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(exp)
	if create {
		attr := syscall.SecurityAttributes{SecurityDescriptor: exp}
		attr.Length = uint32(unsafe.Sizeof(attr))
		r, _, createErr := kernel.NewProc("CreateDirectoryW").Call(uintptr(unsafe.Pointer(utf(path))), uintptr(unsafe.Pointer(&attr)))
		if r == 0 && createErr != syscall.Errno(183) {
			return createErr
		}
	}
	if err := appUpdatePathCheck(path, true); err != nil {
		return err
	}
	var actual uintptr
	code, _, _ := appUpdateSecurity.NewProc("GetNamedSecurityInfoW").Call(
		uintptr(unsafe.Pointer(utf(path))), 1, 0x5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&actual)))
	if code != 0 || actual == 0 {
		return errors.New("не удалось проверить права каталога обновления")
	}
	defer kernel.NewProc("LocalFree").Call(actual)
	aOwner, aACL, aProtected := appUpdateACLParts(actual)
	eOwner, eACL, eProtected := appUpdateACLParts(exp)
	if aOwner == 0 || eOwner == 0 || !aProtected || !eProtected || !bytes.Equal(aACL, eACL) {
		return errors.New("каталог обновления не защищён от записи обычными пользователями")
	}
	ok, _, _ := appUpdateSecurity.NewProc("EqualSid").Call(aOwner, eOwner)
	if ok == 0 {
		return errors.New("неверный владелец каталога обновления")
	}
	return nil
}

func inheritedAppUpdateHandle(h syscall.Handle, access uint32) (out syscall.Handle, err error) {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	err = syscall.DuplicateHandle(self, h, self, &out, access, true, 0)
	return
}

func parseAppUpdateHandle(raw string) (syscall.Handle, error) {
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || n == 0 || n >= (1<<62) {
		return 0, errors.New("неверный дескриптор процедуры обновления")
	}
	return syscall.Handle(n), nil
}

func appUpdateRemoveStage(dir string) {
	// Only application-owned filenames; no recursive removal.
	if err := os.Remove(filepath.Join(dir, appUpdateStagedName)); err != nil && !os.IsNotExist(err) {
		// In particular, leave all files alone while the stage EXE is mapped.
		return
	}
	for _, name := range []string{"next.exe", "earlier.exe", appUpdateSetupPartial, appUpdateManifestAsset, appUpdateSignatureAsset} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	_ = os.Remove(dir)
}

func appUpdateCleanStages(base string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !appUpdateStagePattern.MatchString(e.Name()) {
			continue
		}
		f, err := e.Info()
		d := filepath.Join(base, e.Name())
		if err == nil && time.Since(f.ModTime()) > time.Hour && appUpdatePathCheck(d, true) == nil {
			appUpdateRemoveStage(d)
		}
	}
}

func makeAppUpdateStageDir(base string) (string, error) {
	return makeAppUpdateStageDirWith(base, func(path string) error { return os.Mkdir(path, 0700) })
}

func makeAppUpdateStageDirWith(base string, create func(string) error) (string, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	stage := filepath.Join(base, "stage-"+hex.EncodeToString(token[:]))
	if err := create(stage); err != nil {
		return "", err
	}
	return stage, nil
}

func createAppUpdateStage(ctx context.Context, trust appUpdateTrust, r appRelease, progress func(int64), verifying func()) (string, string, error) {
	if appLocalManualRelease {
		return "", "", errAppManualRelease
	}
	base, err := appUpdateBasePath()
	if err != nil {
		return "", "", err
	}
	mode := appUpdateModeForExecutable(ownExe, base)
	if appReleaseIsGitHubPortable(r.Version) {
		stage, err := appUpdatePrepareGitHubPortable(ctx, base, trust, r, func(f *os.File, m appReleaseManifest) error {
			if m != r.appReleaseManifest {
				return errors.New("предложение обновления не совпадает с выпуском GitHub")
			}
			return receiveAppUpdatePayload(ctx, f, trust, r, progress, verifying)
		})
		return stage, appUpdatePortableMode, err
	}
	if appUpdateRequiresSetup(r.Version) && mode != appUpdateReplaceMode {
		return "", mode, errAppUpdateSetupRequired
	}
	download := func(path string, m appReleaseManifest) error {
		if m != r.appReleaseManifest {
			return errors.New("предложение обновления не совпадает с подписанным выпуском")
		}
		return downloadAppUpdatePayload(ctx, path, trust, r, progress, verifying)
	}
	if mode == appUpdatePortableMode {
		stage, err := appUpdatePreparePortable(base, trust, r.manifest, r.signature, func(f *os.File, m appReleaseManifest) error {
			if m != r.appReleaseManifest {
				return errors.New("предложение обновления не совпадает с подписанным выпуском")
			}
			return receiveAppUpdatePayload(ctx, f, trust, r, progress, verifying)
		})
		return stage, mode, err
	}
	if err := appUpdateProtectedDir(base, false); err != nil {
		return "", mode, err
	}
	if err := appUpdatePathCheck(filepath.Join(base, appUpdateInstalledName), false); err != nil {
		return "", mode, err
	}
	appUpdateCleanStages(base)
	stage, err := makeAppUpdateStageDir(base)
	if err != nil {
		return "", mode, err
	}
	ok := false
	defer func() {
		if !ok {
			appUpdateRemoveStage(stage)
		}
	}()
	if err := appUpdateWriteEnvelope(stage, r.manifest, r.signature); err != nil {
		return "", mode, err
	}
	if err := download(filepath.Join(stage, appUpdateStagedName), r.appReleaseManifest); err != nil {
		return "", mode, err
	}
	ok = true
	return stage, mode, nil
}

func downloadAppUpdatePayload(ctx context.Context, path string, trust appUpdateTrust, r appRelease, progress func(int64), verifying func()) error {
	if appUpdateRequiresSetup(r.Version) {
		return stageAppUpdateFromSetup(ctx, appReleaseBinaryClient(), path, trust, r, progress, verifying)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = receiveAppUpdatePayload(ctx, f, trust, r, progress, verifying); err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = validateAppUpdateFile(f, r.appReleaseManifest)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// Download the signed Setup as data, and stage only its verified XProxy PE
// for the existing installed-update transaction. Never run the Setup stub.
func stageAppUpdateFromSetup(ctx context.Context, client *http.Client, path string, trust appUpdateTrust, r appRelease,
	progress func(int64), verifying func()) error {
	if !appUpdateRequiresSetup(r.Version) || r.tag != "v"+r.Version ||
		r.setupSize < setupbundle.MinBundle || r.setupSize > setupbundle.MaxBundle || filepath.Base(path) != appUpdateStagedName {
		return errors.New("не подтверждены размер и адрес установщика XProxy")
	}
	partial := filepath.Join(filepath.Dir(path), appUpdateSetupPartial)
	bundle, err := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() {
		_ = bundle.Close()
		_ = os.Remove(partial)
	}()
	if err := appUpdateSizedBinaryRequest(ctx, client, appDownloadURL(trust, r.tag, appUpdateSetupAssetName(r.Version)),
		bundle, r.setupSize, setupbundle.MaxBundle, appUpdateBinaryIdle, progress); err != nil {
		return err
	}
	if verifying != nil {
		verifying()
	}
	payload, err := verifiedAppUpdateSetupPayload(bundle, trust, r)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := io.CopyN(f, payload, r.Size); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := validateAppUpdateFile(f, r.appReleaseManifest); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func receiveAppUpdatePayload(ctx context.Context, f *os.File, trust appUpdateTrust, r appRelease, progress func(int64), verifying func()) error {
	if appUpdateRequiresSetup(r.Version) {
		return errAppUpdateSetupRequired
	}
	err := appUpdateBinaryRequest(ctx, appReleaseBinaryClient(), appDownloadURL(trust, r.tag, r.Asset), f, r.Size, appUpdateBinaryIdle, progress)
	if err == nil && verifying != nil {
		verifying()
	}
	return err
}

// A signed executable is held with deny-write/delete sharing across the
// elevated CreateProcess call. Directory handles prevent the validated path
// from being swapped through a permissive redirected parent.
func appUpdateGuardManifestExecutable(path string, m appReleaseManifest) (func(), error) {
	closeChain, e := profileOpenDirectoryChain(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	f, e := appUpdatePortableOpenOriginal(path, false)
	if e != nil {
		closeChain()
		return nil, e
	}
	closeAll := func() { f.Close(); closeChain() }
	if !appUpdatePortableCanonicalDOS(syscall.Handle(f.Fd()), path) {
		closeAll()
		return nil, errors.New("защищённый путь изменился")
	}
	if e = validateAppUpdateFile(f, m); e != nil {
		closeAll()
		return nil, e
	}
	return closeAll, nil
}

func startAppUpdateInstaller(stage, mode string, resume appUpdateResume, integrities ...appUpdateProfileIntegrity) error {
	if mode != appUpdateReplaceMode {
		return errors.New("переносное обновление нельзя запускать как установщик")
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	inherit, err := inheritedAppUpdateHandle(self, appUpdateSynchronize|0x1000) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(inherit)
	path := filepath.Join(stage, appUpdateStagedName)
	base, e := appUpdateBasePath()
	if e != nil {
		return e
	}
	closeChain, e := profileOpenDirectoryChain(stage)
	if e != nil {
		return e
	}
	defer closeChain()
	if !strings.EqualFold(filepath.Dir(stage), base) || !appUpdateStagePattern.MatchString(filepath.Base(stage)) || appUpdateProtectedDir(base, false) != nil {
		return errors.New("не подтверждена защищённая папка обновления")
	}
	trust, e := configuredAppUpdate()
	if e != nil {
		return e
	}
	b, e := appUpdateReadLocal(filepath.Join(stage, appUpdateManifestAsset), appUpdateMaxManifest)
	if e != nil {
		return e
	}
	s, e := appUpdateReadLocal(filepath.Join(stage, appUpdateSignatureAsset), 256)
	if e != nil {
		return e
	}
	m, e := verifyAppRelease(trust, b, s)
	if e != nil || !appIsNewer(m.Version, appVersion) {
		return errors.New("не подтверждён подписанный файл обновления")
	}
	releasePayload, e := appUpdateGuardManifestExecutable(path, m)
	if e != nil {
		return e
	}
	defer releasePayload()
	if len(integrities) != 1 {
		return errors.New("не подтверждены профиль и настройки перед обновлением")
	}
	integrityPipe, err := appUpdateProfileIntegrityPipe(integrities[0])
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(integrityPipe)
	pipe, err := appUpdateResumePipe(resume)
	if err != nil {
		return err
	}
	if pipe != 0 {
		defer syscall.CloseHandle(pipe)
	}
	args, handles := appendAppUpdateResumeHandle(
		[]string{appUpdateMode, strconv.FormatUint(uint64(inherit), 10), appVersion, mode, strconv.Itoa(os.Getpid())},
		[]syscall.Handle{inherit}, pipe)
	args, handles = appendAppUpdateIntegrityHandle(args, handles, integrityPipe)
	cmd := exec.Command(path, args...)
	cmd.Dir = stage
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, AdditionalInheritedHandles: handles}
	if err := cmd.Start(); err != nil {
		return err
	}
	// The helper holds the inherited handle and will wait for process death.
	// Releasing our handle after a successful Start is not a launch failure.
	_ = cmd.Process.Release()
	return nil
}

func appUpdateReadLocal(path string, limit int64) ([]byte, error) {
	if err := appUpdatePathCheck(path, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("архив обновления превышает допустимый размер")
	}
	return b, nil
}

func makeAppUpdateReplacement(src, next string, m appReleaseManifest) error {
	if err := appUpdatePathCheck(src, false); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := validateAppUpdateFile(in, m); err != nil {
		return err
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	out, err := os.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, io.LimitReader(in, m.Size+1)); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return validateAppUpdateFile(out, m)
}

func appUpdateMove(src, dest string, replace bool) error {
	flags := uintptr(8) // MOVEFILE_WRITE_THROUGH, no cross-volume fallback.
	if replace {
		flags |= 1
	}
	r, _, err := kernel.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(utf(src))), uintptr(unsafe.Pointer(utf(dest))), flags)
	if r == 0 {
		return err
	}
	return nil
}

func appUpdateReplace(dest, next, prior string, existing bool) error {
	if !existing {
		return appUpdateMove(next, dest, false)
	}
	if err := appUpdatePathCheck(dest, false); err != nil {
		return err
	}
	if _, err := os.Lstat(prior); err == nil {
		if check := appUpdatePathCheck(prior, false); check != nil {
			return check
		}
		// Move the older backup aside before ReplaceFileW; don't silently
		// delete it until the replacement finishes.
		older := filepath.Join(filepath.Dir(next), "earlier.exe")
		if e := appUpdateMove(prior, older, false); e != nil {
			return e
		}
		defer func() {
			if _, e := os.Lstat(prior); os.IsNotExist(e) {
				_ = appUpdateMove(older, prior, false)
			} else {
				_ = os.Remove(older)
			}
		}()
	} else if !os.IsNotExist(err) {
		return err
	}
	r, _, err := kernel.NewProc("ReplaceFileW").Call(uintptr(unsafe.Pointer(utf(dest))),
		uintptr(unsafe.Pointer(utf(next))), uintptr(unsafe.Pointer(utf(prior))), 0, 0, 0)
	if r == 0 {
		// Windows can report replacement failure after placing the old file
		// at the backup path. Recover if the normal path is missing.
		if _, e := os.Lstat(dest); os.IsNotExist(e) && appUpdatePathCheck(prior, false) == nil {
			if re := appUpdateMove(prior, dest, false); re != nil {
				return fmt.Errorf("%w; восстановление не удалось: %v", err, re)
			}
		}
		return err
	}
	return nil
}

func appUpdateRestart(dest string, resume appUpdateResume, integrities ...appUpdateProfileIntegrity) (ready, exited bool, err error) {
	return appUpdateRestartWithResumeCmd(dest, 45*time.Second, exec.Command, resume, integrities...)
}

func appUpdateRestartWithCmd(dest string, timeout time.Duration, factory func(string, ...string) *exec.Cmd) (ready, exited bool, err error) {
	return appUpdateRestartWithResumeCmd(dest, timeout, factory, appUpdateResume{})
}

func appUpdateRestartWithResumeCmd(dest string, timeout time.Duration, factory func(string, ...string) *exec.Cmd, resume appUpdateResume, integrities ...appUpdateProfileIntegrity) (ready, exited bool, err error) {
	e, _, eerr := kernel.NewProc("CreateEventW").Call(0, 1, 0, 0)
	if e == 0 {
		return false, true, eerr
	}
	defer syscall.CloseHandle(syscall.Handle(e))
	h, err := inheritedAppUpdateHandle(syscall.Handle(e), 2) // EVENT_MODIFY_STATE
	if err != nil {
		return false, true, err
	}
	defer syscall.CloseHandle(h)
	pipe, err := appUpdateResumePipe(resume)
	if err != nil {
		return false, true, fmt.Errorf("не удалось подготовить безопасное переподключение: %w", err)
	}
	if pipe != 0 {
		defer syscall.CloseHandle(pipe)
	}
	args, handles := appendAppUpdateResumeHandle([]string{appUpdateReadyMode, strconv.FormatUint(uint64(h), 10)}, []syscall.Handle{h}, pipe)
	if len(integrities) > 1 {
		return false, true, errors.New("недопустимый контекст обновления")
	}
	if len(integrities) == 1 {
		integrityPipe, e := appUpdateProfileIntegrityPipe(integrities[0])
		if e != nil {
			return false, true, e
		}
		defer syscall.CloseHandle(integrityPipe)
		args, handles = appendAppUpdateIntegrityHandle(args, handles, integrityPipe)
	}
	cmd := factory(dest, args...)
	cmd.Dir = filepath.Dir(dest)
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: handles}
	if err := cmd.Start(); err != nil {
		return false, true, err
	}
	return appUpdateWaitReady(cmd, syscall.Handle(e), timeout)
}

func appUpdateWaitReady(cmd *exec.Cmd, event syscall.Handle, timeout time.Duration) (ready, exited bool, err error) {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	expires := time.Now().Add(timeout)
	for time.Now().Before(expires) {
		state, err := syscall.WaitForSingleObject(event, 250)
		if err != nil {
			return false, false, err
		}
		if state == 0 {
			return true, false, nil
		}
		select {
		case <-done:
			return false, true, errors.New("новый процесс завершился до открытия окна")
		default:
		}
	}
	return false, false, errors.New("новый процесс не подтвердил готовность; предыдущая копия сохранена")
}

const appUpdateIntegrityMarker = "--profile-integrity"

var appUpdateRestartIntegrity appUpdateProfileIntegrity
var appUpdateRestartProtocolError error

func appendAppUpdateIntegrityHandle(args []string, handles []syscall.Handle, h syscall.Handle) ([]string, []syscall.Handle) {
	return append(args, appUpdateIntegrityMarker, strconv.FormatUint(uint64(h), 10)), append(handles, h)
}

// The local portable program has no worker/installer/uninstaller command
// line. Do not query old installer registration or interpret path-based
// launcher receipts. Ordinary launch and the explicitly secured --startup
// route remain separate. The reserved --xproxy-* namespace is retired.
func localManualObsoleteInvocation(exe, distribution string, args []string) bool {
	if distribution != "" || strings.EqualFold(filepath.Base(exe), appSetupUninstallLauncherName) {
		return true
	}
	for _, arg := range args {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(arg)), "--xproxy-") {
			return true
		}
	}
	return false
}

func runAppUpdateInstaller(args []string) error {
	if appLocalManualRelease {
		return errAppManualRelease
	}
	if len(args) >= 3 && args[2] == appUpdatePortableAutoMode {
		return runAppUpdatePortableInstaller(args)
	}
	marked := len(args) > 5
	var integrityRaw string
	if marked {
		if (len(args) != 6 && len(args) != 7) || args[len(args)-2] != appUpdateIntegrityMarker {
			return errors.New("недопустимый контекст профиля обновления")
		}
		integrityRaw = args[len(args)-1]
		args = args[:len(args)-2]
	}
	// preview.13–15 do not have a reconnect intent; continue to accept
	// their original four arguments without adding any reconnect behavior.
	if !admin() || (len(args) != 4 && len(args) != 5) {
		return errors.New("недопустимый запуск обновления")
	}
	unlockSetup, err := appSetupLock()
	if err != nil {
		return err
	}
	defer unlockSetup()
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	base, err := appUpdateBasePath()
	if err != nil {
		return err
	}
	closeBase, e := profileOpenDirectoryChain(base)
	if e != nil {
		return e
	}
	defer closeBase()
	if err := appUpdateProtectedDir(base, false); err != nil {
		return err
	}
	if pending, e := appSetupReadIntent(base); e != nil || pending != nil {
		return errors.New("Сначала завершите прерванную установку тем же Setup")
	}
	if _, pending, e := appSetupReadRemovalIntent(base); e != nil || pending {
		return errors.New("Сначала завершите прерванное удаление XProxy")
	}
	stage := filepath.Dir(ownExe)
	closeStage, e := profileOpenDirectoryChain(stage)
	if e != nil {
		return e
	}
	defer closeStage()
	if !strings.EqualFold(filepath.Dir(stage), base) || !appUpdateStagePattern.MatchString(filepath.Base(stage)) ||
		!strings.EqualFold(filepath.Base(ownExe), appUpdateStagedName) || appUpdatePathCheck(stage, true) != nil {
		return errors.New("процедура обновления запущена вне защищённой папки")
	}
	h, err := parseAppUpdateHandle(args[0])
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	pid, piderr := strconv.ParseUint(args[3], 10, 32)
	parent, _, _ := kernel.NewProc("GetProcessId").Call(uintptr(h))
	if piderr != nil || parent == 0 || uint64(parent) != pid || parent == uintptr(os.Getpid()) {
		return errors.New("не удалось подтвердить предыдущий процесс XProxy")
	}
	if !appIsNewer(appVersion, args[1]) || (args[2] != appUpdateLegacyInstallMode && args[2] != appUpdateReplaceMode) {
		return errors.New("версия или режим обновления недопустимы")
	}
	b, err := appUpdateReadLocal(filepath.Join(stage, appUpdateManifestAsset), appUpdateMaxManifest)
	if err != nil {
		return err
	}
	s, err := appUpdateReadLocal(filepath.Join(stage, appUpdateSignatureAsset), 256)
	if err != nil {
		return err
	}
	m, err := verifyAppRelease(trust, b, s)
	if err != nil {
		return err
	}
	releasePayload, e := appUpdateGuardManifestExecutable(ownExe, m)
	if e != nil {
		return e
	}
	defer releasePayload()
	if m.Version != appVersion {
		return errors.New("номер версии пакета не соответствует приложению")
	}
	if args[2] == appUpdateLegacyInstallMode {
		// 0.7.19/20 called this an installation when started outside the
		// installed folder. Keep the signed package, but never migrate.
		delivery, err := appUpdatePreparePortable(base, trust, b, s, func(next *os.File, signed appReleaseManifest) error {
			return appUpdateCopyLegacyPortablePayload(ownExe, next, signed)
		})
		if err != nil {
			return err
		}
		_, _ = syscall.WaitForSingleObject(h, 30_000)
		showAppUpdatePortableReady(delivery, true)
		return nil
	}
	// The old protocol did not transport a profile digest. A new helper
	// still captures and checks the baseline before touching the binary.
	releaseIdentity, err := initializeProfileIdentity()
	if err != nil {
		return err
	}
	defer releaseIdentity()
	var integrity appUpdateProfileIntegrity
	if marked {
		excludes := []syscall.Handle{h}
		if len(args) == 5 {
			if rh, e := parseAppUpdateHandle(args[4]); e == nil {
				excludes = append(excludes, rh)
			}
		}
		integrity, err = consumeAppUpdateProfileIntegrity(integrityRaw, excludes...)
	} else {
		integrity, err = captureAppUpdateProfileIntegrity()
	}
	if err != nil {
		return err
	}
	if err = validateAppUpdateProfileIntegrity(integrity); err != nil {
		return err
	}
	next := filepath.Join(stage, "next.exe")
	defer os.Remove(next)
	if err := makeAppUpdateReplacement(ownExe, next, m); err != nil {
		return err
	}
	done, err := syscall.WaitForSingleObject(h, 30_000)
	if err != nil || done != 0 {
		return errors.New("предыдущий XProxy не завершился; обновление отменено")
	}
	if err = validateAppUpdateProfileIntegrity(integrity); err != nil {
		return err
	}
	if hasJournal() || anyFilterComponentUpdatePending() {
		return errors.New("не завершено восстановление прежнего соединения")
	}
	dest, prior := filepath.Join(base, appUpdateInstalledName), filepath.Join(base, appUpdatePreviousName)
	const existing = true
	// ReplaceFileW preserves the old ACL. Secure both names before replacing.
	if err := appSetupProtectExecutable(next); err != nil {
		return err
	}
	if err := appSetupProtectExecutable(dest); err != nil {
		return err
	}
	if err := appUpdateReplace(dest, next, prior, existing); err != nil {
		return fmt.Errorf("не удалось заменить приложение: %w", err)
	}
	restartPrevious := func(path string) error {
		cmd := exec.Command(path)
		cmd.Dir = filepath.Dir(path)
		if e := cmd.Start(); e != nil {
			return e
		}
		_ = cmd.Process.Release()
		return nil
	}
	if protectErr := appSetupCheckExecutable(dest); protectErr != nil {
		return finishAppUpdateRestart(dest, prior, existing, false, true, protectErr, restartPrevious)
	}
	var resume appUpdateResume
	if len(args) == 5 {
		resume = consumeAppUpdateResume(args[4], h)
	}
	releaseDest, e := appUpdateGuardManifestExecutable(dest, m)
	if e != nil {
		return finishAppUpdateRestart(dest, prior, existing, false, true, e, restartPrevious)
	}
	ready, exited, err := appUpdateRestart(dest, resume, integrity)
	releaseDest()
	if ready {
		v, proofErr := appSetupOwnership(base)
		if proofErr == nil && v != "" {
			proofErr = appSetupCommitBinaryProof(base, appSetupProof{b, s})
		}
		if proofErr != nil {
			return fmt.Errorf("XProxy обновлён, но версия в списке приложений Windows не обновилась: %w", proofErr)
		}
		if v != "" {
			// This is the verified incoming executable, also on upgrades
			// from installations predating Uninstall.exe. The distribution
			// lock is held; refreshing a forwarding launcher never changes
			// a running GUI/session. Portable/self-updater-only copies with
			// no Setup registration are deliberately not provisioned.
			if err := appSetupInstallLauncher(base); err != nil {
				return fmt.Errorf("XProxy обновлён, но отдельный Uninstall.exe не был обновлён. Обычное удаление через Windows доступно: %w", err)
			}
		}
	}
	return finishAppUpdateRestart(dest, prior, existing, ready, exited, err, restartPrevious)
}

func finishAppUpdateRestart(dest, prior string, existing, ready, exited bool, err error, restartPrevious func(string) error) error {
	if ready {
		return nil
	}
	if !exited {
		return err
	} // A running process is never killed by the updater.
	if !existing {
		_ = os.Remove(dest)
		return fmt.Errorf("%w. Запустите предыдущую сборку вручную", err)
	}
	if e := appUpdateMove(prior, dest, true); e != nil {
		return fmt.Errorf("%w; не удалось вернуть предыдущий файл: %v", err, e)
	}
	if e := restartPrevious(dest); e != nil {
		return fmt.Errorf("%w; предыдущая сборка восстановлена; запустите её вручную", err)
	}
	return fmt.Errorf("%w; предыдущая сборка восстановлена и запущена", err)
}

func appUpdateRestartHandle(args []string) (h syscall.Handle, resume appUpdateResume, intended bool) {
	if appLocalManualRelease {
		if len(args) > 0 && (args[0] == appUpdatePortableRestartMode || args[0] == appUpdateReadyMode) {
			appUpdateRestartProtocolError = errAppManualRelease
		}
		return 0, resume, false
	}
	if len(args) > 0 && args[0] == appUpdatePortableRestartMode {
		return appUpdatePortableRestartHandle(args)
	}
	if len(args) == 0 || args[0] != appUpdateReadyMode {
		return 0, resume, false
	}
	marked := len(args) > 3
	var raw string
	if marked {
		if (len(args) != 4 && len(args) != 5) || args[len(args)-2] != appUpdateIntegrityMarker {
			appUpdateRestartProtocolError = errors.New("неверный контекст перезапуска профиля")
			return 0, resume, false
		}
		raw = args[len(args)-1]
		args = args[:len(args)-2]
	}
	fail := func() {
		if marked {
			appUpdateRestartProtocolError = errors.New("не удалось подтвердить перезапуск с прежним профилем")
		}
	}
	if (len(args) != 2 && len(args) != 3) || !admin() {
		fail()
		return 0, resume, false
	}
	base, err := appUpdateBasePath()
	if err != nil || !strings.EqualFold(filepath.Join(base, appUpdateInstalledName), ownExe) || appUpdateProtectedDir(base, false) != nil {
		fail()
		return 0, resume, false
	}
	h, err = parseAppUpdateHandle(args[1])
	if err != nil {
		fail()
		return 0, resume, false
	}
	if marked {
		excludes := []syscall.Handle{h}
		if len(args) == 3 {
			if rh, e := parseAppUpdateHandle(args[2]); e == nil {
				excludes = append(excludes, rh)
			}
		}
		appUpdateRestartIntegrity, err = consumeAppUpdateProfileIntegrity(raw, excludes...)
		if err != nil {
			syscall.CloseHandle(h)
			fail()
			return 0, resume, false
		}
	}
	if len(args) == 3 {
		return h, consumeAppUpdateResume(args[2], h), true
	}
	return h, resume, false
}

func signalAppUpdateReady(h syscall.Handle) bool {
	ok, _, _ := kernel.NewProc("SetEvent").Call(uintptr(h))
	syscall.CloseHandle(h)
	return ok != 0
}
