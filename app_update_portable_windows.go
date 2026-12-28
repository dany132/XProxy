//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	appUpdateReplaceMode               = "replace"
	appUpdatePortableMode              = "portable"
	appUpdateLegacyInstallMode         = "install"
	appUpdatePortableDir               = "XProxyPortableDownloads"
	appUpdatePortablePartial           = "payload.download"
	appUpdatePortableContextDigestLeaf = "origin-context.sha256"
	// Set the administrator group as owner as well as protecting the DACL.
	// An ordinary user is otherwise allowed to modify an object they own.
	appUpdatePortableFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
)

// Only the exact installed XProxy continues into the elevated updater.
// A portable program is never elevated or overwritten by this handoff.
func appUpdateModeForExecutable(exe, installedBase string) string {
	return appUpdateModeForVersion(appVersion, exe, installedBase)
}

func appUpdateModeForVersion(version, exe, installedBase string) string {
	// Starting with the portable-only channel, even an EXE copied into
	// the former install location remains a portable file. Never silently
	// recreate an installer/registered application.
	if !appReleaseIsGitHubPortable(version) && strings.EqualFold(exe, filepath.Join(installedBase, appUpdateInstalledName)) {
		return appUpdateReplaceMode
	}
	return appUpdatePortableMode
}

func appUpdatePortableBase(installedBase string) string {
	// installedBase is derived from the native Program Files known folder.
	// Keep the verified file readable by Explorer, not writable by users.
	return filepath.Join(filepath.Dir(installedBase), appUpdatePortableDir)
}

func appUpdateWriteEnvelope(stage string, manifest, signature []byte) error {
	if err := os.WriteFile(filepath.Join(stage, appUpdateManifestAsset), manifest, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stage, appUpdateSignatureAsset), signature, 0600)
}

type appUpdatePortableStorage struct {
	protectDir func(string, bool) error
	makeStage  func(string) (string, error)
	createFile func(string) (*os.File, error)
	verifyFile func(string) error
}

var appUpdateSecurePortableStorage = appUpdatePortableStorage{
	protectDir: appUpdateProtectedDir,
	makeStage:  appUpdateMakePortableStage,
	createFile: appUpdateCreatePortableFile,
	verifyFile: appUpdateVerifyPortableFile,
}

func appUpdatePreparePortable(installedBase string, trust appUpdateTrust, manifest, signature []byte, write func(*os.File, appReleaseManifest) error) (string, error) {
	return appUpdatePreparePortableWithStorage(installedBase, trust, manifest, signature, write, appUpdateSecurePortableStorage)
}

// The write callback is used by both the new downloader and the legacy
// helper. It gets an already protected, exclusively opened file.
func appUpdatePreparePortableWithStorage(installedBase string, trust appUpdateTrust, manifest, signature []byte,
	write func(*os.File, appReleaseManifest) error, storage appUpdatePortableStorage) (string, error) {
	m, err := verifyAppRelease(trust, manifest, signature)
	if err != nil {
		return "", err
	}
	return appUpdatePreparePortableVerified(installedBase, m, manifest, signature, write, storage)
}

// Unlike signed legacy releases, unsigned current metadata is authentic only
// when fetched from the official GitHub API by this process. Re-check the
// exact tag before writing data into an executable privileged stage. The
// on-disk manifest is not a distributable signature or general trust token.
func appUpdatePrepareGitHubPortable(ctx context.Context, installedBase string, trust appUpdateTrust, r appRelease,
	write func(*os.File, appReleaseManifest) error) (string, error) {
	if appLocalManualRelease {
		return "", errAppManualRelease
	}
	return appUpdatePrepareGitHubPortableWith(ctx, appReleaseClient(), installedBase, trust, r, write,
		appUpdateSecurePortableStorage, holdProtectedStartupParents)
}

func appUpdatePrepareGitHubPortableWith(ctx context.Context, client *http.Client, installedBase string, trust appUpdateTrust, r appRelease,
	write func(*os.File, appReleaseManifest) error, storage appUpdatePortableStorage, holdParents func(string) (func(), error)) (string, error) {
	return preparePortableFromVersion(ctx, client, installedBase, trust, r, write, storage, holdParents, appVersion)
}
func preparePortableFromVersion(ctx context.Context, client *http.Client, installedBase string, trust appUpdateTrust, r appRelease,
	write func(*os.File, appReleaseManifest) error, storage appUpdatePortableStorage, holdParents func(string) (func(), error), version string) (string, error) {
	current, currentOK := parseAppReleaseVersion(version)
	next, nextOK := parseAppReleaseVersion(r.Version)
	if !currentOK || !nextOK || (current[3] == 1_000_000_000 && next[3] != current[3]) ||
		!appReleaseIsGitHubPortable(r.Version) || len(r.signature) != 0 || r.tag != "v"+r.Version ||
		!appIsNewer(r.Version, version) {
		return "", errors.New("недопустимый выпуск переносного XProxy")
	}
	proofCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	m, err := verifyAppGitHubRelease(proofCtx, client, trust, r.manifest)
	cancel()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", err
	}
	if m != r.appReleaseManifest {
		return "", errors.New("описание файла на GitHub изменилось; повторите проверку обновления")
	}
	// The receipt obtained from HTTPS is meaningful offline only inside a
	// directory whose entire privileged parent chain ordinary users cannot
	// replace, delete or reconfigure. Hold the chain until staging finishes.
	releaseParents, err := holdParents(installedBase)
	if err != nil {
		return "", errors.New("не подтверждён системный путь защищённого временного файла обновления")
	}
	defer releaseParents()
	return appUpdatePreparePortableVerified(installedBase, m, r.manifest, nil, write, storage)
}

// Internal only: callers must have authenticated m via a signed historical
// envelope or a fresh exact-tag HTTPS GitHub response in the current process.
// Tests supply isolated storage after this authority boundary.
func appUpdatePreparePortableVerified(installedBase string, m appReleaseManifest, manifest, signature []byte,
	write func(*os.File, appReleaseManifest) error, storage appUpdatePortableStorage) (string, error) {
	cache := appUpdatePortableBase(installedBase)
	if err := storage.protectDir(cache, true); err != nil {
		return "", err
	}
	appUpdateCleanPortableStages(cache, storage.protectDir)
	stage, err := storage.makeStage(cache)
	if err != nil {
		return "", err
	}
	if !appUpdatePortableStageTrusted(cache, stage, storage.protectDir) {
		return "", fmt.Errorf("не подтверждена защищённая папка переносного обновления")
	}
	keep := false
	defer func() {
		if !keep {
			appUpdateRemovePortableStageIn(cache, stage, storage.protectDir)
		}
	}()
	part := filepath.Join(stage, appUpdatePortablePartial)
	err = appUpdateWriteProtectedPortableFile(storage, part, func(f *os.File) error {
		if err := write(f, m); err != nil {
			return err
		}
		return validateAppUpdateFile(f, m)
	})
	if err != nil {
		return "", err
	}
	for _, item := range []struct {
		name string
		data []byte
	}{{appUpdateManifestAsset, manifest}, {appUpdateSignatureAsset, signature}} {
		if item.name == appUpdateSignatureAsset && len(signature) == 0 {
			continue // current releases publish no detached signature
		}
		if err := appUpdateWriteProtectedPortableFile(storage, filepath.Join(stage, item.name), func(f *os.File) error {
			_, err := f.Write(item.data)
			return err
		}); err != nil {
			return "", err
		}
	}
	finalPath := filepath.Join(stage, appUpdateInstalledName)
	if err := appUpdateMove(part, finalPath, false); err != nil {
		return "", err
	}
	if err := storage.verifyFile(finalPath); err != nil {
		return "", err
	}
	keep = true
	return stage, nil
}

func appUpdateWriteProtectedPortableFile(storage appUpdatePortableStorage, path string, write func(*os.File) error) error {
	f, err := storage.createFile(path)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func appUpdatePortableStageTrusted(cache, stage string, protect func(string, bool) error) bool {
	return filepath.IsAbs(cache) && filepath.IsAbs(stage) && filepath.Clean(stage) == stage &&
		strings.EqualFold(filepath.Dir(stage), cache) && appUpdateStagePattern.MatchString(filepath.Base(stage)) &&
		protect(cache, false) == nil && protect(stage, false) == nil
}

func appUpdateRemovePortableStage(stage string) {
	base, err := appUpdateBasePath()
	if err == nil {
		appUpdateRemovePortableStageIn(appUpdatePortableBase(base), stage, appUpdateProtectedDir)
	}
}

func appUpdateRemovePortableStageIn(cache, stage string, protect func(string, bool) error) {
	if !appUpdatePortableStageTrusted(cache, stage, protect) {
		return
	}
	// The mapped payload may be the current GUI or its helper. Retain the
	// authenticated stage record while that image cannot be deleted.
	payload := filepath.Join(stage, appUpdateInstalledName)
	if _, e := os.Lstat(payload); e == nil {
		if appUpdatePathCheck(payload, false) != nil || os.Remove(payload) != nil {
			return
		}
	} else if !os.IsNotExist(e) {
		return
	}
	for _, name := range []string{appUpdatePortablePartial, appUpdateManifestAsset, appUpdateSignatureAsset, appUpdatePortableContextDigestLeaf} {
		path := filepath.Join(stage, name)
		if appUpdatePathCheck(path, false) == nil {
			_ = os.Remove(path)
		}
	}
	_ = os.Remove(stage)
}

func appUpdateCleanPortableStages(cache string, protect func(string, bool) error) {
	if protect(cache, false) != nil {
		return
	}
	entries, err := os.ReadDir(cache)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !appUpdateStagePattern.MatchString(e.Name()) {
			continue
		}
		stage := filepath.Join(cache, e.Name())
		if strings.EqualFold(stage, filepath.Dir(ownExe)) {
			continue
		}
		info, err := e.Info()
		if err == nil && time.Since(info.ModTime()) > time.Hour {
			appUpdateRemovePortableStageIn(cache, stage, protect)
		}
	}
}

func appUpdateMakePortableStage(cache string) (string, error) {
	return makeAppUpdateStageDirWith(cache, func(path string) error {
		sd, err := appUpdateSDDL()
		if err != nil {
			return err
		}
		defer kernel.NewProc("LocalFree").Call(sd)
		sa := syscall.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(sa))
		return syscall.CreateDirectory(utf(path), &sa)
	})
}

func appUpdatePortableFileDescriptor() (uintptr, error) {
	var sd uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(appUpdatePortableFileSDDL))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if ok == 0 || sd == 0 {
		return 0, err
	}
	return sd, nil
}

func appUpdateCreatePortableFile(path string) (*os.File, error) {
	sd, err := appUpdatePortableFileDescriptor()
	if err != nil {
		return nil, err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	sa := syscall.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := syscall.CreateFile(utf(path), syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0,
		&sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	if err := appUpdateValidatePortableFileHandle(h, sd); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func appUpdateVerifyPortableFile(path string) error {
	sd, err := appUpdatePortableFileDescriptor()
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	const readControl = 0x20000
	const fileReadAttributes = 0x80
	h, err := syscall.CreateFile(utf(path), readControl|fileReadAttributes, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return appUpdateValidatePortableFileHandle(h, sd)
}

// Read a protected internal receipt through a single read-locked handle.
// The caller separately pins/verifies the parent directory chain. A digest
// in a user-writable file is never accepted just because its JSON parses.
func appUpdateReadProtectedPortableFile(path string, limit int64) ([]byte, error) {
	sd, err := appUpdatePortableFileDescriptor()
	if err != nil {
		return nil, err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	h, err := syscall.CreateFile(utf(path), syscall.GENERIC_READ|0x20000 /* READ_CONTROL */, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if err := appUpdateValidatePortableFileHandle(h, sd); err != nil {
		return nil, err
	}
	if !appUpdatePortableCanonicalDOS(h, path) {
		return nil, errors.New("защищённый путь данных обновления изменился")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("не удалось прочитать данные обновления")
	}
	return b, nil
}

func appUpdateValidatePortableFileHandle(h syscall.Handle, expected uintptr) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY|0x40) != 0 ||
		info.NumberOfLinks != 1 {
		return fmt.Errorf("файл переносного обновления не является обычным отдельным файлом")
	}
	var sd uintptr
	r, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(h), 1, /* SE_FILE_OBJECT */
		0x5 /* OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION */, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 || sd == 0 {
		return fmt.Errorf("не удалось подтвердить права файла переносного обновления")
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, protected := appUpdateACLParts(sd)
	wantOwner, wantACL, wantProtected := appUpdateACLParts(expected)
	if owner == 0 || wantOwner == 0 || !protected || !wantProtected || !bytes.Equal(acl, wantACL) {
		return fmt.Errorf("файл переносного обновления не защищён от изменения")
	}
	equal, _, _ := appUpdateSecurity.NewProc("EqualSid").Call(owner, wantOwner)
	if equal == 0 {
		return fmt.Errorf("неверный владелец файла переносного обновления")
	}
	return nil
}

// An old helper could be mapped from its original stage with older ACL
// rules. It is never executed again: copy into an already protected handle
// and validate the signed bytes there before giving the new file a name.
func appUpdateCopyLegacyPortablePayload(src string, dst *os.File, m appReleaseManifest) error {
	if err := appUpdatePathCheck(src, false); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(dst, io.LimitReader(f, m.Size+1))
	return err
}

func appUpdatePortableReadyText(stage string, legacy bool) string {
	text := "Новая версия XProxy скачана и проверена. Файл готов для замены в вашей папке."
	if legacy {
		text += " Исходный EXE остался на месте."
	} else {
		text += " Текущая версия и подключение не изменились."
	}
	return text + "\n\nФайл: " + filepath.Join(stage, appUpdateInstalledName) +
		"\n\nПеред ручной заменой экспортируйте все настройки и сохраните файл отдельно. Затем закройте XProxy через «Выход», замените прежний EXE и запустите новый. Если прежние данные не появились, ничего не добавляйте и не запускайте очистку.\n\nОткрыть папку с файлом?"
}

func showAppUpdatePortableReady(stage string, legacy bool) {
	if message(appUpdatePortableReadyText(stage, legacy), 0x124) != 6 {
		return
	}
	if err := appUpdateOpenPortableFolder(stage); err != nil {
		message("Не удалось открыть папку автоматически. Откройте её в Проводнике:\n"+stage, 0x30)
	}
}

func appUpdateOpenPortableFolder(stage string) error {
	base, err := appUpdateBasePath()
	if err != nil {
		return err
	}
	cache := appUpdatePortableBase(base)
	if !appUpdatePortableStageTrusted(cache, stage, appUpdateProtectedDir) {
		return fmt.Errorf("не подтверждена папка с переносным обновлением")
	}
	c, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2 /* COINIT_APARTMENTTHREADED */)
	if c == 0 || c == 1 {
		defer appUpdateOle.NewProc("CoUninitialize").Call()
	} else if uint32(c) != 0x80010106 { // already initialized with a different apartment
		return fmt.Errorf("Windows не удалось открыть Проводник")
	}
	payload := filepath.Join(stage, appUpdateInstalledName)
	if err := appUpdateVerifyPortableFile(payload); err != nil {
		return err
	}
	pidl, _, _ := shell.NewProc("ILCreateFromPathW").Call(uintptr(unsafe.Pointer(utf(payload))))
	if pidl == 0 {
		return fmt.Errorf("Windows не удалось прочитать папку с файлом")
	}
	defer shell.NewProc("ILFree").Call(pidl)
	// With cidl=0, Explorer opens the parent and selects the file without executing it.
	hr, _, _ := shell.NewProc("SHOpenFolderAndSelectItems").Call(pidl, 0, 0, 0)
	if uint32(hr)&0x80000000 != 0 {
		return fmt.Errorf("Проводник не открыл папку")
	}
	return nil
}
