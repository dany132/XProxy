//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"
)

const (
	appUpdateReplaceMode       = "replace"
	appUpdatePortableMode      = "portable"
	appUpdateLegacyInstallMode = "install"
	appUpdatePortableDir       = "XProxyPortableDownloads"
	appUpdatePortablePartial   = "payload.download"
)

// Only the exact installed XProxy continues into the elevated updater.
// A portable program is never elevated or overwritten by this handoff.
func appUpdateModeForExecutable(exe, installedBase string) string {
	if strings.EqualFold(exe, filepath.Join(installedBase, appUpdateInstalledName)) {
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

func appUpdatePreparePortable(installedBase string, trust appUpdateTrust, manifest, signature []byte, write func(string, appReleaseManifest) error) (string, error) {
	return appUpdatePreparePortableWithDir(installedBase, trust, manifest, signature, write, appUpdateProtectedDir)
}

// The write callback is used by both the new downloader and the legacy
// helper. Make the final name available only after independent verification.
func appUpdatePreparePortableWithDir(installedBase string, trust appUpdateTrust, manifest, signature []byte,
	write func(string, appReleaseManifest) error, protect func(string, bool) error) (string, error) {
	m, err := verifyAppRelease(trust, manifest, signature)
	if err != nil {
		return "", err
	}
	cache := appUpdatePortableBase(installedBase)
	if err := protect(cache, true); err != nil {
		return "", err
	}
	stage, err := makeAppUpdateStageDir(cache)
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			appUpdateRemovePortableStage(stage)
		}
	}()
	part := filepath.Join(stage, appUpdatePortablePartial)
	if err := write(part, m); err != nil {
		return "", err
	}
	if err := appUpdatePathCheck(part, false); err != nil {
		return "", err
	}
	f, err := os.Open(part)
	if err != nil {
		return "", err
	}
	err = validateAppUpdateFile(f, m)
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := appUpdateWriteEnvelope(stage, manifest, signature); err != nil {
		return "", err
	}
	if err := appUpdateMove(part, filepath.Join(stage, appUpdateInstalledName), false); err != nil {
		return "", err
	}
	keep = true
	return stage, nil
}

func appUpdateRemovePortableStage(stage string) {
	if !appUpdateStagePattern.MatchString(filepath.Base(stage)) ||
		!strings.EqualFold(filepath.Base(filepath.Dir(stage)), appUpdatePortableDir) || appUpdatePathCheck(stage, true) != nil {
		return
	}
	for _, name := range []string{appUpdatePortablePartial, appUpdateInstalledName, appUpdateManifestAsset, appUpdateSignatureAsset} {
		_ = os.Remove(filepath.Join(stage, name))
	}
	_ = os.Remove(stage)
}

func appUpdatePortableReadyText(stage string, legacy bool) string {
	text := "Новая версия XProxy скачана и проверена. Файл готов для замены в вашей папке."
	if legacy {
		text += " Исходный EXE остался на месте."
	} else {
		text += " Текущая версия и подключение не изменились."
	}
	return text + "\n\nФайл: " + filepath.Join(stage, appUpdateInstalledName) +
		"\n\nЕсли XProxy ещё открыт, закройте его через «Выход». Скопируйте этот XProxy.exe в свою прежнюю папку, замените старый EXE и запустите новый. Настройки сохранятся.\n\nОткрыть папку с файлом?"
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
	if !strings.EqualFold(filepath.Dir(stage), cache) || !appUpdateStagePattern.MatchString(filepath.Base(stage)) ||
		appUpdateProtectedDir(cache, false) != nil || appUpdatePathCheck(stage, true) != nil {
		return fmt.Errorf("не подтверждена папка с переносным обновлением")
	}
	c, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2 /* COINIT_APARTMENTTHREADED */)
	if c == 0 || c == 1 {
		defer appUpdateOle.NewProc("CoUninitialize").Call()
	} else if uint32(c) != 0x80010106 { // already initialized with a different apartment
		return fmt.Errorf("Windows не удалось открыть Проводник")
	}
	payload := filepath.Join(stage, appUpdateInstalledName)
	if err := appUpdatePathCheck(payload, false); err != nil {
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
