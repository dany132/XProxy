//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unsafe"
)

const cleanupPrivateFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"

var appLegacyCleanupStagePattern = regexp.MustCompile("^XProxyCleanup-stage-[a-f0-9]{32}$")
var errLegacyCleanupStageUnsafe = errors.New("Не подтверждена безопасная временная папка очистки в ProgramData")

func appLegacyCleanupStagePath(data, stage string) bool {
	return appFullUninstallCorePathValid(data) && appFullUninstallCorePathValid(stage) &&
		strings.EqualFold(filepath.Dir(stage), data) && appLegacyCleanupStagePattern.MatchString(filepath.Base(stage))
}

func appLegacyCleanupProgramDataACL(acl []byte) bool {
	if len(acl) < 8 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return false
		}
		p := acl[off:]
		size := int(binary.LittleEndian.Uint16(p[2:4]))
		if size < 16 || size > len(p) || p[0] > 1 {
			return false
		}
		off += size
		mask := binary.LittleEndian.Uint32(p[4:8])
		if p[0] == 1 || p[1]&8 != 0 || mask&0x500d0156 == 0 || appSetupTrustedSID(uintptr(unsafe.Pointer(&p[8]))) {
			continue
		}
		// Exact stock BUILTIN Users grant. It cannot remove a child or
		// rewrite this directory's ACL. The held Microsoft child keeps
		// ProgramData nonempty, so the grant cannot turn it into a junction.
		bu := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0}
		if p[1] != 2 || mask != 0x116 || !bytes.Equal(p[8:size], bu) {
			return false
		}
	}
	return true
}

// Hold a real, ordinary Microsoft child and every ancestor until the
// elevated caller is done. NTFS cannot attach a reparse point to a
// nonempty directory, and the held child cannot be renamed or removed.
func appLegacyCleanupHoldStage(base, stage string) (func(), error) {
	if !appLegacyCleanupStagePattern.MatchString(filepath.Base(stage)) {
		return nil, errLegacyCleanupStageUnsafe
	}
	data, err := legacyProgramData()
	if err != nil || !appLegacyCleanupStagePath(data, stage) ||
		!strings.EqualFold(filepath.VolumeName(data), filepath.VolumeName(base)) {
		return nil, errLegacyCleanupStageUnsafe
	}
	root := filepath.VolumeName(data) + "\\"
	drive, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(root))))
	if drive != 3 {
		return nil, errLegacyCleanupStageUnsafe
	}
	anchor, err := profileOpenDirectoryChain(filepath.Join(data, "Microsoft"))
	if err != nil {
		return nil, errLegacyCleanupStageUnsafe
	}
	fail := func() (func(), error) { anchor(); return nil, errLegacyCleanupStageUnsafe }
	for p := filepath.Dir(data); ; p = filepath.Dir(p) {
		if appSetupCommonDirectoryACL(p, false) != nil {
			return fail()
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	h, _, releaseData, err := appFullUninstallCoreOpenAccess(data, true, false, true, false)
	if err != nil {
		return fail()
	}
	defer releaseData()
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return fail()
	}
	owner, acl, _ := appUpdateACLParts(sd)
	safe := appSetupTrustedSID(owner) && appLegacyCleanupProgramDataACL(acl)
	kernel.NewProc("LocalFree").Call(sd)
	if !safe || filterUpdatePrivateDir(stage, false) != nil {
		return fail()
	}
	releaseStage, err := profileOpenDirectoryChain(stage)
	if err != nil {
		return fail()
	}
	return func() { releaseStage(); anchor() }, nil
}

func appLegacyCleanupVerifyPrivateFile(path string) error {
	var sd uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(cleanupPrivateFileSDDL))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if ok == 0 || sd == 0 {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	h, err := syscall.CreateFile(utf(path), 0x20080, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return appUpdateValidatePortableFileHandle(h, sd)
}

type appLegacyCleanupRole struct {
	Format  int    `json:"format"`
	Repo    string `json:"repo"`
	Version string `json:"version"`
	Role    string `json:"role"`
	Exe     string `json:"exe"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func appLegacyCleanupVerifyRole(trust appUpdateTrust, payload appReleaseManifest, raw, signature []byte) error {
	notAuthorized := errors.New("нет действительного подписанного разрешения на специальную очистку этого выпуска")
	sigText := strings.TrimSpace(string(signature))
	if len(raw) == 0 || len(raw) > appUpdateMaxManifest || !appUpdateSignaturePattern.MatchString(sigText) ||
		len(trust.key) != ed25519.PublicKeySize {
		return notAuthorized
	}
	sig, err := hex.DecodeString(sigText)
	if err != nil || !ed25519.Verify(trust.key, raw, sig) {
		return notAuthorized
	}
	var r appLegacyCleanupRole
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF ||
		r.Format != 1 || r.Role != "xproxy-legacy-cleanup" || r.Exe != appLegacyCleanupExeName ||
		r.Repo != trust.repo || r.Repo != payload.Repo || r.Version != payload.Version ||
		r.SHA256 != payload.SHA256 || r.Size != payload.Size {
		return notAuthorized
	}
	return nil
}

func appLegacyCleanupCreatePrivateReport(path string) (*os.File, error) {
	var sd uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(cleanupPrivateFileSDDL))), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if ok == 0 || sd == 0 {
		return nil, errors.New("не удалось подтвердить ограниченные права файла отчёта")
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

func appLegacyCleanupSafeReportLine(s string) string {
	s = strings.TrimSpace(s)
	// These two strings are fixed labels from the trusted core inventory,
	// not raw file paths or vendor output.
	switch s {
	case "Штатное ядро Xray и базы GeoIP/GeoSite":
		s = "Штатное ядро Xray и базы GeoIP и GeoSite"
	case "Неподтверждённая версия Xray или изменённые базы GeoIP/GeoSite":
		s = "Неподтверждённая версия Xray или изменённые базы GeoIP и GeoSite"
	}
	if len(s) == 0 || len(s) > 400 || strings.ContainsAny(s, "/\\") ||
		strings.Contains(s, "--") || strings.Contains(s, "=") || strings.ContainsFunc(s, unicode.IsControl) {
		return "Технические детали скрыты."
	}
	return s
}

func appLegacyCleanupSafeFailure(err error) string {
	if err == nil {
		return ""
	}
	// Categorize rather than echoing commands, package paths, or vendor
	// output that may contain profile names or legacy proxy credentials.
	s := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, errLegacyCleanupComponentsRemaining):
		return "Часть объектов очистки сохранена или не подтверждена. Подробности в отчёте; данные не удалялись принудительно."
	case errors.Is(err, errLegacyCleanupRegistryPath):
		return "Не подтверждён путь записи XProxy в реестре Windows. Запись оставлена."
	case errors.Is(err, errLegacyCleanupRegistryParent):
		return "Не подтверждена защита раздела установленных приложений Windows. Запись XProxy оставлена."
	case errors.Is(err, errLegacyCleanupRegistryACL):
		return "Не подтверждены владелец или права записи XProxy в реестре Windows. Запись оставлена."
	case errors.Is(err, errLegacyCleanupRegistryProof):
		return "Не совпали поля или подписанные данные записи XProxy в реестре Windows. Запись оставлена."
	case errors.Is(err, errLegacyCleanupComponentPending):
		return "Незавершённое обновление XProxy не позволяет безопасно продолжить. Журнал и файлы сохранены."
	case errors.Is(err, errLegacyCleanupFilterPending):
		return "Сохранился журнал сетевого фильтра ProxiFyre. Исходные настройки не удалены: требуется штатное восстановление соединения."
	case errors.Is(err, errLegacyCleanupBrowserPending):
		return "Не подтверждено восстановление прежнего прокси Windows. Журнал и настройки сохранены."
	case errors.Is(err, errLegacyCleanupLiveUnknown), errors.Is(err, errXProxyAlreadyRunning):
		return "Не подтверждён запущенный XProxy этой учётной записи. Чужие процессы не завершены."
	case errors.Is(err, errLegacyCleanupLegacyExit):
		return "Старая версия XProxy не умеет подтверждать автоматический выход. Выйдите через меню значка рядом с часами и снова запустите очиститель."
	case errors.Is(err, errLegacyCleanupLiveBlocked):
		return "Подтверждённый XProxy не успел отключиться или завершиться. Файлы не удалены принудительно."
	case strings.Contains(s, "журнал") || strings.Contains(s, "восстановлен") || strings.Contains(s, "xproxy работает"):
		return "Сначала отключитесь и выйдите из XProxy. Если требуется, завершите штатное восстановление соединения."
	case errors.Is(err, errLegacyCleanupProfileRemaining):
		return "Часть подтверждаемых локальных настроек или профилей Windows осталась. Данные не удалены принудительно."
	case strings.Contains(s, "автозапуск") || strings.Contains(s, "планировщик"):
		return "Не подтверждено безопасное отключение или удаление задачи автозапуска XProxy."
	case strings.Contains(s, "учётн") || strings.Contains(s, "профил"):
		return "Не подтверждена нужная учётная запись или безопасная область очистки."
	case strings.Contains(s, "подпис") || strings.Contains(s, "контрольн"):
		return "Не прошла проверка подлинности одного из файлов."
	case strings.Contains(s, "поставщик") || strings.Contains(s, "msi"):
		return "Windows или поставщик не подтвердили безопасное удаление пакета. Принудительных действий не было."
	case strings.Contains(s, "автозапуск") || strings.Contains(s, "планировщик"):
		return "Не подтверждено безопасное удаление задачи автозапуска."
	default:
		return "Windows не подтвердила одно из действий. Неподтверждённые записи оставлены."
	}
}
