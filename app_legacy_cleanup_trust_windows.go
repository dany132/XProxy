//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode"
	"unsafe"
)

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
	const private = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	var sd uintptr
	ok, _, err := appUpdateSecurity.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(utf(private))), 1, uintptr(unsafe.Pointer(&sd)), 0)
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
