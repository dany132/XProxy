//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	appSetupUninstallLauncherName  = "Uninstall.exe"
	appSetupUninstallLauncherProof = "setup-uninstall-launcher-v1.json"
	appSetupChooseRemovalFlag      = "--xproxy-uninstall-choose"
	appSetupFullRemovalWorkerMode  = "full-cleanup-complete-v1"
)

type appSetupLauncherReceipt struct {
	Format int      `json:"format"`
	Proofs []string `json:"proofs"`
}

func appSetupParseLauncherReceipt(raw []byte, trust appUpdateTrust) ([]appSetupProof, error) {
	var receipt appSetupLauncherReceipt
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&receipt); err != nil || d.Decode(new(any)) != io.EOF ||
		receipt.Format != 1 || len(receipt.Proofs) < 1 || len(receipt.Proofs) > 2 {
		return nil, errors.New("Состояние деинсталлятора XProxy не подтверждено")
	}
	out := make([]appSetupProof, 0, len(receipt.Proofs))
	for _, encoded := range receipt.Proofs {
		p, err := appSetupDecodeProof(encoded)
		if err != nil {
			return nil, err
		}
		if _, err := verifyAppRelease(trust, p.manifest, p.signature); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func appSetupReadLauncherReceipt(base string) ([]appSetupProof, error) {
	raw, err := appUpdateReadLocal(filepath.Join(base, appSetupUninstallLauncherProof), 32<<10)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return nil, err
	}
	return appSetupParseLauncherReceipt(raw, trust)
}

func appSetupLauncherFileProof(path string, proofs []appSetupProof) (appReleaseManifest, appSetupProof, error) {
	for _, p := range proofs {
		if m, err := appSetupVerifyFileProof(path, p); err == nil {
			return m, p, nil
		}
	}
	return appReleaseManifest{}, appSetupProof{}, errors.New("Подпись отдельного деинсталлятора XProxy не подтверждена")
}

func appSetupWriteLauncherReceipt(base, stage string, proofs []appSetupProof, replace bool) error {
	receipt := appSetupLauncherReceipt{Format: 1}
	for _, p := range proofs {
		receipt.Proofs = append(receipt.Proofs, appSetupEncodeProof(p))
	}
	tmp := filepath.Join(stage, appSetupUninstallLauncherProof)
	if err := atomicWrite(tmp, jsonBytes(receipt)); err != nil {
		return err
	}
	return appUpdateMove(tmp, filepath.Join(base, appSetupUninstallLauncherProof), replace)
}

// Used by Setup only, under its idle/installation lock. In-app updates may
// leave an older authenticated launcher; that launcher calls the currently
// verified installed XProxy, not an embedded copy of the removal engine.
func appSetupInstallLauncher(base string) error {
	if err := appUpdateProtectedDir(base, false); err != nil {
		return err
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	newProof, err := appSetupReadBinaryProof()
	if err != nil {
		return err
	}
	newManifest, err := appSetupVerifyFileProof(dest, newProof)
	if err != nil {
		return err
	}
	launcher := filepath.Join(base, appSetupUninstallLauncherName)
	proofs, err := appSetupReadLauncherReceipt(base)
	if err != nil {
		return err
	}
	present, err := appSetupIsOrdinary(launcher)
	if err != nil {
		return err
	}
	pending := []appSetupProof{newProof}
	if present {
		m, old, err := appSetupLauncherFileProof(launcher, proofs)
		if err != nil {
			return err
		}
		if m.SHA256 == newManifest.SHA256 {
			return nil
		}
		if !appIsNewer(newManifest.Version, m.Version) {
			return errors.New("Setup не заменит деинсталлятор более старой или другой сборкой той же версии")
		}
		pending = append([]appSetupProof{old}, newProof)
	}
	stage, err := os.MkdirTemp(base, "setup-launcher-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	next := filepath.Join(stage, appSetupUninstallLauncherName)
	defer os.Remove(next)
	defer os.Remove(filepath.Join(stage, appSetupUninstallLauncherProof))
	if err := makeAppUpdateReplacement(dest, next, newManifest); err != nil {
		return err
	}
	if err := appSetupProtectExecutable(next); err != nil {
		return err
	}
	// The receipt authenticates either file if Setup stops between the receipt
	// and executable replacements. The launcher can only forward to a
	// separately verified installed XProxy.
	if err := appSetupWriteLauncherReceipt(base, stage, pending, len(proofs) != 0); err != nil {
		return err
	}
	if present {
		if _, _, err := appSetupLauncherFileProof(launcher, pending[:1]); err != nil {
			return err
		}
	}
	if err := appUpdateMove(next, launcher, present); err != nil {
		return err
	}
	if _, err := appSetupVerifyFileProof(launcher, newProof); err != nil {
		return err
	}
	return appSetupWriteLauncherReceipt(base, stage, []appSetupProof{newProof}, true)
}

func appSetupOwnedLauncherPaths(base string) (launcher, receipt string) {
	proofs, err := appSetupReadLauncherReceipt(base)
	if err != nil || len(proofs) == 0 {
		return "", ""
	}
	path := filepath.Join(base, appSetupUninstallLauncherName)
	present, err := appSetupIsOrdinary(path)
	if err != nil {
		return "", ""
	}
	if !present {
		return "", filepath.Join(base, appSetupUninstallLauncherProof)
	}
	if _, _, err := appSetupLauncherFileProof(path, proofs); err != nil {
		return "", ""
	}
	return path, filepath.Join(base, appSetupUninstallLauncherProof)
}

func appSetupLauncherEntry(path string) bool {
	if !strings.EqualFold(filepath.Base(path), appSetupUninstallLauncherName) {
		return false
	}
	base, err := appSetupInstalledBasePath()
	return err == nil && strings.EqualFold(path, filepath.Join(base, appSetupUninstallLauncherName))
}

func appSetupLauncherRun(args []string) error {
	if len(args) != 0 {
		return errors.New("Отдельный деинсталлятор XProxy не принимает параметры")
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return err
	}
	if !strings.EqualFold(ownExe, filepath.Join(base, appSetupUninstallLauncherName)) ||
		appUpdateProtectedDir(base, false) != nil {
		return errors.New("Откройте установленный Uninstall.exe из папки XProxyApp в Program Files")
	}
	proofs, err := appSetupReadLauncherReceipt(base)
	if err != nil {
		return err
	}
	if _, _, err := appSetupLauncherFileProof(ownExe, proofs); err != nil {
		return err
	}
	dest := filepath.Join(base, appUpdateInstalledName)
	proof, removing, err := appSetupReadRemovalIntent(base)
	if err != nil {
		return err
	}
	if !removing {
		if v, err := appSetupOwnership(base); err != nil || v == "" {
			return errors.New("Установка XProxy не подтверждена; деинсталлятор ничего не меняет")
		}
		proof, err = appSetupReadBinaryProof()
		if err != nil {
			return err
		}
	}
	if _, err := appSetupVerifyFileProof(dest, proof); err != nil {
		return err
	}
	// No shell/arguments from the caller and no elevation here. This process
	// exits immediately, so the existing verified worker can remove it.
	cmd := exec.Command(dest, appSetupChooseRemovalFlag)
	cmd.Dir = base
	if err := cmd.Start(); err != nil {
		return errors.New("Не удалось открыть окно удаления установленного XProxy")
	}
	_ = cmd.Process.Release()
	return nil
}

type appSetupFullUninstallPlan struct {
	remove, retain           []string
	removeFilter, removeCore func() error
}

func appSetupPrepareFullUninstall(purgeProfiles bool) (appSetupFullUninstallPlan, error) {
	var p appSetupFullUninstallPlan
	// Fail closed when UAC prompted for a different account. Ordinary removal
	// remains available without purging anyone's private profile.
	sid, err := startupUser()
	if err != nil {
		return p, err
	}
	core, err := appFullUninstallCorePlan(purgeProfiles)
	if err != nil {
		return p, err
	}
	recheck := func(run func() error) func() error {
		return func() error {
			current, err := startupUser()
			if err != nil || current != sid {
				return errors.New("Не удалось повторно подтвердить владельца профилей XProxy")
			}
			return run()
		}
	}
	p.remove = append(p.remove, "Установленная программа и подтверждённые файлы её установки")
	p.remove = append(p.remove, core.Remove...)
	p.retain = append(p.retain, "Общий драйвер Windows Packet Filter (NDIS), общие библиотеки Visual C++ и внешний ProxiFyre",
		"Переносные копии, ручные экспорты и данные других учётных записей")
	p.retain = append(p.retain, core.Retain...)
	if core.sharedMachine {
		// If another user's use is known or uncertain, don't even try to
		// acquire a machine-wide filter ownership/cleanup plan.
		p.retain = append(p.retain, "Управляемый ProxiFyre и правила брандмауэра: компонент может требоваться другой учётной записи")
		p.removeFilter = func() error { return nil }
	} else {
		filter, err := appFullUninstallFilterPlan()
		if err != nil {
			return p, err
		}
		p.remove = append(p.remove, filter.Remove...)
		p.retain = append(p.retain, filter.Retain...)
		p.removeFilter = recheck(func() error {
			current, err := appFullUninstallCorePlan(purgeProfiles)
			if err != nil {
				return err
			}
			if current.sharedMachine {
				return errors.New("состав пользователей изменился; общий фильтр сохранён, повторите просмотр плана")
			}
			return appFullUninstallFilterExecute(filter)
		})
	}
	p.removeCore = recheck(func() error { return appFullUninstallCoreExecute(core) })
	return p, nil
}

func appSetupRunFullUninstall(prepare func() (appSetupFullUninstallPlan, error),
	confirm func(appSetupFullUninstallPlan) bool,
) (bool, error) {
	p, err := prepare()
	if err != nil {
		return false, err
	}
	if p.removeFilter == nil || p.removeCore == nil {
		return false, errors.New("План полного удаления XProxy не подтверждён")
	}
	if !confirm(p) {
		return false, nil
	}
	for i, run := range []func() error{p.removeFilter, p.removeCore} {
		if err := run(); err != nil {
			step := []string{"сетевой компонент", "настройки или данные XProxy"}[i]
			return false, fmt.Errorf("Полное удаление остановлено (%s). XProxy оставлен установленным. Уже удалённые данные не восстановлены: %w", step, err)
		}
	}
	return true, nil
}

func appSetupConfirmFullUninstall(p appSetupFullUninstallPlan) bool {
	bullets := func(lines []string) string {
		if len(lines) == 0 {
			return "• Нет"
		}
		return "• " + strings.Join(lines, "\n• ")
	}
	return message("Подтвердите полное удаление XProxy. Отменить удаление данных после начала нельзя.\n\nПереносные копии XProxy не удаляются, но после очистки общих компонентов самого XProxy при следующем запуске им может потребоваться восстановление компонентов.\n\n"+
		"Будет удалено:\n"+bullets(p.remove)+"\n\nБудет сохранено:\n"+bullets(p.retain),
		0x134) == 6 // YES/NO, warning, default NO.
}
