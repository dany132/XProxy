//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	appLegacyCleanupFlag       = "--xproxy-legacy-cleanup"
	appLegacyCleanupExeName    = "XProxyCleanup.exe"
	appLegacyCleanupReportName = "cleanup-report.txt"
	appLegacyCleanupRoleAsset  = "xproxy-cleanup-authorization-windows-amd64.json"
)

type appLegacyCleanupVendorStep struct {
	Remove, Retain []string
	Execute        func() (removed, retained []string, reboot bool, err error)
	Prepare        func() (execute func() (removed, retained []string, reboot bool, err error), cleanup func(), err error)
}

// Only the special signed cleanup entry consumes this opt-in hook. The .22
// Setup and normal full uninstaller do not use it.
var appLegacyCleanupVendorPlanHook = func() (appLegacyCleanupVendorStep, error) {
	return appLegacyCleanupVendorStep{Retain: []string{"Отдельный ProxiFyre, общий Windows Packet Filter и библиотеки Visual C++."}}, nil
}

type appLegacyCleanupSetupPlan struct {
	base         string
	mode         string // "", "installed", "stale-registration"
	registration appLegacyCleanupRegistration
	proof        appSetupProof
	identity     syscall.ByHandleFileInformation
	started      bool // already has a verified durable normal uninstall intent
	unsafeKey    bool
	unsafeApp    bool
	unsafePrior  bool
	orphan       []appLegacyCleanupOrphanArtifact
	files        []appLegacyCleanupSetupFile
}

func (p appLegacyCleanupSetupPlan) ready() bool {
	return p.mode != "" || len(p.orphan) != 0 || len(p.files) != 0
}

type appLegacyCleanupPlanState struct {
	sid                  string
	setup                appLegacyCleanupSetupPlan
	core                 appFullUninstallCorePlanState
	filter               appFullUninstallFilterPlanState
	filterAllowed        bool
	startupProof         string
	startupRetained      bool
	startupCopy          appLegacyCleanupStartupCopyPlan
	startupCopyProtected appLegacyCleanupStartupCopyPlan
	vendor               appLegacyCleanupVendorStep
	remove, retain       []string
}

func appLegacyCleanupOnlyPlan(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if len(args) == 1 && args[0] == "--plan" {
		return true, nil
	}
	return false, errors.New("Допустим только параметр --plan; пути и команды не принимаются")
}

func appLegacyCleanupVerifyOrigin(base, exe string) (string, error) {
	stage, closeStage, err := appLegacyCleanupHoldOrigin(base, exe)
	if err == nil {
		closeStage()
	}
	return stage, err
}

func appLegacyCleanupHoldOrigin(base, exe string) (string, func(), error) {
	stage := filepath.Dir(exe)
	if filepath.Base(exe) != appLegacyCleanupExeName {
		return "", nil, errLegacyCleanupStageUnsafe
	}
	closeStage, err := appLegacyCleanupHoldStage(base, stage)
	if err != nil {
		return "", nil, err
	}
	if err := appLegacyCleanupVerifyEnvelope(exe, stage); err != nil {
		closeStage()
		return "", nil, err
	}
	return stage, closeStage, nil
}

func appLegacyCleanupVerifyEnvelope(exe, stage string) error {
	manifest, sig := filepath.Join(stage, appUpdateManifestAsset), filepath.Join(stage, appUpdateSignatureAsset)
	role, roleSig := filepath.Join(stage, appLegacyCleanupRoleAsset), filepath.Join(stage, appLegacyCleanupRoleAsset+".sig")
	for _, f := range []string{exe, manifest, sig, role, roleSig} {
		if err := appLegacyCleanupVerifyPrivateFile(f); err != nil {
			return errors.New("Файл специальной очистки или его подпись не защищены")
		}
	}
	m, err := appUpdateReadLocal(manifest, appUpdateMaxManifest)
	if err != nil {
		return err
	}
	s, err := appUpdateReadLocal(sig, 256)
	if err != nil {
		return err
	}
	proof, err := appSetupVerifyFileProof(exe, appSetupProof{m, s})
	if err != nil || proof.Version != appVersion {
		return errors.New("Подпись и версия специального инструмента очистки не подтверждены")
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	rawRole, e1 := appUpdateReadLocal(role, appUpdateMaxManifest)
	roleSignature, e2 := appUpdateReadLocal(roleSig, 256)
	if e1 != nil || e2 != nil || appLegacyCleanupVerifyRole(trust, proof, rawRole, roleSignature) != nil {
		return errors.New("Специальное разрешение подписанного инструмента очистки не подтверждено")
	}
	return nil
}

func appLegacyCleanupSetupSnapshot(base string) (appLegacyCleanupSetupPlan, error) {
	p := appLegacyCleanupSetupPlan{base: base}
	target := filepath.Join(base, appUpdateInstalledName)
	_, baseErr := os.Lstat(base)
	baseOK := baseErr == nil && appUpdateProtectedDir(base, false) == nil
	if !baseOK && !os.IsNotExist(baseErr) {
		// This fixed subtree may contain foreign or inaccessible files. It
		// must not veto independently proved objects of other cleanup phases.
		p.unsafeApp = true
		return p, nil
	}
	var present bool
	var proof appSetupProof
	var err error
	if baseOK {
		present, err = appSetupIsOrdinary(target)
		if err != nil {
			p.unsafeApp = true
			return p, nil
		}
		if intent, e := appSetupReadIntent(base); e != nil || intent != nil {
			return p, errors.New("Сначала завершите предыдущую установку XProxy")
		}
		proof, p.started, err = appSetupReadRemovalIntent(base)
		if err != nil {
			return p, errors.New("Не подтверждён предыдущий журнал удаления XProxy")
		}
	}
	reg, regErr := appLegacyCleanupReadRegistration(base, present && baseOK)
	if regErr != nil {
		p.unsafeKey = true
		p.unsafeApp = present
		// Do not treat inaccessible, linked or unexpected registration as
		// absence or remove the app it might still reference.
		return p, nil
	}
	if !baseOK && reg.version == "" {
		return p, nil
	}
	p.registration = reg
	if !p.started && reg.version != "" {
		proof = reg.proof
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return p, err
	}
	if p.started || reg.version != "" {
		m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		if err != nil || reg.version != "" && reg.version != m.Version {
			p.unsafeApp = present || p.started
			p.unsafeKey = reg.version != ""
			return p, nil
		}
		if present {
			physical, info, err := appSetupRemovalFileIdentity(target)
			if err != nil || !strings.EqualFold(physical, `\\?\`+target) {
				p.unsafeApp = true
				return p, nil
			}
			if _, err := appSetupVerifyFileProof(target, proof); err != nil {
				p.unsafeApp = true
				return p, nil
			}
			p.mode, p.identity = "installed", appFullUninstallCoreIdentity(info, false)
		} else if reg.version != "" {
			p.mode = "stale-registration"
		} else if p.started {
			// A surviving removal intent with neither executable nor ARP
			// cannot confirm a completed uninstall. Keep its recovery file.
			p.unsafeApp = true
			return p, nil
		}
		p.proof = proof
	}
	if !baseOK {
		return p, nil
	}
	if !present {
		p.orphan = appLegacyCleanupOrphanLauncher(base)
	}
	proofs := appLegacyCleanupHistoricalStartupProofs()
	if len(proof.manifest) != 0 {
		proofs = append([]appSetupProof{proof}, proofs...)
	}
	if present && p.mode == "" {
		// Registration is proven absent. This is the one exact installed
		// target, not a portable copy picked up outside XProxyApp.
		f, retained := appLegacyCleanupScanSetupReleaseFile(base, appUpdateInstalledName, trust, proofs, appUpdateOpenProtectedLegacyTarget)
		p.unsafeApp = retained || f.leaf == ""
		if p.unsafeApp {
			return p, nil
		}
		p.files = append(p.files, f)
	}
	f, retained := appLegacyCleanupScanSetupReleaseFile(base, appUpdatePreviousName, trust, proofs, appUpdateOpenProtectedLegacyTarget)
	p.unsafePrior = retained
	if f.leaf != "" {
		p.files = append(p.files, f)
	}
	return p, nil
}

func appLegacyCleanupRemoveSetup(p appLegacyCleanupSetupPlan, stage string, retainedDesktopShortcut func()) error {
	if !p.ready() {
		return nil
	}
	now, err := appLegacyCleanupSetupSnapshot(p.base)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now, p) {
		return errors.New("Подтверждённая установка XProxy изменилась во время очистки")
	}
	for _, artifact := range p.orphan {
		if err := appLegacyCleanupRemoveOrphanArtifact(artifact); err != nil {
			return err
		}
	}
	switch p.mode {
	case "":
	case "stale-registration":
		// The canonical executable is already absent, but the exact key
		// still carries the verified signed XProxy release envelope.
		if err := appLegacyCleanupRemoveRegistration(p.base, p.registration, false); err != nil {
			return err
		}
		if err := appSetupFlushRegistrationArea(); err != nil {
			return err
		}
	case "installed":
		if !p.started {
			if err := appSetupWriteRemovalIntent(p.base, p.proof); err != nil {
				return err
			}
		}
		// The verified special helper already owns the idle guard. Preserve
		// the existing worker's durable intent and exact registration proof.
		store := appSetupWindowsStore()
		store.retainedDesktopShortcut = retainedDesktopShortcut
		store.ownership = func(base string) (string, error) {
			got, err := appLegacyCleanupReadRegistration(base, true)
			if err != nil {
				return "", err
			}
			if !reflect.DeepEqual(got, p.registration) {
				return "", errLegacyCleanupRegistryProof
			}
			return got.version, nil
		}
		store.removeRegistration = func() error { return appLegacyCleanupRemoveRegistration(p.base, p.registration, true) }
		removed, err := appSetupRemoveOwned(p.base, stage, store)
		if err != nil {
			return err
		}
		if !removed {
			return errors.New("Windows ещё не подтвердила удаление XProxy")
		}
	default:
		return errors.New("Неподдерживаемое состояние установки XProxy")
	}
	if len(p.files) == 0 {
		return nil
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	for _, f := range p.files {
		if f.leaf == appUpdateInstalledName {
			// Recheck at the mutation boundary as well. A contradictory
			// registration is not part of this orphan-file cleanup.
			recheck, err := appLegacyCleanupReadRegistration(p.base, true)
			if err != nil || recheck.version != "" {
				return errLegacyCleanupRegistryProof
			}
		}
		if err := appLegacyCleanupRemoveSetupReleaseFile(p.base, f, trust, appUpdateOpenProtectedLegacyTarget); err != nil {
			return err
		}
	}
	return nil
}

func appLegacyCleanupPrepare(base, stage, sid string) (appLegacyCleanupPlanState, error) {
	return appLegacyCleanupPrepareWithVendor(base, stage, sid, appLegacyCleanupVendorPlanHook)
}

// nil excludes vendor discovery as well as vendor changes for portable reset.
func appLegacyCleanupPrepareWithVendor(base, stage, sid string, vendor func() (appLegacyCleanupVendorStep, error)) (appLegacyCleanupPlanState, error) {
	p := appLegacyCleanupPlanState{sid: sid}
	var err error
	p.setup, err = appLegacyCleanupSetupSnapshot(base)
	if err != nil {
		return p, err
	}
	p.core, err = appLegacyCleanupCorePlan()
	if err != nil {
		return p, err
	}
	if p.core.paths.sid != sid {
		return p, errors.New("Не подтверждена исходная учётная запись Windows")
	}
	if p.core.sharedMachine && p.setup.ready() {
		p.retain = append(p.retain, "Установка Windows может использоваться другой учётной записью; системные записи XProxy сохранены.")
	} else {
		switch p.setup.mode {
		case "installed":
			p.remove = append(p.remove, "Подтверждённая установленная копия XProxy и её собственная запись установки.")
		case "stale-registration":
			p.remove = append(p.remove, "Оставшаяся подтверждённая запись XProxy в реестре Windows.")
		}
		if len(p.setup.orphan) != 0 {
			p.remove = append(p.remove, "Сохранившийся подтверждённый деинсталлятор и его запись.")
		}
		for _, f := range p.setup.files {
			switch f.leaf {
			case appUpdateInstalledName:
				p.remove = append(p.remove, "Подписанный XProxy в Program Files без записи установки.")
			case appUpdatePreviousName:
				p.remove = append(p.remove, "Подписанная предыдущая версия XProxy в Program Files.")
			}
		}
	}
	if p.setup.unsafeKey {
		p.retain = append(p.retain, "Запись XProxy в Windows сохранена: не совпали точное место, права или подписанные данные.")
	}
	if p.setup.unsafeApp {
		p.retain = append(p.retain, "Установка XProxy в Program Files сохранена: путь, права или подписанные данные файла не совпали.")
	}
	if p.setup.unsafePrior {
		p.retain = append(p.retain, "Предыдущая копия XProxy в Program Files сохранена: её подпись, путь или права не прошли проверку.")
	}
	p.remove = append(p.remove, p.core.Remove...)
	p.startupProof, p.startupRetained = appLegacyCleanupStartupProof(sid)
	if p.startupProof != "" {
		p.remove = append(p.remove, "Подтверждённая задача автозапуска текущей учётной записи после штатного отключения.")
	} else if p.startupRetained {
		p.retain = append(p.retain, "Задача автозапуска: удаление не подтверждено; доказанная задача может быть только отключена.")
	}
	if !p.core.sharedMachine {
		var installedProof appSetupProof
		if p.setup.mode == "installed" {
			installedProof = p.setup.proof
		}
		p.startupCopy, p.startupCopyProtected = appLegacyCleanupPlanStartupCopies(base, stage, sid, p.startupProof, installedProof, appLegacyCleanupPlanStartupCopyAt)
	}
	p.remove = append(p.remove, p.startupCopy.Remove...)
	p.remove = append(p.remove, p.startupCopyProtected.Remove...)
	p.retain = append(p.retain, appLegacyCleanupCoreDisplayRetain(p.core.Retain, p.startupCopy)...)
	p.retain = append(p.retain, p.startupCopyProtected.Retain...)
	p.filterAllowed = !p.core.sharedMachine
	if p.filterAllowed {
		p.filter, err = appFullUninstallFilterPlan()
		if err != nil {
			return p, err
		}
		p.remove, p.retain = append(p.remove, p.filter.Remove...), append(p.retain, p.filter.Retain...)
	} else {
		p.retain = append(p.retain, "Встроенный фильтр может использоваться другой учётной записью; он сохранён.")
	}
	p.retain = append(p.retain, "Данные других учётных записей, ручные резервные копии и скачанный переносимый EXE в любой отдельной папке не удаляются автоматически.")
	if p.core.sharedMachine {
		p.vendor.Retain = append(p.vendor.Retain, "Общие пакеты сохранены: область других учётных записей не подтверждена.")
		return p, nil
	}
	if vendor != nil {
		p.vendor, err = vendor()
	}
	return p, err
}

// Presentation only: keep the original core inventory for change detection.
// Replace its generic launcher note only when the special proof inspected
// the copy and gives a more useful, specific decision of its own.
func appLegacyCleanupCoreDisplayRetain(core []string, startupCopy appLegacyCleanupStartupCopyPlan) []string {
	var retained []string
	for _, note := range core {
		if note == "Профили, пароли и настройки текущей учётной записи" ||
			note == "Копия XProxy для автозапуска: подлинность файла не подтверждена" &&
				(startupCopy.checkedAbsent || len(startupCopy.Remove) != 0 || len(startupCopy.Retain) != 0) {
			continue
		}
		retained = append(retained, note)
	}
	return append(retained, startupCopy.Retain...)
}

type appLegacyCleanupSteps struct {
	identity     func() error
	machineScope func() error
	filter       func() error
	core         func() error
	startup      func() error
	startupCopy  func() error
	setup        func() error
}

func appLegacyCleanupRunSteps(steps appLegacyCleanupSteps, vendor appLegacyCleanupVendorStep) (string, error) {
	var report strings.Builder
	for _, s := range []struct {
		name    string
		run     func() error
		machine bool
	}{{"Встроенный сетевой фильтр", steps.filter, true}, {"Локальные данные и компоненты XProxy", steps.core, false},
		{"Задача автозапуска текущей учётной записи", steps.startup, false},
		{"Штатная копия XProxy для автозапуска", steps.startupCopy, true},
		{"Установка и отдельная запись XProxy", steps.setup, true}} {
		if s.run == nil {
			continue
		}
		if err := steps.identity(); err != nil {
			return report.String(), err
		}
		if s.machine && steps.machineScope != nil {
			if err := steps.machineScope(); err != nil {
				return report.String(), err
			}
		}
		if err := s.run(); err != nil {
			return report.String(), fmt.Errorf("%s: %w", s.name, err)
		}
		fmt.Fprintf(&report, "%s: проверенная часть обработана.\n", s.name)
	}
	if vendor.Execute != nil {
		if err := steps.identity(); err != nil {
			return report.String(), err
		}
		if steps.machineScope != nil {
			if err := steps.machineScope(); err != nil {
				return report.String(), err
			}
		}
		removed, retained, reboot, err := vendor.Execute()
		appLegacyCleanupWriteList(&report, "Пакеты поставщика удалены", removed)
		appLegacyCleanupWriteList(&report, "Пакеты поставщика сохранены", retained)
		if reboot {
			report.WriteString("Для завершения поставщик запросил перезагрузку. Сам очиститель не запускает перезагрузку.\n")
		}
		return report.String(), err
	}
	return report.String(), nil
}

func appLegacyCleanupWriteList(w io.Writer, title string, items []string) {
	fmt.Fprintf(w, "%s:\n", title)
	if len(items) == 0 {
		fmt.Fprintln(w, "  Нет.")
	}
	for _, item := range items {
		fmt.Fprintf(w, "  • %s\n", appLegacyCleanupSafeReportLine(item))
	}
}

func appLegacyCleanupPlanText(p appLegacyCleanupPlanState) string {
	var out strings.Builder
	appLegacyCleanupWriteList(&out, "Подтверждённая очистка XProxy", p.remove)
	appLegacyCleanupWriteList(&out, "Штатная очистка не затрагивает", p.retain)
	appLegacyCleanupWriteList(&out, "Отдельные пакеты поставщика", p.vendor.Remove)
	appLegacyCleanupWriteList(&out, "Отдельная очистка сохраняет", p.vendor.Retain)
	return out.String()
}

func appLegacyCleanupApply(base, stage string, planOnly bool) (text string, err error) {
	outcome := appLegacyProfileUnknown
	defer func() {
		if !planOnly {
			if errors.Is(err, errLegacyCleanupProfileRemaining) {
				text = "Локальные настройки XProxy: часть данных сохранена.\n\n" + text
			}
			text = string(outcome) + "\n\n" + text
		}
	}()
	sid, err := startupUser()
	if err != nil {
		return "", errors.New("Откройте очистку в той же учётной записи Windows, из которой запущен рабочий стол")
	}
	paths, err := appLegacyCleanupCorePaths()
	if err != nil {
		return "", err
	}
	if paths.sid != sid {
		return "", errStartupIdentityMismatch
	}
	var close func()
	var verifiedProcess appLegacyCleanupVerifiedProcess
	if planOnly {
		close, err = appSetupIdleGuard(base)
	} else {
		close, verifiedProcess, err = appLegacyCleanupAcquireIdle(base, stage, paths)
	}
	if err != nil {
		return "", err
	}
	defer close()
	profile := appLegacyProfileOps{
		guard:         func() error { return appLegacyProfileGuard(paths) },
		disarmStartup: func() error { return appLegacyProfileDisarmStartup(sid) },
		scan:          func() (appLegacyProfileInventory, error) { return appLegacyProfileScan(paths) },
		remove:        appLegacyCleanupCoreOps().remove,
	}
	if planOnly {
		if err := profile.guard(); err != nil {
			return "", err
		}
		i, err := profile.scan()
		if err != nil {
			return "", err
		}
		p, err := appLegacyCleanupPrepare(base, stage, sid)
		if err != nil {
			return "", err
		}
		proven := 0
		for _, item := range i.items {
			if !item.dir {
				proven++
			}
		}
		if proven != 0 {
			p.remove = append(p.remove, "Подтверждённые профили и локальные настройки текущей учётной записи.")
		}
		if i.known > proven {
			p.retain = append(p.retain, "Не подтверждены права или подлинность некоторых файлов профиля XProxy; они будут сохранены.")
		}
		return "Только проверка: ничего не изменено.\n\n" + appLegacyCleanupPlanText(p), nil
	}
	outcome, text, err = appLegacyCleanupRunProfileThenMachine(
		func() (appLegacyProfileOutcome, error) { return appLegacyProfileExecute(profile) },
		func() (string, error) {
			machineText, machineErr := appLegacyCleanupApplyMachine(base, stage, sid)
			if e := appLegacyCleanupAllJournalsIdle(paths); e != nil {
				return machineText, errors.Join(machineErr, e)
			}
			var hints []appLegacyPortableRunningHint
			if verifiedProcess.Path != "" && !strings.EqualFold(verifiedProcess.Path, filepath.Join(base, appUpdateInstalledName)) && !isStartupScheduledCopy(base, verifiedProcess.Path) {
				hints = []appLegacyPortableRunningHint{{Path: verifiedProcess.Path, Size: verifiedProcess.Size, SHA256: verifiedProcess.SHA256}}
			}
			portable, portableErr := appLegacyCleanupRemoveUserPortableCopies(base, stage, sid, hints)
			machineText += fmt.Sprintf("\nПодтверждённые переносные EXE текущей учётной записи удалены: %d.\n", portable.Removed)
			if portable.Preserved != 0 || portable.UnverifiedScope || portableErr != nil {
				machineText += fmt.Sprintf("Переносные EXE сохранены или их область не подтверждена: %d.\n", portable.Preserved)
				portableErr = errors.Join(errLegacyCleanupComponentsRemaining, portableErr)
			}
			return machineText, errors.Join(machineErr, portableErr)
		},
	)
	if verifiedProcess.Path != "" {
		text = "Работающий XProxy был отключён и завершён перед очисткой.\n" + text
	}
	return text, err
}

func appLegacyCleanupApplyMachine(base, stage, sid string) (string, error) {
	p, err := appLegacyCleanupPrepare(base, stage, sid)
	if err != nil {
		return "", err
	}
	return appLegacyCleanupExecuteMachine(base, stage, sid, p)
}

func appLegacyCleanupExecuteMachine(base, stage, sid string, p appLegacyCleanupPlanState) (string, error) {
	text := appLegacyCleanupPlanText(p)

	steps := appLegacyCleanupSteps{
		identity: func() error {
			user, err := startupUser()
			if err != nil || user != sid || user != p.sid {
				return errors.New("Не подтверждена прежняя учётная запись XProxy")
			}
			if err := appFullUninstallCoreBlockJournal(filepath.Join(p.core.paths.local, "browser-proxy-recovery.dpapi"),
				filepath.Join(p.core.paths.root, "session.json"), filterUpdateJournalPath(p.core.paths.root), externalFilterJournal(p.core.paths.root)); err != nil {
				return err
			}
			return nil
		},
		machineScope: func() error {
			current := appFullUninstallCoreReadStartup(sid)
			if p.core.sharedMachine || current.other || current.unknown {
				return errors.New("Не подтверждена область очистки для других учётных записей; системные компоненты сохранены")
			}
			return nil
		},
		core: func() error { return appLegacyCleanupCoreExecute(p.core) },
	}
	desktopShortcutRetained := false
	if !p.core.sharedMachine && p.setup.ready() {
		steps.setup = func() error {
			return appLegacyCleanupRemoveSetup(p.setup, stage, func() { desktopShortcutRetained = true })
		}
	}
	if p.filterAllowed && p.filter.proof != nil {
		steps.filter = func() error {
			fresh, err := appLegacyCleanupCorePlan()
			if err != nil {
				return err
			}
			if fresh.sharedMachine || !reflect.DeepEqual(fresh, p.core) {
				return errors.New("Состав пользователей или план штатной очистки изменился")
			}
			return appFullUninstallFilterExecute(p.filter)
		}
	}
	if p.startupProof != "" {
		steps.startup = func() error { return appLegacyCleanupRemoveStartup(sid, p.startupProof) }
	}
	if !p.core.sharedMachine && (p.startupCopy.Ready() || p.startupCopyProtected.Ready()) {
		steps.startupCopy = func() error {
			return appLegacyCleanupExecuteStartupCopies(appLegacyCleanupExecuteStartupCopy, p.startupCopy, p.startupCopyProtected)
		}
	}
	vendor, cleanup, err := appLegacyCleanupPrepareVendorForApply(steps, p.vendor)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return text + "\nОчистка общих компонентов не началась; на этом этапе установленные файлы не изменены.\n", err
	}
	done, err := appLegacyCleanupRunSteps(steps, vendor)
	if desktopShortcutRetained {
		done += "Ярлык на рабочем столе не подтверждён и не удалён.\n"
		err = errors.Join(err, errLegacyCleanupComponentsRemaining)
	}
	return appLegacyCleanupMachineResult(p, text+"\nРезультат:\n"+done, err)
}

func appLegacyCleanupMachineResult(p appLegacyCleanupPlanState, text string, err error) (string, error) {
	var incomplete []string
	if p.startupRetained {
		incomplete = append(incomplete, "Удаление задачи автозапуска текущей учётной записи не подтверждено.")
	}
	if p.startupCopy.keptKnown {
		incomplete = append(incomplete, "Копия XProxy в прежней папке автозапуска осталась или не была проверена.")
	}
	if p.startupCopyProtected.keptKnown {
		incomplete = append(incomplete, "Копия XProxy в защищённой папке автозапуска осталась или не была проверена.")
	}
	if p.setup.unsafeKey {
		incomplete = append(incomplete, "Удаление записи установки XProxy в Windows не подтверждено.")
	}
	if p.setup.unsafeApp || p.setup.unsafePrior {
		incomplete = append(incomplete, "Часть файлов установки XProxy в Program Files осталась или не была проверена.")
	}
	if p.core.keptKnown {
		incomplete = append(incomplete, "Часть штатных файлов XProxy в системной папке осталась или не была проверена.")
	}
	if p.filter.keptKnown {
		incomplete = append(incomplete, "Удаление подтверждённого окружения встроенного ProxiFyre не завершено.")
	}
	if len(incomplete) == 0 {
		return text, err
	}
	var details strings.Builder
	appLegacyCleanupWriteList(&details, "Известные объекты оставлены или не проверены", incomplete)
	return text + "\n" + details.String(), errors.Join(errLegacyCleanupComponentsRemaining, err)
}

func appLegacyCleanupPrepareVendorForApply(steps appLegacyCleanupSteps, vendor appLegacyCleanupVendorStep) (appLegacyCleanupVendorStep, func(), error) {
	if vendor.Prepare == nil {
		if vendor.Execute != nil {
			return vendor, nil, errors.New("Поставщик не подтвердил предварительную подготовку")
		}
		return vendor, nil, nil
	}
	if err := steps.identity(); err != nil {
		return vendor, nil, err
	}
	if err := steps.machineScope(); err != nil {
		return vendor, nil, err
	}
	run, cleanup, err := vendor.Prepare()
	if err != nil {
		return vendor, cleanup, err
	}
	if run == nil {
		return vendor, cleanup, errors.New("Поставщик не подтвердил подготовку очистки")
	}
	vendor.Execute = run
	return vendor, cleanup, nil
}

// Returns a process status for the explicit BAT. Neither this worker nor
// --plan requests elevation from a writable path; an independently trusted
// staging launcher has already elevated before starting it.
func appLegacyCleanupDispatch(args []string) int {
	if !admin() {
		return 2
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		return 2
	}
	stage, closeStage, err := appLegacyCleanupHoldOrigin(base, ownExe)
	if err != nil {
		return 2
	}
	defer closeStage()
	only, argErr := appLegacyCleanupOnlyPlan(args)
	// Reserve the private report before any effect, never overwrite a file
	// supplied by a prior run. The trusted BAT uses a fresh random stage.
	report, err := appLegacyCleanupCreatePrivateReport(filepath.Join(stage, appLegacyCleanupReportName))
	if err != nil {
		return 2
	}
	defer report.Close()
	var out string
	err = argErr
	if err == nil {
		out, err = appLegacyCleanupApply(base, stage, only)
	}
	if err != nil {
		out += "\nОчистка не завершена: " + appLegacyCleanupSafeFailure(err) + "\n"
	}
	if _, writeErr := report.WriteString(out); writeErr != nil || report.Sync() != nil {
		return 1
	}
	if err != nil {
		return 1
	}
	return 0
}

type appLegacyCleanupOrphanArtifact struct {
	path     string
	identity syscall.ByHandleFileInformation
	manifest *appReleaseManifest
	digest   string
}

// Accept a leftover launcher only with the protected, signed Setup receipt.
// The name Uninstall.exe alone, even at the canonical location, is not proof.
func appLegacyCleanupOrphanLauncher(base string) []appLegacyCleanupOrphanArtifact {
	launcher, receipt := appSetupOwnedLauncherPaths(base)
	if receipt != filepath.Join(base, appSetupUninstallLauncherProof) {
		return nil
	}
	if _, err := appSetupReadLauncherReceipt(base); err != nil || fullFilterSafeMember(receipt, false) != nil {
		return nil
	}
	raw, err := appUpdateReadLocal(receipt, 32<<10)
	if err != nil {
		return nil
	}
	canonical, info, err := appSetupRemovalFileIdentity(receipt)
	if err != nil || !strings.EqualFold(canonical, `\\?\`+receipt) {
		return nil
	}
	receiptProof := appLegacyCleanupOrphanArtifact{path: receipt, identity: appFullUninstallCoreIdentity(info, false), digest: filterFingerprintBytes(raw)}
	if launcher == "" {
		return []appLegacyCleanupOrphanArtifact{receiptProof}
	}
	if launcher != filepath.Join(base, appSetupUninstallLauncherName) {
		return nil
	}
	proofs, err := appSetupReadLauncherReceipt(base)
	if err != nil {
		return nil
	}
	m, _, err := appSetupLauncherFileProof(launcher, proofs)
	if err != nil {
		return nil
	}
	canonical, info, err = appSetupRemovalFileIdentity(launcher)
	if err != nil || !strings.EqualFold(canonical, `\\?\`+launcher) {
		return nil
	}
	return []appLegacyCleanupOrphanArtifact{{path: launcher, identity: appFullUninstallCoreIdentity(info, false), manifest: &m}, receiptProof}
}

func appLegacyCleanupRemoveOrphanArtifact(a appLegacyCleanupOrphanArtifact) error {
	return fullFilterRemoveMember(a.path, false, func(file *os.File) error {
		var actual syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &actual); err != nil ||
			appFullUninstallCoreIdentity(actual, false) != appFullUninstallCoreIdentity(a.identity, false) {
			return errors.New("Файл отдельного деинсталлятора XProxy был заменён")
		}
		if a.manifest != nil {
			return validateAppUpdateFile(file, *a.manifest)
		}
		b, err := io.ReadAll(io.LimitReader(file, (32<<10)+1))
		if err != nil || len(b) > 32<<10 || filterFingerprintBytes(b) != a.digest {
			return errors.New("Запись отдельного деинсталлятора XProxy изменилась")
		}
		return nil
	})
}

func appLegacyCleanupCorePaths() (appFullUninstallCorePaths, error) {
	// Native token profile, validated current interactive SID and canonical
	// unredirected known LocalAppData still come from the normal uninstaller.
	p, err := appFullUninstallCorePathsNow(false)
	if err != nil {
		return p, err
	}
	local := filepath.Dir(p.local)
	profile := filepath.Dir(filepath.Dir(local))
	for _, parent := range []string{profile, local} {
		if err := appLegacyCleanupCheckProfileOwner(parent, true, p.sid); err != nil {
			return p, err
		}
	}
	return p, nil
}

func appLegacyCleanupCoreOps() appFullUninstallCoreOps {
	ops := appFullUninstallCoreWindowsOps()
	ops.scan = func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
		return appFullUninstallCoreScan(p, appFullUninstallCoreReadStartup, verifyBootstrapFilterRoot,
			appLegacyCleanupCheckProfileOwner, appFullUninstallCoreVerifyPackage)
	}
	ops.remove = func(item appFullUninstallCoreItem) error {
		if item.ownerSID == "" {
			return appFullUninstallCoreRemove(item)
		}
		h, info, closeAll, err := appFullUninstallCoreOpenAccess(item.path, item.dir, true, true, false)
		if err != nil {
			return err
		}
		defer func() {
			if closeAll != nil {
				closeAll()
			}
		}()
		if appFullUninstallCoreIdentity(info, item.dir) != item.info {
			return errors.New("Файл профиля XProxy был заменён")
		}
		if err := appLegacyCleanupProfileOwner(h, item.ownerSID); err != nil {
			return err
		}
		yes := byte(1)
		r, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
		if r == 0 {
			return winErr
		}
		closeAll()
		closeAll = nil
		if _, err := os.Lstat(item.path); !os.IsNotExist(err) {
			return errors.New("Windows ещё не подтвердила удаление файла профиля XProxy")
		}
		return nil
	}
	return ops
}

func appLegacyCleanupCorePlan() (appFullUninstallCorePlanState, error) {
	paths, err := appLegacyCleanupCorePaths()
	if err != nil {
		return appFullUninstallCorePlanState{}, err
	}
	return appFullUninstallCorePlanWith(paths, appLegacyCleanupCoreOps())
}

func appLegacyCleanupCoreExecute(plan appFullUninstallCorePlanState) error {
	paths, err := appLegacyCleanupCorePaths()
	if err != nil {
		return err
	}
	if paths != plan.paths {
		return errors.New("Не подтверждена прежняя учётная запись или локальный профиль XProxy")
	}
	return appFullUninstallCoreExecuteWith(plan, appLegacyCleanupCoreOps())
}

func appLegacyCleanupCheckProfileOwner(path string, dir bool, sid string) error {
	h, _, closeFile, err := appFullUninstallCoreOpenAccess(path, dir, false, true, false)
	if err != nil {
		return err
	}
	defer closeFile()
	return appLegacyCleanupProfileOwner(h, sid)
}

func appLegacyCleanupProfileOwner(h syscall.Handle, sid string) error {
	want, err := syscall.StringToSid(sid)
	if err != nil {
		return errStartupIdentityUnknown
	}
	n, _, _ := appUpdateSecurity.NewProc("GetLengthSid").Call(uintptr(unsafe.Pointer(want)))
	if n < 8 || n > 68 {
		return errStartupIdentityUnknown
	}
	current := unsafe.Slice((*byte)(unsafe.Pointer(want)), int(n))
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return err
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	if owner == 0 {
		return errors.New("Владелец данных текущего профиля не подтверждён")
	}
	equal, _, _ := appUpdateSecurity.NewProc("EqualSid").Call(owner, uintptr(unsafe.Pointer(want)))
	if equal == 0 && !bootstrapOwnerTrusted(owner) || !appLegacyCleanupProfileACL(acl, current) {
		return errors.New("Данные XProxy доступны на запись другой учётной записи, они сохранены")
	}
	runtime.KeepAlive(want)
	return nil
}

func appLegacyCleanupProfileACL(acl, current []byte) bool {
	// File/write/EA/delete-child/attributes and the rights to take or
	// change owner/DACL. Other principals may have read-only access.
	const mutate = 0x00000156 | 0x000d0000 | 0x02000000 | 0x50000000
	if len(acl) < 8 || len(current) < 8 {
		return false
	}
	n := int(binary.LittleEndian.Uint16(acl[4:6]))
	for off, i := 8, 0; i < n; i++ {
		if off > len(acl)-8 {
			return false
		}
		size := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if size < 16 || off+size > len(acl) || acl[off] > 1 {
			return false
		}
		if acl[off] == 0 && binary.LittleEndian.Uint32(acl[off+4:off+8])&mutate != 0 {
			sid := acl[off+8 : off+size]
			// The stock Creator Owner template has no effect on the object
			// carrying it. A child is still required to prove its own ACL.
			flags := acl[off+1]
			creatorTemplate := flags&0x08 != 0 && flags&0x03 != 0 && flags&^0x1f == 0 &&
				bytes.Equal(sid, []byte{1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0})
			if !bytes.Equal(sid, current) && !bootstrapTrustedSID(sid) && !creatorTemplate {
				return false
			}
		}
		off += size
	}
	return true
}
