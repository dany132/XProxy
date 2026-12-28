//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"unsafe"
)

const appPortableResetFlag = "--xproxy-portable-reset"
const appPortableResetPlanFlag = "--xproxy-portable-reset-plan"

var errPortableResetChanged = errors.New("Состав XProxy изменился после просмотра. Запустите BAT ещё раз: старый план не применяется")
var errPortableResetUnsafeTask = errors.New("Принадлежность или состояние задачи автозапуска не подтверждены. Дальнейшее удаление остановлено")
var errPortableResetAdmin = errors.New("Для удаления системных компонентов закройте XProxy и запустите BAT от имени администратора в той же учётной записи Windows. Автоматического повышения прав нет")

type appPortableResetSnapshot struct {
	base               string
	machine            appLegacyCleanupPlanState
	profile            appLegacyProfileInventory
	pair               *appPortableResetPair
	previousHelper     bool
	separateUnverified bool
	cachePresent       bool
}

type appPortableResetPair struct {
	base, target, sid string
	receipt           startupPortableReceiptRemoval
	manifest          appReleaseManifest
	exe               syscall.ByHandleFileInformation
	present           bool
}

// This local-only authority is limited to the exact protected .44 helper
// and its same-SID protected receipt, never the untrusted Origin in that receipt.
func appPortableResetReadPair(sid string) (*appPortableResetPair, error) {
	base, err := appUpdateBasePath()
	if err != nil {
		return nil, err
	}
	target := protectedStartupCopy(base)
	trust, err := configuredAppUpdate()
	if err != nil {
		return nil, err
	}
	r, m, b, i, err := startupPortableReceiptReadAt(base, target, sid, "", trust)
	if err != nil || r.Schema != 2 {
		return nil, err
	}
	p := &appPortableResetPair{base: base, target: target, sid: sid, manifest: m, receipt: startupPortableReceiptRemoval{path: filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf), identity: i, digest: sha256.Sum256(b)}}
	h, info, closeFile, err := appLegacyCleanupOpenStartupCopy(target, false)
	if os.IsNotExist(err) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	defer closeFile()
	if !appLegacyCleanupStartupFileMatches(h, info, m) {
		return nil, errStartupPortableConflict
	}
	p.present = true
	p.exe = info
	return p, nil
}

type appPortableResetPairOps struct {
	sid                         func() (string, error)
	read                        func(string) (*appPortableResetPair, error)
	absent                      func(string) bool
	removeHelper, removeReceipt func(appPortableResetPair, func() bool) error
}

func appPortableResetDeletePair(p appPortableResetPair) error {
	return appPortableResetDeletePairWith(p, appPortableResetPairOps{
		sid: startupUser, read: appPortableResetReadPair, absent: func(sid string) bool { return appLegacyCleanupStartupCopyTaskSafe(sid, "") },
		removeHelper: func(p appPortableResetPair, absent func() bool) error {
			return appLegacyCleanupDeleteStartupCopy(p.target, p.exe, p.manifest, appLegacyCleanupOpenStartupCopy, absent)
		},
		removeReceipt: appPortableResetDeleteReceipt,
	})
}

func appPortableResetDeletePairWith(p appPortableResetPair, o appPortableResetPairOps) error {
	sid, err := o.sid()
	if err != nil || p.sid != sid {
		return errStartupIdentityMismatch
	}
	fresh, err := o.read(sid)
	if err != nil || !reflect.DeepEqual(fresh, &p) {
		return errPortableResetChanged
	}
	absent := func() bool { return o.absent(sid) }
	if !absent() {
		return errPortableResetUnsafeTask
	}
	if p.present {
		if err := o.removeHelper(p, absent); err != nil {
			return err
		}
	}
	if !absent() {
		return errPortableResetUnsafeTask
	}
	return o.removeReceipt(p, absent)
}

func appPortableResetDeleteReceipt(p appPortableResetPair, absent func() bool) error {
	sid, err := startupUser()
	if err != nil || sid != p.sid {
		return errStartupIdentityMismatch
	}
	// Delete the receipt only after verified disappearance of its helper, and
	// using the same read/delete handle that authenticated this encrypted receipt.
	h, info, closeFile, err := appLegacyCleanupOpenStartupCopy(p.receipt.path, true)
	if err != nil {
		return err
	}
	defer func() {
		if closeFile != nil {
			closeFile()
		}
	}()
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	r, m, raw, err := readHeldStartupPortableReceipt(p.base, p.target, sid, "", trust, h)
	if err != nil || r.Schema != 2 || !reflect.DeepEqual(m, p.manifest) || info != p.receipt.identity || sha256.Sum256(raw) != p.receipt.digest {
		return errPortableResetChanged
	}
	if _, err := os.Lstat(p.target); !os.IsNotExist(err) || !absent() {
		return errPortableResetChanged
	}
	yes := byte(1)
	ok, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
	if ok == 0 {
		return winErr
	}
	closeFile()
	closeFile = nil
	if _, err := os.Lstat(p.receipt.path); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	return nil
}

func appPortableResetObserve(base string) (p appPortableResetSnapshot, err error) {
	p.base = base
	paths, err := appLegacyCleanupCorePaths()
	if err != nil {
		return p, err
	}
	if err = appLegacyCleanupAllJournalsIdle(paths); err != nil {
		return p, err
	}
	// No vendor hook, staging directory, remote probes, or filesystem writes.
	p.machine, err = appLegacyCleanupPrepareWithVendor(base, "", paths.sid, nil)
	if err != nil {
		return p, err
	}
	p.profile, err = appLegacyProfileScan(paths)
	if err != nil {
		return p, err
	}
	canonical, err := appUpdateBasePath()
	if err != nil {
		return p, err
	}
	current := protectedStartupCopy(canonical)
	if !p.machine.core.sharedMachine {
		p.observeCanonicalPair(current, func() bool { return appLegacyCleanupStartupCopyTaskSafe(paths.sid, p.machine.startupProof) }, func() (*appPortableResetPair, error) { return appPortableResetReadPair(paths.sid) }, func() bool {
			for _, f := range []string{current, filepath.Join(filepath.Dir(current), startupPortableReceiptLeaf)} {
				if _, e := os.Lstat(f); !os.IsNotExist(e) {
					return true
				}
			}
			return false
		})
	}
	// The historical .43 third folder is not either current owned target.
	// Never infer authority to delete it from a name or reuse a different root's receipt.
	for _, name := range []string{"XProxy.exe", startupPortableReceiptLeaf} {
		if _, e := os.Lstat(filepath.Join(paths.root, "Portable", "startup", name)); !os.IsNotExist(e) {
			p.previousHelper = true
			break
		}
	}
	if base, e := appUpdateBasePath(); e != nil {
		return p, e
	} else if _, e = os.Lstat(appUpdatePortableBase(base)); !os.IsNotExist(e) {
		p.cachePresent = true
	}
	return p, nil
}

func (p *appPortableResetSnapshot) observeCanonicalPair(current string, taskSafe func() bool, read func() (*appPortableResetPair, error), exists func() bool) {
	copied := p.machine.startupCopyProtected
	same := strings.EqualFold(current, copied.path)
	if same && !copied.keptKnown {
		return
	}
	if !same && !exists() {
		return
	}
	if taskSafe() {
		if x, e := read(); e == nil && x != nil && strings.EqualFold(x.target, current) {
			p.pair = x
			if same {
				var kept []string
				for _, line := range p.machine.retain {
					matched := false
					for _, r := range copied.Retain {
						if line == r {
							matched = true
							break
						}
					}
					if !matched {
						kept = append(kept, line)
					}
				}
				p.machine.retain = kept
				p.machine.startupCopyProtected = appLegacyCleanupStartupCopyPlan{}
			}
			p.machine.remove = append(p.machine.remove, "Штатный переносной помощник автозапуска и его защищённая квитанция текущей учётной записи.")
			return
		}
	}
	// A custom legacy Setup root is NOT authority for a different .44 helper.
	if !same {
		p.separateUnverified = true
		p.machine.retain = append(p.machine.retain, "Штатный помощник переносной версии в Program Files: принадлежность не подтверждена; файлы останутся.")
	}
}
func (p appPortableResetSnapshot) description(purge bool) string {
	var b strings.Builder
	appLegacyCleanupWriteList(&b, "Будут удалены только подтверждённые компоненты", p.machine.remove)
	appLegacyCleanupWriteList(&b, "Останутся без изменений", p.machine.retain)
	if purge {
		fmt.Fprintf(&b, "\nЛичные настройки и профили: известных файлов %d. Будут удалены только подтверждённые файлы этой учётной записи (в том числе сохранённые подключения, ключи и пароли).\n", p.profile.known)
	} else {
		b.WriteString("\nЛичные профили, ключи, пароли и настройки будут сохранены.\n")
	}
	if p.previousHelper {
		b.WriteString("Старая папка автозапуска 0.7.43 обнаружена, но независимого подтверждения её файлов нет. Она останется.\n")
	}
	if p.cachePresent {
		b.WriteString("Кэш скачанных версий XProxyPortableDownloads не очищается: он может содержать сохранённые пользователем файлы.\n")
	}
	b.WriteString("Общие драйверы и сторонние пакеты, другие аккаунты и произвольные EXE на диске не удаляются. После выхода удалите вручную скачанный переносной EXE и этот BAT, если они больше не нужны.")
	return b.String()
}

func appPortableResetStage(p appPortableResetSnapshot) (string, func() error, error) {
	noop := func() error { return nil }
	if p.machine.core.sharedMachine || p.machine.setup.mode != "installed" {
		return "", noop, nil
	}
	if err := appUpdateProtectedDir(p.base, false); err != nil {
		return "", noop, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", noop, err
	}
	stage := filepath.Join(p.base, "portable-reset-"+hex.EncodeToString(id[:]))
	if _, err := os.Lstat(stage); !os.IsNotExist(err) {
		return "", noop, errPortableResetChanged
	}
	if err := appUpdateProtectedDir(stage, true); err != nil {
		return "", noop, err
	}
	captured, err := appFullUninstallCoreCapture(stage, true)
	if err != nil {
		return "", noop, err
	}
	// Remove only this same empty directory; a failed legacy rollback must leave its files.
	return stage, func() error { return appFullUninstallCoreRemove(captured) }, nil
}

func appPortableResetExecute(p appPortableResetSnapshot, purge bool) (out string, err error) {
	paths := p.machine.core.paths
	guard := func() error {
		if err := appLegacyProfileGuard(paths); err != nil {
			return err
		}
		return appLegacyCleanupAllJournalsIdle(paths)
	}
	if err = guard(); err != nil {
		return "", err
	}
	if p.machine.startupRetained || p.machine.core.stopStartup && p.machine.startupProof == "" {
		return "", errPortableResetUnsafeTask
	}
	stage, clean, err := appPortableResetStage(p)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, clean()) }()
	_, err = appLegacyCleanupExecuteMachine(p.base, stage, paths.sid, p.machine)
	if err != nil {
		return "Проверка системных компонентов не завершена. Личные профили не удалены.", err
	}
	if p.pair != nil {
		if err = guard(); err != nil {
			return "", err
		}
		if err = appPortableResetDeletePair(*p.pair); err != nil {
			return "Проверка помощника автозапуска не завершена. Личные профили не удалены.", err
		}
	}
	out = "Подтверждённые системные компоненты обработаны. Личные профили сохранены."
	if purge {
		ops := appLegacyProfileOps{guard: guard, scan: func() (appLegacyProfileInventory, error) { return appLegacyProfileScan(paths) }, disarmStartup: func() error {
			if !appLegacyCleanupStartupCopyTaskSafe(paths.sid, "") {
				return errPortableResetUnsafeTask
			}
			return nil
		}, remove: appLegacyCleanupCoreOps().remove}
		before, e := ops.scan()
		if e != nil {
			return out, e
		}
		if !reflect.DeepEqual(before, p.profile) {
			return out, errPortableResetChanged
		}
		status, e := appLegacyProfileExecute(ops)
		out = string(status)
		if e != nil {
			return out, e
		}
	}
	if p.cachePresent {
		out += " Кэш скачанных версий XProxyPortableDownloads оставлен без изменений."
	}
	if p.separateUnverified {
		return out + " Неподтверждённая копия автозапуска осталась в штатной папке Program Files.", errLegacyCleanupComponentsRemaining
	}
	if p.previousHelper {
		return out + " Штатная копия 0.7.43 оставлена: её файлы не подтверждены.", errLegacyCleanupComponentsRemaining
	}
	if p.machine.core.sharedMachine {
		return out + " Общие компоненты оставлены: они могут использоваться другой учётной записью.", errLegacyCleanupComponentsRemaining
	}
	return out, nil
}

type appPortableResetOps struct {
	source         string
	observe        func() (appPortableResetSnapshot, error)
	elevated       func() bool
	chooseProfiles func() (purge, proceed bool)
	confirm        func(string) bool
	execute        func(appPortableResetSnapshot, bool) (string, error)
	show           func(string)
}

func appPortableResetRun(plan bool, o appPortableResetOps) (int, error) {
	p, err := o.observe()
	if err != nil {
		return 1, err
	}
	if plan {
		o.show("ТОЛЬКО ПРОСМОТР. Ничего не изменено. Ниже указан максимальный объём удаления; при выполнении можно сохранить профили.\n\n" + p.description(true))
		return 0, nil
	}
	if !o.elevated() {
		return 1, errPortableResetAdmin
	}
	purge, proceed := o.chooseProfiles()
	if !proceed {
		return 3, nil
	}
	if !o.confirm(p.description(purge)) {
		return 3, nil
	}
	fresh, err := o.observe()
	if err != nil {
		return 1, err
	}
	if !reflect.DeepEqual(p, fresh) {
		return 1, errPortableResetChanged
	}
	out, err := o.execute(p, purge)
	if err != nil {
		if out != "" {
			o.show(out)
		}
		return 1, err
	}
	o.show(out + "\n\nПереносной EXE и BAT не удалены. После выхода можно вручную удалить именно этот EXE и соседний XProxy-Reset.bat:\n" + o.source + "\n\nДля проверки оставшихся компонентов запустите просмотр ещё раз.")
	return 0, nil
}

func appPortableResetArgs(args []string) (recognized, plan, valid bool) {
	for _, a := range args {
		if strings.HasPrefix(strings.ToLower(a), appPortableResetFlag) {
			return true, a == appPortableResetPlanFlag, len(args) == 1 && (a == appPortableResetFlag || a == appPortableResetPlanFlag)
		}
	}
	return false, false, false
}

func appPortableResetDispatch(args []string) (bool, int) {
	matched, plan, valid := appPortableResetArgs(args)
	if !matched {
		return false, 0
	}
	show := func(s string) { message(s, 0x40) }
	if !valid {
		show("Допустим один параметр просмотра или удаления XProxy, без путей и дополнительных ключей.")
		return true, 2
	}
	canonical, err := appUpdateBasePath()
	if err != nil || !portableStartupOriginShape(canonical, strings.TrimPrefix(ownExe, `\\?\`)) {
		show("Откройте скачанный переносной EXE из отдельной локальной папки, а не из системной папки XProxy.")
		return true, 1
	}
	base, err := appSetupInstalledBasePath()
	if err != nil {
		show("Не удалось проверить прежнее место установки XProxy. Ничего не изменено.")
		return true, 1
	}
	// Idle locks do not change app state; unlike the legacy BAT, never stop a live app or service.
	unlock, err := appSetupIdleGuard(base)
	if err != nil {
		show("Отключите соединение, завершите восстановление в XProxy и выберите «Выход» в трее. Если уже идёт обновление, дождитесь окончания. Очистка не начата.")
		return true, 1
	}
	defer unlock()
	code, err := appPortableResetRun(plan, appPortableResetOps{
		source:   ownExe,
		observe:  func() (appPortableResetSnapshot, error) { return appPortableResetObserve(base) },
		elevated: admin, show: show,
		chooseProfiles: func() (bool, bool) {
			v := message("Удалить также личные профили XProxy, ключи, пароли и настройки этой учётной записи? Если хотите их сохранить, нажмите «Нет».\n\nДалее будет показан окончательный список. Сейчас ничего не удаляется.", 0x133)
			return v == 6, v == 6 || v == 7
		},
		confirm: func(details string) bool {
			return message("ПОДТВЕРЖДЕНИЕ УДАЛЕНИЯ\n\n"+details+"\n\nПродолжить?", 0x134) == 6
		},
		execute: appPortableResetExecute,
	})
	if err != nil {
		reason := appLegacyCleanupSafeFailure(err)
		for _, known := range []error{errPortableResetChanged, errPortableResetAdmin, errPortableResetUnsafeTask} {
			if errors.Is(err, known) {
				reason = known.Error()
				break
			}
		}
		show("Очистка не завершена.\n" + reason + "\nПосле устранения причины повторите просмотр. Файлы, которые уже были удалены до ошибки, автоматически не восстанавливаются.")
	}
	return true, code
}
