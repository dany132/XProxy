//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"unsafe"
)

const fullFilterReceiptDir = "filter-uninstall-control"
const fullFilterReceiptName = "filter-receipt.json"
const fullFilterDescriptionPrefix = "XProxy managed packet filter: "

// An old marker-less package is eligible only byte-for-byte. This table was
// derived from the exact published x64 ZIP pinned by dependency_payload.
var fullFilterLegacyPackage = filterComponentIdentity{
	Version: "2.10.1", Archive: "ef05a840c66b696d32ea43d225f094e99285ccf92201bd3819dc6f70e3db77b0",
	Files: map[string]string{
		"Newtonsoft.Json.dll":         "e1e27af7b07eeedf5ce71a9255f0422816a6fc5849a483c6714e1b472044fa9d",
		"NLog.config":                 "59bab15613e5f02c878c6bd2360f3169d324e888de0dc4645f7c5960012e0da0",
		"NLog.dll":                    "4b1d3cf9f1f3c4a6ead141243069162172e9ef48ba1a9bf4f7ccd618b8194b5c",
		"ProxiFyre.Configuration.dll": "bb366a44ee668787901f38e1a64d4e88190291ff0b478439590ba5f667c361d9",
		"ProxiFyre.exe":               "db1656ba753a6a5226cc9094d6a8d31f2167ade0e12013bdaa4bb077824a67b9",
		"ProxiFyre.exe.config":        "feb7b159597d51a915d659a56599aa74d8b2104056b9e77f7fd9e1992600eeb4",
		"socksify.dll":                "7e3cbd1399493ac77265db5c3b78704062596924b748095418a8cdc38bb5a469",
		"Topshelf.dll":                "bd70a5832124e36840452ff46e442efa0a09a4ceba842aea72c79b2d322d7fe8",
	},
}

type fullFilterReceipt struct {
	Token string            `json:"token"`
	Rules map[string]string `json:"rulesSHA256"`
}

func (r fullFilterReceipt) valid() bool {
	if !filterComponentToken.MatchString(r.Token) || len(r.Rules) > 2 {
		return false
	}
	for name, digest := range r.Rules {
		if !fullFilterFirewallName(name) || !filterComponentHash.MatchString(digest) {
			return false
		}
	}
	return true
}

func fullFilterReceiptPath(root string) string {
	return filepath.Join(root, fullFilterReceiptDir, fullFilterReceiptName)
}

func fullFilterReadReceipt(root string) (*fullFilterReceipt, error) {
	file := fullFilterReceiptPath(root)
	if _, err := os.Lstat(file); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := filterUpdatePrivateDir(filepath.Dir(file), false); err != nil {
		return nil, err
	}
	if err := appUpdateVerifyPortableFile(file); err != nil {
		return nil, err
	}
	b, err := appUpdateReadLocal(file, 8192)
	var receipt fullFilterReceipt
	if err != nil || json.Unmarshal(b, &receipt) != nil || !receipt.valid() {
		return nil, errors.New("повреждена защищённая запись установки сетевого фильтра")
	}
	return &receipt, nil
}

type fullFilterPackageProof struct {
	Identity filterComponentIdentity
	Marked   bool
	// Unknown files are not ours to erase. Preserve them in place, even
	// when their directory also contains verified XProxy package members.
	HasOtherFiles bool
}

type fullFilterUninstallProof struct {
	Root        string
	Service     *fullFilterServiceProof
	Receipt     *fullFilterReceipt
	Package     fullFilterPackageProof
	Rules       map[string]string
	KeepReceipt bool
}

type appFullUninstallFilterPlanState struct {
	Remove, Retain []string
	proof          *fullFilterUninstallProof
	keptKnown      bool
}

type fullFilterUninstallStore struct {
	observe    func() (appFullUninstallFilterPlanState, error)
	deleteSCM  func(fullFilterUninstallProof) error
	deleteRule func(string, string, string, string) error
	deleteData func(fullFilterUninstallProof) error
}

func appFullUninstallFilterPlan() (appFullUninstallFilterPlanState, error) {
	return fullFilterObserve()
}

func appFullUninstallFilterExecute(plan appFullUninstallFilterPlanState) error {
	return fullFilterExecute(plan, fullFilterUninstallStore{
		observe: fullFilterObserve, deleteSCM: fullFilterDeleteSCM,
		deleteRule: fullFilterDeleteFirewall, deleteData: fullFilterDeletePackage,
	})
}

func fullFilterExecute(plan appFullUninstallFilterPlanState, store fullFilterUninstallStore) error {
	if plan.proof == nil {
		// Never take ownership of a component which was excluded from the
		// user's confirmed plan, even if it becomes eligible just afterwards.
		return nil
	}
	if s := plan.proof.Service; s != nil && (s.State != 1 || s.Dependents) {
		return errors.New("ProxiFyre не подтверждена как остановленная и свободная от зависимых служб")
	}
	now, err := store.observe()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now.proof, plan.proof) || !reflect.DeepEqual(now.Remove, plan.Remove) ||
		!reflect.DeepEqual(now.Retain, plan.Retain) {
		return errors.New("служба, пакет или правила фильтра изменились; повторите проверку удаления")
	}
	p := *plan.proof
	if p.Service != nil {
		if err := store.deleteSCM(p); err != nil {
			return err
		}
	}
	for _, name := range fullFilterFirewallNames {
		digest := p.Rules[name]
		if digest == "" {
			continue
		}
		if err := store.deleteRule(name, digest, p.Receipt.Token, fullFilterExecutable(p.Root)); err != nil {
			return err
		}
	}
	return store.deleteData(p)
}

func fullFilterExecutable(root string) string {
	return filepath.Join(root, managedFilterDirName, "ProxiFyre.exe")
}

func fullFilterObserve() (appFullUninstallFilterPlanState, error) {
	r := appFullUninstallFilterPlanState{Retain: []string{
		"Драйвер Windows Packet Filter (NDISRD): общий компонент; другой клиент может пользоваться им без службы-зависимости.",
		"Microsoft Visual C++, .NET и системные библиотеки: общие компоненты Windows.",
	}}
	var known bool
	retain := func(reason string) (appFullUninstallFilterPlanState, error) {
		r.keptKnown = known
		r.Retain = append(r.Retain, "ProxiFyre и его правила/файлы: "+reason+".")
		return r, nil
	}
	if hasJournal() || anyFilterComponentUpdatePending() {
		return retain("сначала требуется восстановление сетевого сеанса или обновления")
	}
	base, err := appUpdateBasePath()
	if err != nil {
		return retain("не подтверждён системный путь установки")
	}
	root := filepath.Join(filepath.Dir(base), "XProxy")
	s, err := fullFilterInspectSCM()
	if err != nil {
		return retain("Windows не подтвердила состояние или зависимости службы")
	}
	if s != nil && !fullFilterServiceLayout(root, *s) {
		return retain("служба принадлежит отдельной или изменённой установке")
	}
	known = s != nil
	if _, err := os.Lstat(root); os.IsNotExist(err) && s == nil {
		return r, nil
	}
	trusted, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(root, trusted) || verifyBootstrapFilterRoot(root) != nil {
		return retain("права или путь к каталогу XProxy не подтверждены")
	}
	receipt, err := fullFilterReadReceipt(root)
	if err != nil {
		known = true // The expected receipt could not be read or verified.
		return retain("запись установки повреждена или доступ к ней не подтверждён")
	}
	known = known || receipt != nil
	if s == nil && receipt == nil {
		if _, e := os.Lstat(filepath.Join(root, managedFilterDirName)); !os.IsNotExist(e) {
			return retain("нет службы или защищённой записи, подтверждающей принадлежность файлов")
		}
		return r, nil
	}
	if s != nil {
		if !fullFilterNoVendorFootprint() {
			return retain("обнаружена отдельная установка ProxiFyre или Windows не подтвердила её отсутствие")
		}
		if s.Dependents {
			return retain("найдены службы, зависящие от ProxiFyre")
		}
		if s.State != 1 {
			return retain("служба не остановлена; отключитесь в XProxy и повторите проверку, автоостановка не выполняется")
		}
		if receipt == nil {
			if s.Description != "" {
				return retain("для старой службы не подтверждено штатное описание без метки сторонней установки")
			}
		} else if s.Description != fullFilterDescriptionPrefix+receipt.Token {
			return retain("регистрация службы не совпадает с защищённой записью XProxy")
		}
	}
	pkg, err := fullFilterPackage(root)
	if err != nil {
		return retain("защищённые файлы пакета не совпали с проверенным выпуском")
	}
	p := &fullFilterUninstallProof{Root: root, Service: s, Receipt: receipt, Package: pkg}
	if s != nil {
		r.Remove = append(r.Remove, "Встроенная служба ProxiFyre")
	}
	r.Remove = append(r.Remove, "Проверенные файлы встроенного ProxiFyre")
	if pkg.HasOtherFiles {
		r.Retain = append(r.Retain, "Другие файлы в папке встроенного ProxiFyre, в том числе настройки или журналы, если они есть.")
	}
	if receipt == nil {
		r.Retain = append(r.Retain, "Старые правила брандмауэра: нет защищённой записи их создания.")
	} else {
		rules, err := fullFilterReadFirewall()
		if err != nil {
			r.Retain = append(r.Retain, "Правила брандмауэра: Windows не подтвердила локальные записи.")
			p.KeepReceipt = len(receipt.Rules) != 0
		} else {
			p.Rules = map[string]string{}
			for _, name := range fullFilterFirewallNames {
				if rule, exists := rules[name]; exists {
					if digest := receipt.Rules[name]; digest != "" && rule.Digest == digest &&
						rule.Description == fullFilterDescriptionPrefix+receipt.Token && fullFilterRulePath(rule, fullFilterExecutable(root)) {
						p.Rules[name] = digest
						r.Remove = append(r.Remove, "Правило брандмауэра "+name)
					} else {
						r.Retain = append(r.Retain, "Правило брандмауэра "+name+": запись чужая или изменена.")
						p.KeepReceipt = p.KeepReceipt || receipt.Rules[name] != ""
					}
				}
			}
		}
	}
	if p.KeepReceipt {
		r.keptKnown = true
		r.Retain = append(r.Retain, "Защищённая запись установки: не все подтверждённые ранее правила можно удалить.")
	}
	r.proof = p
	return r, nil
}

func fullFilterNoVendorFootprint() bool {
	u, err := newExternalFilterUpdate()
	if err != nil {
		return false
	}
	if _, err := os.Lstat(u.dir); !os.IsNotExist(err) {
		return false
	}
	status, err := u.inventory()
	return err == nil && len(status.facts.Entries) == 0 && !status.facts.ProxiFyreGUI && !status.facts.EngineProcess && !status.facts.Installer &&
		u.msiProductState(externalFilterFrom.product) == -1 && u.msiProductState(externalFilterTo.product) == -1
}

func fullFilterSafeMember(path string, directory bool) error {
	h, err := fullFilterOpenMember(path, directory, false)
	if err != nil {
		return err
	}
	return syscall.CloseHandle(h)
}

// On the destructive path keep the handle open from verification to deletion.
// The exact normalized name prevents a directory alias or junction from making
// an equally named object outside the known filter path eligible.
func fullFilterOpenMember(path string, directory, remove bool) (h syscall.Handle, err error) {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return 0, errors.New("неподтверждённый локальный путь файлов сетевого фильтра")
	}
	const readControl = uint32(0x20000)
	const readAttributes = uint32(0x80)
	const deleteAccess = uint32(0x10000)
	access := readControl | readAttributes
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= syscall.FILE_FLAG_BACKUP_SEMANTICS
	}
	if remove {
		access |= deleteAccess
		if !directory {
			access |= syscall.GENERIC_READ
		}
		share = syscall.FILE_SHARE_READ // No simultaneous writer or renamer.
	}
	h, err = syscall.CreateFile(utf(path), access, share, nil, syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	opened := h
	defer func() {
		if err != nil {
			_ = syscall.CloseHandle(opened)
		}
	}()
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return 0, err
	}
	flags = info.FileAttributes
	if flags&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|0x40) != 0 ||
		(flags&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || !directory && info.NumberOfLinks != 1 {
		return 0, errors.New("объект сетевого фильтра не является отдельным локальным файлом или каталогом")
	}
	var resolved [32768]uint16
	n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&resolved[0])), uintptr(len(resolved)), 0)
	if n == 0 || n >= uintptr(len(resolved)) || !strings.EqualFold(syscall.UTF16ToString(resolved[:n]), `\\?\`+path) {
		return 0, errors.New("фактический путь объекта сетевого фильтра отличается от подтверждённого")
	}
	var sd uintptr
	r, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(h),
		1 /* SE_FILE_OBJECT */, 0x5 /* OWNER_AND_DACL_SECURITY_INFORMATION */, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 || sd == 0 {
		return 0, errors.New("не удалось подтвердить права файла сетевого фильтра")
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	if !bootstrapOwnerTrusted(owner) || !bootstrapACLIsPrivate(acl) {
		return 0, errors.New("файл сетевого фильтра доступен для записи вне системной установки")
	}
	return h, nil
}

func fullFilterRemoveMember(path string, directory bool, verify func(*os.File) error) error {
	h, err := fullFilterOpenMember(path, directory, true)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if verify != nil {
		if err := verify(f); err != nil {
			return err
		}
	}
	disposition := byte(1)                                                         // FILE_DISPOSITION_INFO.DeleteFile
	ok, _, err := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, /* FileDispositionInfo */
		uintptr(unsafe.Pointer(&disposition)), unsafe.Sizeof(disposition))
	if ok == 0 {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("Windows ещё не подтвердила удаление объекта сетевого фильтра")
	}
	return nil
}

func fullFilterVerifyRemovedBytes(f *os.File, name string, p fullFilterPackageProof) error {
	if name == filterComponentMarker {
		b, err := io.ReadAll(io.LimitReader(f, 4097))
		var marker filterComponentIdentity
		if err != nil || len(b) > 4096 || json.Unmarshal(b, &marker) != nil || !marker.matches(p.Identity) {
			return errors.New("запись версии ProxiFyre изменилась перед удалением")
		}
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFilterMemberBytes+1))
	if err != nil || len(b) > maxFilterMemberBytes || filterFingerprintBytes(b) != p.Identity.Files[name] {
		return errors.New("проверенный файл ProxiFyre изменился перед удалением")
	}
	return nil
}

func fullFilterPackage(root string) (fullFilterPackageProof, error) {
	var p fullFilterPackageProof
	tx := newFilterComponentUpdate(root)
	dir := tx.live()
	if err := fullFilterSafeMember(dir, true); err != nil {
		return p, err
	}
	p.Identity = fullFilterLegacyPackage
	if m, err := tx.marker(dir); err == nil {
		p.Identity, p.Marked = m, true
		if err := fullFilterSafeMember(filepath.Join(dir, filterComponentMarker), false); err != nil {
			return p, err
		}
	} else if !os.IsNotExist(err) {
		return p, err
	}
	for _, name := range filterManagedFiles {
		if err := fullFilterSafeMember(filepath.Join(dir, name), false); err != nil {
			return p, err
		}
	}
	if !tx.matchesFiles(dir, p.Identity, p.Marked) {
		return p, errors.New("байты встроенного ProxiFyre не совпали с защищённой записью")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return p, err
	}
	expected := len(filterManagedFiles)
	if p.Marked {
		expected++
	}
	p.HasOtherFiles = len(entries) != expected
	return p, nil
}

func fullFilterDeletePackage(p fullFilterUninstallProof) error {
	root, err := managedFilterRoot()
	if err != nil || !strings.EqualFold(root, p.Root) || verifyBootstrapFilterRoot(root) != nil ||
		hasJournal() || anyFilterComponentUpdatePending() {
		return errors.New("состояние XProxy изменилось перед удалением файлов фильтра")
	}
	if s, err := fullFilterInspectSCM(); err != nil || s != nil {
		return errors.New("служба ProxiFyre ещё зарегистрирована; её файлы сохранены")
	}
	pkg, err := fullFilterPackage(root)
	if err != nil || !reflect.DeepEqual(pkg, p.Package) {
		return errors.New("пакет ProxiFyre изменился; файлы оставлены на месте")
	}
	dir := filepath.Join(root, managedFilterDirName)
	names := append([]string(nil), filterManagedFiles[:]...)
	if pkg.Marked {
		names = append(names, filterComponentMarker)
	}
	for _, name := range names {
		file := filepath.Join(dir, name)
		if err := fullFilterRemoveMember(file, false, func(f *os.File) error {
			return fullFilterVerifyRemovedBytes(f, name, pkg)
		}); err != nil {
			return fmt.Errorf("не удалось удалить подтверждённый файл ProxiFyre %s: %w", name, err)
		}
	}
	if !pkg.HasOtherFiles {
		if err := fullFilterRemoveMember(dir, true, nil); err != nil {
			return err // No recursion; Windows rejects removal if an unexpected file appeared.
		}
	}
	if p.Receipt != nil && !p.KeepReceipt {
		actual, err := fullFilterReadReceipt(root)
		if err != nil || !reflect.DeepEqual(actual, p.Receipt) {
			return errors.New("защищённая запись изменилась и оставлена на месте")
		}
		if len(actual.Rules) != 0 {
			rules, err := fullFilterReadFirewall()
			if !fullFilterReceiptRulesMissing(actual, rules, err) {
				return errors.New("не все отмеченные в записи правила подтверждены как удалённые; запись установки сохранена")
			}
		}
		file := fullFilterReceiptPath(root)
		if err := fullFilterRemoveMember(file, false, func(f *os.File) error {
			b, err := io.ReadAll(io.LimitReader(f, 8193))
			var check fullFilterReceipt
			if err != nil || len(b) > 8192 || json.Unmarshal(b, &check) != nil ||
				!check.valid() || !reflect.DeepEqual(&check, p.Receipt) {
				return errors.New("защищённая запись изменилась и оставлена на месте")
			}
			return nil
		}); err != nil {
			return err
		}
		_ = fullFilterRemoveMember(filepath.Dir(file), true, nil)
	}
	return nil
}

func fullFilterReceiptRulesMissing(receipt *fullFilterReceipt, rules map[string]fullFilterFirewallProof, providerErr error) bool {
	if receipt == nil || !receipt.valid() {
		return false
	}
	if len(receipt.Rules) == 0 {
		return true // There are no rules to prove absent.
	}
	if providerErr != nil || rules == nil {
		return false
	}
	for name := range receipt.Rules {
		if _, exists := rules[name]; exists {
			return false // Includes changed or malformed formerly recorded rules.
		}
	}
	return true
}
