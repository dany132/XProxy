//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type appFullUninstallCorePaths struct {
	root, local, sid string
	purgeProfiles    bool
}

type appFullUninstallCoreItem struct {
	path     string
	dir      bool
	info     syscall.ByHandleFileInformation
	ownerSID string // scoped current-user artifacts; blank for system-owned files
}

type appFullUninstallCoreStartup struct {
	on, other, unknown bool
}

type appFullUninstallCoreInventory struct {
	startup                      appFullUninstallCoreStartup
	launcher, runtime, keptKnown bool
	core, local                  []appFullUninstallCoreItem
	retain                       []string
}

type appFullUninstallCoreOps struct {
	scan    func(appFullUninstallCorePaths) (appFullUninstallCoreInventory, error)
	disable func(string) error
	remove  func(appFullUninstallCoreItem) error
}

type appFullUninstallCorePlanState struct {
	Remove, Retain           []string
	paths                    appFullUninstallCorePaths
	stopStartup              bool
	sharedMachine, keptKnown bool
	items                    []appFullUninstallCoreItem
}

func appFullUninstallCorePlanWith(paths appFullUninstallCorePaths, ops appFullUninstallCoreOps) (appFullUninstallCorePlanState, error) {
	p := appFullUninstallCorePlanState{paths: paths}
	i, err := ops.scan(paths)
	if err != nil {
		return p, err
	}
	p.Retain = append(p.Retain, i.retain...)
	p.keptKnown = i.keptKnown || i.runtime
	if i.startup.unknown {
		p.Retain = append(p.Retain, "Неподтверждённая задача автозапуска")
	} else if i.startup.on {
		p.stopStartup = true
		p.Remove = append(p.Remove, "Автозапуск текущей учётной записи (отключение)")
	}
	p.sharedMachine = i.startup.unknown || i.startup.other
	if p.sharedMachine {
		p.Retain = append(p.Retain, "Общие компоненты XProxy оставлены: они могут использоваться другой учётной записью")
	} else {
		if i.launcher {
			p.Retain = append(p.Retain, "Копия XProxy для автозапуска: подлинность файла не подтверждена")
		}
		if len(i.core) != 0 {
			p.Remove = append(p.Remove, "Штатное ядро Xray и базы GeoIP/GeoSite")
			p.items = append(p.items, i.core...)
		}
		if i.runtime {
			p.Retain = append(p.Retain, "Временные файлы соединения: их принадлежность XProxy не подтверждена")
		}
	}
	if !paths.purgeProfiles {
		p.Retain = append(p.Retain, "Профили, пароли и настройки текущей учётной записи")
	} else if len(i.local) != 0 {
		p.Remove = append(p.Remove, "Профили, пароли, правила и локальные настройки текущей учётной записи")
		p.items = append(p.items, i.local...)
	}
	return p, nil
}

func appFullUninstallCoreExecuteWith(p appFullUninstallCorePlanState, ops appFullUninstallCoreOps) error {
	fresh, err := appFullUninstallCorePlanWith(p.paths, ops)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(fresh, p) {
		return errors.New("Состав удаления XProxy изменился. Откройте удаление ещё раз и проверьте список")
	}
	if p.stopStartup {
		if err := ops.disable(p.paths.sid); err != nil {
			return err
		}
		// In-place disabling does not lock the scheduler. Verify that the
		// confirmed state is now OFF and that no other task, journal or
		// changed package appeared before any file effect.
		after, err := appFullUninstallCorePlanWith(p.paths, ops)
		if err != nil {
			return err
		}
		if after.stopStartup || after.sharedMachine != p.sharedMachine ||
			!reflect.DeepEqual(after.Retain, p.Retain) || !reflect.DeepEqual(after.items, p.items) {
			return errors.New("После отключения автозапуска изменилось состояние удаления XProxy. Файлы сохранены; откройте удаление ещё раз")
		}
	}
	for _, item := range p.items {
		if err := ops.remove(item); err != nil {
			return fmt.Errorf("Не удалось удалить один из подтверждённых файлов XProxy. Неизвестные файлы оставлены: %w", err)
		}
	}
	return nil
}

// Call only while holding appSetupIdleGuard for the exact installation base.
func appFullUninstallCorePlan(purgeProfiles bool) (appFullUninstallCorePlanState, error) {
	paths, err := appFullUninstallCorePathsNow(purgeProfiles)
	if err != nil {
		return appFullUninstallCorePlanState{}, err
	}
	return appFullUninstallCorePlanWith(paths, appFullUninstallCoreWindowsOps())
}

// Call only while holding appSetupIdleGuard. Do not retry a stale plan.
func appFullUninstallCoreExecute(p appFullUninstallCorePlanState) error {
	paths, err := appFullUninstallCorePathsNow(p.paths.purgeProfiles)
	if err != nil {
		return err
	}
	if paths != p.paths {
		return errors.New("Не подтверждена прежняя учётная запись или папка XProxy. Удаление остановлено")
	}
	return appFullUninstallCoreExecuteWith(p, appFullUninstallCoreWindowsOps())
}

func appFullUninstallCorePathsNow(purgeProfiles bool) (appFullUninstallCorePaths, error) {
	var out appFullUninstallCorePaths
	base, err := appUpdateBasePath()
	if err != nil {
		return out, err
	}
	sid, err := startupUser()
	if err != nil {
		return out, err
	}
	// FOLDERID_LocalAppData of the verified token/desktop SID, not an
	// inherited environment override pointing into a different profile.
	id := syscall.GUID{Data1: 0xf1b32785, Data2: 0x6fba, Data3: 0x4fcf, Data4: [8]byte{0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91}}
	var p *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&id)), 0, 0, uintptr(unsafe.Pointer(&p)))
	if rc != 0 || p == nil {
		return out, errors.New("Не удалось подтвердить локальную папку текущей учётной записи")
	}
	defer syscall.NewLazyDLL("ole32.dll").NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	n := 0
	for n < 32768 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	if n == 0 || n >= 32768 {
		return out, errors.New("Не удалось прочитать локальную папку текущей учётной записи")
	}
	known := syscall.UTF16ToString(unsafe.Slice(p, n))
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return out, err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return out, err
	}
	actualSID, err := u.User.Sid.String()
	if err != nil || actualSID != sid {
		return out, errStartupIdentityMismatch
	}
	profile, err := appFullUninstallCoreTokenProfile(token)
	if err != nil {
		return out, err
	}
	local, err := appFullUninstallCoreStrictLocal(profile, known, os.Getenv("LOCALAPPDATA"))
	if err != nil {
		return out, err
	}
	if purgeProfiles {
		for _, path := range []string{profile, known} {
			if err := appFullUninstallCoreCheckOwner(path, true, sid); err != nil {
				return out, err
			}
		}
	}
	root := filepath.Join(filepath.Dir(base), "XProxy")
	if !appFullUninstallCorePathValid(root) || !strings.EqualFold(root, protectedDir()) {
		return out, errors.New("Не подтверждены штатные системная и локальная папки XProxy")
	}
	return appFullUninstallCorePaths{root: root, local: local, sid: sid, purgeProfiles: purgeProfiles}, nil
}

func appFullUninstallCoreTokenProfile(token syscall.Token) (string, error) {
	out := make([]uint16, 32768)
	n := uint32(len(out))
	system, err := externalFilterSystemDir()
	if err != nil {
		return "", err
	}
	ok, _, err := syscall.NewLazyDLL(filepath.Join(system, "userenv.dll")).NewProc("GetUserProfileDirectoryW").Call(
		uintptr(token), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 || n == 0 || n > uint32(len(out)) {
		return "", fmt.Errorf("Не удалось подтвердить штатную папку профиля Windows: %w", err)
	}
	return syscall.UTF16ToString(out[:n]), nil
}

func appFullUninstallCoreStrictLocal(profile, known, env string) (string, error) {
	if !appFullUninstallCorePathValid(profile) || !appFullUninstallCorePathValid(known) ||
		!appFullUninstallCorePathValid(env) || !strings.EqualFold(known, env) ||
		!strings.EqualFold(known, filepath.Join(profile, "AppData", "Local")) {
		return "", errors.New("Локальная папка профиля Windows перенаправлена или не подтверждена; данные сохранены")
	}
	return filepath.Join(known, "XProxy"), nil
}

func appFullUninstallCoreOwner(h syscall.Handle, sid string) error {
	want, err := syscall.StringToSid(sid)
	if err != nil {
		return errStartupIdentityUnknown
	}
	var sd, owner uintptr
	code, _, _ := appUpdateSecurity.NewProc("GetSecurityInfo").Call(uintptr(h), 1, 1,
		uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if sd != 0 {
		defer kernel.NewProc("LocalFree").Call(sd)
	}
	if code != 0 || sd == 0 || owner == 0 {
		return errors.New("Владелец объекта локального профиля Windows не подтверждён")
	}
	equal, _, _ := appUpdateSecurity.NewProc("EqualSid").Call(owner, uintptr(unsafe.Pointer(want)))
	runtime.KeepAlive(want)
	if equal == 0 {
		return errors.New("У объекта локального профиля Windows другой владелец; данные сохранены")
	}
	return nil
}

func appFullUninstallCoreCheckOwner(path string, dir bool, sid string) error {
	h, _, closeFile, err := appFullUninstallCoreOpenAccess(path, dir, false, true, false)
	if err != nil {
		return err
	}
	defer closeFile()
	return appFullUninstallCoreOwner(h, sid)
}

func appFullUninstallCoreWindowsOps() appFullUninstallCoreOps {
	return appFullUninstallCoreOps{
		scan: func(p appFullUninstallCorePaths) (appFullUninstallCoreInventory, error) {
			return appFullUninstallCoreScan(p, appFullUninstallCoreReadStartup, verifyBootstrapFilterRoot,
				appFullUninstallCoreCheckOwner, appFullUninstallCoreVerifyPackage)
		},
		disable: func(sid string) error {
			actual, err := startupUser()
			if err != nil {
				return err
			}
			if actual != sid {
				return errStartupIdentityMismatch
			}
			b, err := appFullUninstallCoreStartupPS(sid, startupPSDisable+"\n'off'\n")
			if err != nil {
				return startupPowerShellError(err)
			}
			if strings.TrimSpace(string(b)) != "off" {
				return errors.New("Планировщик не подтвердил отключение автозапуска")
			}
			return nil
		},
		remove: appFullUninstallCoreRemove,
	}
}

func appFullUninstallCoreReadStartup(sid string) appFullUninstallCoreStartup {
	if len(sid) > 184 || !startupSIDPattern.MatchString(sid) {
		return appFullUninstallCoreStartup{unknown: true}
	}
	// All XProxy-managed logon tasks are at the root and use this SID-based
	// name. Do not inspect other accounts' task XML or touch their tasks.
	b, err := appFullUninstallCoreStartupPS(sid, `
$stage = 'query'
$other = $false
foreach ($candidate in $root.GetTasks(1)) {
    if (($candidate.Name -like 'XProxy Logon S-1-*') -and ($candidate.Name -ine $taskName)) {
        $other = $true
    }
}
if ($task -and $task.Enabled) { 'on' } else { 'off' }
if ($other) { 'other' } else { 'single' }
`)
	fields := strings.Fields(string(b))
	if err != nil || len(fields) != 2 || (fields[0] != "on" && fields[0] != "off") ||
		(fields[1] != "other" && fields[1] != "single") {
		return appFullUninstallCoreStartup{unknown: true}
	}
	return appFullUninstallCoreStartup{on: fields[0] == "on", other: fields[1] == "other"}
}

func appFullUninstallCoreStartupPS(sid, operation string) ([]byte, error) {
	if len(sid) > 184 || !startupSIDPattern.MatchString(sid) {
		return nil, errStartupIdentityUnknown
	}
	system, err := externalFilterSystemDir()
	if err != nil {
		return nil, err
	}
	engine := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	if err := appUpdatePathCheck(engine, false); err != nil {
		return nil, err
	}
	script := startupPowerShellEnvelope("$expectedSid = '" + sid + "'\n" + startupPSPrelude + operation)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := hidden(ctx, engine, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Dir = system
	cmd.Env = append(os.Environ(), "PSModulePath="+filepath.Join(filepath.Dir(engine), "Modules"))
	return cmd.Output()
}

var (
	appFullUninstallCoreCorePrefix = regexp.MustCompile("^core-update-v(.+)-([a-f0-9]{64})$")
)

func appFullUninstallCorePackageLeaf(name string) bool {
	if name == "core-v"+embeddedXrayVersion {
		return true
	}
	m := appFullUninstallCoreCorePrefix.FindStringSubmatch(name)
	return len(m) == 3 && (installedCoreUpdate{Version: m[1], Digest: m[2]}).valid()
}

func appFullUninstallCoreSelectionShape(body []byte) (installedCoreUpdate, bool) {
	var c installedCoreUpdate
	err := json.Unmarshal(body, &c)
	return c, err == nil && c.valid()
}

func appFullUninstallCoreKnownPackageFile(name string) bool {
	switch name {
	case "xray.exe", "geoip.dat", "geosite.dat", "LICENSE", "README.md":
		return true
	}
	return false
}

func appFullUninstallCoreLocalFile(name string) bool {
	switch name {
	case "profiles.dpapi", "preferences.json", "diagnostics.json", "dashboard-panels.json", "window-layout.json", "site-editor-layout.json",
		"profiles.previous.dpapi", "preferences.previous.dpapi", "settings.pre-update.dpapi", "settings.version.dpapi",
		"profiles.rejected.dpapi", "preferences.rejected.dpapi":
		return true
	}
	return false
}

func appFullUninstallCoreBlockJournal(paths ...string) error {
	for _, path := range paths {
		_, _, closeParent, err := appFullUninstallCoreOpen(filepath.Dir(path), true, false)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			_, err = os.Lstat(path)
			closeParent()
		}
		if !os.IsNotExist(err) {
			return errors.New("Обнаружен или не проверен журнал восстановления XProxy. Сначала откройте XProxy в исходной учётной записи, дождитесь восстановления и выйдите из программы")
		}
	}
	return nil
}

func appFullUninstallCoreScan(p appFullUninstallCorePaths, readStartup func(string) appFullUninstallCoreStartup, rootACL func(string) error, localOwner func(string, bool, string) error,
	verifyPackage func([]appFullUninstallCoreItem) bool) (i appFullUninstallCoreInventory, err error) {
	if !appFullUninstallCorePathValid(p.local) || !appFullUninstallCorePathValid(p.root) {
		return i, errors.New("Не подтверждены пути удаления XProxy")
	}
	if err := appFullUninstallCoreBlockJournal(filepath.Join(p.local, "browser-proxy-recovery.dpapi"),
		filepath.Join(p.root, "session.json"), filterUpdateJournalPath(p.root), externalFilterJournal(p.root)); err != nil {
		return i, err
	}
	i.startup = readStartup(p.sid)
	retain := func(label string) {
		for _, x := range i.retain {
			if x == label {
				return
			}
		}
		i.retain = append(i.retain, label)
	}
	if !i.startup.unknown && !i.startup.other {
		_, roots, e := appFullUninstallCoreEntries(p.root)
		if e != nil && !os.IsNotExist(e) {
			i.keptKnown = true
			retain("Неподтверждённая системная папка XProxy")
		} else if e == nil && rootACL(p.root) != nil {
			i.keptKnown = true
			retain("Штатные файлы в системной папке с неподтверждёнными правами")
		} else if e == nil {
			proven := map[string]bool{}
			var selector string
			for _, entry := range roots {
				name := entry.Name()
				path := filepath.Join(p.root, name)
				switch {
				case name == "startup":
					// Task XML proves the action and current SID, not the
					// ownership of the file reached by the legacy action.
					i.launcher = true
				case name == componentCoreSelection:
					selector = path
				case appFullUninstallCorePackageLeaf(name):
					x, clean := appFullUninstallCoreLeaves(path, appFullUninstallCoreKnownPackageFile, true)
					if clean && verifyPackage(x) {
						proven[name] = true
						i.core = append(i.core, x...)
					} else {
						i.keptKnown = true
						retain("Неподтверждённая версия Xray или изменённые базы GeoIP/GeoSite")
					}
				case name == "runtime":
					// Never parse a connection config for provenance. A
					// crash-era directory name is not an ownership receipt,
					// and the retained files can contain credentials.
					_, files, readErr := appFullUninstallCoreEntries(path)
					i.runtime = len(files) != 0 || readErr != nil && !os.IsNotExist(readErr)
				case strings.HasPrefix(name, "core-") || strings.HasPrefix(name, "update-stage-"):
					retain("Неподтверждённые или незаконченные пакеты Xray")
				}
			}
			if selector != "" {
				snap, err := readComponentCoreSelection(p.root)
				version, ok := appFullUninstallCoreSelectionShape(snap.body)
				if err == nil && snap.present && ok && proven[filepath.Base(version.componentDir(p.root))] && appFullUninstallCorePrivate(selector, false) {
					if x, e := appFullUninstallCoreCapture(selector, false); e == nil {
						i.core = append([]appFullUninstallCoreItem{x}, i.core...)
						selector = ""
					}
				}
				if selector != "" {
					i.keptKnown = true
					retain("Выбор сохранённой или неподтверждённой версии Xray")
				}
			}
		}
	}
	if !p.purgeProfiles {
		return i, nil
	}
	if e := localOwner(p.local, true, p.sid); e != nil {
		if !os.IsNotExist(e) {
			retain("Локальная папка XProxy: владелец не подтверждён")
		}
		return i, nil
	}
	d, entries, e := appFullUninstallCoreEntries(p.local)
	if os.IsNotExist(e) {
		return i, nil
	}
	if e != nil {
		retain("Неподтверждённая локальная папка текущей учётной записи")
		return i, nil
	}
	all := true
	for _, entry := range entries {
		if !appFullUninstallCoreLocalFile(entry.Name()) {
			all = false
			continue
		}
		path := filepath.Join(p.local, entry.Name())
		if e := localOwner(path, false, p.sid); e != nil {
			all = false
			i.keptKnown = true
			continue
		}
		if x, e := appFullUninstallCoreCapture(path, false); e == nil {
			x.ownerSID = p.sid
			i.local = append(i.local, x)
		} else {
			all = false
			i.keptKnown = true
		}
	}
	if all {
		d.ownerSID = p.sid
		i.local = append(i.local, d)
	} else {
		retain("Файлы в профиле Windows, не подтверждённые как данные XProxy")
	}
	return i, nil
}

func appFullUninstallCoreLeaves(path string, allowed func(string) bool, packageFiles bool) ([]appFullUninstallCoreItem, bool) {
	d, entries, err := appFullUninstallCoreEntries(path)
	if err != nil {
		return nil, false
	}
	found := map[string]bool{}
	out := make([]appFullUninstallCoreItem, 0, len(entries)+1)
	for _, e := range entries {
		if !allowed(e.Name()) {
			return nil, false
		}
		item, err := appFullUninstallCoreCapture(filepath.Join(path, e.Name()), false)
		if err != nil {
			return nil, false
		}
		found[e.Name()] = true
		out = append(out, item)
	}
	if packageFiles {
		for _, required := range coreComponentFiles {
			if !found[required] {
				return nil, false
			}
		}
	}
	return append(out, d), true
}

func appFullUninstallCorePathValid(p string) bool {
	return filepath.IsAbs(p) && len(filepath.VolumeName(p)) == 2 && filepath.Clean(p) == p &&
		!strings.ContainsAny(p[2:], ":\x00")
}

// Hold every ancestor against rename/deletion and validate the Win32
// normalized path. The eventual deletion uses the same examined leaf handle.
func appFullUninstallCoreOpen(path string, dir, deleteAccess bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	return appFullUninstallCoreOpenAccess(path, dir, deleteAccess, false, false)
}

func appFullUninstallCoreOpenAccess(path string, dir, deleteAccess, readOwner, readBytes bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	var info syscall.ByHandleFileInformation
	if !appFullUninstallCorePathValid(path) {
		return 0, info, nil, errors.New("Неподтверждённый путь файла XProxy")
	}
	var handles []syscall.Handle
	closeAll := func() {
		for j := len(handles) - 1; j >= 0; j-- {
			_ = syscall.CloseHandle(handles[j])
		}
	}
	var chain []string
	for p := path; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for j := len(chain) - 1; j >= 0; j-- {
		p := chain[j]
		wantDir := j != 0 || dir
		var rights uint32 = 0x80 // FILE_READ_ATTRIBUTES
		if j == 0 && readOwner {
			rights |= 0x20000 // READ_CONTROL
		}
		share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE)
		if j == 0 && readBytes {
			rights |= 1 // FILE_READ_DATA
			share = syscall.FILE_SHARE_READ
		}
		if j == 0 && deleteAccess {
			rights |= 0x10000 // DELETE
			if !dir {
				share = syscall.FILE_SHARE_READ
			}
		}
		h, err := syscall.CreateFile(utf(p), rights, share, nil, syscall.OPEN_EXISTING, 0x02000000|0x00200000, 0)
		if err != nil {
			closeAll()
			return 0, info, nil, err
		}
		handles = append(handles, h)
		if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
			closeAll()
			return 0, info, nil, err
		}
		b := make([]uint16, 32768)
		n, _, _ := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
		if n == 0 || n >= uintptr(len(b)) || !strings.EqualFold(strings.TrimPrefix(syscall.UTF16ToString(b[:n]), `\\?\`), p) ||
			info.FileAttributes&(0x400|0x40) != 0 || (info.FileAttributes&0x10 != 0) != wantDir ||
			(!wantDir && info.NumberOfLinks != 1) {
			closeAll()
			return 0, info, nil, errors.New("Путь, тип или число ссылок на файл XProxy не подтверждены")
		}
	}
	return handles[len(handles)-1], info, closeAll, nil
}

// Hashes/lengths are extracted from the project-pinned official Windows
// archive only after confirming its exact distribution SHA-256. Historical
// packages have no immutable per-file receipt; leave them rather than
// trusting a familiar name or unsigned selection marker.
const appFullUninstallCoreArchiveSHA = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"

type appFullUninstallCorePin struct {
	size uint64
	sha  string
}

var appFullUninstallCorePins = map[string]appFullUninstallCorePin{
	"xray.exe":    {34864640, "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"},
	"geoip.dat":   {2950563, "283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4"},
	"geosite.dat": {7760982, "daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7"},
	"LICENSE":     {16725, "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5"},
	"README.md":   {12750, "067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3"},
}

func appFullUninstallCorePinnedDir(name string) bool {
	const pinnedVersion = "26.11.9"
	return dependencies.core.sha256 == appFullUninstallCoreArchiveSHA &&
		(name == "core-v"+pinnedVersion || name == "core-update-v"+pinnedVersion+"-"+appFullUninstallCoreArchiveSHA)
}

func appFullUninstallCorePrivateHandle(h syscall.Handle) bool {
	sd, err := bootstrapRootSecurity(h)
	if err != nil {
		return false
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, _ := appUpdateACLParts(sd)
	return bootstrapOwnerTrusted(owner) && bootstrapACLIsPrivate(acl)
}

func appFullUninstallCorePrivate(path string, dir bool) bool {
	h, _, closeFile, err := appFullUninstallCoreOpenAccess(path, dir, false, true, false)
	if err != nil {
		return false
	}
	defer closeFile()
	return appFullUninstallCorePrivateHandle(h)
}

func appFullUninstallCoreVerifyPackage(items []appFullUninstallCoreItem) bool {
	if len(items) < 4 || !items[len(items)-1].dir || !appFullUninstallCorePinnedDir(filepath.Base(items[len(items)-1].path)) {
		return false
	}
	for _, x := range items {
		if x.dir {
			if !appFullUninstallCorePrivate(x.path, true) {
				return false
			}
			continue
		}
		pin, ok := appFullUninstallCorePins[filepath.Base(x.path)]
		if !ok || !appFullUninstallCoreVerifyPackageFile(x, pin) {
			return false
		}
	}
	return true
}

func appFullUninstallCoreVerifyPackageFile(x appFullUninstallCoreItem, pin appFullUninstallCorePin) bool {
	h, info, closeFile, err := appFullUninstallCoreOpenAccess(x.path, false, false, true, true)
	if err != nil {
		return false
	}
	defer closeFile()
	if appFullUninstallCoreIdentity(info, false) != x.info ||
		(uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)) != pin.size ||
		!appFullUninstallCorePrivateHandle(h) {
		return false
	}
	return appFullUninstallCoreMatchBytes(h, pin)
}

func appFullUninstallCoreMatchBytes(h syscall.Handle, pin appFullUninstallCorePin) bool {
	hash := sha256.New()
	buf := make([]byte, 128<<10)
	for total := uint64(0); total < pin.size; {
		var n uint32
		if err := syscall.ReadFile(h, buf, &n, nil); err != nil || n == 0 || uint64(n) > pin.size-total {
			return false
		}
		total += uint64(n)
		_, _ = hash.Write(buf[:n])
	}
	return hex.EncodeToString(hash.Sum(nil)) == pin.sha
}

func appFullUninstallCoreEntries(path string) (appFullUninstallCoreItem, []os.DirEntry, error) {
	_, info, closeAll, err := appFullUninstallCoreOpen(path, true, false)
	if err != nil {
		return appFullUninstallCoreItem{}, nil, err
	}
	defer closeAll()
	d, err := os.ReadDir(path)
	return appFullUninstallCoreItem{path: path, dir: true, info: appFullUninstallCoreIdentity(info, true)}, d, err
}

func appFullUninstallCoreCapture(path string, dir bool) (appFullUninstallCoreItem, error) {
	_, info, closeAll, err := appFullUninstallCoreOpen(path, dir, false)
	if err != nil {
		return appFullUninstallCoreItem{}, err
	}
	closeAll()
	return appFullUninstallCoreItem{path: path, dir: dir, info: appFullUninstallCoreIdentity(info, dir)}, nil
}

func appFullUninstallCoreIdentity(info syscall.ByHandleFileInformation, dir bool) syscall.ByHandleFileInformation {
	info.LastAccessTime = syscall.Filetime{}
	if dir {
		// Deleting listed children changes the directory's last-write time
		// and attributes; its volume/file ID still bind the intended object.
		return syscall.ByHandleFileInformation{VolumeSerialNumber: info.VolumeSerialNumber,
			FileIndexHigh: info.FileIndexHigh, FileIndexLow: info.FileIndexLow}
	}
	return info
}

func appFullUninstallCoreRemove(x appFullUninstallCoreItem) error {
	h, info, closeAll, err := appFullUninstallCoreOpenAccess(x.path, x.dir, true, x.ownerSID != "", false)
	if err != nil {
		return err
	}
	if appFullUninstallCoreIdentity(info, x.dir) != x.info {
		closeAll()
		return errors.New("Файл XProxy заменён во время удаления")
	}
	if x.ownerSID != "" {
		if err := appFullUninstallCoreOwner(h, x.ownerSID); err != nil {
			closeAll()
			return err
		}
	}
	yes := byte(1) // FILE_DISPOSITION_INFO.DeleteFile, Win32 BOOLEAN.
	r, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
	closeAll()
	if r == 0 {
		return winErr
	}
	if _, err := os.Lstat(x.path); !os.IsNotExist(err) {
		return errors.New("Windows ещё не подтвердила удаление файла XProxy")
	}
	return nil
}
