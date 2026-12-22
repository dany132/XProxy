//go:build windows

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	backupExportTitle     = "Экспорт настроек"
	backupExportFilter    = "Настройки XProxy (*.xproxy)"
	backupExportFileName  = "XProxy-settings.xproxy"
	backupExportExtension = "xproxy"
)

func backupFileFilter(saving bool) []uint16 {
	label, pattern := "Настройки XProxy (*.json; *.xproxy)", "*.json;*.xproxy"
	if saving {
		label, pattern = backupExportFilter, "*.xproxy"
	}
	return backupDialogFilter(label, pattern)
}

func backupDialogFilter(label, pattern string) []uint16 {
	filter, _ := syscall.UTF16FromString(label)
	p, _ := syscall.UTF16FromString(pattern)
	return append(append(filter, p...), 0)
}

func chooseBackup(saving bool) string {
	if saving {
		if path, shown := chooseBackupSave(win); shown {
			return path
		}
	}
	// Retain the legacy picker if the native Common Item Dialog cannot be
	// configured, and keep the import picker and its filename filter unchanged.
	f := make([]uint16, 32768)
	filter := backupFileFilter(saving)
	name := "GetOpenFileNameW"
	title := "Импорт настроек из доверенного файла"
	flags := uint32(0x80000 | 0x800 | 0x8 | 0x1000)
	var initialDir *uint16
	if saving {
		name = "GetSaveFileNameW"
		title = backupExportTitle
		flags = 0x02000000 | 0x80000 | 0x800 | 0x8 | 2
		initial, _ := syscall.UTF16FromString(backupExportFileName)
		copy(f, initial)
		if desktop := backupDesktopPath(); desktop != "" {
			initialDir = utf(desktop)
		}
	}
	o := openFile{Owner: win, Title: utf(title), Filter: &filter[0], FilterIndex: 1, File: &f[0], MaxFile: uint32(len(f)), DefExt: utf(backupExportExtension), Flags: flags, InitialDir: initialDir}
	o.Size = uint32(unsafe.Sizeof(o))
	if r, _, _ := comdlg.NewProc(name).Call(uintptr(unsafe.Pointer(&o))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(f)
}

var (
	backupDesktopID     = syscall.GUID{Data1: 0xb4bfcc3a, Data2: 0xdb2c, Data3: 0x424c, Data4: [8]byte{0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41}}
	backupSaveDialogID  = syscall.GUID{Data1: 0xc0b4e2f3, Data2: 0xba21, Data3: 0x4773, Data4: [8]byte{0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b}}
	backupFileDialogIID = syscall.GUID{Data1: 0x42f85136, Data2: 0xdb7e, Data3: 0x439c, Data4: [8]byte{0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8}}
	backupShellItemIID  = syscall.GUID{Data1: 0x43826d1e, Data2: 0xe718, Data3: 0x42ee, Data4: [8]byte{0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe}}
)

func backupDesktopItem() uintptr {
	var item uintptr
	rc, _, _ := shell.NewProc("SHGetKnownFolderItem").Call(uintptr(unsafe.Pointer(&backupDesktopID)), 0, 0, uintptr(unsafe.Pointer(&backupShellItemIID)), uintptr(unsafe.Pointer(&item)))
	if int32(rc) < 0 {
		return 0
	}
	return item
}

func backupDesktopPath() string {
	var p *uint16
	rc, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(uintptr(unsafe.Pointer(&backupDesktopID)), 0, 0, uintptr(unsafe.Pointer(&p)))
	return backupTakeShellPath(p, rc)
}

func backupTakeShellPath(p *uint16, rc uintptr) string {
	if p == nil {
		return ""
	}
	defer appUpdateOle.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(p)))
	if int32(rc) < 0 {
		return ""
	}
	for n := 0; n < 32768; n++ {
		if *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) == 0 {
			return syscall.UTF16ToString(unsafe.Slice(p, n))
		}
	}
	return ""
}

// newBackupSaveDialog runs on an initialized STA; its caller owns the
// returned IFileDialog reference. SetFolder overrides the last-used folder;
// using the known folder also handles a Desktop redirected to OneDrive.
func newBackupSaveDialog() uintptr {
	desktop := backupDesktopItem()
	if desktop == 0 {
		return 0
	}
	defer appSetupCOM(desktop, 2) // Release
	var d uintptr
	rc, _, _ := appUpdateOle.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&backupSaveDialogID)), 0, 1, uintptr(unsafe.Pointer(&backupFileDialogIID)), uintptr(unsafe.Pointer(&d)))
	if int32(rc) < 0 || d == 0 {
		return 0
	}
	// IFileDialog vtable, after IUnknown and IModalWindow::Show.
	const (
		setFileTypes        = 4
		setFileTypeIndex    = 5
		setOptions          = 9
		getOptions          = 10
		setFolder           = 12
		setFileName         = 15
		setTitle            = 17
		setDefaultExtension = 22
		overwritePrompt     = 0x02
		noChangeDir         = 0x08
		forceFileSystem     = 0x40
		pathMustExist       = 0x800
		dontAddToRecent     = 0x02000000
	)
	var options uint32
	filter := struct{ name, spec *uint16 }{utf(backupExportFilter), utf("*.xproxy")}
	if int32(appSetupCOM(d, getOptions, uintptr(unsafe.Pointer(&options)))) < 0 ||
		int32(appSetupCOM(d, setOptions, uintptr(options|overwritePrompt|noChangeDir|forceFileSystem|pathMustExist|dontAddToRecent))) < 0 ||
		int32(appSetupCOM(d, setFileTypes, 1, uintptr(unsafe.Pointer(&filter)))) < 0 ||
		int32(appSetupCOM(d, setFileTypeIndex, 1)) < 0 ||
		int32(appSetupCOM(d, setFolder, desktop)) < 0 ||
		int32(appSetupCOM(d, setFileName, uintptr(unsafe.Pointer(utf(backupExportFileName))))) < 0 ||
		int32(appSetupCOM(d, setTitle, uintptr(unsafe.Pointer(utf(backupExportTitle))))) < 0 ||
		int32(appSetupCOM(d, setDefaultExtension, uintptr(unsafe.Pointer(utf(backupExportExtension))))) < 0 {
		appSetupCOM(d, 2) // Release
		return 0
	}
	return d
}

func chooseBackupSave(owner uintptr) (path string, shown bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	init, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2 /* COINIT_APARTMENTTHREADED */)
	if int32(init) < 0 {
		return "", false
	}
	defer appUpdateOle.NewProc("CoUninitialize").Call()
	d := newBackupSaveDialog()
	if d == 0 {
		return "", false
	}
	defer appSetupCOM(d, 2) // Release
	if rc := appSetupCOM(d, 3 /* Show */, owner); int32(rc) < 0 {
		return "", true // Do not open a second dialog after cancellation.
	}
	var item uintptr
	if rc := appSetupCOM(d, 20 /* GetResult */, uintptr(unsafe.Pointer(&item))); int32(rc) < 0 || item == 0 {
		return "", true
	}
	defer appSetupCOM(item, 2) // Release
	var p *uint16
	rc := appSetupCOM(item, 5 /* GetDisplayName */, 0x80058000 /* SIGDN_FILESYSPATH */, uintptr(unsafe.Pointer(&p)))
	return backupTakeShellPath(p, rc), true
}

var portableRoots = []string{"LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)", "USERPROFILE"}

func portablePath(path string, exporting bool) string {
	for _, key := range portableRoots {
		base := os.Getenv(key)
		if base == "" {
			continue
		}
		token := "%" + key + "%" + string(filepath.Separator)
		if exporting {
			prefix := filepath.Clean(base) + string(filepath.Separator)
			if len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) {
				return token + path[len(prefix):]
			}
		} else if strings.HasPrefix(path, token) {
			tail := strings.TrimPrefix(path, token)
			joined := filepath.Join(base, tail)
			if filepath.IsLocal(tail) {
				return joined
			}
		}
	}
	return path
}

func mergeBackup(current, imported State) (State, int, error) {
	for i := range imported.Rules {
		r := &imported.Rules[i]
		r.Path = portablePath(r.Path, false)
		if err := validateProgramRuleExecutable(r.Path, ownExe); err != nil {
			return current, 0, fmt.Errorf("Не удалось импортировать правила программ: %w", err)
		}
	}
	subscriptionIDs := map[string]string{}
	for _, source := range imported.Subscriptions {
		previousID := source.ID
		for _, existing := range current.Subscriptions {
			if source.URL == existing.URL {
				source.ID = existing.ID
				subscriptionIDs[previousID] = source.ID
				break
			}
		}
		if _, ok := subscriptionIDs[previousID]; !ok {
			if len(current.Subscriptions) >= subscriptionMaxSources {
				return current, 0, fmt.Errorf("Импорт превысит лимит подписок")
			}
			source.ID = id()
			current.Subscriptions = append(current.Subscriptions, source)
			subscriptionIDs[previousID] = source.ID
		}
	}
	ids := map[string]string{}
	for _, profile := range imported.Profiles {
		oldID := profile.ID
		profile.ID = ""
		profile.SubscriptionID = subscriptionIDs[profile.SubscriptionID]
		for _, existing := range current.Profiles {
			if existing.Host == profile.Host && existing.Port == profile.Port && existing.Name == profile.Name && existing.SubscriptionID == profile.SubscriptionID &&
				bytes.Equal(jsonBytes(existing.Outbound), jsonBytes(profile.Outbound)) {
				profile.ID = existing.ID
				break
			}
		}
		if profile.ID == "" {
			profile.ID = id()
			current.Profiles = append(current.Profiles, profile)
		}
		ids[oldID] = profile.ID
	}
	skipped := 0
	for _, r := range imported.Rules {
		found := false
		for _, existing := range current.Rules {
			if strings.EqualFold(existing.Path, r.Path) {
				found = true
				break
			}
		}
		if found {
			skipped++
			continue
		}
		r.ProfileID = ids[r.ProfileID]
		current.Rules = append(current.Rules, r)
	}
	chosen := globalServer(current)
	if imported.SelectedProfileID != "" && current.SelectedProfileID == "" && ids[imported.SelectedProfileID] != "" {
		chosen = ids[imported.SelectedProfileID]
	}
	if current.DNS == (DNSSettings{}) {
		current.DNS = imported.DNS
	}
	if len(current.Sites.Categories)+len(current.Sites.Domains)+len(current.Sites.IPGroups) == 0 && !current.Sites.Enabled {
		current.Sites.Categories = imported.Sites.Categories
		current.Sites.Domains = imported.Sites.Domains
		current.Sites.IPGroups = append([]string(nil), imported.Sites.IPGroups...)
	}
	return withGlobalServer(current, chosen), skipped, nil
}

// Import the inventory's displayable data only. It never contained passwords,
// subscription links, transports or other application settings.
func mergeSettingsInventory(current State, in settingsInventory) (State, int, int, error) {
	missingServers := 0
	for _, server := range in.Servers {
		if findInventoryProfile(server, current.Profiles) == "" {
			missingServers++
		}
	}
	visible := func(values []string) []string {
		var out []string
		for _, value := range values {
			if value != inventoryHidden {
				out = append(out, value)
			}
		}
		return out
	}
	payload := State{
		Sites: SiteRules{Categories: visible(in.SiteRules.GeoSite), Domains: visible(in.SiteRules.Domains), IPGroups: visible(in.SiteRules.GeoIP)},
	}
	normalized, err := payload.Sites.normalized()
	if err != nil {
		return current, 0, 0, err
	}
	ignoredRules := 0
	for _, rule := range in.ProgramRules {
		path := portablePath(rule.Path, false)
		if rule.Path == inventoryHidden || validateProgramRuleExecutable(path, ownExe) != nil {
			ignoredRules++
			continue
		}
		payload.Rules = append(payload.Rules, Rule{Path: path})
	}
	sites, err := mergeImportedSiteLists(current.Sites, normalized)
	if err != nil {
		return current, 0, 0, err
	}
	if in.SiteRules.Enabled && !sites.Enabled && countSiteRules(normalized) != 0 {
		sites.Enabled = true
		if !sites.AutoBrowser && sites.Password == "" {
			sites.AutoBrowser = true
		}
	}
	payload.Sites = SiteRules{}
	next, duplicates, err := mergeBackup(current, payload)
	if err != nil {
		return current, 0, 0, err
	}
	next.Sites = sites
	return next, missingServers, ignoredRules + duplicates, nil
}

func countSiteRules(s SiteRules) int {
	return len(s.Categories) + len(s.Domains) + len(s.IPGroups)
}

func mergeImportedSiteLists(sites, imported SiteRules) (SiteRules, error) {
	// Normalize the incoming lists without imposing local password/port rules.
	input, err := (SiteRules{Categories: imported.Categories, Domains: imported.Domains, IPGroups: imported.IPGroups}).normalized()
	if err != nil {
		return SiteRules{}, err
	}
	// Apply the limits to distinct entries, so importing a complete list twice
	// succeeds even when the file contains the maximum number of site rules.
	union := func(existing, incoming []string) []string {
		out := append([]string(nil), existing...)
		seen := make(map[string]bool, len(existing)+len(incoming))
		for _, value := range existing {
			seen[value] = true
		}
		for _, value := range incoming {
			if !seen[value] {
				out = append(out, value)
				seen[value] = true
			}
		}
		return out
	}
	if sites.Categories, err = normalizeSiteList(union(sites.Categories, input.Categories), true); err != nil {
		return SiteRules{}, err
	}
	if sites.Domains, err = normalizeSiteList(union(sites.Domains, input.Domains), false); err != nil {
		return SiteRules{}, err
	}
	if sites.IPGroups, err = normalizeGeoIPGroups(union(sites.IPGroups, input.IPGroups)); err != nil {
		return SiteRules{}, err
	}
	return sites, nil
}

func mergeFullSettings(current, imported State) (State, int, error) {
	sites, err := mergeImportedSiteLists(current.Sites, imported.Sites)
	if err != nil {
		return current, 0, err
	}
	// Keep any pre-existing local setup. Only a fresh site configuration
	// adopts the source mode; a manual setup always has its own local password.
	if !current.Sites.Enabled && !current.Sites.AutoBrowser && current.Sites.Password == "" {
		sites.Enabled, sites.AutoBrowser = imported.Sites.Enabled, imported.Sites.AutoBrowser
		if sites.Enabled && !sites.AutoBrowser {
			sites.Password, err = sitePassword()
			if err != nil {
				return current, 0, err
			}
		}
	}
	// Validate the local configuration without assigning a default port here.
	if _, err := sites.normalized(); err != nil {
		return current, 0, err
	}
	selected := globalServer(current)
	imported.Sites = SiteRules{}
	next, skipped, err := mergeBackup(current, imported)
	if err != nil {
		return current, 0, err
	}
	next.Sites = sites
	if selected != "" {
		next = withGlobalServer(next, selected)
	}
	return next, skipped, nil
}

func exportSettingsFile(path string, s State) error {
	if !strings.EqualFold(filepath.Ext(path), ".xproxy") {
		return fmt.Errorf("Для экспорта настроек используйте расширение .xproxy")
	}
	s = withGlobalServer(s, globalServer(s))
	for i := range s.Rules {
		s.Rules[i].Path = portablePath(s.Rules[i].Path, true)
	}
	b, err := encodeFullBackup(s)
	if err != nil {
		return err
	}
	defer clear(b)
	return atomicWrite(path, b)
}

func importSettingsFile(path string, s State) taskResult {
	f, err := os.Open(path)
	if err != nil {
		return taskResult{err: err}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return taskResult{err: err}
	}
	if !info.Mode().IsRegular() {
		return taskResult{err: fmt.Errorf("Выберите обычный файл настроек XProxy")}
	}
	b, err := io.ReadAll(io.LimitReader(f, backupLimit+1))
	if err != nil {
		return taskResult{err: err}
	}
	defer clear(b)
	inventory := bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})), []byte("{"))
	full := isFullSettingsBackup(b)
	var inputSiteDNS bool
	var next State
	var skipped, missingServers int
	if inventory {
		var in settingsInventory
		in, err = decodeSettingsInventory(b)
		if err != nil {
			return taskResult{err: err}
		}
		next, missingServers, skipped, err = mergeSettingsInventory(s, in)
	} else {
		var imported State
		imported, err = openBackup(b)
		if err != nil {
			return taskResult{err: err}
		}
		inputSiteDNS = imported.DNS.SitesEnabled
		if full {
			next, skipped, err = mergeFullSettings(s, imported)
		} else {
			next, skipped, err = mergeBackup(s, imported)
		}
	}
	if err == nil {
		// Identity claims are never imported from a portable file.
		// Confirm any package rules against this PC before saving them.
		next, _ = windowsProgramRuleResolver().withConfirmedPackageIdentities(next)
		err = saveState(next)
	}
	if err != nil {
		return taskResult{err: err}
	}
	msg := fmt.Sprintf("Импортировано: подключений %d, программ %d", len(next.Profiles)-len(s.Profiles), len(next.Rules)-len(s.Rules))
	if inventory {
		msg = fmt.Sprintf("Импорт JSON: программ добавлено %d, правил сайтов добавлено %d. Текущий сервер не изменён.",
			len(next.Rules)-len(s.Rules), countSiteRules(next.Sites)-countSiteRules(s.Sites))
		if missingServers > 0 {
			msg += fmt.Sprintf(" Серверов нужно добавить вручную: %d. JSON не содержит данных подключения.", missingServers)
		}
	}
	if !s.Sites.Enabled && next.Sites.Enabled {
		msg += " Правила сайтов включены; нажимать «Сохранить» не нужно."
		if globalServer(next) == "" {
			msg += " Для подключения сначала добавьте и выберите сервер."
		}
		if !next.Sites.AutoBrowser && next.Sites.Password != s.Sites.Password {
			msg += " Для ручного прокси создан новый локальный пароль."
		}
	}
	if skipped != 0 {
		msg += fmt.Sprintf(". Пропущено правил программ: %d", skipped)
	}
	if next.DNS.SitesEnabled && !s.DNS.SitesEnabled {
		msg = strings.TrimRight(msg, ". ") + ". DNS для сайтов применится при следующем подключении."
	} else if inputSiteDNS && !next.DNS.SitesEnabled {
		msg = strings.TrimRight(msg, ". ") + ". Существующие настройки DNS на этом компьютере сохранены."
	}
	return taskResult{msg: msg, newState: &next}
}

func transferSettings(saving bool) {
	transferSettingsWith(saving, chooseBackup, cloneState, task)
}

func transferSettingsWith(saving bool, pick func(bool) string, snapshot func() State, run func(func() taskResult)) {
	path := pick(saving)
	if path == "" {
		return
	}
	s := snapshot()
	run(func() taskResult {
		if saving {
			if err := exportSettingsFile(path, s); err != nil {
				return taskResult{err: err}
			}
			return taskResult{msg: "Настройки экспортированы."}
		}
		return importSettingsFile(path, s)
	})
}
