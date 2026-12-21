//go:build windows

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

func backupFileFilter(saving bool) []uint16 {
	label, pattern := "Настройки XProxy (*.json; *.xproxy)", "*.json;*.xproxy"
	if saving {
		label, pattern = "Список серверов и правил (*.json)", "*.json"
	}
	filter, _ := syscall.UTF16FromString(label)
	p, _ := syscall.UTF16FromString(pattern)
	return append(append(filter, p...), 0)
}

func chooseBackup(saving bool) string {
	f := make([]uint16, 32768)
	filter := backupFileFilter(saving)
	ext := "json"
	name := "GetOpenFileNameW"
	title := "Импорт настроек из доверенного файла"
	flags := uint32(0x80000 | 0x800 | 0x8 | 0x1000)
	if saving {
		initial, _ := syscall.UTF16FromString("XProxy-list.json")
		copy(f, initial)
		name = "GetSaveFileNameW"
		title = "Экспорт списка без данных доступа"
		flags = 0x80000 | 0x800 | 0x8 | 2
	}
	o := openFile{Owner: win, Title: utf(title), Filter: &filter[0], File: &f[0], MaxFile: uint32(len(f)), DefExt: utf(ext), Flags: flags}
	o.Size = uint32(unsafe.Sizeof(o))
	if r, _, _ := comdlg.NewProc(name).Call(uintptr(unsafe.Pointer(&o))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(f)
}

var portableRoots = []string{"LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)"}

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
	sites := current.Sites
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
	if sites.Categories, err = normalizeSiteList(union(sites.Categories, normalized.Categories), true); err != nil {
		return current, 0, 0, err
	}
	if sites.Domains, err = normalizeSiteList(union(sites.Domains, normalized.Domains), false); err != nil {
		return current, 0, 0, err
	}
	if sites.IPGroups, err = normalizeGeoIPGroups(union(sites.IPGroups, normalized.IPGroups)); err != nil {
		return current, 0, 0, err
	}
	payload.Sites = SiteRules{}
	next, duplicates, err := mergeBackup(current, payload)
	if err != nil {
		return current, 0, 0, err
	}
	next.Sites = sites
	return next, missingServers, ignoredRules + duplicates, nil
}

func exportSettingsFile(path string, s State) (int, error) {
	if !strings.EqualFold(filepath.Ext(path), ".json") {
		return 0, fmt.Errorf("Для списка серверов и правил используйте расширение .json")
	}
	b, redacted, err := encodeSettingsInventory(s)
	if err != nil {
		return 0, err
	}
	return redacted, atomicWrite(path, b)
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
		next, skipped, err = mergeBackup(s, imported)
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
		msg = fmt.Sprintf("Импорт JSON: программ добавлено %d, правил сайтов добавлено %d. Текущий сервер и режим сайтов не изменены.",
			len(next.Rules)-len(s.Rules), len(next.Sites.Categories)+len(next.Sites.Domains)+len(next.Sites.IPGroups)-len(s.Sites.Categories)-len(s.Sites.Domains)-len(s.Sites.IPGroups))
		if missingServers > 0 {
			msg += fmt.Sprintf(" Серверов нужно добавить вручную: %d. JSON не содержит данных подключения.", missingServers)
		}
	}
	if skipped != 0 {
		msg += fmt.Sprintf(". Пропущено правил программ: %d", skipped)
	}
	return taskResult{msg: msg, newState: &next}
}

func transferSettings(saving bool) {
	path := chooseBackup(saving)
	if path == "" {
		return
	}
	s := cloneState()
	task(func() taskResult {
		if saving {
			redacted, err := exportSettingsFile(path, s)
			if err != nil {
				return taskResult{err: err}
			}
			msg := "Список серверов и правил сохранён в JSON. Это не резервная копия."
			if redacted > 0 {
				msg += fmt.Sprintf(" Скрыто полей: %d. Проверьте пометки в файле.", redacted)
			}
			return taskResult{msg: msg}
		}
		return importSettingsFile(path, s)
	})
}
