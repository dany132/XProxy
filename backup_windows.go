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

type credUIInfo struct {
	size          uint32
	owner         uintptr
	text, caption *uint16
	banner        uintptr
}

func backupPassword(prompt string) (string, bool) {
	info := credUIInfo{owner: win, text: utf(prompt), caption: utf("Настройки XProxy")}
	info.size = uint32(unsafe.Sizeof(info))
	var userName [514]uint16
	copy(userName[:], []uint16{'X', 'P', 'r', 'o', 'x', 'y'})
	var password [257]uint16
	defer clear(password[:])
	var savePassword int32
	dll := syscall.NewLazyDLL("credui.dll")
	code, _, _ := dll.NewProc("CredUIPromptForCredentialsW").Call(
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(utf("XProxy Backup"))), 0, 0,
		uintptr(unsafe.Pointer(&userName[0])), uintptr(len(userName)),
		uintptr(unsafe.Pointer(&password[0])), uintptr(len(password)), uintptr(unsafe.Pointer(&savePassword)),
		0x40000|0x80|0x8|0x2,
	)
	if code != 0 {
		if code != 1223 {
			message(fmt.Sprintf("Не удалось открыть запрос пароля (%d)", code), 0x10)
		}
		return "", false
	}
	return syscall.UTF16ToString(password[:]), true
}

func chooseBackup(saving bool) string {
	f := make([]uint16, 32768)
	filter, _ := syscall.UTF16FromString("Настройки XProxy (*.xproxy)")
	filter = append(filter, []uint16{'*', '.', 'x', 'p', 'r', 'o', 'x', 'y', 0, 0}...)
	name := "GetOpenFileNameW"
	o := openFile{Owner: win, Filter: &filter[0], File: &f[0], MaxFile: uint32(len(f)), DefExt: utf("xproxy"), Flags: 0x80000 | 0x800 | 0x8}
	if saving {
		initial, _ := syscall.UTF16FromString("XProxy-settings.xproxy")
		copy(f, initial)
		name = "GetSaveFileNameW"
		o.Title = utf("Экспорт настроек")
		o.Flags |= 2
	} else {
		o.Title = utf("Импорт настроек")
		o.Flags |= 0x1000
	}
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
		if !validExe(r.Path) || strings.EqualFold(r.Path, ownExe) {
			return current, 0, fmt.Errorf("Файл содержит недопустимый путь к программе")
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
		if current.Sites.Port == 0 {
			current.Sites.Port = imported.Sites.Port
		}
	}
	return withGlobalServer(current, chosen), skipped, nil
}

func transferSettings(saving bool) {
	path := chooseBackup(saving)
	if path == "" {
		return
	}
	prompt := "Введите пароль файла настроек XProxy"
	if saving {
		prompt = "Придумайте пароль для файла настроек. Он понадобится на другом компьютере."
	}
	password, ok := backupPassword(prompt)
	if !ok {
		return
	}
	s := cloneState()
	if saving {
		if len([]rune(password)) < 8 {
			message("Используйте пароль из восьми или более символов.", 0x30)
			return
		}
		again, ok := backupPassword("Повторите пароль для экспорта настроек.")
		if !ok {
			return
		}
		if again != password {
			message("Пароли не совпадают.", 0x30)
			return
		}
		task(func() taskResult {
			for i := range s.Rules {
				s.Rules[i].Path = portablePath(s.Rules[i].Path, true)
			}
			b, err := sealBackup(s, password)
			if err == nil {
				err = atomicWrite(path, b)
			}
			return taskResult{msg: "Настройки экспортированы", err: err}
		})
		return
	}
	task(func() taskResult {
		f, err := os.Open(path)
		if err != nil {
			return taskResult{err: err}
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, backupLimit+1))
		if err != nil {
			return taskResult{err: err}
		}
		imported, err := openBackup(b, password)
		if err != nil {
			return taskResult{err: err}
		}
		next, skipped, err := mergeBackup(s, imported)
		if err == nil {
			err = saveState(next)
		}
		if err != nil {
			return taskResult{err: err}
		}
		msg := fmt.Sprintf("Импортировано: подключений %d, программ %d", len(next.Profiles)-len(s.Profiles), len(next.Rules)-len(s.Rules))
		if skipped != 0 {
			msg += fmt.Sprintf(". Уже настроенных программ: %d", skipped)
		}
		return taskResult{msg: msg, newState: &next}
	})
}
