//go:build windows

package main

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var addWindow, addInput, dnsMode, dnsSitesMode uintptr
var editingDNS, editingSOCKS, openSOCKSAfter, openSubscriptionsAfter bool
var socksEditing *Profile
var socksReveal uintptr
var socksName, socksHost, socksPort, socksAuth, socksUser, socksPass uintptr

const idDNSMode = 227
const idDNSSitesMode = 228
const dnsSettingsTitle = "DNS через выбранное соединение"
const idSOCKSForm = 230
const idSOCKSAuth = 231
const idSOCKSCheck = 232
const idSOCKSEdit = 233
const idSOCKSReveal = 234
const wmSOCKSResult = 0x8055

var socksStatus, socksCheck, socksGeneration uintptr

type socksCheckResult struct {
	generation uintptr
	text       string
}

var socksResults = make(chan socksCheckResult, 8)

func readSOCKSForm() (Profile, error) {
	legacy := ""
	if socksEditing != nil {
		legacy = socksEditing.Host
	}
	return manualSOCKS5WithLegacyHost(textOf(socksName), textOf(socksHost), textOf(socksPort), send(socksAuth, 0xf0, 0, 0) == 1, textOf(socksUser), textOf(socksPass), legacy)
}

func startSOCKSCheck() {
	auth := send(socksAuth, 0xf0, 0, 0) == 1
	user, pass := textOf(socksUser), textOf(socksPass)
	p, err := readSOCKSForm()
	if err != nil {
		setSOCKSStatus(err.Error())
		return
	}
	generation, h := socksGeneration, addWindow
	setSOCKSStatus("Проверка протокола и авторизации…")
	call("EnableWindow", socksCheck, 0)
	for _, field := range []uintptr{socksName, socksHost, socksPort, socksAuth, socksUser, socksPass} {
		call("EnableWindow", field, 0)
	}
	go func() {
		status := "Протокол и авторизация проверены. Доступ к сайтам не проверялся."
		if err := checkManualSOCKS(p, auth, user, pass); err != nil {
			status = err.Error()
		}
		select {
		case socksResults <- socksCheckResult{generation, status}:
		default:
			// A previous window may have closed before showing its result.
			select {
			case <-socksResults:
			default:
			}
			socksResults <- socksCheckResult{generation, status}
		}
		call("PostMessageW", h, wmSOCKSResult, 0, 0)
	}()
}

func setSOCKSStatus(s string) {
	call("SetWindowTextW", socksStatus, uintptr(unsafe.Pointer(utf(s))))
}
func showSOCKSResults() {
	for {
		select {
		case result := <-socksResults:
			if editingSOCKS && result.generation == socksGeneration {
				setSOCKSStatus(result.text)
				for _, field := range []uintptr{socksCheck, socksName, socksHost, socksPort, socksAuth} {
					call("EnableWindow", field, 1)
				}
				updateSOCKSAuth()
			}
		default:
			return
		}
	}
}

func saveDNSSettings() error {
	next := cloneState()
	dns, err := dnsSettingsFromEditor(send(dnsMode, 0xf0, 0, 0) == 1, send(dnsSitesMode, 0xf0, 0, 0) == 1, textOf(addInput))
	if err != nil {
		return err
	}
	next.DNS = dns
	if err := saveState(next); err != nil {
		return fmt.Errorf("Не удалось сохранить DNS: %w", err)
	}
	state = next
	if active != nil {
		log("Настройки DNS сохранены. Изменения вступят в силу при следующем подключении.")
	} else {
		log("Настройки DNS сохранены")
	}
	return nil
}

var addClassRegistered bool

func addProfileLinks(input string) error {
	next := cloneState()
	count := 0
	for i, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := parseProfile(line)
		if err != nil {
			return fmt.Errorf("Строка %d: %w", i+1, err)
		}
		next.Profiles = append(next.Profiles, p)
		count++
	}
	if count == 0 {
		return fmt.Errorf("Вставьте ссылку на подключение")
	}
	if err := saveState(next); err != nil {
		return fmt.Errorf("Не удалось сохранить серверы: %w", err)
	}
	state = next
	refresh()
	send(controls[idProfiles], 0x186, uintptr(len(next.Profiles)-1), 0)
	status()
	log(fmt.Sprintf("Добавлено подключений: %d", count))
	return nil
}

func saveManualSOCKS() error {
	p, err := readSOCKSForm()
	if err != nil {
		return err
	}
	next := cloneState()
	if socksEditing != nil {
		if active != nil || busy || locked {
			return fmt.Errorf("Отключите XProxy перед редактированием сервера")
		}
		if err := updateSavedSOCKS5(&next, *socksEditing, p); err != nil {
			return err
		}
	} else {
		next.Profiles = append(next.Profiles, p)
	}
	if err := saveState(next); err != nil {
		return fmt.Errorf("Не удалось сохранить сервер")
	}
	state = next
	refresh()
	status()
	if socksEditing == nil {
		log("Добавлен сервер SOCKS5")
	} else {
		log("Настройки сервера SOCKS5 сохранены")
	}
	return nil
}

func updateSOCKSAuth() {
	enabled := send(socksAuth, 0xf0, 0, 0)
	call("EnableWindow", socksUser, enabled)
	call("EnableWindow", socksPass, enabled)
	call("EnableWindow", socksReveal, enabled)
	if enabled == 0 {
		setSOCKSPasswordVisible(false)
	}
}

func setSOCKSPasswordVisible(visible bool) {
	mask := uintptr('*')
	if visible {
		mask = 0
	}
	send(socksPass, 0xcc, mask, 0) // EM_SETPASSWORDCHAR
	call("InvalidateRect", socksPass, 0, 1)
	if !visible {
		send(socksReveal, 0xf1, 0, 0)
	}
}

func addServerWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case wmSOCKSResult:
		showSOCKSResults()
		return 0
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x111:
		if w>>16 != 0 {
			return 0
		}
		switch int(w & 0xffff) {
		case idSubscriptionsDialog:
			openSubscriptionsAfter = true
			call("DestroyWindow", h)
		case idSOCKSForm:
			openSOCKSAfter = true
			call("DestroyWindow", h)
		case idSOCKSEdit:
			p, ok := chosen()
			if !ok {
				return 0
			}
			if active != nil || busy || locked {
				message("Отключите XProxy перед редактированием сервера.", 0x30)
				return 0
			}
			if _, err := socksFormValues(p); err != nil {
				message(err.Error()+".", 0x30)
				return 0
			}
			socksEditing = &p
			openSOCKSAfter = true
			call("DestroyWindow", h)
		case idSOCKSReveal:
			setSOCKSPasswordVisible(send(socksReveal, 0xf0, 0, 0) == 1)
		case idSOCKSCheck:
			startSOCKSCheck()
		case idSOCKSAuth:
			updateSOCKSAuth()
		case idAdd:
			var err error
			title := "Добавить сервер"
			if editingDNS {
				title = dnsSettingsTitle
				err = saveDNSSettings()
			} else if editingSOCKS {
				title = "Настроить SOCKS5"
				err = saveManualSOCKS()
			} else {
				err = addProfileLinks(textOf(addInput))
			}
			if err != nil {
				call("MessageBoxW", h, uintptr(unsafe.Pointer(utf(err.Error()))), uintptr(unsafe.Pointer(utf(title))), 0x30)
				return 0
			}
			call("DestroyWindow", h)
		case pickerCancel:
			call("DestroyWindow", h)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		addWindow, dnsMode, dnsSitesMode = 0, 0, 0
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}

func openAddServer() {
	socksEditing = nil
	defer func() { socksEditing = nil }()
	openSOCKSAfter = false
	openSubscriptionsAfter = false
	openEditorMode(false, false)
	if openSubscriptionsAfter {
		openSubscriptionsAfter = false
		openSubscriptions()
		return
	}
	if openSOCKSAfter {
		openSOCKSAfter = false
		openEditorMode(false, true)
	}
}

func openEditor(dns bool) { openEditorMode(dns, false) }

func openEditorMode(dns, socks bool) {
	editingSOCKS = socks
	socksGeneration++
	editingDNS = dns
	title := "Добавить сервер"
	if dns {
		title = dnsSettingsTitle
	}
	if socks {
		title = "Настроить SOCKS5"
	}
	instance := moduleHandle()
	class := utf("XProxyAddServer")
	if !addClassRegistered {
		wc := wndClass{WndProc: syscall.NewCallback(addServerWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: class}
		wc.Size = uint32(unsafe.Sizeof(wc))
		addClassRegistered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !addClassRegistered {
			return
		}
	}
	var bounds windowRect
	call("GetWindowRect", win, uintptr(unsafe.Pointer(&bounds)))
	height := uintptr(300)
	if dns {
		height = 352
	}
	if socks {
		height = 385
	}
	addWindow = call("CreateWindowExW", 0x10001, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf(title))), 0x80c80000,
		uintptr(int(bounds.left)+50), uintptr(int(bounds.top)+70), 685, height, win, 0, instance, 0)
	if addWindow == 0 {
		return
	}
	applyDarkTitle(addWindow)
	add := func(class, caption string, style, ex uintptr, x, y, width, height, id int) uintptr {
		h := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x50000000|style,
			uintptr(x), uintptr(y), uintptr(width), uintptr(height), addWindow, uintptr(id), instance, 0)
		send(h, 0x30, font, 1)
		styleNativeControl(h, class)
		return h
	}
	if dns {
		dnsMode = add("BUTTON", "DNS через выбранное соединение для программ", 0x10003, 0, 22, 16, 620, 28, idDNSMode)
		dnsSitesMode = add("BUTTON", "DNS через выбранное соединение для сайтов", 0x10003, 0, 22, 49, 620, 28, idDNSSitesMode)
		if state.DNS.Enabled {
			send(dnsMode, 0xf1, 1, 0)
		}
		if state.DNS.SitesEnabled {
			send(dnsSitesMode, 0xf1, 1, 0)
		}
		add("STATIC", "HTTPS-адрес DNS (по умолчанию Cloudflare)", 0, 0, 22, 88, 623, 23, 0)
		addInput = add("EDIT", state.DNS.endpoint(), 0x10080, 0x200, 22, 113, 623, 30, idLink)
		send(addInput, 0xc5, 2048, 0)
		siteNote := "Для сайтов: только домены, совпавшие с правилами сайтов по имени. Прямые подключения и системный DNS Windows не меняются."
		if !state.Sites.Enabled || len(state.Sites.Domains)+len(state.Sites.Categories) == 0 {
			siteNote += "\r\nСейчас нет включённых правил сайтов по имени."
		}
		add("STATIC", siteNote, 0, 0, 22, 160, 623, 56, 0)
		add("STATIC", "Для программ: только когда имя разрешает сам XProxy.", 0, 0, 22, 223, 623, 23, 0)
		add("STATIC", "Применится при следующем подключении.", 0, 0, 22, 276, 367, 28, 0)
		add("BUTTON", "Сохранить", 0x1000b, 0, 526, 266, 119, 36, idAdd)
	} else if socks {
		field := func(label string, y int, style, max uintptr) uintptr {
			add("STATIC", label, 0, 0, 22, y+5, 226, 23, 0)
			h := add("EDIT", "", 0x10080|style, 0x200, 254, y, 391, 30, 0)
			send(h, 0xc5, max, 0)
			return h
		}
		socksName = field("Название (необязательно)", 18, 0, 120)
		socksHost = field("IP-адрес", 58, 0, 253)
		socksPort = field("Порт", 98, 0x2000, 5)
		socksAuth = add("BUTTON", "С авторизацией (логин и пароль)", 0x10003, 0, 22, 139, 600, 28, idSOCKSAuth)
		socksUser = field("Логин", 182, 0, 255)
		add("STATIC", "Пароль", 0, 0, 22, 227, 226, 23, 0)
		socksPass = add("EDIT", "", 0x100a0, 0x200, 254, 222, 258, 30, 0)
		send(socksPass, 0xc5, 255, 0)
		socksReveal = add("BUTTON", "Показать", 0x10003, 0, 520, 223, 125, 29, idSOCKSReveal)
		action := "Добавить"
		if p := socksEditing; p != nil {
			action = "Сохранить"
			set := func(h uintptr, value string) { call("SetWindowTextW", h, uintptr(unsafe.Pointer(utf(value)))) }
			set(socksName, p.Name)
			set(socksHost, p.Host)
			set(socksPort, strconv.Itoa(p.Port))
			if credential, _ := socksFormValues(*p); credential != nil {
				send(socksAuth, 0xf1, 1, 0)
				set(socksUser, credential.User)
				set(socksPass, credential.Pass)
			}
		}
		updateSOCKSAuth()
		addInput = socksHost
		socksStatus = add("STATIC", "", 0, 0, 22, 261, 624, 24, 0)
		socksCheck = add("BUTTON", "Проверить", 0x1000b, 0, 22, 294, 135, 36, idSOCKSCheck)
		add("BUTTON", action, 0x1000b, 0, 526, 294, 119, 36, idAdd)
	} else {
		add("BUTTON", "Настроить SOCKS5…", 0x1000b, 0, 22, 206, 153, 36, idSOCKSForm)
		add("BUTTON", "Подписки…", 0x1000b, 0, 181, 206, 105, 36, idSubscriptionsDialog)
		add("BUTTON", "Изменить…", 0x1000b, 0, 292, 206, 106, 36, idSOCKSEdit)
		add("STATIC", "Вставьте VLESS, SOCKS5, Trojan или HTTP-ссылки, по одной на строку.", 0, 0, 22, 18, 620, 25, 0)
		addInput = add("EDIT", "", 0x211044, 0x200, 22, 51, 623, 138, idLink)
		add("BUTTON", "Добавить", 0x1000b, 0, 526, 206, 119, 36, idAdd)
	}
	cancelY := 206
	if dns {
		cancelY = 266
	}
	if socks {
		cancelY = 294
	}
	add("BUTTON", "Отмена", 0x1000b, 0, 404, cancelY, 112, 36, pickerCancel)
	call("EnableWindow", win, 0)
	call("ShowWindow", addWindow, 1)
	if dns {
		call("SetFocus", dnsMode)
	} else {
		call("SetFocus", addInput)
	}
	var m msg
	for addWindow != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && m.WParam == 0x1b {
			send(addWindow, 0x111, pickerCancel, 0)
			continue
		}
		if call("IsDialogMessageW", addWindow, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	call("EnableWindow", win, 1)
	call("SetActiveWindow", win)
}
