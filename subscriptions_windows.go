//go:build windows

package main

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const (
	idSubscriptionsDialog = 280
	idSubscriptionList    = 281
	idSubscriptionAdd     = 282
	idSubscriptionUpdate  = 283
	idSubscriptionDelete  = 284
	idSubscriptionDone    = 285
	idSubscriptionDirect  = 286
	wmSubscriptionResult  = 0x805C
)

type subscriptionResult struct {
	feed subscriptionFeed
	err  error
}

type subscriptionRequest struct {
	source   Subscription
	adding   bool
	viaProxy bool
	result   chan subscriptionResult
	cancel   context.CancelFunc
}

var subscriptionWindow, subscriptionList, subscriptionName, subscriptionLink, subscriptionNote uintptr
var subscriptionAddButton, subscriptionUpdateButton, subscriptionDeleteButton, subscriptionDirectButton uintptr
var subscriptionWindowClassRegistered bool
var subscriptionWindowGeneration uintptr
var subscriptionActiveRequest *subscriptionRequest

func selectedSubscription() (Subscription, bool) {
	i := int32(send(subscriptionList, 0x188, 0, 0))
	if i < 0 || int(i) >= len(state.Subscriptions) {
		return Subscription{}, false
	}
	return state.Subscriptions[i], true
}

func subscriptionButtonState() {
	_, selected := selectedSubscription()
	var enabled uintptr
	if !locked && !busy && subscriptionActiveRequest == nil {
		enabled = 1
	}
	var action uintptr
	if selected {
		action = enabled
	}
	call("EnableWindow", subscriptionAddButton, enabled)
	call("EnableWindow", subscriptionUpdateButton, action)
	call("EnableWindow", subscriptionDeleteButton, action)
	direct := uintptr(0)
	if active != nil || hasJournal() {
		direct = action
	}
	call("EnableWindow", subscriptionDirectButton, direct)
	call("EnableWindow", subscriptionName, enabled)
	call("EnableWindow", subscriptionLink, enabled)
}

func showSubscriptionList(selection string) {
	send(subscriptionList, 0x184, 0, 0)
	row := 0
	now := time.Now()
	for i, source := range state.Subscriptions {
		count, retired := 0, 0
		for _, p := range state.Profiles {
			if p.SubscriptionID == source.ID {
				if p.SubscriptionStale {
					retired++
				} else {
					count++
				}
			}
		}
		stamp := "не обновлялась"
		if !source.UpdatedAt.IsZero() {
			stamp = source.UpdatedAt.In(now.Location()).Format("02.01.2006 15:04")
		}
		suffix := ""
		if retired > 0 {
			suffix = fmt.Sprintf(" · сохранено прежних: %d", retired)
		}
		label := fmt.Sprintf("%s · Серверов: %d · %s%s", source.Name, count, stamp, suffix)
		send(subscriptionList, 0x180, 0, uintptr(unsafe.Pointer(utf(label))))
		if source.ID == selection {
			row = i
		}
	}
	if len(state.Subscriptions) > 0 {
		send(subscriptionList, 0x186, uintptr(row), 0)
	}
	subscriptionButtonState()
}

func subscriptionPort(s State, r *coreRun, recoveryPending bool) (int, error) {
	if r == nil && !recoveryPending {
		return 0, nil
	}
	if r != nil && r.alive() {
		if p := r.ports[globalServer(s)]; p > 0 && p <= 65535 {
			return p, nil
		}
	}
	return 0, fmt.Errorf("Подключение XProxy недоступно. Запрос напрямую не выполнен")
}

func startSubscription(adding, direct bool) {
	if locked || busy || subscriptionActiveRequest != nil {
		return
	}
	source, ok := selectedSubscription()
	if adding {
		var err error
		source, err = newSubscription(textOf(subscriptionName), textOf(subscriptionLink))
		if err != nil {
			setText(subscriptionNote, err.Error())
			return
		}
		if len(state.Subscriptions) >= subscriptionMaxSources {
			setText(subscriptionNote, "Можно сохранить не больше 32 подписок")
			return
		}
		for _, existing := range state.Subscriptions {
			if existing.URL == source.URL {
				showSubscriptionList(existing.ID)
				setText(subscriptionNote, "Такая подписка уже есть. Используйте «Обновить».")
				return
			}
		}
	} else if !ok {
		return
	}
	port := 0
	if !direct {
		var err error
		port, err = subscriptionPort(state, active, hasJournal())
		if err != nil {
			detail := err.Error()
			if !adding {
				detail += ". Доступно «Обновить напрямую»."
			}
			setText(subscriptionNote, detail)
			return
		}
	}
	h, generation := subscriptionWindow, subscriptionWindowGeneration
	ctx, cancel := context.WithTimeout(context.Background(), subscriptionTimeout)
	request := &subscriptionRequest{source: source, adding: adding, viaProxy: port > 0, result: make(chan subscriptionResult, 1), cancel: cancel}
	subscriptionActiveRequest = request
	subscriptionButtonState()
	if port == 0 {
		setText(subscriptionNote, "Загрузка напрямую по HTTPS…")
	} else {
		setText(subscriptionNote, "Загрузка через выбранный прокси…")
	}
	go func() {
		defer cancel()
		feed, err := fetchSubscription(ctx, source.URL, port)
		request.result <- subscriptionResult{feed: feed, err: err}
		call("PostMessageW", h, wmSubscriptionResult, generation, 0)
	}()
}

func refreshAfterSubscriptionState(next State) {
	row := sel(idProfiles)
	previousID := ""
	if row >= 0 && row < len(state.Profiles) {
		previousID = state.Profiles[row].ID
	}
	state = next
	row = -1
	if previousID != "" {
		for i, p := range state.Profiles {
			if p.ID == previousID {
				row = i
				break
			}
		}
	}
	refreshWithServerRow(row)
}

func finishSubscription(generation uintptr) {
	if generation != subscriptionWindowGeneration || subscriptionActiveRequest == nil {
		return
	}
	req := subscriptionActiveRequest
	var result subscriptionResult
	select {
	case result = <-req.result:
	default:
		return
	}
	subscriptionActiveRequest = nil
	subscriptionButtonState()
	if result.err != nil {
		detail := result.err.Error() + ". Прежние серверы не изменены."
		if req.viaProxy && !req.adding {
			detail += " Можно обновить напрямую."
		}
		setText(subscriptionNote, detail)
		return
	}
	if locked || busy {
		setText(subscriptionNote, "Другая операция ещё выполняется. Данные не сохранены; повторите позже.")
		return
	}
	next, retained, err := applySubscriptionFeed(cloneState(), req.source, result.feed, time.Now())
	if err != nil {
		setText(subscriptionNote, err.Error())
		return
	}
	if err = saveState(next); err != nil {
		setText(subscriptionNote, "Не удалось сохранить подписку. Прежние серверы не изменены.")
		return
	}
	oldPort, newPort, portChanged := selectedSubscriptionPortChange(state, next, req.source.ID)
	refreshAfterSubscriptionState(next)
	if req.adding {
		setText(subscriptionName, "")
		setText(subscriptionLink, "")
	}
	showSubscriptionList(req.source.ID)
	resultText := fmt.Sprintf("Сохранено серверов: %d.", len(result.feed.profiles))
	if result.feed.unsupported > 0 {
		resultText += fmt.Sprintf(" Пропущено: %d (неподдерживаемый тип).", result.feed.unsupported)
	}
	if retained > 0 && result.feed.unsupported > 0 {
		resultText += fmt.Sprintf(" Прежних записей сохранено: %d.", retained)
	} else if retained > 0 {
		resultText += " Выбранный сервер исчез из списка и пока сохранён."
	} else if portChanged {
		resultText += fmt.Sprintf(" Порт выбранного сервера: %d → %d.", oldPort, newPort)
		if active != nil {
			resultText += " Вступит в силу при следующем подключении."
		}
	} else if active != nil {
		resultText += " Текущий сеанс не менялся. Новые параметры применятся при следующем подключении."
	}
	setText(subscriptionNote, resultText)
	log(fmt.Sprintf("Список серверов из подписки обновлён: %d", len(result.feed.profiles)))
}

func deleteSelectedSubscription(h uintptr) {
	if locked || busy || subscriptionActiveRequest != nil {
		return
	}
	src, ok := selectedSubscription()
	if !ok {
		return
	}
	if call("MessageBoxW", h, uintptr(unsafe.Pointer(utf("Удалить подписку и её серверы? Выбранный сервер останется как ручной."))), uintptr(unsafe.Pointer(utf("Подписки"))), 0x24) != 6 {
		return
	}
	next := removeSubscription(cloneState(), src.ID)
	if err := saveState(next); err != nil {
		setText(subscriptionNote, "Не удалось сохранить изменения. Подписка не удалена.")
		return
	}
	refreshAfterSubscriptionState(next)
	showSubscriptionList("")
	setText(subscriptionNote, "Подписка удалена. Текущий сеанс не менялся.")
	log("Подписка удалена")
}

func subscriptionWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case wmSubscriptionResult:
		finishSubscription(w)
		return 0
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x111:
		switch int(w & 0xffff) {
		case idSubscriptionList:
			subscriptionButtonState()
		case idSubscriptionAdd:
			if w>>16 == 0 {
				startSubscription(true, false)
			}
		case idSubscriptionUpdate:
			if w>>16 == 0 {
				startSubscription(false, false)
			}
		case idSubscriptionDirect:
			if w>>16 == 0 {
				startSubscription(false, true)
			}
		case idSubscriptionDelete:
			if w>>16 == 0 {
				deleteSelectedSubscription(h)
			}
		case idSubscriptionDone:
			if w>>16 == 0 {
				call("DestroyWindow", h)
			}
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		if subscriptionActiveRequest != nil {
			subscriptionActiveRequest.cancel()
			subscriptionActiveRequest = nil
		}
		subscriptionWindow = 0
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}

func createSubscriptionsWindow() bool {
	instance := moduleHandle()
	class := utf("XProxySubscriptions")
	if !subscriptionWindowClassRegistered {
		wc := wndClass{WndProc: syscall.NewCallback(subscriptionWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: class}
		wc.Size = uint32(unsafe.Sizeof(wc))
		subscriptionWindowClassRegistered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !subscriptionWindowClassRegistered {
			return false
		}
	}
	const style = 0x80c80000
	const ex = 0x10001
	var owner, frame windowRect
	call("GetWindowRect", win, uintptr(unsafe.Pointer(&owner)))
	frame.right, frame.bottom = int32(scaleMain(680)), int32(scaleMain(475))
	call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), style, 0, ex)
	ww, hh := int(frame.right-frame.left), int(frame.bottom-frame.top)
	x, y := (int(owner.left+owner.right)-ww)/2, (int(owner.top+owner.bottom)-hh)/2
	subscriptionWindowGeneration++
	subscriptionWindow = call("CreateWindowExW", ex, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Подписки"))), style, uintptr(x), uintptr(y), uintptr(ww), uintptr(hh), win, 0, instance, 0)
	if subscriptionWindow == 0 {
		return false
	}
	applyDarkTitle(subscriptionWindow)
	add := func(kind, label string, style, ex uintptr, x, y, width, height, id int) uintptr {
		h := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(label))), 0x50000000|style, uintptr(scaleMain(x)), uintptr(scaleMain(y)), uintptr(scaleMain(width)), uintptr(scaleMain(height)), subscriptionWindow, uintptr(id), instance, 0)
		send(h, 0x30, font, 1)
		styleNativeControl(h, kind)
		return h
	}
	add("STATIC", "Сохранённые подписки", 0, 0, 18, 14, 644, 24, 0)
	subscriptionList = add("LISTBOX", "", 0x211141, 0x200, 18, 43, 644, 159, idSubscriptionList)
	subscriptionUpdateButton = add("BUTTON", "Обновить", 0x1000b, 0, 18, 216, 122, 34, idSubscriptionUpdate)
	subscriptionDeleteButton = add("BUTTON", "Удалить", 0x1000b, 0, 150, 216, 108, 34, idSubscriptionDelete)
	subscriptionDirectButton = add("BUTTON", "Обновить напрямую", 0x1000b, 0, 270, 216, 205, 34, idSubscriptionDirect)
	add("STATIC", "Название", 0, 0, 18, 269, 290, 24, 0)
	subscriptionName = add("EDIT", "", 0x10080, 0x200, 18, 295, 280, 32, 0)
	send(subscriptionName, 0xc5, 80, 0)
	add("STATIC", "HTTPS-ссылка на подписку", 0, 0, 315, 269, 347, 24, 0)
	subscriptionLink = add("EDIT", "", 0x100A0, 0x200, 315, 295, 347, 32, 0)
	send(subscriptionLink, 0xc5, 4096, 0)
	subscriptionNote = add("STATIC", "Ссылка скрыта и хранится вместе с защищёнными профилями.", 0, 0, 18, 348, 644, 54, 0)
	subscriptionAddButton = add("BUTTON", "Добавить подписку", 0x1000b, 0, 18, 418, 190, 36, idSubscriptionAdd)
	add("BUTTON", "Закрыть", 0x1000b, 0, 549, 418, 113, 36, idSubscriptionDone)
	sourceID := subscriptionForProfile(state, globalServer(state))
	if row := sel(idProfiles); controls[idProfiles] != 0 && row >= 0 && row < len(state.Profiles) {
		if highlighted := subscriptionForProfile(state, state.Profiles[row].ID); highlighted != "" {
			sourceID = highlighted
		}
	}
	showSubscriptionList(sourceID)
	return true
}

func openSubscriptions() {
	if subscriptionWindow != 0 || locked || busy {
		return
	}
	if !createSubscriptionsWindow() {
		return
	}
	call("EnableWindow", win, 0)
	call("ShowWindow", subscriptionWindow, 1)
	if len(state.Subscriptions) > 0 {
		call("SetFocus", subscriptionList)
	} else {
		call("SetFocus", subscriptionName)
	}
	var m msg
	for subscriptionWindow != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && m.WParam == 0x1b {
			send(subscriptionWindow, 0x111, idSubscriptionDone, 0)
			continue
		}
		if call("IsDialogMessageW", subscriptionWindow, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	if subscriptionWindow != 0 {
		call("DestroyWindow", subscriptionWindow)
	}
	call("EnableWindow", win, 1)
	call("SetActiveWindow", win)
}
