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
	idSubscriptionsDialog   = 280
	idSubscriptionList      = 281
	idSubscriptionAdd       = 282
	idSubscriptionUpdate    = 283
	idSubscriptionDelete    = 284
	idSubscriptionDone      = 285
	idSubscriptionDirect    = 286
	idSubscriptionEdit      = 287
	idSubscriptionAll       = 288
	idSubscriptionAllDirect = 289
	idSubscriptionCancel    = 290
	wmSubscriptionResult    = 0x805C
)

type subscriptionAction uint8

const (
	subscriptionUpdate subscriptionAction = iota
	subscriptionAdding
	subscriptionEditing
	subscriptionAll
)

type subscriptionResult struct {
	feed subscriptionFeed
	err  error
}

type subscriptionRequest struct {
	action        subscriptionAction
	sources       []Subscription
	original      Subscription
	route         int
	direct        bool
	core          *coreRun
	ctx           context.Context
	result        chan subscriptionResult
	cancel        context.CancelFunc
	serial        uintptr
	index         int
	saved, failed int
	changes       subscriptionChanges
}

type subscriptionPreviewState struct {
	source, original Subscription
	editing          bool
	feed             subscriptionFeed
}

var subscriptionWindow, subscriptionList, subscriptionHeader, subscriptionNameLabel, subscriptionURLLabel uintptr
var subscriptionName, subscriptionLink, subscriptionNote uintptr
var subscriptionAddButton, subscriptionUpdateButton, subscriptionDeleteButton, subscriptionDirectButton uintptr
var subscriptionEditButton, subscriptionAllButton, subscriptionAllDirectButton, subscriptionCancelButton uintptr
var subscriptionWindowClassRegistered bool
var subscriptionWindowGeneration, subscriptionRequestSerial uintptr
var subscriptionActiveRequest *subscriptionRequest
var subscriptionEditor *Subscription
var subscriptionPreview *subscriptionPreviewState

// Injectable only for native control tests. Production always uses the same
// HTTPS validator and captured route.
var fetchSubscriptionForDialog = fetchSubscription

func selectedSubscription() (Subscription, bool) {
	if subscriptionPreview != nil {
		return Subscription{}, false
	}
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
	edit, preview := subscriptionEditor != nil, subscriptionPreview != nil
	var action, all uintptr
	if !edit && !preview {
		if selected {
			action = enabled
		}
		if len(state.Subscriptions) != 0 {
			all = enabled
		}
	}
	for _, h := range []uintptr{subscriptionUpdateButton, subscriptionDeleteButton, subscriptionEditButton} {
		call("EnableWindow", h, action)
	}
	call("EnableWindow", subscriptionAllButton, all)
	var direct, directAll uintptr
	if active != nil || hasJournal() {
		direct, directAll = action, all
	}
	call("EnableWindow", subscriptionDirectButton, direct)
	call("EnableWindow", subscriptionAllDirectButton, directAll)
	call("EnableWindow", subscriptionAddButton, enabled)
	call("EnableWindow", subscriptionName, enabled)
	call("EnableWindow", subscriptionLink, enabled)
	navigation := enabled
	if edit || preview {
		// Editing is tied to the original source ID, not to list selection.
		navigation = 0
	}
	if preview {
		// The preview list is read-only and stays scrollable.
		navigation = 1
	}
	call("EnableWindow", subscriptionList, navigation)
	var cancel uintptr
	if edit || preview || subscriptionActiveRequest != nil {
		cancel = 1
	}
	call("EnableWindow", subscriptionCancelButton, cancel)
}

func setSubscriptionFormMode() {
	preview, editing := subscriptionPreview != nil, subscriptionEditor != nil
	var entry uintptr = 5 // SW_SHOW
	if preview {
		entry = 0 // SW_HIDE
	}
	for _, h := range []uintptr{subscriptionNameLabel, subscriptionURLLabel, subscriptionName, subscriptionLink} {
		call("ShowWindow", h, entry)
	}
	if preview {
		setText(subscriptionHeader, "Предварительный список серверов")
		setText(subscriptionAddButton, "Сохранить")
	} else if editing {
		setText(subscriptionHeader, "Изменение подписки")
		setText(subscriptionURLLabel, "Новая HTTPS-ссылка (пусто – не менять)")
		setText(subscriptionAddButton, "Сохранить изменение")
	} else {
		setText(subscriptionHeader, "Сохранённые подписки")
		setText(subscriptionURLLabel, "HTTPS-ссылка на подписку")
		setText(subscriptionAddButton, "Проверить и добавить…")
	}
	subscriptionButtonState()
}

func showSubscriptionList(selection string) {
	send(subscriptionList, 0x184, 0, 0)
	row := 0
	now := time.Now()
	safe := subscriptionDisplayPrivacy(state.Subscriptions, state.Profiles)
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
		label := fmt.Sprintf("%s · Серверов: %d · %s%s", safe.text(source.Name), count, stamp, suffix)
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

func subscriptionRouteUnchanged(req *subscriptionRequest) bool {
	if req.direct {
		return true // explicit direct is always direct, including during recovery.
	}
	port, err := subscriptionPort(state, active, hasJournal())
	return err == nil && active == req.core && port == req.route
}

func subscriptionSnapshotExists(source Subscription) bool {
	for _, current := range state.Subscriptions {
		if current == source {
			return true
		}
	}
	return false
}

func beginSubscriptionEdit() {
	if locked || busy || subscriptionActiveRequest != nil || subscriptionPreview != nil {
		return
	}
	source, ok := selectedSubscription()
	if !ok {
		return
	}
	subscriptionEditor = &source
	safe := subscriptionDisplayPrivacy(state.Subscriptions, state.Profiles)
	name := safe.text(source.Name)
	if name == inventoryHidden {
		name = "" // never copy a recognized credential into a new edit control.
	}
	setText(subscriptionName, name)
	setText(subscriptionLink, "")
	setText(subscriptionNote, "Текущая ссылка не показывается. Оставьте поле ссылки пустым, чтобы поменять только название.")
	setSubscriptionFormMode()
	call("SetFocus", subscriptionName)
}

func startSubscription(adding, direct bool) {
	if locked || busy || subscriptionActiveRequest != nil || subscriptionPreview != nil {
		return
	}
	if !adding {
		if source, ok := selectedSubscription(); ok && subscriptionEditor == nil {
			startSubscriptionRequest(subscriptionUpdate, []Subscription{source}, Subscription{}, direct)
		}
		return
	}
	if subscriptionEditor != nil {
		original := *subscriptionEditor
		updated, err := editSubscriptionSource(state, original, textOf(subscriptionName), textOf(subscriptionLink))
		if err != nil {
			setText(subscriptionNote, err.Error())
			return
		}
		if updated.URL == original.URL {
			next, err := saveSubscriptionName(state, original, updated)
			if err != nil {
				setText(subscriptionNote, err.Error())
				return
			}
			if updated.Name != original.Name {
				if err := saveState(next); err != nil {
					setText(subscriptionNote, "Не удалось сохранить название. Подписка не изменена.")
					return
				}
				state = next
			}
			resetSubscriptionForm(updated.ID)
			setText(subscriptionNote, "Название сохранено. Ссылка, серверы и текущий сеанс не менялись.")
			return
		}
		startSubscriptionRequest(subscriptionEditing, []Subscription{updated}, original, direct)
		return
	}
	source, err := newSubscription(textOf(subscriptionName), textOf(subscriptionLink))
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
	startSubscriptionRequest(subscriptionAdding, []Subscription{source}, Subscription{}, direct)
}

func startSubscriptionAll(direct bool) {
	if locked || busy || subscriptionEditor != nil || subscriptionPreview != nil || subscriptionActiveRequest != nil || len(state.Subscriptions) == 0 {
		return
	}
	startSubscriptionRequest(subscriptionAll, append([]Subscription(nil), state.Subscriptions...), Subscription{}, direct)
}

func startSubscriptionRequest(action subscriptionAction, sources []Subscription, original Subscription, direct bool) {
	port := 0
	if !direct {
		var err error
		port, err = subscriptionPort(state, active, hasJournal())
		if err != nil {
			detail := err.Error()
			if action == subscriptionAll {
				detail += ". Доступно «Все напрямую»."
			} else if action == subscriptionUpdate {
				detail += ". Доступно «Обновить напрямую»."
			}
			setText(subscriptionNote, detail)
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	subscriptionRequestSerial++
	req := &subscriptionRequest{
		action: action, sources: sources, original: original, route: port, direct: direct, core: active,
		ctx: ctx, result: make(chan subscriptionResult, 1), cancel: cancel, serial: subscriptionRequestSerial,
	}
	subscriptionActiveRequest = req
	subscriptionButtonState()
	launchNextSubscription(req)
}

func launchNextSubscription(req *subscriptionRequest) {
	if req.action == subscriptionAll {
		for req.index < len(req.sources) && !subscriptionSnapshotExists(req.sources[req.index]) {
			req.index++
			req.failed++
		}
		if req.index >= len(req.sources) {
			finishSubscriptionBatch(req, "")
			return
		}
	}
	if !subscriptionRouteUnchanged(req) {
		stopSubscriptionRouteChanged(req)
		return
	}
	route := "по HTTPS напрямую"
	if req.route != 0 {
		route = "через выбранный прокси"
	}
	if req.action == subscriptionAll {
		setText(subscriptionNote, fmt.Sprintf("Подписка %d из %d. Загрузка %s…", req.index+1, len(req.sources), route))
	} else {
		setText(subscriptionNote, "Загрузка "+route+"…")
	}
	h, generation := subscriptionWindow, subscriptionWindowGeneration
	source, fetch := req.sources[req.index], fetchSubscriptionForDialog
	go func() {
		ctx, cancel := context.WithTimeout(req.ctx, subscriptionTimeout)
		defer cancel()
		feed, err := fetch(ctx, source.URL, req.route)
		req.result <- subscriptionResult{feed: feed, err: err}
		call("PostMessageW", h, wmSubscriptionResult, generation, req.serial)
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

func resetSubscriptionForm(selection string) {
	subscriptionPreview, subscriptionEditor = nil, nil
	setText(subscriptionName, "")
	setText(subscriptionLink, "")
	showSubscriptionList(selection)
	setSubscriptionFormMode()
}

func subscriptionResultText(changes subscriptionChanges) string {
	s := changes.summary()
	if changes.retained > 0 {
		s += fmt.Sprintf(" Из прежних записей сохранено: %d.", changes.retained)
	}
	return s
}

func saveRefreshedSubscription(action subscriptionAction, source Subscription, feed subscriptionFeed) (subscriptionChanges, string, error) {
	before := cloneState()
	next, retained, err := applySubscriptionFeed(before, source, feed, time.Now())
	if err != nil {
		return subscriptionChanges{}, "", err
	}
	if err = saveState(next); err != nil {
		return subscriptionChanges{}, "", fmt.Errorf("Не удалось сохранить подписку")
	}
	changes := compareSubscription(before, next, source.ID, feed, retained)
	oldPort, newPort, portChanged := selectedSubscriptionPortChange(before, next, source.ID)
	refreshAfterSubscriptionState(next)
	detail := ""
	if portChanged {
		detail = fmt.Sprintf(" Порт выбранного сервера: %d → %d.", oldPort, newPort)
		if active != nil {
			detail += " Новые параметры вступят в силу при следующем подключении."
		}
	} else if active != nil && action != subscriptionAll {
		detail = " Текущий сеанс не менялся."
	}
	return changes, detail, nil
}

func finishSubscriptionBatch(req *subscriptionRequest, reason string) {
	req.cancel()
	subscriptionActiveRequest = nil
	subscriptionButtonState()
	text := fmt.Sprintf("Подписок обновлено: %d; с ошибкой: %d; не обработано: %d.", req.saved, req.failed, len(req.sources)-req.index)
	if req.saved > 0 {
		text += " " + subscriptionResultText(req.changes)
	}
	if reason != "" {
		text += " " + reason
	}
	setText(subscriptionNote, text)
	log(fmt.Sprintf("Обновление подписок: успешно %d, с ошибкой %d.", req.saved, req.failed))
}

func stopSubscriptionRouteChanged(req *subscriptionRequest) {
	const hint = "Остановлено: первоначальный маршрут изменился. Автоматического перехода напрямую не было."
	if req.action == subscriptionAll {
		finishSubscriptionBatch(req, hint)
		return
	}
	req.cancel()
	subscriptionActiveRequest = nil
	subscriptionButtonState()
	setText(subscriptionNote, hint+" Прежние серверы не изменены.")
}

func showSubscriptionPreview(req *subscriptionRequest, feed subscriptionFeed) {
	pending := &subscriptionPreviewState{
		source: req.sources[0], original: req.original, editing: req.action == subscriptionEditing, feed: feed,
	}
	subscriptionPreview = pending
	send(subscriptionList, 0x184, 0, 0)
	for _, row := range subscriptionPreviewRows(state, pending.source, feed) {
		send(subscriptionList, 0x180, 0, uintptr(unsafe.Pointer(utf(row))))
	}
	setSubscriptionFormMode()
	setText(subscriptionNote, fmt.Sprintf("Поддержано серверов: %d. Пропущено: %d (тип: %d, дубли: %d). До «Сохранить» ничего не записывается.",
		len(feed.profiles), feed.unsupported+feed.duplicates, feed.unsupported, feed.duplicates))
	call("SetFocus", subscriptionList)
}

func commitSubscriptionPreview() {
	pending := subscriptionPreview
	if pending == nil || locked || busy || subscriptionActiveRequest != nil {
		return
	}
	if pending.editing && !subscriptionSnapshotExists(pending.original) {
		setText(subscriptionNote, "Подписка изменилась. Отмените просмотр и выберите её снова.")
		return
	}
	action := subscriptionAdding
	if pending.editing {
		action = subscriptionEditing
	}
	changes, detail, err := saveRefreshedSubscription(action, pending.source, pending.feed)
	if err != nil {
		setText(subscriptionNote, err.Error()+". Прежние серверы не изменены.")
		return
	}
	resetSubscriptionForm(pending.source.ID)
	setText(subscriptionNote, subscriptionResultText(changes)+detail)
	log("Подписка сохранена после предварительного просмотра.")
}

func finishSubscription(generation, serial uintptr) {
	req := subscriptionActiveRequest
	if generation != subscriptionWindowGeneration || req == nil || serial != req.serial {
		return
	}
	var result subscriptionResult
	select {
	case result = <-req.result:
	default:
		return
	}
	if locked || busy || !subscriptionRouteUnchanged(req) {
		stopSubscriptionRouteChanged(req)
		return
	}
	source := req.sources[req.index]
	if req.action == subscriptionAll {
		if result.err != nil || !subscriptionSnapshotExists(source) {
			req.failed++
		} else {
			changes, _, err := saveRefreshedSubscription(req.action, source, result.feed)
			if err != nil {
				req.failed++
			} else {
				req.saved++
				req.changes.add(changes)
				selection, ok := selectedSubscription()
				if ok {
					showSubscriptionList(selection.ID)
				} else {
					showSubscriptionList("")
				}
			}
		}
		req.index++
		launchNextSubscription(req)
		return
	}

	req.cancel()
	subscriptionActiveRequest = nil
	subscriptionButtonState()
	if result.err != nil {
		detail := result.err.Error() + ". Прежние серверы не изменены."
		if req.route > 0 && req.action == subscriptionUpdate {
			detail += " Можно обновить напрямую."
		}
		setText(subscriptionNote, detail)
		return
	}
	if req.action == subscriptionEditing || req.action == subscriptionAdding {
		showSubscriptionPreview(req, result.feed)
		return
	}
	if !subscriptionSnapshotExists(source) {
		setText(subscriptionNote, "Подписка изменилась. Повторите обновление.")
		return
	}
	changes, detail, err := saveRefreshedSubscription(req.action, source, result.feed)
	if err != nil {
		setText(subscriptionNote, err.Error()+". Прежние серверы не изменены.")
		return
	}
	showSubscriptionList(source.ID)
	setText(subscriptionNote, subscriptionResultText(changes)+detail)
	log("Подписка обновлена.")
}

func cancelSubscriptionInteraction() {
	req := subscriptionActiveRequest
	if req != nil {
		if req.action == subscriptionAll {
			finishSubscriptionBatch(req, "Оставшиеся запросы отменены.")
			return
		}
		req.cancel()
		subscriptionActiveRequest = nil
		subscriptionButtonState()
		setText(subscriptionNote, "Запрос отменён. Прежние серверы не изменены.")
		return
	}
	if subscriptionEditor != nil || subscriptionPreview != nil {
		selection := ""
		if subscriptionEditor != nil {
			selection = subscriptionEditor.ID
		}
		resetSubscriptionForm(selection)
		setText(subscriptionNote, "Отменено. Ничего не изменилось.")
	}
}

func deleteSelectedSubscription(h uintptr) {
	if locked || busy || subscriptionEditor != nil || subscriptionPreview != nil || subscriptionActiveRequest != nil {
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
		finishSubscription(w, l)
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
				if subscriptionPreview != nil {
					commitSubscriptionPreview()
				} else {
					startSubscription(true, false)
				}
			}
		case idSubscriptionUpdate:
			if w>>16 == 0 {
				startSubscription(false, false)
			}
		case idSubscriptionDirect:
			if w>>16 == 0 {
				startSubscription(false, true)
			}
		case idSubscriptionEdit:
			if w>>16 == 0 {
				beginSubscriptionEdit()
			}
		case idSubscriptionAll, idSubscriptionAllDirect:
			if w>>16 == 0 {
				startSubscriptionAll(int(w&0xffff) == idSubscriptionAllDirect)
			}
		case idSubscriptionCancel:
			if w>>16 == 0 {
				cancelSubscriptionInteraction()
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
		subscriptionEditor, subscriptionPreview = nil, nil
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
	frame.right, frame.bottom = int32(scaleMain(700)), int32(scaleMain(525))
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
	subscriptionHeader = add("STATIC", "Сохранённые подписки", 0, 0, 18, 14, 664, 24, 0)
	subscriptionList = add("LISTBOX", "", 0x211141, 0x200, 18, 43, 664, 170, idSubscriptionList)
	subscriptionUpdateButton = add("BUTTON", "Обновить", 0x1000b, 0, 18, 225, 126, 34, idSubscriptionUpdate)
	subscriptionEditButton = add("BUTTON", "Изменить…", 0x1000b, 0, 156, 225, 126, 34, idSubscriptionEdit)
	subscriptionDeleteButton = add("BUTTON", "Удалить", 0x1000b, 0, 294, 225, 104, 34, idSubscriptionDelete)
	subscriptionDirectButton = add("BUTTON", "Обновить напрямую", 0x1000b, 0, 410, 225, 220, 34, idSubscriptionDirect)
	subscriptionAllButton = add("BUTTON", "Обновить все", 0x1000b, 0, 18, 269, 166, 34, idSubscriptionAll)
	subscriptionAllDirectButton = add("BUTTON", "Все напрямую", 0x1000b, 0, 196, 269, 190, 34, idSubscriptionAllDirect)
	subscriptionNameLabel = add("STATIC", "Название", 0, 0, 18, 315, 290, 24, 0)
	subscriptionName = add("EDIT", "", 0x10080, 0x200, 18, 341, 280, 32, 0)
	send(subscriptionName, 0xc5, 80, 0)
	subscriptionURLLabel = add("STATIC", "HTTPS-ссылка на подписку", 0, 0, 315, 315, 367, 24, 0)
	subscriptionLink = add("EDIT", "", 0x100A0, 0x200, 315, 341, 367, 32, 0)
	send(subscriptionLink, 0xc5, 4096, 0)
	subscriptionNote = add("STATIC", "Ссылка скрыта и хранится вместе с защищёнными профилями.", 0, 0, 18, 384, 664, 76, 0)
	subscriptionAddButton = add("BUTTON", "Проверить и добавить…", 0x1000b, 0, 18, 472, 252, 36, idSubscriptionAdd)
	subscriptionCancelButton = add("BUTTON", "Отменить", 0x1000b, 0, 431, 472, 116, 36, idSubscriptionCancel)
	add("BUTTON", "Закрыть", 0x1000b, 0, 559, 472, 123, 36, idSubscriptionDone)
	sourceID := subscriptionForProfile(state, globalServer(state))
	if row := sel(idProfiles); controls[idProfiles] != 0 && row >= 0 && row < len(state.Profiles) {
		if highlighted := subscriptionForProfile(state, state.Profiles[row].ID); highlighted != "" {
			sourceID = highlighted
		}
	}
	showSubscriptionList(sourceID)
	setSubscriptionFormMode()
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
