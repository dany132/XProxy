//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var gdi = syscall.NewLazyDLL("gdi32.dll")
var comdlg = syscall.NewLazyDLL("comdlg32.dll")
var win, font, actionFont, headerButtonFont, windowBrush, panelBrush, journalBrush, appIcon, smallAppIcon uintptr
var controls = map[int]uintptr{}
var mainMutedLabels map[uintptr]bool
var interactive []int
var state State
var active *coreRun
var busy bool
var locked bool
var settingsCheckpointBlocked bool
var exitRequested bool
var results = make(chan taskResult, 1)

type taskResult struct {
	portableChecked      bool
	msg                  string
	err                  error
	run                  *coreRun
	stopped              bool
	siteRecoveryNeeded   bool
	close                bool
	newState             *State
	startup              *startupDisplayState
	selectPath           string
	programPaths         programRulePaths
	componentResumeReady bool
}

const (
	idLink     = 101
	idProfiles = 102
	idRules    = 103
	idStatus   = 105
	idLog      = 106
	idAdd      = 201
	idRemove   = 202
	idBrowse   = 203
	idDelRule  = 205
	idTest     = 206
	idStart    = 208
	idStop     = 209
	idHelp     = 212
	idSwitch   = 213
	idSpeed    = 214
	idImport   = 215
	idExport   = 216
	idRunning  = 217
	idCheckAll = 223
	wmResult   = 0x8001
)

type wndClass struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	SmallIcon                          uintptr
}
type point struct{ X, Y int32 }
type windowRect struct{ left, top, right, bottom int32 }
type drawItem struct {
	controlType, id, item, action, state uint32
	window, dc                           uintptr
	rect                                 windowRect
	data                                 uintptr
}
type msg struct {
	Hwnd           uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Pt             point
	Private        uint32
}

//go:uintptrescapes
func call(n string, a ...uintptr) uintptr { r, _, _ := user.NewProc(n).Call(a...); return r }
func message(text string, flags uintptr) uintptr {
	return call("MessageBoxW", win, uintptr(unsafe.Pointer(utf(text))), uintptr(unsafe.Pointer(utf("XProxy "+appVersion))), flags)
}
func textOf(h uintptr) string {
	n := call("GetWindowTextLengthW", h)
	if n > 65536 {
		n = 65536
	}
	b := make([]uint16, n+1)
	call("GetWindowTextW", h, uintptr(unsafe.Pointer(&b[0])), n+1)
	return syscall.UTF16ToString(b)
}
func setText(h uintptr, s string) { call("SetWindowTextW", h, uintptr(unsafe.Pointer(utf(s)))) }

//go:uintptrescapes
func send(h, m, w, l uintptr) uintptr { return call("SendMessageW", h, m, w, l) }
func ctrl(class, s string, style, ex uintptr, x, y, w, h, id int) uintptr {
	v := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(s))), 0x50000000|style, uintptr(scaleMain(x)), uintptr(scaleMain(y)), uintptr(scaleMain(w)), uintptr(scaleMain(h)), win, uintptr(id), 0, 0)
	if v == 0 {
		panic("CreateWindowExW failed: " + class)
	}
	send(v, 0x30, font, 1)
	styleNativeControl(v, class)
	if id != 0 {
		controls[id] = v
	}
	if mainLayoutCollecting {
		mainLayoutItems = append(mainLayoutItems, mainLayoutItem{v, id, x, y, w, h})
	}
	return v
}
func label(s string, x, y, w, h int) { ctrl("STATIC", s, 0, 0, x, y, w, h, 0) }
func button(s string, x, y, w, h, id int) {
	hwnd := ctrl("BUTTON", s, 0x1000b, 0, x, y, w, h, id)
	buttonFont := actionFont
	if dashboardUsesFooterFont(id) {
		buttonFont = mainFonts[2]
	}
	send(hwnd, 0x30, buttonFont, 1)
	interactive = append(interactive, id)
}
func makeUI() {
	mainLayoutItems = nil
	mainLayoutWidth, mainLayoutHeight, mainColumnExtra = 0, 0, 0
	mainLayoutCollecting = true
	programSearchOpen = false
	initMainFonts()
	mainMutedLabels = make(map[uintptr]bool)
	mainSurfaceLabels = make(map[uintptr]bool)
	mainSiteLabels = make(map[uintptr]bool)
	if mainSiteBrush == 0 {
		mainSiteBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(siteCardColor)
	}
	small, section := mainFonts[2], mainFonts[3]
	surfaceLabel := func(s string, x, y, w, h int, f uintptr, muted bool) uintptr {
		a := ctrl("STATIC", s, 0x4000, 0, x, y, w, h, 0) // SS_ENDELLIPSIS
		send(a, 0x30, f, 1)
		mainSurfaceLabels[a] = true
		if muted {
			mainMutedLabels[a] = true
		}
		return a
	}
	dashboardShowSites, dashboardSiteRows = false, nil
	statusHandle := ctrl("STATIC", dashboardStatusDisconnected, 0x4000, 0, 87, 42, 218, 34, idStatus)
	send(statusHandle, 0x30, mainFonts[4], 1)
	mainSurfaceLabels[statusHandle] = true
	dashboardConnectHint = surfaceLabel("", 87, 77, 218, 18, small, true)
	dashboardServerCaption = surfaceLabel("ВЫБРАННЫЙ СЕРВЕР", 334, 40, 172, 18, small, true)
	dashboardServerName = surfaceLabel("Не выбран", 334, 61, 171, 24, mainFonts[5], false)
	dashboardRouteCaption = surfaceLabel("НАСТРОЕННЫЕ ПРАВИЛА", 539, 40, 175, 18, small, true)
	dashboardRouteCounts = surfaceLabel("", 539, 62, 187, 23, small, false)
	button("Настройки", 872, 40, 40, 36, idSettings)
	button("Подключить", 730, 39, 130, 38, idStart)
	button("Отключить", 730, 39, 130, 38, idStop)
	setMainButtonVisible(controls[idStop], false)

	surfaceLabel("Серверы", serverTitleX, 133, 95, 28, section, false)
	button("Добавить сервер", dashboardServerEdge-166, 130, 148, 34, idAdd)
	profiles := ctrl("LISTBOX", "", 0x00210151, 0, serverListX, serverListY, serverListWidth, serverListHeight, idProfiles)
	send(profiles, 0x1a0, 0, uintptr(scaleMain(dashboardServerRowHeight)))
	const switchX = dashboardLeftEdge + dashboardServerFooterPad
	button("Выбрать", switchX, dashboardFooterY, dashboardSwitchWidth, dashboardFooterHeight, idSwitch)
	button("Удалить", switchX+dashboardSwitchWidth+dashboardFooterGap, dashboardFooterY, dashboardRemoveWidth, dashboardFooterHeight, idRemove)
	const allX = dashboardServerEdge - dashboardServerFooterPad - dashboardCheckAllWidth
	const speedX = allX - dashboardFooterGap - dashboardSpeedWidth
	const httpsX = speedX - dashboardFooterGap - dashboardHTTPSWidth
	const tcpX = httpsX - dashboardFooterGap - dashboardTCPWidth
	button("TCP-пинг", tcpX, dashboardFooterY, dashboardTCPWidth, dashboardFooterHeight, idTCP)
	button("GET-пинг", httpsX, dashboardFooterY, dashboardHTTPSWidth, dashboardFooterHeight, idTest)
	button("Скорость", speedX, dashboardFooterY, dashboardSpeedWidth, dashboardFooterHeight, idSpeed)
	button("Проверить всё", allX, dashboardFooterY, dashboardCheckAllWidth, dashboardFooterHeight, idCheckAll)

	surfaceLabel("Правила", dashboardRuleBody, 133, 150, 28, section, false)
	button("Программы · 0", dashboardRuleBody-4, 170, 142, 32, idProgramTab)
	button("Сайты · 0", dashboardRuleBody+144, 170, 97, 32, idSitesTab)
	programCount = surfaceLabel("Исполняемый файл", dashboardRuleBody, 218, 151, 23, small, true)
	mainRuleLabel = surfaceLabel("Путь", dashboardRuleBody+programPathColumn, 218, 100, 23, small, true)
	ctrl("EDIT", "", 0x10080, 0x200, dashboardRuleBody, 214, 909-dashboardRuleBody, 28, idProgramSearch)
	setupProgramSearch()
	call("ShowWindow", controls[idProgramSearch], 0)
	programs := ctrl("LISTBOX", "", 0x00210151, 0, programTableX, 247, 920-programTableX, 186, idRules)
	send(programs, 0x1a0, 0, uintptr(scaleMain(dashboardProgramRowHeight)))
	sites := ctrl("LISTBOX", "", 0x00210151, 0, programTableX, 247, 920-programTableX, 186, idSiteRuleList)
	send(sites, 0x1a0, 0, uintptr(scaleMain(dashboardProgramRowHeight)))
	setMainButtonVisible(sites, false)
	const ruleActionStep = dashboardRuleActionWidth + dashboardRuleActionGap
	const ruleFooterX = dashboardRuleEdge + dashboardRuleFooterPad
	button("Из файла", ruleFooterX, dashboardFooterY, dashboardRuleActionWidth, dashboardFooterHeight, idBrowse)
	button("Из запущенных", ruleFooterX+ruleActionStep, dashboardFooterY, dashboardRuleActionWidth, dashboardFooterHeight, idRunning)
	button("Удалить", dashboardEndX-dashboardRuleFooterPad-dashboardRuleActionWidth, dashboardFooterY, dashboardRuleActionWidth, dashboardFooterHeight, idDelRule)
	button("Настроить сайты", ruleFooterX, dashboardFooterY, 149, dashboardFooterHeight, idSitesInMain)
	setMainButtonVisible(controls[idSitesInMain], false)
	surfaceLabel("Журнал", journalTextX, journalTitleY, 170, journalTitleH, section, false)
	button("Все события", 774, dashboardJournalY+8, 138, 30, idJournalFilter)
	createJournal()
	mainLayoutCollecting = false
	layoutMainWindow(win)
	updateSiteCard()
}

func mainWindowTitle() string { return "XProxy " + appVersion }
func uiFont(size, weight uintptr) uintptr {
	h, _, _ := gdi.NewProc("CreateFontW").Call(^size+1, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf("Segoe UI"))))
	return h
}
func drawAction(d *drawItem) {
	drawButtonBuffered(d, func(d *drawItem) {
		label := textOf(d.window)
		colors := actionColors(d.id, d.state, d.id == idStop && d.window == controls[idStop], d.window == controls[idAdd] || d.window == controls[idSettings])
		s := func(px int) int32 { return int32(scaleMain(px)) }
		gdi.NewProc("SetBkMode").Call(d.dc, 1)
		buttonFont := actionFont
		if d.window != 0 {
			if native := send(d.window, 0x31, 0, 0); native != 0 {
				buttonFont = native
			}
		}
		if d.window != 0 && (d.window == controls[idStart] || d.window == controls[idStop]) && mainFonts[5] != 0 {
			buttonFont = mainFonts[5]
		}
		old, _, _ := gdi.NewProc("SelectObject").Call(d.dc, buttonFont)
		defer gdi.NewProc("SelectObject").Call(d.dc, old)
		if d.id == idProgramTab || d.id == idSitesTab {
			drawGraphiteTab(d, label)
			return
		}
		buttonFrame(d, colors, s)
		if d.id == idSettings && d.window == controls[idSettings] && d.window != 0 {
			drawDashboardSettingsGear(d.dc, (d.rect.left+d.rect.right)/2, (d.rect.top+d.rect.bottom)/2, colors.text, colors.fill)
			return
		}
		gdi.NewProc("SetTextColor").Call(d.dc, colors.text)
		r := d.rect
		inset := s(5)
		if dashboardUsesFooterFont(int(d.id)) {
			inset = s(dashboardFooterTextInset)
		}
		r.left, r.right = r.left+inset, r.right-inset
		call("DrawTextW", d.dc, uintptr(unsafe.Pointer(utf(label))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8825)
	})
}
func sel(id int) int { return int(int32(send(controls[id], 0x188, 0, 0))) }
func fill(id int, rows []string, index int) {
	h := controls[id]
	send(h, 0x184, 0, 0)
	for _, v := range rows {
		send(h, 0x180, 0, uintptr(unsafe.Pointer(utf(v))))
	}
	if index >= 0 && index < len(rows) {
		send(h, 0x186, uintptr(index), 0)
	}
}
func refresh() {
	refreshWithServerRow(sel(idProfiles))
}
func refreshWithServerRow(i int) {
	keep := previousVisibleRulePath()
	if active == nil || !active.alive() {
		displayedRulePaths = resolveStateProgramRules(state, windowsProgramRuleResolver())
	}
	if (i < 0 || i >= len(state.Profiles)) && len(state.Profiles) > 0 {
		i = 0
		for index, profile := range state.Profiles {
			if profile.ID == globalServer(state) {
				i = index
				break
			}
		}
	}
	a := []string{}
	selectedID := globalServer(state)
	for _, p := range state.Profiles {
		row := fmt.Sprintf("%s    |    %s    |    %s:%d", p.Name, p.Kind, p.Host, p.Port)
		if p.ID == selectedID {
			row = "Выбранный сервер: " + row // Native list accessibility text only; drawing uses the accent fill.
		}
		a = append(a, row)
	}
	fill(idProfiles, a, i)
	invalidateServerTableHeader()
	rebuildProgramList(keep, true)
	status()
}
func hasJournal() bool {
	if !runtimeWorkspaceReadable() {
		return hasBrowserProxyJournal()
	}
	_, e := os.Stat(journalPath())
	return !os.IsNotExist(e) || hasBrowserProxyJournal()
}

// The badge describes this application's active routing session, not a
// successful request to a remote test endpoint. Keep health checks separate.
func dashboardSessionActive() bool {
	r := active
	return !locked && r != nil && r.alive() && !r.updateResumeFailed && componentWarning == "" &&
		(!activeBrowserLease.failed(r) || len(state.Rules) != 0)
}
func status() {
	recovery := hasJournal()
	updateDashboardStatus(dashboardSessionActive())
	updateSiteCard()
	startHint := ""
	if active == nil {
		startHint = dashboardConnectBlockHint(state, busy, locked, recovery)
	}
	if settingsCheckpointBlocked {
		startHint = "Только просмотр · см. журнал"
	}
	setDashboardText(dashboardConnectHint, startHint)
	setMainButtonVisible(controls[idStart], active == nil && !recovery)
	setMainButtonVisible(controls[idStop], active != nil || recovery)
	profile, rule := sel(idProfiles), selectedRuleIndex()
	hasSelection := profile >= 0 && profile < len(state.Profiles)
	hasRule := rule >= 0 && rule < len(state.Rules)
	canSwitch := hasSelection && globalServer(state) != state.Profiles[profile].ID
	for _, i := range interactive {
		enable := !busy && !locked
		if i == idHelp || i == idSettings {
			enable = true
		}
		if i == idStop {
			enable = !settingsCheckpointBlocked && (!busy || siteApplyCancel != nil && !siteApplyStopRequested) && (active != nil || recovery)
		}
		switch i {
		case idTCP, idTest, idSpeed:
			enable = enable && hasSelection
		case idCheckAll, idServerCheckMenu:
			enable = enable && len(state.Profiles) > 0
		case idRemove:
			enable = enable && hasSelection && canRemoveDashboardProfile(state.Profiles[profile].ID, recovery)
		case idDelRule:
			enable = enable && hasRule
		case idBrowse, idRunning:
			enable = enable && hasSelection && !(active != nil && active.sitePort != 0 && len(state.Rules) == 0)
		case idSwitch:
			enable = enable && canSwitch
		}
		if i != idStop && i != idHelp && i != idSettings && i != idServerCheckMenu && i != idTCP && i != idTest && i != idSpeed && i != idCheckAll && i != idSitesInMain && (active != nil || recovery) {
			enable = enable && (i == idSwitch || i == idAdd || i == idExport || i == idBrowse || i == idRunning || i == idDelRule || i == idRemove)
			enable = enable && !busy && !locked && active != nil && active.alive()
		}
		if i == idStart {
			enable = active == nil && startHint == ""
		}
		if i == idProgramTab || i == idSitesTab || i == idJournalFilter {
			enable = true
		}
		var e uintptr
		if enable {
			e = 1
		}
		call("EnableWindow", controls[i], e)
	}
}
func task(f func() taskResult) {
	if busy || appLegacyCleanupExitRequested {
		return
	}
	busy = true
	activeRouteProbe.pause()
	activeBrowserLease.step(time.Now(), nil, false, nil)
	status()
	go func() { r := f(); results <- r; call("PostMessageW", win, wmResult, 0, 0) }()
}
func save(s State) bool {
	if e := saveState(s); e != nil {
		message("Не удалось сохранить профили: "+e.Error(), 0x10)
		return false
	}
	state = s
	refresh()
	return true
}
func chosen() (Profile, bool) {
	i := sel(idProfiles)
	if i < 0 || i >= len(state.Profiles) {
		message("Выберите сервер в списке.", 0x30)
		return Profile{}, false
	}
	return state.Profiles[i], true
}
func confirm(s string) bool { return message(s, 0x24) == 6 }
func cloneState() State {
	next := state
	next.Profiles = append([]Profile(nil), state.Profiles...)
	next.Rules = append([]Rule(nil), state.Rules...)
	next.Subscriptions = append([]Subscription(nil), state.Subscriptions...)
	next.Sites.Categories = append([]string(nil), state.Sites.Categories...)
	next.Sites.Domains = append([]string(nil), state.Sites.Domains...)
	next.Sites.IPGroups = append([]string(nil), state.Sites.IPGroups...)
	return next
}
func installedRulePath(path string) bool {
	if f, err := os.Stat(path); err == nil && f.Mode().IsRegular() {
		return true
	}
	return false
}

type openFile struct {
	Size                         uint32
	Owner, Instance              uintptr
	Filter, CustomFilter         *uint16
	MaxCustomFilter, FilterIndex uint32
	File                         *uint16
	MaxFile                      uint32
	FileTitle                    *uint16
	MaxFileTitle                 uint32
	InitialDir, Title            *uint16
	Flags                        uint32
	FileOffset, FileExtension    uint16
	DefExt                       *uint16
	CustData, Hook               uintptr
	Template                     *uint16
	Reserved                     uintptr
	Reserved2, FlagsEx           uint32
}

func browse() string {
	f := make([]uint16, 32768)
	filter := []uint16{'E', 'X', 'E', ' ', '(', '*', '.', 'e', 'x', 'e', ')', 0, '*', '.', 'e', 'x', 'e', 0, 0}
	o := openFile{Owner: win, Filter: &filter[0], File: &f[0], MaxFile: uint32(len(f)), Title: utf("Выберите исполняемый файл программы"), Flags: 0x1000 | 0x800 | 0x8 | 0x80000}
	o.Size = uint32(unsafe.Sizeof(o))
	r, _, _ := comdlg.NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&o)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(f)
}
func stopCurrentSession(r *coreRun, closeApp bool) taskResult {
	if e := recoverSession(); e != nil {
		r.recordDiagnostic(diagRecoveryFailed, diagUnknown, diagNoTransport, diagRouteUnknown)
		return taskResult{err: e, siteRecoveryNeeded: r != nil}
	}
	if r != nil {
		r.stop()
	}
	cleanupRuntime()
	return taskResult{msg: "Фильтр остановлен; исходная конфигурация восстановлена", stopped: true, close: closeApp}
}
func finishStop(closeApp bool) {
	if siteApplyCancel != nil {
		siteApplyStopRequested = true
		siteApplyCancel()
		status()
		return
	}
	if appUpdateDownloadCancel != nil {
		appUpdateDownloadCancel()
	}
	r := active
	task(func() taskResult { return stopCurrentSession(r, closeApp) })
}
func exitApp() {
	if siteApplyCancel != nil {
		exitRequested = true
		finishStop(false)
		return
	}
	if appUpdateDownloadCancel != nil {
		exitRequested = true
		appUpdateDownloadCancel()
		return
	}
	if busy || pendingUpdateStartupCopy.pending() {
		exitRequested = true
		return
	}
	exitRequested = false
	if settingsCheckpointBlocked {
		call("DestroyWindow", win)
		return
	}
	if active != nil || hasJournal() {
		finishStop(true)
		return
	}
	call("DestroyWindow", win)
}
func changeServer() {
	p, ok := chosen()
	if !ok || globalServer(state) == p.ID {
		return
	}
	applyRuleState(withGlobalServer(cloneState(), p.ID), "Сервер для всех программ: "+p.Name, "")
}
func selectRule(path string) {
	if path == "" {
		return
	}
	for i, r := range displayedPrograms {
		if strings.EqualFold(r.rulePath, path) || strings.EqualFold(r.path, path) {
			send(controls[idRules], 0x186, uintptr(i), 0)
			return
		}
	}
	if h := controls[idProgramSearch]; h != 0 && textOf(h) != "" {
		setText(h, "")
		rebuildProgramList(path, true)
	}
}

func applyRuleState(next State, msg, path string) {
	next, _ = windowsProgramRuleResolver().withConfirmedPackageIdentities(next)
	if active == nil {
		if !hasJournal() && save(next) {
			selectRule(path)
			status()
			log(msg)
		}
		return
	}
	if !canEditSiteRules() {
		return
	}
	startProgramRuleApply(active, cloneState(), next, msg, path)
}

func deleteServerPrompt(s State, serverID string) string {
	if globalServer(s) != serverID {
		return "Удалить сервер? Правила останутся без изменений."
	}
	for _, p := range s.Profiles {
		if p.ID != serverID {
			return "Удалить сервер? Правила сохранятся. Для подключения будет выбран первый из оставшихся серверов."
		}
	}
	return "Удалить сервер? Правила сохранятся, но для подключения нужно будет добавить сервер."
}

func handle(id int) {
	if appLegacyCleanupExitRequested {
		return
	}
	switch id {
	case idProgramTab, idSitesTab:
		updateDashboardTabs(id == idSitesTab, true)
		return
	case idJournalFilter:
		cycleJournalFilter()
		return
	}
	if busy && id != idSettings && id != idHelp && !(id == idStop && siteApplyCancel != nil) {
		return
	}
	if settingsCheckpointBlocked && id != idExport && id != idSettings && id != idHelp {
		return
	}
	if locked && id != idHelp && id != idStop && id != idSettings && !(settingsCheckpointBlocked && id == idExport) {
		return
	}
	if active != nil || hasJournal() {
		switch id {
		case idStop, idServerCheckMenu, idTCP, idTest, idSpeed, idCheckAll, idHelp, idSwitch, idAdd, idRemove, idExport, idSettings, idBrowse, idRunning, idDelRule, idSitesInMain:
		default:
			return
		}
	}
	switch id {
	case idAdd:
		openAddServer()
	case idSitesInMain:
		openSiteRules()
	case idRemove:
		current := func() (State, string, bool) {
			i := sel(idProfiles)
			if i < 0 || i >= len(state.Profiles) {
				return state, "", false
			}
			id := state.Profiles[i].ID
			return state, id, canRemoveDashboardProfile(id, hasJournal())
		}
		if removeConfirmedProfile(current, confirm, save) {
			log("Профиль удалён")
		}
	case idBrowse, idRunning:
		if active != nil && active.sitePort != 0 && len(state.Rules) == 0 {
			return
		}
		profile, ok := serverForNewProgramRule(state, sel(idProfiles))
		if !ok {
			message("Сначала выберите сервер.", 0x30)
			return
		}
		pick := browse
		if id == idRunning {
			pick = chooseRunningExe
		}
		path := pick()
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		if err := validateProgramRuleExecutable(path, ownExe); err != nil {
			message(err.Error(), 0x30)
			return
		}
		fi, e := os.Stat(path)
		if e != nil || fi.IsDir() {
			message("EXE-файл не найден.", 0x30)
			return
		}
		s := cloneState()
		found := false

		resolved := resolveStateProgramRules(s, windowsProgramRuleResolver())
		selected := selectedRuleIndex()
		for i, r := range s.Rules {
			if strings.EqualFold(r.Path, path) || strings.EqualFold(resolved.lookup(r.Path).path, path) {
				s.Rules[i].ProfileID = profile.ID
				found = true
				break
			}
		}
		// A rule without a confirmed executable can be repaired in place,
		// but selecting another running program is not consent to overwrite it.
		if !found && selected >= 0 && selected < len(s.Rules) {
			r := s.Rules[selected]
			if r.ProfileID == profile.ID && resolved.lookup(r.Path).path == "" {
				choice := message("У выбранного правила не подтверждён путь:\n"+r.Path+
					"\n\nНовый EXE:\n"+path+"\n\n«Да» — заменить путь правила. «Нет» — добавить отдельное правило.", 0x23)
				switch choice {
				case 6: // IDYES
					s.Rules[selected] = Rule{path, profile.ID}
					found = true
				case 7: // IDNO
					// Keep the existing rule and create a separate entry below.
				default:
					return
				}
			}
		}
		if !found {
			s.Rules = append(s.Rules, Rule{path, profile.ID})
		}
		s = withGlobalServer(s, profile.ID)
		if slices.Equal(s.Rules, state.Rules) {
			if active == nil {
				displayedRulePaths = resolved
				rebuildProgramList(previousVisibleRulePath(), true)
			}
			selectRule(path)
			status()
			return
		}
		applyRuleState(s, "Добавлена программа: "+filepath.Base(path)+" → "+profile.Name, path)
	case idDelRule:
		i := selectedRuleIndex()
		if i < 0 || i >= len(state.Rules) {
			message("Выберите правило.", 0x30)
			return
		}
		s := cloneState()
		name := filepath.Base(s.Rules[i].Path)
		s.Rules = append(s.Rules[:i], s.Rules[i+1:]...)
		applyRuleState(s, "Удалена программа: "+name, "")
	case idTCP, idTest, idSpeed, idCheckAll, idServerCheckMenu:
		if id == idServerCheckMenu {
			openServerCheckMenu()
		} else {
			probeServers(id)
		}
	case idSwitch:
		changeServer()
	case idImport, idExport:
		transferSettings(id == idExport)
	case idSettings:
		settingsMenu()
	case idHelp:
		message("Добавьте ссылки, выберите сервер и добавьте EXE из файла или запущенных программ. Поиск по списку: Ctrl+F; закрыть и сбросить: Esc. Чтобы поменять сервер для всего списка, выберите его и нажмите «Выбрать». При добавлении или удалении программы XProxy сам переподключает фильтр.\n\nПункты TCP-пинг, GET-пинг и «Скорость загрузки» в меню «Проверки» проверяют только выделенную строку. Рабочее соединение не переключается. GET-пинг отправляет запрос через прокси и измеряет время до ответа. «Проверить всё» запускает все три проверки для каждого сервера. Замер загрузки использует до 100 МБ на сервер. Правой кнопкой на «Скорость» выберите 5, 25 или 100 МБ. Esc останавливает проверку. Журнал показывает адреса запросов и ошибки соединения. «Экспорт настроек» сохраняет серверы и их подключения, подписки, правила программ и сайтов, выбранный сервер в файл .xproxy. Данные доступа в этом файле не зашифрованы. «Импорт настроек» также открывает прежние .xproxy и списки JSON для восстановления правил. Открывайте только доверенные файлы.\n\nПри запуске настройки открываются локально. При нажатии «Подключить» или заранее включённом автоподключении могут потребоваться Xray, ProxiFyre 2.11.0, драйвер и библиотеки: XProxy получает только необходимые проверенные версии с сайтов издателей. Для загрузки недостающих компонентов нужен интернет.\n\nSOCKS5: socks5://user:password@host:1080#Name\n\nПеред подключением закройте другие программы перехвата трафика. DNS и ICMP могут идти напрямую. Kill Switch отсутствует.\n\nЕсли правила сайтов работают в Edge, но не в Chrome, проверьте расширения, которые задают собственный прокси (например, SmartProxy). Они могут переопределять параметры Windows."+releaseNoticeSummary(), 0x40)
	case idStart:
		if err := requireRuntimeWorkspace(); err != nil {
			err = repairRuntimeWorkspaceWithConsent(func() bool {
				return confirm("Обнаружена штатная рабочая папка старого XProxy. Чтобы подключиться, потребуется убрать её прежнее разрешение полного доступа для текущей учётной записи. Прежний выбор Xray будет сохранён отдельно, запуск продолжится на проверенной базовой версии. Права SYSTEM и «Администраторов» сохранятся. Файлы и профили не удаляются. Продолжить?")
			})
			if err != nil {
				if !errors.Is(err, errRuntimeWorkspaceRepairCancelled) {
					journalLine(err.Error(), true)
					message(err.Error(), 0x30)
				}
				return
			}
		}
		if anyFilterComponentUpdatePending() {
			task(func() taskResult {
				if err := recoverPendingFilterComponentUpdates(); err != nil {
					return taskResult{err: fmt.Errorf("не удалось завершить восстановление ProxiFyre: %w", err)}
				}
				return taskResult{msg: "Обновление ProxiFyre восстановлено. Нажмите «Подключить» ещё раз."}
			})
			return
		}
		if len(state.Rules) == 0 && state.Sites.Enabled {
			s := cloneState()
			task(func() taskResult { return startConnections(s, false) })
			return
		}
		components, err := readFilterCheck()
		if err != nil {
			message(err.Error(), 0x10)
			return
		}
		repairFilter, err := filterConnectRepairPlan(components)
		if err != nil {
			journalLine("ProxiFyre не готов: "+err.Error(), true)
			message(err.Error(), 0x10)
			return
		}
		disabled := components.disabledNames()
		if len(disabled) != 0 && !confirm("Отключены компоненты: "+strings.Join(disabled, ", ")+". Включить их для подключения XProxy?") {
			return
		}
		if repairFilter {
			if !confirm("Файлы штатного ProxiFyre отсутствуют или повреждены. Восстановить проверенную версию " + embeddedFilterVersion + " и затем подключиться? Прежняя папка, если она есть, будет сохранена. Если права защищённой папки XProxy настроены по известной старой схеме, снимем старое прямое разрешение полного доступа для текущей учётной записи; права SYSTEM и «Администраторы» сохранятся.") {
				return
			}
		} else if !components.filterPresent || !components.driverPresent {
			prompt := "XProxy настроит сетевой фильтр. Если необходимых пакетов, драйвера или системных библиотек нет, XProxy загрузит их с сайтов издателей. Продолжить?"
			if len(embeddedPrerequisite(true)) != 0 {
				prompt = "XProxy настроит встроенный сетевой фильтр и при необходимости установит драйвер и системные библиотеки из EXE. Продолжить?"
			}
			if !confirm(prompt) {
				return
			}
		}
		s := cloneState()
		task(func() taskResult {
			if appLocalManualRelease && len(s.Rules) != 0 {
				root, err := managedFilterRoot()
				if err != nil {
					return taskResult{err: err}
				}
				if !components.filterPresent || ownsBootstrapFilter(root, components.filter) {
					// The Connect action and the existing prompts authorize only
					// verified dependencies for this owned managed filter.
					if len(disabled) != 0 {
						if err := repairDisabledComponents(); err != nil {
							return taskResult{err: err}
						}
					}
					notice := ""
					if err := portableSetup(&notice); err != nil {
						return taskResult{err: fmt.Errorf("Подготовка компонентов: %w", err)}
					}
					return startConnections(s, true)
				}
			}
			if repairFilter {
				if err := repairManagedFilterBootstrap(context.Background(), components.filter); err != nil {
					return taskResult{err: fmt.Errorf("Не удалось восстановить штатный ProxiFyre: %w", err)}
				}
			}
			if len(disabled) != 0 {
				if err := repairDisabledComponents(); err != nil {
					return taskResult{err: err}
				}
			}
			return startConnections(s, components.filterPresent)
		})
	case idStop:
		finishStop(false)
	}
}
func startConnectionsCore(s State, installed bool) taskResult {
	return startConnectionsCoreMode(s, installed, false, nil)
}
func startConnectionsCoreMode(s State, installed, existingOnly bool, filter *appUpdateFilterBaseline) (result taskResult) {
	if err := requireRuntimeWorkspace(); err != nil {
		return taskResult{err: err}
	}
	incident := newDiagIncident()
	failure := func(kind diagKind) { recordDiagnostic(kind, diagUnknown, diagNoTransport, incident) }
	s = withGlobalServer(s, globalServer(s))
	if !s.hasRoutes() {
		return taskResult{err: fmt.Errorf("Нет правил программ или сайтов")}
	}
	if s.SelectedProfileID == "" {
		return taskResult{err: fmt.Errorf("Сначала выберите сервер")}
	}
	if len(s.Rules) == 0 {
		r, _, e := startCoreWithMode(s, []string{s.SelectedProfileID}, incident, existingOnly)
		if e != nil {
			failure(diagXrayStartup)
			return taskResult{err: e}
		}
		msg := "Правила сайтов активны. Настройте браузер на локальный HTTP-прокси вручную."
		if r.updateFallback != "" {
			msg = "Новый Xray " + r.updateFallback + " не прошёл запуск. Сайты подключены на встроенном ядре. Настройте браузер вручную."
		}
		return taskResult{run: r, msg: msg}
	}
	resolved := resolveStateProgramRules(s, windowsProgramRuleResolver())
	defer func() { result.programPaths = resolved }()
	var err error
	s, err = resolved.effectiveAvailable(s)
	if err != nil {
		failure(programRuleDiagnosticKind(err))
		return taskResult{err: err}
	}
	ids := ruleProfileIDs(s.Rules)
	if existingOnly {
		if _, err := appUpdateExistingFilterReady(); err != nil {
			failure(diagFilterStart)
			return taskResult{err: err}
		}
	} else {
		if !installed {
			if e := installFilter(); e != nil {
				failure(diagFilterStart)
				return taskResult{err: e}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
		defer cancel()
		if err := ensureFilterDriver(ctx); err != nil {
			failure(diagDriverStart)
			return taskResult{err: err}
		}
	}
	fs, e := getService()
	if e == nil {
		_, e = serviceConfig(fs)
	}
	if e == nil && !existingOnly {
		if root, err := managedFilterRoot(); err == nil && ownsBootstrapFilter(root, fs) {
			_, e = managedFilterPackageProblem(root)
		}
	}
	if e != nil || fs.State != "Stopped" || fs.StartMode != "Manual" {
		failure(diagFilterStart)
		if e != nil {
			return taskResult{err: e}
		}
		return taskResult{err: fmt.Errorf("Проверьте службу ProxiFyre: текущее состояние %s, тип запуска %s. XProxy запускает остановленную службу с ручным типом запуска", fs.State, fs.StartMode)}
	}
	r, f, e := startCoreWithMode(s, ids, incident, existingOnly)
	if e != nil {
		failure(diagXrayStartup)
		return taskResult{err: e}
	}
	if path, err := serviceConfig(fs); err == nil {
		r.filterLog = newFilterTail(filepath.Join(filepath.Dir(path), "logs", "logfile.txt"))
	}
	if e = prepareFilterExpected(f, filter); e == nil {
		e = serviceCommand("start", "Running")
	}
	if e != nil {
		failure(diagFilterStart)
		err2 := recoverSession()
		if err2 != nil {
			failure(diagRecoveryFailed)
			r.updateResumeFailed = true
			return taskResult{run: r, err: fmt.Errorf("%v; восстановление не удалось: %v", e, err2)}
		}
		failure(diagRecoverySucceeded)
		r.stop()
		return taskResult{err: e}
	}
	if !r.alive() {
		failure(diagXrayExit)
		if e = recoverSession(); e != nil {
			failure(diagRecoveryFailed)
			r.updateResumeFailed = true
			return taskResult{run: r, err: e}
		}
		failure(diagRecoverySucceeded)
		r.stop()
		return taskResult{err: fmt.Errorf("Xray остановился при запуске фильтра")}
	}
	if r.updateFallback != "" {
		return taskResult{run: r, msg: "Новый Xray " + r.updateFallback + " не прошёл запуск. Подключено на встроенном ядре."}
	}
	return taskResult{run: r, msg: "Фильтр запущен. Для уже открытых программ закройте их и запустите заново."}
}

func wnd(h, m, w, l uintptr) uintptr {
	if handleDashboardSplit(h, m, w, l) {
		if m == 0x20 { // WM_SETCURSOR
			return 1
		}
		return 0
	}
	if m == taskbarCreated && taskbarCreated != 0 {
		trayReady = false
		retryTray()
		return 0
	}
	switch m {
	case 0x7f: // WM_GETICON: shell icons without a native caption icon slot.
		switch w {
		case 0, 2: // ICON_SMALL, ICON_SMALL2
			return smallAppIcon
		case 1: // ICON_BIG
			return appIcon
		}
	case wmAppUpdate:
		showAppUpdateResult(h, w, l)
		return 0
	case wmComponentUpdate:
		showComponentUpdateResult()
		return 0
	case wmComponentInstallPhase:
		renderComponentOverview()
		return 0
	case wmUpdateStartupCopy:
		finishUpdateStartupCopy()
		return 0
	case wmStartupState:
		v := <-startupStatusResults
		if !startupStatusKnown {
			startupOn, startupPreviousTarget, startupStatusKnown = v.enabled, v.previousTarget, true
		}
		return 0
	case 0x2c: // WM_MEASUREITEM
		item := (*measureItem)(unsafe.Pointer(l))
		if item.controlType == 1 {
			item.width, item.height = 300, 34

			return 1
		}
	case wmLegacyCleanupExit:
		if appLocalManualRelease {
			return 0
		}
		return appLegacyCleanupBeginExit(h, w)
	case wmLegacyCleanupFinish:
		if appLocalManualRelease {
			return 0
		}
		if appLegacyCleanupExitRequested && appLegacyCleanupExitQuiescent && h == win {
			call("DestroyWindow", h)
		}
		return 0
	case wmRestoreXProxy:
		showMainWindow()
		return 0
	case wmTray:
		if appLegacyCleanupExitRequested {
			return 0
		}
		switch l & 0xffff {
		case 0x202, 0x203, 0x400, 0x401:
			showMainWindow()
		case 0x205, 0x7b:
			trayMenu()
		}
		return 0
	case 0x2b: // WM_DRAWITEM
		d := (*drawItem)(unsafe.Pointer(l))
		if d.controlType == 1 {
			drawMenuItem(d)
		} else if d.id == idProfiles {
			drawButtonBuffered(d, drawServerRow)
		} else if d.id == idRules {
			drawButtonBuffered(d, drawProgramRow)
		} else if d.id == idSiteRuleList {
			drawButtonBuffered(d, drawDashboardSiteRow)
		} else {
			drawAction(d)
		}
		return 1
	case 0x24: // WM_GETMINMAXINFO
		applyMainMinimum(h, l)
		return 0
	case 0x02e0: // WM_DPICHANGED, if the system supplies one for this window.
		if l != 0 {
			refitResizableMainWindow(h, (*windowRect)(unsafe.Pointer(l)), int(w&0xffff))
		}
		return 0
	case 0x7e: // WM_DISPLAYCHANGE
		refitResizableMainWindow(h, nil, 0)
	case 0x1a: // WM_SETTINGCHANGE
		if w == 0x2f { // SPI_SETWORKAREA
			refitResizableMainWindow(h, nil, 0)
		}
	case 0x231: // WM_ENTERSIZEMOVE
		placementMoving = true
		call("KillTimer", h, placementTimerID)
		return 0
	case 0x232: // WM_EXITSIZEMOVE
		placementMoving = false
		refitResizableMainWindow(h, nil, 0)
		observeMainPlacement(h)
		flushMainPlacement(h)
		return 0
	case 0x03: // WM_MOVE
		observeMainPlacement(h)
		return 0
	case 0x05: // WM_SIZE
		if w == 1 {
			flushMainPlacement(h)
			if win != 0 && trayReady {
				call("ShowWindow", win, 0)
			}
		} else {
			layoutMainWindow(h)
			observeMainPlacement(h)
		}
		return 0
	case 0x14: // WM_ERASEBKGND: the buffered WM_PAINT fills the client.
		if h == win {
			return 1
		}
	case 0x0f: // WM_PAINT
		if h == win && mainLayoutWidth != 0 {
			paintDashboard(h)
			return 0
		}
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x7b: // WM_CONTEXTMENU
		if w != 0 && w == controls[idSpeed] {
			chooseSpeedSize()
			return 0
		}
		if int(w) != 0 && (w == controls[idProfiles] || w == controls[idRules]) && !busy && !locked {
			listReorderMenu(w, l)
			return 0
		}
	case 0x111:
		notification := (w >> 16) & 0xffff
		if int(w&0xffff) == idProgramSearch && notification == 0x300 { // EN_CHANGE
			rebuildProgramList(previousVisibleRulePath(), false)
			status()
		} else if notification == 0 {
			handle(int(w & 0xffff))
		} else if notification == 1 && (int(w&0xffff) == idRules || int(w&0xffff) == idProfiles) {
			status()
		}
		return 0
	case wmProbe:
		updateProbe(<-probeResults)
		return 0
	case wmResult:
		r := <-results
		if appLegacyCleanupExitRequested {
			appLegacyCleanupFinishOwnStop(h, r)
			return 0
		}
		stopAfterSiteApply := siteApplyStopRequested
		siteApplyStopRequested = false
		if siteApplyCancel != nil {
			siteApplyCancel()
			siteApplyCancel = nil
		}
		busy = false
		dashboardCancel = nil
		if r.portableChecked && !exitRequested {
			checkComponentsInJournal()
			startStartupUpdateChecks()
		}
		if r.stopped {
			active = nil
		}
		if r.run != nil {
			active = r.run
		}
		if r.siteRecoveryNeeded && active != nil {
			active.updateResumeFailed = true
		}
		if r.programPaths != nil {
			displayedRulePaths = r.programPaths
		}
		if r.newState != nil {
			state = *r.newState
			refresh()
			selectRule(r.selectPath)
		} else if r.programPaths != nil {
			rebuildProgramList(previousVisibleRulePath(), true)
		}
		if r.run != nil && (r.err == nil || r.componentResumeReady) {
			activeProgramPathWatch = newProgramPathWatch(r.run, state.Rules, r.programPaths, time.Now())
			for _, rule := range state.Rules {
				if result, ok := r.programPaths[activityKey(rule.Path)]; ok && result.path == "" {
					journalLine("Правило ожидает появления "+filepath.Base(rule.Path)+". До восстановления правила программа может выйти в сеть напрямую.", true)
				}
			}
		} else if r.stopped || r.run != nil {
			activeProgramPathWatch = nil
		}
		if r.startup != nil {
			startupOn, startupPreviousTarget, startupStatusKnown = r.startup.enabled, r.startup.previousTarget, true
		}
		componentResultShown := finishComponentInstallUI(r)
		if appUpdateStopped(h, r) {
			return 0
		}
		if stopAfterSiteApply {
			// A user's stop request must not wait behind a modal failure
			// message from the reload it interrupted.
			if r.err != nil {
				journalLine("Ошибка: "+r.err.Error(), true)
			} else if r.msg != "" && r.newState == nil {
				log(r.msg)
			}
			status()
			if exitRequested {
				exitApp()
			} else if active != nil || hasJournal() {
				finishStop(false)
			}
			return 0
		}
		if r.err != nil {
			journalLine("Ошибка: "+r.err.Error(), true)
			if !componentResultShown {
				message(r.err.Error(), 0x10)
			}
		} else if r.msg != "" {
			log(r.msg)
		}
		status()
		if r.close && r.err == nil {
			call("DestroyWindow", h)
		} else if exitRequested {
			exitApp()
		}
		return 0
	case 0x113:
		if appLegacyCleanupExitRequested {
			return 0
		}
		if w == placementTimerID {
			flushMainPlacement(h)
			return 0
		}
		if w == appUpdateProgressTimerID {
			tickAppUpdateProgress(time.Now())
			return 0
		}
		if w == 1 { // fallback if the download-specific timer was unavailable
			tickAppUpdateProgress(time.Now())
		}
		if finishUpdateStartupCopy() {
			return 0
		}
		retryTray()
		if settingsCheckpointBlocked {
			return 0
		}
		pollActivity(active)
		recoverLostBrowserProxy()
		watchFilter()
		now := time.Now()
		if !appLocalManualRelease {
			periodicAppUpdateMetadata.step(now, !busy && !locked && !exitRequested && !appUpdateCheckPending && appUpdateDownloadCancel == nil && appUpdateStopping == nil && !appUpdatePromptOpen, func() { startAppUpdateCheckMode(false, false) })
		}
		pollProgramPathWatch(now, active, !busy && !locked && !exitRequested)
		checkActiveBrowserLease(now)
		activeRouteProbe.step(now, selectedRouteProbeKey(), !busy, probeSelectedHTTPS)
		pollSessionPanel(now)
		if !busy {
			status()
		}
		return 0
	case 0x16: // WM_ENDSESSION
		if w != 0 && !settingsCheckpointBlocked {
			activeRouteProbe.bind(routeProbeKey{})
			browserProxyEndSession()
		} // The journal remains if Windows prevents restoration.
		return 0
	case 0x10:
		endDashboardSplit(h, true)
		_ = flushDashboardPanels()
		observeMainPlacement(h)
		flushMainPlacement(h)
		retryTray()
		if trayReady {
			call("ShowWindow", h, 0)
		} else {
			call("ShowWindow", h, 6)
		}
		return 0
	case 2:
		activeRouteProbe.bind(routeProbeKey{})
		endDashboardSplit(h, true)
		_ = flushDashboardPanels()
		flushMainPlacement(h)
		if trayReady {
			trayCommand(2)
		}
		call("PostQuitMessage", 0)
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}
func main() {
	runtime.LockOSThread()
	enableMainDPI()
	ownExe, _ = os.Executable()
	if appLocalManualRelease {
		if localManualObsoleteInvocation(ownExe, appSetupDistribution, os.Args[1:]) {
			message("Этот режим установщика, удаления или автоматического обновления в локальной версии XProxy отключён. Для обычной работы откройте переносной EXE, для явной очистки используйте отдельный XProxy-Reset.bat.", 0x30)
			return
		}
	} else {
		if len(os.Args) > 1 && os.Args[1] == appLegacyCleanupFlag {
			os.Exit(appLegacyCleanupDispatch(os.Args[2:]))
		}
		if appSetupDispatch(os.Args[1:]) {
			return
		}
		if len(os.Args) > 1 && os.Args[1] == appUpdateMode {
			if err := runAppUpdateInstaller(os.Args[2:]); err != nil {
				message("Обновление XProxy: "+err.Error(), 0x10)
			}
			return
		}
		if appSetupRecoverRemovalLaunch(ownExe) {
			return
		}
	}
	updateReady, updateResume, updateResumeIntended := appUpdateRestartHandle(os.Args[1:])
	if appUpdateRestartProtocolError != nil {
		if updateReady != 0 {
			syscall.CloseHandle(updateReady)
		}
		return
	}
	startup := len(os.Args) > 1 && os.Args[1] == "--startup"
	if !admin() {
		args := ""
		if startup {
			args = "--startup"
		}
		if e := shellOpen("runas", ownExe, args); e != nil {
			message("Для фильтрации нужны права администратора. "+e.Error(), 0x10)
		}
		return
	}
	identityRelease, identityErr := initializeProfileIdentityForStartup(startup)
	if identityErr != nil {
		if updateReady != 0 {
			syscall.CloseHandle(updateReady)
			return
		}
		message(identityErr.Error(), 0x10)
		return
	}
	defer identityRelease()
	releaseWorkspace := bindGUIRuntimeWorkspace()
	defer releaseWorkspace()
	if appLocalManualRelease {
		if err:=localStartupLaunchGate(startup);err!=nil{
			message(err.Error(),0x10)
			return
		}
		defer rememberStartupLocalLaunch()()
	} else {
		initializeAppUpdatePortableLaunchIdentity()
	}
	if !appLocalManualRelease && startup && forwardAppUpdateStartup() {
		return
	}
	mu, e := mutex()
	if e != nil {
		other := call("FindWindowW", uintptr(unsafe.Pointer(utf(mainWindowClass))), 0)
		if other != 0 && call("PostMessageW", other, wmRestoreXProxy, 0, 0) != 0 {
			return
		}
		message(e.Error(), 0x30)
		return
	}
	defer kernel.NewProc("CloseHandle").Call(mu)
	if updateReady != 0 && appUpdateRestartIntegrity != (appUpdateProfileIntegrity{}) {
		if err := validateAppUpdateProfileIntegrity(appUpdateRestartIntegrity); err != nil {
			syscall.CloseHandle(updateReady)
			return
		}
	}
	// Inspect recovery before readiness; restore the verified browser lease only after confirming settings and displaying the ordinary GUI.
	pendingBrowserRecovery := hasBrowserProxyJournal()
	var browserRestoreError error
	if updateReady != 0 {
		// An update must start from a cleanly stopped session. Do not recover
		// or modify network state before the outgoing helper can roll back.
		ready, rootErr := checkRuntimeWorkspace(false)
		if rootErr != nil || updateResumeIntended && !ready || pendingBrowserRecovery || hasJournal() || anyFilterComponentUpdatePending() {
			syscall.CloseHandle(updateReady)
			return
		}
	}
	if err := initializeSettingsGuard(); err != nil {
		if updateReady != 0 {
			syscall.CloseHandle(updateReady)
			return
		}
		if !settingsRecoveryAvailable() || !confirm("Не удалось безопасно открыть сохранённые настройки. Найдена проверенная резервная копия. Восстановить отсутствующие или повреждённые настройки?") {
			message("Настройки защищены от перезаписи: "+err.Error(), 0x10)
			return
		}
		if recoverErr := recoverSettingsFromPrevious(); recoverErr != nil {
			message("Не удалось восстановить настройки: "+recoverErr.Error(), 0x10)
			return
		}
	}
	var readOnlySettings *settingsReadOnlySnapshot
	var readOnlyReason string
	if updateReady == 0 {
		var checkpointErr error
		readOnlySettings, checkpointErr = checkpointSettingsOnLaunchMode(true)
		var manualChoice *manualSettingsChoice
		if appLocalManualRelease && readOnlySettings != nil && errors.As(checkpointErr, &manualChoice) {
			if confirm("Текущие проверенные настройки отличаются от копии незавершённого обновления.\n\nИспользовать текущий проверенный профиль? Прежняя резервная копия будет сохранена отдельно.\n\nЕсли выбрать «Нет», останутся доступны просмотр и экспорт без изменений.") {
				if err := acceptManualSettingsChoice(manualChoice); err != nil {
					message("Не удалось подтвердить или сохранить настройки: "+err.Error()+". Никакой профиль не перезаписан. Запустите прежнюю версию или повторите запуск для безопасного экспорта.", 0x10)
					return
				}
				readOnlySettings, checkpointErr = nil, nil
			}
		}
		if checkpointErr != nil {
			if readOnlySettings == nil {
				message("Не удалось создать защищённую копию настроек: "+checkpointErr.Error(), 0x10)
				return
			}
			settingsCheckpointBlocked, locked = true, true
			readOnlyReason = checkpointErr.Error()
		}
	}
	if !settingsCheckpointBlocked {
		defer appDiagnostics.flush()
		if updateReady == 0 {
			defer restoreBrowserProxy()
		}
	}
	instance := moduleHandle()
	name := utf(mainWindowClass)
	windowBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(backgroundColor)
	panelBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(panelColor)
	journalBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(journalBackground)
	appIcon = call("LoadImageW", instance, 1, 1, 0, 0, 0x40)
	smallAppIcon = call("LoadImageW", instance, 1, 1, 16, 16, 0)
	wc := dashboardWindowClass(name, instance, syscall.NewCallback(wnd), windowBrush)
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		if updateReady != 0 {
			syscall.CloseHandle(updateReady)
			return
		}
		message("Не удалось зарегистрировать окно", 0x10)
		return
	}
	initDashboardPanels()
	x, y, width, height := mainWindowBounds()
	win = call("CreateWindowExW", mainWindowExStyle, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(utf(mainWindowTitle()))), mainWindowStyle, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, instance, 0)
	if win == 0 {
		if updateReady != 0 {
			syscall.CloseHandle(updateReady)
			return
		}
		message("Не удалось создать окно", 0x10)
		return
	}
	applyDarkTitle(win)
	makeUI()
	placementReady = true
	firstMainShow = true
	if readOnlySettings != nil {
		state, prefs = readOnlySettings.profile, readOnlySettings.prefs
	} else {
		state, e = loadState()
		if e != nil {
			if updateReady != 0 {
				syscall.CloseHandle(updateReady)
				return
			}
			locked = true
			message("Не удалось открыть сохранённые профили. Файл не перезаписывается.\n"+e.Error(), 0x10)
		} else if !locked && updateReady == 0 {
			// Best-effort migration on a normal launch, never while an older
			// release's update handoff is checking the saved state snapshot.
			if next, changed := windowsProgramRuleResolver().withConfirmedPackageIdentities(state); changed {
				if err := saveState(next); err == nil {
					state = next
				} else {
					log("Не удалось сохранить подтверждённые идентификаторы приложений Windows. Прежние правила сохранены.")
				}
			}
		}
	}
	state = withGlobalServer(state, globalServer(state))
	refresh()
	if readOnlySettings == nil {
		if e := readPreferences(); e != nil {
			if updateReady != 0 {
				syscall.CloseHandle(updateReady)
				return
			}
			locked = true
			log("Не удалось прочитать параметры запуска: " + e.Error())
		}
	}
	childRouting.Store(prefs.Children)
	prepareTray()
	if startup && prefs.StartInTray && !locked {
		if !trayReady {
			trayStartupDeadline = time.Now().Add(8 * time.Second)
		}
	} else {
		showRememberedMainWindow(win)
		call("UpdateWindow", win)
	}
	call("SetTimer", win, 1, 1000, 0)

	var workspaceReady bool
	var workspaceErr error
	if !settingsCheckpointBlocked {
		if updateReady == 0 {
			browserRestoreError = restoreBrowserProxy()
		}
		workspaceReady, workspaceErr = checkRuntimeWorkspace(false)
		if workspaceErr != nil && !locked && !startup && updateReady == 0 {
			workspaceErr = repairRuntimeWorkspaceWithConsent(func() bool {
				return confirm("Найдена рабочая папка прежней версии XProxy. Для подготовки компонентов нужно убрать старое прямое разрешение полного доступа для текущей учётной записи. Прежний выбор Xray будет сохранён отдельно, запуск продолжится на проверенной базовой версии. Права SYSTEM и администраторов сохранятся. Продолжить?")
			})
			if workspaceErr == nil {
				workspaceReady, workspaceErr = checkRuntimeWorkspace(false)
			}
		}
		if workspaceErr != nil {
			if startup && prefs.StartInTray && !locked {
				showRememberedMainWindow(win)
				call("UpdateWindow", win)
			}
			journalLine(workspaceErr.Error(), true)
		}
		if updateReady == 0 {

			if locked || workspaceErr != nil || (browserRestoreError != nil && !hasJournal() && !anyFilterComponentUpdatePending()) {
				startStartupUpdateChecks()
			}
		}
		if !locked && !startup && updateReady == 0 {
			beginStartupCopyRefresh(win)
		} else if updateReady == 0 || locked {
			go queryStartupStatus()
		}
		status()
	}
	if settingsCheckpointBlocked {
		journalLine("Открыты проверенные настройки в режиме просмотра. Резервирование не завершено: "+readOnlyReason+
			". Доступен «Экспорт настроек». Запись, подключения и обновления отключены.", true)
	} else {
		log("Готово к настройке.")
	}
	if startupPortableOriginConflict {
		journalLine("Автозапуск: путь исходного EXE не подтверждён. Запустите XProxy из своей папки для обновления. Старую установку не запускаем.", true)
	}
	if browserRestoreError != nil {
		journalLine("Ошибка восстановления прокси Windows: "+browserRestoreError.Error(), true)
	}
	if updateReady == 0 && workspaceReady && !settingsCheckpointBlocked && locked {
		checkComponentsInJournal()
	}
	// Snapshot unresolved recovery before starting any asynchronous work.
	filterRecoveryPending := anyFilterComponentUpdatePending()
	resumeAllowed := updateResumeIntended && workspaceReady && !locked && browserRestoreError == nil && !pendingBrowserRecovery && !hasJournal() && !filterRecoveryPending
	if !settingsCheckpointBlocked && !locked && updateReady == 0 && workspaceErr == nil {
		saved := cloneState()
		auto := startup && prefs.AutoConnect && saved.hasRoutes() && globalServer(saved) != ""
		if browserRestoreError == nil || hasJournal() || filterRecoveryPending {
			if appLocalManualRelease {
				log("Проверка сохранённого состояния XProxy.")
			} else {
				log("Проверка и загрузка недостающих компонентов: Xray, GeoIP, GeoSite, ProxiFyre и драйвер. Дождитесь завершения…")
			}
			task(func() (result taskResult) {
				defer func() { result.portableChecked = true }()
				if err := recoverSession(); err != nil {
					return taskResult{err: fmt.Errorf("Не удалось восстановить прежний сеанс: %w", err)}
				}
				if filterRecoveryPending {
					if err := recoverPendingFilterComponentUpdates(); err != nil {
						return taskResult{err: fmt.Errorf("Не удалось восстановить обновление ProxiFyre: %w", err)}
					}
				}
				if appLocalManualRelease {
					return localPortableLaunchAfterRecovery(auto, len(saved.Rules) != 0,
						func() error {
							notice := ""
							return portableSetup(&notice)
						},
						func() taskResult {
							if err := requireRuntimeWorkspace(); err != nil {
								return taskResult{err: err}
							}
							return startConnections(saved, len(saved.Rules) != 0)
						})
				}
				_, baseError := os.Lstat(filepath.Dir(coreExe()))
				fresh := os.IsNotExist(baseError)
				notice := ""
				if err := portableSetup(&notice); err != nil {
					return taskResult{err: fmt.Errorf("Подготовка компонентов: %w", err)}
				}
				if fresh {
					notice += firstCoreUpgrade(saved.Sites)
				}
				pruneVerifiedCores()
				if root, e := managedFilterRoot(); e == nil {
					newFilterComponentUpdate(root).prunePrior(time.Now())
				}
				if auto {
					if err := requireRuntimeWorkspace(); err != nil {
						return taskResult{err: err}
					}
					if len(saved.Rules) == 0 {
						return startConnections(saved, false)
					}
					c, err := readFilterCheck()
					if err != nil {
						return taskResult{err: err}
					}
					if !c.filterPresent || !c.driverPresent {
						return taskResult{err: fmt.Errorf("Для автоподключения сначала настройте сетевой фильтр кнопкой «Подключить»")}
					}
					return startConnections(saved, true)
				}
				return taskResult{msg: "Компоненты готовы. Импортируйте настройки или нажмите «Подключить»." + notice}
			})
		}
	}
	if updateReady != 0 {
		if appUpdateRestartIntegrity != (appUpdateProfileIntegrity{}) {
			if err := validateAppUpdateProfileIntegrity(appUpdateRestartIntegrity); err != nil {
				syscall.CloseHandle(updateReady)
				return
			}
		}
		if !locked {
			if hasJournal() || hasBrowserProxyJournal() || anyFilterComponentUpdatePending() {
				syscall.CloseHandle(updateReady)
				return
			}
			if err := checkpointSettingsOnLaunch(); err != nil {
				syscall.CloseHandle(updateReady)
				return
			}
			if appUpdateRestartIntegrity != (appUpdateProfileIntegrity{}) && validateAppUpdateProfileIntegrity(appUpdateRestartIntegrity) != nil {
				syscall.CloseHandle(updateReady)
				return
			}
			if !signalAppUpdateReady(updateReady) {
				return
			}
			defer restoreBrowserProxy()
			startStartupUpdateChecks()
			if workspaceReady {
				checkComponentsInJournal()
			}
			log("Обновление XProxy установлено: " + appVersion)
			// Handshake proves the application launched, not that a remote
			// server works. Never roll back a working EXE on a network error.
			if resumeAllowed && updateResume != (appUpdateResume{}) && !busy {
				s := cloneState()
				task(func() taskResult { return startAppUpdateResume(s, updateResume) })
			} else if updateResumeIntended {
				journalLine("Переподключение после обновления пропущено. Проверьте прежний сеанс, затем нажмите «Подключить».", true)
			}
			beginStartupCopyRefresh(win)
		} else {
			syscall.CloseHandle(updateReady)
			return
		}
	}
	var m msg
	for {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			break
		}
		if !appLegacyCleanupExitRequested && dashboardShortcut(m, call("GetKeyState", 0x11)&0x8000 != 0) {
			continue
		}
		if call("IsDialogMessageW", win, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
}
