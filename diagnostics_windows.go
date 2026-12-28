//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var appDiagnostics = diagLog{
	read: func() ([]byte, error) {
		f, err := os.Open(diagStoragePath())
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, diagDiskLimit+1))
	},
	save: func(b []byte) error { return atomicWrite(diagStoragePath(), b) },
}

func diagStoragePath() string { return filepath.Join(localDir(), "diagnostics.json") }

func recordDiagnostic(kind diagKind, code diagCode, protocol diagTransport, incident [8]byte) {
	recordSessionDiagnostic(kind, code, protocol, diagRouteUnknown, [8]byte{}, incident)
}

func recordSessionDiagnostic(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, session, incident [8]byte) {
	appDiagnostics.recordScoped(kind, code, protocol, route, diagScope{session: session, incident: incident, version: appVersion}, time.Now())
}

func recordComponentUpdateDiagnostic(component diagUpdateComponent, stage diagUpdateStage, result diagUpdateResult, incident [8]byte) {
	appDiagnostics.recordComponentUpdate(component, stage, result, diagScope{incident: incident, version: appVersion}, time.Now())
}

func (r *coreRun) recordDiagnostic(kind diagKind, code diagCode, protocol diagTransport, route diagRoute) {
	r.recordDiagnosticPhase(kind, code, protocol, route, diagPhaseUnknown)
}

func (r *coreRun) recordDiagnosticPhase(kind diagKind, code diagCode, protocol diagTransport, route diagRoute, phase diagPhase) {
	if r == nil || r.diagnosticSession == ([8]byte{}) {
		return
	}
	appDiagnostics.recordScopedPhase(kind, code, protocol, route, phase,
		diagScope{session: r.diagnosticSession, incident: r.diagnosticID, version: appVersion}, time.Now())
}

func (r *coreRun) diagnosticStarted() {
	if r == nil || r.diagnosticSession == ([8]byte{}) || !r.diagnosticLive.CompareAndSwap(false, true) {
		return
	}
	r.recordDiagnostic(diagSessionStarted, diagUnknown, diagNoTransport, diagRouteUnknown)
	if r.updateFallback != "" {
		r.recordDiagnostic(diagCoreFallback, diagUnknown, diagNoTransport, diagRouteUnknown)
	}
}

func (r *coreRun) diagnosticStopped() {
	if r == nil || !r.diagnosticLive.CompareAndSwap(true, false) {
		return
	}
	if r.alive() {
		r.recordDiagnostic(diagSessionStopUnknown, diagUnknown, diagNoTransport, diagRouteUnknown)
		return
	}
	r.recordDiagnostic(diagSessionStopped, diagUnknown, diagNoTransport, diagRouteUnknown)
}

func diagWindowsVersion() string {
	type version struct {
		Size, Major, Minor, Build, Platform uint32
		ServicePack                         [128]uint16
	}
	var v version
	v.Size = uint32(unsafe.Sizeof(v))
	status, _, _ := syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion").Call(uintptr(unsafe.Pointer(&v)))
	if status != 0 {
		return "не определена"
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
}

const (
	idDiagnostics   = 230
	idDiagPeriod    = 231
	idDiagComponent = 232
	idDiagExport    = 233
	idDiagRefresh   = 234
	idDiagClose     = 235
)

var diagnosticWindow, diagPeriodSelect, diagComponentSelect, diagPreview uintptr
var diagClassRegistered bool
var diagCurrent []diagEvent
var diagSnapshotAt time.Time
var diagSnapshotPeriod time.Duration
var diagSnapshotComponent, diagSnapshotXray string
var diagSnapshotHistory diagHistoryCoverage
var diagComponents = []string{"", "XProxy", "Xray", "ProxiFyre", "Windows Packet Filter"}
var diagPeriods = []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, diagMaxAge}

func refreshDiagPreview() {
	period := int32(send(diagPeriodSelect, 0x147, 0, 0))
	if period < 0 || int(period) >= len(diagPeriods) {
		period = 1
	}
	cmp := int32(send(diagComponentSelect, 0x147, 0, 0))
	if cmp < 0 || int(cmp) >= len(diagComponents) {
		cmp = 0
	}
	diagSnapshotAt, diagSnapshotPeriod, diagSnapshotComponent = time.Now(), diagPeriods[period], diagComponents[cmp]
	events, coverage := appDiagnostics.snapshotWithCoverage(diagSnapshotAt, diagSnapshotPeriod, diagSnapshotComponent)
	diagCurrent, diagSnapshotHistory = events, coverage
	diagSnapshotXray = diagCurrentXrayVersion()
	var out strings.Builder
	out.WriteString(sessionReport() + "\r\n\r\n")
	fmt.Fprintf(&out, "Снимок обновлён %s.\r\n\r\n", diagSnapshotAt.Format("02.01 15:04:05 -07:00"))
	if coverage.readIncomplete || coverage.retentionBound || coverage.omittedStored > 0 {
		out.WriteString("История может быть неполной. Показаны доступные записи.\r\n\r\n")
	}
	if len(events) != 0 && (diagSnapshotComponent == "" || diagSnapshotComponent == "Xray") {
		var outbound diagOutboundTally
		for _, e := range events {
			if e.Kind == diagXrayOutbound && validDiagEvent(e) {
				outbound.add(e)
			}
		}
		var summary strings.Builder
		diagWriteOutboundSummary(&summary, outbound.report(), 6)
		out.WriteString(strings.ReplaceAll(summary.String(), "\n", "\r\n"))
		out.WriteString("\r\n")
	}
	if len(events) == 0 {
		out.WriteString("За этот период записей нет.")
	}
	for i := len(events) - 1; i >= 0; i-- {
		row, ok := reportDiag(events[i])
		if !ok {
			continue
		}
		protocol := ""
		if row.Protocol != "" {
			protocol = " · " + row.Protocol
		}
		fmt.Fprintf(&out, "%s · %s%s · %s [этап %s; код %s]", row.Last.Format("02.01 15:04:05 -07:00"), row.Component, protocol, row.Description, row.Stage, row.Code)
		if row.Session != "unknown" {
			fmt.Fprintf(&out, " [сеанс %s]", row.Session)
		} else {
			out.WriteString(" [сеанс не определён]")
		}
		if row.Version != "unknown" {
			fmt.Fprintf(&out, " [XProxy %s]", row.Version)
		} else {
			out.WriteString(" [версия XProxy не определена]")
		}
		if row.Count > 1 {
			fmt.Fprintf(&out, " (×%d)", row.Count)
		}
		out.WriteString("\r\n")
	}
	setText(diagPreview, out.String())
	send(diagPreview, 0xb1, 0, 0) // select no text
	send(diagPreview, 0xb7, 0, 0) // scroll to newest
}

func diagMessage(h uintptr, s string, flag uintptr) {
	call("MessageBoxW", h, uintptr(unsafe.Pointer(utf(s))), uintptr(unsafe.Pointer(utf("Диагностика XProxy"))), flag)
}

func diagInstalledFilterVersion() string {
	const unknownVersion = "не определена"
	s, found, err := inspectService(svcName)
	if err != nil || !found {
		return unknownVersion
	}
	cfg, err := serviceConfig(s)
	if err != nil {
		return unknownVersion
	}
	exe := filepath.Join(filepath.Dir(cfg), "ProxiFyre.exe")
	if !nonReparse(exe, false) {
		return unknownVersion
	}
	if v := readComponentFileVersion(exe); v != "" {
		return v
	}
	return unknownVersion
}

func diagCurrentXrayVersion() string {
	if active != nil && active.cmd != nil && strings.EqualFold(active.cmd.Path, coreExe()) {
		return embeddedXrayVersion
	}
	return coreVersionForUpdate()
}

func saveDiagnosticReport(h uintptr) {
	f := make([]uint16, 32768)
	proposal, _ := syscall.UTF16FromString("XProxy-diagnostics-" + time.Now().Format("2006-01-02") + ".zip")
	copy(f, proposal)
	filter, _ := syscall.UTF16FromString("Диагностический архив (*.zip)")
	filter = append(filter, []uint16{'*', '.', 'z', 'i', 'p', 0, 0}...)
	o := openFile{Owner: h, Title: utf("Сохранить отчёт для разработчика"), Filter: &filter[0], File: &f[0], MaxFile: uint32(len(f)), DefExt: utf("zip"), Flags: 0x80000 | 0x800 | 8 | 2}
	o.Size = uint32(unsafe.Sizeof(o))
	r, _, _ := comdlg.NewProc("GetSaveFileNameW").Call(uintptr(unsafe.Pointer(&o)))
	if r == 0 {
		return
	}
	version := diagSnapshotXray
	if version == "" {
		version = diagCurrentXrayVersion()
	}
	info := diagReportInfo{
		Generated: time.Now(), XProxy: appVersion, Windows: diagWindowsVersion(), Architecture: runtime.GOARCH,
		BundledXray: version, BundledProxiFyre: embeddedFilterVersion, InstalledProxiFyre: diagInstalledFilterVersion(),
	}
	if !diagSnapshotAt.IsZero() {
		snapshot := diagSnapshotAt
		info.SnapshotAt = &snapshot
		info.PeriodHours = int(diagSnapshotPeriod.Hours())
		info.ComponentFilter = diagSnapshotComponent
		info.history = diagSnapshotHistory
	}
	b, err := buildDiagZIP(info, diagCurrent)
	if err == nil {
		err = atomicWrite(syscall.UTF16ToString(f), b)
	}
	if err != nil {
		diagMessage(h, "Не удалось сохранить диагностический архив. Проверьте доступ к выбранной папке.", 0x10)
		return
	}
	diagMessage(h, "Отчёт сохранён. Ничего не отправлено автоматически.", 0x40)
}

func diagWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x111:
		switch int(w & 0xffff) {
		case idDiagPeriod, idDiagComponent:
			if w>>16 == 1 {
				refreshDiagPreview()
			}
		case idDiagRefresh:
			if w>>16 == 0 {
				refreshDiagPreview()
			}
		case idDiagExport:
			if w>>16 == 0 {
				saveDiagnosticReport(h)
			}
		case idDiagClose:
			if w>>16 == 0 {
				call("DestroyWindow", h)
			}
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		diagnosticWindow = 0
		diagCurrent = nil
		diagSnapshotAt, diagSnapshotPeriod, diagSnapshotComponent, diagSnapshotXray = time.Time{}, 0, "", ""
		diagSnapshotHistory = diagHistoryCoverage{}
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}

func openDiagnostics() {
	if diagnosticWindow != 0 {
		return
	}
	instance := moduleHandle()
	class := utf("XProxyDiagnostics")
	if !diagClassRegistered {
		wc := wndClass{WndProc: syscall.NewCallback(diagWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: class}
		wc.Size = uint32(unsafe.Sizeof(wc))
		diagClassRegistered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !diagClassRegistered {
			return
		}
	}
	var b windowRect
	call("GetWindowRect", win, uintptr(unsafe.Pointer(&b)))
	diagnosticWindow = call("CreateWindowExW", 0x10001, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("Диагностика · Журнал ошибок"))), 0x80c80000, uintptr(int(b.left)+35), uintptr(int(b.top)+50), 746, 488, win, 0, instance, 0)
	if diagnosticWindow == 0 {
		return
	}
	applyDarkTitle(diagnosticWindow)
	add := func(kind, label string, style, ex uintptr, x, y, width, height, id int) uintptr {
		h := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(label))), 0x50000000|style, uintptr(x), uintptr(y), uintptr(width), uintptr(height), diagnosticWindow, uintptr(id), instance, 0)
		send(h, 0x30, font, 1)
		styleNativeControl(h, kind)
		return h
	}
	add("STATIC", "Период", 0, 0, 18, 16, 130, 21, 0)
	diagPeriodSelect = add("COMBOBOX", "", 0x210003, 0, 18, 40, 205, 137, idDiagPeriod)
	add("STATIC", "Компонент", 0, 0, 246, 16, 200, 21, 0)
	diagComponentSelect = add("COMBOBOX", "", 0x210003, 0, 246, 40, 450, 157, idDiagComponent)
	for _, item := range []string{"Последние 24 часа", "Последние 7 дней", "Последние 30 дней"} {
		send(diagPeriodSelect, 0x143, 0, uintptr(unsafe.Pointer(utf(item))))
	}
	for _, item := range diagComponents {
		if item == "" {
			item = "Все компоненты"
		}
		send(diagComponentSelect, 0x143, 0, uintptr(unsafe.Pointer(utf(item))))
	}
	send(diagPeriodSelect, 0x14e, 1, 0)
	send(diagComponentSelect, 0x14e, 0, 0)
	diagPreview = add("EDIT", "", 0x210844, 0x200, 18, 81, 678, 277, 0)
	send(diagPreview, 0xc5, 262144, 0)
	add("STATIC", "В отчёт попадут только показанные события и версии компонентов.", 0, 0, 18, 369, 678, 23, 0)
	add("BUTTON", "Обновить список", 0x1000b, 0, 18, 398, 156, 31, idDiagRefresh)
	add("BUTTON", "Сохранить отчёт для разработчика", 0x1000b, 0, 284, 398, 295, 31, idDiagExport)
	add("BUTTON", "Закрыть", 0x1000b, 0, 591, 398, 105, 31, idDiagClose)
	refreshDiagPreview()
	call("EnableWindow", win, 0)
	call("ShowWindow", diagnosticWindow, 1)
	call("SetFocus", diagPeriodSelect)
	var m msg
	for diagnosticWindow != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && m.WParam == 0x1b {
			send(diagnosticWindow, 0x111, idDiagClose, 0)
			continue
		}
		if call("IsDialogMessageW", diagnosticWindow, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	if diagnosticWindow != 0 {
		call("DestroyWindow", diagnosticWindow)
	}
	call("EnableWindow", win, 1)
	call("SetActiveWindow", win)
}
