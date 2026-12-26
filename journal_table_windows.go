//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const idJournalFilter = 313

const journalHeaderH = 24

var journalHeadings = [4]string{"Время", "Событие", "Подробности", "Компонент"}

type journalEntry struct {
	stamp, raw, event, details, component string
	failed                                bool
	live                                  *journalLiveRow
}

// The activity subsystem holds the facts; these presentation labels only
// recognize stable message forms. Unrecognized text is preserved verbatim
// and is not assigned to a component just because a name appears in it.
func classifyJournal(stamp, raw string, failed bool) journalEntry {
	entry := journalEntry{stamp: stamp, raw: raw, event: "Сообщение", details: raw, failed: failed}
	if failed {
		entry.event = "Ошибка"
	}
	switch {
	case strings.HasPrefix(raw, siteActivityLabel+" → ") && (strings.Contains(raw, " · Маршрут: через прокси") ||
		strings.Contains(raw, " · Маршрут: напрямую")):
		entry.event, entry.details, entry.component = "Маршрут выбран", strings.TrimPrefix(raw, siteActivityLabel+" → "), "Xray"
		if failed {
			entry.event = "Ошибка маршрута сайта"
		}
	case strings.HasSuffix(raw, " · Маршрут: прокси") && strings.Count(raw, " · ") >= 2 && strings.Contains(raw, " → "):
		entry.event, entry.details, entry.component = "Передано прокси", strings.TrimSuffix(raw, " · Маршрут: прокси"), "Xray"
	case failed && strings.Contains(raw, " → ") && (strings.Contains(raw, " · TCP · Ошибка: ") || strings.Contains(raw, " · UDP · Ошибка: ")):
		entry.component = "Xray"
	case strings.HasPrefix(raw, "Сетевой фильтр · "):
		entry.event, entry.details, entry.component = "Сетевой фильтр", strings.TrimPrefix(raw, "Сетевой фильтр · "), "ProxiFyre"
	case strings.HasPrefix(raw, "Xray остановился."):
		entry.event, entry.component = "Xray остановился", "Xray"
	case strings.HasPrefix(raw, "Проверка компонентов · "):
		entry.event, entry.details, entry.component = "Компоненты", strings.TrimPrefix(raw, "Проверка компонентов · "), "Диагностика"
	case strings.HasPrefix(raw, "Ошибка восстановления прокси Windows: "):
		entry.event, entry.component = "Восстановление", "Windows"
	case strings.HasPrefix(raw, "Ошибка: "):
		entry.details = strings.TrimPrefix(raw, "Ошибка: ")
	case strings.HasPrefix(raw, "Правила сайтов ") || strings.HasPrefix(raw, "Применяем правила сайтов"):
		entry.event, entry.component = "Правила сайтов", "Маршрутизация"
	case strings.HasPrefix(raw, "Добавлена программа:") || strings.HasPrefix(raw, "Удалена программа:") || strings.HasPrefix(raw, "Применяем правила программ"):
		entry.event, entry.component = "Правила программ", "Маршрутизация"
	case strings.HasPrefix(raw, "Фильтр запущен.") || strings.HasPrefix(raw, "Фильтр остановлен;"):
		entry.event, entry.component = "Подключение", "XProxy"
	case strings.HasPrefix(raw, appUpdateProgressPrefix):
		entry.event, entry.details, entry.component = "Обновление XProxy", strings.TrimPrefix(raw, appUpdateProgressPrefix), "XProxy"
	case strings.HasPrefix(raw, "Обновление XProxy") || strings.HasPrefix(raw, "Доступен XProxy ") || strings.HasPrefix(raw, "Скачивается подписанное обновление XProxy"):
		entry.event, entry.component = "Обновление", "XProxy"
	case raw == "Готово к настройке.":
		entry.event, entry.component = "Запуск", "XProxy"
	}
	return entry
}

type journalColumns [5]int32

func journalTableColumns(width int32) (c journalColumns) {
	if width <= 0 {
		return c
	}
	scale := func(n int) int32 { return int32(scaleMain(n)) }
	c[1] = max(width/8, min(scale(86), width/5))
	c[2] = max(width*35/100, min(scale(225), width/2))
	c[3] = width - max(width*19/100, min(scale(120), width/5))
	c[4] = width
	return c
}

type journalTableView struct {
	h                    uintptr
	textFont             journalTextFont
	cols                 journalColumns
	entries              []journalEntry
	bytes                int
	nativeLength         uintptr
	errorsOnly, external bool
	placeholder          bool
}

var journalTable journalTableView

type journalParaFormat struct {
	size, mask                       uint32
	numbering, effects               uint16
	startIndent, rightIndent, offset int32
	alignment, tabCount              int16
	tabs                             [32]int32
}

var (
	journalGetTextExtent = gdi.NewProc("GetTextExtentPoint32W")
	journalSelectObject  = gdi.NewProc("SelectObject")
	journalGetDeviceCaps = gdi.NewProc("GetDeviceCaps")
)

func journalCurrentCols(h uintptr) journalColumns {
	var client windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	r := journalTextBounds(client)
	return journalTableColumns(r.right - r.left)
}

func journalSetTabs(h, dc uintptr, columns journalColumns) {
	dpi, _, _ := journalGetDeviceCaps.Call(dc, 88) // LOGPIXELSX
	if dpi == 0 {
		dpi = 96
	}
	pf := journalParaFormat{mask: 0x10, tabCount: 3} // PFM_TABSTOPS; offsets in twips.
	pf.size = uint32(unsafe.Sizeof(pf))
	for i := 1; i < 4; i++ {
		pf.tabs[i-1] = int32((int64(columns[i])*1440 + int64(dpi)/2) / int64(dpi))
	}
	send(h, 0x447, 0, uintptr(unsafe.Pointer(&pf))) // EM_SETPARAFORMAT; current selection
}

func journalCleanCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == 0 {
			return '�'
		}
		if r < 32 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// Text is clipped in the viewport, not in history or the explicit full copy.
// A gutter also covers the normal small Win32 text advance rounding differences.
func fitJournalCell(dc uintptr, text string, width int32) string {
	text = journalCleanCell(text)
	if text == "" || width <= 0 {
		return ""
	}
	measure := func(s string) int32 {
		utf16, err := syscall.UTF16FromString(s)
		if err != nil {
			return width + 1
		}
		var ext struct{ x, y int32 }
		if dc != 0 {
			if ok, _, _ := journalGetTextExtent.Call(dc, uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)-1), uintptr(unsafe.Pointer(&ext))); ok != 0 {
				return ext.x
			}
		}
		return int32((len(utf16) - 1) * max(1, scaleMain(16)))
	}
	if measure(text) <= width {
		return text
	}
	if measure("…") > width {
		return ""
	}
	r := []rune(text)
	low, high := 0, len(r)
	for low < high {
		next := (low + high + 1) / 2
		if measure(string(r[:next])+"…") <= width {
			low = next
		} else {
			high = next - 1
		}
	}
	return string(r[:low]) + "…"
}

func wrapJournalDetails(dc uintptr, text string, width int32) []string {
	text = journalCleanCell(text)
	var lines []string
	for len(text) > 0 {
		// Bound measurement work even for a long URL with no spaces.
		r := []rune(text)
		n := min(len(r), 512)
		prefix := string(r[:n])
		fit := fitJournalCell(dc, prefix, width)
		if fit != prefix {
			n = max(1, len([]rune(strings.TrimSuffix(fit, "…"))))
		}
		if n < len(r) {
			for i := n - 1; i >= n/2; i-- {
				if r[i] == ' ' {
					n = i + 1
					break
				}
			}
		}
		lines = append(lines, strings.TrimSpace(string(r[:n])))
		text = strings.TrimSpace(string(r[n:]))
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func journalTableLine(e journalEntry, dc uintptr, cols journalColumns) string {
	cells := [4]string{e.stamp, e.event, e.details, e.component}
	if strings.HasPrefix(e.raw, appUpdateProgressPrefix) {
		width := cols[3] - cols[2]
		gutter := max(int32(max(2, scaleMain(9))), width*12/100)
		for _, shortened := range []string{
			strings.ReplaceAll(e.details, ", скорость ", ", "),
			strings.ReplaceAll(strings.ReplaceAll(e.details, ", скорость ", ", "), " из ", "/"),
		} {
			if fitJournalCell(dc, cells[2], width-gutter) != cells[2] {
				cells[2] = shortened
			}
		}
	}
	if e.component == "" {
		cells[3] = "—"
	}
	const separator = "\t"
	var extra []string
	for i, value := range cells {
		width := cols[i+1] - cols[i]
		// RichEdit's shaping (including Cyrillic fallback) may advance
		// farther than GDI text measurement. Leave explicit cell clearance.
		gutter := max(int32(max(2, scaleMain(9))), width*12/100)
		if i == 2 {
			parts := wrapJournalDetails(dc, value, width-gutter)
			cells[i] = parts[0]
			extra = parts[1:]
			continue
		}
		cells[i] = fitJournalCell(dc, value, cols[i+1]-cols[i]-gutter)
	}
	var b strings.Builder
	b.WriteString(strings.Join(cells[:], separator))
	for _, part := range extra {
		b.WriteString("\r\n\t\t")
		b.WriteString(part)
		b.WriteString("\t")
	}
	return b.String()
}

type journalTextFont struct {
	height         int32
	bold, italic   bool
	charset, pitch byte
	face           [32]uint16
}

func journalNativeTextFont(h uintptr) journalTextFont {
	cf := journalFormat{size: uint32(unsafe.Sizeof(journalFormat{}))}
	send(h, 0x43a, 0, uintptr(unsafe.Pointer(&cf))) // EM_GETCHARFORMAT, SCF_DEFAULT
	if cf.height <= 0 || cf.height > 5760 || cf.face[0] == 0 {
		return journalTextFont{}
	}
	cf.face[len(cf.face)-1] = 0
	return journalTextFont{cf.height, cf.effects&1 != 0, cf.effects&2 != 0, cf.charset, cf.pitch, cf.face}
}

func (f journalTextFont) create(dc uintptr) uintptr {
	if f.height <= 0 || f.face[0] == 0 {
		return 0
	}
	dpi, _, _ := journalGetDeviceCaps.Call(dc, 90) // LOGPIXELSY
	if dpi == 0 {
		dpi = 96
	}
	size := (int64(f.height)*int64(dpi) + 720) / 1440 // twips → pixels
	if size < 1 || size > 1000 {
		return 0
	}
	weight, italic := uintptr(400), uintptr(0)
	if f.bold {
		weight = 700
	}
	if f.italic {
		italic = 1
	}
	font, _, _ := gdi.NewProc("CreateFontW").Call(uintptr(-size), 0, 0, 0, weight,
		italic, 0, 0, uintptr(f.charset), 0, 0, 5, uintptr(f.pitch), uintptr(unsafe.Pointer(&f.face[0])))
	return font
}

func withJournalDC(h uintptr, run func(uintptr)) {
	dc := call("GetDC", h)
	if dc == 0 {
		run(0)
		return
	}
	defer call("ReleaseDC", h, dc)
	// RICHEDIT50W can return zero to WM_GETFONT even after WM_SETFONT,
	// leaving the DC's stock System font selected. Measure with the font
	// RichEdit actually uses, including its Windows fallback and size.
	f := journalNativeTextFont(h).create(dc)
	if f != 0 {
		defer gdi.NewProc("DeleteObject").Call(f)
	} else {
		f = send(h, 0x31, 0, 0) // WM_GETFONT; if provided, it is not ours to delete.
	}
	if f == 0 {
		run(0)
		return
	}
	prev, _, _ := journalSelectObject.Call(dc, f)
	if prev == 0 || prev == ^uintptr(0) {
		run(0)
		return
	}
	defer journalSelectObject.Call(dc, prev)
	run(dc)
}

func journalSetColor(h uintptr, failed bool) {
	color := textColorLight
	if failed {
		color = errorText
	}
	journalSetTextColor(h, uintptr(color))
}

func journalSetTextColor(h uintptr, color uintptr) {
	cf := journalFormat{mask: 0x40000001, color: uint32(color)}
	cf.size = uint32(unsafe.Sizeof(cf))
	send(h, 0x444, 1, uintptr(unsafe.Pointer(&cf))) // EM_SETCHARFORMAT, SCF_SELECTION
}

func journalLength(h uintptr) uintptr { return call("GetWindowTextLengthW", h) }

func (v *journalTableView) visible(e journalEntry) bool { return !v.errorsOnly || e.failed }

func (v *journalTableView) updateWidth(h uintptr, cols journalColumns) {
	f := journalNativeTextFont(h)
	if v.h != h || f == v.textFont && v.cols == cols || cols[4] <= 0 {
		return
	}
	if f != v.textFont {
		journalLineMetric.height = 0
	}
	v.textFont, v.cols = f, cols
	if journalLength(h) != v.nativeLength {
		// Native callers may set replacement text (including window test
		// fixtures). Do not discard text that this journal did not originate.
		v.external = true
	}
	if !v.external {
		v.render(h)
	}
	if win != 0 {
		r := journalHeaderRect(h)
		call("InvalidateRect", win, uintptr(unsafe.Pointer(&r)), 0)
	}
}

func (v *journalTableView) add(e journalEntry) (trimCount int) {
	v.entries = append(v.entries, e)
	// While a transfer is active its single row stays at the end of the
	// visible history. Incoming traffic events are inserted ahead of it;
	// retention pruning therefore cannot discard the active progress.
	if last := len(v.entries) - 1; last > 0 && e.live == nil && v.entries[last-1].live != nil {
		v.entries[last-1], v.entries[last] = v.entries[last], v.entries[last-1]
	}
	v.bytes += len(e.raw) + 32
	if v.bytes > 90000 {
		for trimCount < len(v.entries)-1 && v.bytes > 65000 {
			v.bytes -= len(v.entries[trimCount].raw) + 32
			trimCount++
		}
		v.entries = append([]journalEntry(nil), v.entries[trimCount:]...)
	}
	return trimCount
}

func (v *journalTableView) render(h uintptr) {
	saved := captureJournalResize(h)
	send(h, 0xb, 0, 0) // WM_SETREDRAW
	defer func() {
		restoreJournalResize(saved)
		send(h, 0xb, 1, 0)
		invalidateJournalBackground(h)
	}()
	withJournalDC(h, func(dc uintptr) {
		var rows strings.Builder
		var failed []int
		line := 0
		for _, e := range v.entries {
			if !v.visible(e) {
				continue
			}
			if line != 0 {
				rows.WriteString("\r\n")
			}
			row := journalTableLine(e, dc, v.cols)
			rows.WriteString(row)
			count := 1 + strings.Count(row, "\n")
			for i := 0; i < count; i++ {
				if e.failed {
					failed = append(failed, line)
				}
				line++
			}
		}
		v.placeholder = line == 0
		if v.placeholder {
			// The hint is not part of the structured history or its copy command.
			if v.errorsOnly {
				rows.WriteString("Пока нет ошибок")
			} else {
				rows.WriteString("Пока нет событий")
			}
		}
		setText(h, rows.String())
		send(h, 0xb1, 0, ^uintptr(0))
		journalSetTabs(h, dc, v.cols)
		if v.placeholder {
			journalSetTextColor(h, secondaryText)
		} else {
			journalSetColor(h, false)
		}
		for _, i := range failed {
			a := send(h, 0xbb, uintptr(i), 0)
			b := send(h, 0xbb, uintptr(i+1), 0)
			if a != ^uintptr(0) {
				send(h, 0xb1, a, b)
				journalSetColor(h, true)
			}
		}
		v.nativeLength = journalLength(h)
		send(h, 0xb1, v.nativeLength, v.nativeLength)
	})
}

func (v *journalTableView) append(h uintptr, raw string, failed bool) bool {
	return v.appendEntry(h, classifyJournal(time.Now().Format("15:04:05"), strings.ReplaceAll(raw, "\x00", "�"), failed))
}

func (v *journalTableView) appendEntry(h uintptr, e journalEntry) bool {
	if v.h != h || !hasRichJournal || v.external || v.nativeLength != journalLength(h) {
		v.external = v.h == h
		return false
	}
	v.updateWidth(h, journalCurrentCols(h))
	if v.cols[4] <= 0 {
		v.external = true
		return false
	}
	insertBeforeLive := len(v.entries) > 0 && e.live == nil && v.entries[len(v.entries)-1].live != nil && v.visible(v.entries[len(v.entries)-1])
	var insertAt uintptr
	if insertBeforeLive && v.visible(e) {
		count := send(h, 0xba, 0, 0)
		var ok bool
		if count > 0 {
			insertAt, _, ok = v.checkedNativeRow(h, count-1, v.entries[len(v.entries)-1])
		}
		if !ok {
			v.external = true
			return false
		}
	}
	if v.add(e) != 0 {
		v.render(h)
		return true
	}
	if !v.visible(e) {
		return true
	}
	if v.placeholder {
		v.render(h)
		return true
	}
	if insertBeforeLive {
		v.insertNativeAheadOfLive(h, insertAt, e)
		return true
	}
	current := captureJournalResize(h)
	var start, end uint32
	if !current.follow {
		send(h, 0xb0, uintptr(unsafe.Pointer(&start)), uintptr(unsafe.Pointer(&end)))
		send(h, 0xb, 0, 0)
		defer func() {
			send(h, 0xb1, uintptr(start), uintptr(end))
			restoreJournalResize(current)
			send(h, 0xb, 1, 0)
			invalidateJournalBackground(h)
		}()
	}
	withJournalDC(h, func(dc uintptr) {
		row := journalTableLine(e, dc, v.cols)
		if v.nativeLength != 0 {
			row = "\r\n" + row
		}
		n := v.nativeLength
		send(h, 0xb1, n, n)
		journalSetColor(h, e.failed)
		send(h, 0xc2, 0, uintptr(unsafe.Pointer(utf(row)))) // EM_REPLACESEL
		v.nativeLength = journalLength(h)
		send(h, 0xb1, n, v.nativeLength)
		journalSetTabs(h, dc, v.cols)
		send(h, 0xb1, v.nativeLength, v.nativeLength)
	})
	if current.follow {
		if journalLineMetric.height == 0 {
			resizeJournalInset()
		}
		restoreJournalResize(current)
	}
	return true
}

func journalHeaderRect(h uintptr) windowRect {
	r := dashboardChildRect(win, h)
	r.bottom = r.top
	r.top -= int32(scaleMain(journalHeaderH))
	return r
}

func drawJournalTableHeader(dc uintptr) {
	h := controls[idLog]
	if h == 0 || !hasRichJournal || journalTable.external {
		return
	}
	r := journalHeaderRect(h)
	columns := journalCurrentCols(h)
	if columns[4] <= 0 {
		return
	}
	outlineFill(dc, r, panelColor)
	line := r
	line.top = line.bottom - max(1, int32(scaleMain(1)))
	outlineFill(dc, line, outlineColor)
	font := mainFonts[2]
	if font != 0 {
		prev, _, _ := journalSelectObject.Call(dc, font)
		if prev != 0 {
			defer journalSelectObject.Call(dc, prev)
		}
	}
	gdi.NewProc("SetBkMode").Call(dc, 1)
	gdi.NewProc("SetTextColor").Call(dc, secondaryText)
	left := r.left + journalTextBounds(windowRect{}).left
	for i, label := range journalHeadings {
		cell := windowRect{left + columns[i], r.top, left + columns[i+1] - int32(scaleMain(5)), r.bottom}
		call("DrawTextW", dc, uintptr(unsafe.Pointer(utf(label))), ^uintptr(0), uintptr(unsafe.Pointer(&cell)), 0x8824)
	}
}

const (
	journalAllMenu    = 1
	journalErrorsMenu = 2
	journalCopyMenu   = 3
)

func setJournalErrorsOnly(only bool) {
	h := controls[idLog]
	if h == 0 || journalTable.external || !hasRichJournal || journalTable.h != h || journalTable.errorsOnly == only {
		return
	}
	journalTable.errorsOnly = only
	journalTable.render(h)
	resizeJournalInset()
	send(h, 0x115, 7, 0)
	label := "Все события  ▾"
	if only {
		label = "Только ошибки  ▾"
	}
	if button := controls[idJournalFilter]; button != 0 {
		setText(button, label)
	}
}

func journalFullText(entries []journalEntry) string {
	var out strings.Builder
	for i, e := range entries {
		if i != 0 {
			out.WriteString("\r\n")
		}
		out.WriteString(e.stamp + "  " + e.raw)
	}
	return out.String()
}

const journalCopyWarning = "В буфер обмена попадёт весь журнал, включая строки, скрытые фильтром. " +
	"В нём могут быть адреса, имена программ, пути и другие личные данные. " +
	"Если в Windows включена история или синхронизация буфера, текст может там сохраниться.\r\n\r\n" +
	"Для отправки в поддержку лучше сохранить отчёт через «Настройки → Диагностика».\r\n\r\n" +
	"Скопировать весь журнал?"

// The live log contains unredacted details and can outlive the application in
// clipboard history. The caller must receive an explicit Yes before copying.
func copyJournalAfterConfirmation(entries []journalEntry, ask func(string, uintptr) uintptr, copyToClipboard func(string) error) error {
	const flags = 0x0004 | 0x0030 | 0x0100                        // MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 (No).
	if len(entries) == 0 || ask(journalCopyWarning, flags) != 6 { // IDYES
		return nil
	}
	return copyToClipboard(journalFullText(entries))
}

func cycleJournalFilter() {
	h := controls[idJournalFilter]
	if h == 0 {
		return
	}
	var anchor windowRect
	if call("GetWindowRect", h, uintptr(unsafe.Pointer(&anchor))) == 0 {
		return
	}
	all, errors, copyFlags := uintptr(0), uintptr(0), uintptr(0)
	if journalTable.errorsOnly {
		errors = 8 // MFS_CHECKED
	} else {
		all = 8
	}
	if !hasRichJournal || journalTable.external {
		all |= 3
		errors |= 3
	}
	if len(journalTable.entries) == 0 {
		copyFlags = 3
	}
	switch openMenuAligned(anchor.right, anchor.bottom, 0x08, []menuItem{
		{id: journalAllMenu, label: "Все события", flags: all},
		{id: journalErrorsMenu, label: "Только ошибки", flags: errors},
		{id: journalCopyMenu, label: "Копировать весь журнал", flags: copyFlags},
	}) {
	case journalAllMenu:
		setJournalErrorsOnly(false)
	case journalErrorsMenu:
		setJournalErrorsOnly(true)
	case journalCopyMenu:
		if err := copyJournalAfterConfirmation(journalTable.entries, message, copyProgramPath); err != nil {
			message(fmt.Sprintf("Не удалось скопировать журнал: %v", err), 0x30)
		}
	}
}
