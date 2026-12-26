//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"
	"unsafe"
)

func TestJournalStructuredClassification(t *testing.T) {
	route := "Telegram.exe → example.com:443 · TCP · Маршрут: прокси"
	a := classifyJournal("18:04:12", route, false)
	if a.event != "Передано прокси" || a.component != "Xray" || a.details != "Telegram.exe → example.com:443 · TCP" || a.raw != route {
		t.Fatalf("route entry lost factual provenance: %+v", a)
	}
	msg := "Ошибка: проверка Xray: причина неизвестна"
	b := classifyJournal("18:04:13", msg, true)
	if b.event != "Ошибка" || b.component != "" || !b.failed || b.details != "проверка Xray: причина неизвестна" {
		t.Fatalf("unknown provenance was guessed or message lost: %+v", b)
	}
	c := classifyJournal("18:04:14", "Сетевой фильтр · сбой сетевого фильтра", true)
	if c.component != "ProxiFyre" || !c.failed {
		t.Fatalf("explicit filter event lost its origin: %+v", c)
	}
	if copied := journalFullText([]journalEntry{a, b}); copied != "18:04:12  "+route+"\r\n18:04:13  "+msg {
		t.Fatalf("copy did not retain the complete original: %q", copied)
	}
}

func TestJournalCopyAllRequiresExplicitConfirmation(t *testing.T) {
	rows := []journalEntry{
		classifyJournal("18:04:12", "Client.exe → local.example.invalid:443 · TCP · Маршрут: прокси", false),
		classifyJournal("18:04:13", "Ошибка: тестовая запись", true),
	}
	for _, answer := range []uintptr{0, 7, 6} { // Dialog failure, IDNO, IDYES.
		asks, copies := 0, 0
		err := copyJournalAfterConfirmation(rows, func(prompt string, flags uintptr) uintptr {
			asks++
			if flags != 0x134 {
				t.Fatalf("expected a Yes/No warning defaulting to No; got %#x", flags)
			}
			for _, required := range []string{"строки, скрытые фильтром", "буфер обмена", "синхронизация", "Диагностика"} {
				if !strings.Contains(prompt, required) {
					t.Fatalf("copy warning does not mention %q", required)
				}
			}
			return answer
		}, func(value string) error {
			copies++
			if value != journalFullText(rows) {
				t.Fatal("confirmed copy omitted or changed journal rows")
			}
			return nil
		})
		wantCopies := 0
		if answer == 6 {
			wantCopies = 1
		}
		if err != nil || asks != 1 || copies != wantCopies {
			t.Fatalf("answer=%d asks=%d copies=%d err=%v", answer, asks, copies, err)
		}
	}
	unexpectedAsk := func(string, uintptr) uintptr { t.Fatal("empty journal should not prompt"); return 0 }
	unexpectedCopy := func(string) error { t.Fatal("empty journal should not copy"); return nil }
	if err := copyJournalAfterConfirmation(nil, unexpectedAsk, unexpectedCopy); err != nil {
		t.Fatal(err)
	}
}

func journalTestNativeRaw(t *testing.T, h uintptr) []uint16 {
	t.Helper()
	buffer := make([]uint16, journalLength(h)+32)
	// GT_RAWTEXT returns the internal UTF-16 stream without adding CRLF
	// characters which would shift subsequent native character offsets.
	op := struct {
		size, flags, codepage uint32
		def, used             uintptr
	}{size: uint32(len(buffer) * 2), flags: 4, codepage: 1200}
	n := send(h, 0x45e, uintptr(unsafe.Pointer(&op)), uintptr(unsafe.Pointer(&buffer[0]))) // EM_GETTEXTEX
	if n == 0 || n >= uintptr(len(buffer)) {
		t.Fatalf("cannot read native RichEdit text: %d / %d", n, len(buffer))
	}
	return buffer[:n]
}

func fmtJournalGeometryDiagnostic(t *testing.T, h uintptr, row, off uintptr) string {
	t.Helper()
	raw := journalTestNativeRaw(t, h)
	line := send(h, 0xbb, row, 0)
	probes := make([]string, 0, 7)
	for p := line + off - 3; p <= line+off+3 && p < uintptr(len(raw)); p++ {
		var point point
		send(h, 0xd6, uintptr(unsafe.Pointer(&point)), p)
		probes = append(probes, fmt.Sprintf("cp=%d %U @%+v", p, raw[p], point))
	}
	paragraphs := strings.Split(string(utf16.Decode(raw)), "\r")
	var bounds windowRect
	send(h, 0xb2, 0, uintptr(unsafe.Pointer(&bounds))) // EM_GETRECT
	return fmt.Sprintf("native lines=%d, lineIndex=%d, bound=%+v, raw paragraphs=%q, probes=%v",
		send(h, 0xba, 0, 0), line, bounds, paragraphs, probes)
}

func findJournalNativeRow(t *testing.T, h uintptr, raw []uint16, row uintptr) (uintptr, []uint16) {
	t.Helper()
	start := send(h, 0xbb, row, 0) // EM_LINEINDEX, index into native UTF-16.
	if start >= uintptr(len(raw)) || (start > 0 && raw[start-1] != '\r' && raw[start-1] != '\n') {
		t.Fatalf("row=%d is not a native logical row boundary: start=%d, native units=%d", row, start, len(raw))
	}
	end := start
	for end < uintptr(len(raw)) && raw[end] != '\r' && raw[end] != '\n' {
		end++
	}
	return start, raw[start:end]
}

func TestJournalStructuredNative(t *testing.T) {
	t.Run("default", func(t *testing.T) { testJournalStructuredNative(t, "") })
	t.Run("Courier fallback", func(t *testing.T) { testJournalStructuredNative(t, "Courier New") })
}

func testJournalStructuredNative(t *testing.T, face string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = before }()
	if face != "" {
		cf := journalFormat{size: uint32(unsafe.Sizeof(journalFormat{})), mask: 0x20000000}
		copy(cf.face[:], utf16.Encode([]rune(face))) // CFM_FACE on default native text.
		if send(h, 0x444, 0, uintptr(unsafe.Pointer(&cf))) == 0 {
			t.Fatalf("can't set fallback font %q", face)
		}
		actual := journalNativeTextFont(h)
		if got := syscall.UTF16ToString(actual.face[:]); got != face {
			t.Fatalf("native fallback test requested %q, got %q", face, got)
		}
	}
	long := "Подробная информация: " + strings.Repeat("длинная запись не должна вытеснять компонент ", 50)
	journalLine("Готово к настройке.", false)
	journalLine("Ошибка: "+long, true)
	journalLine("Telegram.exe → example.com:443 · TCP · Маршрут: прокси", false)
	for _, width := range []int{900, 590, 760} {
		saved := captureJournalResize(h)
		call("SetWindowPos", h, 0, 0, 0, uintptr(width), 160, 0x14)
		resizeJournalInset()
		restoreJournalResize(saved)
		n := send(h, 0xba, 0, 0)
		if n <= 3 {
			t.Fatalf("width=%d long details not wrapped: %d; %s", width, n, fmtJournalGeometryDiagnostic(t, h, 0, 8))
		}
		raw := journalTestNativeRaw(t, h)
		padding := journalTextBounds(windowRect{}).left
		for row := uintptr(0); row < n; row++ {
			// Use tab character offsets from the same native UTF-16 stream
			// as EM_LINEINDEX and EM_POSFROMCHAR. WM_GETTEXT may expand
			// paragraph separators; do not combine separate index systems.
			start, line := findJournalNativeRow(t, h, raw, row)
			if row == 0 {
				first := strings.Split(string(utf16.Decode(line)), "\t")
				if len(first) != 4 || first[1] != "Запуск" || first[3] != "XProxy" {
					t.Fatalf("width=%d unexpected native structured row: %q", width, first)
				}
			}
			col := 0
			for i, unit := range line {
				if unit != '\t' {
					continue
				}
				col++
				if col == 3 && i+1 == len(line) && line[0] == 9 {
					continue
				}
				if col > 3 || i+1 >= len(line) {
					t.Fatalf("width=%d row=%d invalid native columns: %q", width, row, string(utf16.Decode(line)))
				}
				var pos point
				send(h, 0xd6, uintptr(unsafe.Pointer(&pos)), start+uintptr(i+1))
				want := padding + journalTable.cols[col]
				if delta := pos.X - want; delta < -2 || delta > 2 {
					t.Fatalf("width=%d row=%d column=%d starts at %d, want %d; %s",
						width, row, col, pos.X, want, fmtJournalGeometryDiagnostic(t, h, row, uintptr(i+1)))
				}
			}
			if col != 3 {
				t.Fatalf("width=%d row=%d only %d tab columns", width, row, col)
			}
		}

	}
	setJournalErrorsOnly(true)
	if v := textOf(h); strings.Contains(v, "Запуск") || !strings.Contains(v, "Ошибка") || strings.Contains(v, "Telegram") || strings.Contains(v, "…") || strings.Count(strings.Join(strings.Fields(v), ""), "вытеснятькомпонент") != 50 {
		t.Fatalf("incomplete wrapped error: %q", v)
	}
	journalLine("Обычная строка", false)
	journalLine("Ошибка: сбой теста", true)
	if v := textOf(h); strings.Contains(v, "Обычная строка") || !strings.Contains(v, "сбой теста") {
		t.Fatalf("filter failed for newly added events: %q", v)
	}
	setJournalErrorsOnly(false)
	if v := textOf(h); !strings.Contains(v, "Обычная строка") || !strings.Contains(v, "сбой теста") || !strings.Contains(v, "Telegram") {
		t.Fatalf("show all failed to recover original history: %q", v)
	}
	if v := journalFullText(journalTable.entries); !strings.Contains(v, long) {
		t.Fatal("original detail was clipped in history")
	}
}

func TestJournalStructuredRender(t *testing.T) {
	dir := os.Getenv("XPROXY_JOURNAL_RENDER_DIR")
	if dir == "" {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = before }()
	r := windowRect{0, 30, 960, 250}
	call("SetWindowPos", h, 0, uintptr(r.left), uintptr(r.top), uintptr(r.right-r.left), uintptr(r.bottom-r.top), 0x14)
	resizeJournalInset()
	msgs := []struct {
		raw    string
		failed bool
	}{
		{"Готово к настройке.", false},
		{"Фильтр запущен. Для уже открытых программ закройте их и запустите заново.", false},
		{"ChatGPT.exe → example.com:443 · TCP · Маршрут: прокси", false},
		{"Правила сайтов сохранены. Выполнено переподключение к тому же серверу.", false},
		{"Сетевой фильтр · соединение отклонено", true},
		{"Ошибка: не удалось проверить тестовый сервер", true},
		{"Telegram.exe → video.example.org:443 · TCP · Маршрут: прокси", false},
	}
	for i, e := range msgs {
		journalLine(e.raw, e.failed)
		journalTable.entries[i].stamp = fmt.Sprintf("18:04:%02d", i+12)
	}
	journalTable.render(h)
	s := makeTestSurface(t, 960, 255)
	defer s.close()
	outlineFill(s.dc, windowRect{0, 0, 960, 255}, backgroundColor)
	drawJournalTableHeader(s.dc)
	gdi.NewProc("SetViewportOrgEx").Call(s.dc, uintptr(r.left), uintptr(r.top), 0)
	send(h, 0x317, s.dc, 0x0c) // WM_PRINT, PRF_CLIENT | PRF_ERASEBKGND
	if err := s.png(filepath.Join(dir, "XProxy-Graphite-journal-native.png")); err != nil {
		t.Fatal(err)
	}
}

func TestSiteJournalNativeFlowAndErrorsOnly(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = before }()

	w := newActivityWriter(nil)
	writeSiteJournalRoute(w, 1, siteDomainProxyRuleTag, "out-fixture", "tcp", "proxy.example:443")
	writeSiteJournalRoute(w, 2, siteDirectTag, siteDirectTag, "udp", "[2001:db8::3]:443")
	writeSiteJournalFailure(w, 2, "connection refused https://private:SomeSecret@target.example/path")
	pollActivity(&coreRun{activity: w, exitReported: true})
	entries := journalTable.entries
	if len(entries) != 3 || entries[0].event != "Маршрут выбран" || entries[1].event != "Маршрут выбран" ||
		entries[2].event != "Ошибка маршрута сайта" || !entries[2].failed || entries[0].component != "Xray" ||
		len(entries[0].stamp) != 8 {
		t.Fatalf("writer→poll→native table misclassified: %+v", entries)
	}
	full := textOf(h)
	for _, s := range []string{"proxy.example:443", "[2001:db8::3]:443", "TCP", "UDP", "через прокси", "напрямую"} {
		if !strings.Contains(full, s) {
			t.Fatalf("hidden native journal missing %q in %q", s, full)
		}
	}
	journalTable.errorsOnly = true
	journalTable.render(h)
	errorOnly := textOf(h)
	if strings.Contains(errorOnly, "proxy.example") || strings.Contains(errorOnly, "Маршрут выбран") ||
		strings.Contains(errorOnly, "SomeSecret") || !strings.Contains(errorOnly, "Ошибка маршрута сайта") {
		t.Fatalf("errors-only filter changed: %q", errorOnly)
	}
}
