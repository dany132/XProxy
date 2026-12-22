//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestJournalStructuredNative(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = before }()
	long := "Подробная информация: " + strings.Repeat("длинная запись не должна вытеснять компонент ", 50)
	journalLine("Готово к настройке.", false)
	journalLine("Ошибка: "+long, true)
	journalLine("Telegram.exe → example.com:443 · TCP · Маршрут: прокси", false)
	for _, width := range []int{900, 590, 760} {
		saved := captureJournalResize(h)
		call("SetWindowPos", h, 0, 0, 0, uintptr(width), 160, 0x14)
		resizeJournalInset()
		restoreJournalResize(saved)
		first := strings.SplitN(textOf(h), "\r", 2)[0]
		first = strings.SplitN(first, "\n", 2)[0]
		fields := strings.Split(strings.TrimSpace(first), "\t")
		if len(fields) != 4 || fields[1] != "Запуск" || fields[3] != "XProxy" {
			t.Fatalf("width=%d unexpected native structured row: %q", width, first)
		}
		padding := journalTextBounds(windowRect{}).left
		for i := 1; i < 4; i++ {
			off := len(utf16.Encode([]rune(strings.Join(fields[:i], "\t") + "\t")))
			var pos point
			send(h, 0xd6, uintptr(unsafe.Pointer(&pos)), uintptr(off))
			want := padding + journalTable.cols[i]
			if delta := pos.X - want; delta < -2 || delta > 2 {
				t.Fatalf("width=%d col=%d native tab begins %d, want %d", width, i, pos.X, want)
			}
		}
		for row := uintptr(0); row < 3; row++ {
			// Check the component after long ellipsized text too: a row
			// that overruns a custom tab jumps to RichEdit's default tabs.
			lineIndex := send(h, 0xbb, row, 0)
			line := strings.Split(strings.ReplaceAll(textOf(h), "\r\n", "\n"), "\n")[row]
			cells := strings.Split(strings.TrimSpace(line), "\t")
			if len(cells) != 4 {
				t.Fatalf("width=%d row=%d invalid native row: %q", width, row, line)
			}
			off := len(utf16.Encode([]rune(strings.Join(cells[:3], "\t") + "\t")))
			var pos point
			send(h, 0xd6, uintptr(unsafe.Pointer(&pos)), lineIndex+uintptr(off))
			want := padding + journalTable.cols[3]
			if delta := pos.X - want; delta < -2 || delta > 2 {
				t.Fatalf("width=%d row=%d component starts at %d, want %d", width, row, pos.X, want)
			}
		}
		if n := send(h, 0xba, 0, 0); n != 3 {
			t.Fatalf("width=%d table row wrapped: %d", width, n)
		}
	}
	setJournalErrorsOnly(true)
	if v := textOf(h); strings.Contains(v, "Запуск") || !strings.Contains(v, "Ошибка") || strings.Contains(v, "Telegram") || !strings.Contains(v, "…") {
		t.Fatalf("failed-only filter or clipping not visible: %q", v)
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
