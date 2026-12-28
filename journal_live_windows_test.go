//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"testing"
	"time"
	"unsafe"
)

func TestJournalLiveRowPruningPreservesExactlyOneProgressAndOtherEvents(t *testing.T) {
	row := &journalLiveRow{}
	e := classifyJournal("10:10:10", appUpdateProgressPrefix+"0%, 0,00 из 20,00 МиБ", false)
	e.live = row
	var v journalTableView
	v.add(e)
	for i := 0; i < 1100; i++ {
		v.add(classifyJournal("10:10:11", fmt.Sprintf("event %d ", i)+strings.Repeat("x", 130), false))
	}
	if len(v.entries) < 2 || v.entries[len(v.entries)-1].live != row || !strings.HasPrefix(v.entries[len(v.entries)-2].raw, "event 1099 ") || v.bytes > 90000 {
		t.Fatalf("retention did not preserve the active tail: len=%d bytes=%d", len(v.entries), v.bytes)
	}
	count := 0
	for _, e := range v.entries {
		if e.live == row {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one live row; got %d", count)
	}
	// Once terminal, ordinary chronological append resumes.
	v.entries[len(v.entries)-1].live = nil
	v.add(classifyJournal("10:10:12", "normal", false))
	if v.entries[len(v.entries)-1].raw != "normal" {
		t.Fatal("terminal row still pinned")
	}
}

func TestJournalLiveRowOffsetMapping(t *testing.T) {
	for _, test := range []struct{ p, a, b, n, want uintptr }{
		{3, 5, 9, 2, 3}, {5, 5, 9, 2, 5}, {7, 5, 9, 2, 7}, {9, 5, 9, 2, 7}, {20, 5, 9, 2, 18},
		{4, 5, 5, 10, 4}, {5, 5, 5, 10, 15}, {12, 5, 5, 10, 22},
	} {
		if got := journalShiftOffset(test.p, test.a, test.b, test.n); got != test.want {
			t.Errorf("%+v => %d", test, got)
		}
	}
}

func TestJournalNativeAppUpdateLiveRow(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := journalTable
	h, cleanup := nativeJournalFixture(t, 1000)
	defer func() { cleanup(); journalTable = before }()
	if appUpdateProgress != nil {
		t.Fatal("existing progress state")
	}
	oldCancel, oldRequested, oldVerifying := appUpdateDownloadCancel, appUpdateDownloadCancelRequested, appUpdateDownloadVerifying
	oldBytes, oldTotal, oldExit := appUpdateDownloadBytes, appUpdateDownloadTotal, exitRequested
	oldLegacy := appLegacyCleanupExitRequested
	defer func() {
		finishAppUpdateProgress(win, context.Canceled)
		appUpdateDownloadCancel, appUpdateDownloadCancelRequested, appUpdateDownloadVerifying = oldCancel, oldRequested, oldVerifying
		appUpdateDownloadBytes, appUpdateDownloadTotal, exitRequested = oldBytes, oldTotal, oldExit
		appLegacyCleanupExitRequested = oldLegacy
	}()
	appLegacyCleanupExitRequested, exitRequested = false, false
	appUpdateDownloadCancelRequested, appUpdateDownloadVerifying = false, false
	appUpdateDownloadBytes, appUpdateDownloadTotal = 0, 20<<20
	cancelCalls := 0
	appUpdateDownloadCancel = func() { cancelCalls++ }
	call("SetWindowPos", h, 0, 0, 0, 1200, 160, 0x14)
	resizeJournalInset()
	journalLine("existing event", false)
	tr := beginAppUpdateProgress(win, 20<<20, time.Now().Add(-time.Second))
	tr.record(3 << 20)
	wnd(win, 0x113, appUpdateProgressTimerID, 0)
	// New traffic must appear before the active row, never replace it.
	journalLine("other traffic event", false)
	full := journalFullText(journalTable.entries)
	if len(journalTable.entries) != 3 || strings.Count(full, appUpdateProgressPrefix) != 1 ||
		!strings.Contains(full, "15%, 3,00 из 20,00 МиБ") || journalTable.entries[1].raw != "other traffic event" ||
		journalTable.entries[2].live == nil {
		t.Fatalf("expected exactly one updated row at the end: %q", full)
	}
	assertNative := func(wantRows uintptr, wantLast string) {
		t.Helper()
		var rows []string
		withJournalDC(h, func(dc uintptr) {
			for _, e := range journalTable.entries {
				if journalTable.visible(e) {
					rows = append(rows, journalTableLine(e, dc, journalTable.cols))
				}
			}
		})
		if uintptr(len(rows)) != wantRows || !strings.Contains(rows[len(rows)-1], wantLast) {
			t.Fatalf("logical rows %q", rows)
		}
		lines := strings.Split(strings.Join(rows, "\r\n"), "\r\n")
		if n := send(h, 0xba, 0, 0); n != uintptr(len(lines)) {
			t.Fatalf("native rows %d want %d", n, len(lines))
		}
		for i, want := range lines {
			_, _, got, ok := journalNativeLine(h, uintptr(i))
			if !ok || got != want {
				t.Fatalf("line %d %q want %q", i, got, want)
			}
		}
	}
	assertNative(3, "15%")
	// Select unrelated existing text; a timer updates the progress row in
	// place without moving the selected offsets.
	send(h, 0xb1, 4, 8)
	tr.record(6 << 20)
	wnd(win, 0x113, appUpdateProgressTimerID, 0)
	var a, b uint32
	send(h, 0xb0, uintptr(unsafe.Pointer(&a)), uintptr(unsafe.Pointer(&b)))
	if a != 4 || b != 8 {
		t.Fatalf("unrelated selection moved: %d..%d", a, b)
	}
	assertNative(3, "30%")
	setJournalErrorsOnly(true)
	if strings.Contains(textOf(h), "30%") {
		t.Fatal("errors-only journal shows normal progress")
	}
	// A terminal failure becomes one error row under the current filter.
	finishAppUpdateProgress(win, errors.New("fixture failure"))
	if len(journalTable.entries) != 3 || journalTable.entries[2].live != nil || !journalTable.entries[2].failed ||
		!strings.Contains(journalTable.entries[2].raw, "fixture failure") {
		t.Fatalf("bad terminal state: %+v", journalTable.entries)
	}
	assertNative(1, "30%")
	setJournalErrorsOnly(false)
	journalLine("next event", false)
	assertNative(4, "next event")
	// A new download is independent of the previous result; cancellation
	// is shown inside the progress row and ends without duplicate logs.
	appUpdateDownloadBytes, appUpdateDownloadTotal = 0, 12<<20
	tr = beginAppUpdateProgress(win, 12<<20, time.Now())
	tr.record(12 << 20)
	showAppUpdateResult(win, appUpdateMessageVerify, 0)
	assertNative(5, "проверка файла")
	appUpdateDownloadVerifying = false
	handleAppUpdateMenu()
	if cancelCalls != 1 || !appUpdateDownloadCancelRequested {
		t.Fatal("cancel did not reach actual pending UI")
	}
	assertNative(5, "отмена загрузки")
	applyDownloadedAppUpdate(win, appUpdateResult{err: context.Canceled, download: true})
	assertNative(5, "загрузка отменена")
	if appUpdateProgress != nil || appUpdateDownloadBytes != 0 || appUpdateDownloadTotal != 0 || journalTable.entries[4].live != nil {
		t.Fatal("cancel did not retire the live row and timer state")
	}
	wnd(win, 0x113, appUpdateProgressTimerID, 0)
	assertNative(5, "загрузка отменена")
}

func TestFallbackJournalLiveRowDoesNotReplaceNewerUnrelatedEvent(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldRich, oldControls, oldTable := hasRichJournal, controls, journalTable
	defer func() { hasRichJournal, controls, journalTable = oldRich, oldControls, oldTable }()
	// Built-in EDIT fallback, hidden and disconnected from actual app state.
	h := call("CreateWindowExW", 0, uintptr(unsafe.Pointer(utf("EDIT"))), 0, 0x00000844,
		0, 0, 1200, 200, 0, 0, moduleHandle(), 0)
	if h == 0 {
		t.Fatal("hidden fallback EDIT unavailable")
	}
	defer call("DestroyWindow", h)
	hasRichJournal = false
	controls = map[int]uintptr{idLog: h}
	journalTable = journalTableView{h: h}
	row := &journalLiveRow{}
	row.update(appUpdateProgressPrefix+"0%, ожидание данных", false)
	journalLine("unrelated latest event", false)
	row.update(appUpdateProgressPrefix+"15%, 3,00 из 20,00 МиБ, скорость 64,0 КиБ/с", false)
	got := textOf(h)
	if strings.Count(got, appUpdateProgressPrefix) != 1 ||
		!strings.Contains(got, "15%, 3,00 из 20,00") || !strings.Contains(got, "unrelated latest event") || strings.Contains(got, "0%, ожидание данных") {
		t.Fatalf("fallback replaced an unrelated event or duplicated a row: %q", got)
	}
	setText(h, "external replacement")
	row.update(appUpdateProgressPrefix+"20%, 4,00 из 20,00 МиБ", false)
	got = textOf(h)
	if strings.Count(got, appUpdateProgressPrefix) != 1 || !strings.Contains(got, "external replacement") {
		t.Fatalf("fallback reset lost current content: %q", got)
	}
	row.finish()
}
