package main

import (
	"strings"
	"testing"
	"time"
)

func TestAppUpdateJournalProgressShowsBytesBelowOnePercentAndSmoothedRate(t *testing.T) {
	now := time.Unix(100, 0)
	tr := &appUpdateTransfer{total: 20 << 20}
	tr.meter.observe(now, 0)
	initial := tr.text(now, appUpdateProgressLoading)
	if initial != "Обновление XProxy — 0%, 0,00 из 20,00 МиБ, ожидание данных, скорость 0 Б/с" {
		t.Fatalf("initial=%q", initial)
	}
	if got := tr.text(now.Add(4*time.Second), appUpdateProgressLoading); !strings.Contains(got, "ожидание данных (4 с)") {
		t.Fatal(got)
	}
	tr.record(64 << 10)
	tr.meter.observe(now.Add(time.Second), tr.written.Load())
	slow := tr.text(now.Add(time.Second), appUpdateProgressLoading)
	if slow != "Обновление XProxy — 0%, 0,06 из 20,00 МиБ, скорость 64,0 КиБ/с" {
		t.Fatalf("under one percent must still show bytes and speed: %s", slow)
	}
	tr.record((2 << 20) + (64 << 10))
	tr.meter.observe(now.Add(2*time.Second), tr.written.Load())
	if tr.meter.rate <= 64<<10 || tr.meter.rate >= 2<<20 {
		t.Fatalf("not a smoothed recent rate: %v", tr.meter.rate)
	}
	tr.meter.observe(now.Add(5*time.Second), tr.written.Load())
	stalled := tr.text(now.Add(5*time.Second), appUpdateProgressLoading)
	if !strings.Contains(stalled, "10%, 2,06 из 20,00 МиБ") || !strings.Contains(stalled, "ожидание данных (3 с), скорость 0 Б/с") {
		t.Fatal(stalled)
	}
	tr.record(tr.written.Load() + (128 << 10))
	tr.meter.observe(now.Add(6*time.Second), tr.written.Load())
	if s := tr.text(now.Add(6*time.Second), appUpdateProgressLoading); !strings.HasSuffix(s, "скорость 128,0 КиБ/с") {
		t.Fatal(s)
	}
	tr.record(tr.total)
	tr.record(tr.total + 1)
	tr.record(tr.total - 1)
	tr.meter.observe(now.Add(7*time.Second), tr.written.Load())
	for phase, want := range map[appUpdateProgressPhase]string{
		appUpdateProgressLoading:    "завершение загрузки…",
		appUpdateProgressVerifying:  "проверка файла…",
		appUpdateProgressCancelling: "отмена загрузки…",
		appUpdateProgressCancelled:  "загрузка отменена",
		appUpdateProgressReady:      "скачано и проверено",
		appUpdateProgressFailed:     "не удалось скачать или проверить",
	} {
		got := tr.text(now.Add(7*time.Second), phase)
		if !strings.Contains(got, "100%, 20,00 из 20,00 МиБ") || !strings.HasSuffix(got, want) {
			t.Fatalf("phase=%d got=%q", phase, got)
		}
	}
	fresh := &appUpdateTransfer{total: 20 << 20}
	fresh.meter.observe(now.Add(8*time.Second), 0)
	if got := fresh.text(now.Add(8*time.Second), appUpdateProgressLoading); got != initial {
		t.Fatalf("fresh run inherited previous speed or bytes: %q", got)
	}
}
