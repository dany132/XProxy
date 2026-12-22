package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

const appUpdateProgressWaiting = 3 * time.Second
const appUpdateProgressPrefix = "Обновление XProxy — "

// Only successful writes publish a byte count. The window thread owns the
// smoothed rate and the single journal row; the writer never touches the UI.
type appUpdateTransfer struct {
	written atomic.Int64
	total   int64
	meter   appUpdateRateMeter
}

type appUpdateRateMeter struct {
	bytes, sampledBytes            int64
	startedAt, sampledAt, lastData time.Time
	rate                           float64
	rateReady                      bool
}

func (m *appUpdateRateMeter) observe(now time.Time, n int64) {
	if m.sampledAt.IsZero() {
		m.startedAt, m.sampledAt = now, now
		m.sampledBytes = m.bytes
	}
	if n > m.bytes {
		m.bytes, m.lastData = n, now
	}
	elapsed := now.Sub(m.sampledAt)
	if elapsed >= time.Second {
		instant := float64(m.bytes-m.sampledBytes) / elapsed.Seconds()
		m.sampledAt, m.sampledBytes = now, m.bytes
		if m.rateReady {
			m.rate = m.rate*0.55 + instant*0.45
		} else if instant > 0 {
			m.rate, m.rateReady = instant, true
		}
	}
	if m.lastData.IsZero() || now.Sub(m.lastData) >= appUpdateProgressWaiting {
		m.rate, m.rateReady = 0, false
	}
}

func appUpdateHumanVolume(n int64) string {
	if n > 0 && n < 5243 {
		return "<0,01"
	}
	return strings.ReplaceAll(fmt.Sprintf("%.2f", float64(n)/(1<<20)), ".", ",")
}

func appUpdateHumanRate(rate float64) string {
	switch {
	case rate >= 1<<20:
		return strings.ReplaceAll(fmt.Sprintf("%.2f МиБ/с", rate/(1<<20)), ".", ",")
	case rate >= 1<<10:
		return strings.ReplaceAll(fmt.Sprintf("%.1f КиБ/с", rate/(1<<10)), ".", ",")
	case rate > 0 && rate < 1:
		return "<1 Б/с"
	default:
		return fmt.Sprintf("%.0f Б/с", rate)
	}
}

func (t *appUpdateTransfer) record(n int64) {
	// The package writer invokes this callback from a single goroutine.
	if n > t.written.Load() && n <= t.total {
		t.written.Store(n)
	}
}

type appUpdateProgressPhase uint8

const (
	appUpdateProgressLoading appUpdateProgressPhase = iota
	appUpdateProgressVerifying
	appUpdateProgressCancelling
	appUpdateProgressCancelled
	appUpdateProgressReady
	appUpdateProgressFailed
)

func (t *appUpdateTransfer) text(now time.Time, phase appUpdateProgressPhase) string {
	n := min(max(0, t.meter.bytes), t.total)
	var percent int64
	if t.total > 0 {
		percent = n * 100 / t.total
	}
	s := fmt.Sprintf("%s%d%%, %s из %s МиБ", appUpdateProgressPrefix, percent, appUpdateHumanVolume(n), appUpdateHumanVolume(t.total))
	switch phase {
	case appUpdateProgressVerifying:
		return s + ", проверка файла…"
	case appUpdateProgressCancelling:
		return s + ", отмена загрузки…"
	case appUpdateProgressCancelled:
		return s + ", загрузка отменена"
	case appUpdateProgressReady:
		return s + ", скачано и проверено"
	case appUpdateProgressFailed:
		return s + ", не удалось скачать или проверить"
	}
	if n == t.total && t.total > 0 {
		return s + ", завершение загрузки…"
	}
	if n == 0 || now.Sub(t.meter.lastData) >= appUpdateProgressWaiting {
		since := t.meter.lastData
		if n == 0 {
			since = t.meter.startedAt
		}
		s += ", ожидание данных"
		if !since.IsZero() && now.Sub(since) >= appUpdateProgressWaiting {
			s += fmt.Sprintf(" (%d с)", now.Sub(since)/time.Second)
		}
		return s + ", скорость 0 Б/с"
	}
	if !t.meter.rateReady {
		return s + ", измерение скорости…"
	}
	return s + ", скорость " + appUpdateHumanRate(t.meter.rate)
}
