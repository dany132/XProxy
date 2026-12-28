package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestDashboardRecentMeasurements(t *testing.T) {
	for _, v := range []string{"Ошибка", "…", "В очереди", "NaN мс", "-5 мс"} {
		if _, ok := measurement(v); ok {
			t.Fatal(v)
		}
	}
	if v, ok := measurement("3,4 Мбит/с"); !ok || v != 3.4 {
		t.Fatal(v)
	}
	const id = "test040"
	defer delete(metricHistory, id)
	defer delete(getMeasured, id)
	for i := 0; i < 30; i++ {
		rememberMetric(probeUpdate{id, serverMetricGET, "17 мс", "ok"})
	}
	if len(metricHistory[id]) != 12 || time.Since(getMeasured[id]) > time.Minute {
		t.Fatal("history")
	}
	rememberMetric(probeUpdate{id, serverMetricGET, "Ошибка", "timeout"})
	if _, ok := getMeasured[id]; ok {
		t.Fatal("failed server still eligible")
	}
}
func TestSpeedCancellation040(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, _, err := measureDownloadCtx(ctx, http.DefaultClient, "http://127.0.0.1:1", 2, 100, 10, time.Second); err == nil {
		t.Fatal("cancel ignored")
	}
	if _, _, err := downloadSpeedLimit(ctx, 1, 7); err == nil {
		t.Fatal("invalid limit accepted")
	}
}
