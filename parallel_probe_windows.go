package main

import (
	"context"
	"fmt"
)

// Limit simultaneous TCP connects. All UI updates and diagnostic writes remain serialized.
func parallelTCP(ctx context.Context, profiles []Profile, measure func(Profile, int) (string, string, error), emit func(probeUpdate), record func(int, error)) string {
	type result struct {
		p             Profile
		value, detail string
		err           error
	}
	results := make(chan result, 4)
	passed := 0
	for start := 0; start < len(profiles); start += 4 {
		group := profiles[start:min(start+4, len(profiles))]
		running := 0
		for _, p := range group {
			if ctx.Err() != nil {
				emit(probeUpdate{id: p.ID, column: serverMetricTCP, value: "Отмена"})
				continue
			}
			emit(probeUpdate{id: p.ID, column: serverMetricTCP, value: "…"})
			running++
			go func(p Profile) { v, d, e := measure(p, idTCP); results <- result{p, v, d, e} }(p)
		}
		for i := 0; i < running; i++ {
			r := <-results
			if ctx.Err() == nil {
				record(idTCP, r.err)
			}
			if r.err != nil {
				r.value = "Ошибка"
				r.detail = r.err.Error()
			} else {
				passed++
			}
			emit(probeUpdate{r.p.ID, serverMetricTCP, r.value, r.p.Name + " · " + r.detail})
		}
	}
	return fmt.Sprintf("TCP — успешно %d из %d", passed, len(profiles))
}
