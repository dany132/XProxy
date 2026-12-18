//go:build windows

package main

import (
	"fmt"
)

const wmProbe = 0x8002
const idTCP = 310

const (
	serverMetricTCP = iota
	serverMetricHTTPS
	serverMetricSpeed
	serverMetricCount
)

const serverMetricSuccess = 0x94d48a // #8AD494; keep other graphite UI accents neutral.

type serverMetrics [serverMetricCount]string

type probeUpdate struct {
	id            string
	column        int
	value, detail string
	reset         bool
}

type serverProbeStep struct {
	id, column int
	label      string
}

var serverProbeSteps = [...]serverProbeStep{
	{idTCP, serverMetricTCP, "TCP"},
	{idTest, serverMetricHTTPS, "HTTPS"},
	{idSpeed, serverMetricSpeed, "Скорость загрузки"},
}

var metrics = map[string]serverMetrics{}
var probeResults = make(chan probeUpdate, 1)

func updateProbe(u probeUpdate) {
	if u.reset {
		for _, p := range state.Profiles {
			r := metrics[p.ID]
			r[u.column] = "В очереди"
			metrics[p.ID] = r
		}
	} else {
		r := metrics[u.id]
		r[u.column] = u.value
		metrics[u.id] = r
	}
	call("InvalidateRect", controls[idProfiles], 0, 0)
	if u.detail != "" {
		journalLine(u.detail, u.value == "Ошибка")
	}
}

func postProbe(u probeUpdate) {
	probeResults <- u
	call("PostMessageW", win, wmProbe, 0, 0)
}

func selectedServerProbeSteps(check int) []serverProbeStep {
	if check == idCheckAll {
		return serverProbeSteps[:]
	}
	for i, s := range serverProbeSteps {
		if s.id == check {
			return serverProbeSteps[i : i+1]
		}
	}
	return nil
}

func probeServers(check int) {
	s := cloneState()
	pending := selectedServerProbeSteps(check)
	if len(s.Profiles) == 0 || len(pending) == 0 || busy {
		return
	}
	running := active
	for _, c := range pending {
		updateProbe(probeUpdate{column: c.column, reset: true})
	}
	label := pending[0].label
	if check == idCheckAll {
		label = "Общая проверка"
	}
	task(func() taskResult {
		passed := 0
		for _, p := range s.Profiles {
			for _, c := range pending {
				postProbe(probeUpdate{id: p.ID, column: c.column, value: "…"})
				value, details, err := probeServer(p, running, c.id)
				if err != nil {
					value, details = "Ошибка", c.label+": "+err.Error()
				} else {
					passed++
				}
				postProbe(probeUpdate{id: p.ID, column: c.column, value: value, detail: p.Name + " · " + details})
			}
		}
		return taskResult{msg: fmt.Sprintf("%s — успешно %d из %d", label, passed, len(s.Profiles)*len(pending))}
	})
}

func probeServer(p Profile, active *coreRun, check int) (string, string, error) {
	switch check {
	case idTCP:
		return tcpDelay(p)
	case idTest, idSpeed:
	default:
		return "", "", fmt.Errorf("неподдерживаемая проверка")
	}
	port := 0
	if active != nil && active.alive() {
		port = active.ports[p.ID]
	}
	if port == 0 {
		temporary, _, err := startCore(State{Profiles: []Profile{p}}, []string{p.ID})
		if err != nil {
			return "", "", err
		}
		defer temporary.stop()
		port = temporary.ports[p.ID]
	}
	if check == idSpeed {
		return downloadSpeed(port)
	}
	return webDelay(port, "https")
}
