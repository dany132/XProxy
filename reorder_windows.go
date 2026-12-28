//go:build windows

package main

import (
	"strings"
	"unsafe"
)

func listReorderMenu(h, l uintptr) {
	const up, down, copyPath = 231, 232, 233
	id, count := idRules, len(displayedRuleIndices)
	if h == controls[idProfiles] {
		id, count = idProfiles, len(state.Profiles)
	}
	var bounds windowRect
	call("GetWindowRect", h, uintptr(unsafe.Pointer(&bounds)))
	x, y := int32(int16(l)), int32(int16(l>>16))
	index := sel(id)
	if int32(l) == -1 {
		x, y = bounds.left+18, bounds.top+25
	} else {
		p := point{X: x, Y: y}
		call("ScreenToClient", h, uintptr(unsafe.Pointer(&p)))
		clientPoint := uintptr(uint16(p.X)) | uintptr(uint16(p.Y))<<16
		hit := send(h, 0x1a9, 0, clientPoint) // LB_ITEMFROMPOINT
		if hit>>16 == 0 && int(hit&0xffff) < count {
			index = int(hit & 0xffff)
			send(h, 0x186, uintptr(index), 0)
			status()
		}
	}
	if index < 0 || index >= count {
		return
	}
	filtered := id == idRules && strings.TrimSpace(textOf(controls[idProgramSearch])) != ""
	a, b := item(up, "Переместить выше"), item(down, "Переместить ниже")
	if index == 0 {
		a.flags = 3
	}
	if index == count-1 {
		b.flags = 3
	}
	other := index
	items := []menuItem{a, b}
	if id == idProfiles {
		items = append(items, item(825, "TCP для всех серверов"), item(826, "GET для всех серверов"), item(820, "Лучший GET-пинг · Ctrl+B"), item(821, "История проверок"), item(822, "Сортировать по GET"), item(823, "Сортировать по скорости"), item(824, "Сортировать по имени"))
	}
	if id == idRules {
		if filtered {
			items = nil
		}
		items = append([]menuItem{item(copyPath, "Копировать путь")}, items...)
	}
	switch openMenu(x, y, items) {
	case 825:
		probeServers(825)
		return
	case 826:
		probeServers(826)
		return
	case 820:
		pickBestGET()
		return
	case 821:
		showMetricHistory(state.Profiles[index])
		return
	case 822:
		sortServers(serverMetricGET, index)
		return
	case 823:
		sortServers(serverMetricSpeed, index)
		return
	case 824:
		sortServers(-1, index)
		return
	case copyPath:
		if id == idRules {
			i := visibleRuleIndex(index)
			if i < 0 {
				return
			}
			if err := copyProgramPath(displayedPrograms[index].path); err != nil {
				message("Не удалось скопировать путь: "+err.Error(), 0x30)
			}
		}
		return
	case up:
		other--
	case down:
		other++
	}
	if filtered || other == index || other < 0 || other >= count {
		return
	}
	next := cloneState()
	if id == idProfiles {
		next.Profiles[index], next.Profiles[other] = next.Profiles[other], next.Profiles[index]
	} else {
		a, b := visibleRuleIndex(index), visibleRuleIndex(other)
		if a < 0 || b < 0 {
			return
		}
		next.Rules[a], next.Rules[b] = next.Rules[b], next.Rules[a]
	}
	if save(next) {
		send(h, 0x186, uintptr(other), 0)
		status()
	}
}
