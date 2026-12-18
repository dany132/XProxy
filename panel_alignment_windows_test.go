//go:build windows

package main

import (
	"testing"
	"unsafe"
)

func checkDashboardPanelAlignment(t *testing.T, h uintptr) {
	t.Helper()
	var ruleTitle, journalTitle uintptr
	for child := call("GetWindow", h, 5); child != 0; child = call("GetWindow", child, 2) {
		switch textOf(child) {
		case "Правила":
			ruleTitle = child
		case "Журнал":
			journalTitle = child
		}
	}
	if ruleTitle == 0 || journalTitle == 0 {
		t.Fatal("panel titles are missing")
	}
	old := dashboardPanels
	defer func() {
		dashboardPanels = old
		layoutDashboardWindow(h, true)
	}()
	for _, split := range []dashboardRatios{{}, {Servers: 1, Work: 1}, {Servers: 9999, Work: 9999}} {
		dashboardPanels = split
		layoutDashboardWindow(h, true)
		table := controlClientRect(h, controls[idRules])
		name := controlClientRect(h, programCount)
		path := controlClientRect(h, mainRuleLabel)
		title := controlClientRect(h, ruleTitle)
		if name.left != title.left || table.left+int32(programNameOffset()) != title.left {
			t.Errorf("rule title, column and row misaligned for split %v: title=%v name=%v table=%v", split, title, name, table)
		}
		if table.left+int32(programPathOffset()) != path.left || name.right >= path.left {
			t.Errorf("path header not aligned with row or overlaps name for split %v: name=%v path=%v table=%v", split, name, path, table)
		}

		viewport := controlClientRect(h, controls[idLog])
		title = controlClientRect(h, journalTitle)
		var textRect, client windowRect
		send(controls[idLog], 0xb2, 0, uintptr(unsafe.Pointer(&textRect))) // EM_GETRECT
		call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
		if viewport.left+textRect.left != title.left {
			t.Errorf("journal title and first glyph origins differ for split %v: title=%v viewport=%v text=%v", split, title, viewport, textRect)
		}
		if title.bottom > viewport.top || client.bottom-int32(scaleMain(18))-viewport.bottom < int32(scaleMain(19)) {
			t.Errorf("journal top or bottom clearance compressed for split %v: title=%v viewport=%v client=%v", split, title, viewport, client)
		}
		if textRect.bottom-textRect.top < int32(scaleMain(72)) {
			t.Errorf("less than four text lines fit in the journal for split %v: %v", split, textRect)
		}
	}
}
