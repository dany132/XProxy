//go:build windows

package main

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

func verifyDNSDialogBoxes(t *testing.T, boxes [dnsControlCount]windowRect, w, h, scale int) {
	t.Helper()
	for i, b := range boxes {
		if b.left < 0 || b.top < 0 || b.right > int32(w) || b.bottom > int32(h) || b.right <= b.left || b.bottom <= b.top {
			t.Fatalf("control %d is outside %dx%d: %+v", i, w, h, b)
		}
		for j, a := range boxes[:i] {
			if a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom {
				t.Fatalf("controls %d and %d overlap: %+v %+v", j, i, a, b)
			}
		}
	}
	p := func(n int) int { return dnsPixels(scale, n) }
	save, cancel := boxes[dnsSaveControl], boxes[dnsCancelControl]
	if save.right != int32(w-p(dnsEditorPad)) || save.bottom != int32(h-p(14)) || save.top != cancel.top ||
		save.left-cancel.right != int32(p(10)) || boxes[dnsResolverInput].right != save.right {
		t.Fatalf("incorrect right or bottom anchors: %+v", boxes)
	}
}

func TestDNSDialogResizeGeometryAt96And144(t *testing.T) {
	for _, scale := range []int{1000, 1500} {
		note := dnsPixels(scale, 64)
		w, h := dnsEditorMinimumClient(scale, note)
		small := dnsEditorGeometry(w, h, scale, note)
		verifyDNSDialogBoxes(t, small, w, h, scale)
		w, h = w+dnsPixels(scale, 180), h+dnsPixels(scale, 81)
		big := dnsEditorGeometry(w, h, scale, dnsPixels(scale, 43))
		verifyDNSDialogBoxes(t, big, w, h, scale)
		for _, i := range []int{dnsProgramsControl, dnsSitesControl, dnsResolverLabel, dnsResolverInput, dnsSitesNote} {
			if big[i].right <= small[i].right || big[i].left != small[i].left {
				t.Fatalf("control %d failed horizontal stretch", i)
			}
		}
		if big[dnsSitesNote].bottom >= small[dnsSitesNote].bottom || big[dnsSaveControl].top <= small[dnsSaveControl].top {
			t.Fatal("note did not reflow or footer did not follow vertical resize")
		}
	}
}

func TestDNSDialogNativeHiddenWindowResizesWithoutChangingSettings(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldWindow, oldProgram, oldSite, oldInput, oldEditing, oldLayout := addWindow, dnsMode, dnsSitesMode, addInput, editingDNS, dnsEditorLayout
	defer func() {
		addWindow, dnsMode, dnsSitesMode, addInput, editingDNS, dnsEditorLayout = oldWindow, oldProgram, oldSite, oldInput, oldEditing, oldLayout
	}()
	if addEditorWindowStyle(false) != 0x80C80000 || addEditorWindowStyle(true)&0x02040000 != 0x02040000 {
		t.Fatal("non-DNS styles changed or DNS is not resizable")
	}
	instance := moduleHandle()
	class := utf("XProxyDNSResizeSelfTest")
	wc := wndClass{WndProc: syscall.NewCallback(addServerWnd), Instance: instance, Background: call("GetSysColorBrush", 5), ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		t.Fatal("could not register hidden DNS test fixture")
	}
	defer call("UnregisterClassW", uintptr(unsafe.Pointer(class)), instance)
	editingDNS = true
	width, height := dnsEditorOuterSize(dnsEditorClientWidth, dnsEditorClientHeight, systemDPI())
	h := call("CreateWindowExW", addEditorExStyle, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf("DNS test fixture"))),
		addEditorWindowStyle(true), 20, 20, uintptr(width), uintptr(height), 0, 0, instance, 0)
	if h == 0 {
		t.Fatal("could not create hidden DNS window")
	}
	defer func() {
		if call("IsWindow", h) != 0 {
			call("DestroyWindow", h)
		}
	}()
	addWindow = h
	font, _, _ := gdi.NewProc("GetStockObject").Call(17) // DEFAULT_GUI_FONT.
	add := func(kind, caption string, style, ex uintptr, x, y, w, hg, id int) uintptr {
		k := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(kind))), uintptr(unsafe.Pointer(utf(caption))), 0x50000000|style,
			uintptr(x), uintptr(y), uintptr(w), uintptr(hg), h, uintptr(id), instance, 0)
		if k == 0 {
			t.Fatalf("native control failed: %s", kind)
		}
		send(k, 0x30, font, 0)
		return k
	}
	const resolver = "https://resolver.example.invalid/dns-query"
	dnsEditorLayout = newDNSDialogLayout(h, add, State{DNS: DNSSettings{SitesEnabled: true, DoHURL: resolver}}, 1000)
	dnsMode, dnsSitesMode, addInput = dnsEditorLayout.child[dnsProgramsControl], dnsEditorLayout.child[dnsSitesControl], dnsEditorLayout.child[dnsResolverInput]
	dnsEditorLayout.layout()
	original := dnsEditorLayout.child
	geometry := func() ([dnsControlCount]windowRect, int, int) {
		var client windowRect
		call("GetClientRect", h, uintptr(unsafe.Pointer(&client)))
		var boxes [dnsControlCount]windowRect
		for i, k := range original {
			boxes[i] = dashboardChildRect(h, k)
		}
		verifyDNSDialogBoxes(t, boxes, int(client.right), int(client.bottom), 1000)
		return boxes, int(client.right), int(client.bottom)
	}
	first, _, _ := geometry()
	var minTrack windowMinMax
	send(h, 0x24, 0, uintptr(unsafe.Pointer(&minTrack)))
	if minTrack.minTrack.X != int32(dnsEditorLayout.minW) || minTrack.minTrack.Y != int32(dnsEditorLayout.minH) ||
		minTrack.minTrack.X >= int32(width) || minTrack.minTrack.Y >= int32(height) {
		t.Fatalf("unexpected minimum size: %+v", minTrack.minTrack)
	}
	send(addInput, 0xb1, 4, 11) // Selection must not be reset by reflow.
	const noMoveOrActivate = 0x2 | 0x4 | 0x10
	call("SetWindowPos", h, 0, 0, 0, uintptr(minTrack.minTrack.X), uintptr(minTrack.minTrack.Y), noMoveOrActivate)
	small, _, _ := geometry()
	call("SetWindowPos", h, 0, 0, 0, uintptr(width+260), uintptr(height+120), noMoveOrActivate)
	big, _, _ := geometry()
	if small[dnsResolverInput].right >= first[dnsResolverInput].right || big[dnsResolverInput].right <= first[dnsResolverInput].right ||
		big[dnsSaveControl].top <= first[dnsSaveControl].top || dnsEditorLayout.child != original {
		t.Fatal("native resize did not reflow existing controls")
	}
	if textOf(addInput) != resolver || send(addInput, 0xb0, 0, 0) != 0x000B0004 ||
		send(dnsMode, 0xf0, 0, 0) != 0 || send(dnsSitesMode, 0xf0, 0, 0) != 1 {
		t.Fatal("native resize lost the selection, resolver or checkbox state")
	}
	next := call("GetNextDlgTabItem", h, dnsMode, 0)
	if next != dnsSitesMode || call("GetNextDlgTabItem", h, dnsSitesMode, 0) != addInput {
		t.Fatal("DNS keyboard tab order changed")
	}
	if call("IsWindowVisible", h) != 0 {
		t.Fatal("fixture must never use the user's visible desktop")
	}
	send(h, 0x111, pickerCancel, 0)
	if addWindow != 0 || dnsEditorLayout.hwnd != 0 {
		t.Fatal("native Cancel did not close the DNS dialog")
	}
}
