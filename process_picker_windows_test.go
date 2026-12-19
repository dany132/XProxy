//go:build windows

package main

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestProcessPickerSystemBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, path, root string
		want             bool
	}{
		{"normal", `C:\WINDOWS\System32\example.exe`, `c:\Windows\`, true},
		{"nested", `C:\Windows\assembly\example.exe`, `C:\Windows`, true},
		{"prefix", `C:\WindowsTools\example.exe`, `C:\Windows`, false},
		{"old install", `C:\Windows.old\System32\example.exe`, `C:\Windows`, false},
		{"other drive", `D:\Windows\example.exe`, `C:\Windows`, false},
		{"windows apps", `C:\Program Files\WindowsApps\Package\example.exe`, `C:\Windows`, false},
		{"similar executable", `C:\Tools\winlogon.exe`, `C:\Windows`, false},
		{"drive-root mix", `C:Windows\example.exe`, `C:\Windows`, false},
		{"dot traversal", `C:\Windows\..\Tools\example.exe`, `C:\Windows`, false},
		{"extended path", `\\?\C:\Windows\System32\example.exe`, `C:\Windows`, true},
		{"redirected-looking root", `E:\SystemRoot\System32\example.exe`, `E:\SystemRoot`, true},
		{"root unavailable", `C:\Windows\System32\example.exe`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pickerSystemPath(tc.path, tc.root); got != tc.want {
				t.Fatalf("system path = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestProcessPickerGeometryFitsOwnerWorkArea(t *testing.T) {
	frame := windowRect{-8, -31, 8, 8}
	for _, tc := range []struct {
		work, owner windowRect
		dpi         int
		small       bool
	}{
		{windowRect{-1800, 100, -600, 900}, windowRect{-1600, 0, -800, 700}, 96, false},
		{windowRect{0, 0, 900, 600}, windowRect{800, 800, 1300, 1000}, 192, true},
		{windowRect{-640, -450, 0, 0}, windowRect{}, 144, true},
	} {
		bounds, scale, mw, mh := pickerWindowGeometry(tc.owner, tc.work, frame, tc.dpi)
		w, h := int(bounds.right-bounds.left), int(bounds.bottom-bounds.top)
		if bounds.left < tc.work.left || bounds.top < tc.work.top || bounds.right > tc.work.right || bounds.bottom > tc.work.bottom ||
			w < mw || h < mh || mw <= 0 || mh <= 0 || scale <= 0 {
			t.Fatalf("picker not contained by the monitor: work=%+v bounds=%+v min=%dx%d scale=%d", tc.work, bounds, mw, mh, scale)
		}
		if !tc.small && (w <= 710 || h <= 455) {
			t.Fatal("fresh picker is not larger than the previous fixed window")
		}
		if tc.small && scale >= tc.dpi*1000/96 {
			t.Fatal("picker did not adapt its layout to the small work area")
		}
	}
}

func closeProcessPickerFixture(p *processPicker) {
	if p.window != 0 {
		call("DestroyWindow", p.window)
	}
	picker = nil
}

func pickerFixtureRow(t *testing.T, p *processPicker, i int) {
	t.Helper()
	v := pickerLVItem{state: 3, stateMask: 3}
	if send(p.list, pickerLVMSetItemState, uintptr(i), uintptr(unsafe.Pointer(&v))) == 0 {
		t.Fatal("cannot select fixture row")
	}
}

func pickerFixtureItemText(t *testing.T, p *processPicker, index, col int) string {
	t.Helper()
	b := make([]uint16, 32768)
	it := pickerLVItem{sub: int32(col), text: &b[0], textMax: int32(len(b))}
	n := send(p.list, 0x1073, uintptr(index), uintptr(unsafe.Pointer(&it))) // LVM_GETITEMTEXTW
	runtime.KeepAlive(b)
	if n == 0 || n >= uintptr(len(b)) {
		t.Fatal("cannot read the full text of the fixture column")
	}
	return syscall.UTF16ToString(b[:n])
}

func checkPickerNativeLayout(t *testing.T, p *processPicker) {
	t.Helper()
	parent := windowRect{}
	call("GetClientRect", p.window, uintptr(unsafe.Pointer(&parent)))
	for _, h := range [...]uintptr{p.search, p.searchLabel, p.list, p.refreshBtn, p.pathLabel, p.path, p.copyBtn, p.hide, p.cancel, p.choose} {
		r := controlClientRect(p.window, h)
		if r.left < 0 || r.top < 0 || r.right > parent.right || r.bottom > parent.bottom || r.left >= r.right || r.top >= r.bottom {
			t.Fatalf("child leaves the client area: child=%+v client=%+v", r, parent)
		}
	}
	field, copyBtn := controlClientRect(p.window, p.path), controlClientRect(p.window, p.copyBtn)
	if field.right >= copyBtn.left || controlClientRect(p.window, p.list).bottom >= controlClientRect(p.window, p.pathLabel).top {
		t.Fatal("path display or toolbar overlaps another control")
	}
	if listClass := controlClass(p.list); !strings.EqualFold(listClass, "SysListView32") {
		t.Fatal("no native report view")
	}
	header := send(p.list, 0x101f, 0, 0)
	if header == 0 || send(header, 0x1200, 0, 0) != 2 {
		t.Fatal("native header needs exactly two columns")
	}
	var first, second windowRect
	if send(header, 0x1207, 0, uintptr(unsafe.Pointer(&first))) == 0 ||
		send(header, 0x1207, 1, uintptr(unsafe.Pointer(&second))) == 0 ||
		first.right != second.left || first.left >= first.right || second.left >= second.right {
		t.Fatalf("native column layouts overlap or leave a gap: %+v %+v", first, second)
	}
	listClient := windowRect{}
	call("GetClientRect", p.list, uintptr(unsafe.Pointer(&listClient)))
	if second.right > listClient.right || second.right <= first.right {
		t.Fatalf("path column exceeds list bounds: %+v %+v", second, listClient)
	}
	for i, want := range []string{"Процесс", "Путь"} {
		var b [32]uint16
		c := pickerLVColumn{mask: 4, text: &b[0], textMax: int32(len(b))}
		if send(p.list, 0x105f, uintptr(i), uintptr(unsafe.Pointer(&c))) == 0 || syscall.UTF16ToString(b[:]) != want {
			t.Fatalf("unexpected native column header %d", i)
		}
	}
	if call("GetWindowLongPtrW", p.path, ^uintptr(15))&0x800 == 0 {
		t.Fatal("full path is not a read-only edit")
	}
}

func TestProcessPickerNativeLayoutAndDPI(t *testing.T) {
	for _, dpi := range []int{96, 120, 144, 192} {
		t.Run(fmt.Sprint(dpi*100/96), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			work := windowRect{0, 0, 3200, 2400}
			long := `C:\Program Files\WindowsApps\` + strings.Repeat("Long name folder\\", 48) + "example.exe"
			p := createProcessPicker(0, work, dpi, `C:\Windows`, func() ([]string, error) {
				return []string{long}, nil
			}, func(string) error { return nil })
			if p == nil {
				t.Fatal("cannot open the native process picker fixture")
			}
			defer closeProcessPickerFixture(p)
			if p.scale != dpi*1000/96 || call("GetWindowLongPtrW", p.window, ^uintptr(15))&0x40000 == 0 {
				t.Fatal("native resize border or expected layout scaling missing")
			}
			p.refresh(true)
			checkPickerNativeLayout(t, p)
			if got := pickerFixtureItemText(t, p, 0, 0); got != "example.exe" {
				t.Fatalf("unexpected Process text: %q", got)
			}
			if got := pickerFixtureItemText(t, p, 0, 1); got != long {
				t.Fatal("Path would lose any characters during native list display")
			}
			pickerFixtureRow(t, p, 0)
			if textOf(p.path) != long || call("IsWindowEnabled", p.choose) == 0 {
				t.Fatal("selected long path is not available in the read-only edit")
			}
			var mm pickerMinMax
			send(p.window, 0x24, 0, uintptr(unsafe.Pointer(&mm)))
			if mm.minTrack.X != int32(p.minW) || mm.minTrack.Y != int32(p.minH) ||
				mm.maxTrack.X != work.right || mm.maxTrack.Y != work.bottom {
				t.Fatalf("unexpected native sizing limits %+v", mm)
			}
			before := controlClientRect(p.window, p.list)
			var frame windowRect
			call("GetWindowRect", p.window, uintptr(unsafe.Pointer(&frame)))
			call("SetWindowPos", p.window, 0, 0, 0, uintptr(frame.right-frame.left+110), uintptr(frame.bottom-frame.top+80), 0x16)
			checkPickerNativeLayout(t, p)
			after := controlClientRect(p.window, p.list)
			if after.right <= before.right || after.bottom <= before.bottom {
				t.Fatal("the native list did not grow with the resizable window")
			}
			call("SetWindowPos", p.window, 0, 0, 0, uintptr(p.minW), uintptr(p.minH), 0x16)
			checkPickerNativeLayout(t, p)
		})
	}
}

func TestProcessPickerNativeSelectionRefreshAndFilter(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	system := `C:\Windows\System32\same.exe`
	ordinary := `C:\Tools\same.exe`
	prefix := `C:\WindowsTools\same.exe`
	apps := `C:\Program Files\WindowsApps\Package\same.exe`
	rows, reads := []string{system, ordinary, prefix, apps}, 0
	var copied string
	p := createProcessPicker(0, windowRect{0, 0, 1200, 1000}, 96, `C:\WINDOWS`, func() ([]string, error) {
		reads++
		return append([]string(nil), rows...), nil
	}, func(s string) error { copied = s; return nil })
	if p == nil {
		t.Fatal("cannot open the native process picker fixture")
	}
	defer closeProcessPickerFixture(p)
	refresh := func() { send(p.window, 0x111, pickerRefresh, p.refreshBtn) }
	hide := func(on bool) {
		var checked uintptr
		if on {
			checked = 1
		}
		send(p.hide, 0xf1, checked, 0)
		send(p.window, 0x111, pickerHide, p.hide)
	}
	assertEmpty := func() {
		t.Helper()
		if p.selectedIndex() != -1 || textOf(p.path) != "" || call("IsWindowEnabled", p.choose) != 0 || call("IsWindowEnabled", p.copyBtn) != 0 {
			t.Fatal("a missing selection was replaced by a neighbor")
		}
		send(p.window, 0x111, pickerUse, p.choose)
		if p.result != "" || p.window == 0 {
			t.Fatal("unselected row was added")
		}
	}
	refresh()
	if reads != 1 || send(p.hide, 0xf0, 0, 0) != 0 || len(p.filtered) != 4 {
		t.Fatal("system filter was not disabled by default")
	}
	assertEmpty()
	pickerFixtureRow(t, p, 1)
	if p.selectedPath() != ordinary {
		t.Fatal("fixture selection did not match process path")
	}
	rows = []string{apps, prefix, system, ordinary}
	refresh()
	if reads != 2 || p.selectedIndex() != 3 || textOf(p.path) != ordinary {
		t.Fatal("refresh failed to carry selection to a new index by exact path")
	}
	hide(true)
	if reads != 2 || len(p.filtered) != 3 || p.filtered[0] != apps || p.filtered[1] != prefix || p.selectedIndex() != 2 || textOf(p.path) != ordinary {
		t.Fatal("system filter changed source data or hid an ordinary app")
	}
	send(p.window, 0x111, pickerCopy, p.copyBtn)
	if copied != ordinary {
		t.Fatal("copy action did not return selected full path")
	}
	setText(p.search, "WindowsApps")
	assertEmpty()
	setText(p.search, "")
	assertEmpty()
	hide(false)
	pickerFixtureRow(t, p, 2)
	if p.selectedPath() != system {
		t.Fatal("failed to choose the synthetic Windows process")
	}
	hide(true)
	assertEmpty()
	hide(false)
	assertEmpty()
	pickerFixtureRow(t, p, 3)
	rows = []string{apps, prefix, system}
	refresh()
	assertEmpty()
	pickerFixtureRow(t, p, 0)
	send(p.window, 0x111, pickerUse, p.choose)
	if p.result != apps || p.window != 0 {
		t.Fatal("Add did not return the exact path of the selected process")
	}
}
