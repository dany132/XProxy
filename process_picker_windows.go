//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

type processEntry struct {
	size, usage, pid             uint32
	heapID                       uintptr
	moduleID, threads, parentPID uint32
	basePriority                 int32
	flags                        uint32
	name                         [260]uint16
}

func runningExecutables() ([]string, error) {
	snapshot, _, err := kernel.NewProc("CreateToolhelp32Snapshot").Call(2, 0)
	if snapshot == ^uintptr(0) {
		return nil, err
	}
	closeHandle := kernel.NewProc("CloseHandle")
	defer closeHandle.Call(snapshot)
	entry := processEntry{}
	entry.size = uint32(unsafe.Sizeof(entry))
	first := kernel.NewProc("Process32FirstW")
	next := kernel.NewProc("Process32NextW")
	open := kernel.NewProc("OpenProcess")
	query := kernel.NewProc("QueryFullProcessImageNameW")
	paths := []string{}
	seen := map[string]bool{}
	buffer := make([]uint16, 32768)
	for ok, _, _ := first.Call(snapshot, uintptr(unsafe.Pointer(&entry))); ok != 0; ok, _, _ = next.Call(snapshot, uintptr(unsafe.Pointer(&entry))) {
		p, _, _ := open.Call(0x1000, 0, uintptr(entry.pid))
		if p == 0 {
			continue
		}
		n := uint32(len(buffer))
		ok, _, _ := query.Call(p, 0, uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&n)))
		closeHandle.Call(p)
		if ok == 0 {
			continue
		}
		path := syscall.UTF16ToString(buffer[:n])
		key := strings.ToLower(path)
		if !seen[key] && validExe(path) && !strings.EqualFold(path, ownExe) {
			seen[key] = true
			paths = append(paths, path)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		a, b := strings.ToLower(filepath.Base(paths[i])), strings.ToLower(filepath.Base(paths[j]))
		if a == b {
			return strings.ToLower(paths[i]) < strings.ToLower(paths[j])
		}
		return a < b
	})
	return paths, nil
}

const (
	pickerSearch  = 301
	pickerList    = 302
	pickerRefresh = 303
	pickerHide    = 304
	pickerPath    = 305
	pickerCopy    = 306
	pickerUse     = 1
	pickerCancel  = 2

	pickerStyle    = 0x82cc0000 // WS_CLIPCHILDREN | WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME
	pickerExStyle  = 0x10001    // WS_EX_CONTROLPARENT | WS_EX_DLGMODALFRAME
	pickerMinW     = 650
	pickerMinH     = 370
	pickerDefaultW = 960
	pickerDefaultH = 580

	pickerLVMDeleteItem     = 0x1008
	pickerLVMDeleteAll      = 0x1009
	pickerLVMGetNext        = 0x100c
	pickerLVMEnsureVisible  = 0x1013
	pickerLVMSetColumnWidth = 0x101e
	pickerLVMSetItemState   = 0x102b
	pickerLVMInsertItemW    = 0x104d
	pickerLVMInsertColumnW  = 0x1061
	pickerLVMSetItemTextW   = 0x1074
)

type pickerLVItem struct {
	mask             uint32
	item, sub        int32
	state, stateMask uint32
	text             *uint16
	textMax, image   int32
	param            uintptr
	indent, groupID  int32
	count            uint32
	columns          *uint32
	columnFormats    *int32
	group            int32
}

type pickerLVColumn struct {
	mask                uint32
	format, width       int32
	text                *uint16
	textMax, sub, image int32
	order               int32
	min, initial, ideal int32
}

type pickerNotification struct {
	from, id uintptr
	code     int32
}

type pickerActivateNotification struct {
	header pickerNotification
	item   int32
}

type pickerMinMax struct {
	reserved, maxSize, maxPosition, minTrack, maxTrack point
}

type processPicker struct {
	window, searchLabel, search, list, refreshBtn, hide, pathLabel, path, copyBtn, choose, cancel uintptr
	bodyFont                                                                                      uintptr
	scale, minW, minH, workW, workH                                                               int
	windowsDir                                                                                    string
	read                                                                                          func() ([]string, error)
	copyPath                                                                                      func(string) error
	all, filtered                                                                                 []string
	filling                                                                                       bool
	result                                                                                        string
}

var picker *processPicker
var pickerClassRegistered bool
var pickerInitControls = systemUIProc(loadSystemUIDLL("comctl32.dll"), "InitCommonControlsEx")

func pickerSystemWindowsDirectory() string {
	fn := kernel.NewProc("GetSystemWindowsDirectoryW")
	if fn.Find() != nil {
		return ""
	}
	var b [32768]uint16
	n, _, _ := fn.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if n == 0 || n >= uintptr(len(b)) {
		return ""
	}
	return syscall.UTF16ToString(b[:n])
}

// QueryFullProcessImageNameW returns Win32 paths. Normalize the Win32
// extended-length prefix as well as case and separators for comparison only;
// the displayed/copied path remains exactly the path from the snapshot.
func pickerCleanPath(path string) string {
	switch {
	case strings.HasPrefix(strings.ToLower(path), `\\?\unc\`):
		path = `\\` + path[8:]
	case strings.HasPrefix(path, `\\?\`):
		path = path[4:]
	}
	return filepath.Clean(path)
}

func pickerSystemPath(path, windowsDir string) bool {
	if path == "" || windowsDir == "" {
		return false
	}
	path, windowsDir = pickerCleanPath(path), pickerCleanPath(windowsDir)
	if !filepath.IsAbs(path) || !filepath.IsAbs(windowsDir) {
		return false
	}
	relative, err := filepath.Rel(windowsDir, path)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, `..\`)
}

func (p *processPicker) selectedIndex() int {
	if p.list == 0 {
		return -1
	}
	return int(int32(send(p.list, pickerLVMGetNext, ^uintptr(0), 2))) // LVNI_SELECTED
}

func (p *processPicker) selectedPath() string {
	i := p.selectedIndex()
	if i < 0 || i >= len(p.filtered) {
		return ""
	}
	return p.filtered[i]
}

func (p *processPicker) syncSelection() {
	if p.filling {
		return
	}
	path := p.selectedPath()
	if textOf(p.path) != path {
		setText(p.path, path)
		send(p.path, 0xb1, 0, 0) // EM_SETSEL; show the beginning of a long path.
		send(p.path, 0xb7, 0, 0) // EM_SCROLLCARET
	}
	var enabled uintptr
	if path != "" {
		enabled = 1
	}
	call("EnableWindow", p.choose, enabled)
	call("EnableWindow", p.copyBtn, enabled)
}

func (p *processPicker) showError(s string) {
	call("MessageBoxW", p.window, uintptr(unsafe.Pointer(utf(s))), uintptr(unsafe.Pointer(utf("Запущенные программы"))), 0x30)
}

func (p *processPicker) refresh(reload bool) {
	// Remember only the visible selection, never an old row index or a name.
	selected := p.selectedPath()
	if reload {
		paths, err := p.read()
		if err != nil {
			p.showError(fmt.Sprintf("Не удалось прочитать список процессов: %v", err))
			return
		}
		p.all = paths
	}
	query := strings.ToLower(strings.TrimSpace(textOf(p.search)))
	hideSystem := send(p.hide, 0xf0, 0, 0) == 1 // BM_GETCHECK / BST_CHECKED
	p.filling = true
	p.filtered = p.filtered[:0]
	send(p.list, 0xb, 0, 0) // WM_SETREDRAW
	send(p.list, pickerLVMDeleteAll, 0, 0)
	match := -1
	for _, path := range p.all {
		if !strings.Contains(strings.ToLower(path), query) || hideSystem && pickerSystemPath(path, p.windowsDir) {
			continue
		}
		row := pickerLVItem{mask: 1, item: int32(len(p.filtered)), text: utf(filepath.Base(path))}
		index := int(int32(send(p.list, pickerLVMInsertItemW, 0, uintptr(unsafe.Pointer(&row)))))
		if index < 0 {
			continue
		}
		sub := pickerLVItem{sub: 1, text: utf(path)}
		if index != len(p.filtered) || send(p.list, pickerLVMSetItemTextW, uintptr(index), uintptr(unsafe.Pointer(&sub))) == 0 {
			send(p.list, pickerLVMDeleteItem, uintptr(index), 0)
			continue
		}
		p.filtered = append(p.filtered, path)
		if selected != "" && strings.EqualFold(pickerCleanPath(path), pickerCleanPath(selected)) {
			match = index
		}
	}
	if match >= 0 {
		item := pickerLVItem{state: 3, stateMask: 3} // LVIS_SELECTED | LVIS_FOCUSED
		send(p.list, pickerLVMSetItemState, uintptr(match), uintptr(unsafe.Pointer(&item)))
		send(p.list, pickerLVMEnsureVisible, uintptr(match), 0)
	}
	send(p.list, 0xb, 1, 0)
	p.fitColumns()
	call("InvalidateRect", p.list, 0, 1)
	p.filling = false
	p.syncSelection()
}

func pickerWindowGeometry(owner, work, frame windowRect, dpi int) (bounds windowRect, scale, minW, minH int) {
	fw, fh := int(frame.right-frame.left), int(frame.bottom-frame.top)
	w, h := int(work.right-work.left), int(work.bottom-work.top)
	scale = max(1, min(max(96, dpi)*1000/96, (w-fw)*1000/pickerMinW, (h-fh)*1000/pickerMinH))
	minW, minH = min(w, pickerMinW*scale/1000+fw), min(h, pickerMinH*scale/1000+fh)
	width, height := min(w, pickerDefaultW*scale/1000+fw), min(h, pickerDefaultH*scale/1000+fh)
	x, y := int(work.left)+(w-width)/2, int(work.top)+(h-height)/2
	if owner.right > owner.left && owner.bottom > owner.top {
		x = max(int(work.left), min(int(work.right)-width, (int(owner.left)+int(owner.right)-width)/2))
		y = max(int(work.top), min(int(work.bottom)-height, (int(owner.top)+int(owner.bottom)-height)/2))
	}
	bounds = windowRect{int32(x), int32(y), int32(x + width), int32(y + height)}
	return
}

func (p *processPicker) px(value int) int { return max(1, value*p.scale/1000) }

func (p *processPicker) fitColumns() {
	var client windowRect
	call("GetClientRect", p.list, uintptr(unsafe.Pointer(&client)))
	w := int(client.right - client.left)
	if w < 4 {
		return
	}
	// A SysListView32 report paints/clips each subitem to its own native column.
	processW := min(w-2, max(p.px(140), min(p.px(280), w*29/100)))
	send(p.list, pickerLVMSetColumnWidth, 0, uintptr(processW))
	send(p.list, pickerLVMSetColumnWidth, 1, uintptr(w-processW))
}

func (p *processPicker) layout() {
	if p.list == 0 || p.cancel == 0 {
		return
	}
	var client windowRect
	call("GetClientRect", p.window, uintptr(unsafe.Pointer(&client)))
	w, h := int(client.right), int(client.bottom)
	if w <= 0 || h <= 0 {
		return
	}
	px := p.px
	pad, gap := px(16), px(8)
	right, inner := w-pad, w-2*pad
	move := func(ctl uintptr, x, y, cw, ch int) {
		call("SetWindowPos", ctl, 0, uintptr(x), uintptr(y), uintptr(max(1, cw)), uintptr(max(1, ch)), 0x14) // SWP_NOZORDER | SWP_NOACTIVATE
	}
	refreshW, copyW, actionW := px(158), px(150), px(109)
	move(p.searchLabel, pad, px(12), inner, px(20))
	move(p.search, pad, px(36), inner-gap-refreshW, px(30))
	move(p.refreshBtn, right-refreshW, px(36), refreshW, px(30))
	listTop, listBottom := px(78), h-px(129)
	move(p.list, pad, listTop, inner, listBottom-listTop)
	move(p.pathLabel, pad, h-px(120), inner, px(20))
	move(p.path, pad, h-px(96), inner-gap-copyW, px(30))
	move(p.copyBtn, right-copyW, h-px(96), copyW, px(30))
	footerY := h - px(47)
	move(p.hide, pad, footerY, max(1, inner-2*actionW-gap*2), px(32))
	move(p.cancel, right-2*actionW-gap, footerY, actionW, px(32))
	move(p.choose, right-actionW, footerY, actionW, px(32))
	p.fitColumns()
}

func (p *processPicker) accept(h uintptr) {
	if path := p.selectedPath(); path != "" {
		p.result = path
		call("DestroyWindow", h)
	}
}

func processPickerWnd(h, m, w, l uintptr) uintptr {
	p := picker
	if p == nil || p.window != 0 && p.window != h {
		return call("DefWindowProcW", h, m, w, l)
	}
	switch m {
	case 0x24: // WM_GETMINMAXINFO
		bounds := (*pickerMinMax)(unsafe.Pointer(l))
		bounds.minTrack = point{int32(p.minW), int32(p.minH)}
		bounds.maxTrack = point{int32(p.workW), int32(p.workH)}
		return 0
	case 0x5: // WM_SIZE
		if w != 1 {
			p.layout()
		}
	case 0x133, 0x134, 0x135, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x4e: // WM_NOTIFY
		if l != 0 {
			n := (*pickerNotification)(unsafe.Pointer(l))
			if n.from == p.list && p.list != 0 {
				switch n.code {
				case -101: // LVN_ITEMCHANGED
					p.syncSelection()
				case -3: // NM_DBLCLK; empty space is never an accept action.
					a := (*pickerActivateNotification)(unsafe.Pointer(l))
					if a.item >= 0 && int(a.item) == p.selectedIndex() {
						p.accept(h)
					}
				}
			}
		}
		return 0
	case 0x111:
		id, notification := int(w&0xffff), int(w>>16)
		switch {
		case id == pickerSearch && notification == 0x300 && p.search != 0:
			p.refresh(false)
		case id == pickerRefresh && notification == 0:
			p.refresh(true)
		case id == pickerHide && notification == 0:
			p.refresh(false)
		case id == pickerCopy && notification == 0:
			if path := p.selectedPath(); path != "" {
				if err := p.copyPath(path); err != nil {
					p.showError("Не удалось скопировать путь: " + err.Error())
				}
			}
		case id == pickerUse && notification == 0:
			p.accept(h)
		case id == pickerCancel && notification == 0:
			call("DestroyWindow", h)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 0x82: // WM_NCDESTROY, after the controls have been destroyed.
		p.window = 0
		if p.bodyFont != 0 {
			gdi.NewProc("DeleteObject").Call(p.bodyFont)
			p.bodyFont = 0
		}
	}
	return call("DefWindowProcW", h, m, w, l)
}

// The fixture and production entry point build the same native dialog. Tests
// supply a synthetic snapshot provider and clipboard sink; no user processes
// or clipboard are accessed by them.
func createProcessPicker(owner uintptr, work windowRect, dpi int, folder string, read func() ([]string, error), copyPath func(string) error) *processPicker {
	if picker != nil && picker.window != 0 || work.right <= work.left || work.bottom <= work.top || read == nil || copyPath == nil {
		return nil
	}
	if pickerInitControls == 0 {
		return nil
	}
	cc := [2]uint32{8, 1} // INITCOMMONCONTROLSEX / ICC_LISTVIEW_CLASSES
	if ok, _, _ := syscall.SyscallN(pickerInitControls, uintptr(unsafe.Pointer(&cc))); ok == 0 {
		return nil
	}
	instance, name := moduleHandle(), utf("XProxyRunningPrograms")
	if !pickerClassRegistered {
		wc := wndClass{WndProc: syscall.NewCallback(processPickerWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: name}
		wc.Size = uint32(unsafe.Sizeof(wc))
		pickerClassRegistered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !pickerClassRegistered {
			return nil
		}
	}
	var parent, frame windowRect
	if owner != 0 {
		call("GetWindowRect", owner, uintptr(unsafe.Pointer(&parent)))
	}
	adjust := user.NewProc("AdjustWindowRectExForDpi")
	adjusted := false
	if adjust.Find() == nil {
		ok, _, _ := adjust.Call(uintptr(unsafe.Pointer(&frame)), pickerStyle, 0, pickerExStyle, uintptr(dpi))
		adjusted = ok != 0
	}
	if !adjusted {
		call("AdjustWindowRectEx", uintptr(unsafe.Pointer(&frame)), pickerStyle, 0, pickerExStyle)
	}
	bounds, scale, minW, minH := pickerWindowGeometry(parent, work, frame, dpi)
	p := &processPicker{scale: scale, minW: minW, minH: minH, workW: int(work.right - work.left), workH: int(work.bottom - work.top), windowsDir: folder, read: read, copyPath: copyPath}
	picker = p
	p.window = call("CreateWindowExW", pickerExStyle, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(utf("Запущенные программы"))), pickerStyle,
		uintptr(bounds.left), uintptr(bounds.top), uintptr(bounds.right-bounds.left), uintptr(bounds.bottom-bounds.top), owner, 0, instance, 0)
	if p.window == 0 {
		picker = nil
		return nil
	}
	fail := func() *processPicker {
		call("DestroyWindow", p.window)
		picker = nil
		return nil
	}
	applyDarkTitle(p.window)
	p.bodyFont = uiFont(uintptr(p.px(15)), 400)
	add := func(class, caption string, style, ex uintptr, id int) uintptr {
		h := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x50000000|style,
			0, 0, 1, 1, p.window, uintptr(id), instance, 0)
		if h != 0 {
			send(h, 0x30, p.bodyFont, 1)
			styleNativeControl(h, class)
		}
		return h
	}
	p.searchLabel = add("STATIC", "Поиск по имени или пути к EXE", 0, 0, 0)
	p.search = add("EDIT", "", 0x10080, 0x200, pickerSearch)
	p.refreshBtn = add("BUTTON", "Обновить список", 0x1000b, 0, pickerRefresh)
	p.list = add("SysListView32", "", 0x1800d, 0x200, pickerList) // LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER | WS_TABSTOP
	p.pathLabel = add("STATIC", "Полный путь", 0, 0, 0)
	p.path = add("EDIT", "", 0x10880, 0x200, pickerPath) // WS_TABSTOP | ES_AUTOHSCROLL | ES_READONLY
	p.copyBtn = add("BUTTON", "Копировать путь", 0x1000b, 0, pickerCopy)
	p.hide = add("BUTTON", "Скрывать системные", 0x10003, 0, pickerHide) // WS_TABSTOP | BS_AUTOCHECKBOX, initially unchecked
	p.cancel = add("BUTTON", "Отмена", 0x1000b, 0, pickerCancel)
	p.choose = add("BUTTON", "Добавить", 0x1000b, 0, pickerUse)
	for _, h := range [...]uintptr{p.searchLabel, p.search, p.refreshBtn, p.list, p.pathLabel, p.path, p.copyBtn, p.hide, p.cancel, p.choose} {
		if h == 0 {
			return fail()
		}
	}
	send(p.list, 0x1036, 0, 0x10020) // LVM_SETEXTENDEDLISTVIEWSTYLE / DOUBLEBUFFER | FULLROWSELECT
	send(p.list, 0x1001, 0, panelColor)
	send(p.list, 0x1024, 0, textColorLight)
	send(p.list, 0x1026, 0, panelColor)
	for index, title := range []string{"Процесс", "Путь"} {
		col := pickerLVColumn{mask: 0x6, width: 10, text: utf(title)}
		if int32(send(p.list, pickerLVMInsertColumnW, uintptr(index), uintptr(unsafe.Pointer(&col)))) < 0 {
			return fail()
		}
	}
	send(p.path, 0xc5, 32767, 0) // EM_SETLIMITTEXT
	p.layout()
	p.syncSelection()
	return p
}

func chooseRunningExe() string {
	owner := win
	work := mainWorkArea(call("MonitorFromWindow", owner, 2))
	dpi := systemDPI()
	if d := user.NewProc("GetDpiForWindow"); d.Find() == nil && owner != 0 {
		if v, _, _ := d.Call(owner); v != 0 {
			dpi = int(v)
		}
	}
	p := createProcessPicker(owner, work, dpi, pickerSystemWindowsDirectory(), runningExecutables, copyProgramPath)
	if p == nil {
		message("Не удалось открыть список запущенных программ.", 0x30)
		return ""
	}
	defer func() {
		if p.window != 0 {
			call("DestroyWindow", p.window)
		}
		picker = nil
		call("EnableWindow", owner, 1)
		call("SetActiveWindow", owner)
	}()
	call("EnableWindow", owner, 0)
	call("ShowWindow", p.window, 1)
	p.refresh(true)
	call("SetFocus", p.search)
	var m msg
	for p.window != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && (m.Hwnd == p.window || call("IsChild", p.window, m.Hwnd) != 0) {
			switch m.WParam {
			case 'A':
				if m.Hwnd == p.path && call("GetKeyState", 0x11)&0x8000 != 0 {
					send(p.path, 0xb1, 0, ^uintptr(0)) // Ctrl+A in the read-only edit.
					continue
				}
			case 0x1b:
				send(p.window, 0x111, pickerCancel, 0)
				continue
			case 0x0d:
				command := pickerUse
				switch m.Hwnd {
				case p.cancel:
					command = pickerCancel
				case p.refreshBtn:
					command = pickerRefresh
				case p.copyBtn:
					command = pickerCopy
				case p.hide:
					send(p.hide, 0xf5, 0, 0) // BM_CLICK
					continue
				}
				send(p.window, 0x111, uintptr(command), 0)
				continue
			}
		}
		if call("IsDialogMessageW", p.window, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	return p.result
}
