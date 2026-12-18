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
	pickerUse     = 1
	pickerCancel  = 2
)

type processPicker struct {
	window, search, list, choose uintptr
	all, filtered                []string
	result                       string
}

var picker processPicker
var pickerClassRegistered bool

func (p *processPicker) refresh(reload bool) {
	if reload {
		paths, err := runningExecutables()
		if err != nil {
			message(fmt.Sprintf("Не удалось прочитать список процессов: %v", err), 0x10)
			return
		}
		p.all = paths
	}
	query := strings.ToLower(strings.TrimSpace(textOf(p.search)))
	p.filtered = p.filtered[:0]
	send(p.list, 0xb, 0, 0)
	send(p.list, 0x184, 0, 0)
	for _, path := range p.all {
		if strings.Contains(strings.ToLower(path), query) {
			p.filtered = append(p.filtered, path)
			send(p.list, 0x180, 0, uintptr(unsafe.Pointer(utf(filepath.Base(path)+"    |    "+path))))
		}
	}
	if len(p.filtered) > 0 {
		send(p.list, 0x186, 0, 0)
	}
	send(p.list, 0xb, 1, 0)
	call("InvalidateRect", p.list, 0, 1)
	var enabled uintptr
	if len(p.filtered) > 0 {
		enabled = 1
	}
	call("EnableWindow", p.choose, enabled)
}

func processPickerWnd(h, m, w, l uintptr) uintptr {
	switch m {
	case 0x133, 0x134, 0x138:
		return controlColors(int(m), w, l)
	case 0x2b:
		drawAction((*drawItem)(unsafe.Pointer(l)))
		return 1
	case 0x111:
		id, notification := int(w&0xffff), int(w>>16)
		switch {
		case id == pickerSearch && notification == 0x300:
			picker.refresh(false)
		case id == pickerRefresh && notification == 0:
			picker.refresh(true)
		case id == pickerUse && notification == 0 || id == pickerList && notification == 2:
			i := int(int32(send(picker.list, 0x188, 0, 0)))
			if i >= 0 && i < len(picker.filtered) {
				picker.result = picker.filtered[i]
				call("DestroyWindow", h)
			}
		case id == pickerCancel && notification == 0:
			call("DestroyWindow", h)
		}
		return 0
	case 0x10:
		call("DestroyWindow", h)
		return 0
	case 2:
		picker.window = 0
		return 0
	}
	return call("DefWindowProcW", h, m, w, l)
}

func chooseRunningExe() string {
	instance, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	name := utf("XProxyRunningPrograms")
	if !pickerClassRegistered {
		wc := wndClass{WndProc: syscall.NewCallback(processPickerWnd), Instance: instance, Cursor: call("LoadCursorW", 0, 32512), Icon: appIcon, SmallIcon: smallAppIcon, Background: windowBrush, ClassName: name}
		wc.Size = uint32(unsafe.Sizeof(wc))
		pickerClassRegistered = call("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) != 0
		if !pickerClassRegistered {
			return ""
		}
	}
	var bounds windowRect
	call("GetWindowRect", win, uintptr(unsafe.Pointer(&bounds)))
	picker = processPicker{}
	picker.window = call("CreateWindowExW", 0x10001, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(utf("Запущенные программы"))), 0x80c80000,
		uintptr(int(bounds.left)+35), uintptr(int(bounds.top)+40), 710, 455, win, 0, instance, 0)
	if picker.window == 0 {
		return ""
	}
	applyDarkTitle(picker.window)
	add := func(class, caption string, style, ex uintptr, x, y, width, height, id int) uintptr {
		h := call("CreateWindowExW", ex, uintptr(unsafe.Pointer(utf(class))), uintptr(unsafe.Pointer(utf(caption))), 0x50000000|style,
			uintptr(x), uintptr(y), uintptr(width), uintptr(height), picker.window, uintptr(id), instance, 0)
		send(h, 0x30, font, 1)
		styleNativeControl(h, class)
		return h
	}
	add("STATIC", "Поиск по имени или пути к EXE", 0, 0, 20, 16, 650, 22, 0)
	picker.search = add("EDIT", "", 0x10080, 0x200, 20, 42, 518, 30, pickerSearch)
	add("BUTTON", "Обновить список", 0x1000b, 0, 549, 41, 126, 32, pickerRefresh)
	picker.list = add("LISTBOX", "", 0x00310101, 0x200, 20, 84, 655, 270, pickerList)
	send(picker.list, 0x194, 1800, 0)
	add("BUTTON", "Отмена", 0x1000b, 0, 423, 368, 108, 33, pickerCancel)
	picker.choose = add("BUTTON", "Выбрать", 0x1000b, 0, 541, 368, 134, 33, pickerUse)
	picker.refresh(true)
	call("EnableWindow", win, 0)
	call("ShowWindow", picker.window, 1)
	call("SetFocus", picker.search)
	var m msg
	for picker.window != 0 {
		r := int32(call("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			if r == 0 {
				call("PostQuitMessage", m.WParam)
			}
			break
		}
		if m.Message == 0x100 && (m.WParam == 0x0d || m.WParam == 0x1b) {
			command := pickerUse
			if m.WParam == 0x1b {
				command = pickerCancel
			}
			send(picker.window, 0x111, uintptr(command), 0)
			continue
		}
		if call("IsDialogMessageW", picker.window, uintptr(unsafe.Pointer(&m))) == 0 {
			call("TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	call("EnableWindow", win, 1)
	call("SetActiveWindow", win)
	return picker.result
}
