//go:build windows

package main

import (
	"syscall"
	"time"
	"unsafe"
)

var richEdit = syscall.NewLazyDLL("Msftedit.dll")
var hasRichJournal bool
var journalLineMetric struct {
	hwnd, font uintptr
	height     int32
}

const (
	journalBackground = dashboardListColor
	journalTextX      = dashboardLeftEdge + 20
	journalViewportX  = dashboardLeftEdge + 10
	journalTitleY     = dashboardJournalY + 9
	journalTitleH     = 27 // Same as the other section titles; includes the native font descender.
	journalTitleGap   = 6
	journalViewportY  = journalTitleY + journalTitleH + journalTitleGap + journalHeaderH
	journalViewportW  = dashboardEndX - dashboardLeftEdge - 20
	journalViewportH  = 771 - journalViewportY // Keep the 20px lower inset.
)

type journalFormat struct {
	size, mask, effects uint32
	height, offset      int32
	color               uint32
	charset, pitch      byte
	face                [32]uint16
}
type scrollInfo struct {
	size, mask       uint32
	minimum, maximum int32
	page             uint32
	position, track  int32
}

func journalAtBottom(h uintptr) bool {
	info := scrollInfo{mask: 0x07} // SIF_RANGE | SIF_PAGE | SIF_POS
	info.size = uint32(unsafe.Sizeof(info))
	if call("GetScrollInfo", h, 1, uintptr(unsafe.Pointer(&info))) == 0 || info.page == 0 {
		return true
	}
	last := max(int64(info.minimum), int64(info.maximum)-int64(info.page)+1)
	return int64(info.position) >= last-1
}

func createJournal() {
	class := "EDIT"
	hasRichJournal = richEdit.Load() == nil
	if hasRichJournal {
		class = "RICHEDIT50W"
	}
	journalLineMetric.hwnd, journalLineMetric.font, journalLineMetric.height = 0, 0, 0
	h := ctrl(class, "", 0x00200000|0x0004|0x0800|0x0040|0x00010000, 0, journalViewportX, journalViewportY, journalViewportW, journalViewportH, idLog)
	journalTable = journalTableView{h: h}
	installJournalSurface(h)
	if hasRichJournal {
		send(h, 0x435, 0, 100000) // EM_EXLIMITTEXT
		// Rows are manually clipped to their measured cells. A soft wrap
		// would split one table row and move the native scroll alignment.
		send(h, 0x448, 0, 0) // EM_SETTARGETDEVICE: zero width disables soft wrap.
	}
	restoreJournalBackground(h)
	resizeJournalInset()
}

func journalTextBounds(r windowRect) windowRect {
	side := int32(scaleMain(journalTextX) - scaleMain(journalViewportX))
	vertical := int32(scaleMain(11) / 2)
	return windowRect{r.left + side, r.top + vertical, r.right - side, r.bottom - vertical}
}

func resizeJournalInset() {
	h := controls[idLog]
	if h == 0 {
		return
	}
	var r windowRect
	call("GetClientRect", h, uintptr(unsafe.Pointer(&r)))
	r = journalTextBounds(r)
	if hasRichJournal {
		journalTable.updateWidth(h, journalTableColumns(r.right-r.left))
	}
	// RichEdit pins the final pixel at the bottom of its formatting rectangle.
	// If that rectangle contains a fractional line, bottom-follow exposes the
	// tail of the preceding line at the top. Keep complete rows and distribute
	// any spare pixels between the top and bottom padding. This does not resize
	// the child control or change the horizontal alignment.
	if lineHeight := journalNativeLineHeight(h); lineHeight > 0 && r.bottom-r.top >= lineHeight {
		spare := (r.bottom - r.top) % lineHeight
		r.top += spare / 2
		r.bottom -= spare - spare/2
	}
	// Use EM_SETRECT after the batched moves: EM_SETRECTNP changes the
	// drawing bounds but leaves RichEdit's scrollbar page on the old size.
	send(h, 0xb3, 0, uintptr(unsafe.Pointer(&r))) // EM_SETRECT
}

// Read RichEdit's actual line advance rather than a guessed font metric:
// the native control adds its own line spacing at some DPI settings.
func journalNativeLineHeight(h uintptr) int32 {
	if !hasRichJournal {
		return 0
	}
	hfont := send(h, 0x31, 0, 0) // WM_GETFONT
	if h != journalLineMetric.hwnd || hfont != journalLineMetric.font {
		journalLineMetric.hwnd, journalLineMetric.font, journalLineMetric.height = h, hfont, 0
	}
	if journalLineMetric.height != 0 {
		return journalLineMetric.height
	}
	second := send(h, 0xbb, 1, 0) // EM_LINEINDEX
	if second == 0 || second == ^uintptr(0) {
		return 0
	}
	var a, b point
	send(h, 0xd6, uintptr(unsafe.Pointer(&a)), 0) // EM_POSFROMCHAR
	send(h, 0xd6, uintptr(unsafe.Pointer(&b)), second)
	if b.Y > a.Y && b.Y-a.Y <= int32(max(1, scaleMain(50))) {
		journalLineMetric.height = b.Y - a.Y
	}
	return journalLineMetric.height
}

type journalResizeState struct {
	h         uintptr
	follow    bool
	scroll    point
	firstLine uintptr
}

func captureJournalResize(h uintptr) journalResizeState {
	s := journalResizeState{h: h, follow: journalAtBottom(h)}
	if !s.follow {
		s.firstLine = send(h, 0xce, 0, 0) // EM_GETFIRSTVISIBLELINE
		if hasRichJournal {
			send(h, 0x4dd, 0, uintptr(unsafe.Pointer(&s.scroll))) // EM_GETSCROLLPOS
		}
	}
	return s
}

func restoreJournalResize(s journalResizeState) {
	if s.follow {
		send(s.h, 0x115, 7, 0) // WM_VSCROLL, SB_BOTTOM
		return
	}
	if hasRichJournal {
		var current point
		send(s.h, 0x4dd, 0, uintptr(unsafe.Pointer(&current)))
		if current != s.scroll {
			send(s.h, 0x4de, 0, uintptr(unsafe.Pointer(&s.scroll))) // EM_SETSCROLLPOS
		}
	} else if current := send(s.h, 0xce, 0, 0); current != s.firstLine {
		send(s.h, 0xb6, 0, s.firstLine-current) // EM_LINESCROLL
	}
}

func log(s string) {
	journalLine(s, false)
}

func journalLine(s string, failed bool) {
	h := controls[idLog]
	if h == 0 {
		return
	}
	if journalTable.append(h, s, failed) {
		return
	}
	journalFallbackLine(h, time.Now().Format("15:04:05"), s, failed)
}

func journalFallbackLine(h uintptr, stamp, s string, failed bool) {
	follow := journalAtBottom(h)
	var scroll point
	var selectionStart, selectionEnd uint32
	var firstLine uintptr
	if !follow {
		send(h, 0xb0, uintptr(unsafe.Pointer(&selectionStart)), uintptr(unsafe.Pointer(&selectionEnd)))
		firstLine = send(h, 0xce, 0, 0)
		if hasRichJournal {
			send(h, 0x4dd, 0, uintptr(unsafe.Pointer(&scroll))) // EM_GETSCROLLPOS
		}
		send(h, 0xb, 0, 0)
		defer func() {
			send(h, 0xb1, uintptr(selectionStart), uintptr(selectionEnd))
			if hasRichJournal {
				send(h, 0x4de, 0, uintptr(unsafe.Pointer(&scroll))) // EM_SETSCROLLPOS
			} else {
				current := send(h, 0xce, 0, 0)
				send(h, 0xb6, 0, firstLine-current)
			}
			send(h, 0xb, 1, 0)
			invalidateJournalBackground(h)
		}()
	}
	n := call("GetWindowTextLengthW", h)
	if n > 72000 || !hasRichJournal && n > 12000 {
		if hasRichJournal {
			// Remove complete old lines when the live log reaches its memory limit.
			line := send(h, 0xc9, n-48000, 0)
			count := send(h, 0xbb, line+1, 0)
			if count == ^uintptr(0) || count > n {
				count = n - 48000
			}
			if !follow {
				var start, end point
				send(h, 0xd6, uintptr(unsafe.Pointer(&start)), 0)
				send(h, 0xd6, uintptr(unsafe.Pointer(&end)), count)
				scroll.Y = max(0, scroll.Y-max(0, end.Y-start.Y))
				selectionStart -= min(selectionStart, uint32(count))
				selectionEnd -= min(selectionEnd, uint32(count))
			}
			send(h, 0xb1, 0, count)
			send(h, 0xc2, 0, uintptr(unsafe.Pointer(utf(""))))
			n = call("GetWindowTextLengthW", h)
		} else {
			setText(h, "")
			n = 0
			selectionStart, selectionEnd, firstLine = 0, 0, 0
		}
	}
	line := stamp + "  " + s
	if n != 0 {
		line = "\r\n" + line
	}
	send(h, 0xb1, n, n)
	if hasRichJournal {
		cf := journalFormat{mask: 0x40000001, color: textColorLight}
		cf.size = uint32(unsafe.Sizeof(cf))
		if failed {
			cf.color, cf.effects = errorText, 1
		}
		send(h, 0x444, 1, uintptr(unsafe.Pointer(&cf))) // EM_SETCHARFORMAT, SCF_SELECTION
	}
	send(h, 0xc2, 0, uintptr(unsafe.Pointer(utf(line))))
	if hasRichJournal && journalLineMetric.height == 0 {
		// Rectangle setup occurs before the first log entry. Once RichEdit
		// knows a real line advance, fit the initial viewport to whole lines.
		resizeJournalInset()
	}
	if follow {
		send(h, 0x115, 7, 0) // WM_VSCROLL, SB_BOTTOM
	}
}
