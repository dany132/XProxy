//go:build windows

package main

import (
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Exactly one active row belongs to this object; its pointer is an identity
// independent of native row indices, filtering, resizing and history pruning.
type journalLiveRow struct {
	h          uintptr
	structured bool
	stamp, raw string
	failed     bool
}

func (r *journalLiveRow) update(raw string, failed bool) {
	h := controls[idLog]
	if h == 0 {
		return
	}
	raw = journalCleanCell(raw)
	if r.h != 0 && r.h != h {
		// Never rewrite a replacement control or externally supplied text.
		return
	}
	if r.raw == raw && r.failed == failed {
		return
	}
	stamp := time.Now().Format("15:04:05")
	e := classifyJournal(stamp, raw, failed)
	e.live = r
	if r.h == 0 {
		r.h = h
		r.structured = journalTable.appendEntry(h, e)
		if !r.structured {
			journalFallbackLine(h, stamp, raw, failed)
		}
	} else if r.structured {
		// If another native caller replaced the journal, do not overwrite
		// its text or append an unidentifiable duplicate.
		if !journalTable.updateLive(h, r, e) {
			return
		}
	} else {
		// A fallback EDIT (or externally provided RichEdit content) has no
		// structured row identity. Match only the exact prior row, from the
		// bottom, and never replace whatever happens to be the newest event.
		oldLine := r.stamp + "  " + r.raw
		found := false
		for i := int(send(h, 0xba, 0, 0)) - 1; i >= 0; i-- {
			a, b, text, ok := journalNativeLine(h, uintptr(i))
			if ok && text == oldLine {
				journalReplaceNative(h, a, b, stamp+"  "+raw, failed, nil)
				found = true
				break
			}
		}
		if !found {
			// Old fallback text may have been cleared by its size bound.
			journalFallbackLine(h, stamp, raw, failed)
		}
	}
	r.stamp, r.raw, r.failed = stamp, raw, failed
}

func (r *journalLiveRow) finish() {
	if r.structured {
		for i := range journalTable.entries {
			if journalTable.entries[i].live == r {
				journalTable.entries[i].live = nil
				break
			}
		}
	}
}

func (v *journalTableView) updateLive(h uintptr, key *journalLiveRow, e journalEntry) bool {
	if v.h != h || !hasRichJournal || v.external || v.nativeLength != journalLength(h) {
		return false
	}
	v.updateWidth(h, journalCurrentCols(h))
	if v.external || v.cols[4] <= 0 {
		return false
	}
	count := send(h, 0xba, 0, 0)
	for i, old := range v.entries {
		if old.live != key {
			continue
		}
		// Confirm the actual native row still matches the tracked one
		// before touching it. The length guard alone cannot detect an
		// externally replaced paragraph of equal length.
		var a, b uintptr
		if v.visible(old) && v.visible(e) {
			var ok bool
			if count == 0 || i != len(v.entries)-1 {
				return false
			}
			a, b, ok = v.checkedNativeRow(h, count-1, old)
			if !ok {
				v.external = true
				return false
			}
		}
		v.entries[i] = e
		v.bytes += len(e.raw) - len(old.raw)
		if v.visible(old) != v.visible(e) {
			// Terminal failures must appear in an errors-only journal.
			v.render(h)
			return true
		}
		if !v.visible(e) {
			return true
		}
		withJournalDC(h, func(dc uintptr) {
			row := journalTableLine(e, dc, v.cols)
			journalReplaceNative(h, a, b, row, e.failed, &v.cols)
			v.nativeLength = journalLength(h)
		})
		return true
	}
	// The active row is normally kept at the tail. If a replacement
	// model somehow did prune it, add exactly one new current row.
	return v.appendEntry(h, e)
}

// A native paragraph's character offsets do not agree with WM_GETTEXT CRLF
// expansion. Use RichEdit/EDIT's own line-index and line-text messages.
func journalNativeLine(h, line uintptr) (start, end uintptr, text string, ok bool) {
	start = send(h, 0xbb, line, 0) // EM_LINEINDEX
	if start == ^uintptr(0) || start > journalLength(h) {
		return 0, 0, "", false
	}
	size := send(h, 0xc1, start, 0) // EM_LINELENGTH
	if size > 65530 {
		return 0, 0, "", false
	}
	buf := make([]uint16, size+2)
	buf[0] = uint16(len(buf) - 1)
	n := send(h, 0xc4, line, uintptr(unsafe.Pointer(&buf[0]))) // EM_GETLINE
	if n >= uintptr(len(buf)) || (size != 0 && n == 0) {
		return 0, 0, "", false
	}
	for n > 0 && (buf[n-1] == '\r' || buf[n-1] == '\n') {
		n--
	}
	return start, start + n, syscall.UTF16ToString(buf[:n]), true
}

func journalShiftOffset(p, start, end, inserted uintptr) uintptr {
	if p < start || (p == start && start < end) {
		return p
	}
	if p >= end {
		return start + inserted + (p - end)
	}
	return start + min(p-start, inserted)
}

// Preserve the user's selection and scroll state while replacing only the
// identified row. New traffic can be inserted just before the progress row.
func journalReplaceNative(h, start, end uintptr, text string, failed bool, cols *journalColumns) {
	saved := captureJournalResize(h)
	var selStart, selEnd uint32
	send(h, 0xb0, uintptr(unsafe.Pointer(&selStart)), uintptr(unsafe.Pointer(&selEnd)))
	send(h, 0xb, 0, 0) // WM_SETREDRAW
	send(h, 0xb1, start, end)
	if hasRichJournal {
		journalSetColor(h, failed)
	}
	send(h, 0xc2, 0, uintptr(unsafe.Pointer(utf(text)))) // EM_REPLACESEL
	var after uint32
	send(h, 0xb0, 0, uintptr(unsafe.Pointer(&after)))
	newEnd := max(start, uintptr(after))
	if hasRichJournal {
		send(h, 0xb1, start, newEnd)
		journalSetColor(h, failed)
		if cols != nil {
			withJournalDC(h, func(dc uintptr) { journalSetTabs(h, dc, *cols) })
		}
	}
	send(h, 0xb1, journalShiftOffset(uintptr(selStart), start, end, newEnd-start), journalShiftOffset(uintptr(selEnd), start, end, newEnd-start))
	restoreJournalResize(saved)
	send(h, 0xb, 1, 0)
	invalidateJournalBackground(h)
}

func (v *journalTableView) checkedNativeRow(h, line uintptr, e journalEntry) (a, b uintptr, ok bool) {
	var expected string
	withJournalDC(h, func(dc uintptr) { expected = journalTableLine(e, dc, v.cols) })
	parts := strings.Split(expected, "\r\n")
	if uintptr(len(parts)) > line+1 {
		return 0, 0, false
	}
	for i, part := range parts {
		start, end, actual, valid := journalNativeLine(h, line+1-uintptr(len(parts))+uintptr(i))
		if !valid || actual != part {
			return 0, 0, false
		}
		if i == 0 {
			a = start
		}
		b = end
	}
	return a, b, true
}

func (v *journalTableView) insertNativeAheadOfLive(h, a uintptr, e journalEntry) {
	withJournalDC(h, func(dc uintptr) {
		row := journalTableLine(e, dc, v.cols) + "\r\n"
		journalReplaceNative(h, a, a, row, e.failed, &v.cols)
		v.nativeLength = journalLength(h)
	})
}
