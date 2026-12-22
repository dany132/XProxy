//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	browserProxyDirect   uint32 = 1
	browserProxyExplicit uint32 = 2
	browserProxyPAC      uint32 = 4
	browserProxyDetect   uint32 = 8
)

type browserProxyState struct {
	Flags      uint32
	Server     string
	BypassHash [32]byte
	PACHash    [32]byte
}

type browserProxyBackend interface {
	current() (browserProxyState, error)
	change(flags uint32, server string) error
	notify()
}

type browserProxyRecovery struct {
	Before  browserProxyState
	Applied browserProxyState
}

func (j browserProxyRecovery) valid() bool {
	if j.Before.Flags & ^(browserProxyDirect|browserProxyDetect) != 0 ||
		j.Applied.Flags != browserProxyDirect|browserProxyExplicit ||
		j.Before.BypassHash != j.Applied.BypassHash || j.Before.PACHash != j.Applied.PACHash {
		return false
	}
	port, ok := strings.CutPrefix(j.Applied.Server, "127.0.0.1:")
	n, e := strconv.Atoi(port)
	return ok && e == nil && n >= 1024 && n <= 65535 && strconv.Itoa(n) == port
}

type browserProxyStorage interface {
	load() (*browserProxyRecovery, error)
	save(browserProxyRecovery) error
	remove() error
}

type browserProxyTxn struct {
	backend browserProxyBackend
	journal browserProxyStorage
}

func (t browserProxyTxn) start(port int) error {
	return t.startExpected(port, nil)
}

func (t browserProxyTxn) startExpected(port int, expected *browserProxyState) error {
	if old, e := t.journal.load(); e != nil || old != nil {
		return fmt.Errorf("Сначала восстановите прежний системный прокси Windows")
	}
	before, e := t.backend.current()
	if e != nil {
		return e
	}
	if expected != nil && before != *expected {
		return fmt.Errorf("Настройки системного прокси изменились; переподключение отменено")
	}
	if before.Flags & ^(browserProxyDirect|browserProxyDetect) != 0 {
		return fmt.Errorf("В Windows уже действует другой прокси или сценарий настройки (PAC). XProxy оставил их без изменений")
	}
	// Explicitly configured outside settings (PAC auto-discovery is restored).
	next := before
	next.Flags = browserProxyDirect | browserProxyExplicit
	next.Server = fmt.Sprintf("127.0.0.1:%d", port)
	j := browserProxyRecovery{Before: before, Applied: next}
	if !j.valid() {
		return fmt.Errorf("Недопустимый локальный адрес браузерного прокси")
	}
	if e = t.journal.save(j); e != nil {
		return fmt.Errorf("Не удалось сохранить прежние настройки Windows. Системный прокси не изменён")
	}
	now, e := t.backend.current()
	if e != nil || now != before {
		_ = t.journal.remove()
		return fmt.Errorf("Настройки системного прокси изменились. XProxy не перезаписал их")
	}
	e = t.backend.change(next.Flags, next.Server)
	if e == nil {
		var observed browserProxyState
		observed, e = t.backend.current()
		if e == nil && observed == next {
			t.backend.notify()
			return nil
		}
	}
	if _, e = t.restore(); e != nil {
		return fmt.Errorf("Не удалось применить и восстановить системный прокси; повторите «Отключить»")
	}
	return fmt.Errorf("Windows не приняла настройки системного прокси. Прежние параметры сохранены")
}

// An independent proxy or PAC is never overwritten. Only forget our
// journal after confirming that the changed settings no longer use our proxy.
func (t browserProxyTxn) restore() (bool, error) {
	j, e := t.journal.load()
	if e != nil {
		return false, e
	}
	if j == nil {
		return false, nil
	}
	if !j.valid() {
		return false, fmt.Errorf("Запись восстановления системного прокси повреждена")
	}
	cur, e := t.backend.current()
	if e != nil {
		return false, e
	}
	if cur == j.Before {
		t.backend.notify()
		return false, t.journal.remove()
	}
	// WinINet can reject an option after applying an earlier member of the
	// same list, so handle our two possible partially applied values too.
	ours := (cur.Flags == j.Applied.Flags || cur.Flags == j.Before.Flags) &&
		(cur.Server == j.Applied.Server || cur.Server == j.Before.Server)
	if !ours {
		if cur.Flags&browserProxyExplicit != 0 && cur.Server == j.Applied.Server {
			// A foreign setting (for example PAC) can coexist with our
			// explicit endpoint. Leave both its settings and our recovery
			// record intact; the running core must not be stopped as if
			// Windows had released the endpoint.
			return false, fmt.Errorf("Windows по-прежнему использует адрес прокси XProxy (%s), но настройки изменены извне. Уберите этот адрес в настройках прокси Windows, не меняя другие параметры, и снова нажмите «Отключить».", j.Applied.Server)
		}
		return false, t.journal.remove()
	}
	// The mutable fields still belong to our transaction. Preserve any
	// concurrent editing of the two immutable fields (never leave our proxy
	// pointing at a dead listener just because someone edited the bypass list).
	want := j.Before
	want.BypassHash, want.PACHash = cur.BypassHash, cur.PACHash
	if cur == want {
		t.backend.notify()
		return false, t.journal.remove()
	}
	if e = t.backend.change(want.Flags, want.Server); e != nil {
		return false, e
	}
	after, e := t.backend.current()
	if e != nil {
		return false, e
	}
	if after != want {
		return false, fmt.Errorf("Windows не вернула прежние настройки системного прокси")
	}
	t.backend.notify()
	return true, t.journal.remove()
}

type browserProxyDiskJournal struct{ path string }

func (f browserProxyDiskJournal) load() (*browserProxyRecovery, error) {
	if f.path == "" {
		return nil, fmt.Errorf("Недоступна папка восстановления браузерного прокси")
	}
	h, e := os.Open(f.path)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, fmt.Errorf("Не удалось прочитать запись восстановления браузерного прокси")
	}
	defer h.Close()
	const limit = 128 << 10
	b, e := io.ReadAll(io.LimitReader(h, limit+1))
	if e != nil || len(b) > limit {
		return nil, fmt.Errorf("Не удалось прочитать запись восстановления браузерного прокси")
	}
	plain, e := dpapi(b, false)
	if e != nil {
		return nil, fmt.Errorf("Не удалось открыть журнал прокси для текущей учётной записи Windows")
	}
	defer clear(plain)
	j := new(browserProxyRecovery)
	if json.Unmarshal(plain, j) != nil || !j.valid() {
		return nil, fmt.Errorf("Запись восстановления системного прокси повреждена")
	}
	return j, nil
}
func (f browserProxyDiskJournal) save(j browserProxyRecovery) error {
	if f.path == "" || !j.valid() {
		return fmt.Errorf("Недоступна запись восстановления браузерного прокси")
	}
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	defer clear(b)
	sealed, e := dpapi(b, true)
	if e != nil {
		return e
	}
	return atomicWrite(f.path, sealed)
}
func (f browserProxyDiskJournal) remove() error {
	e := os.Remove(f.path)
	if e != nil && !os.IsNotExist(e) {
		return fmt.Errorf("Не удалось убрать завершённую запись восстановления прокси")
	}
	return nil
}

func browserProxyFlagFile() string {
	if os.Getenv("LOCALAPPDATA") == "" {
		return ""
	}
	return filepath.Join(localDir(), "browser-proxy-recovery.dpapi")
}

var browserProxyMutex sync.Mutex
var browserProxyShuttingDown atomic.Bool

func browserProxyEndSession() {
	browserProxyShuttingDown.Store(true)
	_ = restoreBrowserProxy()
}

func hasBrowserProxyJournal() bool {
	p := browserProxyFlagFile()
	if p == "" {
		return false
	}
	_, e := os.Lstat(p)
	return !os.IsNotExist(e)
}
func liveBrowserTxn() browserProxyTxn {
	return browserProxyTxn{backend: winInetBrowserProxy{}, journal: browserProxyDiskJournal{browserProxyFlagFile()}}
}
func restoreBrowserProxy() error {
	browserProxyMutex.Lock()
	defer browserProxyMutex.Unlock()
	if !hasBrowserProxyJournal() {
		return nil
	}
	_, e := liveBrowserTxn().restore()
	return e
}
func preflightBrowserProxy() error {
	if e := browserProxyOwnUser(); e != nil {
		return e
	}
	if e := inspectBrowserProxyPolicies(); e != nil {
		return e
	}
	if hasBrowserProxyJournal() {
		return fmt.Errorf("Сначала нажмите «Отключить», чтобы восстановить прежние настройки Windows")
	}
	before, e := (winInetBrowserProxy{}).current()
	if e != nil {
		return e
	}
	if before.Flags & ^(browserProxyDirect|browserProxyDetect) != 0 {
		return fmt.Errorf("В Windows уже действует другой прокси или сценарий настройки (PAC). XProxy оставил их без изменений")
	}
	return nil
}
func activateBrowserProxy(r *coreRun) error {
	return activateBrowserProxyExpected(r, nil)
}

func activateBrowserProxyExpected(r *coreRun, expected *browserProxyState) error {
	if r == nil || !r.siteAuto || !r.alive() || !siteAutoHTTPReady(r.sitePort) {
		return fmt.Errorf("Браузерный прокси XProxy не запустился")
	}
	browserProxyMutex.Lock()
	defer browserProxyMutex.Unlock()
	if browserProxyShuttingDown.Load() {
		return fmt.Errorf("Windows завершает работу. Системный прокси не изменён")
	}
	if e := preflightBrowserProxy(); e != nil {
		return e
	}
	if e := liveBrowserTxn().startExpected(r.sitePort, expected); e != nil {
		return e
	}
	r.browserLease = true
	return nil
}

func headerMask(s string) [32]byte { return sha256.Sum256([]byte(s)) }
