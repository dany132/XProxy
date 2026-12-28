//go:build windows

package main

import (
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const programPathWatchInterval = 15 * time.Second
const programPathWatchBatch = 16

type programPathWatchProbe struct {
	expected string
	anchor   string
	applied  string
	identity programPackageIdentity
}

type programPathWatchObservation struct {
	missing bool
	next    string
}

func (o programPathWatchObservation) confirmedAgain(prev programPathWatchObservation) bool {
	if o.missing {
		return prev.missing
	}
	return o.next != "" && strings.EqualFold(o.next, prev.next)
}

type programPathWatchState struct {
	run    *coreRun
	probes []programPathWatchProbe
	seen   map[string]programPathWatchObservation
	offset int
	next   time.Time
	warned bool
}

type programPathWatchResult struct {
	watch        *programPathWatchState
	offset       int
	observations []programPathWatchObservation
}

// State and handoff ownership belong to the window thread only. The worker
// receives a private probe batch and does not dereference the UI state.
var activeProgramPathWatch *programPathWatchState
var programPathWatchPending bool
var programPathWatchResults = make(chan programPathWatchResult, 1)

func newProgramPathWatch(r *coreRun, rules []Rule, applied programRulePaths, now time.Time) *programPathWatchState {
	if r == nil || len(applied) == 0 {
		return nil
	}
	probes := make([]programPathWatchProbe, 0, len(applied))
	added := make(map[string]bool, len(applied))
	for _, rule := range rules {
		key := activityKey(rule.Path)
		if got := applied.lookup(rule.Path); !added[key] {
			added[key] = true
			probes = append(probes, programPathWatchProbe{anchor: rule.Path, applied: got.path, identity: got.identity})
		}
	}
	if len(probes) == 0 {
		return nil
	}
	return &programPathWatchState{run: r, probes: probes, seen: make(map[string]programPathWatchObservation), next: now.Add(programPathWatchInterval)}
}

func detectProgramPathChange(p programPathWatchProbe, resolve func(string) rulePathResult, definitelyMissing func(string) bool) programPathWatchObservation {
	got := resolve(p.anchor)
	if got.path != "" && !got.ambiguous {
		if !strings.EqualFold(got.path, p.applied) {
			return programPathWatchObservation{next: got.path}
		}
		return programPathWatchObservation{}
	}
	// A resolver error or inaccessible registration isn't alone evidence
	// that the applied executable has moved or can no longer be started.
	if p.applied != "" && definitelyMissing(p.applied) {
		return programPathWatchObservation{missing: true}
	}
	return programPathWatchObservation{}
}

func (w *programPathWatchState) accept(r programPathWatchResult) bool {
	if w == nil || w != r.watch || w.warned || r.offset != w.offset || r.offset < 0 || r.offset > len(w.probes) || len(r.observations) == 0 || len(r.observations) > len(w.probes)-r.offset {
		return false
	}
	for i, o := range r.observations {
		key := activityKey(w.probes[r.offset+i].anchor)
		if o.confirmedAgain(w.seen[key]) {
			w.warned = true
			w.seen = nil
			return true
		}
		if !o.missing && o.next == "" {
			delete(w.seen, key)
		} else {
			w.seen[key] = o
		}
	}
	w.offset = (w.offset + len(r.observations)) % len(w.probes)
	return false
}

// The audit checks only fixed local drive paths. Check every existing
// ancestor before its child so a junction is never followed to a remote
// share. Access denied and all other failures are unknown, not "missing".
func programWatchLocalPath(path string) (exists, missing bool) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(path) || !strings.EqualFold(filepath.Clean(path), path) {
		return false, false
	}
	at := volume + string(filepath.Separator)
	if kind, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(at)))); kind != 3 {
		return false, false
	} // DRIVE_FIXED
	for _, part := range strings.Split(strings.TrimPrefix(path, at), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		at = filepath.Join(at, part)
		flags, err := syscall.GetFileAttributes(utf(at))
		if err == syscall.ERROR_FILE_NOT_FOUND || err == syscall.ERROR_PATH_NOT_FOUND {
			return false, true
		}
		if err != nil || flags&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false, false
		}
	}
	return true, false
}

func localProgramPathWatchResolver() programRuleResolver {
	r := windowsProgramRuleResolver()
	// Keep the background watcher at the same fixed-local-path boundary.
	// This diagnosis of user-selected paths belongs to interactive resolution.
	r.unresolved = nil
	regular, scoped, directories := r.regular, r.scopedFile, r.dirNames
	r.regular = func(path string) bool { exists, _ := programWatchLocalPath(path); return exists && regular(path) }
	r.scopedFile = func(root, path string) bool {
		exists, _ := programWatchLocalPath(path)
		return exists && scoped(root, path)
	}
	r.dirNames = func(root string) []string {
		if exists, _ := programWatchLocalPath(root); exists {
			return directories(root)
		}
		return nil
	}
	return r
}

func pollProgramPathWatch(now time.Time, run *coreRun, allowed bool) {
	watch := activeProgramPathWatch
	usable := allowed && watch != nil && watch.run == run && run.alive() && !run.updateResumeFailed
	select {
	case r := <-programPathWatchResults:
		programPathWatchPending = false
		if usable {
			var confirmed []programPathWatchProbe
			if r.watch == watch && r.offset >= 0 && r.offset+len(r.observations) <= len(watch.probes) {
				for i, o := range r.observations {
					p := watch.probes[r.offset+i]
					if o.next != "" && o.confirmedAgain(watch.seen[activityKey(p.anchor)]) {
						p.expected = o.next
						confirmed = append(confirmed, p)
					}
				}
			}
			if watch.accept(r) {
				watch.warned = false
				watch.seen = make(map[string]programPathWatchObservation)
				watch.offset = (r.offset + len(r.observations)) % len(watch.probes)
				watch.next = now.Add(time.Minute)
				if !exitRequested && !componentInstallInProgress && !pendingUpdateStartupCopy.pending() && componentOverviewWindow == 0 {
					next := cloneState()
					paths := resolveStateProgramRules(next, windowsProgramRuleResolver())
					if refreshMovedRules(&next, confirmed, paths) {
						startProgramRuleApply(run, cloneState(), next, "Пути обновлённых программ восстановлены", "")
						return
					}
				}
				log("Путь программы пока не подтверждён. Правило сохранено, проверка повторится автоматически.")
			}
		} else if watch != nil && r.watch == watch {
			// A check overlapping another UI operation isn't a consecutive observation.
			clear(watch.seen)
		}
	default:
	}
	if !usable || watch.warned || programPathWatchPending || now.Before(watch.next) {
		return
	}
	watch.next = now.Add(programPathWatchInterval)
	offset := watch.offset
	batch := append([]programPathWatchProbe(nil), watch.probes[offset:min(offset+programPathWatchBatch, len(watch.probes))]...)
	programPathWatchPending = true
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		resolver := localProgramPathWatchResolver()
		observations := make([]programPathWatchObservation, 0, len(batch))
		for _, p := range batch {
			var next programPathWatchObservation
			if exists, missing := programWatchLocalPath(p.anchor); exists || missing {
				next = detectProgramPathChange(p, func(path string) rulePathResult {
					return resolver.resolveWithIdentity(path, p.identity)
				}, func(path string) bool {
					_, absent := programWatchLocalPath(path)
					return absent
				})
			}
			observations = append(observations, next)
			if time.Now().After(deadline) {
				break
			}
		}
		programPathWatchResults <- programPathWatchResult{watch: watch, offset: offset, observations: observations}
	}()
}

func refreshMovedRules(next *State, probes []programPathWatchProbe, paths programRulePaths) bool {
	if _, err := paths.effectiveAvailable(*next); err != nil {
		return false
	}
	changed := false
	for i, rule := range next.Rules {
		got := paths.lookup(rule.Path)
		if got.path == "" || got.ambiguous || got.waiting || got.accessDenied || got.unconfirmed {
			continue
		}
		for _, p := range probes {
			if strings.EqualFold(p.anchor, rule.Path) && strings.EqualFold(p.expected, got.path) && !strings.EqualFold(p.applied, got.path) && strings.EqualFold(filepath.Base(p.anchor), filepath.Base(got.path)) {
				next.Rules[i].Path = got.path
				changed = true
				break
			}
		}
	}
	if changed {
		*next, _ = windowsProgramRuleResolver().withConfirmedPackageIdentities(*next)
	}
	return changed
}
