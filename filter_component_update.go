package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// The SCM executable path and the firewall rule target must never change.
// Installations not created at this precise location are not ours to update.
const managedFilterDirName = "filter-v2.10.1"
const filterComponentMarker = "xproxy-package.json"
const filterComponentControlDir = "filter-update-control"
const filterComponentJournal = "xproxy-filter-update.json"
const filterComponentStagePrefix = "filter-update-stage-"
const filterComponentPriorPrefix = "filter-update-previous-"
const filterComponentRejectedPrefix = "filter-update-rejected-"
const filterConfigFile = "app-config.json"

var filterComponentToken = regexp.MustCompile(`^[a-f0-9]{24}$`)
var filterComponentHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

type filterComponentIdentity struct {
	Version string            `json:"version"`
	Archive string            `json:"archiveSHA256"`
	Files   map[string]string `json:"filesSHA256"`
}

func filterFingerprintBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func identifyFilterPackage(version string, b []byte, files map[string][]byte) filterComponentIdentity {
	x := filterComponentIdentity{Version: version, Archive: filterFingerprintBytes(b), Files: make(map[string]string, len(files))}
	for name, payload := range files {
		x.Files[name] = filterFingerprintBytes(payload)
	}
	return x
}

func (x filterComponentIdentity) valid() bool {
	if _, ok := parseReleaseVersion(x.Version); !ok || x.Version != normalizedComponentVersion(x.Version) ||
		!filterComponentHash.MatchString(x.Archive) || len(x.Files) != len(filterManagedFiles) {
		return false
	}
	for _, name := range filterManagedFiles {
		if !filterComponentHash.MatchString(x.Files[name]) {
			return false
		}
	}
	return true
}

func normalizedComponentVersion(version string) string {
	if len(version) != 0 && version[0] == 'v' {
		return version[1:]
	}
	return version
}

func (x filterComponentIdentity) matches(other filterComponentIdentity) bool {
	if x.Version != other.Version || x.Archive != other.Archive || !x.valid() || !other.valid() {
		return false
	}
	for _, name := range filterManagedFiles {
		if x.Files[name] != other.Files[name] {
			return false
		}
	}
	return true
}

type filterComponentPlan struct {
	Token    string                  `json:"token"`
	Previous filterComponentIdentity `json:"previous"`
	Next     filterComponentIdentity `json:"next"`
}

func (p filterComponentPlan) valid() bool {
	next, _ := parseReleaseVersion(p.Next.Version)
	prev, _ := parseReleaseVersion(p.Previous.Version)
	return filterComponentToken.MatchString(p.Token) && p.Previous.valid() && p.Next.valid() && next.newerThan(prev)
}

func (p filterComponentPlan) matches(other filterComponentPlan) bool {
	return p.Token == other.Token && p.Previous.matches(other.Previous) && p.Next.matches(other.Next)
}

// All callers are serialized by the application's transaction/lifecycle gate.
// Production rename never replaces a path and requests write-through on Windows.
// The FS hooks permit crash-point regression tests without opening SCM or WinINet.
type filterComponentUpdate struct {
	root   string
	plan   filterComponentPlan
	node   func(path string, directory bool) bool
	ready  func(stopped bool) error
	secure func(path string) error
	write  func(path string, b []byte) error
	move   func(old, new string) error
}

// Read installed package provenance instead of guessing a version from its
// historically fixed directory name. A marker-less install can still be
// identified by the old official payload's complete file fingerprints.
func (u *filterComponentUpdate) installedVersion(legacy filterComponentIdentity) string {
	if !u.absent(u.journal()) || !u.node(u.live(), true) {
		return ""
	}
	m, err := u.marker(u.live())
	if os.IsNotExist(err) {
		if u.matchesFiles(u.live(), legacy, false) {
			return legacy.Version
		}
		return ""
	}
	if err != nil || u.secure(u.live()) != nil || !u.matchesFiles(u.live(), m, true) {
		return ""
	}
	return m.Version
}

func (u *filterComponentUpdate) live() string {
	return filepath.Join(u.root, managedFilterDirName)
}
func (u *filterComponentUpdate) stage() string {
	return filepath.Join(u.root, filterComponentStagePrefix+u.plan.Token)
}
func (u *filterComponentUpdate) prior() string {
	return filepath.Join(u.root, filterComponentPriorPrefix+u.plan.Token)
}
func (u *filterComponentUpdate) rejected() string {
	return filepath.Join(u.root, filterComponentRejectedPrefix+u.plan.Token)
}
func filterUpdateJournalPath(root string) string {
	return filepath.Join(root, filterComponentControlDir, filterComponentJournal)
}
func (u *filterComponentUpdate) journal() string {
	return filterUpdateJournalPath(u.root)
}
func (u *filterComponentUpdate) control() string {
	return filepath.Join(u.root, filterComponentControlDir)
}

func (u *filterComponentUpdate) read(path string, limit int64) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	if !u.node(path, false) {
		return nil, fmt.Errorf("недопустимый тип файла ProxiFyre")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("не удалось прочитать файл ProxiFyre допустимого размера")
	}
	return b, nil
}

func (u *filterComponentUpdate) absent(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}

func (u *filterComponentUpdate) marker(dir string) (filterComponentIdentity, error) {
	var x filterComponentIdentity
	b, err := u.read(filepath.Join(dir, filterComponentMarker), 4096)
	if err != nil {
		return x, err
	}
	if json.Unmarshal(b, &x) != nil || !x.valid() {
		return x, fmt.Errorf("повреждена запись версии ProxiFyre")
	}
	return x, nil
}

func (u *filterComponentUpdate) matchesFiles(dir string, x filterComponentIdentity, markerRequired bool) bool {
	return u.matchesPackageFiles(dir, x, markerRequired, false)
}

// The rollback journal can prove ownership of a protected candidate even if
// its executable has disappeared. Activation and commit must never use this
// exception: they may only accept a complete package.
func (u *filterComponentUpdate) matchesPackageFiles(dir string, x filterComponentIdentity, markerRequired, allowMissingExe bool) bool {
	if !u.node(dir, true) || !x.valid() {
		return false
	}
	m, err := u.marker(dir)
	if err == nil {
		if !x.matches(m) || u.secure(dir) != nil {
			return false
		}
	} else if !os.IsNotExist(err) || markerRequired || (x.Version != embeddedFilterVersion && !x.matches(fullFilterLegacyPackage)) {
		return false
	}
	for _, name := range filterManagedFiles {
		path := filepath.Join(dir, name)
		raw, err := u.read(path, maxFilterMemberBytes)
		if allowMissingExe && name == "ProxiFyre.exe" && os.IsNotExist(err) && u.absent(path) {
			continue
		}
		if err != nil || filterFingerprintBytes(raw) != x.Files[name] {
			return false
		}
	}
	return true
}

func (u *filterComponentUpdate) saveStage(files map[string][]byte) error {
	if !u.plan.valid() || u.secure(u.stage()) != nil {
		return fmt.Errorf("не подтверждён подготовленный каталог ProxiFyre")
	}
	for _, name := range filterManagedFiles {
		b := files[name]
		if len(b) == 0 || filterFingerprintBytes(b) != u.plan.Next.Files[name] {
			return fmt.Errorf("не подтверждён файл ProxiFyre для установки")
		}
		if err := u.write(filepath.Join(u.stage(), name), b); err != nil {
			return fmt.Errorf("не удалось подготовить файлы ProxiFyre: %w", err)
		}
	}
	b, err := json.Marshal(u.plan.Next)
	if err != nil {
		return err
	}
	return u.write(filepath.Join(u.stage(), filterComponentMarker), b)
}

func (u *filterComponentUpdate) readPlan() (filterComponentPlan, error) {
	var p filterComponentPlan
	if _, err := os.Lstat(u.journal()); err != nil {
		return p, err
	}
	if err := u.secure(u.control()); err != nil {
		return p, fmt.Errorf("журнал обновления ProxiFyre не защищён: %w", err)
	}
	b, err := u.read(u.journal(), 8192)
	if err != nil {
		return p, err
	}
	if json.Unmarshal(b, &p) != nil || !p.valid() {
		return p, fmt.Errorf("журнал обновления ProxiFyre повреждён; файлы оставлены без изменений")
	}
	return p, nil
}

func (u *filterComponentUpdate) activate() error {
	if !u.plan.valid() || !u.absent(u.journal()) || !u.absent(u.prior()) || !u.absent(u.rejected()) {
		return fmt.Errorf("сначала завершите предыдущее восстановление ProxiFyre")
	}
	if err := u.ready(true); err != nil {
		return err
	}
	if err := u.secure(u.control()); err != nil {
		return fmt.Errorf("журнал обновления ProxiFyre не защищён: %w", err)
	}
	if !u.matchesFiles(u.live(), u.plan.Previous, false) || !u.matchesFiles(u.stage(), u.plan.Next, true) {
		return fmt.Errorf("файлы ProxiFyre изменились или не принадлежат XProxy; установка отменена")
	}
	// Capture settings after the normal disconnect has restored its session
	// journal, not during download. Only the baseline config is copied. The
	// whole old directory (with ACL, config, logs) stays intact in the backup.
	config := filepath.Join(u.live(), filterConfigFile)
	if b, err := u.read(config, 16<<20); err == nil {
		defer clear(b)
		if err := u.write(filepath.Join(u.stage(), filterConfigFile), b); err != nil {
			return fmt.Errorf("не удалось перенести исходную конфигурацию ProxiFyre: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("не удалось подтвердить исходную конфигурацию ProxiFyre: %w", err)
	}
	data, err := json.Marshal(u.plan)
	if err != nil {
		return err
	}
	if err := u.write(u.journal(), data); err != nil {
		return fmt.Errorf("не удалось сохранить журнал отката ProxiFyre: %w", err)
	}
	// Never write in place or point the service at an unverified directory.
	err = u.move(u.live(), u.prior())
	if err == nil {
		err = u.move(u.stage(), u.live())
	}
	if err != nil {
		return errors.Join(fmt.Errorf("не удалось заменить ProxiFyre: %w", err), u.rollback())
	}
	return nil
}

func (u *filterComponentUpdate) commit() error {
	p, err := u.readPlan()
	if err != nil {
		return err
	}
	if !p.matches(u.plan) || !u.matchesFiles(u.live(), u.plan.Next, true) ||
		!u.matchesFiles(u.prior(), u.plan.Previous, false) {
		return fmt.Errorf("не удалось подтвердить установку и резервную копию ProxiFyre")
	}
	if err := u.ready(false); err != nil {
		return err
	}
	// The journal removal remains the sole commit point.
	if err := os.Remove(u.journal()); err != nil {
		return err
	}
	u.rememberPrior()
	return nil
}

func (u *filterComponentUpdate) rollback() error {
	p, err := u.readPlan()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !p.matches(u.plan) {
		return fmt.Errorf("не совпал журнал отката ProxiFyre")
	}
	if err := u.ready(true); err != nil {
		return err
	}
	if !u.absent(u.prior()) {
		if !u.matchesFiles(u.prior(), p.Previous, false) {
			return fmt.Errorf("резервная копия ProxiFyre не подтверждена; файлы оставлены без изменений")
		}
		candidateComplete := false
		if !u.absent(u.live()) {
			candidateComplete = u.matchesFiles(u.live(), p.Next, true)
			candidateExe := filepath.Join(u.live(), "ProxiFyre.exe")
			ownedButMissingExe := !candidateComplete && u.absent(candidateExe) &&
				u.matchesPackageFiles(u.live(), p.Next, true, true)
			if (!candidateComplete && !ownedButMissingExe) || !u.absent(u.rejected()) {
				return fmt.Errorf("текущий каталог ProxiFyre не совпал с обновлением; файлы оставлены без изменений")
			}
			if err := u.move(u.live(), u.rejected()); err != nil {
				return fmt.Errorf("не удалось отложить новый ProxiFyre для отката: %w", err)
			}
		}
		if err := u.move(u.prior(), u.live()); err != nil {
			failure := fmt.Errorf("не удалось вернуть прежний ProxiFyre; резервная копия сохранена: %w", err)
			// A temporary sharing violation must not leave the registered
			// path empty unnecessarily. Restore only the complete known
			// candidate we just moved; leave the journal open for a retry.
			if candidateComplete && u.absent(u.live()) && u.matchesFiles(u.rejected(), p.Next, true) {
				if e := u.ready(true); e == nil {
					if e := u.move(u.rejected(), u.live()); e != nil {
						return errors.Join(failure, fmt.Errorf("не удалось восстановить путь службы ProxiFyre: %w", e))
					}
				}
			}
			return failure
		}
	}
	if !u.matchesFiles(u.live(), p.Previous, false) {
		return fmt.Errorf("не удалось подтвердить прежнюю версию ProxiFyre")
	}
	return os.Remove(u.journal())
}

func (u *filterComponentUpdate) discard() {
	// Never operate on a directory mentioned by an unresolved transaction.
	// Delete known staged files only; do not recurse or touch backups.
	if u == nil || !u.plan.valid() || !u.absent(u.journal()) ||
		!u.node(u.stage(), true) || u.secure(u.stage()) != nil {
		return
	}
	for _, name := range filterManagedFiles {
		_ = os.Remove(filepath.Join(u.stage(), name))
	}
	_ = os.Remove(filepath.Join(u.stage(), filterComponentMarker))
	_ = os.Remove(filepath.Join(u.stage(), filterConfigFile))
	_ = os.Remove(u.stage())
}
