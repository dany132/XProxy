//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const (
	settingsProfileLeaf             = "profiles.dpapi"
	settingsPreferencesLeaf         = "preferences.json"
	settingsProfilePreviousLeaf     = "profiles.previous.dpapi"
	settingsPreferencesPreviousLeaf = "preferences.previous.dpapi"
	settingsPreUpdateLeaf           = "settings.pre-update.dpapi"
	settingsManualArchiveLeaf       = "settings.pre-update.manual-archive.dpapi"
	settingsVersionLeaf             = "settings.version.dpapi"
	settingsProfileRejectedLeaf     = "profiles.rejected.dpapi"
	settingsPreferencesRejectedLeaf = "preferences.rejected.dpapi"
	settingsMaxFile                 = 64 << 20
	settingsMaxSnapshot             = 3 * settingsMaxFile // Base64 plus metadata and DPAPI overhead.
)

var (
	errSettingsUnexpectedChange = errors.New("сохранённые настройки XProxy неожиданно изменились или исчезли; запись отменена")
	errSettingsInvalid          = errors.New("сохранённый файл настроек XProxy повреждён; запись отменена")
	errSettingsBackupPresent    = errors.New("файл настроек XProxy отсутствует, но резервная копия найдена; запись отменена")
	errSettingsBackup           = errors.New("резервную копию настроек XProxy не удалось проверить или сохранить; запись отменена")
)

type localSettingsRaw struct {
	Present bool
	Data    []byte
}

type localSettingsPair struct {
	Profiles    localSettingsRaw
	Preferences localSettingsRaw
}

type localSettingsRevision struct {
	Present bool
	SHA     [sha256.Size]byte
}

func (r localSettingsRaw) revision() localSettingsRevision {
	return localSettingsRevision{r.Present, sha256.Sum256(r.Data)}
}

type localSettingsGuard struct {
	root                  string
	sid                   string
	blocked               bool
	profiles, preferences localSettingsRevision
}

var localSettingsMu sync.Mutex
var localSettingsGuardInstance localSettingsGuard

// A read-only probe never advances the expected revision. Only a verified
// process startup or a successful write by this process can do that.
func localSettingsGuardFor(root string) *localSettingsGuard {
	g := &localSettingsGuardInstance
	if g.root != "" && strings.EqualFold(g.root, root) {
		return g
	}
	return nil
}

func localSettingsSID() (string, error) {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", err
	}
	return startupTokenSID(p)
}

// Open the exact regular leaf without following reparse points. When the
// application has authenticated its Windows identity, use the same pinned
// path and owner checks as its explicit profile cleanup. The plain fallback
// is only for isolated unit-test fixtures and the pre-GUI helper probes.
func localSettingsRead(root, leaf string, limit int64) (localSettingsRaw, error) {
	var out localSettingsRaw
	path := filepath.Join(root, leaf)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	if validatedProfileLocalDir() != "" {
		h, info, closeAll, err := appFullUninstallCoreOpenAccess(path, false, false, true, true)
		if err != nil {
			return out, err
		}
		defer closeAll()
		sid, err := localSettingsSID()
		if err != nil || appLegacyCleanupProfileOwner(h, sid) != nil {
			return out, errSettingsInvalid
		}
		size := int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
		if size < 0 || size > limit {
			return out, errSettingsInvalid
		}
		b := make([]byte, int(size))
		for pos := 0; pos < len(b); {
			var n uint32
			if err := syscall.ReadFile(h, b[pos:], &n, nil); err != nil {
				return out, err
			}
			if n == 0 {
				return out, io.ErrUnexpectedEOF
			}
			pos += int(n)
		}
		return localSettingsRaw{true, b}, nil
	}
	if err := appUpdatePathCheck(path, false); err != nil {
		return out, err
	}
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 0 || fi.Size() > limit {
		return out, errSettingsInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return out, errSettingsInvalid
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(fi, after) || appUpdatePathCheck(path, false) != nil {
		return out, errSettingsUnexpectedChange
	}
	return localSettingsRaw{true, b}, nil
}

func localSettingsWrite(root, leaf string, data []byte) error {
	// Never traverse a link, or replace a file whose ownership has not
	// been confirmed, even if the primary does not currently exist.
	path := filepath.Join(root, leaf)
	if validatedProfileLocalDir() != "" {
		if _, e := os.Lstat(root); os.IsNotExist(e) {
			parent := filepath.Dir(root)
			_, _, closeParent, err := appFullUninstallCoreOpenAccess(parent, true, false, true, false)
			if err != nil {
				return err
			}
			defer closeParent()
			if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
				return err
			}
		} else if e != nil {
			return e
		}
		h, _, closeRoot, err := appFullUninstallCoreOpenAccess(root, true, false, true, false)
		if err != nil {
			return err
		}
		defer closeRoot()
		sid, err := localSettingsSID()
		if err != nil || appLegacyCleanupProfileOwner(h, sid) != nil {
			return errSettingsInvalid
		}
		if _, err := localSettingsRead(root, leaf, settingsMaxSnapshot); err != nil {
			return err
		}
	} else {
		if _, err := os.Lstat(path); err == nil {
			if err := appUpdatePathCheck(path, false); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return atomicWrite(path, data)
}

func localSettingsObject(b []byte, required ...string) error {
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(b, &shape); err != nil || shape == nil {
		return errSettingsInvalid
	}
	// The production formats have always been JSON objects. Requiring the
	// actual persisted keys detects an authenticated but unrelated/empty
	// object without applying newer import semantics to legacy profiles.
	for _, key := range required {
		if value, ok := shape[key]; !ok || (key != "Profiles" && key != "Rules" && bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
			return errSettingsInvalid
		}
	}
	return nil
}

func decodeLocalProfile(raw localSettingsRaw) (State, error) {
	var s State
	if !raw.Present {
		return s, nil
	}
	if len(raw.Data) == 0 || len(raw.Data) > settingsMaxFile {
		return s, errSettingsInvalid
	}
	b, err := dpapi(raw.Data, false)
	if err != nil {
		return s, errSettingsInvalid
	}
	defer clear(b)
	if localSettingsObject(b, "Profiles", "Rules", "SelectedProfileID") != nil ||
		json.Unmarshal(b, &s) != nil {
		return State{}, errSettingsInvalid
	}
	s.DNS = DNSSettings{}
	return s, nil
}

func decodeLocalPrefs(raw localSettingsRaw, defaults preferences) (preferences, error) {
	if !raw.Present {
		return defaults, nil
	}
	if len(raw.Data) == 0 || len(raw.Data) > settingsMaxFile ||
		localSettingsObject(raw.Data, "StartInTray", "AutoConnect") != nil {
		return defaults, errSettingsInvalid
	}
	next := defaults
	if json.Unmarshal(raw.Data, &next) != nil {
		return defaults, errSettingsInvalid
	}
	return next, nil
}

type settingsSnapshot struct {
	Format      int
	SID         string
	Version     string
	NextVersion string
	Files       localSettingsPair
}

type settingsVersionMarker struct {
	Format         int
	SID            string
	Version        string
	HadProfiles    bool
	HadPreferences bool
}

func protectLocalSettings(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > settingsMaxSnapshot {
		return nil, errSettingsBackup
	}
	return dpapi(raw, true)
}

func unprotectLocalSettings(raw localSettingsRaw, value any) error {
	if !raw.Present || len(raw.Data) == 0 {
		return errSettingsBackup
	}
	b, err := dpapi(raw.Data, false)
	if err != nil {
		return errSettingsBackup
	}
	defer clear(b)
	if json.Unmarshal(b, value) != nil {
		return errSettingsBackup
	}
	return nil
}

func readSettingsSnapshot(root, sid string) (settingsSnapshot, bool, error) {
	raw, err := localSettingsRead(root, settingsPreUpdateLeaf, settingsMaxSnapshot)
	if err != nil || !raw.Present {
		return settingsSnapshot{}, raw.Present, err
	}
	s, err := decodeSettingsSnapshot(raw, sid)
	return s, true, err
}

// Decode the exact captured encrypted file; manual archival must use the
// very same bytes whose SID, format, version and embedded pair were verified.
func decodeSettingsSnapshot(raw localSettingsRaw, sid string) (settingsSnapshot, error) {
	var s settingsSnapshot
	if err := unprotectLocalSettings(raw, &s); err != nil {
		return s, err
	}
	if s.Format != 1 || s.SID != sid || !appUpdateVersionPattern.MatchString(s.Version) ||
		!appUpdateVersionPattern.MatchString(s.NextVersion) ||
		(!s.Files.Profiles.Present && len(s.Files.Profiles.Data) != 0) ||
		(!s.Files.Preferences.Present && len(s.Files.Preferences.Data) != 0) {
		return settingsSnapshot{}, errSettingsBackup
	}
	if _, err := decodeLocalProfile(s.Files.Profiles); err != nil {
		return settingsSnapshot{}, errSettingsBackup
	}
	if _, err := decodeLocalPrefs(s.Files.Preferences, preferences{}); err != nil {
		return settingsSnapshot{}, errSettingsBackup
	}
	return s, nil
}

func readSettingsVersion(root, sid string) (settingsVersionMarker, bool, error) {
	raw, err := localSettingsRead(root, settingsVersionLeaf, settingsMaxSnapshot)
	if err != nil || !raw.Present {
		return settingsVersionMarker{}, raw.Present, err
	}
	m, err := decodeSettingsVersion(raw, sid)
	return m, true, err
}

func decodeSettingsVersion(raw localSettingsRaw, sid string) (settingsVersionMarker, error) {
	var m settingsVersionMarker
	if err := unprotectLocalSettings(raw, &m); err != nil {
		return m, err
	}
	if m.Format != 1 || m.SID != sid || !appUpdateVersionPattern.MatchString(m.Version) {
		return settingsVersionMarker{}, errSettingsBackup
	}
	return m, nil
}

func localSettingsPreviousLeaf(profile bool) string {
	if profile {
		return settingsProfilePreviousLeaf
	}
	return settingsPreferencesPreviousLeaf
}
func localSettingsPrimaryLeaf(profile bool) string {
	if profile {
		return settingsProfileLeaf
	}
	return settingsPreferencesLeaf
}
func localSettingsRejectedLeaf(profile bool) string {
	if profile {
		return settingsProfileRejectedLeaf
	}
	return settingsPreferencesRejectedLeaf
}

func validateLocalSettingsRaw(raw localSettingsRaw, profile bool) error {
	if profile {
		_, err := decodeLocalProfile(raw)
		return err
	}
	_, err := decodeLocalPrefs(raw, preferences{})
	return err
}

func readPreviousSettings(root string, profile bool) (localSettingsRaw, error) {
	raw, err := localSettingsRead(root, localSettingsPreviousLeaf(profile), settingsMaxSnapshot)
	if err != nil || !raw.Present {
		return raw, err
	}
	// Profile backup is the exact original encrypted file; preferences are
	// encrypted separately, even though the compatible live file is JSON.
	if !profile {
		b, err := dpapi(raw.Data, false)
		if err != nil {
			return raw, errSettingsBackup
		}
		raw.Data = b
	}
	if err := validateLocalSettingsRaw(raw, profile); err != nil {
		return raw, errSettingsBackup
	}
	return raw, nil
}

func localSettingsMissingKnown(root, sid string, profile bool) error {
	// A corrupt backup is also evidence that this is not a new profile.
	if _, err := os.Lstat(filepath.Join(root, localSettingsPreviousLeaf(profile))); err == nil {
		return errSettingsBackupPresent
	} else if !os.IsNotExist(err) {
		return errSettingsBackup
	}
	if _, err := os.Lstat(filepath.Join(root, localSettingsRejectedLeaf(profile))); err == nil {
		return errSettingsBackupPresent
	} else if !os.IsNotExist(err) {
		return errSettingsBackup
	}
	snapshot, exists, err := readSettingsSnapshot(root, sid)
	if err != nil {
		return errSettingsBackup
	}
	if exists && (profile && snapshot.Files.Profiles.Present || !profile && snapshot.Files.Preferences.Present) {
		return errSettingsBackupPresent
	}
	m, exists, err := readSettingsVersion(root, sid)
	if err != nil {
		return errSettingsBackup
	}
	if exists && (profile && m.HadProfiles || !profile && m.HadPreferences) {
		return errSettingsBackupPresent
	}
	// The manual handoff archive is recovery evidence too. Its presence
	// must never allow a missing known primary to be treated as new.
	archived, err := localSettingsRead(root, settingsManualArchiveLeaf, settingsMaxSnapshot)
	if err != nil {
		return errSettingsBackup
	}
	if archived.Present {
		s, err := decodeSettingsSnapshot(archived, sid)
		if err != nil {
			return errSettingsBackup
		}
		if profile && s.Files.Profiles.Present || !profile && s.Files.Preferences.Present {
			return errSettingsBackupPresent
		}
	}
	return nil
}

func readLocalSettings(root, sid string, profile bool) (localSettingsRaw, error) {
	raw, err := localSettingsRead(root, localSettingsPrimaryLeaf(profile), settingsMaxFile)
	if err != nil {
		return raw, errSettingsInvalid
	}
	if !raw.Present {
		if err := localSettingsMissingKnown(root, sid, profile); err != nil {
			return raw, err
		}
		return raw, nil
	}
	if err := validateLocalSettingsRaw(raw, profile); err != nil {
		return raw, err
	}
	return raw, nil
}

func readLocalSettingsPair(root, sid string) (p localSettingsPair, err error) {
	p.Profiles, err = readLocalSettings(root, sid, true)
	if err != nil {
		return p, fmt.Errorf("профиль: %w", err)
	}
	p.Preferences, err = readLocalSettings(root, sid, false)
	if err != nil {
		return p, fmt.Errorf("настройки запуска: %w", err)
	}
	return p, nil
}

// Call once on the verified GUI entry path, before migrations or preferences
// mutations. A missing file is a clean first launch only when no recovery
// evidence exists. A failed initialization blocks writes until explicit recovery.
func initializeSettingsGuard() error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	return initializeSettingsGuardLocked()
}
func initializeSettingsGuardLocked() error {
	root := localDir()
	sid, err := localSettingsSID()
	g := localSettingsGuard{root: root, sid: sid, blocked: true}
	localSettingsGuardInstance = g
	if err != nil {
		return errSettingsInvalid
	}
	p, err := readLocalSettingsPair(root, sid)
	if err != nil {
		return err
	}
	g.blocked = false
	g.profiles, g.preferences = p.Profiles.revision(), p.Preferences.revision()
	localSettingsGuardInstance = g
	return nil
}

func checkedLocalSettingsRead(profile bool) (localSettingsRaw, error) {
	root := localDir()
	sid, err := localSettingsSID()
	if err != nil {
		return localSettingsRaw{}, errSettingsInvalid
	}
	g := localSettingsGuardFor(root)
	if g != nil && (g.blocked || g.sid != sid) {
		return localSettingsRaw{}, errSettingsUnexpectedChange
	}
	raw, err := readLocalSettings(root, sid, profile)
	if err != nil {
		if g != nil {
			g.blocked = true
		}
		return raw, err
	}
	if g != nil {
		want := g.preferences
		if profile {
			want = g.profiles
		}
		if raw.revision() != want {
			g.blocked = true
			return raw, errSettingsUnexpectedChange
		}
	}
	return raw, nil
}

// Profile and preferences writes are serialized. Existing primary must still
// match the last successful GUI load/save. Secure the old bytes (or the first
// candidate on a fresh machine) before replacing the live file. If backup
// creation fails there is no primary write.
func saveLocalSettings(profile bool, data []byte) error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	root := localDir()
	candidate := localSettingsRaw{true, data}
	if err := validateLocalSettingsRaw(candidate, profile); err != nil {
		return err
	}
	old, err := checkedLocalSettingsRead(profile)
	if err != nil {
		return err
	}
	if localSettingsGuardFor(root) != nil {
		if _, err := checkedLocalSettingsRead(!profile); err != nil {
			return err
		}
	}
	if old.Present && bytes.Equal(old.Data, data) {
		return nil
	}
	backup := old.Data
	if !old.Present {
		backup = data
	}
	if !profile {
		backup, err = dpapi(backup, true)
		if err != nil {
			return errSettingsBackup
		}
	}
	if err := localSettingsWrite(root, localSettingsPreviousLeaf(profile), backup); err != nil {
		return errSettingsBackup
	}
	savedBackup, err := localSettingsRead(root, localSettingsPreviousLeaf(profile), settingsMaxSnapshot)
	if err != nil || !savedBackup.Present || !bytes.Equal(savedBackup.Data, backup) {
		return errSettingsBackup
	}
	// Recheck before writing: an external tool could have changed the
	// primary while the backup was being flushed. Do not copy a missing
	// primary over one that appeared during the write.
	again, err := localSettingsRead(root, localSettingsPrimaryLeaf(profile), settingsMaxFile)
	if err != nil || again.revision() != old.revision() {
		if g := localSettingsGuardFor(root); g != nil {
			g.blocked = true
		}
		return errSettingsUnexpectedChange
	}
	if err := localSettingsWrite(root, localSettingsPrimaryLeaf(profile), data); err != nil {
		return err
	}
	actual, err := localSettingsRead(root, localSettingsPrimaryLeaf(profile), settingsMaxFile)
	if err != nil || actual.revision() != candidate.revision() {
		if g := localSettingsGuardFor(root); g != nil {
			g.blocked = true
		}
		return errSettingsUnexpectedChange
	}
	if g := localSettingsGuardFor(root); g != nil {
		if profile {
			g.profiles = candidate.revision()
		} else {
			g.preferences = candidate.revision()
		}
	}
	return nil
}

func verifiedSettingsPairLocked() (localSettingsPair, string, error) {
	var p localSettingsPair
	root := localDir()
	g := localSettingsGuardFor(root)
	if g == nil || g.blocked {
		return p, "", errSettingsUnexpectedChange
	}
	sid, err := localSettingsSID()
	if err != nil || sid != g.sid {
		return p, "", errSettingsUnexpectedChange
	}
	if p.Profiles, err = checkedLocalSettingsRead(true); err != nil {
		return p, "", err
	}
	if p.Preferences, err = checkedLocalSettingsRead(false); err != nil {
		return p, "", err
	}
	return p, sid, nil
}
func localSettingsPairsEqual(a, b localSettingsPair) bool {
	return a.Profiles.revision() == b.Profiles.revision() && a.Preferences.revision() == b.Preferences.revision()
}

func writeSettingsSnapshot(root, sid, previousVersion, target string, p localSettingsPair) error {
	// Do not overwrite an unreadable prior snapshot or a snapshot of a
	// previous attempted recovery unless the current files are confirmed.
	if _, _, err := readSettingsSnapshot(root, sid); err != nil {
		return errSettingsBackup
	}
	s := settingsSnapshot{1, sid, previousVersion, target, p}
	cipher, err := protectLocalSettings(s)
	if err != nil {
		return errSettingsBackup
	}
	if err := localSettingsWrite(root, settingsPreUpdateLeaf, cipher); err != nil {
		return errSettingsBackup
	}
	verify, exists, err := readSettingsSnapshot(root, sid)
	if err != nil || !exists || verify.Version != previousVersion || verify.NextVersion != target ||
		!localSettingsPairsEqual(p, verify.Files) {
		return errSettingsBackup
	}
	return nil
}

// Capture only confirmed, unchanged local files (including absence), in one
// CurrentUser DPAPI envelope. Call before giving a downloaded portable
// version to the user or stopping the current connection for replacement.
func snapshotSettingsBeforeUpdate(version string) error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	if !appUpdateVersionPattern.MatchString(version) || !appIsNewer(version, appVersion) {
		return errSettingsBackup
	}
	p, sid, err := verifiedSettingsPairLocked()
	if err != nil {
		return err
	}
	return writeSettingsSnapshot(localDir(), sid, appVersion, version, p)
}

// A manually replaced EXE from versions that had no updater snapshot still
// creates a first-launch checkpoint before any migration can write settings.
// When a pre-update snapshot exists for this exact version, verify it instead
// of overwriting it with accidentally changed data.
func checkpointSettingsOnLaunch() error {
	_, err := checkpointSettingsOnLaunchMode(false)
	return err
}

type settingsReadOnlySnapshot struct {
	profile State
	prefs   preferences
}

// Permit inspection/export only on an ordinary launch, and only if the
// already authenticated primary profile and preferences passed validation.
// The updater keeps its original fail-closed handshake/rollback behavior.
func checkpointSettingsOnLaunchMode(readOnlyOnMetadataError bool) (*settingsReadOnlySnapshot, error) {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	p, sid, err := verifiedSettingsPairLocked()
	if err != nil {
		return nil, err
	}
	root := localDir()
	if appLocalManualRelease && readOnlyOnMetadataError {
		err = checkpointManualSettingsPairLocked(root, sid, p, manualSettingsIdle)
	} else {
		err = checkpointSettingsPairLocked(root, sid, p)
	}
	if err == nil || !readOnlyOnMetadataError || !p.Profiles.Present {
		return nil, err
	}
	confirmedSID, confirmedRoot, idErr := verifiedStateIdentity()
	g := localSettingsGuardFor(root)
	if idErr != nil || confirmedSID != sid || !strings.EqualFold(confirmedRoot, root) || g == nil || g.sid != sid {
		return nil, err
	}
	profile, profileErr := decodeLocalProfile(p.Profiles)
	prefs, prefsErr := decodeLocalPrefs(p.Preferences, prefs)
	if profileErr != nil || prefsErr != nil {
		return nil, err
	}
	// Do not adopt a newer primary or mark the failed checkpoint current.
	// No profile/preference mutation can use this in-memory snapshot.
	g.blocked = true
	return &settingsReadOnlySnapshot{profile: profile, prefs: prefs}, err
}

// A local manual launch is not an authenticated updater handoff. A pending
// snapshot for an abandoned download is evidence, not an instruction to roll
// back a healthy current profile. A disagreement for this exact target still
// needs proof or the user's explicit choice. The strict updater path above
// never calls this branch.
var errSettingsManualPendingRecovery = errors.New("обнаружено незавершённое восстановление XProxy; сначала запустите прежнюю версию, завершите восстановление и выйдите")
var errSettingsManualArchive = errors.New("не удалось сохранить прежнюю проверенную копию настроек; существующая копия не изменена")

type manualSettingsChoice struct {
	root, sid         string
	primary           localSettingsPair
	version, snapshot localSettingsRevision
}

func (c *manualSettingsChoice) Error() string {
	return "найдена незавершённая попытка обновления, её копия отличается от текущих проверенных настроек"
}

func (c *manualSettingsChoice) Unwrap() error { return errSettingsUnexpectedChange }

// Recheck the protected runtime, as well as local recovery. Merely not
// seeing a journal when the workspace has not been authenticated is not
// evidence of absence.
func manualSettingsIdle() bool {
	if active != nil || hasBrowserProxyJournal() || browserProxyShuttingDown.Load() {
		return false
	}
	ready, err := checkRuntimeWorkspace(false)
	return err == nil && (!ready || !hasJournal() && !anyFilterComponentUpdatePending())
}

func manualSettingsProofLocked(root, sid string, p localSettingsPair, version, snapshot localSettingsRevision, allowBlocked bool) (localSettingsRaw, localSettingsRaw, error) {
	var zero localSettingsRaw
	currentSID, currentRoot, err := verifiedStateIdentity()
	actualSID, sidErr := localSettingsSID()
	g := localSettingsGuardFor(root)
	if err != nil || sidErr != nil || currentSID != sid || actualSID != sid ||
		!strings.EqualFold(currentRoot, root) || !strings.EqualFold(localDir(), root) ||
		g == nil || g.sid != sid || g.blocked && !allowBlocked ||
		g.profiles != p.Profiles.revision() || g.preferences != p.Preferences.revision() {
		return zero, zero, errSettingsUnexpectedChange
	}
	fresh, err := readLocalSettingsPair(root, sid)
	if err != nil || !localSettingsPairsEqual(fresh, p) {
		g.blocked = true
		return zero, zero, errSettingsUnexpectedChange
	}
	v, e1 := localSettingsRead(root, settingsVersionLeaf, settingsMaxSnapshot)
	s, e2 := localSettingsRead(root, settingsPreUpdateLeaf, settingsMaxSnapshot)
	if e1 != nil || e2 != nil || v.revision() != version || s.revision() != snapshot {
		g.blocked = true
		return zero, zero, errSettingsUnexpectedChange
	}
	return v, s, nil
}

// Preserve exactly one bounded DPAPI snapshot. There is no overwrite of an
// existing archive, even if a different file appeared during creation.
func preserveManualSettingsArchive(root, sid string, old localSettingsRaw) error {
	if !old.Present || len(old.Data) == 0 || len(old.Data) > settingsMaxSnapshot {
		return errSettingsManualArchive
	}
	if _, err := decodeSettingsSnapshot(old, sid); err != nil {
		return errSettingsManualArchive
	}
	have, err := localSettingsRead(root, settingsManualArchiveLeaf, settingsMaxSnapshot)
	if err != nil {
		return errSettingsManualArchive
	}
	if have.Present {
		if bytes.Equal(have.Data, old.Data) {
			return nil // interrupted retry; preserve the already verified copy
		}
		return errSettingsManualArchive
	}
	// The app's pinned, authenticated profile directory is held for the
	// entire operation. Verify ownership again at the actual write boundary.
	h, _, closeRoot, err := appFullUninstallCoreOpenAccess(root, true, false, true, false)
	if err != nil {
		return errSettingsManualArchive
	}
	defer closeRoot()
	if appLegacyCleanupProfileOwner(h, sid) != nil {
		return errSettingsManualArchive
	}
	f, err := os.CreateTemp(root, ".xproxy-manual-backup-*")
	if err != nil {
		return errSettingsManualArchive
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	n, writeErr := f.Write(old.Data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(old.Data) || syncErr != nil || closeErr != nil {
		return errSettingsManualArchive
	}
	// Write-through, no cross-volume fallback, and without REPLACE_EXISTING.
	if err := appUpdateMove(tmp, filepath.Join(root, settingsManualArchiveLeaf), false); err != nil {
		// A previous attempt may already have completed. Read it below;
		// never retry with replace=true.
	}
	have, err = localSettingsRead(root, settingsManualArchiveLeaf, settingsMaxSnapshot)
	if err != nil || !have.Present || !bytes.Equal(have.Data, old.Data) {
		return errSettingsManualArchive
	}
	return nil
}

// Finish the normal version checkpoint using a still-unchanged current pair.
// The pre-update snapshot is archived first; a crash between archive and
// replacement is a safe identical-copy retry. A crash after replacement is
// the ordinary exact-current-target snapshot path on next launch.
func finishManualSettingsCheckpointLocked(c *manualSettingsChoice, allowBlocked bool, idle func() bool) error {
	if idle == nil || !idle() {
		return errSettingsManualPendingRecovery
	}
	v, old, err := manualSettingsProofLocked(c.root, c.sid, c.primary, c.version, c.snapshot, allowBlocked)
	if err != nil {
		return err
	}
	m, err := decodeSettingsVersion(v, c.sid)
	if err != nil || !old.Present {
		return errSettingsBackup
	}
	if err := preserveManualSettingsArchive(c.root, c.sid, old); err != nil {
		return err
	}
	if !idle() {
		return errSettingsManualPendingRecovery
	}
	if _, _, err := manualSettingsProofLocked(c.root, c.sid, c.primary, c.version, c.snapshot, allowBlocked); err != nil {
		return err
	}
	if err := writeSettingsSnapshot(c.root, c.sid, m.Version, appVersion, c.primary); err != nil {
		return err
	}
	// The primary still must match the captured guard. Re-read the new
	// metadata too before publishing the version marker.
	fresh, err := localSettingsRead(c.root, settingsPreUpdateLeaf, settingsMaxSnapshot)
	if err != nil {
		return errSettingsBackup
	}
	s, err := decodeSettingsSnapshot(fresh, c.sid)
	if err != nil || s.Version != m.Version || s.NextVersion != appVersion || !localSettingsPairsEqual(s.Files, c.primary) {
		return errSettingsBackup
	}
	if _, _, err := manualSettingsProofLocked(c.root, c.sid, c.primary, c.version, fresh.revision(), allowBlocked); err != nil {
		return err
	}
	if !idle() {
		return errSettingsManualPendingRecovery
	}
	if err := commitSettingsVersionLocked(c.root, c.sid, c.primary); err != nil {
		return err
	}
	// Only the confirmed manual transition may lift the read-only guard.
	p, err := readLocalSettingsPair(c.root, c.sid)
	if err != nil || !localSettingsPairsEqual(p, c.primary) {
		return errSettingsUnexpectedChange
	}
	return nil
}

func checkpointManualSettingsPairLocked(root, sid string, p localSettingsPair, idle func() bool) error {
	v, err := localSettingsRead(root, settingsVersionLeaf, settingsMaxSnapshot)
	if err != nil {
		return errSettingsBackup
	}
	var m settingsVersionMarker
	if v.Present {
		m, err = decodeSettingsVersion(v, sid)
		if err != nil {
			return errSettingsBackup
		}
		if m.Version == appVersion {
			return nil
		}
	}
	raw, err := localSettingsRead(root, settingsPreUpdateLeaf, settingsMaxSnapshot)
	if err != nil {
		return errSettingsBackup
	}
	if !raw.Present {
		return checkpointSettingsPairLocked(root, sid, p)
	}
	s, err := decodeSettingsSnapshot(raw, sid)
	if err != nil {
		return errSettingsBackup
	}
	if s.NextVersion == appVersion && localSettingsPairsEqual(s.Files, p) {
		// Also covers the successful snapshot write before a power loss
		// that interrupted the final version marker commit.
		return checkpointSettingsPairLocked(root, sid, p)
	}
	if v.Present && s.NextVersion == m.Version {
		// An already committed ordinary checkpoint is not a stale handoff.
		return checkpointSettingsPairLocked(root, sid, p)
	}
	// Unrelated stale target without authenticated version metadata is not
	// sufficient proof that this is a coherent previous-version transition.
	if !v.Present || !p.Profiles.Present {
		return errSettingsUnexpectedChange
	}
	if idle == nil || !idle() {
		return errSettingsManualPendingRecovery
	}
	c := &manualSettingsChoice{root: root, sid: sid, primary: p, version: v.revision(), snapshot: raw.revision()}
	if _, _, err := manualSettingsProofLocked(root, sid, p, c.version, c.snapshot, false); err != nil {
		return err
	}
	if !localSettingsPairsEqual(s.Files, p) {
		return c
	}
	return finishManualSettingsCheckpointLocked(c, false, idle)
}

// Called by the ordinary GUI launch after a single explicit user decision;
// no prompt is shown while the profile guard mutex is held.
func acceptManualSettingsChoice(choice *manualSettingsChoice) error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	return acceptManualSettingsChoiceLocked(choice, manualSettingsIdle)
}

func acceptManualSettingsChoiceLocked(c *manualSettingsChoice, idle func() bool) error {
	if !appLocalManualRelease || c == nil {
		return errSettingsUnexpectedChange
	}
	g := localSettingsGuardFor(c.root)
	if g == nil || !g.blocked {
		return errSettingsUnexpectedChange
	}
	if err := finishManualSettingsCheckpointLocked(c, true, idle); err != nil {
		return err
	}
	g.blocked = false
	return nil
}
func checkpointSettingsPairLocked(root, sid string, p localSettingsPair) error {
	m, exists, err := readSettingsVersion(root, sid)
	if err != nil {
		return errSettingsBackup
	}
	if exists && m.Version == appVersion {
		return nil
	}
	snapshot, hasSnapshot, err := readSettingsSnapshot(root, sid)
	if err != nil {
		return errSettingsBackup
	}
	if hasSnapshot && snapshot.NextVersion == appVersion {
		if !localSettingsPairsEqual(p, snapshot.Files) {
			if g := localSettingsGuardFor(root); g != nil {
				g.blocked = true
			}
			return errSettingsUnexpectedChange
		}
	} else if p.Profiles.Present || p.Preferences.Present {
		previous := appVersion
		if exists {
			previous = m.Version
		}
		if err := writeSettingsSnapshot(root, sid, previous, appVersion, p); err != nil {
			return err
		}
	}
	return commitSettingsVersionLocked(root, sid, p)
}

// The version marker affects only backup/checkpoint metadata, never a live
// profile or preference. An explicitly accepted per-file recovery may mark
// the repaired pair as current without overwriting the old incoming snapshot.
func commitSettingsVersionLocked(root, sid string, p localSettingsPair) error {
	want := settingsVersionMarker{1, sid, appVersion, p.Profiles.Present, p.Preferences.Present}
	cipher, err := protectLocalSettings(want)
	if err != nil {
		return errSettingsBackup
	}
	if err := localSettingsWrite(root, settingsVersionLeaf, cipher); err != nil {
		return errSettingsBackup
	}
	if have, exists, err := readSettingsVersion(root, sid); err != nil || !exists || have != want {
		return errSettingsBackup
	}
	return nil
}

// A retry after interruption between backup and restoration may reuse the
// existing rejected copy only if it is the exact current invalid original.
func rejectedCopyMatches(root string, profile bool, current localSettingsRaw) (bool, error) {
	raw, err := localSettingsRead(root, localSettingsRejectedLeaf(profile), settingsMaxSnapshot)
	if err != nil {
		return false, errSettingsBackup
	}
	if !raw.Present {
		return false, nil
	}
	var saved localSettingsRaw
	if err := unprotectLocalSettings(raw, &saved); err != nil || saved.revision() != current.revision() {
		return false, errSettingsBackup
	}
	return true, nil
}

type localSettingsRecovery struct {
	Profile bool
	Current localSettingsRaw
	Backup  localSettingsRaw
}

// Only propose restoration for missing/invalid files. Never overwrite a
// valid primary because a historical backup happens to exist. Use the
// exact incoming-version snapshot first when available; otherwise use the
// independently validated previous saved file.
func planSettingsRecovery(root, sid string) ([]localSettingsRecovery, error) {
	var plan []localSettingsRecovery
	snapshot, hasSnapshot, snapshotErr := readSettingsSnapshot(root, sid)
	for _, profile := range []bool{true, false} {
		raw, err := localSettingsRead(root, localSettingsPrimaryLeaf(profile), settingsMaxFile)
		if err != nil {
			return nil, errSettingsInvalid
		}
		if raw.Present && validateLocalSettingsRaw(raw, profile) == nil {
			continue
		}
		if !raw.Present && localSettingsMissingKnown(root, sid, profile) == nil {
			continue
		}
		var candidate localSettingsRaw
		if hasSnapshot && snapshotErr == nil && snapshot.NextVersion == appVersion && snapshot.Version != appVersion {
			candidate = snapshot.Files.Preferences
			if profile {
				candidate = snapshot.Files.Profiles
			}
		}
		if !candidate.Present {
			candidate, err = readPreviousSettings(root, profile)
			if err != nil {
				candidate = localSettingsRaw{}
			}
		}
		if !candidate.Present && hasSnapshot && snapshotErr == nil {
			candidate = snapshot.Files.Preferences
			if profile {
				candidate = snapshot.Files.Profiles
			}
		}
		if !candidate.Present || validateLocalSettingsRaw(candidate, profile) != nil {
			return nil, errSettingsBackup
		}
		if raw.Present {
			if _, err := rejectedCopyMatches(root, profile, raw); err != nil {
				return nil, err
			}
		}
		plan = append(plan, localSettingsRecovery{profile, raw, candidate})
	}
	return plan, nil
}

// Recovery is explicit and scoped to failed files; caller must show a
// confirmation first. Each file restoration is independently atomic and
// retains its validated backup. A corrupt original is captured in a fixed
// encrypted rejected file before any replacement; if a partial failure
// occurs, a subsequent attempt skips already-valid files.
func recoverSettingsFromPrevious() error {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	root := localDir()
	sid, err := localSettingsSID()
	if err != nil {
		return errSettingsInvalid
	}
	g := localSettingsGuardFor(root)
	if g == nil || !g.blocked || g.sid != sid {
		return errSettingsUnexpectedChange
	}
	plan, err := planSettingsRecovery(root, sid)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		return errSettingsBackup
	}
	for _, recovery := range plan {
		leaf := localSettingsPrimaryLeaf(recovery.Profile)
		now, err := localSettingsRead(root, leaf, settingsMaxFile)
		if err != nil || now.revision() != recovery.Current.revision() {
			return errSettingsUnexpectedChange
		}
		if now.Present {
			exists, err := rejectedCopyMatches(root, recovery.Profile, now)
			if err != nil {
				return err
			}
			if !exists {
				rejected, err := protectLocalSettings(now)
				if err != nil {
					return errSettingsBackup
				}
				if err := localSettingsWrite(root, localSettingsRejectedLeaf(recovery.Profile), rejected); err != nil {
					return errSettingsBackup
				}
				if matched, err := rejectedCopyMatches(root, recovery.Profile, now); err != nil || !matched {
					return errSettingsBackup
				}
			}
		}
		if err := localSettingsWrite(root, leaf, recovery.Backup.Data); err != nil {
			return err
		}
		actual, err := localSettingsRead(root, leaf, settingsMaxFile)
		if err != nil || actual.revision() != recovery.Backup.revision() {
			return errSettingsUnexpectedChange
		}
	}
	if err := initializeSettingsGuardLocked(); err != nil {
		return err
	}
	pair, verifiedSID, err := verifiedSettingsPairLocked()
	if err != nil || verifiedSID != sid {
		return errSettingsUnexpectedChange
	}
	if err := commitSettingsVersionLocked(root, sid, pair); err != nil {
		if g := localSettingsGuardFor(root); g != nil {
			g.blocked = true
		}
		return err
	}
	return nil
}

// A read-only predicate used for an explicit startup recovery prompt.
func settingsRecoveryAvailable() bool {
	localSettingsMu.Lock()
	defer localSettingsMu.Unlock()
	root := localDir()
	sid, err := localSettingsSID()
	if err != nil {
		return false
	}
	g := localSettingsGuardFor(root)
	if g == nil || !g.blocked || g.sid != sid {
		return false
	}
	plan, err := planSettingsRecovery(root, sid)
	return err == nil && len(plan) != 0
}
