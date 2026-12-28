//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func settingsFixture(t *testing.T) string {
	t.Helper()
	t.Setenv("LOCALAPPDATA", t.TempDir())
	localSettingsMu.Lock()
	previous := localSettingsGuardInstance
	localSettingsGuardInstance = localSettingsGuard{}
	localSettingsMu.Unlock()
	oldPrefs := prefs
	t.Cleanup(func() {
		localSettingsMu.Lock()
		localSettingsGuardInstance = previous
		localSettingsMu.Unlock()
		prefs = oldPrefs
	})
	return localDir()
}

func settingsFixtureState(t *testing.T, name string) State {
	t.Helper()
	p, err := parseProfile("socks5://fixture-user:fixture-password@example.invalid:1080#" + name)
	if err != nil {
		t.Fatal("cannot create test profile")
	}
	return State{Profiles: []Profile{p}, SelectedProfileID: p.ID}
}

func settingsFile(t *testing.T, root, leaf string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, leaf))
	if err != nil {
		t.Fatal("fixture read failed:", leaf, err)
	}
	return b
}

func TestSettingsEncryptedPreviousAndPreUpdateSnapshot(t *testing.T) {
	root := settingsFixture(t)
	initial := settingsFixtureState(t, "before")
	if err := saveState(initial); err != nil {
		t.Fatal(err)
	}
	oldPrefs := preferences{StartInTray: false, AutoConnect: true, CheckRoute: true}
	if err := savePreferences(oldPrefs); err != nil {
		t.Fatal(err)
	}
	beforeProfile := settingsFile(t, root, settingsProfileLeaf)
	beforePrefs := settingsFile(t, root, settingsPreferencesLeaf)
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal(err)
	}
	next := settingsFixtureState(t, "after")
	if err := saveState(next); err != nil {
		t.Fatal(err)
	}
	if err := savePreferences(preferences{StartInTray: true, AutoConnect: false, CheckRoute: false}); err != nil {
		t.Fatal(err)
	}
	oldCipher := settingsFile(t, root, settingsProfilePreviousLeaf)
	if !bytes.Equal(oldCipher, beforeProfile) || bytes.Contains(oldCipher, []byte("fixture-password")) {
		t.Fatal("previous profile was not exact ciphertext")
	}
	oldPrefCipher := settingsFile(t, root, settingsPreferencesPreviousLeaf)
	decrypted, err := dpapi(oldPrefCipher, false)
	if err != nil || !bytes.Equal(decrypted, beforePrefs) || bytes.Contains(oldPrefCipher, []byte("StartInTray")) {
		t.Fatal("previous preferences are not protected exact bytes", err)
	}
	target := "1.0.0"
	if err := snapshotSettingsBeforeUpdate(target); err != nil {
		t.Fatal(err)
	}
	sid, err := localSettingsSID()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, exists, err := readSettingsSnapshot(root, sid)
	if err != nil || !exists || snapshot.Version != appVersion || snapshot.NextVersion != target ||
		!bytes.Equal(snapshot.Files.Profiles.Data, settingsFile(t, root, settingsProfileLeaf)) ||
		!bytes.Equal(snapshot.Files.Preferences.Data, settingsFile(t, root, settingsPreferencesLeaf)) {
		t.Fatal("pre-update snapshot failed", err)
	}
	snapshotCipher := settingsFile(t, root, settingsPreUpdateLeaf)
	if bytes.Contains(snapshotCipher, []byte("fixture-password")) || bytes.Contains(snapshotCipher, []byte("StartInTray")) {
		t.Fatal("snapshot contained plaintext")
	}
	if err := saveState(initial); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshotCipher, settingsFile(t, root, settingsPreUpdateLeaf)) {
		t.Fatal("regular writes changed the pre-update checkpoint")
	}
}

func TestSettingsMutationGuardRejectsExternalReplacementAndProbe(t *testing.T) {
	root := settingsFixture(t)
	initial := settingsFixtureState(t, "first")
	if err := saveState(initial); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	cipher, err := dpapi(jsonBytes(settingsFixtureState(t, "external")), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(root, settingsProfileLeaf), cipher); err != nil {
		t.Fatal(err)
	}
	before := settingsFile(t, root, settingsProfilePreviousLeaf)
	if _, err := loadState(); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("external mutation was adopted by read-only probe", err)
	}
	if err := saveState(initial); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("external mutation was overwritten", err)
	}
	if err := savePreferences(preferences{}); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("guard failed to block preference mutation too", err)
	}
	if !bytes.Equal(cipher, settingsFile(t, root, settingsProfileLeaf)) || !bytes.Equal(before, settingsFile(t, root, settingsProfilePreviousLeaf)) {
		t.Fatal("blocked write modified active file or backup")
	}
}

func TestSettingsMissingPrimaryCannotBecomeEmptyAndExplicitRestore(t *testing.T) {
	root := settingsFixture(t)
	want := settingsFixtureState(t, "keep")
	if err := saveState(want); err != nil {
		t.Fatal(err)
	}
	if err := savePreferences(preferences{StartInTray: true, AutoConnect: false, CheckRoute: true}); err != nil {
		t.Fatal(err)
	}
	wantCipher := settingsFile(t, root, settingsProfileLeaf)
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, settingsProfileLeaf)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(); err == nil {
		t.Fatal("missing known profile became empty")
	}
	if err := saveState(State{}); err == nil {
		t.Fatal("blocked write recreated primary")
	}
	if _, err := os.Stat(filepath.Join(root, settingsProfileLeaf)); !os.IsNotExist(err) {
		t.Fatal("primary appeared without consent")
	}
	if err := initializeSettingsGuard(); !errors.Is(err, errSettingsBackupPresent) {
		t.Fatal("restart did not notice missing primary and backup", err)
	}
	if !settingsRecoveryAvailable() {
		t.Fatal("confirmed recovery not offered")
	}
	if err := recoverSettingsFromPrevious(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wantCipher, settingsFile(t, root, settingsProfileLeaf)) {
		t.Fatal("restored different raw bytes")
	}
	have, err := loadState()
	if err != nil || have.SelectedProfileID != want.SelectedProfileID {
		t.Fatal("restored wrong profile", err)
	}
	if settingsRecoveryAvailable() {
		t.Fatal("recovery offered over valid current state")
	}
}

func TestSettingsCorruptOriginalRetainedEncryptedBeforeRecovery(t *testing.T) {
	root := settingsFixture(t)
	if err := saveState(settingsFixtureState(t, "keep")); err != nil {
		t.Fatal(err)
	}
	if err := savePreferences(preferences{StartInTray: false, AutoConnect: true, CheckRoute: true}); err != nil {
		t.Fatal(err)
	}
	beforePrefs := settingsFile(t, root, settingsPreferencesLeaf)
	broken := []byte("{broken-fixture-private-data")
	if err := atomicWrite(filepath.Join(root, settingsPreferencesLeaf), broken); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); !errors.Is(err, errSettingsInvalid) {
		t.Fatal("corrupt preference not detected", err)
	}
	if !settingsRecoveryAvailable() {
		t.Fatal("confirmed recovery not offered")
	}
	if err := recoverSettingsFromPrevious(); err != nil {
		t.Fatal(err)
	}
	encryptedRejected := settingsFile(t, root, settingsPreferencesRejectedLeaf)
	var rejected localSettingsRaw
	if err := unprotectLocalSettings(localSettingsRaw{true, encryptedRejected}, &rejected); err != nil ||
		!rejected.Present || !bytes.Equal(broken, rejected.Data) || bytes.Contains(encryptedRejected, broken) {
		t.Fatal("corrupted original not retained encrypted", err)
	}
	if !bytes.Equal(beforePrefs, settingsFile(t, root, settingsPreferencesLeaf)) {
		t.Fatal("preferences not restored exactly")
	}
}

func TestSettingsBackupWriteFailureLeavesPrimaryUnchanged(t *testing.T) {
	root := settingsFixture(t)
	if err := saveState(settingsFixtureState(t, "keep")); err != nil {
		t.Fatal(err)
	}
	before := settingsFile(t, root, settingsProfileLeaf)
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, settingsProfilePreviousLeaf)
	if err := os.Remove(backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveState(settingsFixtureState(t, "not-written")); !errors.Is(err, errSettingsBackup) {
		t.Fatal("backup error not propagated", err)
	}
	if !bytes.Equal(before, settingsFile(t, root, settingsProfileLeaf)) {
		t.Fatal("primary changed despite backup failure")
	}
}

func TestSettingsLegacyNullEmptyAndFreshFormats(t *testing.T) {
	root := settingsFixture(t)
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal("clean first launch blocked", err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal(err)
	}
	if err := saveState(State{}); err != nil {
		t.Fatal("valid explicit empty state blocked", err)
	}
	if _, err := loadState(); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{"null", "{}", "{\"Profiles\":null,\"Rules\":null,\"SelectedProfileID\":null}"} {
		b, err := dpapi([]byte(malformed), true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeLocalProfile(localSettingsRaw{true, b}); err == nil {
			t.Fatal("malformed legacy object accepted")
		}
	}
	if _, err := decodeLocalPrefs(localSettingsRaw{true, []byte("{\"StartInTray\":null,\"AutoConnect\":true}")}, preferences{}); err == nil {
		t.Fatal("null preference accepted")
	}
	if err := os.Remove(filepath.Join(root, settingsProfileLeaf)); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); !errors.Is(err, errSettingsBackupPresent) {
		t.Fatal("missing first-saved primary not guarded", err)
	}
}

// Exercise the production path (verified SID, pinned native directory chain,
// owner and link checks) without ever pointing at the real user profile.
func TestSettingsNativePinnedFixtureBackup(t *testing.T) {
	root := settingsFixture(t)
	known := finalBootstrapFixturePath(t, filepath.Dir(root))
	root = filepath.Join(known, "XProxy")
	sid, err := localSettingsSID()
	if err != nil {
		t.Fatal(err)
	}
	release, err := pinProfileRoot(known, root)
	if err != nil {
		t.Fatal(err)
	}
	previousIdentity := confirmedProfileIdentity
	confirmedProfileIdentity = profileIdentitySession{sid: sid, root: root}
	defer func() { confirmedProfileIdentity = previousIdentity; release() }()
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal(err)
	}
	first := settingsFixtureState(t, "native-before")
	if err := saveState(first); err != nil {
		t.Fatal(err)
	}
	cipher := settingsFile(t, root, settingsProfileLeaf)
	if err := saveState(settingsFixtureState(t, "native-after")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cipher, settingsFile(t, root, settingsProfilePreviousLeaf)) {
		t.Fatal("native pinned backup changed")
	}
	if err := savePreferences(preferences{StartInTray: true, AutoConnect: false, CheckRoute: true}); err != nil {
		t.Fatal(err)
	}
	if err := snapshotSettingsBeforeUpdate("1.0.0"); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsCheckpointFailureOffersOnlyVerifiedProfileExport(t *testing.T) {
	root := settingsFixture(t)
	known := finalBootstrapFixturePath(t, filepath.Dir(root))
	root = filepath.Join(known, "XProxy")
	sid, err := localSettingsSID()
	if err != nil {
		t.Fatal(err)
	}
	release, err := pinProfileRoot(known, root)
	if err != nil {
		t.Fatal(err)
	}
	old := confirmedProfileIdentity
	confirmedProfileIdentity = profileIdentitySession{sid: sid, root: root}
	defer func() { confirmedProfileIdentity = old; release() }()
	initial, prevPrefs := settingsFixtureState(t, "verified"), (preferences{StartInTray: true, AutoConnect: false, CheckRoute: true})
	if err := saveState(initial); err != nil {
		t.Fatal(err)
	}
	if err := savePreferences(prevPrefs); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	profileBefore := settingsFile(t, root, settingsProfileLeaf)
	prefsBefore := settingsFile(t, root, settingsPreferencesLeaf)
	broken := []byte("fixture: corrupt backup metadata")
	if err := os.WriteFile(filepath.Join(root, settingsVersionLeaf), broken, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := checkpointSettingsOnLaunchMode(false); got != nil || !errors.Is(err, errSettingsBackup) {
		t.Fatal("strict update checkpoint accepted corrupt metadata", err)
	}
	ro, err := checkpointSettingsOnLaunchMode(true)
	if !errors.Is(err, errSettingsBackup) || ro == nil || ro.prefs != prevPrefs ||
		globalServer(ro.profile) != initial.SelectedProfileID || len(ro.profile.Profiles) != 1 {
		t.Fatal("ordinary launch did not retain the verified primary settings for inspection", err)
	}
	if err := saveState(settingsFixtureState(t, "changed")); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("read-only startup allowed profile mutation", err)
	}
	if err := savePreferences(preferences{}); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("read-only startup allowed preference mutation", err)
	}
	dst := filepath.Join(t.TempDir(), "verified.xproxy")
	if err := exportSettingsFile(dst, ro.profile); err != nil {
		t.Fatal("explicit export from the verified snapshot failed", err)
	}
	roundtrip, err := openBackup(settingsFile(t, filepath.Dir(dst), filepath.Base(dst)))
	if err != nil || globalServer(roundtrip) != initial.SelectedProfileID {
		t.Fatal("explicit export lost the transferred profile", err)
	}
	if !bytes.Equal(profileBefore, settingsFile(t, root, settingsProfileLeaf)) ||
		!bytes.Equal(prefsBefore, settingsFile(t, root, settingsPreferencesLeaf)) ||
		!bytes.Equal(broken, settingsFile(t, root, settingsVersionLeaf)) {
		t.Fatal("read-only startup changed a primary or the failed backup metadata")
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, settingsProfileLeaf), []byte("fixture: changed primary"), 0600); err != nil {
		t.Fatal(err)
	}
	if ro, err := checkpointSettingsOnLaunchMode(true); ro != nil || err == nil {
		t.Fatal("read-only startup displayed exported state after the primary changed")
	}
}

func TestSettingsCheckpointReadOnlyMenuOffersNoMutation(t *testing.T) {
	oldBlocked, oldBusy := settingsCheckpointBlocked, busy
	defer func() { settingsCheckpointBlocked, busy = oldBlocked, oldBusy }()
	settingsCheckpointBlocked, busy = true, false
	items := settingsMenuItems()
	if len(items) != 3 || items[0].id != idExport || items[0].flags&3 != 0 ||
		items[1].id != idHelp || items[2].id != idTrayExit {
		t.Fatal("read-only settings menu omitted export or offered mutations")
	}
	busy = true
	if settingsMenuItems()[0].flags&3 == 0 {
		t.Fatal("read-only export allowed a duplicate in-flight request")
	}
}

func TestSettingsCheckpointRejectsUnconfirmedIncomingBytes(t *testing.T) {
	root := settingsFixture(t)
	first := settingsFixtureState(t, "before")
	if err := saveState(first); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	localSettingsMu.Lock()
	pair, sid, err := verifiedSettingsPairLocked()
	if err == nil {
		err = writeSettingsSnapshot(root, sid, "0.7.25", appVersion, pair)
	}
	localSettingsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	backup := settingsFile(t, root, settingsPreUpdateLeaf)
	changed, err := dpapi(jsonBytes(settingsFixtureState(t, "other")), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(root, settingsProfileLeaf), changed); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); !errors.Is(err, errSettingsUnexpectedChange) {
		t.Fatal("new version accepted changed settings", err)
	}
	if !bytes.Equal(backup, settingsFile(t, root, settingsPreUpdateLeaf)) ||
		!bytes.Equal(changed, settingsFile(t, root, settingsProfileLeaf)) {
		t.Fatal("checkpoint rejection overwritten files")
	}
	if err := atomicWrite(filepath.Join(root, settingsProfileLeaf), pair.Profiles.Data); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal("verified checkpoint refused", err)
	}
	if !bytes.Equal(backup, settingsFile(t, root, settingsPreUpdateLeaf)) {
		t.Fatal("accepted handoff replaced snapshot")
	}
}

func TestSettingsExplicitRecoveryPreservesHealthyOtherLeaf(t *testing.T) {
	root := settingsFixture(t)
	first := settingsFixtureState(t, "before")
	if err := saveState(first); err != nil {
		t.Fatal(err)
	}
	if err := savePreferences(preferences{StartInTray: true, AutoConnect: false, CheckRoute: false}); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err != nil {
		t.Fatal(err)
	}
	localSettingsMu.Lock()
	pair, sid, err := verifiedSettingsPairLocked()
	if err == nil {
		err = writeSettingsSnapshot(root, sid, "0.7.25", appVersion, pair)
	}
	localSettingsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := settingsFile(t, root, settingsPreUpdateLeaf)
	if err := savePreferences(preferences{StartInTray: false, AutoConnect: true, CheckRoute: true}); err != nil {
		t.Fatal(err)
	}
	validPrefs := settingsFile(t, root, settingsPreferencesLeaf)
	if err := os.Remove(filepath.Join(root, settingsProfileLeaf)); err != nil {
		t.Fatal(err)
	}
	if err := initializeSettingsGuard(); err == nil {
		t.Fatal("missing profile was accepted")
	}
	if !settingsRecoveryAvailable() {
		t.Fatal("confirmed recovery not offered")
	}
	if err := recoverSettingsFromPrevious(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointSettingsOnLaunch(); err != nil {
		t.Fatal("accepted explicit recovery cannot complete startup", err)
	}
	if !bytes.Equal(validPrefs, settingsFile(t, root, settingsPreferencesLeaf)) ||
		!bytes.Equal(snapshot, settingsFile(t, root, settingsPreUpdateLeaf)) ||
		!bytes.Equal(pair.Profiles.Data, settingsFile(t, root, settingsProfileLeaf)) {
		t.Fatal("explicit per-file recovery overwrote a good file or original snapshot")
	}
}
