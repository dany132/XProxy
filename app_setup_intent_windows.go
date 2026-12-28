//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const appSetupIntentFile = "setup-install-v1.json"
const appSetupRegistrationClassPrefix = "XProxy.Setup.v1."

var appSetupRegistrationIDPattern = regexp.MustCompile("^[0-9a-f]{32}$")

// Handle an interruption by completing the same independently validated Setup,
// never by executing a staged recovery command or upgrading to a different
// build. This journal lives in the updater's non-user-writable canonical dir.
type appSetupIntent struct {
	RegistrationID  string `json:"registration_id,omitempty"`
	Format          int    `json:"format"`
	Version         string `json:"version"`
	Digest          string `json:"sha256"`
	HadRegistration bool   `json:"had_registration"`
	LinkProof       string `json:"start_link_proof,omitempty"`
}

func appSetupReadIntent(base string) (*appSetupIntent, error) {
	path := filepath.Join(base, appSetupIntentFile)
	b, err := appUpdateReadLocal(path, 4096)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state appSetupIntent
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&state); err != nil || d.Decode(new(any)) != io.EOF || state.Format != 1 ||
		!appUpdateVersionPattern.MatchString(state.Version) || !appUpdateDigestPattern.MatchString(state.Digest) ||
		len(state.LinkProof) > 128 || (state.RegistrationID != "" && !appSetupRegistrationIDPattern.MatchString(state.RegistrationID)) {
		return nil, errors.New("Журнал прерванной установки XProxy повреждён; файлы не менялись")
	}
	return &state, nil
}

func appSetupWriteIntent(base string, state *appSetupIntent) error {
	return atomicWrite(filepath.Join(base, appSetupIntentFile), jsonBytes(state))
}

func appSetupClearIntent(base string) error {
	return os.Remove(filepath.Join(base, appSetupIntentFile))
}

func appSetupRegistrationClass(base string) (string, error) {
	intent, err := appSetupReadIntent(base)
	if err != nil {
		return "", err
	}
	if intent == nil || !appSetupRegistrationIDPattern.MatchString(intent.RegistrationID) {
		return "", errors.New("Не подтверждён журнал для регистрации XProxy")
	}
	return appSetupRegistrationClassPrefix + intent.RegistrationID, nil
}

func appSetupRegistrationClassMatches(expected, current string) bool {
	return strings.HasPrefix(expected, appSetupRegistrationClassPrefix) && expected == current &&
		appSetupRegistrationIDPattern.MatchString(strings.TrimPrefix(expected, appSetupRegistrationClassPrefix))
}

// Repair a registry key interrupted during its initial creation: only a
// subset of exact expected values in this product's key can be resumed.
// Never remove/alter an unrelated entry, including ones with child keys.
func appSetupRepairInitialRegistration(base, proof string) error {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf(appSetupRegPath), 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return err
	}
	defer syscall.RegCloseKey(h)
	wantClass, err := appSetupRegistrationClass(base)
	if err != nil {
		return err
	}
	var keys, values uint32
	var class [128]uint16
	n := uint32(len(class))
	if err := syscall.RegQueryInfoKey(h, &class[0], &n, nil, &keys, nil, nil, &values, nil, nil, nil, nil); err != nil {
		return err
	}
	if n >= uint32(len(class)) || keys != 0 || !appSetupRegistrationClassMatches(wantClass, syscall.UTF16ToString(class[:n])) {
		return errors.New("Прерванная запись XProxy не подтверждается. Установщик её не меняет")
	}
	expected := appSetupRegistrationValues(base, proof)
	found := uint32(0)
	for _, item := range expected {
		value, err := appSetupReadString(h, item.name)
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			continue
		}
		if err != nil || value != item.value {
			return errors.New("Прерванная запись XProxy не подтверждается")
		}
		found++
	}
	metadataComplete := found == uint32(len(expected))
	// BinaryProof is committed after the base metadata. A power loss
	// after that commit but before the journal was cleared must preserve
	// the verified registration rather than delete it and rebuild.
	if encoded, err := appSetupReadString(h, "BinaryProof"); err == nil {
		proof, err := appSetupDecodeProof(encoded)
		if err != nil {
			return err
		}
		trust, err := configuredAppUpdate()
		if err != nil {
			return err
		}
		m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		state, stateErr := appSetupReadIntent(base)
		if err != nil || stateErr != nil || state == nil || m.Version != state.Version || m.SHA256 != state.Digest {
			return errors.New("Подпись прерванной записи XProxy не подтверждается")
		}
		found++
	} else if !errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return err
	}
	if found != values {
		return errors.New("Обнаружена чужая запись удаления. Установщик её не изменил")
	}
	if metadataComplete {
		return nil
	}
	return appSetupRemoveRegistration()
}

const appSetupRemoveIntentFile = "setup-remove-v1.json"

// Removal deletes the registration before the canonical app EXE so an
// interrupted uninstall never leaves a registered command to a missing
// executable. If the remaining exe is started, this protected state allows
// the same verified executable to resume cleanly, even without the ARP entry.
func appSetupReadRemovalIntent(base string) (appSetupProof, bool, error) {
	b, err := appUpdateReadLocal(filepath.Join(base, appSetupRemoveIntentFile), 16384)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return appSetupProof{}, false, nil
	}
	if err != nil {
		return appSetupProof{}, false, err
	}
	proof, err := appSetupDecodeProof(string(b))
	if err != nil {
		return appSetupProof{}, false, err
	}
	return proof, true, nil
}

func appSetupWriteRemovalIntent(base string, proof appSetupProof) error {
	return atomicWrite(filepath.Join(base, appSetupRemoveIntentFile), []byte(appSetupEncodeProof(proof)))
}

func appSetupClearRemovalIntent(base string) error {
	err := os.Remove(filepath.Join(base, appSetupRemoveIntentFile))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func appSetupRecoverRemovalLaunch(exe string) bool {
	if appReleaseIsGitHubPortable(appVersion) {
		return false // Never resume an installed product's pending removal.
	}
	base, err := appSetupInstalledBasePath()
	if err != nil || !strings.EqualFold(exe, filepath.Join(base, appUpdateInstalledName)) || appUpdateProtectedDir(base, false) != nil {
		return false
	}
	_, present, e := appSetupReadRemovalIntent(base)
	if e != nil {
		message("Не удалось прочитать состояние прерванного удаления XProxy. Не меняйте рабочие файлы; запустите Setup той же версии.", 0x10)
		return true
	}
	if !present {
		return false
	}
	if err := appSetupBeginRemoval(); err != nil {
		message(err.Error(), 0x10)
	}
	return true
}
