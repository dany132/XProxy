//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const startupPortableReceiptLeaf = "portable-origin.dpapi"
const startupPortableReceiptLimit = 64 << 10

var errStartupPortableConflict = errors.New("Не подтверждён переносной источник автозапуска XProxy. Прежняя копия сохранена; запустите подписанный EXE вручную из своей папки и повторите настройку")
var errStartupPortablePostcondition = errors.New("Не удалось подтвердить новую копию и квитанцию автозапуска XProxy. Повторите настройку из подписанного EXE в своей папке")
var startupPortableOriginConflict bool // startup UI can report a rejected receipt without forwarding it

type portableStartupReceipt struct {
	Schema    int
	SID       string
	Origin    string
	Manifest  []byte
	Signature []byte
}

func portableStartupOriginShape(base, path string) bool {
	// This is only data for a separately restricted-token updater. Do not
	// open or execute this path while restoring an elevated startup copy.
	if !appFullUninstallCorePathValid(path) || !strings.EqualFold(filepath.Ext(path), ".exe") ||
		strings.HasSuffix(path, " ") || strings.HasSuffix(path, ".") {
		return false
	}
	for _, reserved := range []string{base, filepath.Dir(filepath.Dir(appUpdateScheduledCopy(base))), appUpdatePortableBase(base)} {
		if strings.EqualFold(path, reserved) || strings.HasPrefix(strings.ToLower(path), strings.ToLower(reserved)+string(filepath.Separator)) {
			return false
		}
	}
	return len(path) <= 32767
}

func decodePortableStartupReceipt(body []byte, base, sid, expectedVersion string, trust appUpdateTrust) (r portableStartupReceipt, m appReleaseManifest, err error) {
	if len(body) == 0 || len(body) > startupPortableReceiptLimit {
		return r, m, errStartupPortableConflict
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.Schema != 1 ||
		len(sid) > 184 || !startupSIDPattern.MatchString(sid) || r.SID != sid ||
		!portableStartupOriginShape(base, r.Origin) {
		return r, m, errStartupPortableConflict
	}
	m, err = verifyAppRelease(trust, r.Manifest, r.Signature)
	if err != nil || expectedVersion != "" && m.Version != expectedVersion {
		return r, m, errStartupPortableConflict
	}
	return r, m, nil
}

func startupReadHandle(h syscall.Handle, limit int64) ([]byte, error) {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var copy syscall.Handle
	if err := syscall.DuplicateHandle(self, h, self, &copy, 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(copy), "XProxy protected startup data")
	if f == nil {
		syscall.CloseHandle(copy)
		return nil, errStartupPortableConflict
	}
	defer f.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errStartupPortableConflict
	}
	return b, nil
}

func startupReadExistingProtected(path string, limit int64) ([]byte, syscall.ByHandleFileInformation, error) {
	h, info, closeAll, err := appLegacyCleanupOpenStartupCopy(path, false)
	if err != nil {
		return nil, info, err
	}
	defer closeAll()
	b, err := startupReadHandle(h, limit)
	return b, info, err
}

func startupPortableReceiptRead(base, sid, version string, trust appUpdateTrust) (r portableStartupReceipt, m appReleaseManifest, encrypted []byte, info syscall.ByHandleFileInformation, err error) {
	encrypted, info, err = startupReadExistingProtected(filepath.Join(filepath.Dir(appUpdateScheduledCopy(base)), startupPortableReceiptLeaf), startupPortableReceiptLimit)
	if err != nil {
		return
	}
	raw, err := dpapi(encrypted, false)
	if err != nil {
		err = errStartupPortableConflict
		return
	}
	defer clear(raw)
	r, m, err = decodePortableStartupReceipt(raw, base, sid, version, trust)
	return
}

func startupReadVerifiedBinary(path string, m appReleaseManifest) ([]byte, error) {
	h, info, closeAll, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
	if err != nil {
		return nil, errStartupPortableConflict
	}
	defer closeAll()
	if !appLegacyCleanupStartupFileMatches(h, info, m) {
		return nil, errStartupPortableConflict
	}
	// The same read-locked file handle and held non-reparse ancestors protect
	// both the digest check and the bytes copied to the startup directory.
	b, err := startupReadHandle(h, m.Size)
	if err != nil || int64(len(b)) != m.Size {
		return nil, errStartupPortableConflict
	}
	p, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		return nil, errStartupPortableConflict
	}
	defer p.Close()
	if _, ok := p.OptionalHeader.(*pe.OptionalHeader64); !ok || p.Machine != pe.IMAGE_FILE_MACHINE_AMD64 ||
		p.Characteristics&pe.IMAGE_FILE_DLL != 0 || p.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
		return nil, errStartupPortableConflict
	}
	return b, nil
}

func startupPortableCopyMatches(target string, m appReleaseManifest) bool {
	h, info, closeAll, err := appLegacyCleanupOpenStartupCopy(target, false)
	if err != nil {
		return false
	}
	defer closeAll()
	return appLegacyCleanupStartupFileMatches(h, info, m)
}

// A true result suppresses forwarding to a possibly stale legacy installed
// executable. If a portable receipt is present but rejected, the original
// portable path remains empty and no restricted updater may use it.
func restorePortableStartupOrigin() bool {
	base, err := appUpdateBasePath()
	if err != nil {
		return false
	}
	target := appUpdateScheduledCopy(base)
	if !strings.EqualFold(ownExe, target) {
		return false
	}
	appUpdatePortableOriginPath = ""
	sid, err := startupUser()
	trust, trustErr := configuredAppUpdate()
	if err != nil || trustErr != nil {
		startupPortableOriginConflict = true
		return true
	}
	r, m, _, _, err := startupPortableReceiptRead(base, sid, appVersion, trust)
	if os.IsNotExist(err) {
		return false // no receipt: legacy forward must independently confirm identical protected bytes
	}
	if err != nil || !startupPortableCopyMatches(target, m) {
		startupPortableOriginConflict = true
		return true
	}
	appUpdatePortableOriginPath = r.Origin
	startupPortableOriginConflict = false
	return true
}

// On manually downloaded copies no signature is embedded in the EXE itself.
// Read only the official exact-tag signed metadata for our own version,
// never a link or a path taken from an unverified origin receipt.
func startupFetchPortableProof(trust appUpdateTrust, version string) (appSetupProof, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	client := appUpdateClient()
	var manifest, sig bytes.Buffer
	if err := appUpdateRequest(ctx, client, appDownloadURL(trust, "v"+version, appUpdateManifestAsset), &manifest, appUpdateMaxManifest); err != nil {
		return appSetupProof{}, errStartupPortableConflict
	}
	if err := appUpdateRequest(ctx, client, appDownloadURL(trust, "v"+version, appUpdateSignatureAsset), &sig, 256); err != nil {
		return appSetupProof{}, errStartupPortableConflict
	}
	p := appSetupProof{manifest.Bytes(), sig.Bytes()}
	m, err := verifyAppRelease(trust, p.manifest, p.signature)
	if err != nil || m.Version != version {
		return appSetupProof{}, errStartupPortableConflict
	}
	return p, nil
}

func startupCurrentPortableProof(base, source string, trust appUpdateTrust, known portableStartupReceipt) (appSetupProof, error) {
	if appUpdatePortableOriginPath != "" && !strings.EqualFold(source, appUpdateScheduledCopy(base)) {
		stage := filepath.Dir(source)
		cache := appUpdatePortableBase(base)
		if !strings.EqualFold(filepath.Base(source), appUpdateInstalledName) ||
			!appUpdatePortableStageTrusted(cache, stage, appUpdateProtectedDir) || appUpdateVerifyPortableFile(source) != nil {
			return appSetupProof{}, errStartupPortableConflict
		}
		var p appSetupProof
		for i, name := range []string{appUpdateManifestAsset, appUpdateSignatureAsset} {
			path := filepath.Join(stage, name)
			if appUpdateVerifyPortableFile(path) != nil {
				return appSetupProof{}, errStartupPortableConflict
			}
			b, err := appUpdateReadLocal(path, appUpdateMaxManifest)
			if err != nil {
				return appSetupProof{}, errStartupPortableConflict
			}
			if i == 0 {
				p.manifest = b
			} else {
				p.signature = b
			}
		}
		return p, nil
	}
	// An existing valid same-SID receipt or built-in public pin suffices
	// offline. A different version is never treated as proof of this EXE.
	for _, p := range append([]appSetupProof{{known.Manifest, known.Signature}}, appLegacyCleanupHistoricalStartupProofs()...) {
		m, err := verifyAppRelease(trust, p.manifest, p.signature)
		if err == nil && m.Version == appVersion {
			return p, nil
		}
	}
	return startupFetchPortableProof(trust, appVersion)
}

func startupEnsurePrivateDirectory(target string) error {
	dir, root := filepath.Dir(target), filepath.Dir(filepath.Dir(target))
	if !appFullUninstallCorePrivate(root, true) || verifyBootstrapFilterRoot(root) != nil {
		return errStartupPortableConflict
	}
	if err := appUpdatePathCheck(dir, true); os.IsNotExist(err) {
		if err := appUpdateProtectedDir(dir, true); err != nil {
			return errStartupPortableConflict
		}
	}
	if !appFullUninstallCorePrivate(dir, true) {
		return errStartupPortableConflict
	}
	return nil
}

func startupStageProtectedFile(dir string, b []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".xproxy-startup-*")
	if err != nil {
		return "", errStartupPortableConflict
	}
	path := f.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(path)
		}
	}()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || appSetupProtectExecutable(path) != nil || appUpdateVerifyPortableFile(path) != nil {
		return "", errStartupPortableConflict
	}
	keep = true
	return path, nil
}

func startupIdentityUnchanged(path string, before syscall.ByHandleFileInformation, existed bool) bool {
	_, now, closeAll, err := appLegacyCleanupOpenStartupCopy(path, false)
	if err == nil {
		defer closeAll()
	}
	return (!existed && os.IsNotExist(err)) || (existed && err == nil && now == before)
}

func startupSameAccountScope(sid string) bool {
	actual, err := startupUser()
	if err != nil || actual != sid {
		return false
	}
	s := appFullUninstallCoreReadStartup(sid)
	return !s.unknown && !s.other
}

// This is called only from the confirmed autostart copy path. Stage both
// verified bytes and the encrypted receipt before replacing either durable
// name. Commit receipt first; a crash between moves is a visible proof
// mismatch, never a silently authorized origin or stale legacy forward.
func startupWritePortableCopy(base, target, sid string, trust appUpdateTrust) error {
	if !startupSameAccountScope(sid) || startupEnsurePrivateDirectory(target) != nil {
		return errStartupPortableConflict
	}
	origin, source := ownExe, ownExe
	if appUpdatePortableOriginPath != "" {
		origin = appUpdatePortableOriginPath
	}
	if !portableStartupOriginShape(base, origin) {
		return errStartupPortableConflict
	}
	known, previousManifest, previous, prevInfo, err := startupPortableReceiptRead(base, sid, "", trust)
	receiptExists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	if receiptExists && appIsNewer(previousManifest.Version, appVersion) {
		return errStartupPortableConflict
	}
	receiptPath := filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf)
	var copyInfo syscall.ByHandleFileInformation
	_, copyInfo, closeCopy, err := appLegacyCleanupOpenStartupCopy(target, false)
	copyExists := err == nil
	if copyExists {
		closeCopy()
	} else if !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	proof, err := startupCurrentPortableProof(base, source, trust, known)
	if err != nil {
		return errStartupPortableConflict
	}
	m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
	if err != nil || m.Version != appVersion {
		return errStartupPortableConflict
	}
	if copyExists {
		proven := startupPortableCopyMatches(target, m) ||
			(receiptExists && startupPortableCopyMatches(target, previousManifest))
		for _, p := range appLegacyCleanupHistoricalStartupProofs() {
			if old, e := verifyAppRelease(trust, p.manifest, p.signature); e == nil && !appIsNewer(old.Version, appVersion) &&
				startupPortableCopyMatches(target, old) {
				proven = true
				break
			}
		}
		if !proven {
			return errStartupPortableConflict
		}
	}
	b, err := startupReadVerifiedBinary(source, m)
	if err != nil {
		return errStartupPortableConflict
	}
	defer clear(b)
	raw, err := json.Marshal(portableStartupReceipt{1, sid, origin, proof.manifest, proof.signature})
	if err != nil {
		return errStartupPortableConflict
	}
	encrypted, err := dpapi(raw, true)
	clear(raw)
	if err != nil || len(encrypted) > startupPortableReceiptLimit {
		return errStartupPortableConflict
	}
	if receiptExists && strings.EqualFold(known.Origin, origin) && previousManifest == m && copyExists && startupPortableCopyMatches(target, m) {
		return nil
	}
	dir := filepath.Dir(target)
	newCopy, err := startupStageProtectedFile(dir, b)
	if err != nil {
		return err
	}
	defer os.Remove(newCopy)
	newReceipt, err := startupStageProtectedFile(dir, encrypted)
	if err != nil {
		return err
	}
	defer os.Remove(newReceipt)
	stagedReceipt, _, stageErr := startupReadExistingProtected(newReceipt, startupPortableReceiptLimit)
	if stageErr != nil || !bytes.Equal(stagedReceipt, encrypted) || !startupPortableCopyMatches(newCopy, m) {
		return errStartupPortableConflict
	}
	var oldReceipt string
	if receiptExists {
		oldReceipt, err = startupStageProtectedFile(dir, previous)
		if err != nil {
			return err
		}
		defer os.Remove(oldReceipt)
	}
	if !startupSameAccountScope(sid) || !startupIdentityUnchanged(target, copyInfo, copyExists) ||
		!startupIdentityUnchanged(receiptPath, prevInfo, receiptExists) {
		return errStartupPortableConflict
	}
	rollbackReceipt := func() {
		// Best effort rollback only if the introduced receipt still contains
		// the bytes we wrote; never overwrite another admin's changed receipt.
		now, nowInfo, readErr := startupReadExistingProtected(receiptPath, startupPortableReceiptLimit)
		if readErr == nil && bytes.Equal(now, encrypted) && startupIdentityUnchanged(receiptPath, nowInfo, true) {
			if receiptExists {
				_ = appUpdateMove(oldReceipt, receiptPath, true)
			} else {
				_ = appFullUninstallCoreRemove(appFullUninstallCoreItem{path: receiptPath, info: nowInfo})
			}
		}
	}
	if err := startupCommitPortablePair(newReceipt, receiptPath, receiptExists, newCopy, target, copyExists, appUpdateMove, rollbackReceipt); err != nil {
		return err
	}
	finished, finishedManifest, _, _, verifyErr := startupPortableReceiptRead(base, sid, appVersion, trust)
	if verifyErr != nil || finishedManifest != m || !strings.EqualFold(finished.Origin, origin) || !startupPortableCopyMatches(target, m) {
		return errStartupPortablePostcondition
	}
	return nil
}

// Keep the receipt durable before changing the scheduled binary. In this
// order a failed receipt write cannot cause an executable replacement.
func startupCommitPortablePair(newReceipt, receipt string, receiptExists bool, newCopy, target string, copyExists bool,
	move func(string, string, bool) error, rollbackReceipt func()) error {
	if err := move(newReceipt, receipt, receiptExists); err != nil {
		return errStartupPortableConflict
	}
	if err := move(newCopy, target, copyExists); err != nil {
		rollbackReceipt()
		return errStartupPortableConflict
	}
	return nil
}

type startupPortableReceiptRemoval struct {
	path     string
	identity syscall.ByHandleFileInformation
	digest   [32]byte
}

func startupPortableReceiptRemovalFor(base, sid string, trust appUpdateTrust) (startupPortableReceiptRemoval, appSetupProof, error) {
	r, _, encrypted, info, err := startupPortableReceiptRead(base, sid, "", trust)
	if err != nil {
		return startupPortableReceiptRemoval{}, appSetupProof{}, err
	}
	return startupPortableReceiptRemoval{
		path:     filepath.Join(filepath.Dir(appUpdateScheduledCopy(base)), startupPortableReceiptLeaf),
		identity: info, digest: sha256.Sum256(encrypted),
	}, appSetupProof{r.Manifest, r.Signature}, nil
}

// The signed release identifies the file that could be launched, while DPAPI
// and the bound SID identify the receipt owner. The origin is never opened.
func startupPortableReceiptDeleteWith(p startupPortableReceiptRemoval, base, sid string, trust appUpdateTrust,
	open func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error), taskAbsent func() bool) error {
	if p.path != filepath.Join(filepath.Dir(appUpdateScheduledCopy(base)), startupPortableReceiptLeaf) {
		return errStartupPortableConflict
	}
	h, info, closeAll, err := open(p.path, true)
	if err != nil {
		return errStartupPortableConflict
	}
	defer func() {
		if closeAll != nil {
			closeAll()
		}
	}()
	encrypted, err := startupReadHandle(h, startupPortableReceiptLimit)
	if err != nil || info != p.identity || sha256.Sum256(encrypted) != p.digest {
		return errStartupPortableConflict
	}
	raw, err := dpapi(encrypted, false)
	if err != nil {
		return errStartupPortableConflict
	}
	defer clear(raw)
	if _, _, err := decodePortableStartupReceipt(raw, base, sid, "", trust); err != nil || !taskAbsent() {
		return errStartupPortableConflict
	}
	yes := byte(1)
	ok, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
	if ok == 0 {
		return winErr
	}
	closeAll()
	closeAll = nil
	if _, err := os.Lstat(p.path); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	return nil
}
