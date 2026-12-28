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

func protectedStartupCopy(base string) string {
	return filepath.Join(startupProgramFiles(base), "XProxyStartup", "startup", "XProxy.exe")
}

// 0.7.42 portable and 0.7.43 setup had different runtime base shapes.
// Keep the .42 protected EXE and receipt location stable across upgrades.
func startupProgramFiles(base string) string {
	parent := filepath.Dir(base)
	if strings.EqualFold(filepath.Base(base), "App") && strings.EqualFold(filepath.Base(parent), "XProxy") {
		return filepath.Dir(parent)
	}
	return parent
}

func isStartupScheduledCopy(base, source string) bool {
	return strings.EqualFold(source, appUpdateScheduledCopy(base)) || strings.EqualFold(source, protectedStartupCopy(base))
}

var errStartupPortableConflict = errors.New("Не подтверждён переносной источник автозапуска XProxy. Прежняя копия сохранена; запустите официальный EXE вручную из своей папки и повторите настройку")
var errStartupPortablePostcondition = errors.New("Не удалось подтвердить новую копию и квитанцию автозапуска XProxy. Повторите настройку из официального EXE в своей папке")
var startupPortableOriginConflict bool // startup UI can report a rejected receipt without forwarding it

type portableStartupReceipt struct {
	Schema    int
	SID       string
	Origin    string
	Manifest  []byte
	Signature []byte
}

func startupPortableSource(base, executable, recorded string) (string, string) {
	source := strings.TrimPrefix(executable, "\\\\?\\")
	if portableStartupOriginShape(base, source) || recorded == "" {
		return source, source
	}
	return strings.TrimPrefix(recorded, "\\\\?\\"), source
}

func portableStartupOriginShape(base, path string) bool {
	// This is only data for a separately restricted-token updater. Do not
	// open or execute this path while restoring an elevated startup copy.
	if !appFullUninstallCorePathValid(path) || !strings.EqualFold(filepath.Ext(path), ".exe") ||
		strings.HasSuffix(path, " ") || strings.HasSuffix(path, ".") {
		return false
	}
	for _, reserved := range []string{base, filepath.Dir(filepath.Dir(appUpdateScheduledCopy(base))), filepath.Dir(filepath.Dir(protectedStartupCopy(base))), appUpdatePortableBase(base)} {
		if strings.EqualFold(path, reserved) || strings.HasPrefix(strings.ToLower(path), strings.ToLower(reserved)+string(filepath.Separator)) {
			return false
		}
	}
	return len(path) <= 32767
}

// Legacy callers (including cleanup) can only decode the signed schema.
func decodePortableStartupReceipt(body []byte, base, sid, expectedVersion string, trust appUpdateTrust) (r portableStartupReceipt, m appReleaseManifest, err error) {
	return decodePortableStartupReceiptFromProtected(body, base, sid, expectedVersion, trust, false)
}

// Schema 2 contains the exact GitHub release digest verified by elevated code
// when the helper was written. It is NOT a transferable proof and cannot be
// accepted on the strength of the DPAPI blob or an arbitrary local path. Only
// call this with protectedDigest=true after holding the canonical protected
// Program Files receipt and ancestors. The caller must additionally match the
// bytes of the EXE before using the digest for offline startup or refresh.
func decodePortableStartupReceiptFromProtected(body []byte, base, sid, expectedVersion string, trust appUpdateTrust, protectedDigest bool) (r portableStartupReceipt, m appReleaseManifest, err error) {
	if len(body) == 0 || len(body) > startupPortableReceiptLimit {
		return r, m, errStartupPortableConflict
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF ||
		len(sid) > 184 || !startupSIDPattern.MatchString(sid) || r.SID != sid ||
		!portableStartupOriginShape(base, r.Origin) {
		return r, m, errStartupPortableConflict
	}
	switch r.Schema {
	case 1:
		m, err = verifyAppRelease(trust, r.Manifest, r.Signature)
	case 2:
		if !protectedDigest || len(r.Signature) != 0 {
			return r, m, errStartupPortableConflict
		}
		m, err = parseAppReleaseManifestBytes(trust, r.Manifest)
		if !appReleaseIsGitHubPortable(m.Version) {
			err = errStartupPortableConflict
		}
	default:
		return r, m, errStartupPortableConflict
	}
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
	return startupPortableReceiptReadAt(base, appUpdateScheduledCopy(base), sid, version, trust)
}

func startupPortableReceiptReadAt(base, target, sid, version string, trust appUpdateTrust) (r portableStartupReceipt, m appReleaseManifest, encrypted []byte, info syscall.ByHandleFileInformation, err error) {
	if !isStartupScheduledCopy(base, target) {
		err = errStartupPortableConflict
		return
	}
	h, info, closeReceipt, err := appLegacyCleanupOpenStartupCopy(filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf), false)
	if err != nil {
		return r, m, nil, info, err
	}
	defer closeReceipt()
	r, m, encrypted, err = readHeldStartupPortableReceipt(base, target, sid, version, trust, h)
	return
}

// h is a read-locked receipt returned by appLegacyCleanupOpenStartupCopy:
// the leaf, parent and XProxy root have trusted ACLs and canonical handles.
func readHeldStartupPortableReceipt(base, target, sid, version string, trust appUpdateTrust, h syscall.Handle) (r portableStartupReceipt, m appReleaseManifest, encrypted []byte, err error) {
	encrypted, err = startupReadHandle(h, startupPortableReceiptLimit)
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
	if err == nil {
		return // historical signed receipt
	}
	// Digest-only receipts are local authority exclusively under the verified
	// actual Program Files root, never synthetic or caller-selected base paths.
	canonical, baseErr := appUpdateBasePath()
	if baseErr != nil || !strings.EqualFold(base, canonical) || !isStartupScheduledCopy(canonical, target) {
		return r, m, encrypted, errStartupPortableConflict
	}
	unlock, e := holdProtectedStartupParents(canonical)
	if e != nil {
		return r, m, encrypted, errStartupPortableConflict
	}
	defer unlock()
	r, m, err = decodePortableStartupReceiptFromProtected(raw, base, sid, version, trust, true)
	return
}

// Verify and hold the exact helper and same-SID receipt through enabling its
// elevated task. A digest-only receipt is useful offline only if the protected
// helper still has the exact bytes recorded at a verified download.
func holdConfirmedPortableStartupExecutable(base, sid string) (func(), error) {
	trust, err := configuredAppUpdate()
	if err != nil {
		return nil, errStartupPortableConflict
	}
	target := protectedStartupCopy(base)
	h, info, closeExe, err := appLegacyCleanupOpenStartupCopy(target, false)
	if err != nil {
		return nil, errStartupPortableConflict
	}
	rh, _, closeReceipt, err := appLegacyCleanupOpenStartupCopy(filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf), false)
	if err != nil {
		closeExe()
		return nil, errStartupPortableConflict
	}
	closeAll := func() { closeReceipt(); closeExe() }
	_, m, _, err := readHeldStartupPortableReceipt(base, target, sid, appVersion, trust, rh)
	if err != nil || !appLegacyCleanupStartupFileMatches(h, info, m) {
		closeAll()
		return nil, errStartupPortableConflict
	}
	return closeAll, nil
}

func startupReadVerifiedBinary(path string, m appReleaseManifest) ([]byte, error) {
	return startupReadVerifiedLaunchBinary(path, m, nil)
}

func startupReadVerifiedLaunchBinary(path string, m appReleaseManifest, expected *syscall.ByHandleFileInformation) ([]byte, error) {
	h, info, closeAll, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errStartupLaunchMoved
		}
		return nil, errors.New("Не удалось безопасно прочитать исходный EXE для автозапуска. Запустите официальный XProxy с обычного локального диска и повторите")
	}
	defer closeAll()
	if expected != nil && !sameStartupLaunchFile(*expected, info) {
		return nil, errStartupLaunchMoved
	}
	if !appLegacyCleanupStartupFileMatches(h, info, m) {
		return nil, errors.New("Исходный EXE для автозапуска не совпадает с проверенным выпуском XProxy")
	}
	// The same read-locked file handle and held non-reparse ancestors protect
	// both the digest check and the bytes copied to the startup directory.
	b, err := startupReadHandle(h, m.Size)
	if err != nil || int64(len(b)) != m.Size {
		return nil, errors.New("Не удалось полностью прочитать проверенный EXE для автозапуска")
	}
	p, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("Файл для автозапуска не является корректным EXE XProxy")
	}
	defer p.Close()
	if _, ok := p.OptionalHeader.(*pe.OptionalHeader64); !ok || p.Machine != pe.IMAGE_FILE_MACHINE_AMD64 ||
		p.Characteristics&pe.IMAGE_FILE_DLL != 0 || p.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
		return nil, errors.New("Для автозапуска нужна официальная сборка XProxy для Windows x64")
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
	target := ownExe
	if !isStartupScheduledCopy(base, target) {
		return false
	}
	appUpdatePortableOriginPath = ""
	sid, err := startupUser()
	trust, trustErr := configuredAppUpdate()
	if err != nil || trustErr != nil {
		startupPortableOriginConflict = true
		return true
	}
	r, m, _, _, err := startupPortableReceiptReadAt(base, target, sid, appVersion, trust)
	if os.IsNotExist(err) && strings.EqualFold(target, appUpdateScheduledCopy(base)) {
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
	if appReleaseIsGitHubPortable(version) {
		m, err := readAppGitHubRelease(ctx, client, trust, version)
		if err != nil || m.Version != version {
			return appSetupProof{}, errors.New("Не удалось подтвердить текущий выпуск XProxy на GitHub. Проверьте соединение и повторите настройку автозапуска")
		}
		return startupDigestProof(m)
	}
	var manifest, sig bytes.Buffer
	if err := appUpdateRequest(ctx, client, appDownloadURL(trust, "v"+version, appUpdateManifestAsset), &manifest, appUpdateMaxManifest); err != nil {
		return appSetupProof{}, errors.New("Не удалось получить подписанное описание текущего выпуска XProxy с GitHub. Проверьте соединение и повторите настройку автозапуска")
	}
	if err := appUpdateRequest(ctx, client, appDownloadURL(trust, "v"+version, appUpdateSignatureAsset), &sig, 256); err != nil {
		return appSetupProof{}, errors.New("Не удалось загрузить подпись текущего выпуска XProxy с GitHub")
	}
	p := appSetupProof{manifest.Bytes(), sig.Bytes()}
	m, err := verifyAppRelease(trust, p.manifest, p.signature)
	if err != nil || m.Version != version {
		return appSetupProof{}, errors.New("Не удалось подтвердить подпись или версию выпуска XProxy для автозапуска")
	}
	return p, nil
}

func startupDigestProof(m appReleaseManifest) (appSetupProof, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return appSetupProof{}, errStartupPortableConflict
	}
	return appSetupProof{manifest: body}, nil
}

// The proof may represent a historic signature, an authoritative current
// digest just read from GitHub, or an already ACL-protected digest receipt
// whose helper has been independently matched. Never pass a proof loaded
// from an arbitrary path into this helper.
func startupManifestFromVerifiedProof(trust appUpdateTrust, p appSetupProof, version string) (appReleaseManifest, error) {
	if appReleaseIsGitHubPortable(version) {
		if len(p.signature) != 0 {
			return appReleaseManifest{}, errStartupPortableConflict
		}
		m, err := parseAppReleaseManifestBytes(trust, p.manifest)
		if err != nil || m.Version != version {
			return appReleaseManifest{}, errStartupPortableConflict
		}
		return m, nil
	}
	return verifyAppRelease(trust, p.manifest, p.signature)
}

// "known" for the digest-only branch may be supplied only by the caller
// that validated the protected receipt and matched its actual helper bytes.
func startupCurrentPortableProof(base, source string, trust appUpdateTrust, known portableStartupReceipt) (appSetupProof, error) {
	if appReleaseIsGitHubPortable(appVersion) {
		if appUpdatePortableOriginPath != "" && !isStartupScheduledCopy(base, source) {
			m, err := appUpdateVerifyPortableStageExecutable(source)
			if err != nil || m.Version != appVersion {
				return appSetupProof{}, errors.New("Не подтверждена защищённая папка обновления, из которой запущен XProxy")
			}
			return startupDigestProof(m)
		}
		if known.Schema == 2 {
			p := appSetupProof{known.Manifest, known.Signature}
			if _, err := startupManifestFromVerifiedProof(trust, p, appVersion); err == nil {
				return p, nil
			}
		}
		return startupFetchPortableProof(trust, appVersion)
	}
	if appUpdatePortableOriginPath != "" && !isStartupScheduledCopy(base, source) {
		stage := filepath.Dir(source)
		cache := appUpdatePortableBase(base)
		if !strings.EqualFold(filepath.Base(source), appUpdateInstalledName) ||
			!appUpdatePortableStageTrusted(cache, stage, appUpdateProtectedDir) || appUpdateVerifyPortableFile(source) != nil {
			return appSetupProof{}, errors.New("Не подтверждена защищённая папка обновления, из которой запущен XProxy")
		}
		var p appSetupProof
		for i, name := range []string{appUpdateManifestAsset, appUpdateSignatureAsset} {
			path := filepath.Join(stage, name)
			if appUpdateVerifyPortableFile(path) != nil {
				return appSetupProof{}, errors.New("Не подтверждены права на данные подписи запускаемого обновления XProxy")
			}
			b, err := appUpdateReadLocal(path, appUpdateMaxManifest)
			if err != nil {
				return appSetupProof{}, errors.New("Не удалось прочитать данные подписи запускаемого обновления XProxy")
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

// Never repair or repurpose the old potentially user-writable filter root.
// The sibling itself and its child are created with their final protected
// permissions; an existing lookalike or a reparse point is rejected.
// The scheduled copy runs elevated at logon. Protect not just its leaf and
// XProxyStartup directories, but also the parent chain against unprivileged
// deletion/reparse or ACL changes. Stock create-only directory rights are OK.
func holdProtectedStartupParents(base string) (func(), error) {
	return holdStartupTaskParent(startupTaskParentPath(base, false))
}

// The historical installed EXE sits in an App subdirectory. Its parent
// (including a custom install root) must not lose its strict leaf-ACL and
// held-path checks merely because the portable startup lives beside it.
func holdProtectedInstalledStartupParents(base string) (func(), error) {
	return holdStartupTaskParent(startupTaskParentPath(base, true))
}

func startupTaskParentPath(base string, installed bool) string {
	if installed {
		return filepath.Dir(base)
	}
	return startupProgramFiles(base)
}

func holdStartupTaskParent(parent string) (func(), error) {
	_, _, unlock, err := appFullUninstallCoreOpenAccess(parent, true, false, false, false)
	if err != nil {
		return nil, errors.New("Не удалось проверить системный каталог Program Files для автозапуска")
	}
	for dir := parent; ; dir = filepath.Dir(dir) {
		if appSetupCommonDirectoryACL(dir, dir == parent) != nil {
			unlock()
			return nil, errors.New("Системный путь Program Files не защищён от подмены. Автозапуск не изменён")
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return unlock, nil
}

func ensureProtectedStartupSibling(base, target string) error {
	if !strings.EqualFold(target, protectedStartupCopy(base)) {
		return errors.New("Не подтверждён системный путь новой папки автозапуска XProxy")
	}
	root, dir := filepath.Dir(filepath.Dir(target)), filepath.Dir(target)
	unlock, err := holdProtectedStartupParents(base)
	if err != nil {
		return err
	}
	defer unlock()
	if err := appUpdateProtectedDir(root, true); err != nil {
		return errors.New("Не удалось создать или подтвердить защищённую папку XProxyStartup. Существующие файлы не изменены")
	}
	_, _, unlockRoot, err := appFullUninstallCoreOpenAccess(root, true, false, true, false)
	if err != nil {
		return errors.New("Не удалось удержать защищённую папку XProxyStartup")
	}
	defer unlockRoot()
	if err := appUpdateProtectedDir(dir, true); err != nil {
		return errors.New("Не удалось создать или подтвердить защищённую подпапку автозапуска XProxy")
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
	return startupAccountScope(sid) == nil
}

func startupAccountScope(sid string) error {
	actual, err := startupUser()
	if err != nil {
		return err
	}
	if actual != sid {
		return errStartupIdentityMismatch
	}
	s := appFullUninstallCoreReadStartup(sid)
	if s.unknown {
		return errors.New("Не удалось проверить состояние заданий XProxy в Планировщике Windows. Автозапуск не изменён")
	}
	if s.other {
		return errors.New("Обнаружена задача XProxy другой учётной записи Windows. Автозапуск не изменён")
	}
	return nil
}

// This is called only from the confirmed autostart copy path. Stage both
// verified bytes and the encrypted receipt before replacing either durable
// name. Commit receipt first; a crash between moves is a visible proof
// mismatch, never a silently authorized origin or stale legacy forward.
func startupWritePortableCopy(base, target, sid string, trust appUpdateTrust) error {
	if err := startupAccountScope(sid); err != nil {
		return err
	}
	origin, source := startupPortableSource(base, ownExe, appUpdatePortableOriginPath)
	var launchID *syscall.ByHandleFileInformation
	if appUpdatePortableOriginPath == "" && portableStartupOriginShape(base, source) {
		resolved, id, resolveErr := checkedStartupLaunchSource(base, source, startupManualLaunch)
		if resolveErr != nil {
			return resolveErr
		}
		origin, source, launchID = resolved, resolved, id
	}
	if !portableStartupOriginShape(base, origin) {
		return errors.New("Исходная папка переносного XProxy не подтверждена для автозапуска. Откройте официальный EXE с локального диска")
	}
	known, previousManifest, previous, prevInfo, err := startupPortableReceiptReadAt(base, target, sid, "", trust)
	receiptExists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return errors.New("Не удалось подтвердить прежние данные автозапуска XProxy для этой учётной записи. Прежняя копия сохранена")
	}
	if receiptExists && appIsNewer(previousManifest.Version, appVersion) {
		return errors.New("В автозапуске уже сохранена более новая версия XProxy; она не заменена")
	}
	receiptPath := filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf)
	var copyInfo syscall.ByHandleFileInformation
	_, copyInfo, closeCopy, err := appLegacyCleanupOpenStartupCopy(target, false)
	copyExists := err == nil
	if copyExists {
		closeCopy()
	} else if !os.IsNotExist(err) {
		return errors.New("Прежний EXE автозапуска XProxy не защищён или занят. Он не заменён")
	}
	verifiedKnown := known
	if known.Schema == 2 && (!copyExists || !startupPortableCopyMatches(target, previousManifest)) {
		// A missing/mutated scheduled EXE never promotes a stored digest into
		// a fresh issuance. A fresh authoritative GitHub lookup is required.
		verifiedKnown = portableStartupReceipt{}
	}
	proof, err := startupCurrentPortableProof(base, source, trust, verifiedKnown)
	if err != nil {
		return err
	}
	m, err := startupManifestFromVerifiedProof(trust, proof, appVersion)
	if err != nil || m.Version != appVersion {
		return errors.New("Текущая версия XProxy для автозапуска не подтверждена")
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
			return errors.New("Не подтверждено, что прежний EXE автозапуска принадлежит XProxy. Файл не заменён")
		}
	}
	b, err := startupReadVerifiedLaunchBinary(source, m, launchID)
	if err != nil {
		return err
	}
	defer clear(b)
	if strings.EqualFold(target, protectedStartupCopy(base)) {
		if err := ensureProtectedStartupSibling(base, target); err != nil {
			return err
		}
	} else if err := startupEnsurePrivateDirectory(target); err != nil {
		return errors.New("Старая папка автозапуска XProxy не защищена. Запустите текущий переносной EXE вручную и включите автозапуск из него")
	}
	schema := 1
	if appReleaseIsGitHubPortable(m.Version) {
		schema = 2
	}
	raw, err := json.Marshal(portableStartupReceipt{schema, sid, origin, proof.manifest, proof.signature})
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
	finished, finishedManifest, _, _, verifyErr := startupPortableReceiptReadAt(base, target, sid, appVersion, trust)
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
	return startupPortableReceiptRemovalForAt(base, appUpdateScheduledCopy(base), sid, trust)
}

func startupPortableReceiptRemovalForAt(base, target, sid string, trust appUpdateTrust) (startupPortableReceiptRemoval, appSetupProof, error) {
	r, _, encrypted, info, err := startupPortableReceiptReadAt(base, target, sid, "", trust)
	if err != nil {
		return startupPortableReceiptRemoval{}, appSetupProof{}, err
	}
	if r.Schema != 1 {
		// The old signed BAT cannot establish authority from a digest-only
		// receipt. Conservatively retain the new portable helper as a pair.
		return startupPortableReceiptRemoval{}, appSetupProof{}, errStartupPortableConflict
	}
	return startupPortableReceiptRemoval{
		path:     filepath.Join(filepath.Dir(target), startupPortableReceiptLeaf),
		identity: info, digest: sha256.Sum256(encrypted),
	}, appSetupProof{r.Manifest, r.Signature}, nil
}

// The signed release identifies the file that could be launched, while DPAPI
// and the bound SID identify the receipt owner. The origin is never opened.
func startupPortableReceiptDeleteWith(p startupPortableReceiptRemoval, base, sid string, trust appUpdateTrust,
	open func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error), taskAbsent func() bool) error {
	if !strings.EqualFold(filepath.Base(p.path), startupPortableReceiptLeaf) ||
		!isStartupScheduledCopy(base, filepath.Join(filepath.Dir(p.path), appUpdateInstalledName)) {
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
