//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const startupLocalReceiptLeaf = "local-origin.dpapi"
const startupLocalReceiptKind = "xproxy-local-admin-enrolled-v1"

var errStartupLocalLegacy = errors.New("Прежний путь автозапуска больше не используется. Отключите старый автозапуск, закройте XProxy и откройте текущую локальную сборку вручную из своей папки")
var errStartupLocalImage = errors.New("Не подтверждён файл запущенной локальной сборки. Закройте XProxy, снова откройте сам EXE из его текущей папки и повторите настройку")
var errStartupLocalPair = errors.New("Локальная копия автозапуска или её подтверждение не прошли проверку. Существующие файлы сохранены")
var errStartupLocalConsent = errors.New("Автозапуск не изменён: локальная сборка не подтверждена")

// This is an explicitly user-approved local digest, not a GitHub release or
// publisher signature. Only the canonical protected pair carries authority.
type startupLocalReceipt struct {
	Schema                                          int
	Kind                                            string
	SID                                             string
	Origin                                          string
	Version                                         string
	Size                                            int64
	SHA256                                          string
	VolumeSerialNumber, FileIndexHigh, FileIndexLow uint32
}

type startupLocalLaunch struct {
	path, sid string
	file      *os.File
	id        appUpdatePortableFileIdentity
}

var startupLocalImage *startupLocalLaunch

func localStartupCopy(base string) string {
	return filepath.Join(filepath.Dir(base), "XProxy", "startup-local", "XProxy.exe")
}

func startupLocalSourceAllowed(base, path string) bool {
	return portableStartupOriginShape(base, path) && appUpdatePortablePathSyntax(path)
}

func startupLocalSameID(id appUpdatePortableFileIdentity, info syscall.ByHandleFileInformation) bool {
	return id.Volume != 0 && (id.High != 0 || id.Low != 0) &&
		id.Volume == info.VolumeSerialNumber && id.High == info.FileIndexHigh && id.Low == info.FileIndexLow
}

// The executable must also be the process's actual mapped image, not just
// a file that happens to occupy the path reported at launch. Compare the
// native NT device path of the retained handle to the current main module.
func startupLocalMatchesMappedImage(h syscall.Handle) bool {
	self, e := syscall.GetCurrentProcess()
	if e != nil {
		return false
	}
	module, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	if module == 0 {
		return false
	}
	var buf [32768]uint16
	n, _, _ := kernel.NewProc("K32GetMappedFileNameW").Call(uintptr(self), module, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return false
	}
	actual, e := appUpdatePortableFinalName(h, 2 /* VOLUME_NAME_NT */)
	return e == nil && strings.EqualFold(syscall.UTF16ToString(buf[:n]), actual)
}

// Capture the original under the restricted current-account READ token,
// independently retain its exact native file identity, and allow ordinary
// renames. No arbitrary path search or new process is involved.
func rememberStartupLocalLaunch() func() {
	noop := func() {}
	if !appLocalManualRelease {
		return noop
	}
	base, err := appUpdateBasePath()
	path := strings.TrimPrefix(ownExe, `\\?\`)
	sid, sidErr := startupUser()
	if err != nil || sidErr != nil || !startupLocalSourceAllowed(base, path) {
		return noop
	}
	var id appUpdatePortableFileIdentity
	err = appUpdateWithPortableUpdaterToken(sid, func(actual string) error {
		if actual != sid {
			return errStartupIdentityMismatch
		}
		dirs, e := appUpdatePortablePinParents(path)
		if e != nil {
			return e
		}
		defer appUpdatePortableCloseParents(dirs)
		parent, e := appUpdatePortablePhysicalParent(dirs)
		if e != nil {
			return e
		}
		f, e := appUpdatePortableOpenOriginal(parent+"\\"+filepath.Base(path), false)
		if e != nil {
			return e
		}
		defer f.Close()
		if !appUpdatePortableCanonicalDOS(syscall.Handle(f.Fd()), path) {
			return errStartupLocalImage
		}
		id, e = appUpdatePortableIdentity(f)
		return e
	})
	if err != nil {
		return noop
	}
	_, info, unlock, err := appFullUninstallCoreOpenAccess(path, false, false, false, false)
	if err != nil {
		return noop
	}
	defer unlock()
	if !startupLocalSameID(id, info) {
		return noop
	}
	h, err := syscall.CreateFile(utf(path), 0x80, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return noop
	}
	if syscall.GetFileInformationByHandle(h, &info) != nil || !startupLocalSameID(id, info) || !startupLocalMatchesMappedImage(h) {
		syscall.CloseHandle(h)
		return noop
	}
	f := os.NewFile(uintptr(h), "XProxy local launch")
	if f == nil {
		syscall.CloseHandle(h)
		return noop
	}
	startupLocalImage = &startupLocalLaunch{path, sid, f, id}
	return func() { f.Close() }
}

func startupLocalPathFromImage(base string, image *startupLocalLaunch, sid string) (string, error) {
	if image == nil || image.sid != sid || image.file == nil {
		return "", errStartupLocalImage
	}
	var path string
	raw, err := image.file.SyscallConn()
	if err != nil {
		return "", errStartupLocalImage
	}
	err = raw.Control(func(fd uintptr) {
		p, e := appUpdatePortableFinalName(syscall.Handle(fd), 0)
		if e == nil {
			path = strings.TrimPrefix(p, `\\?\`)
		}
	})
	if err != nil || !startupLocalSourceAllowed(base, path) {
		return "", errStartupLocalImage
	}
	return path, nil
}

func startupLocalPE(b []byte) bool {
	p, e := pe.NewFile(bytes.NewReader(b))
	if e != nil {
		return false
	}
	defer p.Close()
	_, x64 := p.OptionalHeader.(*pe.OptionalHeader64)
	return x64 && p.Machine == pe.IMAGE_FILE_MACHINE_AMD64 && p.Characteristics&pe.IMAGE_FILE_DLL == 0 &&
		p.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0
}

func readStartupLocalSource(base, sid string, image *startupLocalLaunch) (startupLocalReceipt, []byte, func(), error) {
	var r startupLocalReceipt
	path, err := startupLocalPathFromImage(base, image, sid)
	if err != nil {
		return r, nil, nil, err
	}
	h, info, closeAll, err := appFullUninstallCoreOpenAccess(path, false, false, false, true)
	if err != nil {
		return r, nil, nil, errStartupLocalImage
	}
	if !startupLocalSameID(image.id, info) || image.id.Size < 1024 || image.id.Size > appUpdateMaxBinary {
		closeAll()
		return r, nil, nil, errStartupLocalImage
	}
	b, err := startupReadHandle(h, image.id.Size)
	if err != nil || int64(len(b)) != image.id.Size || sha256.Sum256(b) != image.id.SHA || !startupLocalPE(b) {
		closeAll()
		clear(b)
		return r, nil, nil, errStartupLocalImage
	}
	r = startupLocalReceipt{Schema: 1, Kind: startupLocalReceiptKind, SID: sid, Origin: path, Version: appVersion, Size: image.id.Size,
		SHA256: hex.EncodeToString(image.id.SHA[:]), VolumeSerialNumber: image.id.Volume, FileIndexHigh: image.id.High, FileIndexLow: image.id.Low}
	return r, b, closeAll, nil
}

func decodeStartupLocalReceipt(raw []byte, base, sid, version string) (r startupLocalReceipt, err error) {
	if len(raw) == 0 || len(raw) > startupPortableReceiptLimit {
		return r, errStartupLocalPair
	}
	// Require the exact local field set, including both halves of FileID.
	fields := map[string]bool{}
	shape := json.NewDecoder(bytes.NewReader(raw))
	first, e := shape.Token()
	if e != nil || first != json.Delim('{') {
		return r, errStartupLocalPair
	}
	for shape.More() {
		k, e := shape.Token()
		name, ok := k.(string)
		if e != nil || !ok || fields[name] {
			return r, errStartupLocalPair
		}
		fields[name] = true
		var value json.RawMessage
		if shape.Decode(&value) != nil {
			return r, errStartupLocalPair
		}
	}
	last, e := shape.Token()
	if e != nil || last != json.Delim('}') || shape.Decode(new(any)) != io.EOF || len(fields) != 10 {
		return r, errStartupLocalPair
	}
	for _, name := range []string{"Schema", "Kind", "SID", "Origin", "Version", "Size", "SHA256", "VolumeSerialNumber", "FileIndexHigh", "FileIndexLow"} {
		if !fields[name] {
			return r, errStartupLocalPair
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.Schema != 1 || r.Kind != startupLocalReceiptKind ||
		r.SID != sid || len(sid) > 184 || !startupSIDPattern.MatchString(sid) ||
		!startupLocalSourceAllowed(base, r.Origin) || r.Size < 1024 || r.Size > appUpdateMaxBinary ||
		!appUpdateDigestPattern.MatchString(r.SHA256) || r.VolumeSerialNumber == 0 || (r.FileIndexHigh == 0 && r.FileIndexLow == 0) ||
		(version != "" && r.Version != version) {
		return r, errStartupLocalPair
	}
	if _, ok := parseAppReleaseVersion(r.Version); !ok {
		return r, errStartupLocalPair
	}
	return r, nil
}

// Verify confidential ownership/ACL on the held object, not just its name.
func startupLocalPrivateHandle(h syscall.Handle) bool {
	sd, e := bootstrapRootSecurity(h)
	if e != nil {
		return false
	}
	defer kernel.NewProc("LocalFree").Call(sd)
	owner, acl, protected := appUpdateACLParts(sd)
	return protected && bootstrapOwnerTrusted(owner) && runtimeConfidentialACL(acl)
}

func holdStartupLocalDirs(base string, create bool) (func(), error) {
	canonical, e := appUpdateBasePath()
	if e != nil || !strings.EqualFold(base, canonical) {
		return nil, errStartupLocalPair
	}
	pfClose, e := holdProtectedStartupParents(base)
	if e != nil {
		return nil, e
	}
	dir := filepath.Dir(localStartupCopy(base))
	root := filepath.Dir(dir)
	var held = []func(){pfClose}
	closeAll := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	for _, p := range []string{root, dir} {
		if _, e := os.Lstat(p); os.IsNotExist(e) && create {
			if e = filterUpdatePrivateDir(p, true); e != nil {
				closeAll()
				return nil, errStartupLocalPair
			}
		} else if e != nil {
			closeAll()
			return nil, e
		}
		h, _, unlock, e := appFullUninstallCoreOpenAccess(p, true, false, true, false)
		if e != nil {
			closeAll()
			return nil, errStartupLocalPair
		}
		held = append(held, unlock)
		if !startupLocalPrivateHandle(h) {
			closeAll()
			return nil, errStartupLocalPair
		}
	}
	return closeAll, nil
}

type startupLocalPair struct {
	receipt               startupLocalReceipt
	receiptBytes          []byte
	copyInfo, receiptInfo syscall.ByHandleFileInformation
}

func startupLocalMatches(h syscall.Handle, r startupLocalReceipt) bool {
	b, e := startupReadHandle(h, r.Size)
	if e != nil || int64(len(b)) != r.Size {
		return false
	}
	defer clear(b)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]) == r.SHA256 && startupLocalPE(b)
}

func holdConfirmedStartupLocal(base, sid, version string) (p startupLocalPair, release func(), err error) {
	dirs, e := holdStartupLocalDirs(base, false)
	if e != nil {
		return p, nil, e
	}
	target := localStartupCopy(base)
	var held = []func(){dirs}
	closeAll := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	h, info, unlock, e := appLegacyCleanupOpenStartupCopy(target, false)
	if e != nil {
		closeAll()
		return p, nil, e
	}
	held = append(held, unlock)
	rh, ri, unlock, e := appLegacyCleanupOpenStartupCopy(filepath.Join(filepath.Dir(target), startupLocalReceiptLeaf), false)
	if e != nil {
		closeAll()
		return p, nil, e
	}
	held = append(held, unlock)
	if !startupLocalPrivateHandle(h) || !startupLocalPrivateHandle(rh) {
		closeAll()
		return p, nil, errStartupLocalPair
	}
	encrypted, e := startupReadHandle(rh, startupPortableReceiptLimit)
	if e != nil {
		closeAll()
		return p, nil, errStartupLocalPair
	}
	raw, e := dpapi(encrypted, false)
	if e != nil {
		closeAll()
		return p, nil, errStartupLocalPair
	}
	defer clear(raw)
	r, e := decodeStartupLocalReceipt(raw, base, sid, version)
	if e != nil || !startupLocalMatches(h, r) {
		closeAll()
		return p, nil, errStartupLocalPair
	}
	return startupLocalPair{r, encrypted, info, ri}, closeAll, nil
}

func localStartupLaunchGate(startup bool) error {
	if !appLocalManualRelease {
		return nil
	}
	base, e := appUpdateBasePath()
	if e != nil {
		if startup {
			return errStartupLocalPair
		}
		return nil
	}
	if !strings.EqualFold(strings.TrimPrefix(ownExe, `\\?\`), localStartupCopy(base)) {
		if startup {
			return errStartupLocalLegacy
		}
		return nil
	}
	sid, e := startupUser()
	if e != nil {
		return e
	}
	_, unlock, e := holdConfirmedStartupLocal(base, sid, appVersion)
	if e == nil {
		unlock()
	}
	return e
}

func startupLocalStage(dir string, b []byte) (string, error) {
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		return "", e
	}
	p := filepath.Join(dir, ".xproxy-local-"+hex.EncodeToString(random[:]))
	f, e := appLegacyCleanupCreatePrivateReport(p)
	if e != nil {
		return "", e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e != nil || c != nil || appLegacyCleanupVerifyPrivateFile(p) != nil {
		_ = os.Remove(p)
		return "", errStartupLocalPair
	}
	return p, nil
}

func checkLocalEnrollmentScope(sid string) error {
	a, e := startupUser()
	if e != nil {
		return e
	}
	if a != sid {
		return errStartupIdentityMismatch
	}
	s := appFullUninstallCoreReadStartup(sid)
	if s.unknown || s.other || s.on {
		return errStartupLocalPair
	}
	return nil
}

func localStartupConsentMessage(r startupLocalReceipt) string {
	return fmt.Sprintf("Разрешить автозапуск этой локальной сборки с правами администратора при входе в Windows?\n\nЭто не подписанный выпуск GitHub. Подтверждается только выбранный вами EXE и его SHA-256:\n%s\n\n%s", r.SHA256, r.Origin)
}

func startupLocalSameConsent(a, b startupLocalReceipt) bool {
	return a.Schema == b.Schema && a.Kind == b.Kind && a.SID == b.SID && a.Version == b.Version &&
		a.Size == b.Size && a.SHA256 == b.SHA256 && a.VolumeSerialNumber == b.VolumeSerialNumber &&
		a.FileIndexHigh == b.FileIndexHigh && a.FileIndexLow == b.FileIndexLow
}

func startupLocalRequireConsent(existing bool, prior, next startupLocalReceipt, ask func(string) bool) error {
	if existing && startupLocalSameConsent(prior, next) {
		return nil
	}
	if !ask(localStartupConsentMessage(next)) {
		return errStartupLocalConsent
	}
	return nil
}

// Only the explicit enable operation calls this writer. Automatic checks
// never enroll a digest, replace the helper, or prompt for local trust.
func copyStartupLocal(base string) error {
	sid, e := startupUser()
	if e != nil {
		return e
	}
	target := localStartupCopy(base)
	if strings.EqualFold(strings.TrimPrefix(ownExe, `\\?\`), target) {
		_, unlock, e := holdConfirmedStartupLocal(base, sid, appVersion)
		if e == nil {
			unlock()
		}
		return e
	}
	if !startupLocalSourceAllowed(base, strings.TrimPrefix(ownExe, `\\?\`)) {
		return errStartupLocalLegacy
	}
	if e := checkLocalEnrollmentScope(sid); e != nil {
		return e
	}
	r, b, release, e := readStartupLocalSource(base, sid, startupLocalImage)
	if e != nil {
		return e
	}
	defer release()
	defer clear(b)
	receiptPath := filepath.Join(filepath.Dir(target), startupLocalReceiptLeaf)
	old, oldUnlock, oldErr := holdConfirmedStartupLocal(base, sid, "")
	existing := oldErr == nil
	if existing {
		oldUnlock()
	} else {
		// Only absence of BOTH fixed names permits a fresh enrollment.
		if _, e := os.Lstat(target); !os.IsNotExist(e) {
			return errStartupLocalPair
		}
		if _, e := os.Lstat(receiptPath); !os.IsNotExist(e) {
			return errStartupLocalPair
		}
		if !os.IsNotExist(oldErr) {
			return errStartupLocalPair
		}
	}
	if e = startupLocalRequireConsent(existing, old.receipt, r, confirm); e != nil {
		return e
	}
	if existing && old.receipt == r {
		return nil
	}
	dirs, e := holdStartupLocalDirs(base, true)
	if e != nil {
		return e
	}
	defer dirs()
	raw, e := json.Marshal(r)
	if e != nil {
		return errStartupLocalPair
	}
	encrypted, e := dpapi(raw, true)
	clear(raw)
	if e != nil || len(encrypted) > startupPortableReceiptLimit {
		return errStartupLocalPair
	}
	nextCopy, e := startupLocalStage(filepath.Dir(target), b)
	if e != nil {
		return e
	}
	defer os.Remove(nextCopy)
	nextReceipt, e := startupLocalStage(filepath.Dir(target), encrypted)
	if e != nil {
		return e
	}
	defer os.Remove(nextReceipt)
	staged, _, stageErr := startupReadExistingProtected(nextReceipt, startupPortableReceiptLimit)
	if stageErr != nil || !bytes.Equal(staged, encrypted) {
		return errStartupLocalPair
	}
	h, _, closeNext, e := appLegacyCleanupOpenStartupCopy(nextCopy, false)
	if e != nil {
		return errStartupLocalPair
	}
	matched := startupLocalPrivateHandle(h) && startupLocalMatches(h, r)
	closeNext()
	if !matched {
		return errStartupLocalPair
	}
	var rollbackPath string
	if existing {
		rollbackPath, e = startupLocalStage(filepath.Dir(target), old.receiptBytes)
		if e != nil {
			return e
		}
		defer os.Remove(rollbackPath)
		saved, _, saveErr := startupReadExistingProtected(rollbackPath, startupPortableReceiptLimit)
		if saveErr != nil || !bytes.Equal(saved, old.receiptBytes) {
			return errStartupLocalPair
		}
		fresh, freshUnlock, freshErr := holdConfirmedStartupLocal(base, sid, "")
		if freshErr != nil {
			return errStartupLocalPair
		}
		reconciled := fresh.receipt == old.receipt && fresh.copyInfo == old.copyInfo && fresh.receiptInfo == old.receiptInfo && bytes.Equal(fresh.receiptBytes, old.receiptBytes)
		freshUnlock()
		if !reconciled {
			return errStartupLocalPair
		}
	}
	if checkLocalEnrollmentScope(sid) != nil ||
		!startupIdentityUnchanged(target, old.copyInfo, existing) || !startupIdentityUnchanged(receiptPath, old.receiptInfo, existing) {
		return errStartupLocalPair
	}
	rollback := func() {
		now, info, e := startupReadExistingProtected(receiptPath, startupPortableReceiptLimit)
		if e == nil && bytes.Equal(now, encrypted) && startupIdentityUnchanged(receiptPath, info, true) {
			if existing {
				_ = appUpdateMove(rollbackPath, receiptPath, true)
			} else {
				_ = appFullUninstallCoreRemove(appFullUninstallCoreItem{path: receiptPath, info: info})
			}
		}
	}
	if e = startupCommitPortablePair(nextReceipt, receiptPath, existing, nextCopy, target, existing, appUpdateMove, rollback); e != nil {
		return e
	}
	finished, unlock, e := holdConfirmedStartupLocal(base, sid, appVersion)
	if e != nil {
		return errStartupLocalPair
	}
	defer unlock()
	if finished.receipt != r {
		return errStartupLocalPair
	}
	return nil
}
