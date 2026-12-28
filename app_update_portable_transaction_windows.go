//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	appUpdatePortableAutoMode    = "portable-replace"
	appUpdatePortableRestartMode = "--xproxy-portable-restarted"
	appUpdatePortablePipeMax     = 4096
	appUpdateDelete              = 0x10000
	appUpdateReadAttrs           = 0x80
)

// Set only after validating the private restart handoff from a protected,
// authenticated stage (or a separately verified startup receipt).
var appUpdatePortableOriginPath string

type appUpdatePortableFileIdentity struct {
	Volume, High, Low uint32
	Size              int64
	SHA               [sha256.Size]byte
}

var appUpdatePortableCurrentProof *appUpdatePortableProof
var appUpdatePortableLaunchIdentity *appUpdatePortableFileIdentity
var appUpdatePortableLaunchProblem error // fixed user-safe category only; never the original path/token error
var errPortableLinkedWrongUser = errors.New("ограниченный токен другого пользователя Windows")

type appUpdatePortablePlan struct {
	Target, Parent, SID string
	Proof               appUpdatePortableProof
	Identity            appUpdatePortableFileIdentity
}

type appUpdatePortableContext struct {
	Plan      appUpdatePortablePlan
	Integrity appUpdateProfileIntegrity
	Resume    appUpdateResume
}

// Deliberately refuse UNC, device paths, alternate streams, normalized
// aliases, very long paths and reparse points. Unsupported paths can still
// receive the old manual, verified download without touching the session.
func appUpdatePortablePathSyntax(path string) bool {
	if len(path) < 7 || len(utf16.Encode([]rune(path))) > 210 || filepath.Clean(path) != path || !filepath.IsAbs(path) {
		return false
	}
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return false
	}
	for _, part := range strings.Split(path[3:], "\\") {
		if part == "" || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || strings.ContainsAny(part, ":<>|?*\"") {
			return false
		}
		for _, r := range part {
			if r < 32 {
				return false
			}
		}
	}
	return true
}

func appUpdatePortableTarget() string {
	if appUpdatePortableOriginPath != "" {
		return appUpdatePortableOriginPath
	}
	return ownExe
}

func appUpdatePortableTokenSID(token syscall.Token) (string, error) {
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

func appUpdatePortableLinkedToken() (syscall.Token, string, error) {
	sid, err := startupUser()
	if err != nil {
		return 0, "", err
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, "", err
	}
	var elevated syscall.Token
	if err = syscall.OpenProcessToken(self, syscall.TOKEN_QUERY|syscall.TOKEN_DUPLICATE, &elevated); err != nil {
		return 0, "", err
	}
	defer elevated.Close()
	var linked syscall.Token
	var n uint32
	const tokenLinkedToken = 19
	const tokenElevation = 20
	err = syscall.GetTokenInformation(elevated, tokenLinkedToken, (*byte)(unsafe.Pointer(&linked)), uint32(unsafe.Sizeof(linked)), &n)
	if err != nil || linked == 0 {
		return 0, "", errors.New("нет ограниченного токена этой учётной записи Windows")
	}
	keep := false
	defer func() {
		if !keep {
			linked.Close()
		}
	}()
	got, err := appUpdatePortableTokenSID(linked)
	if err != nil || got != sid {
		return 0, "", errPortableLinkedWrongUser
	}
	var e uint32
	if err = syscall.GetTokenInformation(linked, tokenElevation, (*byte)(unsafe.Pointer(&e)), 4, &n); err != nil || e != 0 {
		return 0, "", errors.New("не удалось подтвердить ограниченные права пользователя Windows")
	}
	keep = true
	return linked, sid, nil
}

// All access to the user's portable directory, including replacement and
// rollback, occurs with the linked LIMITED token on this locked OS thread.
// No arbitrary user-controlled path is ever passed to an elevated process
// launcher, and no goroutine may perform path operations inside fn.
func appUpdateWithPortableToken(expectedSID string, fn func(string) error) error {
	token, sid, err := appUpdatePortableLinkedToken()
	if err != nil {
		return err
	}
	defer token.Close()
	if expectedSID != "" && sid != expectedSID {
		return errors.New("учётная запись обновления изменилась")
	}
	_, err = appUpdateRunWithPortableToken(token, sid, fn)
	return err
}

// entered marks callback execution, not filesystem success; it prevents
// switching tokens after a mutation may already have started.
func appUpdateRunWithPortableToken(token syscall.Token, sid string, fn func(string) error) (entered bool, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ok, _, e := appUpdateSecurity.NewProc("ImpersonateLoggedOnUser").Call(uintptr(token))
	if ok == 0 {
		return false, fmt.Errorf("не удалось ограничить права записи: %w", e)
	}
	defer func() {
		ok, _, _ := appUpdateSecurity.NewProc("RevertToSelf").Call()
		// Microsoft requires process termination if impersonation cannot be
		// reverted. Never proceed to launch or filesystem work on this thread.
		if ok == 0 {
			os.Exit(1)
		}
	}()
	return true, fn(sid)
}

// Pin every directory component against rename/delete until the handle-based
// replacement finishes. Directory write sharing is necessary for child
// renames on NTFS. The existing pinned descendants make every directory
// nonempty; final-name and reparse checks reject redirected paths, and an
// exclusively held original file prevents its parent becoming empty.
func appUpdatePortablePinParents(path string) ([]syscall.Handle, error) {
	if !appUpdatePortablePathSyntax(path) {
		return nil, errors.New("автоматическая замена недоступна для этого пути")
	}
	vol := filepath.VolumeName(path)
	kind, _, _ := kernel.NewProc("GetDriveTypeW").Call(uintptr(unsafe.Pointer(utf(vol + "\\"))))
	if kind != 3 {
		return nil, errors.New("требуется локальный фиксированный диск")
	}
	var paths []string
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		paths = append(paths, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	var handles []syscall.Handle
	closeAll := func() {
		for _, h := range handles {
			_ = syscall.CloseHandle(h)
		}
	}
	for i := len(paths) - 1; i >= 0; i-- {
		h, err := syscall.CreateFile(utf(paths[i]), appUpdateReadAttrs|1 /* FILE_LIST_DIRECTORY */, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING,
			syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			closeAll()
			return nil, err
		}
		handles = append(handles, h)
		var info syscall.ByHandleFileInformation
		if e := syscall.GetFileInformationByHandle(h, &info); e != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 || !appUpdatePortableCanonicalDOS(h, paths[i]) {
			closeAll()
			return nil, errors.New("путь содержит перенаправление или не является обычной папкой")
		}
	}
	return handles, nil
}

func appUpdatePortableFinalName(h syscall.Handle, flags uintptr) (string, error) {
	var b [32768]uint16
	n, _, e := kernel.NewProc("GetFinalPathNameByHandleW").Call(uintptr(h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), flags)
	if n == 0 || n >= uintptr(len(b)) {
		return "", fmt.Errorf("не удалось подтвердить физический путь: %w", e)
	}
	return syscall.UTF16ToString(b[:n]), nil
}

func appUpdatePortableCanonicalDOS(h syscall.Handle, path string) bool {
	p, e := appUpdatePortableFinalName(h, 0)
	return e == nil && strings.EqualFold(p, "\\\\?\\"+path)
}

func appUpdatePortablePhysicalParent(handles []syscall.Handle) (string, error) {
	if len(handles) == 0 {
		return "", errors.New("нет подтверждённой исходной папки")
	}
	p, e := appUpdatePortableFinalName(handles[len(handles)-1], 1 /* VOLUME_NAME_GUID */)
	if e != nil || !strings.HasPrefix(strings.ToLower(p), "\\\\?\\volume{") {
		return "", errors.New("не удалось закрепить исходный физический диск")
	}
	return strings.TrimSuffix(p, "\\"), nil
}

func appUpdatePortableParentsStillPlain(handles []syscall.Handle) bool {
	for _, h := range handles {
		var i syscall.ByHandleFileInformation
		if syscall.GetFileInformationByHandle(h, &i) != nil || i.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || i.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return false
		}
	}
	return true
}

func appUpdatePortableCloseParents(handles []syscall.Handle) {
	for i := len(handles) - 1; i >= 0; i-- {
		_ = syscall.CloseHandle(handles[i])
	}
}

func appUpdatePortableOpenOriginal(path string, forRename bool) (*os.File, error) {
	access := uint32(syscall.GENERIC_READ)
	if forRename {
		access |= appUpdateDelete
	}
	h, err := syscall.CreateFile(utf(path), access, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	var info syscall.ByHandleFileInformation
	if err = syscall.GetFileInformationByHandle(h, &info); err != nil || info.NumberOfLinks != 1 || info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT|0x40) != 0 {
		f.Close()
		return nil, errors.New("файл обновления не является обычным отдельным EXE")
	}
	return f, nil
}

func appUpdatePortableIdentity(f *os.File) (appUpdatePortableFileIdentity, error) {
	var out appUpdatePortableFileIdentity
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return out, err
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT|0x40) != 0 {
		return out, errors.New("файл был подменён")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return out, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, appUpdateMaxBinary+1))
	if err != nil || n <= 0 || n > appUpdateMaxBinary {
		return out, errors.New("не удалось подтвердить исходный EXE")
	}
	out.Volume, out.High, out.Low = info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow
	out.Size = n
	copy(out.SHA[:], h.Sum(nil))
	return out, nil
}

func appUpdatePortableReadCurrentProof(ctx context.Context, trust appUpdateTrust) (*appUpdatePortableProof, error) {
	// A protected stage created by the verified update transaction is an
	// offline receipt. Its parent/leaf ACLs, canonical paths and exact bytes
	// are independently checked before use.
	if m, e := appUpdateVerifyPortableStageExecutable(ownExe); e == nil && m.Version == appVersion {
		if appReleaseIsGitHubPortable(m.Version) {
			b, e := json.Marshal(m)
			if e != nil {
				return nil, e
			}
			return &appUpdatePortableProof{b, nil}, nil
		}
		dir := filepath.Dir(ownExe)
		b, e := appUpdateReadProtectedPortableFile(filepath.Join(dir, appUpdateManifestAsset), appUpdateMaxManifest)
		if e != nil {
			return nil, e
		}
		s, e := appUpdateReadProtectedPortableFile(filepath.Join(dir, appUpdateSignatureAsset), 256)
		if e != nil {
			return nil, e
		}
		return &appUpdatePortableProof{b, s}, nil
	}
	// The portable startup copy uses a protected receipt rather than an
	// arbitrary origin sidecar. A copied current GUI must still match it.
	if appReleaseIsGitHubPortable(appVersion) {
		if base, e := appUpdateBasePath(); e == nil && isStartupScheduledCopy(base, ownExe) {
			if sid, e := startupUser(); e == nil {
				r, m, _, _, e := startupPortableReceiptReadAt(base, ownExe, sid, appVersion, trust)
				if e == nil && startupPortableCopyMatches(ownExe, m) {
					return &appUpdatePortableProof{r.Manifest, r.Signature}, nil
				}
			}
		}
		// A manually downloaded file has no local receipt. Obtain its
		// exact version, size and digest from the official GitHub API.
		m, e := readAppGitHubRelease(ctx, appUpdateClient(), trust, appVersion)
		if e != nil {
			return nil, e
		}
		b, e := json.Marshal(m)
		if e != nil {
			return nil, e
		}
		return &appUpdatePortableProof{b, nil}, nil
	}
	// The historical signed channel is retained for existing receipts and
	// cleanup. New portable releases do not publish those two assets.
	if _, ok := parseAppReleaseVersion(appVersion); !ok {
		return nil, errors.New("неизвестная версия XProxy")
	}
	var b, sig bytes.Buffer
	c := appUpdateClient()
	tag := "v" + appVersion
	if e := appUpdateRequest(ctx, c, appDownloadURL(trust, tag, appUpdateManifestAsset), &b, appUpdateMaxManifest); e != nil {
		return nil, e
	}
	if e := appUpdateRequest(ctx, c, appDownloadURL(trust, tag, appUpdateSignatureAsset), &sig, 256); e != nil {
		return nil, e
	}
	m, e := verifyAppRelease(trust, b.Bytes(), sig.Bytes())
	if e != nil || m.Version != appVersion {
		return nil, errors.New("не подтверждена подпись текущей версии XProxy")
	}
	return &appUpdatePortableProof{b.Bytes(), sig.Bytes()}, nil
}

func appUpdatePortableVerifyProof(proof appUpdatePortableProof, version string, id appUpdatePortableFileIdentity) error {
	trust, e := configuredAppUpdate()
	if e != nil {
		return e
	}
	return verifyAppUpdatePortableProof(trust, proof, version, &appUpdatePortableProofIdentity{Size: id.Size, SHA: id.SHA})
}

// The user's own original path is never executed elevated by automatic
// update, and replacement uses only the same user's restricted token. New
// portable versions do not need a publicly retained previous release: launch
// identity, pinned path and the protected parent handoff bind that file.
// If a proof is available, it must nevertheless match exactly.
func appUpdateNeedsCurrentOriginProof(version string) bool {
	return !appReleaseIsGitHubPortable(version)
}

func appUpdatePortableVerifyOriginProof(plan appUpdatePortablePlan, version string) error {
	if !appUpdateNeedsCurrentOriginProof(version) && len(plan.Proof.Manifest) == 0 && len(plan.Proof.Signature) == 0 {
		return nil
	}
	return appUpdatePortableVerifyProof(plan.Proof, version, plan.Identity)
}

func initializeAppUpdatePortableLaunchIdentity() {
	appUpdatePortableLaunchIdentity = nil
	appUpdatePortableLaunchProblem = nil
	if appUpdatePortableOriginPath != "" {
		return
	}
	base, e := appUpdateBasePath()
	if e != nil {
		appUpdatePortableLaunchProblem = errAppPortableUpdateLaunchPath
		return
	}
	if appUpdateModeForExecutable(ownExe, base) != appUpdatePortableMode || isStartupScheduledCopy(base, ownExe) {
		return
	}
	problem := errAppPortableUpdateLaunchAccount
	e = appUpdateWithPortableUpdaterToken("", func(_ string) error {
		problem = errAppPortableUpdateLaunchPath
		pinned, e := appUpdatePortablePinParents(ownExe)
		if e != nil {
			return e
		}
		defer appUpdatePortableCloseParents(pinned)
		parent, e := appUpdatePortablePhysicalParent(pinned)
		if e != nil {
			return e
		}
		f, e := appUpdatePortableOpenOriginal(parent+"\\"+filepath.Base(ownExe), false)
		if e != nil {
			return e
		}
		defer f.Close()
		if !appUpdatePortableCanonicalDOS(syscall.Handle(f.Fd()), ownExe) {
			return errors.New("исходный путь не подтверждён")
		}
		problem = errAppPortableUpdateLaunched
		id, e := appUpdatePortableIdentity(f)
		if e == nil {
			appUpdatePortableLaunchIdentity = &id
		}
		return e
	})
	if e != nil {
		appUpdatePortableLaunchProblem = problem
	}
}

var errAppPortableManagedTarget = errors.New("Этот EXE находится в папке установленной версии XProxy или её адрес не удалось проверить. Запустите официальный переносной EXE из отдельной папки. Установленная версия не изменена.")

// An old registered installation can coexist with the user's portable file.
// Never adopt an installer-owned EXE as a portable update target. Query the
// native known folder / verified registry location only for an exact managed
// filename and layout, not for unrelated files or normal desktop launches.
func appUpdateIsManagedTarget(path string, native, registered func() (string, error)) bool {
	if !strings.EqualFold(filepath.Base(path), appUpdateInstalledName) {
		return false
	}
	dir := filepath.Dir(path)
	leaf := filepath.Base(dir)
	if !strings.EqualFold(leaf, appUpdatePortableAnchor) && !strings.EqualFold(leaf, appUpdateInstalledDir) {
		return false
	}
	pf, err := native()
	if err != nil {
		return true
	}
	if strings.EqualFold(dir, filepath.Join(pf, appUpdatePortableAnchor)) || strings.EqualFold(dir, filepath.Join(pf, "XProxy", appUpdateInstalledDir)) {
		return true
	}
	if !strings.EqualFold(leaf, appUpdateInstalledDir) {
		return false
	}
	known, err := registered()
	return err != nil || strings.EqualFold(dir, known)
}

func captureAppUpdatePortablePlan() (appUpdatePortablePlan, error) {
	out := appUpdatePortablePlan{Target: appUpdatePortableTarget(), Parent: ownExe}
	if appUpdateIsManagedTarget(out.Target, appUpdateNativeProgramFiles, appSetupInstalledBasePath) {
		return out, errAppPortableManagedTarget
	}
	if base, e := appUpdateBasePath(); e == nil && appUpdatePortableOriginPath == "" && isStartupScheduledCopy(base, ownExe) {
		return out, errAppPortableUpdateOrigin
	}
	if strings.EqualFold(out.Target, ownExe) && appUpdatePortableLaunchProblem != nil {
		return out, appUpdatePortableLaunchProblem
	}
	if appUpdatePortableCurrentProof == nil {
		if appUpdateNeedsCurrentOriginProof(appVersion) {
			return out, errAppPortableUpdateProof
		}
	} else {
		out.Proof = *appUpdatePortableCurrentProof
	}
	err := appUpdateWithPortableUpdaterToken("", func(sid string) error {
		out.SID = sid
		pinned, err := appUpdatePortablePinParents(out.Target)
		if err != nil {
			return fmt.Errorf("%w: %w", errAppPortableUpdatePath, err)
		}
		defer appUpdatePortableCloseParents(pinned)
		physical, e := appUpdatePortablePhysicalParent(pinned)
		if e != nil {
			return fmt.Errorf("%w: %w", errAppPortableUpdatePath, e)
		}
		target, err := appUpdatePortableOpenOriginal(physical+"\\"+filepath.Base(out.Target), true)
		if err != nil {
			return fmt.Errorf("%w: %w", errAppPortableUpdatePath, err)
		}
		defer target.Close()
		if !appUpdatePortableCanonicalDOS(syscall.Handle(target.Fd()), out.Target) {
			return errAppPortableUpdatePath
		}
		out.Identity, err = appUpdatePortableIdentity(target)
		if err != nil {
			return fmt.Errorf("%w: %w", errAppPortableUpdatePath, err)
		}
		if e := appUpdatePortableVerifyOriginProof(out, appVersion); e != nil {
			return e
		}
		if strings.EqualFold(out.Target, ownExe) {
			if appUpdatePortableLaunchIdentity == nil || *appUpdatePortableLaunchIdentity != out.Identity {
				return errAppPortableUpdateLaunched
			}
		}
		if !strings.EqualFold(out.Target, ownExe) {
			// A previous protected restart or startup receipt may refer to a
			// user-controlled path. It must still be byte-identical to this image.
			f, e := os.Open(ownExe)
			if e != nil {
				return fmt.Errorf("%w: %w", errAppPortableUpdateLaunched, e)
			}
			defer f.Close()
			h := sha256.New()
			n, e := io.Copy(h, io.LimitReader(f, appUpdateMaxBinary+1))
			if e != nil || n <= 0 || n > appUpdateMaxBinary || !bytes.Equal(h.Sum(nil), out.Identity.SHA[:]) {
				return errAppPortableUpdateLaunched
			}
		}
		return nil
	})
	if err != nil && out.SID == "" {
		err = fmt.Errorf("%w: %w", errAppPortableUpdateAccount, err)
	}
	return out, err
}

func appUpdatePortablePlanEqual(a, b appUpdatePortablePlan) bool {
	return strings.EqualFold(a.Target, b.Target) && strings.EqualFold(a.Parent, b.Parent) && a.SID == b.SID && a.Identity == b.Identity && bytes.Equal(a.Proof.Manifest, b.Proof.Manifest) && bytes.Equal(a.Proof.Signature, b.Proof.Signature)
}

func appUpdatePortableContextPipe(v appUpdatePortableContext) (syscall.Handle, error) {
	if v.Integrity == (appUpdateProfileIntegrity{}) || !appUpdatePortablePathSyntax(v.Plan.Target) || v.Plan.SID == "" {
		return 0, errors.New("неполный контекст переносного обновления")
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) > appUpdatePortablePipeMax {
		return 0, errors.New("контекст переносного обновления слишком велик")
	}
	var read, write syscall.Handle
	if err = syscall.CreatePipe(&read, &write, nil, appUpdatePortablePipeMax); err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(write)
	keep := false
	defer func() {
		if !keep {
			syscall.CloseHandle(read)
		}
	}()
	if err = syscall.SetHandleInformation(read, 1, 1); err != nil {
		return 0, err
	}
	var n uint32
	if err = syscall.WriteFile(write, b, &n, nil); err != nil || n != uint32(len(b)) {
		return 0, errors.New("контекст обновления не передан")
	}
	keep = true
	return read, nil
}

func consumeAppUpdatePortableContext(raw string, exclude syscall.Handle) (appUpdatePortableContext, error) {
	var v appUpdatePortableContext
	h, err := parseAppUpdateHandle(raw)
	if err != nil || h == exclude {
		return v, errors.New("неверный дескриптор переносного обновления")
	}
	kind, err := syscall.GetFileType(h)
	if err != nil || kind != 3 {
		return v, errors.New("контекст обновления не передан по каналу")
	}
	defer syscall.CloseHandle(h)
	if err = syscall.SetHandleInformation(h, 1, 0); err != nil {
		return v, err
	}
	var n uint32
	ok, _, _ := kernel.NewProc("PeekNamedPipe").Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if ok == 0 || n == 0 || n > appUpdatePortablePipeMax {
		return v, errors.New("неполный контекст переносного обновления")
	}
	b := make([]byte, n)
	if err = syscall.ReadFile(h, b, &n, nil); err != nil || n != uint32(len(b)) {
		return v, errors.New("неполный контекст переносного обновления")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&v); err != nil || d.Decode(new(any)) != io.EOF || v.Integrity == (appUpdateProfileIntegrity{}) ||
		!appUpdatePortablePathSyntax(v.Plan.Target) || !filepath.IsAbs(v.Plan.Parent) || v.Plan.SID == "" {
		return appUpdatePortableContext{}, errors.New("недопустимый контекст переносного обновления")
	}
	return v, nil
}

func appUpdateVerifyPortableStageExecutable(path string) (appReleaseManifest, error) {
	var zero appReleaseManifest
	base, err := appUpdateBasePath()
	if err != nil {
		return zero, err
	}
	stage := filepath.Dir(path)
	if !strings.EqualFold(filepath.Base(path), appUpdateInstalledName) {
		return zero, errors.New("файл находится вне защищённой папки обновления")
	}
	closeChain, err := profileOpenDirectoryChain(stage)
	if err != nil {
		return zero, err
	}
	defer closeChain()
	if !appUpdatePortableStageTrusted(appUpdatePortableBase(base), stage, appUpdateProtectedDir) {
		return zero, errors.New("файл находится вне защищённой папки обновления")
	}
	if err = appUpdateVerifyPortableFile(path); err != nil {
		return zero, err
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return zero, err
	}
	b, err := appUpdateReadProtectedPortableFile(filepath.Join(stage, appUpdateManifestAsset), appUpdateMaxManifest)
	if err != nil {
		return zero, err
	}
	// Parsing JSON does not authenticate a release. For the new channel,
	// only the exact protected cache and entire admin-owned parent chain
	// give the local receipt the authority of the process that fetched the
	// official GitHub metadata. No file in the user's desktop is trusted.
	m, err := parseAppReleaseManifestBytes(trust, b)
	if err != nil {
		return zero, err
	}
	if appReleaseIsGitHubPortable(m.Version) {
		releaseParents, e := holdProtectedStartupParents(base)
		if e != nil {
			return zero, errors.New("не подтверждён системный путь защищённого временного файла обновления")
		}
		defer releaseParents()
		// This is an unsigned receipt, not a bypass for a damaged legacy
		// envelope. Old versions must follow their original signed path.
		if _, e := os.Lstat(filepath.Join(stage, appUpdateSignatureAsset)); !os.IsNotExist(e) {
			return zero, errors.New("неверный формат защищённого описания обновления")
		}
	} else {
		sig, e := appUpdateReadProtectedPortableFile(filepath.Join(stage, appUpdateSignatureAsset), 256)
		if e != nil {
			return zero, e
		}
		m, err = verifyAppRelease(trust, b, sig)
		if err != nil {
			return zero, err
		}
	}
	f, err := appUpdatePortableOpenOriginal(path, false)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	if !appUpdatePortableCanonicalDOS(syscall.Handle(f.Fd()), path) {
		return zero, errors.New("защищённый путь изменился")
	}
	if err = validateAppUpdateFile(f, m); err != nil {
		return zero, err
	}
	return m, nil
}

func appUpdateGuardPortableStage(path string) (func(), appReleaseManifest, error) {
	var zero appReleaseManifest
	closeChain, e := profileOpenDirectoryChain(filepath.Dir(path))
	if e != nil {
		return nil, zero, e
	}
	f, e := appUpdatePortableOpenOriginal(path, false)
	if e != nil {
		closeChain()
		return nil, zero, e
	}
	closeAll := func() { f.Close(); closeChain() }
	if !appUpdatePortableCanonicalDOS(syscall.Handle(f.Fd()), path) {
		closeAll()
		return nil, zero, errors.New("защищённый путь изменился")
	}
	m, e := appUpdateVerifyPortableStageExecutable(path)
	if e != nil {
		closeAll()
		return nil, zero, e
	}
	if e = validateAppUpdateFile(f, m); e != nil {
		closeAll()
		return nil, zero, e
	}
	return closeAll, m, nil
}

// The current channel has no signature on a public manifest. Establish the
// *private handoff* authority with a protected digest of the complete
// context after the parent has fetched/proved the original file and pinned
// the source. Store only a hash (not a user's path, SID or profile) in the
// readable stage. The child never trusts an unsigned caller-supplied digest.
func appUpdatePortableContextDigest(v appUpdatePortableContext) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > appUpdatePortablePipeMax {
		return nil, errors.New("контекст переносного обновления слишком велик")
	}
	sum := sha256.Sum256(b)
	return []byte(hex.EncodeToString(sum[:])), nil
}

func appUpdateBindPortableContext(stage string, v appUpdatePortableContext) error {
	digest, err := appUpdatePortableContextDigest(v)
	if err != nil {
		return err
	}
	return appUpdateWriteProtectedPortableFile(appUpdateSecurePortableStorage, filepath.Join(stage, appUpdatePortableContextDigestLeaf),
		func(f *os.File) error {
			_, err := f.Write(digest)
			return err
		})
}

func appUpdateCheckPortableContextDigest(v appUpdatePortableContext, want []byte) error {
	got, err := appUpdatePortableContextDigest(v)
	if err != nil || !bytes.Equal(got, want) {
		return errors.New("контекст переносного обновления не совпадает с защищённой записью")
	}
	return nil
}

func appUpdateCheckBoundPortableContext(stage string, v appUpdatePortableContext) error {
	want, err := appUpdateReadProtectedPortableFile(filepath.Join(stage, appUpdatePortableContextDigestLeaf), 64)
	if err != nil {
		return errors.New("не подтверждена защищённая запись контекста переносного обновления")
	}
	return appUpdateCheckPortableContextDigest(v, want)
}

func startAppUpdatePortableInstaller(stage string, origin appUpdateOrigin, plan appUpdatePortablePlan) error {
	path := filepath.Join(stage, appUpdateInstalledName)
	releaseStage, m, err := appUpdateGuardPortableStage(path)
	if err != nil {
		return err
	}
	defer releaseStage()
	if !appIsNewer(m.Version, appVersion) {
		return errors.New("обновление не новее текущей версии")
	}
	current, err := captureAppUpdatePortablePlan()
	if err != nil || !appUpdatePortablePlanEqual(plan, current) {
		return errors.New("исходный файл перемещён или изменился")
	}
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	inherit, err := inheritedAppUpdateHandle(self, appUpdateSynchronize|0x1000)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(inherit)
	ctx := appUpdatePortableContext{Plan: plan, Integrity: origin.integrity, Resume: origin.resume}
	if appReleaseIsGitHubPortable(m.Version) {
		if err := appUpdateBindPortableContext(stage, ctx); err != nil {
			return err
		}
	}
	pipe, err := appUpdatePortableContextPipe(ctx)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(pipe)
	ready, _, re := kernel.NewProc("CreateEventW").Call(0, 1, 0, 0)
	if ready == 0 {
		return re
	}
	defer syscall.CloseHandle(syscall.Handle(ready))
	cancel, _, ce := kernel.NewProc("CreateEventW").Call(0, 1, 0, 0)
	if cancel == 0 {
		return ce
	}
	defer syscall.CloseHandle(syscall.Handle(cancel))
	rh, err := inheritedAppUpdateHandle(syscall.Handle(ready), 2)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(rh)
	ch, err := inheritedAppUpdateHandle(syscall.Handle(cancel), appUpdateSynchronize)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(ch)
	cmd := exec.Command(path, appUpdateMode, strconv.FormatUint(uint64(inherit), 10), appVersion, appUpdatePortableAutoMode, strconv.Itoa(os.Getpid()), strconv.FormatUint(uint64(pipe), 10), strconv.FormatUint(uint64(rh), 10), strconv.FormatUint(uint64(ch), 10))
	cmd.Dir = stage
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, AdditionalInheritedHandles: []syscall.Handle{inherit, pipe, rh, ch}}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Release()
	wait, e := syscall.WaitForSingleObject(syscall.Handle(ready), 15_000)
	if e != nil || wait != 0 {
		kernel.NewProc("SetEvent").Call(cancel)
		return errors.New("защищённый модуль обновления не подтвердил готовность")
	}
	return nil
}

func appUpdatePortableParentPath(h syscall.Handle) (string, error) {
	var buf [32768]uint16
	n := uint32(len(buf))
	ok, _, e := kernel.NewProc("QueryFullProcessImageNameW").Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 || n == 0 || n >= uint32(len(buf)) {
		return "", fmt.Errorf("не удалось подтвердить предыдущий процесс: %w", e)
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

// FileRenameInfo with ReplaceIfExists=FALSE renames the exact already-open
// file, not a filename an attacker could exchange. The parent handles keep
// the path pinned. x64 layout is explicitly checked by Windows build.
func appUpdatePortableRename(f *os.File, name string) error {
	units, err := syscall.UTF16FromString(name)
	if err != nil {
		return err
	}
	units = units[:len(units)-1]
	b := make([]byte, 20+2*len(units))
	binary.LittleEndian.PutUint32(b[16:20], uint32(2*len(units)))
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[20+2*i:], u)
	}
	ok, _, e := kernel.NewProc("SetFileInformationByHandle").Call(f.Fd(), 3, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if ok == 0 {
		return e
	}
	return nil
}

func appUpdatePortableDeleteFile(f *os.File) error {
	var yes byte = 1
	ok, _, e := kernel.NewProc("SetFileInformationByHandle").Call(f.Fd(), 4, uintptr(unsafe.Pointer(&yes)), 1)
	if ok == 0 {
		return e
	}
	return nil
}

type appUpdatePortableTxn struct {
	path, backup, backupPhysical string
	old, next                    *os.File
	pinned                       []syscall.Handle
	oldMoved, newMoved           bool
}

func (t *appUpdatePortableTxn) close() {
	if t.next != nil {
		_ = t.next.Close()
		t.next = nil
	}
	if t.old != nil {
		_ = t.old.Close()
		t.old = nil
	}
	appUpdatePortableCloseParents(t.pinned)
	t.pinned = nil
}
func (t *appUpdatePortableTxn) rollback() error {
	if t.next != nil {
		if err := appUpdatePortableDeleteFile(t.next); err != nil {
			if t.oldMoved {
				return fmt.Errorf("резервный исходный EXE: %s; не удалось удалить только подготовленный файл: %w", t.backup, err)
			}
			return err
		}
		_ = t.next.Close()
		t.next = nil
		t.newMoved = false
	}
	if t.oldMoved {
		if err := appUpdatePortableRename(t.old, t.path); err != nil {
			return fmt.Errorf("исходный EXE сохранён: %s; восстановление пути не удалось: %w", t.backup, err)
		}
		t.oldMoved = false
	}
	return nil
}
func (t *appUpdatePortableTxn) commit() error {
	if !t.oldMoved || !t.newMoved || t.old == nil {
		return errors.New("неполная замена переносного EXE")
	}
	if err := appUpdatePortableDeleteFile(t.old); err != nil {
		return fmt.Errorf("обновление установлено; прежний файл сохранён: %s: %w", t.backup, err)
	}
	return nil
}

func appUpdatePortablePrepareTransaction(plan appUpdatePortablePlan, source string, m appReleaseManifest) (*appUpdatePortableTxn, error) {
	// Must be called under the verified limited token. Recheck even if our
	// parent was a previously released app without the installed-path guard.
	if appUpdateIsManagedTarget(plan.Target, appUpdateNativeProgramFiles, appSetupInstalledBasePath) {
		return nil, errAppPortableManagedTarget
	}
	t := &appUpdatePortableTxn{}
	ok := false
	defer func() {
		if !ok {
			t.close()
		}
	}()
	pinned, err := appUpdatePortablePinParents(plan.Target)
	if err != nil {
		return nil, fmt.Errorf("закрепление родительской папки: %w", err)
	}
	t.pinned = pinned
	physical, e := appUpdatePortablePhysicalParent(pinned)
	if e != nil {
		return nil, e
	}
	t.path = physical + "\\" + filepath.Base(plan.Target)
	t.old, err = appUpdatePortableOpenOriginal(t.path, true)
	if err != nil {
		return nil, fmt.Errorf("открытие исходного EXE: %w", err)
	}
	if !appUpdatePortableCanonicalDOS(syscall.Handle(t.old.Fd()), plan.Target) || !appUpdatePortableParentsStillPlain(pinned) {
		return nil, errors.New("исходный путь EXE не подтверждён")
	}
	got, err := appUpdatePortableIdentity(t.old)
	if err != nil || got != plan.Identity {
		return nil, errors.New("исходный EXE изменился; обновление отменено")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	suffix := hex.EncodeToString(nonce[:])
	t.backup = filepath.Join(filepath.Dir(plan.Target), ".xproxy-previous-"+suffix+".exe")
	t.backupPhysical = physical + "\\.xproxy-previous-" + suffix + ".exe"
	tmp := physical + "\\.xproxy-next-" + suffix + ".tmp"
	h, err := syscall.CreateFile(utf(tmp), syscall.GENERIC_READ|syscall.GENERIC_WRITE|appUpdateDelete, 0, nil, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("создание временного EXE: %w", err)
	}
	t.next = os.NewFile(uintptr(h), tmp)
	abort := func(cause error) (*appUpdatePortableTxn, error) {
		if e := t.rollback(); e != nil {
			return nil, fmt.Errorf("%w; %v", cause, e)
		}
		return nil, cause
	}
	in, err := os.Open(source)
	if err != nil {
		return abort(err)
	}
	defer in.Close()
	if err = validateAppUpdateFile(in, m); err != nil {
		return abort(err)
	}
	if _, err = in.Seek(0, io.SeekStart); err != nil {
		return abort(err)
	}
	if _, err = io.Copy(t.next, io.LimitReader(in, m.Size+1)); err != nil {
		return abort(err)
	}
	if err = t.next.Sync(); err != nil {
		return abort(err)
	}
	if err = validateAppUpdateFile(t.next, m); err != nil {
		return abort(err)
	}
	var ni syscall.ByHandleFileInformation
	if err = syscall.GetFileInformationByHandle(h, &ni); err != nil || ni.NumberOfLinks != 1 || ni.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY|0x40) != 0 {
		return abort(errors.New("подготовленный EXE не является отдельным файлом"))
	}
	if err = appUpdatePortableRename(t.old, t.backupPhysical); err != nil {
		return abort(fmt.Errorf("переименование старого EXE: %w", err))
	}
	t.oldMoved = true
	if err = appUpdatePortableRename(t.next, t.path); err != nil {
		return abort(fmt.Errorf("переименование нового EXE: %w", err))
	}
	t.newMoved = true
	// Both names are recoverable even if power is lost; retain backup until
	// the new GUI has proved readiness and identical saved profile.
	ok = true
	return t, nil
}

func appUpdatePortableRestart(path string, v appUpdatePortableContext) (ready, exited bool, err error) {
	releaseStage, m, err := appUpdateGuardPortableStage(path)
	if err != nil {
		return false, true, err
	}
	defer releaseStage()
	if m.Version != appVersion {
		return false, true, errors.New("версия защищённого перезапуска не совпадает")
	}
	e, _, eerr := kernel.NewProc("CreateEventW").Call(0, 1, 0, 0)
	if e == 0 {
		return false, true, eerr
	}
	defer syscall.CloseHandle(syscall.Handle(e))
	h, err := inheritedAppUpdateHandle(syscall.Handle(e), 2)
	if err != nil {
		return false, true, err
	}
	defer syscall.CloseHandle(h)
	pipe, err := appUpdatePortableContextPipe(v)
	if err != nil {
		return false, true, err
	}
	defer syscall.CloseHandle(pipe)
	cmd := exec.Command(path, appUpdatePortableRestartMode, strconv.FormatUint(uint64(h), 10), strconv.FormatUint(uint64(pipe), 10))
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{h, pipe}}
	if err = cmd.Start(); err != nil {
		return false, true, err
	}
	return appUpdateWaitReady(cmd, syscall.Handle(e), 45*time.Second)
}

func runAppUpdatePortableInstaller(args []string) error {
	if !admin() || len(args) != 7 || args[2] != appUpdatePortableAutoMode {
		return errors.New("недопустимый режим переносного обновления")
	}
	releaseStage, m, err := appUpdateGuardPortableStage(ownExe)
	if err != nil {
		return err
	}
	defer releaseStage()
	if m.Version != appVersion || !appIsNewer(appVersion, args[1]) {
		return errors.New("версия защищённого обновления не совпадает")
	}
	h, err := parseAppUpdateHandle(args[0])
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	pid, piderr := strconv.ParseUint(args[3], 10, 32)
	parent, _, _ := kernel.NewProc("GetProcessId").Call(uintptr(h))
	if piderr != nil || parent == 0 || uint64(parent) != pid || parent == uintptr(os.Getpid()) {
		return errors.New("не удалось подтвердить родительский процесс")
	}
	rh, err := parseAppUpdateHandle(args[5])
	if err != nil || rh == h {
		return errors.New("неверный канал готовности обновления")
	}
	defer syscall.CloseHandle(rh)
	ch, err := parseAppUpdateHandle(args[6])
	if err != nil || ch == h || ch == rh {
		return errors.New("неверный канал отмены обновления")
	}
	defer syscall.CloseHandle(ch)
	ph, err := parseAppUpdateHandle(args[4])
	if err != nil || ph == rh || ph == ch {
		return errors.New("неверный контекст обновления")
	}
	v, err := consumeAppUpdatePortableContext(args[4], h)
	if err != nil {
		return err
	}
	if appReleaseIsGitHubPortable(m.Version) {
		if err = appUpdateCheckBoundPortableContext(filepath.Dir(ownExe), v); err != nil {
			return err
		}
	}
	if err = appUpdatePortableVerifyOriginProof(v.Plan, args[1]); err != nil {
		return err
	}
	parentPath, err := appUpdatePortableParentPath(h)
	if err != nil || !strings.EqualFold(parentPath, v.Plan.Parent) {
		return errors.New("родительский EXE не совпадает")
	}
	sid, err := startupUser()
	parentSID, parentErr := startupTokenSID(h)
	if err != nil || parentErr != nil || sid != v.Plan.SID || parentSID != sid {
		return errors.New("изменился пользователь Windows")
	}
	unlock, err := appSetupLock()
	if err != nil {
		return err
	}
	defer unlock()
	releaseIdentity, err := initializeProfileIdentity()
	if err != nil {
		return err
	}
	defer releaseIdentity()
	if err = validateAppUpdateProfileIntegrity(v.Integrity); err != nil {
		return err
	}
	// The old GUI exits only after validation confirms the child is ready.
	// A cancelled/timed-out launch never gets to mutate the portable file.
	if ok, _, e := kernel.NewProc("SetEvent").Call(uintptr(rh)); ok == 0 {
		return e
	}
	waitHandles := [2]syscall.Handle{ch, h}
	done, _, _ := kernel.NewProc("WaitForMultipleObjects").Call(2, uintptr(unsafe.Pointer(&waitHandles[0])), 0, 30_000)
	if done != 1 {
		return errors.New("предыдущий XProxy ещё работает; обновление отменено")
	}
	if err = validateAppUpdateProfileIntegrity(v.Integrity); err != nil {
		return err
	}
	if hasJournal() || anyFilterComponentUpdatePending() {
		return errors.New("не завершено восстановление прежнего соединения")
	}
	var txn *appUpdatePortableTxn
	err = appUpdateWithPortableUpdaterToken(v.Plan.SID, func(_ string) error {
		var e error
		txn, e = appUpdatePortablePrepareTransaction(v.Plan, ownExe, m)
		return e
	})
	if err != nil {
		return fmt.Errorf("переносное обновление не завершено: %w. Откройте прежний файл вручную", err)
	}
	defer txn.close()
	ready, exited, err := appUpdatePortableRestart(ownExe, v)
	if ready {
		return appUpdateWithPortableUpdaterToken(v.Plan.SID, func(_ string) error { return txn.commit() })
	}
	if !exited {
		return fmt.Errorf("новый XProxy ещё работает, готовность не подтверждена; резервная копия: %s: %w", txn.backup, err)
	}
	rb := appUpdateWithPortableUpdaterToken(v.Plan.SID, func(_ string) error { return txn.rollback() })
	if rb != nil {
		return fmt.Errorf("не удалось запустить новую версию; резервная копия: %s; %v", txn.backup, rb)
	}
	// Never automatically launch the old user-writable executable elevated.
	return fmt.Errorf("новая версия не подтвердила готовность; прежний EXE восстановлен. Откройте его вручную: %w", err)
}

func appUpdatePortableRestartHandle(args []string) (h syscall.Handle, resume appUpdateResume, intended bool) {
	fail := func(err error) (syscall.Handle, appUpdateResume, bool) {
		appUpdateRestartProtocolError = err
		return 0, appUpdateResume{}, false
	}
	if !admin() || len(args) != 3 || args[0] != appUpdatePortableRestartMode {
		return fail(errors.New("недопустимый запрос перезапуска"))
	}
	releaseStage, m, err := appUpdateGuardPortableStage(ownExe)
	if err == nil {
		defer releaseStage()
	}
	if err != nil || m.Version != appVersion {
		return fail(errors.New("не удалось подтвердить файл перезапуска"))
	}
	h, err = parseAppUpdateHandle(args[1])
	if err != nil {
		return fail(err)
	}
	v, err := consumeAppUpdatePortableContext(args[2], h)
	if err == nil && appReleaseIsGitHubPortable(m.Version) {
		err = appUpdateCheckBoundPortableContext(filepath.Dir(ownExe), v)
	}
	if err != nil {
		syscall.CloseHandle(h)
		return fail(err)
	}
	sid, err := startupUser()
	if err != nil || sid != v.Plan.SID {
		syscall.CloseHandle(h)
		return fail(errors.New("пользователь Windows при перезапуске изменился"))
	}
	appUpdatePortableOriginPath = v.Plan.Target
	appUpdateRestartIntegrity = v.Integrity
	return h, v.Resume, v.Resume != (appUpdateResume{})
}
