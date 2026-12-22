//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type appLegacyCleanupStartupCopyPlan struct {
	Remove, Retain  []string
	base, path, sid string
	identity        syscall.ByHandleFileInformation
	proof           appSetupProof
	keptKnown       bool
	receipt         startupPortableReceiptRemoval
}

func (p appLegacyCleanupStartupCopyPlan) Ready() bool {
	return len(p.proof.manifest) != 0 || p.receipt.path != ""
}

// These are the detached, publicly released signatures of the exact official
// Windows x64 portable assets, not a local version-resource or name allowlist.
// The manifest is reconstructed byte for byte and verified with the configured
// release key at runtime. This lets a newer offline BAT recognize a .25 copy.
var appLegacyCleanupStartupReleasePins = [...]struct {
	version  string
	size     int64
	sha, sig string
}{
	{"0.7.21", 9523712, "c8654f9979d7997add3502dbae6d831ab06908f5b2222017fd47f223f708b32a", "a643c4f05f068d9387f79fcd336c4999ac349b21ed1628bf3c326fedcf0e463c0a07aaf0851676bd2e01e7e9dd05d495f7af5541bc489119101b56764d16400d"},
	{"0.7.22", 9688576, "c17ace868232db8fb6c55995abe4c0f655e51d922b68f9dde4fabbc2540516fd", "9ba2f415a1330dc9510b80eda7dd6ef1fff204f01fa953c5a19bb2d00194d872e23ed6b3c63e2ebef1cd0743e55c407c049893bb0e44964f2864b2015052580e"},
	{"0.7.23", 9744896, "b9ee0101d518778468f29374f4a95a1c7f8893bfdff7dae253991f9b9c80dd97", "08d99340a90b21e25d94723bdfe15a82d9e4f2bb3c4c2b1039c515a4d2e97627065b29111e67f3904fe3c9dfd8a84f185ba03844ad249e80ec1505a382131003"},
	{"0.7.24", 9981952, "ac50ec432cb0d09b0f4946b6c9091c1e102e67cedc08b135e5f05468c27bef4f", "0c56fd93beb87edf3d17403254777814fd9933642a6ee8f9b4ecbffaa6f32c1d5bd08f66ad5f8d2a23e2288ed41d22e46fd9b982c59c124ba498f82ffd719202"},
	{"0.7.25", 9998848, "37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1", "7e27ccbeb741611b60df9bd41b52a1f7f07edbea575497885120f28816278731c22696d1fb55238c750948763fa4be48010804f31af123110db9b4bd5a73f803"},
	{"0.7.26", 10045440, "eb7d610ad73f86bd5ab12442bf8363af7f4d4d6a0fdc8a6081f708878e78c052", "5c6308c183f40552832865987ce88b2ebc1728b9b48187b229b229e60570fce5ce6d8626606f2b9d4e66be86d8b714d8a1144a642693fa4ea45e72556487330e"},
	{"0.7.27", 10121728, "23e9d35986d5c173ca88a63d57ec78fd40f3defa2cbda20ab02a8813916fb63d", "17e14685c11b51e7743eedb8b75b6d049571b33eac0529ea0ae2170d8daca856c26385cc047d43679b5b629520bb4cd0a2fdd1adb72e5951fa9408ba1dff0d0f"},
	{"0.7.28", 10145280, "0186ad589027b9fe26eb2fbf6282704e0d251cb59d5db761571b4c5cb3e02482", "b8079c9a883ed19822326cafe3e8277218c0cb24bf795b72975b19c8b433b524f4cfbf044a13352d16bb4770b8a5e6313337804ce2567450b862f754f9e2030d"},
}

func appLegacyCleanupHistoricalStartupProofs() []appSetupProof {
	out := make([]appSetupProof, 0, len(appLegacyCleanupStartupReleasePins))
	for _, p := range appLegacyCleanupStartupReleasePins {
		m := appReleaseManifest{Repo: "dany132/XProxy", Version: p.version, OS: "windows", Arch: "amd64",
			Asset: appReleaseAssetName(p.version), SHA256: p.sha, Size: p.size}
		body, err := json.MarshalIndent(m, "", "  ")
		if err == nil {
			out = append(out, appSetupProof{append(body, '\n'), []byte(p.sig)})
		}
	}
	return out
}

func appLegacyCleanupCurrentStartupProof(base, stage string) appSetupProof {
	// appLegacyCleanupDispatch already authenticated both the binary and the
	// special role before supplying this stage. Recheck the receipt paths;
	// these are public signed metadata, not arbitrary binaries.
	root := filepath.Join(filepath.Dir(base), appLegacyCleanupRootName)
	if !strings.EqualFold(filepath.Dir(stage), root) || !appUpdateStagePattern.MatchString(filepath.Base(stage)) ||
		appUpdateProtectedDir(root, false) != nil || appUpdateProtectedDir(stage, false) != nil {
		return appSetupProof{}
	}
	manifest, sig := filepath.Join(stage, appUpdateManifestAsset), filepath.Join(stage, appUpdateSignatureAsset)
	if appUpdateVerifyPortableFile(manifest) != nil || appUpdateVerifyPortableFile(sig) != nil {
		return appSetupProof{}
	}
	raw, e1 := appUpdateReadLocal(manifest, appUpdateMaxManifest)
	signature, e2 := appUpdateReadLocal(sig, 256)
	if e1 != nil || e2 != nil {
		return appSetupProof{}
	}
	return appSetupProof{raw, signature}
}

func appLegacyCleanupStartupTaskResult(output []byte, err error, allowedOwnProof string) bool {
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(output)) {
	case "absent":
		return true
	case "known-own":
		return appUpdateDigestPattern.MatchString(allowedOwnProof)
	default:
		return false
	}
}

// With an empty proof this accepts only freshly verified absence of the stock
// tasks, never a merely disabled task. Foreign/unknown XProxy logon tasks
// block it; the code never stops, edits or opens another account's task XML.
func appLegacyCleanupStartupCopyTaskSafe(sid, allowedOwnProof string) bool {
	if allowedOwnProof != "" && !appUpdateDigestPattern.MatchString(allowedOwnProof) {
		return false
	}
	out, err := appFullUninstallCoreStartupPS(sid, appLegacyCleanupStartupProofPS+"\n$approved = '"+allowedOwnProof+"'\n"+`
$stage = 'validate'
if (!(ProtectedLegacyTaskObject $root)) { 'retained'; exit 0 }
foreach ($candidate in $root.GetTasks(1)) {
    if (($candidate.Name -like 'XProxy Logon*') -and ($candidate.Name -ine $taskName)) {
        'retained'; exit 0
    }
}
$fresh = ReadExactTask
if (!$fresh) { 'absent'; exit 0 }
if ($approved -and (LegacyStartupFingerprint $fresh) -ceq $approved) {
    'known-own'; exit 0
}
'retained'
`)
	return appLegacyCleanupStartupTaskResult(out, err, allowedOwnProof)
}

// Hold the two actual Program Files application directories and the exact
// leaf through verification and disposition. The leaf disallows writers and
// deleters. Both ancestors are held against rename by the native opener.
func appLegacyCleanupOpenStartupCopy(path string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	return appLegacyCleanupOpenStartupCopyWith(path, deleting, appFullUninstallCorePrivateHandle)
}

func appLegacyCleanupOpenStartupCopyWith(path string, deleting bool, private func(syscall.Handle) bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
	var zero syscall.ByHandleFileInformation
	h, info, leafClose, err := appFullUninstallCoreOpenAccess(path, false, deleting, true, true)
	if err != nil {
		return 0, zero, nil, err
	}
	dir := filepath.Dir(path)
	var more []func()
	closeAll := func() {
		leafClose()
		for i := len(more) - 1; i >= 0; i-- {
			more[i]()
		}
	}
	refuse := func() (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
		closeAll()
		return 0, zero, nil, errors.New("Защита штатной копии XProxy для автозапуска не подтверждена")
	}
	if !private(h) {
		return refuse()
	}
	for _, parent := range []string{dir, filepath.Dir(dir)} {
		d, _, closeParent, err := appFullUninstallCoreOpenAccess(parent, true, false, true, false)
		if err != nil {
			return refuse()
		}
		more = append(more, closeParent)
		if !private(d) {
			return refuse()
		}
	}
	return h, appFullUninstallCoreIdentity(info, false), closeAll, nil
}

func appLegacyCleanupStartupFileMatches(h syscall.Handle, info syscall.ByHandleFileInformation, m appReleaseManifest) bool {
	n := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if m.Size < 1024 || m.Size > appUpdateMaxBinary || uint64(m.Size) != n ||
		!appUpdateDigestPattern.MatchString(m.SHA256) {
		return false
	}
	if _, err := syscall.Seek(h, 0, 0); err != nil {
		return false
	}
	return appFullUninstallCoreMatchBytes(h, appFullUninstallCorePin{size: n, sha: m.SHA256})
}

func appLegacyCleanupPlanStartupCopy(base, stage, sid, ownTaskProof string, installedProof appSetupProof) appLegacyCleanupStartupCopyPlan {
	p := appLegacyCleanupStartupCopyPlan{base: base, path: appUpdateScheduledCopy(base), sid: sid}
	trust, trustErr := configuredAppUpdate()
	receiptPath := filepath.Join(filepath.Dir(p.path), startupPortableReceiptLeaf)
	var receipt startupPortableReceiptRemoval
	var receiptProof appSetupProof
	if trustErr == nil {
		var err error
		receipt, receiptProof, err = startupPortableReceiptRemovalFor(base, sid, trust)
		if err != nil && !os.IsNotExist(err) {
			p.keptKnown = true
			p.Retain = []string{"Копия XProxy и квитанция переносного автозапуска сохранены: принадлежность квитанции текущей учётной записи не подтверждена."}
			return p
		}
	} else if _, err := os.Lstat(receiptPath); !os.IsNotExist(err) {
		p.keptKnown = true
		p.Retain = []string{"Квитанция переносного автозапуска XProxy не проверена."}
		return p
	}
	h, info, closeAll, err := appLegacyCleanupOpenStartupCopy(p.path, false)
	if os.IsNotExist(err) {
		if receipt.path != "" {
			if actualSID, sidErr := startupUser(); sidErr != nil || actualSID != sid ||
				!appLegacyCleanupStartupCopyTaskSafe(sid, ownTaskProof) {
				p.keptKnown = true
				p.Retain = []string{"Квитанция переносного автозапуска XProxy сохранена: отсутствие чужих или неподтверждённых задач не доказано."}
				return p
			}
			p.receipt = receipt
			p.Remove = []string{"Квитанция переносного автозапуска XProxy (после подтверждения отсутствия задач запуска)."}
		}
		return p
	}
	if err != nil {
		p.keptKnown = true // An expected canonical location could not be checked.
		p.Retain = []string{"Копия XProxy для автозапуска сохранена: её точный путь или права не подтверждены."}
		return p
	}
	defer closeAll()
	if trustErr == nil {
		current := appLegacyCleanupCurrentStartupProof(base, stage)
		proofs := append([]appSetupProof{installedProof, current}, appLegacyCleanupHistoricalStartupProofs()...)
		if receipt.path != "" {
			// A receipt is bound to the exact startup copy. A mismatch may be
			// an interrupted replacement; preserve this ambiguous pair.
			proofs = []appSetupProof{receiptProof}
		}
		for _, proof := range proofs {
			m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
			if err == nil && appLegacyCleanupStartupFileMatches(h, info, m) {
				actualSID, err := startupUser()
				if err != nil || actualSID != sid || !appLegacyCleanupStartupCopyTaskSafe(sid, ownTaskProof) {
					p.keptKnown = true // The protected file matched a signed XProxy release.
					p.Retain = []string{"Копия XProxy для автозапуска сохранена: отсутствие чужих или неподтверждённых задач не доказано."}
					return p
				}
				p.identity, p.proof, p.receipt = info, proof, receipt
				p.Remove = []string{"Подписанная копия XProxy для автозапуска (после подтверждения отсутствия задач запуска)."}
				if receipt.path != "" {
					p.Remove = append(p.Remove, "Квитанция переносного автозапуска XProxy.")
				}
				return p
			}
		}
	}
	if receipt.path != "" {
		p.keptKnown = true
		p.Retain = []string{"Копия XProxy и квитанция переносного автозапуска сохранены: их связь не подтверждена."}
	} else {
		p.Retain = []string{"Копия XProxy для автозапуска сохранена: файл не совпал с подтверждённым официальным выпуском."}
	}
	return p
}

func appLegacyCleanupExecuteStartupCopy(p appLegacyCleanupStartupCopyPlan) error {
	base, err := appUpdateBasePath()
	if err != nil || !p.Ready() || !strings.EqualFold(base, p.base) ||
		!strings.EqualFold(p.path, appUpdateScheduledCopy(base)) {
		return errors.New("Не подтверждён путь для копии автозапуска XProxy")
	}
	actualSID, err := startupUser()
	if err != nil || actualSID != p.sid {
		return errStartupIdentityMismatch
	}
	trust, err := configuredAppUpdate()
	if err != nil {
		return err
	}
	receiptPath := filepath.Join(filepath.Dir(p.path), startupPortableReceiptLeaf)
	if p.receipt.path != "" {
		fresh, _, err := startupPortableReceiptRemovalFor(base, p.sid, trust)
		if err != nil || fresh != p.receipt {
			return errStartupPortableConflict
		}
	} else if _, err := os.Lstat(receiptPath); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	taskAbsent := func() bool {
		// Held by the outer BAT: both the XProxy idle mutex and Setup lock.
		// Separate fresh scheduler checks occur after final file validation.
		return appLegacyCleanupStartupCopyTaskSafe(p.sid, "")
	}
	if len(p.proof.manifest) != 0 {
		m, err := verifyAppRelease(trust, p.proof.manifest, p.proof.signature)
		if err != nil {
			return err
		}
		if err := appLegacyCleanupDeleteStartupCopy(p.path, p.identity, m, appLegacyCleanupOpenStartupCopy, taskAbsent); err != nil {
			return err
		}
	} else if _, err := os.Lstat(p.path); !os.IsNotExist(err) {
		return errStartupPortableConflict
	}
	if p.receipt.path != "" {
		return startupPortableReceiptDeleteWith(p.receipt, base, p.sid, trust, appLegacyCleanupOpenStartupCopy, taskAbsent)
	}
	return nil
}

func appLegacyCleanupDeleteStartupCopy(path string, want syscall.ByHandleFileInformation, m appReleaseManifest,
	open func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error), taskAbsent func() bool) error {
	h, info, closeAll, err := open(path, true)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if closeAll != nil {
			closeAll()
		}
	}()
	if info != want || !appLegacyCleanupStartupFileMatches(h, info, m) {
		return errors.New("Подписанная копия XProxy для автозапуска изменилась и оставлена")
	}
	if !taskAbsent() {
		return errors.New("Состояние задач автозапуска изменилось; копия XProxy сохранена")
	}
	yes := byte(1) // FILE_DISPOSITION_INFO.DeleteFile, Win32 BOOLEAN.
	ok, _, winErr := kernel.NewProc("SetFileInformationByHandle").Call(uintptr(h), 4, uintptr(unsafe.Pointer(&yes)), 1)
	if ok == 0 {
		return winErr
	}
	closeAll()
	closeAll = nil
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("Windows ещё не подтвердила удаление копии автозапуска XProxy")
	}
	return nil
}
