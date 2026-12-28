//go:build windows

package main

import (
	"bytes"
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
	checkedAbsent   bool
	limitedLegacy   bool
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
	{"0.7.14", 8069120, "f87125105b6305c5d3f0fcaab984dec42b9b3f76e52a961bb132da9619cc960e", "2323aadf10f61ee88216bcb284bb7e4c74fdc45b2db11c00cb5ebd95b748c7f54bdb849db0b94b8bfef105244f21adbcb94f5d1a8b8dc97eeed5b0859d15dc0a"},
	{"0.7.15", 9027072, "544b2e4bbadee5d575d60e6b4aa9934681b46cd8dc10e04368f949b93f65e99a", "edf686ce02980295ea062460c0b6b45ccb7a17c82e04aa9b82bf756b561ef3223fd04ee23a754ecbb42ed8a88c62aba88375360c9e22c01da0f99666baecb309"},
	{"0.7.16", 9046016, "41032e74f9954de06400cd955762aa7131117c4c9a871b0d4450c121ecb8711a", "1e1e1cc3cdfabee92310a0da417ba0ecfb13efce6dee875be7d3ea34f23460e28bc6c4cd2f670692c00b48e53485fcf026e231cf534fcc399fe78b010ee7a90b"},
	{"0.7.17", 9185792, "e2d5478e7e7b7fabb13d6e2fac3d677d1a2da53f8351f264f3def2467cdeba54", "4cd622d367b438625dd33e1de226e64e264f6d95735f4f178ed644fc6462f542b1f60e274013fd8dc1132b2c4b726d02acafbcee4613d5045e30dab672d38e0d"},
	{"0.7.18", 9173504, "ea66b0132d47465de8c599f777b1a84946c484ba730756eb5f1a856f27a63b86", "dbd0e53df3a59ee932980f4775dc6df2a89feb2cfa9fde87a184db71e910d9c0a6033936b26bbf3e6855c0602cde6a79b2a3cbf19a8e432283edb5c32a55f807"},
	{"0.7.19", 9296896, "dd721083edb4ad3c38fe97fa67b24a688b330a064af716cf34bdcb1ee275c15a", "04e08227f0c3f57941d45905ba1445d90d0c994f03d093cca690527504aa0548c938773da64abfae941dc902ff496d7982d31e780048adad250274e2e86dfc00"},
	{"0.7.20", 9355264, "6cd02a0e827c8f92f01b1071b3b939f6f2882d29a01edf4a4bfdd17a4ecd354f", "607f2a34a69945fbaa8e46426785f49cb4c417f10075a53750fd981b483d63730bd1de89576dc04605b2ee494d73d08fdc65b2b77e882091cb07130565e07a00"},
	{"0.7.21", 9523712, "c8654f9979d7997add3502dbae6d831ab06908f5b2222017fd47f223f708b32a", "a643c4f05f068d9387f79fcd336c4999ac349b21ed1628bf3c326fedcf0e463c0a07aaf0851676bd2e01e7e9dd05d495f7af5541bc489119101b56764d16400d"},
	{"0.7.22", 9688576, "c17ace868232db8fb6c55995abe4c0f655e51d922b68f9dde4fabbc2540516fd", "9ba2f415a1330dc9510b80eda7dd6ef1fff204f01fa953c5a19bb2d00194d872e23ed6b3c63e2ebef1cd0743e55c407c049893bb0e44964f2864b2015052580e"},
	{"0.7.23", 9744896, "b9ee0101d518778468f29374f4a95a1c7f8893bfdff7dae253991f9b9c80dd97", "08d99340a90b21e25d94723bdfe15a82d9e4f2bb3c4c2b1039c515a4d2e97627065b29111e67f3904fe3c9dfd8a84f185ba03844ad249e80ec1505a382131003"},
	{"0.7.24", 9981952, "ac50ec432cb0d09b0f4946b6c9091c1e102e67cedc08b135e5f05468c27bef4f", "0c56fd93beb87edf3d17403254777814fd9933642a6ee8f9b4ecbffaa6f32c1d5bd08f66ad5f8d2a23e2288ed41d22e46fd9b982c59c124ba498f82ffd719202"},
	{"0.7.25", 9998848, "37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1", "7e27ccbeb741611b60df9bd41b52a1f7f07edbea575497885120f28816278731c22696d1fb55238c750948763fa4be48010804f31af123110db9b4bd5a73f803"},
	{"0.7.26", 10045440, "eb7d610ad73f86bd5ab12442bf8363af7f4d4d6a0fdc8a6081f708878e78c052", "5c6308c183f40552832865987ce88b2ebc1728b9b48187b229b229e60570fce5ce6d8626606f2b9d4e66be86d8b714d8a1144a642693fa4ea45e72556487330e"},
	{"0.7.27", 10121728, "23e9d35986d5c173ca88a63d57ec78fd40f3defa2cbda20ab02a8813916fb63d", "17e14685c11b51e7743eedb8b75b6d049571b33eac0529ea0ae2170d8daca856c26385cc047d43679b5b629520bb4cd0a2fdd1adb72e5951fa9408ba1dff0d0f"},
	{"0.7.28", 10145280, "0186ad589027b9fe26eb2fbf6282704e0d251cb59d5db761571b4c5cb3e02482", "b8079c9a883ed19822326cafe3e8277218c0cb24bf795b72975b19c8b433b524f4cfbf044a13352d16bb4770b8a5e6313337804ce2567450b862f754f9e2030d"},
	{"0.7.29", 10376704, "ef995e7bb62c90dd9b0adfa21388f9bfb4ff5d7bff704a4ca53ae16e239b7a47", "c8a9f36675681d2c59a722e844ffed94f4d513471c74813c28c2512787db387867ebd554ac06e37e83286f5cfd5bf1cab492d60a163f3a3f2e6f76848bd3c905"},
	{"0.7.30", 10483200, "ca8ed6b00eb764ef6d35404ed47de8788ce187d5928c935421a74ca57ceefba7", "36b652c175044e6874d6f947848b91756ff2237156d2201c888b29d3357cf46f7737b0c16b913e4624123ba3215ba59f4e34691c3cb0e4e4b8d2ae651bba080e"},
	{"0.7.31", 9776640, "bbba9875d555d340832edcaf4b019892530baf2a38ffda874ea16a31ee0073b3", "18866e67bac68d20851a1a54e798be17d8640ae85042e4e24383b8fadb3efbc35207ccd219c5dc3d4415c141d8c6f49a094a2e2f1ce3b249d03d727b196ea302"},
	{"0.7.32", 9804288, "c9a58bb2236a9e0891666e1a8aee8f8c2ccc43457a30f229c195e3a9d41f3a51", "5dad25540ca43379987d7f01b4b46511401d5d05902c342aaca66d4340964834aea3845c88176c3abdc480568f56a28c93210129f34b9c0097a01391a924fd05"},
	{"0.7.33", 9805312, "b531ef8525d7f064ea09a3283150f105e0d336967a3c62aad711679b84272e14", "5d7ec0fa1b633d39a3b65dea3f8985a7e9ab3d0ee0fb8d89526a66d09968318c025fe21fcb3f442e6bba56a63003259b0913710126e57ea37ee1d2d717adf80f"},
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
	closeStage, err := appLegacyCleanupHoldStage(base, stage)
	if err != nil {
		return appSetupProof{}
	}
	defer closeStage()
	manifest, sig := filepath.Join(stage, appUpdateManifestAsset), filepath.Join(stage, appUpdateSignatureAsset)
	if appLegacyCleanupVerifyPrivateFile(manifest) != nil || appLegacyCleanupVerifyPrivateFile(sig) != nil {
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
	out, err := appFullUninstallCoreStartupPS(sid, appLegacyCleanupStartupProofPS+"\n$approved = '"+allowedOwnProof+"'\n"+appLegacyCleanupStartupCopyTaskCheckPS)
	return appLegacyCleanupStartupTaskResult(out, err, allowedOwnProof)
}

// A read-only native enumeration does not require exclusive write access to
// the whole Scheduler root. Default Windows installations can allow users
// to register unrelated tasks there. This exception is ONLY for positively
// observed absence: a present task still requires the existing protected
// fingerprint and may only be removed by the separately guarded DeleteTask.
const appLegacyCleanupStartupCopyTaskCheckPS = `
$stage = 'validate'
$seenOwn = $false
foreach ($candidate in $root.GetTasks(1)) {
    if ($candidate.Name -like 'XProxy Logon*') {
        if ($candidate.Name -ine $taskName) { 'retained'; exit 0 }
        $seenOwn = $true
    }
}
$fresh = ReadExactTask
if (!$fresh) {
    if ($seenOwn) { 'retained' } else { 'absent' }
    exit 0
}
if ($seenOwn -and $approved -and (LegacyStartupFingerprint $fresh) -ceq $approved) {
    'known-own'; exit 0
}
'retained'
`

var errLegacyStartupCopyACL = errors.New("Защита штатной копии XProxy для автозапуска не подтверждена")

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
		return 0, zero, nil, errLegacyStartupCopyACL
	}
	if !private(h) {
		return refuse()
	}
	for _, parent := range []string{dir, filepath.Dir(dir)} {
		d, _, closeParent, err := appFullUninstallCoreOpenAccess(parent, true, false, true, false)
		if err != nil {
			closeAll()
			return 0, zero, nil, err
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

type appLegacyCleanupStartupOpen func(string, bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error)
type appLegacyCleanupStartupTokenScope func(string, func(string) error) error

// Limit this fallback to the old stock EXE, never receipts or the new root.
// All native accesses to the potentially user-writable legacy objects happen
// inside the linked limited token. No ACL, service, directory or executable is
// changed or launched other than removing the proven old file by handle.
func appLegacyCleanupWithLimitedStartupCopy(base, path, sid string, run func(appLegacyCleanupStartupOpen) error) error {
	return appLegacyCleanupWithLimitedStartupCopyUsing(base, path, sid, appUpdateWithPortableToken,
		func(candidate string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
			return appLegacyCleanupOpenStartupCopyWith(candidate, deleting, func(h syscall.Handle) bool {
				return appLegacyCleanupProfileOwner(h, sid) == nil
			})
		}, run)
}

func appLegacyCleanupWithLimitedStartupCopyUsing(base, path, sid string, with appLegacyCleanupStartupTokenScope,
	open appLegacyCleanupStartupOpen, run func(appLegacyCleanupStartupOpen) error) error {
	if !strings.EqualFold(path, appUpdateScheduledCopy(base)) || len(sid) > 184 || !startupSIDPattern.MatchString(sid) {
		return errLegacyStartupCopyACL
	}
	return with(sid, func(actual string) error {
		if actual != sid {
			return errStartupIdentityMismatch
		}
		guarded := func(candidate string, deleting bool) (syscall.Handle, syscall.ByHandleFileInformation, func(), error) {
			if candidate != path {
				return 0, syscall.ByHandleFileInformation{}, nil, errLegacyStartupCopyACL
			}
			return open(candidate, deleting)
		}
		return run(guarded)
	})
}

func appLegacyCleanupIsHistoricalStartupProof(proof appSetupProof) bool {
	for _, historical := range appLegacyCleanupHistoricalStartupProofs() {
		if bytes.Equal(proof.manifest, historical.manifest) && bytes.Equal(proof.signature, historical.signature) {
			return true
		}
	}
	return false
}

func appLegacyCleanupFindStartupFileProof(h syscall.Handle, info syscall.ByHandleFileInformation, trust appUpdateTrust, proofs []appSetupProof) appSetupProof {
	for _, proof := range proofs {
		m, err := verifyAppRelease(trust, proof.manifest, proof.signature)
		if err == nil && appLegacyCleanupStartupFileMatches(h, info, m) {
			return proof
		}
	}
	return appSetupProof{}
}

func appLegacyCleanupPlanLimitedStartupCopy(p appLegacyCleanupStartupCopyPlan, receiptPath, ownTaskProof string, trust appUpdateTrust) appLegacyCleanupStartupCopyPlan {
	var matched appSetupProof
	var observed syscall.ByHandleFileInformation
	err := appLegacyCleanupWithLimitedStartupCopy(p.base, p.path, p.sid, func(open appLegacyCleanupStartupOpen) error {
		h, info, closeFile, err := open(p.path, false)
		if err != nil {
			return err
		}
		defer closeFile()
		if _, e := os.Lstat(receiptPath); !os.IsNotExist(e) {
			return errStartupPortableConflict
		}
		matched = appLegacyCleanupFindStartupFileProof(h, info, trust, appLegacyCleanupHistoricalStartupProofs())
		observed = info
		return nil
	})
	if err != nil || len(matched.manifest) == 0 {
		p.keptKnown = true
		p.Retain = []string{"Старая копия XProxy для автозапуска сохранена: не подтверждены официальный выпуск и права текущей учётной записи."}
		return p
	}
	actualSID, err := startupUser()
	if err != nil || actualSID != p.sid || !appLegacyCleanupStartupCopyTaskSafe(p.sid, ownTaskProof) {
		p.keptKnown = true
		p.Retain = []string{"Старая копия XProxy для автозапуска сохранена: Планировщик не подтвердил отсутствие чужой или неподтверждённой задачи."}
		return p
	}
	p.identity, p.proof, p.limitedLegacy = observed, matched, true
	p.Remove = []string{"Подписанная старая копия XProxy для автозапуска (в пределах прав текущей учётной записи, после удаления задачи)."}
	return p
}

func appLegacyCleanupPlanStartupCopyAt(base, target, stage, sid, ownTaskProof string, installedProof appSetupProof) appLegacyCleanupStartupCopyPlan {
	p := appLegacyCleanupStartupCopyPlan{base: base, path: target, sid: sid}
	if !isStartupScheduledCopy(base, target) {
		p.keptKnown = true
		p.Retain = []string{"Копия автозапуска XProxy сохранена: проверялись только два штатных расположения."}
		return p
	}
	trust, trustErr := configuredAppUpdate()
	receiptPath := filepath.Join(filepath.Dir(p.path), startupPortableReceiptLeaf)
	var receipt startupPortableReceiptRemoval
	var receiptProof appSetupProof
	if trustErr == nil {
		var err error
		receipt, receiptProof, err = startupPortableReceiptRemovalForAt(base, p.path, sid, trust)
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
		p.checkedAbsent = receipt.path == ""
		return p
	}
	if errors.Is(err, errLegacyStartupCopyACL) && trustErr == nil && receipt.path == "" &&
		strings.EqualFold(p.path, appUpdateScheduledCopy(base)) {
		return appLegacyCleanupPlanLimitedStartupCopy(p, receiptPath, ownTaskProof, trust)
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
		if proof := appLegacyCleanupFindStartupFileProof(h, info, trust, proofs); len(proof.manifest) != 0 {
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
	p.keptKnown = true
	if receipt.path != "" {
		p.Retain = []string{"Копия XProxy и квитанция переносного автозапуска сохранены: их связь не подтверждена."}
	} else {
		p.Retain = []string{"Копия XProxy для автозапуска сохранена: файл не совпал с подтверждённым официальным выпуском."}
	}
	return p
}

type appLegacyCleanupStartupCopyPlanner func(base, target, stage, sid, ownTaskProof string, installedProof appSetupProof) appLegacyCleanupStartupCopyPlan

func appLegacyCleanupPlanStartupCopies(base, stage, sid, ownTaskProof string, installedProof appSetupProof, plan appLegacyCleanupStartupCopyPlanner) (legacy, protected appLegacyCleanupStartupCopyPlan) {
	// These are two product-owned namespaces. Never follow the stored
	// portable origin, a registry/Task Scheduler path, or wildcard matches.
	legacy = plan(base, appUpdateScheduledCopy(base), stage, sid, ownTaskProof, installedProof)
	protected = plan(base, protectedStartupCopy(base), stage, sid, ownTaskProof, installedProof)
	label := func(items []string) []string {
		var out []string
		for _, x := range items {
			out = append(out, "Защищённая папка автозапуска: "+x)
		}
		return out
	}
	protected.Remove = label(protected.Remove)
	protected.Retain = label(protected.Retain)
	return
}

func appLegacyCleanupExecuteStartupCopies(run func(appLegacyCleanupStartupCopyPlan) error, copies ...appLegacyCleanupStartupCopyPlan) error {
	for _, p := range copies {
		if p.Ready() {
			if err := run(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func appLegacyCleanupExecuteStartupCopy(p appLegacyCleanupStartupCopyPlan) error {
	base, err := appSetupInstalledBasePath()
	if err != nil || !p.Ready() || !strings.EqualFold(base, p.base) ||
		!isStartupScheduledCopy(base, p.path) {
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
	if p.limitedLegacy {
		if p.receipt.path != "" || !appLegacyCleanupIsHistoricalStartupProof(p.proof) {
			return errLegacyStartupCopyACL
		}
		m, err := verifyAppRelease(trust, p.proof.manifest, p.proof.signature)
		if err != nil {
			return err
		}
		return appLegacyCleanupWithLimitedStartupCopy(base, p.path, p.sid, func(open appLegacyCleanupStartupOpen) error {
			return appLegacyCleanupDeleteStartupCopy(p.path, p.identity, m, open, func() bool {
				// Recheck with the executable and its directories still
				// held. Never remove a credential receipt in this mode.
				_, err := os.Lstat(receiptPath)
				return os.IsNotExist(err) && appLegacyCleanupStartupCopyTaskSafe(p.sid, "")
			})
		})
	}
	if p.receipt.path != "" {
		fresh, _, err := startupPortableReceiptRemovalForAt(base, p.path, p.sid, trust)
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
