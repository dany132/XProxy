//go:build windows && amd64

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"xproxy/internal/setupbundle"
)

// No shell execution, UAC, HKLM/HKCU writes, services, profiles or known
// folders: these tests touch only their private TempDir and process globals.
func appSetupFixturePE(t *testing.T, machine uint16, marker byte) []byte {
	t.Helper()
	data := make([]byte, 2048)
	copy(data[0:], []byte{'M', 'Z'})
	binary.LittleEndian.PutUint32(data[0x3c:], 0x80)
	copy(data[0x80:], []byte{'P', 'E', 0, 0})
	h := pe.OptionalHeader64{Magic: 0x20b, SizeOfImage: 4096, SizeOfHeaders: 512, FileAlignment: 512,
		SectionAlignment: 4096, Subsystem: 2, NumberOfRvaAndSizes: 16}
	w := new(bytes.Buffer)
	if err := binary.Write(w, binary.LittleEndian, pe.FileHeader{
		Machine: machine, SizeOfOptionalHeader: uint16(binary.Size(h)), Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE,
	}); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(w, binary.LittleEndian, h); err != nil {
		t.Fatal(err)
	}
	copy(data[0x84:], w.Bytes())
	data[len(data)-1] = marker
	return data
}

func appSetupFixtureTrust(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldRepo, oldKey := appUpdateRepo, appUpdatePublicKey
	appUpdateRepo, appUpdatePublicKey = "fixture/XProxy", hex.EncodeToString(pub)
	t.Cleanup(func() { appUpdateRepo, appUpdatePublicKey = oldRepo, oldKey })
	return priv
}

func appSetupFixtureManifest(exe []byte) appReleaseManifest {
	digest := sha256.Sum256(exe)
	return appReleaseManifest{Repo: appUpdateRepo, Version: appVersion, OS: "windows", Arch: "amd64",
		Asset: appReleaseAssetName(appVersion), SHA256: hex.EncodeToString(digest[:]), Size: int64(len(exe))}
}

func appSetupFixtureBundle(t *testing.T, stub, exe, manifest, proof []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := setupbundle.Write(&b, bytes.NewReader(stub), bytes.NewReader(exe), int64(len(stub)), int64(len(exe)), manifest, proof); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func appSetupFixtureProof(t *testing.T, priv ed25519.PrivateKey, m appReleaseManifest) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, []byte(hex.EncodeToString(ed25519.Sign(priv, raw)) + "\n")
}

func TestAppSetupFixtureProductionPayload(t *testing.T) {
	priv := appSetupFixtureTrust(t)
	stub := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 0x1)
	exe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 0x2)
	m := appSetupFixtureManifest(exe)
	raw, sig := appSetupFixtureProof(t, priv, m)
	genuine := appSetupFixtureBundle(t, stub, exe, raw, sig)

	dir := finalBootstrapFixturePath(t, t.TempDir())
	path := filepath.Join(dir, "Установка XProxy – fixture.exe")
	write := func(t *testing.T, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, genuine)
	f, c, got, err := appSetupReadPayload(path)
	if err != nil || f == nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if got != m {
		t.Fatalf("wrong manifest: %+v", got)
	}
	first, err := io.ReadAll(c.EXE)
	if err != nil || !bytes.Equal(first, exe) {
		t.Fatalf("validated payload was not rewound intact: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, genuine) {
		t.Fatalf("read-only verifier changed bundle: %v", err)
	}

	signedAlteration := func(mutation func(*appReleaseManifest)) []byte {
		copy := m
		mutation(&copy)
		data, sign := appSetupFixtureProof(t, priv, copy)
		return appSetupFixtureBundle(t, stub, exe, data, sign)
	}
	badPayload := bytes.Clone(exe)
	badPayload[len(badPayload)-1] ^= 0x80
	badText := bytes.Clone(raw)
	badText[len(badText)-1] = ' '
	badProof := bytes.Clone(sig)
	if badProof[0] == '0' {
		badProof[0] = '1'
	} else {
		badProof[0] = '0'
	}
	old := "0.0.1"
	if old == appVersion {
		old = "0.0.2"
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"wrong_payload_same_size", appSetupFixtureBundle(t, stub, badPayload, raw, sig)},
		{"wrong_manifest_bytes", appSetupFixtureBundle(t, stub, exe, badText, sig)},
		{"wrong_signature", appSetupFixtureBundle(t, stub, exe, raw, badProof)},
		{"other_repo_correctly_signed", signedAlteration(func(m *appReleaseManifest) { m.Repo = "fixture/Other" })},
		{"other_platform_correctly_signed", signedAlteration(func(m *appReleaseManifest) { m.Arch = "arm64" })},
		{"other_version_correctly_signed", signedAlteration(func(m *appReleaseManifest) { m.Version = old; m.Asset = appReleaseAssetName(old) })},
		{"other_asset_correctly_signed", signedAlteration(func(m *appReleaseManifest) { m.Asset = "XProxy-Setup-" + appVersion + "-x64.exe" })},
		{"other_size_correctly_signed", signedAlteration(func(m *appReleaseManifest) { m.Size++ })},
		{"truncated_footer", genuine[:len(genuine)-1]},
		{"extra_bytes_after_footer", append(bytes.Clone(genuine), []byte("certificate-overlay-fixture")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, tc.data)
			if f, _, _, err := appSetupReadPayload(path); err == nil || f != nil {
				if f != nil {
					_ = f.Close()
				}
				t.Fatalf("malformed fixture was accepted: %v", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
				t.Fatalf("read-only verifier created a side effect: %v", err)
			}
		})
	}
	t.Run("distribution_trust_not_configured", func(t *testing.T) {
		write(t, genuine)
		saved := appUpdatePublicKey
		appUpdatePublicKey = ""
		defer func() { appUpdatePublicKey = saved }()
		if f, _, _, err := appSetupReadPayload(path); !errors.Is(err, errAppUpdateUnconfigured) || f != nil {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("no configured signing key: %v", err)
		}
	})
}

func appSetupFixtureSetLinkArgs(t *testing.T, path, args string) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	status, _, _ := appUpdateOle.NewProc("CoInitializeEx").Call(0, 2)
	if int32(status) < 0 {
		t.Fatalf("initialize COM: 0x%08x", uint32(status))
	}
	defer appUpdateOle.NewProc("CoUninitialize").Call()
	var link, persist uintptr
	status, _, _ = appUpdateOle.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&appSetupCLSIDLink)), 0, 1,
		uintptr(unsafe.Pointer(&appSetupIIDLinkW)), uintptr(unsafe.Pointer(&link)))
	if int32(status) < 0 || link == 0 {
		t.Fatalf("native fixture link: 0x%08x", uint32(status))
	}
	defer appSetupCOM(link, 2)
	status = appSetupCOM(link, 0, uintptr(unsafe.Pointer(&appSetupIIDPersistFile)), uintptr(unsafe.Pointer(&persist)))
	if int32(status) < 0 || persist == 0 {
		t.Fatalf("native fixture persist: 0x%08x", uint32(status))
	}
	defer appSetupCOM(persist, 2)
	if status = appSetupCOM(persist, 5, uintptr(unsafe.Pointer(utf(path))), 2); int32(status) < 0 {
		t.Fatalf("native fixture link Load: 0x%08x", uint32(status))
	}
	if status = appSetupCOM(link, 11, uintptr(unsafe.Pointer(utf(args)))); int32(status) < 0 {
		t.Fatalf("native fixture link SetArguments: 0x%08x", uint32(status))
	}
	if status = appSetupCOM(persist, 6, uintptr(unsafe.Pointer(utf(path))), 1); int32(status) < 0 {
		t.Fatalf("native fixture link Save: 0x%08x", uint32(status))
	}
}

func TestAppSetupFixtureNativeShortcutOwnership(t *testing.T) {
	dir := filepath.Join(finalBootstrapFixturePath(t, t.TempDir()), "Папка XProxy 'fixture'")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe = finalBootstrapFixturePath(t, exe)
	link := filepath.Join(dir, "XProxy.lnk")
	if ok, err := appSetupShellLink(link, exe, true); !ok || err != nil {
		t.Fatalf("create fixture link: %t %v", ok, err)
	}
	orig, err := appSetupLinkProof(link)
	if err != nil || orig == "" {
		t.Fatalf("original proof: %q, %v", orig, err)
	}
	t.Run("native_hardlink_rejected", func(t *testing.T) {
		alias := filepath.Join(dir, "shared-hardlink.lnk")
		if err := os.Link(link, alias); err != nil {
			t.Skipf("TempDir volume does not support hard links: %v", err)
		}
		defer os.Remove(alias)
		for _, path := range []string{link, alias} {
			if proof, err := appSetupLinkProof(path); err == nil || proof != "" {
				t.Fatalf("shared file proved owned: %q %v", proof, err)
			}
		}
	})
	t.Run("native_reparse_rejected", func(t *testing.T) {
		p := filepath.Join(dir, "reparse-link.lnk")
		if err := os.Symlink(link, p); err != nil {
			t.Skipf("symlink permission unavailable in fixture: %v", err)
		}
		if proof, err := appSetupLinkProof(p); err == nil || proof != "" {
			t.Fatalf("reparse file proved owned: %q %v", proof, err)
		}
	})
	t.Run("same_target_but_arguments", func(t *testing.T) {
		appSetupFixtureSetLinkArgs(t, link, `--test-only "аргумент с пробелами"`)
		if ok, _ := appSetupShellLink(link, exe, false); ok {
			t.Fatal("matching target with changed arguments was accepted")
		}
		if proof, err := appSetupLinkProof(link); err != nil || proof == orig {
			t.Fatalf("changed link reused proof: %q %v", proof, err)
		}
	})
}

// In-memory substitute for the product's single ARP key. Native Windows
// file moves, temporary executable verification and COM links are real;
// no registration wrapper or SCM function is called by any fixture.
type appSetupFixtureStore struct {
	root, base, link, stage               string
	version, proof                        string
	createErr, removeErr, commitErr       error
	binary                                appSetupProof
	foreign, partial, missingLateMetadata bool
	repairCalls                           int
	writes                                int
}

func appSetupFixtureStoreNew(t *testing.T) *appSetupFixtureStore {
	t.Helper()
	root := finalBootstrapFixturePath(t, t.TempDir())
	x := &appSetupFixtureStore{
		root:  root,
		base:  filepath.Join(root, "Program Files 'Прокси'", "XProxyApp"),
		link:  filepath.Join(root, "Пуск – Programs", "XProxy.lnk"),
		stage: filepath.Join(root, "Стадия удаления"),
	}
	for _, dir := range []string{filepath.Dir(x.base), filepath.Dir(x.link), x.stage} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return x
}

func (x *appSetupFixtureStore) ops() appSetupStore {
	return appSetupStore{
		protectedDir: func(base string, create bool) error {
			if base != x.base {
				return errors.New("fixture attempted to leave TempDir")
			}
			if create {
				err := os.Mkdir(base, 0700)
				if err != nil && !os.IsExist(err) {
					return err
				}
			}
			return appUpdatePathCheck(base, true)
		},
		startLink: func() (string, error) { return x.link, nil },
		ownership: func(base string) (string, error) {
			if base != x.base || x.foreign || x.partial {
				return "", errors.New("foreign fake ARP")
			}
			return x.version, nil
		},
		createRegistration: func(base, proof string) error {
			if base != x.base || x.version != "" {
				return errors.New("invalid in-memory ARP state")
			}
			if x.createErr != nil {
				return x.createErr
			}
			x.version, x.proof = appVersion, proof
			x.writes++
			return nil
		},
		readBinaryProof: func() (appSetupProof, error) {
			return x.binary, nil
		},
		commitBinaryProof: func(base string, p appSetupProof) error {
			if base != x.base || x.version == "" {
				return errors.New("missing in-memory ARP")
			}
			if x.commitErr != nil {
				return x.commitErr
			}
			t, err := configuredAppUpdate()
			if err != nil {
				return err
			}
			m, err := verifyAppRelease(t, p.manifest, p.signature)
			if err != nil {
				return err
			}
			if x.version != m.Version || !bytes.Equal(x.binary.manifest, p.manifest) || !bytes.Equal(x.binary.signature, p.signature) {
				x.version = m.Version
				x.binary = appSetupProof{bytes.Clone(p.manifest), bytes.Clone(p.signature)}
				x.writes++
			}
			return nil
		},
		readLinkProof: func() (string, error) { return x.proof, nil },
		recordLinkProof: func(proof string) error {
			if x.version == "" {
				return errors.New("missing in-memory ARP or proof")
			}
			x.proof = proof
			x.writes++
			return nil
		},
		repairInitialRegistration: func(base, proof string) error {
			x.repairCalls++
			if base != x.base || x.foreign || proof == "" {
				return errors.New("unconfirmed fake partial registration")
			}
			if x.missingLateMetadata && x.version == appVersion && x.proof == "" {
				x.version, x.missingLateMetadata = "", false
				return nil
			}
			if x.proof != proof {
				return errors.New("unconfirmed fake partial registration")
			}
			if x.partial {
				x.partial, x.proof = false, ""
				return nil
			}
			if x.version == appVersion {
				return nil
			}
			return errors.New("unexpected fake registration state")
		},
		removeRegistration: func() error {
			if x.removeErr != nil {
				return x.removeErr
			}
			if x.version == "" {
				return errors.New("nothing registered")
			}
			x.version, x.proof = "", ""
			x.binary = appSetupProof{}
			x.writes++
			return nil
		},
	}
}

func TestAppSetupFixtureNativeFilesystemAndMemoryRegistration(t *testing.T) {
	priv := appSetupFixtureTrust(t)
	stub := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 1)
	exe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 2)
	m := appSetupFixtureManifest(exe)
	raw, proof := appSetupFixtureProof(t, priv, m)
	bundle := appSetupFixtureBundle(t, stub, exe, raw, proof)
	install := func(t *testing.T, x *appSetupFixtureStore, data []byte) error {
		t.Helper()
		p := filepath.Join(x.root, "Доставка – Setup.exe")
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		f, c, m, err := appSetupReadPayload(p)
		if err != nil {
			return err
		}
		defer f.Close()
		return appSetupInstall(x.base, c, m, x.ops())
	}
	dest := func(x *appSetupFixtureStore) string { return filepath.Join(x.base, appUpdateInstalledName) }
	file := func(t *testing.T, p string, expected []byte) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(b, expected) {
			t.Fatalf("fixture file changed or missing: %s (%v)", filepath.Base(p), err)
		}
	}
	notPresent := func(t *testing.T, p string) {
		t.Helper()
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected no fixture file: %s (%v)", filepath.Base(p), err)
		}
	}
	checkInstall := func(t *testing.T, x *appSetupFixtureStore) {
		t.Helper()
		file(t, dest(x), exe)
		b, err := appSetupLinkProof(x.link)
		if err != nil || b == "" || x.version != appVersion || x.proof != b {
			t.Fatalf("registration/link proof mismatch: %v", err)
		}
		if ok, err := appSetupShellLink(x.link, dest(x), false); !ok || err != nil {
			t.Fatalf("native shortcut does not point to installed fixture: %t %v", ok, err)
		}
	}
	t.Run("unsafe_start_menu_does_not_block_install_or_uninstall", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		ops := x.ops()
		ops.skipUnsafeShortcut = true
		ops.startLink = func() (string, error) { return "", os.ErrPermission }
		p := filepath.Join(x.root, "setup-fixture.exe")
		if e := os.WriteFile(p, bundle, 0600); e != nil {
			t.Fatal(e)
		}
		f, c, m, e := appSetupReadPayload(p)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e := appSetupInstall(x.base, c, m, ops); e != nil {
			t.Fatal(e)
		}
		file(t, dest(x), exe)
		notPresent(t, x.link)
		if x.version != appVersion || x.proof != "" {
			t.Fatal("registration did not reflect the absent shortcut")
		}
		if ok, e := appSetupRemoveOwned(x.base, x.stage, ops); e != nil || !ok {
			t.Fatalf("uninstall without shortcut: %t / %v", ok, e)
		}
		notPresent(t, dest(x))
	})
	t.Run("clean_install_idempotency_repair_uninstall", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		collateral := []string{
			filepath.Join(x.root, "Профили XProxy.dpapi"), filepath.Join(x.root, "внешний ProxiFyre.fixture"),
			filepath.Join(x.root, "Desktop XProxy.lnk"), filepath.Join(x.root, "Public Desktop ProxiFyre.lnk"),
			filepath.Join(x.root, "NDISRD.fixture"),
		}
		sentinel := []byte("Untouched synthetic state only")
		for _, p := range collateral {
			if err := os.WriteFile(p, sentinel, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		checkInstall(t, x)
		firstProof, firstWrites := x.proof, x.writes
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		if x.proof != firstProof || x.writes != firstWrites {
			t.Fatal("rerun rewrote intact registration or shortcut")
		}
		if err := os.Remove(dest(x)); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("missing EXE repair: %v", err)
		}
		checkInstall(t, x)
		if err := os.Remove(x.link); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("missing link repair: %v", err)
		}
		checkInstall(t, x)
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); !ok || err != nil {
			t.Fatalf("remove: %t %v", ok, err)
		}
		notPresent(t, dest(x))
		notPresent(t, x.link)
		if x.version != "" || x.proof != "" {
			t.Fatal("in-memory registration remained")
		}
		for _, p := range collateral {
			file(t, p, sentinel)
		}
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); ok || err == nil {
			t.Fatal("unowned repeat uninstall reported success")
		}
	})
	prior := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 0x11)
	oldVersion := "0.0.1"
	if !appIsNewer(appVersion, oldVersion) {
		t.Fatalf("test needs a distinct earlier signed version than %s", appVersion)
	}
	seed := func(t *testing.T, x *appSetupFixtureStore, v string) {
		t.Helper()
		if err := os.Mkdir(x.base, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest(x), prior, 0600); err != nil {
			t.Fatal(err)
		}
		if ok, err := appSetupShellLink(x.link, dest(x), true); !ok || err != nil {
			t.Fatalf("seed link: %t %v", ok, err)
		}
		p, err := appSetupLinkProof(x.link)
		if err != nil || p == "" {
			t.Fatalf("seed link proof: %q %v", p, err)
		}
		oldManifest := appSetupFixtureManifest(prior)
		oldManifest.Version, oldManifest.Asset = v, appReleaseAssetName(v)
		raw, proof := appSetupFixtureProof(t, priv, oldManifest)
		x.version, x.proof, x.binary = v, p, appSetupProof{raw, proof}
	}
	checkIntent := func(t *testing.T, x *appSetupFixtureStore, want bool) {
		t.Helper()
		j, err := appSetupReadIntent(x.base)
		if err != nil || (j != nil) != want {
			t.Fatalf("unexpected Setup recovery marker: %+v %v", j, err)
		}
		if want && (j.Version != appVersion || j.Digest != m.SHA256) {
			t.Fatal("failure changed selected authenticated Setup identity")
		}
	}
	noBackup := func(t *testing.T, x *appSetupFixtureStore, pending bool) {
		t.Helper()
		checkIntent(t, x, pending)
		entries, err := os.ReadDir(x.base)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() != appUpdateInstalledName && !(pending && entry.Name() == appSetupIntentFile) {
				t.Fatalf("unexpected setup rollback/staging residue: %s", entry.Name())
			}
		}
	}

	t.Run("signed_setup_upgrade_retains_owned_shortcut", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, oldVersion)
		before := x.proof
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		checkInstall(t, x)
		if x.proof != before || !bytes.Equal(x.binary.manifest, raw) || !bytes.Equal(x.binary.signature, proof) {
			t.Fatal("upgrade rewrote valid shortcut or committed wrong release identity")
		}
		noBackup(t, x, false)
	})
	t.Run("signed_setup_upgrade_rolls_back_after_registry_commit_failure", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, oldVersion)
		oldProof, oldBinary := x.proof, x.binary
		x.commitErr = errors.New("fixture commit failure after native executable replacement")
		if err := install(t, x, bundle); !errors.Is(err, x.commitErr) {
			t.Fatalf("wrong failure: %v", err)
		}
		file(t, dest(x), prior)
		linkProof, err := appSetupLinkProof(x.link)
		if err != nil || linkProof != oldProof || x.proof != oldProof || x.version != oldVersion ||
			!bytes.Equal(x.binary.manifest, oldBinary.manifest) || !bytes.Equal(x.binary.signature, oldBinary.signature) {
			t.Fatalf("failed upgrade changed old ownership: %v", err)
		}
		noBackup(t, x, true)
	})
	t.Run("signed_setup_does_not_downgrade_or_replace_same_version", func(t *testing.T) {
		for _, v := range []string{appVersion, "100.0.0"} {
			t.Run(v, func(t *testing.T) {
				x := appSetupFixtureStoreNew(t)
				seed(t, x, v)
				if err := install(t, x, bundle); err == nil {
					t.Fatal("downgrade or other build of same version accepted")
				}
				file(t, dest(x), prior)
				if x.version != v || x.writes != 0 {
					t.Fatal("changed verified old/newer registration despite refusal")
				}
				noBackup(t, x, false)
			})
		}
	})
	t.Run("locked_existing_exe_preserves_prior_version", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, oldVersion)
		h, err := syscall.CreateFile(utf(dest(x)), syscall.GENERIC_READ, syscall.FILE_SHARE_READ,
			nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.CloseHandle(h)
		if err := install(t, x, bundle); err == nil {
			t.Fatal("replace reported success despite the fixture's deny-delete Win32 handle")
		}
		file(t, dest(x), prior)
		if x.version != oldVersion || x.writes != 0 {
			t.Fatal("replaced version despite lock")
		}
		noBackup(t, x, true)
	})
	t.Run("downgrade_refused_when_newer_registered_exe_is_missing", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, "100.0.0")
		if err := os.Remove(dest(x)); err != nil {
			t.Fatal(err)
		}
		linkProof := x.proof
		oldBinary := x.binary
		if err := install(t, x, bundle); err == nil {
			t.Fatal("repair installed an older app over a confirmed newer registration")
		}
		notPresent(t, dest(x))
		p, err := appSetupLinkProof(x.link)
		if err != nil || p != linkProof || x.proof != linkProof || x.version != "100.0.0" || x.writes != 0 ||
			!bytes.Equal(x.binary.manifest, oldBinary.manifest) || !bytes.Equal(x.binary.signature, oldBinary.signature) {
			t.Fatalf("refused downgrade changed ownership/proof: %v", err)
		}
	})

	t.Run("repair_proof_commit_failure_does_not_replace_link_receipt", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		before := x.proof
		if err := os.Remove(x.link); err != nil {
			t.Fatal(err)
		}
		x.commitErr = errors.New("fixture setup repair commit failure")
		if err := install(t, x, bundle); !errors.Is(err, x.commitErr) {
			t.Fatalf("wrong failure: %v", err)
		}
		notPresent(t, x.link)
		file(t, dest(x), exe)
		if x.proof != before || x.version != appVersion {
			t.Fatal("repair rollback left an ARP receipt for a shortcut that was never committed")
		}
	})

	t.Run("unproven_existing_exe_is_not_upgraded", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, oldVersion)
		x.binary = appSetupProof{}
		before := x.proof
		if err := install(t, x, bundle); err == nil {
			t.Fatal("unproven old executable was replaced")
		}
		file(t, dest(x), prior)
		p, err := appSetupLinkProof(x.link)
		if err != nil || p != before || x.version != oldVersion || x.writes != 0 {
			t.Fatalf("unproven upgrade changed state: %v", err)
		}
		noBackup(t, x, false)
	})
	t.Run("foreign_shortcut_same_target_never_overwritten", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		// Prepare a pre-existing launcher that points to the *real intended*
		// target but has no in-memory ownership record. Never invoke it.
		if err := os.Mkdir(x.base, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest(x), exe, 0600); err != nil {
			t.Fatal(err)
		}
		if ok, err := appSetupShellLink(x.link, dest(x), true); !ok || err != nil {
			t.Fatalf("prepare foreign link: %t %v", ok, err)
		}
		before, err := os.ReadFile(x.link)
		if err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err == nil {
			t.Fatal("foreign same-target shortcut was adopted")
		}
		file(t, x.link, before)
		file(t, dest(x), exe)
		if x.writes != 0 {
			t.Fatal("changed fake registration after foreign conflict")
		}
	})
	t.Run("foreign_registration_conflict_is_nonmutating", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		x.foreign = true
		if err := install(t, x, bundle); err == nil {
			t.Fatal("foreign fake ARP accepted")
		}
		notPresent(t, dest(x))
		notPresent(t, x.link)
		checkIntent(t, x, false)
		if x.writes != 0 {
			t.Fatal("changed fake registration despite conflict")
		}
	})
	t.Run("failed_registration_rolls_back_created_files", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		x.createErr = errors.New("fixture ARP write failure")
		if err := install(t, x, bundle); !errors.Is(err, x.createErr) {
			t.Fatalf("wrong failure: %v", err)
		}
		notPresent(t, dest(x))
		notPresent(t, x.link)
		noBackup(t, x, true)
		if x.writes != 0 {
			t.Fatal("in-memory registration partially saved")
		}
		x.createErr = nil
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("exact same signed Setup could not resume: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
	})
	t.Run("failed_uninstall_rolls_back_exact_files_and_proof", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		previous := filepath.Join(x.base, appUpdatePreviousName)
		prior := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 3)
		if err := os.WriteFile(previous, prior, 0600); err != nil {
			t.Fatal(err)
		}
		before, writes := x.proof, x.writes
		x.removeErr = errors.New("fixture ARP delete failure")
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); ok || !errors.Is(err, x.removeErr) {
			t.Fatalf("wrong failure: %t %v", ok, err)
		}
		checkInstall(t, x)
		file(t, previous, prior)
		if x.proof != before || x.writes != writes {
			t.Fatal("registration or shortcut proof changed on failed remove")
		}
		entries, err := os.ReadDir(x.stage)
		if err != nil || len(entries) != 0 {
			t.Fatalf("uninstall left rollback files: %v", err)
		}
	})
	t.Run("modified_shortcut_retained_at_uninstall", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		appSetupFixtureSetLinkArgs(t, x.link, "--test-only changed-after-install")
		before, err := os.ReadFile(x.link)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); !ok || err != nil {
			t.Fatalf("remove confirmed app only: %t %v", ok, err)
		}
		file(t, x.link, before)
		notPresent(t, dest(x))
	})
	writeIntent := func(t *testing.T, x *appSetupFixtureStore, hadRegistration bool, linkProof string) {
		t.Helper()
		j := &appSetupIntent{Format: 1, Version: appVersion, Digest: m.SHA256, HadRegistration: hadRegistration, LinkProof: linkProof}
		if err := appSetupWriteIntent(x.base, j); err != nil {
			t.Fatal(err)
		}
	}
	seedPublishedCandidate := func(t *testing.T, x *appSetupFixtureStore) string {
		t.Helper()
		if err := os.Mkdir(x.base, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest(x), exe, 0600); err != nil {
			t.Fatal(err)
		}
		if ok, err := appSetupShellLink(x.link, dest(x), true); !ok || err != nil {
			t.Fatalf("create fixture proof before retry: %t %v", ok, err)
		}
		p, err := appSetupLinkProof(x.link)
		if err != nil || p == "" {
			t.Fatalf("native fixture link proof: %q %v", p, err)
		}
		writeIntent(t, x, false, p)
		return p
	}
	t.Run("journal_resume_after_publish_before_registration", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		saved := seedPublishedCandidate(t, x)
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("authenticated retry failed: %v", err)
		}
		checkInstall(t, x)
		if x.proof != saved || x.repairCalls != 0 {
			t.Fatal("retry replaced known shortcut or touched nonexistent fake partial registration")
		}
		checkIntent(t, x, false)
	})

	t.Run("journal_resume_after_prior_removal_before_exe_publish", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seed(t, x, oldVersion)
		saved := x.proof
		writeIntent(t, x, true, saved)
		moved := filepath.Join(x.stage, "simulated-prior.exe")
		if err := appUpdateMove(dest(x), moved, false); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("same-version journal could not finish replacement: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
		file(t, moved, prior)
		if x.proof != saved {
			t.Fatal("rerun rewrote the already owned shortcut")
		}
	})

	t.Run("journal_resumes_only_exact_partial_registration", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		x.proof = seedPublishedCandidate(t, x)
		x.partial = true
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("authenticated partial-registration retry failed: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
		if x.repairCalls != 1 || x.partial {
			t.Fatal("did not resume exactly one known partially written registration")
		}
	})

	t.Run("journal_recovers_after_display_version_before_start_link_proof", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		firstReceipt := seedPublishedCandidate(t, x)
		x.version, x.proof, x.missingLateMetadata = appVersion, "", true
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("resume after DisplayVersion: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
		if x.repairCalls != 1 || x.proof != firstReceipt || x.missingLateMetadata {
			t.Fatal("late partial ARP was not rebuilt from the journal, or unchanged shortcut was replaced")
		}
	})

	t.Run("journal_preserves_complete_registration_before_intent_clear", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		firstReceipt := seedPublishedCandidate(t, x)
		x.version, x.proof, x.binary = appVersion, firstReceipt, appSetupProof{raw, proof}
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("resume after full registration: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
		if x.repairCalls != 1 || x.proof != firstReceipt || x.writes != 0 {
			t.Fatalf("complete registration or link was changed: %d %d", x.repairCalls, x.writes)
		}
	})

	t.Run("journal_recovers_interrupted_install_after_interrupted_removal", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		firstReceipt := seedPublishedCandidate(t, x)
		oldExe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 12)
		oldManifest := appSetupFixtureManifest(oldExe)
		oldManifest.Version, oldManifest.Asset = "0.7.19", appReleaseAssetName("0.7.19")
		oldRaw, oldSignature := appSetupFixtureProof(t, priv, oldManifest)
		if err := appSetupWriteRemovalIntent(x.base, appSetupProof{oldRaw, oldSignature}); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err != nil {
			t.Fatalf("resume after two interruptions: %v", err)
		}
		checkInstall(t, x)
		checkIntent(t, x, false)
		if x.proof != firstReceipt {
			t.Fatal("owned shortcut was replaced on resume")
		}
		if _, pending, e := appSetupReadRemovalIntent(x.base); e != nil || pending {
			t.Fatalf("old removal intent not closed: %t %v", pending, e)
		}
	})
	t.Run("journal_cannot_resume_removal_without_matching_new_install_intent", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seedPublishedCandidate(t, x)
		if err := appSetupClearIntent(x.base); err != nil {
			t.Fatal(err)
		}
		oldExe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 13)
		oldManifest := appSetupFixtureManifest(oldExe)
		oldManifest.Version, oldManifest.Asset = "0.7.19", appReleaseAssetName("0.7.19")
		oldRaw, oldSignature := appSetupFixtureProof(t, priv, oldManifest)
		if err := appSetupWriteRemovalIntent(x.base, appSetupProof{oldRaw, oldSignature}); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err == nil {
			t.Fatal("unrelated canonical binary adopted without matching install intent")
		}
		file(t, dest(x), exe)
		if x.version != "" || x.writes != 0 {
			t.Fatal("foreign interrupted state changed registration")
		}
	})
	t.Run("journal_does_not_declare_foreign_registration_owned", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seedPublishedCandidate(t, x)
		x.foreign = true
		if err := install(t, x, bundle); err == nil {
			t.Fatal("foreign registration accepted because an install intent exists")
		}
		if !x.foreign || x.writes != 0 {
			t.Fatal("fake foreign registration was changed")
		}
		file(t, dest(x), exe)
		checkIntent(t, x, true)
	})

	t.Run("journal_rejects_replaced_shortcut_with_same_bytes", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		seedPublishedCandidate(t, x)
		old := filepath.Join(x.stage, "prior-shortcut.lnk")
		if err := appUpdateMove(x.link, old, false); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(old)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(x.link, b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := install(t, x, bundle); err == nil {
			t.Fatal("journal adopted same-target/same-bytes replacement with a different NTFS file ID")
		}
		file(t, x.link, b)
		file(t, old, b)
		file(t, dest(x), exe)
		if x.writes != 0 {
			t.Fatal("registered new ownership despite replaced shortcut")
		}
		checkIntent(t, x, true)
	})

	t.Run("journal_wrong_digest_and_malformed_untouched", func(t *testing.T) {
		for _, name := range []string{"wrong_digest", "corrupted"} {
			t.Run(name, func(t *testing.T) {
				x := appSetupFixtureStoreNew(t)
				seedPublishedCandidate(t, x)
				path := filepath.Join(x.base, appSetupIntentFile)
				var j []byte
				if name == "wrong_digest" {
					marker, err := appSetupReadIntent(x.base)
					if err != nil || marker == nil {
						t.Fatalf("fixture marker: %v", err)
					}
					marker.Digest = appSetupFixtureManifest(prior).SHA256
					if err := appSetupWriteIntent(x.base, marker); err != nil {
						t.Fatal(err)
					}
					j, err = os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					j = []byte(`{"format":1,"unexpected":"foreign value"}`)
					if err := atomicWrite(path, j); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.ReadFile(x.link)
				if err != nil {
					t.Fatal(err)
				}
				if err := install(t, x, bundle); err == nil {
					t.Fatal("bad recovery marker accepted")
				}
				file(t, path, j)
				file(t, x.link, before)
				file(t, dest(x), exe)
				if x.writes != 0 || x.repairCalls != 0 {
					t.Fatal("bad marker triggered registration operations")
				}
			})
		}
	})
	t.Run("remove_intent_resumes_after_arp_flush_error", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		history := filepath.Join(x.base, appUpdatePreviousName)
		if err := os.WriteFile(history, prior, 0600); err != nil {
			t.Fatal(err)
		}
		signed := x.binary
		if err := appSetupWriteRemovalIntent(x.base, signed); err != nil {
			t.Fatal(err)
		}
		store := x.ops()
		flushErr := errors.New("fixture interruption after in-memory ARP delete")
		store.flushRegistration = func() error { return flushErr }
		if ok, err := appSetupRemoveOwned(x.base, x.stage, store); ok || !errors.Is(err, flushErr) {
			t.Fatalf("wrong interrupted removal acknowledgement: %t %v", ok, err)
		}
		if x.version != "" {
			t.Fatal("fake ARP still present after delete")
		}
		file(t, dest(x), exe) // a launchable retry entry point is retained.
		file(t, history, prior)
		receipt, pending, err := appSetupReadRemovalIntent(x.base)
		if err != nil || !pending || !bytes.Equal(receipt.manifest, signed.manifest) ||
			!bytes.Equal(receipt.signature, signed.signature) {
			t.Fatalf("missing original signed retry state: %t %v", pending, err)
		}
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); !ok || err != nil {
			t.Fatalf("same intent did not finish removal: %t %v", ok, err)
		}
		notPresent(t, dest(x))
		notPresent(t, filepath.Join(x.base, appSetupRemoveIntentFile))
		file(t, history, prior) // historic rollback content isn't Setup-owned.
	})

	t.Run("malformed_removal_intent_cannot_remove_anything", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		if err := install(t, x, bundle); err != nil {
			t.Fatal(err)
		}
		raw := []byte("not an encoded signed XProxy proof")
		intentPath := filepath.Join(x.base, appSetupRemoveIntentFile)
		if err := atomicWrite(intentPath, raw); err != nil {
			t.Fatal(err)
		}
		link, err := os.ReadFile(x.link)
		if err != nil {
			t.Fatal(err)
		}
		writes := x.writes
		if ok, err := appSetupRemoveOwned(x.base, x.stage, x.ops()); ok || err == nil {
			t.Fatal("remove accepted a malformed pending intent")
		}
		file(t, dest(x), exe)
		file(t, x.link, link)
		file(t, intentPath, raw)
		if x.writes != writes || x.version != appVersion {
			t.Fatal("fake registration changed after rejecting malformed removal")
		}
	})
	t.Run("signed_non_amd64_payload_rejected_before_registration", func(t *testing.T) {
		x := appSetupFixtureStoreNew(t)
		wrong := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_ARM64, 4)
		r, p := appSetupFixtureProof(t, priv, appSetupFixtureManifest(wrong))
		if err := install(t, x, appSetupFixtureBundle(t, stub, wrong, r, p)); err == nil {
			t.Fatal("signed manifest omitting actual machine mismatch incorrectly installed")
		}
		notPresent(t, dest(x))
		notPresent(t, x.link)
		if x.writes != 0 {
			t.Fatal("registered non-AMD64 PE")
		}
	})
}

func TestAppSetupWizardFlowKeepsVerifiedTransactionAndOptions(t *testing.T) {
	priv := appSetupFixtureTrust(t)
	stub := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 1)
	exe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 2)
	m := appSetupFixtureManifest(exe)
	raw, proof := appSetupFixtureProof(t, priv, m)
	bundle := appSetupFixtureBundle(t, stub, exe, raw, proof)
	for _, tc := range []struct {
		name                                   string
		available, want, link, launcherFailure bool
	}{
		{"safe-start-menu", true, true, true, false},
		{"explicit-no-shortcut", true, false, false, false},
		{"unsafe-start-menu-and-launcher-warning", false, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := appSetupFixtureStoreNew(t)
			path := filepath.Join(x.root, "wizard-setup-fixture.exe")
			if err := os.WriteFile(path, bundle, 0600); err != nil {
				t.Fatal(err)
			}
			info := appSetupWizardInfo{Version: m.Version, Destination: x.base, StartMenuAvailable: tc.available}
			var held bool
			var phases []appSetupWizardStage
			install := appSetupMakeWizardInstall(path, m, info, appSetupWizardBackend{
				verify: appSetupReadPayload,
				idle: func(path string) (func(), error) {
					if path != x.base || held {
						t.Fatal("wrong installation scope")
					}
					held = true
					return func() { held = false }, nil
				},
				install: func(base string, c setupbundle.Contents, m appReleaseManifest, options appSetupWizardOptions, report func(appSetupWizardStage)) error {
					if !held || options.StartMenuShortcut != (tc.available && tc.want) {
						t.Fatal("unguarded or broadened installer options")
					}
					return appSetupInstallWithWizardOptions(base, c, m, x.ops(), options, report)
				},
				launcher: func(base string) error {
					if !held || base != x.base || x.version != m.Version || len(x.binary.manifest) == 0 {
						t.Fatal("launcher ran before committed installed proof")
					}
					if tc.launcherFailure {
						return errors.New("fixture launcher unavailable")
					}
					return nil
				},
				shortcut: func(base string) bool {
					actual, err := appSetupLinkProof(x.link)
					return base == x.base && err == nil && actual != "" && actual == x.proof
				},
			})
			if x.writes != 0 {
				t.Fatal("creating the wizard wrote installation state before Install")
			}
			got, err := install(appSetupWizardOptions{StartMenuShortcut: tc.want}, func(stage appSetupWizardStage) { phases = append(phases, stage) })
			if err != nil {
				t.Fatal(err)
			}
			if held || got.Destination != x.base || got.Executable != filepath.Join(x.base, appUpdateInstalledName) || got.StartMenuShortcut != tc.link {
				t.Fatalf("unexpected installer result: %+v", got)
			}
			if got.Uninstaller == "" && !tc.launcherFailure || got.Uninstaller != "" && tc.launcherFailure ||
				tc.launcherFailure && !strings.Contains(got.Warning, "fixture launcher unavailable") {
				t.Fatalf("install success and launcher warning confused: %+v", got)
			}
			if !tc.available && !strings.Contains(got.Warning, "меню «Пуск»") {
				t.Fatalf("missing honest shortcut warning: %+v", got)
			}
			if want := []appSetupWizardStage{appSetupStageVerify, appSetupStagePrepare, appSetupStageFiles, appSetupStageRegister, appSetupStageLauncher}; !reflect.DeepEqual(phases, want) {
				t.Fatalf("real stage order: %v, want %v", phases, want)
			}
			if tc.link {
				// Turning off creation during a later repair is not
				// authorization to remove/recreate an existing owned link.
				original := x.proof
				f, c, signed, err := appSetupReadPayload(path)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if err := appSetupInstallWithWizardOptions(x.base, c, signed, x.ops(), appSetupWizardOptions{}, nil); err != nil {
					t.Fatal(err)
				}
				same, err := appSetupLinkProof(x.link)
				if err != nil || same != original || x.proof != original {
					t.Fatal("unchecking creation modified an existing owned link")
				}
			}
			if got, err := install(appSetupWizardOptions{}, nil); err == nil || got.Executable != "" {
				t.Fatal("wizard was reentrant")
			}
		})
	}
}

func TestAppSetupWizardRefusesChangedPayloadAndDoesNotMaskPartialFailure(t *testing.T) {
	priv := appSetupFixtureTrust(t)
	stub := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 1)
	exe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 2)
	m := appSetupFixtureManifest(exe)
	raw, proof := appSetupFixtureProof(t, priv, m)
	good := appSetupFixtureBundle(t, stub, exe, raw, proof)
	changed := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 3)
	changedM := appSetupFixtureManifest(changed)
	changedRaw, changedSig := appSetupFixtureProof(t, priv, changedM)
	changedSigned := appSetupFixtureBundle(t, stub, changed, changedRaw, changedSig)
	tampered := bytes.Clone(good)
	tampered[len(stub)+1024] ^= 1
	for _, tc := range []struct {
		name           string
		data           []byte
		failAfterGuard bool
	}{
		{"tampered", tampered, false}, {"different-signed-build", changedSigned, false}, {"possible-partial-transaction", good, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := finalBootstrapFixturePath(t, t.TempDir())
			path := filepath.Join(root, "wizard-setup.exe")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			var held bool
			didPrepare := false
			wantErr := errors.New("fixture metadata write failure")
			backend := appSetupWizardBackend{
				verify: appSetupReadPayload,
				idle: func(string) (func(), error) {
					didPrepare, held = true, true
					return func() { held = false }, nil
				},
				install: func(string, setupbundle.Contents, appReleaseManifest, appSetupWizardOptions, func(appSetupWizardStage)) error {
					return wantErr
				},
				launcher: func(string) error { t.Fatal("launcher called after setup failure"); return nil },
				shortcut: func(string) bool { t.Fatal("setup success path called after failure"); return false },
			}
			install := appSetupMakeWizardInstall(path, m, appSetupWizardInfo{Version: m.Version, Destination: root}, backend)
			got, err := install(appSetupWizardOptions{}, nil)
			if err == nil || held || got.Executable != "" || didPrepare != tc.failAfterGuard {
				t.Fatalf("incorrect fail-closed installer outcome: %+v %v %t %t", got, err, didPrepare, held)
			}
			if tc.failAfterGuard && (!errors.Is(err, wantErr) || !strings.Contains(err.Error(), "восстановления")) {
				t.Fatalf("setup error did not describe the resumable transaction: %v", err)
			}
		})
	}
}

func TestAppSetupHistoricalPriorRequiresExactSupportedSignedBinary(t *testing.T) {
	priv := appSetupFixtureTrust(t)
	trust, err := configuredAppUpdate()
	if err != nil {
		t.Fatal(err)
	}
	exe := appSetupFixturePE(t, pe.IMAGE_FILE_MACHINE_AMD64, 1)
	exePath := filepath.Join(t.TempDir(), "prior.exe")
	if err = os.WriteFile(exePath, exe, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(exePath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := appSetupFixtureManifest(exe)
	pins := func(v string) appSetupProof {
		m := manifest
		m.Version, m.Asset = v, appReleaseAssetName(v)
		raw, sig := appSetupFixtureProof(t, priv, m)
		return appSetupProof{raw, sig}
	}
	match := func(m appReleaseManifest) bool { return validateAppUpdateFile(f, m) == nil }
	for _, v := range []string{"0.7.29", "0.7.30"} {
		if got := appSetupMatchHistoricalProof(trust, []appSetupProof{pins(v)}, match); got != v {
			t.Fatalf("signed historical %s rejected: %q", v, got)
		}
	}
	if got := appSetupMatchHistoricalProof(trust, []appSetupProof{pins("0.7.28")}, match); got != "" {
		t.Fatal("unreviewed old release accepted")
	}
	bad := pins("0.7.30")
	bad.signature[0] ^= 1
	if got := appSetupMatchHistoricalProof(trust, []appSetupProof{bad}, match); got != "" {
		t.Fatal("changed detached signature accepted")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	exe[len(exe)-1] ^= 1
	if err = os.WriteFile(exePath, exe, 0600); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(exePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := appSetupMatchHistoricalProof(trust, []appSetupProof{pins("0.7.30")}, match); got != "" {
		t.Fatal("changed old bytes accepted")
	}
}
