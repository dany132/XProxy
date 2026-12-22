// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed cleanup-stage.windows.ps1
var cleanupStageSource string

//go:embed cleanup-wrapper.windows.bat
var cleanupWrapperSource string

const (
	cleanupVersion  = "0.7.24"
	cleanupRole     = "xproxy-legacy-cleanup"
	cleanupExe      = "XProxyCleanup.exe"
	cleanupBat      = "XProxy-Cleanup.bat"
	cleanupStage    = "XProxy-Cleanup.stage.ps1"
	cleanupAuth     = "xproxy-cleanup-authorization-windows-amd64.json"
	cleanupReadme   = "README-cleanup.txt"
	cleanupZipLimit = maxExeSize + (128 << 10)
)

const cleanupInstructions = "XProxy 0.7.24: отдельная ручная очистка старой установки Windows x64\r\n\r\n" +
	"Скачайте архив только из официального релиза dany132/XProxy и распакуйте целиком в обычную локальную папку.\r\n" +
	"Запустите XProxy-Cleanup.bat. Подтверждение администратора требуется один раз, если BAT ещё не запущен с этими правами.\r\n" +
	"Не запускайте PowerShell-файл отдельно. Мастер проверяет подписанный пакет и запускает копию только из защищённой папки.\r\n" +
	"Обычный XProxy не скачивает и не запускает этот архив при обновлении.\r\n" +
	"Внимание: BAT удаляет подтверждённые настройки и профили XProxy текущей учётной записи, включая серверы и сохранённые пароли. Сначала сделайте экспорт и штатно закройте XProxy.\r\n" +
	"Удаляются подтверждённые файлы и службы XProxy, а также отдельно подтверждённые установки ProxiFyre и общего драйвера NDISRD. Это может прервать связь и работу других программ.\r\n" +
	"Неподтверждённые компоненты, другие продукты и библиотеки Visual C++/.NET сохраняются. Очиститель сам не запускает перезагрузку.\r\n" +
	"Отчёт cleanup-report.txt находится в показанной защищённой папке и доступен администраторам.\r\n"

type cleanupRoleAuthorization struct {
	Format  int    `json:"format"`
	Repo    string `json:"repo"`
	Version string `json:"version"`
	Role    string `json:"role"`
	Exe     string `json:"exe"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type cleanupMember struct {
	name string
	data []byte
}

func cleanupZipName() string        { return "XProxy-Cleanup-" + cleanupVersion + "-x64.zip" }
func cleanupSHA(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func cleanupSig(private ed25519.PrivateKey, message []byte) []byte {
	return []byte(hex.EncodeToString(ed25519.Sign(private, message)) + "\n")
}
func verifyCleanupSig(pub ed25519.PublicKey, raw, message []byte) bool {
	sig, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	return err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, message, sig)
}
func cleanupZipSignaturePayload(data []byte) []byte {
	return []byte(fmt.Sprintf("XProxy manual cleanup ZIP v1\n%s\n%s\n%d\n%s\n", publisherRepo, cleanupVersion, len(data), cleanupSHA(data)))
}
func cleanupChecksum(data []byte) []byte {
	return []byte(cleanupSHA(data) + "  " + cleanupZipName() + "\n")
}

// The normal updater manifest is not extended. Derive the cleanup role and
// every extra asset from the exact seven already verified ordinary artifacts.
func cleanupRequirements(plan releasePlan) (cleanupRoleAuthorization, []cleanupMember, error) {
	var zero cleanupRoleAuthorization
	if plan.tag != "v"+cleanupVersion || plan.preview || len(plan.files) != 7 {
		return zero, nil, errors.New("manual cleanup requires the exact ordinary stable XProxy 0.7.24 release")
	}
	files := make(map[string][]byte, 7)
	for _, f := range plan.files {
		files[f.name] = f.data
	}
	exe := files[assetName(cleanupVersion)]
	if len(exe) == 0 || len(exe) > maxExeSize ||
		!bytes.Contains(exe, []byte("--xproxy-legacy-cleanup")) || !bytes.Contains(exe, []byte(cleanupAuth)) {
		return zero, nil, errors.New("the signed XProxy release does not provide the authorized cleanup entry point")
	}
	var m manifest
	if err := json.Unmarshal(files[manifestName], &m); err != nil ||
		m.Repo != publisherRepo || m.Version != cleanupVersion || m.Asset != assetName(cleanupVersion) ||
		m.OS != "windows" || m.Arch != "amd64" || m.Size != int64(len(exe)) || m.SHA256 != cleanupSHA(exe) {
		return zero, nil, errors.New("cleanup role and ordinary signed manifest do not match")
	}
	role := cleanupRoleAuthorization{1, publisherRepo, cleanupVersion, cleanupRole, cleanupExe, m.SHA256, m.Size}
	inputs := []cleanupMember{{m.Asset, exe}, {manifestName, files[manifestName]}, {signatureName, files[signatureName]}}
	return role, inputs, nil
}

func cleanupMembers(inputs []cleanupMember, roleRaw, roleSig []byte) ([]cleanupMember, error) {
	if len(inputs) != 3 || inputs[0].name != assetName(cleanupVersion) || inputs[1].name != manifestName || inputs[2].name != signatureName {
		return nil, errors.New("incorrect ordinary release input set")
	}
	files := append(append([]cleanupMember(nil), inputs...), cleanupMember{cleanupAuth, roleRaw}, cleanupMember{cleanupAuth + ".sig", roleSig})
	var list strings.Builder
	for i, f := range files {
		target := f.name
		if i == 0 {
			target = cleanupExe
		}
		// All source/target names here are exact constants, never user values.
		fmt.Fprintf(&list, "        @{ Source='%s'; Target='%s'; Length=%d; Hash='%s' }\n", f.name, target, len(f.data), cleanupSHA(f.data))
	}
	const filesMarker = "@@XPROXY_FILES@@"
	const hashMarker = "@@XPROXY_STAGE_SHA256@@"
	if strings.Count(cleanupStageSource, filesMarker) != 1 || strings.Count(cleanupWrapperSource, hashMarker) != 1 {
		return nil, errors.New("invalid cleanup wrapper source template")
	}
	stage := []byte(strings.Replace(cleanupStageSource, filesMarker, strings.TrimSuffix(list.String(), "\n"), 1))
	// CMD stays within its argument length limit; only the trusted stage bytes
	// are compressed into the one-time elevated PowerShell invocation.
	bat := strings.Replace(cleanupWrapperSource, hashMarker, cleanupSHA(stage), 1)
	bat = strings.ReplaceAll(strings.ReplaceAll(bat, "\r\n", "\n"), "\n", "\r\n")
	for _, line := range strings.Split(bat, "\r\n") {
		if len(line) > 7000 {
			return nil, errors.New("cleanup wrapper exceeds CMD line budget")
		}
	}
	return append(files, cleanupMember{cleanupBat, []byte(bat)}, cleanupMember{cleanupStage, stage}, cleanupMember{cleanupReadme, []byte(cleanupInstructions)}), nil
}

func buildCleanupBundle(plan releasePlan, key ed25519.PrivateKey) (archive, proof, digest []byte, err error) {
	role, inputs, err := cleanupRequirements(plan)
	if err != nil {
		return nil, nil, nil, err
	}
	raw, err := json.Marshal(role)
	if err != nil {
		return nil, nil, nil, err
	}
	members, err := cleanupMembers(inputs, raw, cleanupSig(key, raw))
	if err != nil {
		return nil, nil, nil, err
	}
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range members {
		p, err := w.Create(f.name)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, err := p.Write(f.data); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, nil, nil, err
	}
	archive = b.Bytes()
	if len(archive) > cleanupZipLimit {
		return nil, nil, nil, errors.New("cleanup ZIP is too large")
	}
	return archive, cleanupSig(key, cleanupZipSignaturePayload(archive)), cleanupChecksum(archive), nil
}

func verifyCleanupBundle(plan releasePlan, archive, sig, digest []byte, pub ed25519.PublicKey) error {
	if len(archive) > cleanupZipLimit || !verifyCleanupSig(pub, sig, cleanupZipSignaturePayload(archive)) ||
		!bytes.Equal(digest, cleanupChecksum(archive)) {
		return errors.New("cleanup ZIP checksum or detached signature is invalid")
	}
	role, inputs, err := cleanupRequirements(plan)
	if err != nil {
		return err
	}
	roleRaw, err := json.Marshal(role)
	if err != nil {
		return err
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil || len(z.File) != 8 {
		return errors.New("unexpected cleanup ZIP layout")
	}
	limit := map[string]uint64{
		inputs[0].name: uint64(len(inputs[0].data)), manifestName: 8192, signatureName: 256,
		cleanupAuth: 1024, cleanupAuth + ".sig": 256, cleanupBat: 8192, cleanupStage: 32768, cleanupReadme: 8192,
	}
	got := make(map[string][]byte, 8)
	for _, entry := range z.File {
		max, ok := limit[entry.Name]
		if !ok || entry.UncompressedSize64 > max || !entry.Mode().IsRegular() {
			return errors.New("unexpected cleanup entry name, size, or type")
		}
		if _, dup := got[entry.Name]; dup {
			return errors.New("duplicate cleanup ZIP entry")
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		data, e := io.ReadAll(io.LimitReader(r, int64(max)+1))
		e = errors.Join(e, r.Close())
		if e != nil {
			return e
		}
		if uint64(len(data)) != entry.UncompressedSize64 {
			return errors.New("unexpected expanded cleanup file size")
		}
		got[entry.Name] = data
	}
	if !bytes.Equal(got[cleanupAuth], roleRaw) || !verifyCleanupSig(pub, got[cleanupAuth+".sig"], roleRaw) {
		return errors.New("cleanup role signature or signed portable binding is invalid")
	}
	wanted, err := cleanupMembers(inputs, roleRaw, got[cleanupAuth+".sig"])
	if err != nil {
		return err
	}
	for _, f := range wanted {
		if !bytes.Equal(got[f.name], f.data) {
			return fmt.Errorf("cleanup entry differs from its verified release input: %s", f.name)
		}
	}
	return nil
}

func cleanupExtraReleaseFiles(plan releasePlan, zipPath string, pub ed25519.PublicKey) ([]releaseFile, error) {
	d, name := filepath.Dir(zipPath), filepath.Base(zipPath)
	if name != cleanupZipName() {
		return nil, errors.New("unexpected manual cleanup archive name")
	}
	archive, e1 := releaseReadFile(d, name, cleanupZipLimit)
	signature, e2 := releaseReadFile(d, name+".sig", 256)
	digest, e3 := releaseReadFile(d, name+".sha256", 256)
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, err
	}
	if err := verifyCleanupBundle(plan, archive, signature, digest, pub); err != nil {
		return nil, err
	}
	out := make([]releaseFile, 0, 3)
	for _, a := range []cleanupMember{{name, archive}, {name + ".sig", signature}, {name + ".sha256", digest}} {
		out = append(out, releaseFile{a.name, a.data, "sha256:" + cleanupSHA(a.data)})
	}
	return out, nil
}

func runCleanupPackage(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cleanup-package", flag.ContinueOnError)
	source := fs.String("source", "", "exact allowlisted source")
	dist := fs.String("dist", "", "ordinary signed release directory")
	commit := fs.String("commit", "", "exact source commit")
	notes := fs.String("notes", "", "UTF-8 release notes")
	keyPath := fs.String("key", "", "existing DPAPI signing key outside source/dist/output")
	dest := fs.String("out", "", "new separate manual cleanup output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *source == "" || *dist == "" || *commit == "" || *notes == "" || *keyPath == "" || *dest == "" {
		return errors.New("provide explicit -source, -dist, -commit, -notes, -key and -out")
	}
	abs := make([]string, 4)
	for i, path := range []string{*source, *dist, *keyPath, *dest} {
		var err error
		abs[i], err = filepath.Abs(path)
		if err != nil {
			return err
		}
	}
	src, normal, key, output := abs[0], abs[1], abs[2], abs[3]
	for _, pair := range [][2]string{{src, output}, {normal, output}, {src, key}, {normal, key}, {output, key}} {
		if containsPath(pair[0], pair[1]) || containsPath(pair[1], pair[0]) {
			return errors.New("manual output, normal release, source, and signing key must stay separate")
		}
	}
	priv, err := readKey(key)
	if err != nil {
		return err
	}
	defer clear(priv)
	pub := priv.Public().(ed25519.PublicKey)
	plan, err := signedReleasePlan(src, normal, *commit, *notes, pub)
	if err != nil {
		return err
	}
	archive, proof, digest, err := buildCleanupBundle(plan, priv)
	if err != nil {
		return err
	}
	if err := verifyCleanupBundle(plan, archive, proof, digest, pub); err != nil {
		return err
	}
	if err := os.Mkdir(output, 0700); err != nil {
		return err
	}
	base := cleanupZipName()
	for _, a := range []cleanupMember{{base, archive}, {base + ".sig", proof}, {base + ".sha256", digest}} {
		if err := writeNew(filepath.Join(output, a.name), a.data); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Verified manual cleanup archive: %s\nSHA-256: %s\n", filepath.Join(output, base), cleanupSHA(archive))
	return nil
}
