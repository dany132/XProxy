// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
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
	cleanupVersion       = "0.7.31"
	cleanupRole          = "xproxy-legacy-cleanup"
	cleanupExe           = "XProxyCleanup.exe"
	cleanupAuth          = "xproxy-cleanup-authorization-windows-amd64.json"
	cleanupPayloadMagic  = "XProxyCleanupPayload/v1\n"
	cleanupPayloadLimit  = 96 << 20
	cleanupStageLimit    = 24 << 10 // <=64 Base64 lines of 512, in the first 48 KiB
	cleanupLineWidth     = 512
	cleanupBatLimit      = 140000000
	cleanupStageBegin    = "::XPROXY-STAGE-V1-BEGIN"
	cleanupStageEnd      = "::XPROXY-STAGE-V1-END"
	cleanupPayloadBegin  = "::XPROXY-PAYLOAD-V1-BEGIN"
	cleanupPayloadEnd    = "::XPROXY-PAYLOAD-V1-END"
	cleanupSignatureLine = "::XPROXY-SIGNATURE-V1 "
	cleanupCRLF          = "\r\n"
)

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

func cleanupBatName() string        { return "XProxy-Cleanup-" + cleanupVersion + "-x64.bat" }
func cleanupSHA(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func cleanupSig(private ed25519.PrivateKey, message []byte) []byte {
	return []byte(hex.EncodeToString(ed25519.Sign(private, message)) + "\n")
}
func verifyCleanupSig(pub ed25519.PublicKey, raw, message []byte) bool {
	sig, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	return err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, message, sig)
}
func cleanupBatSignaturePayload(prefix []byte) []byte {
	return []byte(fmt.Sprintf("XProxy manual cleanup BAT v1\n%s\n%s\n%s\n%d\n%s\n", publisherRepo, cleanupVersion, cleanupBatName(), len(prefix), cleanupSHA(prefix)))
}

// The ordinary updater manifest is unchanged. For Setup-only releases,
// the exact inner executable is kept offline, and signedReleasePlan has
// already validated both Setup and its embedded release proof.
func cleanupRequirements(plan releasePlan) (cleanupRoleAuthorization, []cleanupMember, error) {
	return cleanupRequirementsForVersion(plan, cleanupVersion)
}

func cleanupRequirementsForVersion(plan releasePlan, version string) (cleanupRoleAuthorization, []cleanupMember, error) {
	var zero cleanupRoleAuthorization
	expected := map[string]bool{manifestName: true, signatureName: true, "LICENSE": true, "THIRD_PARTY.md": true}
	exe := plan.localCleanupEXE
	if releaseSetupOnly(version) {
		setup := setupAssetName(version)
		expected[setup], expected[setup+".sig"] = true, true
		if len(exe) == 0 {
			return zero, nil, errors.New("manual cleanup requires the exact signed local inner XProxy executable")
		}
	} else {
		if len(exe) != 0 {
			return zero, nil, errors.New("manual cleanup received an unexpected local-only executable")
		}
		expected[assetName(version)] = true
	}
	if plan.tag != "v"+version || plan.preview || len(plan.files) != len(expected) {
		return zero, nil, errors.New("manual cleanup requires the exact stable XProxy " + version + " release")
	}
	files := make(map[string][]byte, len(expected))
	for _, f := range plan.files {
		if !expected[f.name] || len(f.data) == 0 {
			return zero, nil, errors.New("manual cleanup rejects unexpected or duplicate ordinary release assets")
		}
		delete(expected, f.name)
		files[f.name] = f.data
	}
	if !releaseSetupOnly(version) {
		exe = files[assetName(version)]
	}
	if len(exe) == 0 || len(exe) > cleanupPayloadLimit ||
		!bytes.Contains(exe, []byte("--xproxy-legacy-cleanup")) || !bytes.Contains(exe, []byte(cleanupAuth)) {
		return zero, nil, errors.New("the signed XProxy release does not provide the authorized cleanup entry point")
	}
	var m manifest
	if err := json.Unmarshal(files[manifestName], &m); err != nil ||
		m.Repo != publisherRepo || m.Version != version || m.Asset != assetName(version) ||
		m.OS != "windows" || m.Arch != "amd64" || m.Size != int64(len(exe)) || m.SHA256 != cleanupSHA(exe) {
		return zero, nil, errors.New("cleanup role and ordinary signed manifest do not match")
	}
	role := cleanupRoleAuthorization{1, publisherRepo, version, cleanupRole, cleanupExe, m.SHA256, m.Size}
	inputs := []cleanupMember{{m.Asset, exe}, {manifestName, files[manifestName]}, {signatureName, files[signatureName]}}
	return role, inputs, nil
}

func cleanupFiles(inputs []cleanupMember, raw, proof []byte) []cleanupMember {
	return append(append([]cleanupMember(nil), inputs...), cleanupMember{cleanupAuth, raw}, cleanupMember{cleanupAuth + ".sig", proof})
}

func cleanupPackPayload(files []cleanupMember) ([]byte, error) {
	if len(files) != 5 {
		return nil, errors.New("cleanup requires exactly five fixed files")
	}
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := io.WriteString(w, cleanupPayloadMagic); err != nil {
		return nil, err
	}
	var total int64
	for _, f := range files {
		total += int64(len(f.data))
		if len(f.data) == 0 || total > cleanupPayloadLimit {
			return nil, errors.New("cleanup payload exceeds the fixed file budget")
		}
		if err := binary.Write(w, binary.LittleEndian, uint32(len(f.data))); err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if b.Len() > cleanupPayloadLimit {
		return nil, errors.New("compressed cleanup payload exceeds the fixed budget")
	}
	return b.Bytes(), nil
}

func cleanupReadPayload(compressed []byte, inputs []cleanupMember) ([]cleanupMember, error) {
	if len(inputs) != 3 || len(compressed) == 0 || len(compressed) > cleanupPayloadLimit {
		return nil, errors.New("invalid cleanup payload length or release inputs")
	}
	reader := bytes.NewReader(compressed) // io.ByteReader, needed for exact one-member EOF
	g, err := gzip.NewReader(reader)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	g.Multistream(false)
	magic := make([]byte, len(cleanupPayloadMagic))
	if _, err := io.ReadFull(g, magic); err != nil || string(magic) != cleanupPayloadMagic {
		return nil, errors.New("invalid cleanup payload magic")
	}
	expected := []string{inputs[0].name, manifestName, signatureName, cleanupAuth, cleanupAuth + ".sig"}
	limits := []int{len(inputs[0].data), len(inputs[1].data), len(inputs[2].data), 1024, 256}
	files := make([]cleanupMember, 0, 5)
	for i, name := range expected {
		var n uint32
		if err := binary.Read(g, binary.LittleEndian, &n); err != nil || n < 1 || uint64(n) > uint64(limits[i]) {
			return nil, errors.New("invalid cleanup payload member length")
		}
		buf := make([]byte, int(n))
		if _, err := io.ReadFull(g, buf); err != nil {
			return nil, err
		}
		if i < 3 && !bytes.Equal(buf, inputs[i].data) {
			return nil, errors.New("embedded portable, manifest, or proof differs from regular release")
		}
		files = append(files, cleanupMember{name, buf})
	}
	var extra [1]byte
	if n, err := io.ReadFull(g, extra[:]); n != 0 || !errors.Is(err, io.EOF) || reader.Len() != 0 {
		return nil, errors.New("cleanup payload has extra decompressed or gzip data")
	}
	return files, nil
}

func cleanupRenderStage(files []cleanupMember, compressed []byte) ([]byte, error) {
	if len(files) != 5 {
		return nil, errors.New("incorrect input identities for cleanup stage")
	}
	var list strings.Builder
	for i, f := range files {
		target := f.name
		if i == 0 {
			target = cleanupExe
		}
		// Target names are fixed constants or derived from the exact versioned
		// portable manifest, never command-line values or file-system paths.
		fmt.Fprintf(&list, "        @{ Target='%s'; Length=%d; Hash='%s' }\n", target, len(f.data), cleanupSHA(f.data))
	}
	markers := []struct{ token, value string }{
		{"@@XPROXY_FILES@@", strings.TrimSuffix(list.String(), "\n")},
		{"@@XPROXY_PAYLOAD_SIZE@@", fmt.Sprint(len(compressed))},
		{"@@XPROXY_PAYLOAD_SHA256@@", cleanupSHA(compressed)},
	}
	// Developer comments explicitly marked #~ are not needed in the signed
	// stage. Omit only those lines to keep the encoded UAC command small;
	// preserve executable lines, quoting, and all other whitespace exactly.
	var compact strings.Builder
	for _, line := range strings.SplitAfter(strings.ReplaceAll(cleanupStageSource, "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(strings.TrimLeft(line, " \t"), "#~") {
			compact.WriteString(line)
		}
	}
	stage := compact.String()
	for _, m := range markers {
		if strings.Count(stage, m.token) != 1 {
			return nil, errors.New("invalid cleanup stage source template")
		}
		stage = strings.Replace(stage, m.token, m.value, 1)
	}
	if len(stage) == 0 || len(stage) > cleanupStageLimit {
		return nil, errors.New("cleanup stage exceeds bounded bootstrap frame")
	}
	return []byte(stage), nil
}

func cleanupWriteFrame(b *bytes.Buffer, begin, end string, data []byte) {
	b.WriteString(begin + cleanupCRLF)
	s := base64.StdEncoding.EncodeToString(data)
	for len(s) > 0 {
		n := min(cleanupLineWidth, len(s))
		b.WriteString("rem " + s[:n] + cleanupCRLF)
		s = s[n:]
	}
	b.WriteString(end + cleanupCRLF)
}

func cleanupRenderPrefix(files []cleanupMember, compressed []byte) ([]byte, error) {
	stage, err := cleanupRenderStage(files, compressed)
	if err != nil {
		return nil, err
	}
	const marker = "@@XPROXY_STAGE_SHA256@@"
	if strings.Count(cleanupWrapperSource, marker) != 1 {
		return nil, errors.New("invalid cleanup power shell bootstrap source")
	}
	wrapper := strings.Replace(cleanupWrapperSource, marker, cleanupSHA(stage), 1)
	wrapper = strings.ReplaceAll(strings.ReplaceAll(wrapper, "\r\n", "\n"), "\n", cleanupCRLF)
	if !strings.HasSuffix(wrapper, "exit /b %errorlevel%"+cleanupCRLF) {
		return nil, errors.New("cleanup bootstrap must exit unconditionally before its data frames")
	}
	for _, line := range strings.Split(wrapper, cleanupCRLF) {
		if len(line) > 7000 {
			return nil, errors.New("cleanup bootstrap exceeds CMD line budget")
		}
	}
	var b bytes.Buffer
	b.WriteString(wrapper)
	cleanupWriteFrame(&b, cleanupStageBegin, cleanupStageEnd, stage)
	if b.Len() > 49152 {
		return nil, errors.New("cleanup stage frame is outside bounded bootstrap read")
	}
	cleanupWriteFrame(&b, cleanupPayloadBegin, cleanupPayloadEnd, compressed)
	if b.Len() > cleanupBatLimit-(len(cleanupSignatureLine)+ed25519.SignatureSize*2+len(cleanupCRLF)) {
		return nil, errors.New("cleanup BAT exceeds maximum size")
	}
	return b.Bytes(), nil
}

func cleanupDecodeFrame(prefix []byte, begin, end string, maxSize int) ([]byte, error) {
	head := []byte(cleanupCRLF + begin + cleanupCRLF)
	tail := []byte(cleanupCRLF + end + cleanupCRLF)
	i := bytes.Index(prefix, head)
	if i < 0 || bytes.Count(prefix, head) != 1 || bytes.Count(prefix, tail) != 1 {
		return nil, errors.New("missing or duplicate cleanup data frame")
	}
	rest := prefix[i+len(head):]
	j := bytes.Index(rest, tail)
	if j <= 0 {
		return nil, errors.New("invalid cleanup frame order")
	}
	lines := bytes.Split(rest[:j], []byte(cleanupCRLF))
	limit := base64.StdEncoding.EncodedLen(maxSize)
	var value bytes.Buffer
	for i, line := range lines {
		if !bytes.HasPrefix(line, []byte("rem ")) || len(line) <= 4 || len(line) > 4+cleanupLineWidth ||
			(i+1 < len(lines) && (len(line) != 4+cleanupLineWidth || bytes.ContainsRune(line, '='))) ||
			value.Len()+len(line)-4 > limit {
			return nil, errors.New("invalid canonical BAT data line")
		}
		value.Write(line[4:])
	}
	out, err := base64.StdEncoding.Strict().DecodeString(value.String())
	if err != nil || len(out) == 0 || len(out) > maxSize || base64.StdEncoding.EncodeToString(out) != value.String() {
		return nil, errors.New("invalid cleanup frame Base64")
	}
	return out, nil
}

func buildCleanupBAT(plan releasePlan, key ed25519.PrivateKey) ([]byte, error) {
	role, inputs, err := cleanupRequirements(plan)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(role)
	if err != nil {
		return nil, err
	}
	files := cleanupFiles(inputs, raw, cleanupSig(key, raw))
	compressed, err := cleanupPackPayload(files)
	if err != nil {
		return nil, err
	}
	prefix, err := cleanupRenderPrefix(files, compressed)
	if err != nil {
		return nil, err
	}
	return append(prefix, []byte(cleanupSignatureLine+hex.EncodeToString(ed25519.Sign(key, cleanupBatSignaturePayload(prefix)))+cleanupCRLF)...), nil
}

func verifyCleanupBAT(plan releasePlan, bat []byte, pub ed25519.PublicKey) error {
	trailerLen := len(cleanupSignatureLine) + ed25519.SignatureSize*2 + len(cleanupCRLF)
	if len(bat) <= trailerLen || len(bat) > cleanupBatLimit {
		return errors.New("invalid manual cleanup BAT length")
	}
	prefix, trailer := bat[:len(bat)-trailerLen], bat[len(bat)-trailerLen:]
	if !bytes.HasPrefix(trailer, []byte(cleanupSignatureLine)) || !bytes.HasSuffix(trailer, []byte(cleanupCRLF)) {
		return errors.New("the cleanup BAT has no canonical final signature line")
	}
	rawProof := trailer[len(cleanupSignatureLine) : len(trailer)-len(cleanupCRLF)]
	sig, err := hex.DecodeString(string(rawProof))
	if err != nil || hex.EncodeToString(sig) != string(rawProof) ||
		!verifyCleanupSig(pub, rawProof, cleanupBatSignaturePayload(prefix)) {
		return errors.New("manual cleanup BAT signature does not verify")
	}
	role, inputs, err := cleanupRequirements(plan)
	if err != nil {
		return err
	}
	roleRaw, err := json.Marshal(role)
	if err != nil {
		return err
	}
	compressed, err := cleanupDecodeFrame(prefix, cleanupPayloadBegin, cleanupPayloadEnd, cleanupPayloadLimit)
	if err != nil {
		return err
	}
	files, err := cleanupReadPayload(compressed, inputs)
	if err != nil {
		return err
	}
	if !bytes.Equal(files[3].data, roleRaw) || !verifyCleanupSig(pub, files[4].data, roleRaw) {
		return errors.New("cleanup role signature or signed portable binding is invalid")
	}
	// Independent construction from trusted source and verified fixed records:
	// reject any altered runnable text, reordered/duplicate frames, tail
	// bytes, marker lookalike or noncanonical line endings even if signed.
	wanted, err := cleanupRenderPrefix(files, compressed)
	if err != nil || !bytes.Equal(wanted, prefix) {
		return errors.New("signed cleanup BAT is not the canonical runnable wrapper and data frames")
	}
	return nil
}

func cleanupExtraReleaseFiles(plan releasePlan, batPath string, pub ed25519.PublicKey) ([]releaseFile, error) {
	d, name := filepath.Dir(batPath), filepath.Base(batPath)
	if name != cleanupBatName() {
		return nil, errors.New("unexpected manual cleanup BAT name")
	}
	bat, err := releaseReadFile(d, name, cleanupBatLimit)
	if err != nil {
		return nil, err
	}
	if err := verifyCleanupBAT(plan, bat, pub); err != nil {
		return nil, err
	}
	return []releaseFile{{name, bat, "sha256:" + cleanupSHA(bat)}}, nil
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
	bat, err := buildCleanupBAT(plan, priv)
	if err != nil {
		return err
	}
	if err := verifyCleanupBAT(plan, bat, pub); err != nil {
		return err
	}
	if err := os.Mkdir(output, 0700); err != nil {
		return err
	}
	path := filepath.Join(output, cleanupBatName())
	if err := writeNew(path, bat); err != nil {
		return err
	}
	fmt.Fprintf(out, "Verified standalone manual cleanup BAT: %s\nSHA-256: %s\n", path, cleanupSHA(bat))
	return nil
}
