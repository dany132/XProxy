package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cleanupFixture(t *testing.T) (releasePlan, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	exe := []byte(strings.Repeat("synthetic signed portable: --xproxy-legacy-cleanup "+cleanupAuth+"\n", 32))
	m := manifest{publisherRepo, cleanupVersion, "windows", "amd64", assetName(cleanupVersion), cleanupSHA(exe), int64(len(exe))}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := releasePlan{tag: "v" + cleanupVersion, commit: strings.Repeat("b", 40)}
	for _, f := range []cleanupMember{
		{m.Asset, exe}, {manifestName, raw}, {signatureName, cleanupSig(key, raw)},
		{"LICENSE", []byte("license")}, {"THIRD_PARTY.md", []byte("license notes")},
	} {
		p.files = append(p.files, releaseFile{f.name, f.data, "sha256:" + cleanupSHA(f.data)})
	}
	return p, pub, key
}

func cleanupFixturePrefix(t *testing.T, bat []byte) []byte {
	t.Helper()
	i := bytes.LastIndex(bat, []byte(cleanupSignatureLine))
	if i < 0 {
		t.Fatal("missing BAT signature marker")
	}
	return bytes.Clone(bat[:i])
}

func cleanupTestSignPrefix(key ed25519.PrivateKey, prefix []byte) []byte {
	return append(bytes.Clone(prefix), []byte(cleanupSignatureLine+hex.EncodeToString(ed25519.Sign(key, cleanupBatSignaturePayload(prefix)))+cleanupCRLF)...)
}

func TestCleanupBATPreservesUpdaterAndPinsAllInputs(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	if e := verifyCleanupBAT(plan, bat, pub); e != nil {
		t.Fatal(e)
	}
	if len(plan.files) != 5 {
		t.Fatal("cleanup package changed the ordinary five artifacts")
	}
	x, err := buildCleanupBAT(plan, key)
	if err != nil || !bytes.Equal(bat, x) {
		t.Fatalf("BAT package is not deterministic: %v", err)
	}
	prefix := cleanupFixturePrefix(t, bat)
	payload, err := cleanupDecodeFrame(prefix, cleanupPayloadBegin, cleanupPayloadEnd, cleanupPayloadLimit)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := cleanupDecodeFrame(prefix, cleanupStageBegin, cleanupStageEnd, cleanupStageLimit)
	if err != nil {
		t.Fatal(err)
	}
	_, inputs, err := cleanupRequirements(plan)
	if err != nil {
		t.Fatal(err)
	}
	files, err := cleanupReadPayload(payload, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 5 || !bytes.Equal(files[0].data, plan.files[0].data) ||
		!bytes.Equal(files[1].data, plan.files[1].data) || !bytes.Equal(files[2].data, plan.files[2].data) {
		t.Fatal("BAT does not contain exact standard portable files")
	}
	var role cleanupRoleAuthorization
	if e := json.Unmarshal(files[3].data, &role); e != nil || role.Format != 1 || role.Repo != publisherRepo ||
		role.Version != cleanupVersion || role.Role != cleanupRole || role.Exe != cleanupExe ||
		role.SHA256 != cleanupSHA(files[0].data) || !verifyCleanupSig(pub, files[4].data, files[3].data) {
		t.Fatal("cleanup signed role not bound to exact standard portable bytes")
	}
	for _, f := range files {
		if !bytes.Contains(stage, []byte(cleanupSHA(f.data))) {
			t.Fatalf("stage does not pin %s", f.name)
		}
	}
	s := string(stage)
	start := bytes.Index(prefix, []byte(cleanupCRLF+cleanupStageBegin+cleanupCRLF))
	if start < 0 {
		t.Fatal("missing standalone stage frame boundary")
	}
	w := string(prefix[:start+len(cleanupCRLF)])
	if strings.Contains(s, "@@XPROXY_") || strings.Contains(w, "@@XPROXY_") ||
		!strings.Contains(w, cleanupSHA(stage)) || !strings.Contains(s, cleanupSHA(payload)) ||
		!strings.Contains(w, "-EncodedCommand") || !strings.Contains(w, "setlocal DisableDelayedExpansion") ||
		!strings.Contains(w, "set \"XPROXY_CLEANUP_BATCH=%~f0\"") ||
		!strings.HasSuffix(w, "exit /b %errorlevel%"+cleanupCRLF) ||
		strings.Contains(w, " -File ") || strings.Contains(s, "https://") || strings.Contains(w, "https://") {
		t.Fatal("loader must pin the stage, exit before its data and never use a mutable elevated -File or download")
	}
	if !strings.Contains(s, "[IO.FileMode]::CreateNew") || !strings.Contains(s, "'--xproxy-legacy-cleanup'") ||
		!strings.Contains(s, "GetFileInformationByHandle") || !strings.Contains(s, "UseShellExecute = $false") ||
		strings.Contains(s, "Start-Process") {
		t.Fatal("missing protected file/handoff gates")
	}
	// Bound actual generated UTF-16LE/Base64/gzip custom handoff well below
	// Win32 command-line limits, including a long copied BAT path.
	var compressed bytes.Buffer
	g := gzip.NewWriter(&compressed)
	if _, err := g.Write(stage); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	// Evaluate the exact fixed PowerShell string-concatenation template.
	// Both dynamic values are plain ASCII Base64, so its UTF-16LE size is
	// exactly twice the resulting string length.
	const maxSourceCodeUnits = 520
	const maxSystemExeCodeUnits = 520
	const flags = "-NoLogo -NoProfile -NonInteractive -EncodedCommand "
	_, right, ok := strings.Cut(w, "$cmd=")
	expr, _, end := strings.Cut(right, ";$enc=")
	if !ok || !end || len(expr) < 2 || expr[0] != 0x27 || expr[len(expr)-1] != 0x27 ||
		strings.Count(expr, "'+$a+'") != 1 || strings.Count(expr, "'+$d+'") != 1 || strings.Count(expr, "'+$v+'") != 1 ||
		!strings.Contains(w, "$xcBatchPath.Length -gt 520") || !strings.Contains(w, "$ps.Length -gt 520") ||
		!strings.Contains(w, flags) || !strings.Contains(w, "$enc.Length -gt 28000") {
		t.Fatal("cannot prove size for the actual UAC loader and both path limits")
	}
	expr = strings.Replace(expr, "'+$a+'", strings.Repeat("A", base64Length(2*maxSourceCodeUnits)), 1)
	expr = strings.Replace(expr, "'+$d+'", strings.Repeat("A", base64Length(compressed.Len())), 1)
	expr = strings.Replace(expr, "'+$v+'", "1", 1)
	exactLoader := strings.ReplaceAll(expr[1:len(expr)-1], "''", "'")
	required := base64Length(2 * len(exactLoader))
	fullCommand := required + len(flags) + maxSystemExeCodeUnits + 4 // quotes, separator, final NUL
	t.Logf("bounded UAC command: encoded loader=%d, full argv<=%d UTF-16 units, maximum 32767", required, fullCommand)
	if required > 28000 || fullCommand >= 32767 {
		t.Fatalf("could exceed elevated handoff command-line budget: encoded=%d full=%d", required, fullCommand)
	}
}

func base64Length(n int) int { return ((n + 2) / 3) * 4 }

func TestCleanupBATRejectsChangedAndAmbiguousFixtures(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	prefix := cleanupFixturePrefix(t, bat)
	t.Run("changed embedded payload", func(t *testing.T) {
		copy := bytes.Clone(bat)
		n := bytes.Index(copy, []byte(cleanupPayloadBegin+cleanupCRLF+"rem ")) + len(cleanupPayloadBegin+cleanupCRLF+"rem ")
		if n <= len(cleanupPayloadBegin) {
			t.Fatal("missing fixture payload data")
		}
		if copy[n] == 'A' {
			copy[n] = 'B'
		} else {
			copy[n] = 'A'
		}
		if verifyCleanupBAT(plan, copy, pub) == nil {
			t.Fatal("altered BAT signature accepted")
		}
		if verifyCleanupBAT(plan, cleanupTestSignPrefix(key, cleanupFixturePrefix(t, copy)), pub) == nil {
			t.Fatal("altered signed payload accepted")
		}
	})
	for _, c := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"extra command text", func(p []byte) []byte { return append(p, []byte("rem purely inert test text\r\n")...) }},
		{"duplicate frame start", func(p []byte) []byte {
			return bytes.ReplaceAll(p, []byte(cleanupPayloadBegin+cleanupCRLF), []byte(cleanupPayloadBegin+cleanupCRLF+cleanupPayloadBegin+cleanupCRLF))
		}},
		{"changed bootstrap", func(p []byte) []byte {
			return bytes.Replace(p, []byte("@echo off\r\n"), []byte("@echo off\r\nrem changed template for test\r\n"), 1)
		}},
		{"LF normalization", func(p []byte) []byte { return bytes.ReplaceAll(p, []byte(cleanupCRLF), []byte("\n")) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if verifyCleanupBAT(plan, cleanupTestSignPrefix(key, c.edit(bytes.Clone(prefix))), pub) == nil {
				t.Fatal("signed but noncanonical BAT accepted")
			}
		})
	}
	if verifyCleanupBAT(plan, append(bytes.Clone(bat), '\n'), pub) == nil {
		t.Fatal("extra signature tail accepted")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if verifyCleanupBAT(plan, bat, other) == nil {
		t.Fatal("wrong public key was accepted")
	}
}

func TestCleanupPayloadRejectsRoleSwapAndTrailingGzip(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := cleanupDecodeFrame(cleanupFixturePrefix(t, bat), cleanupPayloadBegin, cleanupPayloadEnd, cleanupPayloadLimit)
	if err != nil {
		t.Fatal(err)
	}
	_, inputs, err := cleanupRequirements(plan)
	if err != nil {
		t.Fatal(err)
	}
	files, err := cleanupReadPayload(compressed, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := cleanupReadPayload(append(bytes.Clone(compressed), 0), inputs); e == nil {
		t.Fatal("trailing gzip data accepted")
	}
	files[3].data = bytes.Replace(files[3].data, []byte(cleanupRole), []byte("unrelated-role"), 1)
	files[4].data = cleanupSig(key, files[3].data)
	z, err := cleanupPackPayload(files)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := cleanupRenderPrefix(files, z)
	if err != nil {
		t.Fatal(err)
	}
	if verifyCleanupBAT(plan, cleanupTestSignPrefix(key, prefix), pub) == nil {
		t.Fatal("wrong role accepted despite valid signature")
	}
}

func TestCleanupOneReleaseAssetAndNoteBinding(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, cleanupBatName())
	if err := os.WriteFile(path, bat, 0600); err != nil {
		t.Fatal(err)
	}
	x, err := cleanupExtraReleaseFiles(plan, path, pub)
	if err != nil || len(x) != 1 || len(plan.files) != 5 || x[0].name != cleanupBatName() ||
		x[0].digest != fmt.Sprintf("sha256:%s", cleanupSHA(bat)) {
		t.Fatalf("wrong optional asset set: count=%d error=%v", len(x), err)
	}
	notes := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notes, []byte("offline verification fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p0, err := releasePlanWithNotes(plan, notes)
	if err != nil {
		t.Fatal(err)
	}
	plan.files = append(plan.files, x...)
	p1, err := releasePlanWithNotes(plan, notes)
	if err != nil {
		t.Fatal(err)
	}
	if len(p1.files) != 6 || p0.body == p1.body {
		t.Fatal("publication identity does not bind the optional one-file BAT")
	}
}

func TestCleanupBATRequiresExactlyFivePortableReleaseFiles(t *testing.T) {
	plan, _, key := cleanupFixture(t)
	for _, name := range []string{setupAssetName(cleanupVersion), manifestName} {
		modified := plan
		modified.files = append([]releaseFile(nil), plan.files...)
		modified.files[len(modified.files)-1].name = name
		if _, err := buildCleanupBAT(modified, key); err == nil {
			t.Fatalf("unexpected or duplicate asset accepted in place of a license: %s", name)
		}
	}
}

func TestCleanupBATReportsTrustedOutcomeWithoutPausingPipes(t *testing.T) {
	plan, _, key := cleanupFixture(t)
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	prefix := cleanupFixturePrefix(t, bat)
	stage, err := cleanupDecodeFrame(prefix, cleanupStageBegin, cleanupStageEnd, cleanupStageLimit)
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(prefix, []byte(cleanupCRLF+cleanupStageBegin+cleanupCRLF))
	if start < 0 {
		t.Fatal("missing cleanup stage boundary")
	}
	for _, source := range []string{string(stage), string(prefix[:start])} {
		if !strings.Contains(source, "[Console]::IsInputRedirected") ||
			!strings.Contains(source, "[Console]::IsOutputRedirected") || !strings.Contains(source, "[Console]::ReadKey($true)") {
			t.Fatal("completion must wait on an interactive console only")
		}
	}
	for _, required := range []string{
		"Assert-ExactACL $report $false 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'",
		"Read-OrdinaryFile $report 1 65536",
		"if ($exitCode -eq 0 -and -not (Test-CleanupSuccessProfile $details)) {",
		`'\AПрофили XProxy: (удалены|не найдены)\.\r?\n'`,
		`[regex]::Matches($details,'(?im)^Профили XProxy:').Count -eq 1`,
		"Write-CleanupResult $exitCode $details",
		"Профили XProxy: (удалены|не найдены|сохранены|очистка не подтверждена)",
	} {
		if !strings.Contains(string(stage), required) {
			t.Fatalf("missing protected result branch: %q", required)
		}
	}
}
