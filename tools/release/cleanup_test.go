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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func cleanupFixture(t *testing.T) (releasePlan, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	return cleanupFixtureForVersion(t, cleanupVersion)
}

func cleanupFixtureForVersion(t *testing.T, version string) (releasePlan, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cleanupFixtureWithKey(t, version, key)
}

func cleanupFixtureWithKey(t *testing.T, version string, key ed25519.PrivateKey) (releasePlan, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub := key.Public().(ed25519.PublicKey)
	t.Cleanup(func() { clear(key) })
	exe := []byte(strings.Repeat("synthetic signed portable: --xproxy-legacy-cleanup "+cleanupAuth+"\n", 32))
	m := manifest{publisherRepo, version, "windows", "amd64", assetName(version), cleanupSHA(exe), int64(len(exe))}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := releasePlan{tag: "v" + version, commit: strings.Repeat("b", 40)}
	files := []cleanupMember{{manifestName, raw}, {signatureName, cleanupSig(key, raw)},
		{"LICENSE", []byte("license")}, {"THIRD_PARTY.md", []byte("license notes")}}
	if releaseSetupOnly(version) {
		p.localCleanupEXE = exe
		setup := setupAssetName(version)
		files = append(files, cleanupMember{setup, []byte("synthetic signed Setup")}, cleanupMember{setup + ".sig", []byte("synthetic Setup signature")})
	} else {
		files = append(files, cleanupMember{m.Asset, exe})
	}
	for _, f := range files {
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
	// Stable synthetic verification vector: randomized signatures alter the
	// stage's embedded SHA-256 text and gzip size. The real runtime always
	// enforces its encoded command limit; a separate test probes that guard.
	seed := make([]byte, ed25519.SeedSize)
	plan, pub, key := cleanupFixtureWithKey(t, cleanupVersion, ed25519.NewKeyFromSeed(seed))
	bat, err := buildCleanupBAT(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	if e := verifyCleanupBAT(plan, bat, pub); e != nil {
		t.Fatal(e)
	}
	wantOrdinary := 5
	if releaseSetupOnly(cleanupVersion) {
		wantOrdinary++
	}
	if len(plan.files) != wantOrdinary {
		t.Fatal("cleanup package changed the ordinary public artifacts")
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
	if len(files) != 5 || !bytes.Equal(files[0].data, inputs[0].data) ||
		!bytes.Equal(files[1].data, inputs[1].data) || !bytes.Equal(files[2].data, inputs[2].data) {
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
		strings.Count(expr, "'+$a+'") != 1 || strings.Count(expr, "'+$d+'") != 1 ||
		!strings.Contains(w, "$xcBatchPath.Length -gt 520") || !strings.Contains(w, "$ps.Length -gt 520") ||
		!strings.Contains(w, flags) || !strings.Contains(w, "$enc.Length -gt 28000") {
		t.Fatal("cannot prove size for the actual UAC loader and both path limits")
	}
	expr = strings.Replace(expr, "'+$a+'", strings.Repeat("A", base64Length(2*maxSourceCodeUnits)), 1)
	expr = strings.Replace(expr, "'+$d+'", strings.Repeat("A", base64Length(compressed.Len())), 1)
	exactLoader := strings.ReplaceAll(expr[1:len(expr)-1], "''", "'")
	required := base64Length(2 * len(exactLoader))
	fullCommand := required + len(flags) + maxSystemExeCodeUnits + 4 // quotes, separator, final NUL
	t.Logf("bounded UAC command: encoded loader=%d, full argv<=%d UTF-16 units, maximum 32767", required, fullCommand)
	if required > 28000 || fullCommand >= 32767 {
		t.Fatalf("could exceed elevated handoff command-line budget: encoded=%d full=%d", required, fullCommand)
	}
}

func base64Length(n int) int { return ((n + 2) / 3) * 4 }

// Runtime compression (including the signed payload hashes and source path)
// can vary by fixture; never start the historical elevated command when it
// exceeds its budget. Test the identical executable guard in isolation, before
// any ProcessStartInfo, with only synthetic text and no privilege escalation.
func TestCleanupHistoricalLoaderRefusesOversizeBeforeHandoff(t *testing.T) {
	const guard = "if($enc.Length -gt 28000 -or $ps.Length -gt 520){throw 'Cleanup handoff exceeds the safe Windows command-line size.'}"
	if !strings.Contains(cleanupWrapperSource, guard+";$st=[Diagnostics.ProcessStartInfo]::new()") {
		t.Fatal("historical runtime no longer rejects oversized arguments before constructing the process")
	}
	engine := "pwsh"
	if runtime.GOOS == "windows" && os.Getenv("XPROXY_TEST_PWSH7") != "1" {
		engine = "powershell.exe"
	}
	ps, err := exec.LookPath(engine)
	if err != nil {
		t.Skip("PowerShell unavailable")
	}
	script := `$ErrorActionPreference='Stop';
$cases=@(@{Len=27999;Path=520;Reject=$false},@{Len=28000;Path=520;Reject=$false},@{Len=28001;Path=520;Reject=$true},@{Len=28000;Path=521;Reject=$true});
foreach($c in $cases){
 $enc='A' * $c.Len; $ps='A' * $c.Path; $rejected=$false;
 try{` + guard + `}catch{if($_.Exception.Message -cne 'Cleanup handoff exceeds the safe Windows command-line size.'){throw};$rejected=$true}
 if($rejected -ne $c.Reject){throw 'Unexpected budget guard decision'}
}`
	out, err := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Fatalf("historical size guard fixture: %v / %s", err, out)
	}
}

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
	wantOrdinary := 5
	if releaseSetupOnly(cleanupVersion) {
		wantOrdinary++
	}
	if err != nil || len(x) != 1 || len(plan.files) != wantOrdinary || x[0].name != cleanupBatName() ||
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
	if len(p1.files) != len(p0.files)+1 || p0.body == p1.body {
		t.Fatal("publication identity does not bind the optional one-file BAT")
	}
}

func TestCleanupBATRequiresExactReleaseFiles(t *testing.T) {
	plan, _, key := cleanupFixture(t)
	extra := setupAssetName(cleanupVersion)
	if releaseSetupOnly(cleanupVersion) {
		extra = assetName(cleanupVersion)
	}
	for _, name := range []string{extra, manifestName} {
		modified := plan
		modified.files = append([]releaseFile(nil), plan.files...)
		modified.files[len(modified.files)-1].name = name
		if _, err := buildCleanupBAT(modified, key); err == nil {
			t.Fatalf("unexpected or duplicate asset accepted in place of a license: %s", name)
		}
	}
}

func TestSetupOnlyCleanupRequiresPrivateApplicationAndExactPublicAssets(t *testing.T) {
	const version = "0.7.31"
	plan, _, _ := cleanupFixtureForVersion(t, version)
	_, inputs, err := cleanupRequirementsForVersion(plan, version)
	if err != nil || len(inputs) != 3 || inputs[0].name != assetName(version) ||
		!bytes.Equal(inputs[0].data, plan.localCleanupEXE) {
		t.Fatalf("standalone BAT could not bind exact private payload: %v", err)
	}
	for _, corrupt := range []func(*releasePlan){
		func(p *releasePlan) { p.localCleanupEXE = nil },
		func(p *releasePlan) { p.localCleanupEXE = append(bytes.Clone(p.localCleanupEXE), '!') },
		func(p *releasePlan) {
			p.files = append(p.files, releaseFile{name: assetName(version), data: p.localCleanupEXE})
		},
		func(p *releasePlan) { p.files[len(p.files)-1].name = manifestName },
	} {
		p := plan
		p.files = append([]releaseFile(nil), p.files...)
		corrupt(&p)
		if _, _, err := cleanupRequirementsForVersion(p, version); err == nil {
			t.Fatal("accepted altered setup-only BAT inputs")
		}
	}
}

func TestCleanupBATReportsTrustedOutcomeWithoutPausing(t *testing.T) {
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
		if strings.Contains(source, "ReadKey(") || strings.Contains(source, "Wait-CleanupConsole") ||
			strings.Contains(strings.ToLower(source), "pause") {
			t.Fatal("manual cleanup must exit without waiting for any key")
		}
	}
	for _, required := range []string{
		"Assert-ExactACL $report $false $reportSDDL",
		"$reportSDDL = $fileSDDL",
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

func TestCleanupBATSelfStageRunsOnlyAfterVerifiedHelperExit(t *testing.T) {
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
	s := string(stage)
	last := -1
	for _, required := range []string{
		"$run.WaitForExit(); $exitCode = $run.ExitCode",
		"$reportHash = Get-CleanupSHA $reportBytes",
		"$exitCode = Finish-CleanupStage $exitCode $details $report {",
		"Remove-VerifiedCleanupStage $programData $stage $files $reportHash",
		"    exit $exitCode",
	} {
		i := strings.LastIndex(s, required)
		if i <= last {
			t.Fatalf("helper exit, bounded verified report, self-cleanup and exit must be ordered: %q", required)
		}
		last = i
	}
	for _, required := range []string{
		"if ($printed -ge 6) { break }",
		"[IO.Directory]::EnumerateFileSystemEntries($stage)",
		"if ($expected.Count -ne 0) { throw 'Cleanup stage changed.' }",
		"Assert-Bytes (Read-OrdinaryFile $p $f.Length $f.Length) $f.Length $f.Hash",
		"(Get-CleanupSHA (Read-OrdinaryFile $report 1 65536)) -cne $reportHash",
		"[IO.Directory]::Delete($stage,$false)",
		"Hold-CleanupAnchor ([IO.Path]::Combine($programData,'Microsoft'))",
		"$stage = [IO.Path]::Combine($programData,('XProxyCleanup-stage-'+",
	} {
		if !strings.Contains(s, required) {
			t.Fatalf("missing scoped cleanup check: %q", required)
		}
	}
	if strings.Contains(s, "[IO.Directory]::CreateDirectory($root") ||
		strings.Contains(s, "[IO.Directory]::Delete($programData") ||
		strings.Contains(s, "Remove-Item") || strings.Contains(s, "GetTempPath") {
		t.Fatal("the BAT may touch only its protected stage, never Program Files or the shared ProgramData root")
	}
}

// Run the exact orchestration and scoped deletion functions against temporary
// fixtures. Override only OS trust/read probes and console I/O. Never launch
// the BAT, any helper EXE, or any elevated command from this test.
func TestCleanupStageSelfCleanupPowerShellFixtures(t *testing.T) {
	engine := "pwsh"
	if runtime.GOOS == "windows" && os.Getenv("XPROXY_TEST_PWSH7") != "1" {
		engine = "powershell.exe"
	}
	ps, err := exec.LookPath(engine)
	if err != nil {
		t.Skip("PowerShell unavailable; run this fixture on Windows CI")
	}
	// Windows checkouts may use CRLF. Normalize only the fixture extraction,
	// exactly as cleanupRenderStage already does before shipping the script.
	stageSource := strings.ReplaceAll(cleanupStageSource, "\r\n", "\n")
	_, body, ok := strings.Cut(stageSource, "# BEGIN CLEANUP SELF STAGE\n")
	if !ok {
		t.Fatal("missing cleanup fixture start")
	}
	body, _, ok = strings.Cut(body, "# END CLEANUP SELF STAGE\n")
	if !ok {
		t.Fatal("missing cleanup fixture end")
	}
	i := strings.Index(stageSource, "function Test-CleanupSuccessProfile")
	j := strings.Index(stageSource, "function Write-CleanupResult")
	if i < 0 || j <= i {
		t.Fatal("missing real success parser")
	}
	script := `
param([string]$temp)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
` + stageSource[i:j] + body + `
function Assert-OrdinaryDirectoryTree([string]$path) {
    if (-not [IO.Directory]::Exists($path)) { throw 'missing fixture directory' }
}
function Assert-CleanupParents([string]$path) { }
function Assert-ExactACL([string]$path,[bool]$dir,[string]$sddl) { }
function Get-CleanupSHA([byte[]]$data) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($data)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-OrdinaryFile([string]$path,[long]$min,[long]$max) {
    $b = [IO.File]::ReadAllBytes($path)
    if ($b.Length -lt $min -or $b.Length -gt $max) { throw 'invalid fixture size' }
    return ,$b
}
function Assert-Bytes([byte[]]$data,[long]$length,[string]$hash) {
    if ($data.Length -ne $length -or (Get-CleanupSHA $data) -cne $hash) { throw 'different fixture bytes' }
}
function Write-CleanupResult([int]$status,[string]$detail) { $script:summaryPrinted = $true }
function Write-CleanupLine([string]$line) { }
function Assert-Fixture([bool]$good,[string]$message) { if (-not $good) { throw $message } }

foreach ($case in @('ok','shared-root','worker-failed','fake-success','duplicate-profile','reboot-pending','unexpected','changed-member','changed-report')) {
    $root = [IO.Path]::Combine($temp,$case)
    $stage = [IO.Path]::Combine($root,'XProxyCleanup-stage-00000000000000000000000000000001')
    [void][IO.Directory]::CreateDirectory($stage)
    $report = [IO.Path]::Combine($stage,'cleanup-report.txt')
    $payload = [Text.Encoding]::UTF8.GetBytes('inert test file')
    $hash = Get-CleanupSHA $payload
    $files = @(foreach ($name in @('XProxyCleanup.exe','xproxy-update-windows-amd64.json','xproxy-update-windows-amd64.json.sig',
        'xproxy-cleanup-authorization-windows-amd64.json','xproxy-cleanup-authorization-windows-amd64.json.sig')) {
        [IO.File]::WriteAllBytes([IO.Path]::Combine($stage,$name),$payload)
        @{Target=$name;Length=$payload.Length;Hash=$hash}
    })
    $details = "Профили XProxy: удалены.$([char]10)"
    if ($case -eq 'fake-success') { $details = "Профили XProxy: сохранены.$([char]10)" }
    if ($case -eq 'duplicate-profile') { $details += $details }
    if ($case -eq 'reboot-pending') { $details += 'Для завершения поставщик запросил перезагрузку. Сам очиститель не запускает перезагрузку.' + [char]10 }
    [IO.File]::WriteAllText($report,$details)
    $reportHash = Get-CleanupSHA ([IO.File]::ReadAllBytes($report))
    if ($case -eq 'unexpected') { [IO.File]::WriteAllText([IO.Path]::Combine($stage,'unknown.txt'),'unrelated') }
    if ($case -eq 'changed-member') { [IO.File]::WriteAllText([IO.Path]::Combine($stage,'XProxyCleanup.exe'),'modified') }
    if ($case -eq 'changed-report') { [IO.File]::AppendAllText($report,'modified') }
    if ($case -eq 'shared-root') {
        $other = [IO.Path]::Combine($root,'XProxyCleanup-stage-00000000000000000000000000000002')
        [void][IO.Directory]::CreateDirectory($other)
        [IO.File]::WriteAllText([IO.Path]::Combine($other,'cleanup-report.txt'),'prior report')
    }
    $script:summaryPrinted = $false
    $script:attempts = 0
    $rc = 0
    if ($case -eq 'worker-failed') { $rc = 2 }
    $rc = Finish-CleanupStage $rc $details $report {
        Assert-Fixture $script:summaryPrinted 'attempted before immutable summary'
        $script:attempts++
        Remove-VerifiedCleanupStage $root $stage $files $reportHash 'd' 'f' 'r'
    }
    if ($case -eq 'ok' -or $case -eq 'shared-root') {
        Assert-Fixture ($rc -eq 0 -and $script:attempts -eq 1 -and -not [IO.Directory]::Exists($stage)) ('success '+$case)
        Assert-Fixture ([IO.Directory]::Exists($root)) ('shared root retention '+$case)
        if ($case -eq 'shared-root') {
            Assert-Fixture ([IO.File]::ReadAllText([IO.Path]::Combine($other,'cleanup-report.txt')) -ceq 'prior report') 'prior report modified'
        }
    } else {
        $wantAttempts = 0
        if ($case -in @('unexpected','changed-member','changed-report')) { $wantAttempts = 1 }
        Assert-Fixture ($rc -ne 0 -and $script:attempts -eq $wantAttempts -and [IO.Directory]::Exists($stage)) ('refusal '+$case)
        Assert-Fixture ([IO.File]::Exists($report)) ('report removed after failure '+$case)
        foreach ($f in $files) {
            Assert-Fixture ([IO.File]::Exists([IO.Path]::Combine($stage,$f.Target))) ('artifact removed after failed preflight '+$case)
        }
    }
}
`
	fixture := t.TempDir()
	path := filepath.Join(fixture, "fixture.ps1")
	if err := os.WriteFile(path, append([]byte{0xef, 0xbb, 0xbf}, []byte(script)...), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", path, fixture).CombinedOutput()
	if err != nil {
		t.Fatalf("PowerShell synthetic cleanup fixtures: %v\n%s", err, out)
	}
}
