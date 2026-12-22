package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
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
		{setupAssetName(cleanupVersion), []byte("verified setup fixture")},
		{setupAssetName(cleanupVersion) + ".sig", []byte("verified setup proof fixture")},
	} {
		p.files = append(p.files, releaseFile{f.name, f.data, "sha256:" + cleanupSHA(f.data)})
	}
	return p, pub, key
}

func cleanupFixtureZip(t *testing.T, data []byte) []cleanupMember {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var files []cleanupMember
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, e := io.ReadAll(r)
		if e = errors.Join(e, r.Close()); e != nil {
			t.Fatal(e)
		}
		files = append(files, cleanupMember{f.Name, b})
	}
	return files
}

func cleanupZipFixture(t *testing.T, m []cleanupMember) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range m {
		p, err := w.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestCleanupPackagePreservesUpdaterAndPinsAllInputs(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	archive, proof, sum, err := buildCleanupBundle(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	if e := verifyCleanupBundle(plan, archive, proof, sum, pub); e != nil {
		t.Fatal(e)
	}
	if len(plan.files) != 7 {
		t.Fatal("cleanup package changed the ordinary seven artifacts")
	}
	items := cleanupFixtureZip(t, archive)
	m := map[string][]byte{}
	for _, f := range items {
		m[f.name] = f.data
	}
	if len(m) != 8 || !bytes.Equal(m[assetName(cleanupVersion)], plan.files[0].data) ||
		!bytes.Equal(m[manifestName], plan.files[1].data) || !bytes.Equal(m[signatureName], plan.files[2].data) {
		t.Fatal("ZIP does not contain exact standard portable files")
	}
	var role cleanupRoleAuthorization
	if e := json.Unmarshal(m[cleanupAuth], &role); e != nil || role.Format != 1 || role.Repo != publisherRepo ||
		role.Version != cleanupVersion || role.Role != cleanupRole || role.Exe != cleanupExe ||
		role.SHA256 != cleanupSHA(m[assetName(cleanupVersion)]) || !verifyCleanupSig(pub, m[cleanupAuth+".sig"], m[cleanupAuth]) {
		t.Fatal("cleanup role not bound to exact standard portable bytes")
	}
	stage, bat := string(m[cleanupStage]), string(m[cleanupBat])
	for _, f := range []string{assetName(cleanupVersion), manifestName, signatureName, cleanupAuth, cleanupAuth + ".sig"} {
		if !strings.Contains(stage, cleanupSHA(m[f])) {
			t.Fatalf("stage does not pin %s", f)
		}
	}
	if strings.Contains(stage, "@@XPROXY_") || strings.Contains(bat, "@@XPROXY_") ||
		!strings.Contains(bat, cleanupSHA(m[cleanupStage])) || !strings.Contains(bat, "-EncodedCommand") ||
		strings.Contains(bat, " -File ") || strings.Contains(stage, "https://") || strings.Contains(bat, "https://") {
		t.Fatal("wrapper must authenticate the stage and use no mutable elevated -File or download")
	}
	if !strings.Contains(stage, "[IO.FileMode]::CreateNew") || !strings.Contains(stage, "'--xproxy-legacy-cleanup'") ||
		!strings.Contains(stage, "GetFileInformationByHandle") || !strings.Contains(stage, "UseShellExecute = $false") || strings.Contains(stage, "Start-Process") {
		t.Fatal("missing protected file/handoff gates")
	}
	// Bound the UTF-16LE/Base64/gzip handoff independently against Win32's
	// command-line size, including a reasonably long extracted source path.
	var compressed bytes.Buffer
	g := gzip.NewWriter(&compressed)
	if _, err := g.Write(m[cleanupStage]); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	const loaderAndLongSourceSize = 4200 // decoded PowerShell ASCII characters
	compressedBase64 := ((compressed.Len() + 2) / 3) * 4
	required := ((2*(compressedBase64+loaderAndLongSourceSize) + 2) / 3) * 4
	if required > 28000 {
		t.Fatalf("could exceed elevated handoff command-line budget: %d", required)
	}
}

func TestCleanupZipAndRoleRejectChangedFixtures(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	archive, proof, sum, err := buildCleanupBundle(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		edit func([]cleanupMember) []cleanupMember
	}{
		{"duplicates", func(x []cleanupMember) []cleanupMember { x[1] = x[0]; return x }},
		{"traversal name", func(x []cleanupMember) []cleanupMember { x[6].name = "../" + x[6].name; return x }},
		{"repack changed script", func(x []cleanupMember) []cleanupMember {
			for i := range x {
				if x[i].name == cleanupStage {
					x[i].data = append(x[i].data, []byte("\n# fixture only\n")...)
				}
			}
			return x
		}},
		{"wrong role", func(x []cleanupMember) []cleanupMember {
			for i := range x {
				if x[i].name == cleanupAuth {
					x[i].data = bytes.ReplaceAll(x[i].data, []byte(cleanupRole), []byte("unrelated-role"))
				}
			}
			return x
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			test := cleanupZipFixture(t, c.edit(cleanupFixtureZip(t, archive)))
			if verifyCleanupBundle(plan, test, cleanupSig(key, cleanupZipSignaturePayload(test)), cleanupChecksum(test), pub) == nil {
				t.Fatal("wrong authenticated fixture was accepted")
			}
		})
	}
	if verifyCleanupBundle(plan, archive, proof, append(sum, 'x'), pub) == nil {
		t.Fatal("changed checksum was accepted")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if verifyCleanupBundle(plan, archive, proof, sum, other) == nil {
		t.Fatal("wrong public key was accepted")
	}
}

func TestCleanupPackageExtraReleaseAssetListAndNoteBinding(t *testing.T) {
	plan, pub, key := cleanupFixture(t)
	archive, proof, sum, err := buildCleanupBundle(plan, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, cleanupZipName())
	for p, b := range map[string][]byte{path: archive, path + ".sig": proof, path + ".sha256": sum} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	x, err := cleanupExtraReleaseFiles(plan, path, pub)
	if err != nil || len(x) != 3 || len(plan.files) != 7 {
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
	if len(p1.files) != 10 || p0.body == p1.body {
		t.Fatal("publication identity does not bind optional cleanup files")
	}
}
