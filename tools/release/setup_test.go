package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xproxy/internal/setupbundle"
)

func TestSetupPublisherRequiresWholeSignedArtifactAndExactPayload(t *testing.T) {
	s, d := createPublisherStage(t), t.TempDir()
	version := "0.7.21"
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(priv)
	writeFixture(t, filepath.Join(s, "app_version.go"), []byte("package main\nconst appVersion = \""+version+"\"\n"))
	writeFixture(t, filepath.Join(s, "tools", "release", "setup.go"), []byte("package main\n"))
	notes := filepath.Join(t.TempDir(), "notes")
	writeFixture(t, notes, []byte("Installer fixture.\n"))
	src := filepath.Join(t.TempDir(), "harmless.go")
	writeFixture(t, src, []byte("package main\nfunc main(){println(\""+publisherRepo+"\",\""+hex.EncodeToString(pub)+"\",\""+version+"\")}"))
	compiler := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		compiler += ".exe"
	}
	exePath := filepath.Join(d, assetName(version))
	cmd := exec.Command(compiler, "build", "-ldflags", "-H windowsgui", "-o", exePath, src)
	cmd.Env = isolatedBuildEnv(os.Environ())
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("fixture PE: %v: %s", e, out)
	}
	exe, e := os.ReadFile(exePath)
	if e != nil {
		t.Fatal(e)
	}
	m, proof, e := signExecutable(exePath, publisherRepo, version, priv)
	if e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(d, manifestName), m)
	writeFixture(t, filepath.Join(d, signatureName), proof)
	for _, n := range []string{"LICENSE", "THIRD_PARTY.md"} {
		b, e := os.ReadFile(filepath.Join(s, n))
		if e != nil {
			t.Fatal(e)
		}
		writeFixture(t, filepath.Join(d, n), b)
	}
	if _, e := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); e == nil {
		t.Fatal("signed portable-only release accepted from new source")
	}
	makeSetup := func(payload []byte) []byte {
		t.Helper()
		var result bytes.Buffer
		if e := setupbundle.Write(&result, bytes.NewReader(exe), bytes.NewReader(payload), int64(len(exe)), int64(len(payload)), m, proof); e != nil {
			t.Fatal(e)
		}
		return result.Bytes()
	}
	setup := makeSetup(exe)
	p := filepath.Join(d, setupAssetName(version))
	writeFixture(t, p, setup)
	writeFixture(t, p+".sig", []byte(hex.EncodeToString(ed25519.Sign(priv, setupSignaturePayload(publisherRepo, version, setup)))+"\n"))
	if plan, e := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); e != nil || len(plan.files) != 7 {
		t.Fatalf("valid published bundle: %d / %v", len(plan.files), e)
	}
	setup[1024] ^= 1
	writeFixture(t, p, setup)
	if _, e := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); e == nil {
		t.Fatal("tampered Setup stub accepted")
	}
	other := bytes.Clone(exe)
	other[1024] ^= 1
	setup = makeSetup(other)
	writeFixture(t, p, setup)
	writeFixture(t, p+".sig", []byte(hex.EncodeToString(ed25519.Sign(priv, setupSignaturePayload(publisherRepo, version, setup)))+"\n"))
	if _, e := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); e == nil {
		t.Fatal("wrong signed embedded app accepted")
	}
}

// This invokes the same offline build and publisher check used for a real
// release, with an ephemeral key and a new temp output folder.
func TestSetupOfflineReleaseBuild(t *testing.T) {
	if os.Getenv("XPROXY_TEST_SETUP_BUILD") != "1" {
		t.Skip("set XPROXY_TEST_SETUP_BUILD=1 to compile two real Windows PE fixtures")
	}
	s, e := filepath.Abs(filepath.Join("..", ".."))
	if e != nil {
		t.Fatal(e)
	}
	stage := t.TempDir()
	list, e := os.ReadFile(filepath.Join(s, "tools", "release", "source-files.txt"))
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range strings.Split(strings.ReplaceAll(string(list), "\r\n", "\n"), "\n") {
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		b, e := os.ReadFile(filepath.Join(s, filepath.FromSlash(name)))
		if e != nil {
			t.Fatal(e)
		}
		dst := filepath.Join(stage, filepath.FromSlash(name))
		if e := os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
			t.Fatal(e)
		}
		writeFixture(t, dst, b)
	}
	if blobs, e := stagedBlobs(stage); e != nil || len(blobs) < 2 {
		t.Fatalf("real public-source allowlist: %d / %v", len(blobs), e)
	}
	foreignPath := filepath.Join(stage, "internal", "unexpected")
	if err := os.Mkdir(foreignPath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := stagedBlobs(stage); err == nil {
		t.Fatal("publisher accepted directory outside the exact internal allowlist")
	}
	if err := os.Remove(foreignPath); err != nil {
		t.Fatal(err)
	}
	s = stage
	d := filepath.Join(t.TempDir(), "dist")
	k := filepath.Join(t.TempDir(), "fixture-key-path")
	writeFixture(t, k, []byte("path only; test key is held in memory"))
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(priv)
	compiler := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		compiler += ".exe"
	}
	var log bytes.Buffer
	if e := buildAndSign(s, d, publisherRepo, compiler, k, priv, &log); e != nil {
		t.Fatalf("real release build: %v: %s", e, log.Bytes())
	}
	notes := filepath.Join(t.TempDir(), "notes")
	writeFixture(t, notes, []byte("Build entry point test.\n"))
	if plan, e := signedReleasePlan(s, d, fixtureCommitSHA, notes, pub); e != nil || len(plan.files) != 7 {
		t.Fatalf("real release publisher: %d / %v", len(plan.files), e)
	}
}
