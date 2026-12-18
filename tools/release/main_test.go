package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"debug/pe"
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

func TestReleaseContract(t *testing.T) {
	if !validRepo("dany132/XProxy") || !canonicalVersion.MatchString("0.7.2-preview.13") {
		t.Fatal("canonical preview rejected")
	}
	for _, s := range []string{"dany132//XProxy", "dany132/..", "dany132/XProxy.git", "example.test/x y", "dany132:pass/XProxy"} {
		if validRepo(s) {
			t.Errorf("accepted repo %s", s)
		}
	}
	for _, s := range []string{"v0.7.2", "0.7.2-preview.00", "0.7.2-rc.3", "00.7.2", "0.7.2-preview.-3", "0.7.2.3"} {
		if canonicalVersion.MatchString(s) {
			t.Errorf("accepted version %s", s)
		}
	}
}

func TestReleaseDPAPISeedRoundTrip(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI only")
	}
	b := make([]byte, ed25519.SeedSize)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	c, e := protectSeed(b, true)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(c), string(b)) {
		t.Fatal("plaintext seed in key file")
	}
	path := filepath.Join(t.TempDir(), "fixture.dpapi")
	if e = writeNew(path, c); e != nil {
		t.Fatal(e)
	}
	key, e := readKey(path)
	if e != nil || !ed25519.NewKeyFromSeed(b).Equal(key) {
		t.Fatalf("DPAPI roundtrip failed: %v", e)
	}
	if e = writeNew(path, b); e == nil {
		t.Fatal("key was overwritten")
	}
}

func TestReleaseSigningWireFormat(t *testing.T) {
	// Build a harmless fixture to verify real PE format.
	dir := t.TempDir()
	source := filepath.Join(dir, "fixture.go")
	if e := os.WriteFile(source, []byte("package main\nfunc main(){}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, assetName("0.7.2-preview.13"))
	g := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		g += ".exe"
	}
	c := exec.Command(g, "build", "-ldflags", "-H windowsgui", "-o", file, source)
	c.Env = isolatedBuildEnv(os.Environ())
	if b, e := c.CombinedOutput(); e != nil {
		t.Fatalf("fixture build: %v: %s", e, b)
	}
	f, e := pe.Open(file)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	pub, pvt, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	raw, sig, e := signExecutable(file, "dany132/XProxy", "0.7.2-preview.13", pvt)
	if e != nil {
		t.Fatal(e)
	}
	var m manifest
	if e = json.Unmarshal(raw, &m); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(file)
	if e != nil || m.Repo != "dany132/XProxy" || m.Version != "0.7.2-preview.13" || m.OS != "windows" || m.Arch != "amd64" || m.Size != st.Size() || len(m.SHA256) != 64 || m.Asset != filepath.Base(file) {
		t.Fatalf("bad manifest: %+v %v", m, e)
	}
	decoded, e := hex.DecodeString(strings.TrimSpace(string(sig)))
	if e != nil || !ed25519.Verify(pub, raw, decoded) || ed25519.Verify(pub, append(raw, '\n'), decoded) {
		t.Fatalf("detached signature mismatch: %v", e)
	}
	if _, _, e = signExecutable(file, "dany132/XProxy", "0.7.2-preview.14", pvt); e == nil {
		t.Fatal("renaming does not change underlying version")
	}
	if got := fmt.Sprint(manifestName, " ", signatureName); got != "xproxy-update-windows-amd64.json xproxy-update-windows-amd64.json.sig" {
		t.Fatal(got)
	}
}
