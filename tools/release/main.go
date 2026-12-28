// SPDX-License-Identifier: MIT

// Command release builds XProxy artifacts offline and can publish them to GitHub.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const manifestName = "xproxy-update-windows-amd64.json"
const signatureName = manifestName + ".sig"
const maxExeSize = 96 << 20

var canonicalVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-preview\.[1-9][0-9]{0,8})?$`)
var versionDeclaration = regexp.MustCompile(`(?m)^const appVersion = "([^"\r\n]+)"\r?$`)
var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

type manifest struct {
	Repo    string `json:"repo"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Asset   string `json:"asset"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: release keygen|pubkey|build|cleanup-package|check-auth|publish [flags]")
	}
	cmd := args[0]
	if cmd == "check-auth" || cmd == "publish" {
		return runPublisher(args, out, nil, readPublisherCredential)
	}
	if cmd == "cleanup-package" {
		return runCleanupPackage(args[1:], out)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	key := fs.String("key", "", "DPAPI key file outside the source and build folders")
	var source, dist, repo, goTool *string
	if cmd == "build" {
		source = fs.String("source", ".", "clean audited XProxy source directory")
		dist = fs.String("out", "", "new release output directory outside source")
		repo = fs.String("repo", "", "canonical GitHub owner/repository")
		goTool = fs.String("go", "", "explicit absolute path to the verified local Go compiler")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("supply named options only")
	}
	if cmd == "build" {
		version, e := releaseSourceVersion(*source)
		if e != nil {
			return e
		}
		if releaseGitHubPortable(version) {
			if *key != "" {
				return errors.New("portable GitHub releases no longer use a private signing key; omit -key")
			}
			return buildGitHubPortable(*source, *dist, *repo, *goTool, out)
		}
	}
	if *key == "" {
		return errors.New("supply an explicit -key path for historical signed release commands")
	}
	k, err := filepath.Abs(*key)
	if err != nil {
		return err
	}
	switch cmd {
	case "keygen":
		wd, e := os.Getwd()
		if e != nil {
			return e
		}
		if containsPath(wd, k) {
			return errors.New("the private key must be stored outside the current folder")
		}
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		defer clear(priv)
		seed := priv.Seed()
		defer clear(seed)
		blob, e := protectSeed(seed, true)
		if e != nil {
			return e
		}
		if e = writeNew(k, blob); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, hex.EncodeToString(pub))
		return e
	case "pubkey", "build":
		priv, e := readKey(k)
		if e != nil {
			return e
		}
		defer clear(priv)
		pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
		if cmd == "pubkey" {
			_, e = fmt.Fprintln(out, pub)
			return e
		}
		return buildAndSign(*source, *dist, *repo, *goTool, k, priv, out)
	default:
		return errors.New("unknown release command")
	}
}

func containsPath(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func readKey(path string) (ed25519.PrivateKey, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 65536 {
		return nil, errors.New("invalid or oversized signing key file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	seed, e := protectSeed(b, false)
	if e != nil {
		return nil, e
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid decrypted Ed25519 seed length")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func writeNew(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	ok = true
	return nil
}

// Keep the published 0.7.25–0.7.30 artifact contract unchanged.
func releasePortableOnly(version string) bool {
	return releaseAtLeast(version, 25) && !releaseAtLeast(version, 31)
}

// In 0.7.31–0.7.33 the inner application is the signed update/cleanup payload,
// exposed publicly only inside the Setup bundle.
func releaseSetupOnly(version string) bool {
	return releaseAtLeast(version, 31) && !releaseGitHubPortable(version)
}

func releaseAtLeast(version string, patchFloor int) bool {
	if !canonicalVersion.MatchString(version) {
		return false
	}
	stable, _, _ := strings.Cut(version, "-preview.")
	var major, minor, patch int
	n, _ := fmt.Sscanf(stable, "%d.%d.%d", &major, &minor, &patch)
	return n == 3 && (major > 0 || minor > 7 || minor == 7 && patch >= patchFloor)
}

func buildAndSign(source, outDir, repo, goTool, key string, priv ed25519.PrivateKey, out io.Writer) error {
	if !validRepo(repo) || outDir == "" {
		return errors.New("set canonical -repo owner/name and -out to a new directory")
	}
	s, e := filepath.Abs(source)
	if e != nil {
		return e
	}
	s, e = filepath.EvalSymlinks(s)
	if e != nil {
		return e
	}
	d, e := filepath.Abs(outDir)
	if e != nil {
		return e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(d))
	if e != nil {
		return e
	}
	d = filepath.Join(parent, filepath.Base(d))
	keyReal, e := filepath.EvalSymlinks(key)
	if e != nil {
		return e
	}
	if containsPath(s, d) || containsPath(s, keyReal) || containsPath(d, keyReal) {
		return errors.New("output and signing key must be outside source; never put the key beside release files")
	}
	if _, e = os.Lstat(d); !os.IsNotExist(e) {
		return errors.New("release output must not already exist")
	}
	b, e := os.ReadFile(filepath.Join(s, "app_version.go"))
	if e != nil {
		return e
	}
	ms := versionDeclaration.FindAllSubmatch(b, -1)
	if len(ms) != 1 || !canonicalVersion.Match(ms[0][1]) {
		return errors.New("invalid appVersion in source")
	}
	version := string(ms[0][1])
	if releaseGitHubPortable(version) {
		return errors.New("current portable releases must use the keyless GitHub build")
	}
	goTool, e = releaseCheckedCompiler(goTool, s)
	if e != nil {
		return e
	}
	asset := assetName(version)
	stage, e := os.MkdirTemp(parent, ".xproxy-release-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	exe := filepath.Join(stage, asset)
	pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	ld := "-H windowsgui -s -w -X main.appUpdateRepo=" + repo + " -X main.appUpdatePublicKey=" + pub
	c := exec.Command(goTool, "build", "-tags", "public_release", "-trimpath", "-buildvcs=false", "-ldflags", ld, "-o", exe, ".")
	c.Dir = s
	c.Stdout = out
	c.Stderr = os.Stderr
	c.Env = isolatedBuildEnv(os.Environ())
	if e = c.Run(); e != nil {
		return fmt.Errorf("Windows x64 build: %w", e)
	}
	// Confirm that the linker parameters actually bound the binary. The app
	// uses both as live variables, so the exact ASCII public values appear.
	data, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	if !strings.Contains(string(data), repo) || !strings.Contains(string(data), pub) || !strings.Contains(string(data), version) {
		return errors.New("executable is missing its GitHub repository, public update key or application version")
	}
	raw, sig, e := signExecutable(exe, repo, version, priv)
	if e != nil {
		return e
	}
	if e = writeNew(filepath.Join(stage, manifestName), raw); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(stage, signatureName), sig); e != nil {
		return e
	}
	for _, name := range []string{"LICENSE", "THIRD_PARTY.md"} {
		b, e = os.ReadFile(filepath.Join(s, name))
		if e != nil {
			return e
		}
		if e = writeNew(filepath.Join(stage, name), b); e != nil {
			return e
		}
	}
	if !releasePortableOnly(version) {
		if e = buildSetup(stage, s, goTool, ld, repo, version, exe, raw, sig, priv, out); e != nil {
			return e
		}
	}
	if e = os.Rename(stage, d); e != nil {
		return e
	}
	fmt.Fprintf(out, "Windows x64 v%s: %s\nPublic signing key: %s\n", version, d, pub)
	return nil
}

func isolatedBuildEnv(env []string) []string {
	set := map[string]string{"GOOS": "windows", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0", "GOFLAGS": "", "GOENV": "off", "GOTOOLCHAIN": "local", "GOWORK": "off", "GOPROXY": "off", "GOSUMDB": "off", "GOEXPERIMENT": "", "GODEBUG": ""}
	// Do not let a caller's environment redirect the checked executable to
	// another toolchain tree, an external cache provider/authentication helper,
	// or custom Go package discovery/network policy. The trusted caller may
	// select its private GOCACHE/GOPATH/GOMODCACHE/TEMP directories.
	drop := map[string]bool{"GOROOT": true, "GOTOOLDIR": true, "GOCACHEPROG": true, "GOAUTH": true, "GOPACKAGESDRIVER": true, "GOFIPS140": true, "GOPRIVATE": true, "GONOPROXY": true, "GONOSUMDB": true, "GOINSECURE": true}
	out := make([]string, 0, len(env)+len(set))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if _, ok := set[key]; !ok && !drop[key] {
			out = append(out, entry)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

func validRepo(repo string) bool {
	if !repoName.MatchString(repo) {
		return false
	}
	_, name, _ := strings.Cut(repo, "/")
	return name != "." && name != ".." && !strings.HasSuffix(strings.ToLower(name), ".git")
}
func assetName(version string) string { return "XProxy-" + version + "-x64.exe" }

func signExecutable(path, repo, version string, private ed25519.PrivateKey) ([]byte, []byte, error) {
	if !validRepo(repo) || !canonicalVersion.MatchString(version) || filepath.Base(path) != assetName(version) || len(private) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid release identity, executable name or Ed25519 key")
	}
	info, e := os.Lstat(path)
	if e != nil {
		return nil, nil, e
	}
	if !info.Mode().IsRegular() || info.Size() < 1024 || info.Size() > maxExeSize {
		return nil, nil, errors.New("executable size/type outside bounds")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	p, e := pe.NewFile(f)
	if e != nil {
		return nil, nil, e
	}
	if p.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return nil, nil, errors.New("release executable must be native Windows amd64")
	}
	if h, ok := p.OptionalHeader.(*pe.OptionalHeader64); !ok || h.Subsystem != 2 {
		return nil, nil, errors.New("release executable must be a Windows GUI PE")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxExeSize+1))
	if e != nil {
		return nil, nil, e
	}
	if n != info.Size() {
		return nil, nil, errors.New("executable changed during signing")
	}
	obj := manifest{repo, version, "windows", "amd64", filepath.Base(path), hex.EncodeToString(h.Sum(nil)), n}
	raw, e := json.MarshalIndent(obj, "", "  ")
	if e != nil {
		return nil, nil, e
	}
	raw = append(raw, '\n')
	sig := append([]byte(hex.EncodeToString(ed25519.Sign(private, raw))), '\n')
	return raw, sig, nil
}
