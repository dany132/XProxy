// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleaseGoVersionPolicy(t *testing.T) {
	for _, good := range []string{"go1.27.5", "go1.27.6", "go1.28.0", "go2.0.1"} {
		if err := releaseCheckGoVersion(good); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
		if err := releaseCheckGoOutput("go version " + good + " windows/amd64\r\n"); err != nil {
			t.Errorf("%s output refused: %v", good, err)
		}
	}
	for _, bad := range []string{"go1", "go1.27", "go1.27.4", "go1.26.12", "go1.27rc1", "go1.28rc1", "go1.27.5-custom", "go01.27.5", "go1.027.5", "go1.27.05", "devel go1.29-abc", "bad"} {
		if err := releaseCheckGoVersion(bad); err == nil {
			t.Errorf("accepted unsupported Go version %q", bad)
		}
	}
	for _, bad := range []string{"", "unknown compiler", "go version go1.28rc1 windows/amd64", "prefix go version go1.27.5 windows/amd64", "go version go1.27.5 windows/amd64\nextra"} {
		if err := releaseCheckGoOutput(bad); err == nil {
			t.Errorf("accepted unverifiable compiler output %q", bad)
		}
	}
}

func TestReleaseRefusesOldCompilerBeforeBuilding(t *testing.T) {
	// Compile an inert native mock compiler with the actual current Go. Its
	// 'version' result claims an obsolete release; any build invocation writes
	// a marker. No production XProxy build or system profile is involved.
	g := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		g += ".exe"
	}
	tmp := t.TempDir()
	fake := filepath.Join(tmp, "fake-go")
	if runtime.GOOS == "windows" {
		fake += ".exe"
	}
	marker := filepath.Join(tmp, "invoked-build")
	source := filepath.Join(tmp, "mock.go")
	writeFixture(t, source, []byte(`package main
import("fmt";"os";"path/filepath")
func main(){if len(os.Args)==2 && os.Args[1]=="version"{fmt.Println("go version go1.27.4 windows/amd64");return};exe,_:=os.Executable();_ = os.WriteFile(filepath.Join(filepath.Dir(exe),"invoked-build"),[]byte("unexpected"),0600);os.Exit(9)}`))
	c := exec.Command(g, "build", "-trimpath", "-buildvcs=false", "-o", fake, source)
	c.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if raw, err := c.CombinedOutput(); err != nil {
		t.Fatalf("fixture compiler: %v %s", err, raw)
	}
	s := createPortablePublisherStage(t)
	writeFixture(t, filepath.Join(s, "app_version.go"), []byte("package main\nconst appVersion = \"0.7.45\"\n"))
	d := filepath.Join(tmp, "output")
	var out bytes.Buffer
	err := run([]string{"build", "-source", s, "-out", d, "-repo", publisherRepo, "-go", fake}, &out)
	if err == nil || !strings.Contains(err.Error(), "release requires stable Go 1.27.5") {
		t.Fatalf("wrong result for old compiler: %v", err)
	}
	for _, p := range []string{marker, d} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatalf("obsolete compiler touched %s", filepath.Base(p))
		}
	}
}

func TestReleaseEnvironmentRejectsInheritedToolchainAndHelpers(t *testing.T) {
	input := []string{"GOROOT=foreign", "GOTOOLDIR=foreign", "gocacheprog=unexpected-helper", "GoAuth=unexpected-command", "GOPACKAGESDRIVER=unexpected-driver", "GOFIPS140=unexpected-mode", "GOPRIVATE=unexpected-domain", "GONOPROXY=unexpected-domain", "GONOSUMDB=unexpected-domain", "GOINSECURE=unexpected-domain", "GoToolchain=auto", "GOPROXY=unexpected-mirror", "GOFLAGS=-toolexec bad", "GOCACHE=private-cache", "GOMODCACHE=private-mod", "GOPATH=private-home", "TEMP=private-temp"}
	result := map[string]string{}
	for _, v := range isolatedBuildEnv(input) {
		k, value, _ := strings.Cut(v, "=")
		k = strings.ToUpper(k)
		if _, exists := result[k]; exists {
			t.Fatalf("duplicate env %s", k)
		}
		result[k] = value
	}
	for _, k := range []string{"GOROOT", "GOTOOLDIR", "GOCACHEPROG", "GOAUTH", "GOPACKAGESDRIVER", "GOFIPS140", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOINSECURE"} {
		if _, exists := result[k]; exists {
			t.Fatalf("inherited override %s", k)
		}
	}
	for k, want := range map[string]string{"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOENV": "off", "GOWORK": "off", "GOFLAGS": "", "GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOCACHE": "private-cache", "GOMODCACHE": "private-mod", "GOPATH": "private-home", "TEMP": "private-temp"} {
		if got, exists := result[k]; !exists || got != want {
			t.Fatalf("%s=%q, want %q", k, got, want)
		}
	}
	if _, err := releaseCheckedCompiler("go", t.TempDir()); err == nil {
		t.Fatal("release accepted implicit PATH compiler")
	}
}
