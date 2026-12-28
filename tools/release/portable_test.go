// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGitHubPortableReleasePolicy(t *testing.T) {
	for version, want := range map[string]bool{
		"0.7.30": false, "0.7.31": false, "0.7.32": false, "0.7.33": false,
		"0.7.34": true, "0.7.34-preview.1": true, "0.8.0": true, "1.0.0": true, "bad": false,
	} {
		if got := releaseGitHubPortable(version); got != want {
			t.Errorf("%s GitHub portable=%t, want %t", version, got, want)
		}
		if want && (releaseSetupOnly(version) || releasePortableOnly(version)) {
			t.Fatalf("%s still uses historical signed contract", version)
		}
	}
}

func createPortablePublisherStage(t *testing.T) string {
	t.Helper()
	s := createPublisherStage(t)
	writeFixture(t, filepath.Join(s, "app_version.go"), []byte("package main\nconst appVersion = \"0.7.34\"\n"))
	writeFixture(t, filepath.Join(s, "go.mod"), []byte("module xproxyportablefixture\n\ngo 1.24\n"))
	writeFixture(t, filepath.Join(s, "main.go"), []byte(`package main
import _ "embed"
//go:embed LICENSE
var license string
//go:embed THIRD_PARTY.md
var notices string
var appUpdateRepo string
var appUpdatePublicKey string
func main(){println(appVersion, appUpdateRepo, appUpdatePublicKey, license, notices)}
`))
	writeFixture(t, filepath.Join(s, "tools/release/source-files.txt"), []byte("app_version.go\ngo.mod\nmain.go\nLICENSE\nTHIRD_PARTY.md\ntools/release/source-files.txt\n"))
	return s
}

func TestKeylessPortableBuildAndPublishPlan(t *testing.T) {
	version := "0.7.34"
	compiler := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		compiler += ".exe"
	}
	s := createPortablePublisherStage(t)
	d := filepath.Join(t.TempDir(), "dist")
	notes := filepath.Join(t.TempDir(), "notes")
	writeFixture(t, notes, []byte("Portable release test.\n"))
	var out bytes.Buffer
	// This is the actual CLI entry point. Merely requiring -key would fail on
	// Linux, where Windows DPAPI isn't available.
	args := []string{"build", "-source", s, "-out", d, "-repo", publisherRepo, "-go", compiler}
	if err := run(args, &out); err != nil {
		t.Fatalf("keyless build failed: %v / %s", err, out.String())
	}
	entries, err := os.ReadDir(d)
	name := assetName(version)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("expected exactly one EXE, got %v / %v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(d, name))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := portableExecutable(s, data, version)
	if err != nil || !strings.Contains(out.String(), "SHA-256: "+digest) {
		t.Fatalf("compiled binary invalid or digest not printed: %v", err)
	}
	if err := run(args, io.Discard); err == nil {
		t.Fatal("builder overwrote existing output")
	}
	if err := run(append(args, "-key", "not-read"), io.Discard); err == nil {
		t.Fatal("keyless build accepted a private key")
	}
	plan, err := portableReleasePlan(s, d, fixtureCommitSHA, notes, digest)
	if err != nil || len(plan.files) != 1 || plan.files[0].name != name || plan.files[0].digest != "sha256:"+digest ||
		plan.tag != "v"+version || plan.preview || requiresReleaseCleanup(plan) || !bytes.Equal(plan.files[0].data, data) {
		t.Fatalf("portable release plan rejected: %v", err)
	}
	for _, disallowed := range []string{"<details>", ".sig", ".bat", "XProxy-Setup-", manifestName} {
		if strings.Contains(plan.body, disallowed) {
			t.Fatalf("obsolete release link or instructions: %s", disallowed)
		}
	}
	if !strings.Contains(plan.body, "["+name+"]("+releaseAssetDownloadURL(plan, name)+")") {
		t.Fatal("portable download link absent")
	}

	// Simulated authenticated HTTP operations do not contact GitHub. Verify the
	// one-asset plan uses the API's actual digest, URL, latest tag, and no
	// replacement or delete operations.
	mock := publisherMock{t: t, plan: plan, useUntaggedDraftURL: true, loseUpload: true}
	client := publisherHTTP{publisherClient(publisherRoundTrip(mock.roundTrip)), "synthetic"}
	if err := client.publish(context.Background(), plan); err == nil || !mock.release.Draft || mock.patches != 0 {
		t.Fatal("unexpected success despite lost asset upload response")
	}
	if err := client.publish(context.Background(), plan); err != nil || mock.patches != 1 || mock.release.Draft ||
		len(mock.release.Assets) != 1 || mock.writes != 3 {
		t.Fatalf("could not resume verified draft: writes=%d %v", mock.writes, err)
	}
	if err := client.publish(context.Background(), plan); err != nil || mock.writes != 3 {
		t.Fatalf("could not reconcile identical public release: %v", err)
	}
	mock.release.Assets[0].Digest = "sha256:" + strings.Repeat("0", 64)
	if err := client.publish(context.Background(), plan); err == nil || mock.writes != 3 {
		t.Fatal("publisher replaced or accepted a changed published executable")
	}

	// The package inventory, expected hash and source all fail before auth.
	cli := []string{"publish", "-source", s, "-dist", d, "-commit", fixtureCommitSHA, "-notes", notes}
	assertNoAuth := func(args []string) {
		t.Helper()
		called := false
		err := runPublisher(args, io.Discard, nil, func() (string, error) { called = true; return "", fmt.Errorf("must not authenticate") })
		if err == nil || called {
			t.Fatalf("invalid release reached credentials: %v", err)
		}
	}
	assertNoAuth(cli)
	assertNoAuth(append(cli, "-sha256", strings.Repeat("0", 64)))
	assertNoAuth(append(cli, "-sha256", digest, "-cleanup-package", "not-read"))
	writeFixture(t, filepath.Join(d, "extra.sig"), []byte("must not be uploaded"))
	assertNoAuth(append(cli, "-sha256", digest))
	if err := os.Remove(filepath.Join(d, "extra.sig")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(d, name), append(bytes.Clone(data), '!'))
	assertNoAuth(append(cli, "-sha256", digest))
	writeFixture(t, filepath.Join(d, name), data)
	writeFixture(t, filepath.Join(s, "LICENSE"), []byte("missing notice"))
	assertNoAuth(append(cli, "-sha256", digest))
}

func TestLocalManualSourceCannotEnterPublicPublisher(t *testing.T) {
	s := createPortablePublisherStage(t)
	writeFixture(t, filepath.Join(s, "app_version.go"), []byte("package main\nconst appVersion = \"0.7.46\"\nconst appLocalManualRelease = true\n"))
	d := filepath.Join(t.TempDir(), "dist")
	if err := run([]string{"build", "-source", s, "-out", d, "-repo", publisherRepo}, io.Discard); err == nil || !strings.Contains(err.Error(), "local-only") {
		t.Fatalf("local-only public build: %v", err)
	}
	if _, err := os.Stat(d); !os.IsNotExist(err) {
		t.Fatal("local-only source reached public builder")
	}
	called := false
	err := runPublisher([]string{"publish", "-source", s, "-dist", d, "-commit", fixtureCommitSHA, "-notes", "unused"}, io.Discard, nil, func() (string, error) { called = true; return "", fmt.Errorf("unexpected auth") })
	if err == nil || !strings.Contains(err.Error(), "local-only") || called {
		t.Fatalf("local-only source reached credentials or publish: %v", err)
	}
}
