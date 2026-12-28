// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// From 0.7.34 the sole public application asset is the portable GUI executable.
// GitHub provides its SHA-256 digest; no release signing key, separate manifest,
// Setup bundle or cleanup BAT is involved.
func releaseGitHubPortable(version string) bool { return releaseAtLeast(version, 34) }

var portableBuildDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func releaseSourceVersion(source string) (string, error) {
	b, err := releaseReadFile(source, "app_version.go", 8192)
	if err != nil {
		return "", err
	}
	// A local-only checkout must never enter the historical GitHub publisher.
	if regexp.MustCompile(`(?m)^\s*const\s+appLocalManualRelease\s*=\s*true\b`).Match(b) {
		return "", errors.New("local-only source; public release build/publish is prohibited")
	}
	ms := versionDeclaration.FindAllSubmatch(b, -1)
	if len(ms) != 1 || !canonicalVersion.Match(ms[0][1]) {
		return "", errors.New("invalid appVersion in source")
	}
	return string(ms[0][1]), nil
}

func portableExecutable(source string, data []byte, version string) (string, error) {
	if !releaseGitHubPortable(version) || len(data) < 1024 || len(data) > maxExeSize {
		return "", errors.New("portable release version or executable size outside bounds")
	}
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil || f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return "", errors.New("portable release must be a Windows x64 PE")
	}
	if h, ok := f.OptionalHeader.(*pe.OptionalHeader64); !ok || h.Subsystem != 2 {
		return "", errors.New("portable release must be a Windows GUI PE")
	}
	if !bytes.Contains(data, []byte(publisherRepo)) || !bytes.Contains(data, []byte(version)) {
		return "", errors.New("portable executable is missing the canonical GitHub repository or version")
	}
	// The separate license assets were removed at the owner's request. Preserve
	// the complete MIT and third-party notices inside the distributed executable.
	for _, name := range []string{"LICENSE", "THIRD_PARTY.md"} {
		b, err := releaseReadFile(source, name, 1<<20)
		if err != nil || !bytes.Contains(data, b) {
			return "", fmt.Errorf("portable executable is missing the embedded notice: %s", name)
		}
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func buildGitHubPortable(source, outDir, repo, goTool string, out io.Writer) error {
	if repo != publisherRepo || outDir == "" {
		return errors.New("set canonical -repo dany132/XProxy and -out to a new directory")
	}
	s, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	s, err = filepath.EvalSymlinks(s)
	if err != nil {
		return err
	}
	d, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(d))
	if err != nil {
		return err
	}
	d = filepath.Join(parent, filepath.Base(d))
	if containsPath(s, d) || containsPath(d, s) {
		return errors.New("portable output must be outside the staged source")
	}
	if _, err := os.Lstat(d); !os.IsNotExist(err) {
		return errors.New("release output must not already exist")
	}
	// The exact staged tree will also be compared with the public commit by the
	// publisher. Check it before building and make sure none of it changed.
	before, err := stagedBlobs(s)
	if err != nil {
		return err
	}
	version, err := releaseSourceVersion(s)
	if err != nil {
		return err
	}
	if !releaseGitHubPortable(version) {
		return errors.New("keyless portable build is only available from version 0.7.34")
	}
	stage, err := os.MkdirTemp(parent, ".xproxy-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	name := assetName(version)
	exe := filepath.Join(stage, name)
	// Retain the old public key solely for identifying historical releases and
	// their cleanup artifacts. No private key or signed-update envelope is used.
	ld := "-H windowsgui -s -w -X main.appUpdateRepo=" + publisherRepo + " -X main.appUpdatePublicKey=" + publisherKey
	c := exec.Command(goTool, "build", "-tags", "public_release", "-trimpath", "-buildvcs=false", "-ldflags", ld, "-o", exe, ".")
	c.Dir, c.Stdout, c.Stderr = s, out, os.Stderr
	c.Env = isolatedBuildEnv(os.Environ())
	if err := c.Run(); err != nil {
		return fmt.Errorf("Windows x64 build: %w", err)
	}
	data, err := releaseReadFile(stage, name, maxExeSize)
	if err != nil {
		return err
	}
	digest, err := portableExecutable(s, data, version)
	if err != nil {
		return err
	}
	after, err := stagedBlobs(s)
	if err != nil || !maps.Equal(before, after) {
		return errors.New("portable build source changed during compilation")
	}
	if err := os.Rename(stage, d); err != nil {
		return err
	}
	fmt.Fprintf(out, "Windows x64 v%s: %s\nAsset: %s\nSHA-256: %s\nSize: %d bytes\n", version, d, name, digest, len(data))
	return nil
}

func portableReleasePlan(source, dist, commit, notes, expectedSHA string) (releasePlan, error) {
	var plan releasePlan
	if !githubCommit.MatchString(commit) {
		return plan, errors.New("use the exact lowercase 40-character GitHub source commit SHA")
	}
	if !portableBuildDigest.MatchString(expectedSHA) {
		return plan, errors.New("provide -sha256 from the audited portable build output")
	}
	s, err := filepath.Abs(source)
	if err != nil {
		return plan, err
	}
	d, err := filepath.Abs(dist)
	if err != nil {
		return plan, err
	}
	s, err = filepath.EvalSymlinks(s)
	if err != nil {
		return plan, err
	}
	d, err = filepath.EvalSymlinks(d)
	if err != nil {
		return plan, err
	}
	if containsPath(s, d) || containsPath(d, s) {
		return plan, errors.New("release source and portable output folders must be separate")
	}
	version, err := releaseSourceVersion(s)
	if err != nil {
		return plan, err
	}
	if !releaseGitHubPortable(version) {
		return plan, errors.New("keyless portable publication cannot be used for historical release versions")
	}
	if _, err := stagedBlobs(s); err != nil {
		return plan, err
	}
	name := assetName(version)
	entries, err := os.ReadDir(d)
	if err != nil || len(entries) != 1 || entries[0].Name() != name || !entries[0].Type().IsRegular() {
		return plan, errors.New("portable release must contain exactly the versioned XProxy EXE and no other assets")
	}
	data, err := releaseReadFile(d, name, maxExeSize)
	if err != nil {
		return plan, err
	}
	digest, err := portableExecutable(s, data, version)
	if err != nil {
		return plan, err
	}
	if digest != expectedSHA {
		return plan, errors.New("portable executable SHA-256 differs from the audited build")
	}
	plan = releasePlan{
		tag: "v" + version, commit: commit, title: "XProxy " + version + " · Windows x64",
		preview: strings.Contains(version, "-preview."),
		files:   []releaseFile{{name: name, data: data, digest: "sha256:" + digest}},
	}
	return releasePlanWithNotes(plan, notes)
}
