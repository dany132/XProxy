// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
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

// Keep 0.7.43's signed Setup contract historical. Never reinterpret its metadata.
func releaseGitHubPortable(version string) bool {
	return releaseAtLeast(version, 34) && (!releaseAtLeast(version, 43) || releaseAtLeast(version, 44))
}

const portableResetName = "XProxy-Reset.bat"

func releaseHasPortableReset(version string) bool { return releaseAtLeast(version, 44) }

var portableBuildDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func releaseSourceVersion(source string) (string, error) {
	b, err := releaseReadFile(source, "app_version.go", 8192)
	if err != nil {
		return "", err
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
	// The actual executable must independently meet the toolchain floor;
	// publisher cannot accept an old compiler by merely using a new builder.
	if releaseAtLeast(version, 45) {
		info, err := buildinfo.Read(bytes.NewReader(data))
		if err != nil {
			return "", errors.New("portable executable has no readable Go build information")
		}
		if err := releaseCheckGoVersion(info.GoVersion); err != nil {
			return "", err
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
	goTool, err = releaseCheckedCompiler(goTool, s)
	if err != nil {
		return err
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
	if releaseHasPortableReset(version) {
		bat, err := portableResetBytes(version, digest)
		if err != nil {
			return err
		}
		if err := writeNew(filepath.Join(stage, portableResetName), bat); err != nil {
			return err
		}
		fmt.Fprintf(out, "Manual reset: %s (%d bytes, SHA-256 %x)\n", portableResetName, len(bat), sha256.Sum256(bat))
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
	want := map[string]bool{name: true}
	if releaseHasPortableReset(version) {
		want[portableResetName] = true
	}
	if err != nil || len(entries) != len(want) {
		return plan, errors.New("incorrect portable release inventory")
	}
	for _, e := range entries {
		if !want[e.Name()] || !e.Type().IsRegular() {
			return plan, errors.New("unexpected or non-regular portable release asset")
		}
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
		tag: "v" + version, commit: commit, title: "XProxy " + version,
		preview: strings.Contains(version, "-preview."),
		files:   []releaseFile{{name: name, data: data, digest: "sha256:" + digest}},
	}
	if releaseHasPortableReset(version) {
		actual, err := releaseReadFile(d, portableResetName, 64<<10)
		expected, genErr := portableResetBytes(version, expectedSHA)
		if err != nil || genErr != nil || !bytes.Equal(actual, expected) {
			return releasePlan{}, errors.New("reset BAT differs from the release template bound to the audited EXE")
		}
		plan.files = append(plan.files, releaseFile{name: portableResetName, data: actual, digest: fmt.Sprintf("sha256:%x", sha256.Sum256(actual))})
	}
	return releasePlanWithNotes(plan, notes)
}
