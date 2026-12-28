// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	goversion "go/version"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// This floor is an explicitly maintained release security requirement, not a
// claim that every future Go build will be supported or antivirus-clean.
const releaseMinimumGo = "go1.27.5"

var stableGo = regexp.MustCompile(`^go[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)
var goVersionLine = regexp.MustCompile(`^go version (go[^\s]+) [a-z0-9]+/[a-z0-9]+$`)

func releaseCheckGoVersion(version string) error {
	if !stableGo.MatchString(version) || !goversion.IsValid(version) || goversion.Compare(version, releaseMinimumGo) < 0 {
		return fmt.Errorf("release requires stable Go %s or newer; obsolete, prerelease and unknown toolchains are refused", strings.TrimPrefix(releaseMinimumGo, "go"))
	}
	return nil
}

func releaseCheckGoOutput(raw string) error {
	match := goVersionLine.FindStringSubmatch(strings.TrimSpace(raw))
	if len(match) != 2 {
		return fmt.Errorf("cannot verify local Go compiler: expected official stable version output")
	}
	return releaseCheckGoVersion(match[1])
}

// Resolve the caller-selected trusted installation once. A version check
// detects obsolete/unrecognizable installations but cannot authenticate an
// arbitrary executable; the documented workflow verifies the downloaded Go
// distribution against its official SHA-256 before calling the builder.
func releaseCheckedCompiler(tool, source string) (string, error) {
	if !filepath.IsAbs(tool) {
		return "", fmt.Errorf("release requires an explicit absolute -go path to a verified local compiler")
	}
	resolved, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("cannot locate the trusted Go compiler: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	resolved, err = filepath.EvalSymlinks(resolved)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("Go compiler is not an ordinary local executable")
	}
	c := exec.Command(resolved, "version")
	c.Dir = source
	c.Env = isolatedBuildEnv(os.Environ())
	// GOTOOLCHAIN=local/GOPROXY=off prevent silent compiler downloads.
	raw, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("could not determine trusted local Go version: %w", err)
	}
	if err = releaseCheckGoOutput(string(raw)); err != nil {
		return "", err
	}
	return resolved, nil
}
