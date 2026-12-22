// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"xproxy/internal/setupbundle"
)

func setupAssetName(version string) string { return "XProxy-Setup-" + version + "-x64.exe" }

func setupSignaturePayload(repo, version string, setup []byte) []byte {
	digest := sha256.Sum256(setup)
	return []byte(fmt.Sprintf("XProxy Setup v1\n%s\n%s\n%d\n%x\n", repo, version, len(setup), digest))
}

func buildSetup(stage, source, goTool, ld, repo, version, exe string, manifest, proof []byte, priv ed25519.PrivateKey, out io.Writer) error {
	stub := filepath.Join(stage, ".setup-stub")
	cmd := exec.Command(goTool, "build", "-tags", "public_release", "-trimpath", "-buildvcs=false", "-ldflags", ld+" -X main.appSetupDistribution=1", "-o", stub, ".")
	cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Env = source, out, os.Stderr, isolatedBuildEnv(os.Environ())
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("Windows Setup build: %w", err)
	}
	defer os.Remove(stub)
	a, err := os.ReadFile(stub)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	var data bytes.Buffer
	if err := setupbundle.Write(&data, bytes.NewReader(a), bytes.NewReader(b), int64(len(a)), int64(len(b)), manifest, proof); err != nil {
		return err
	}
	sum := ed25519.Sign(priv, setupSignaturePayload(repo, version, data.Bytes()))
	if err := verifySetupArtifact(repo, version, data.Bytes(), []byte(hex.EncodeToString(sum)), b, manifest, proof, priv.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	name := filepath.Join(stage, setupAssetName(version))
	if err := writeNew(name, data.Bytes()); err != nil {
		return err
	}
	return writeNew(name+".sig", []byte(hex.EncodeToString(sum)+"\n"))
}

func verifySetupArtifact(repo, version string, data, signature, exe, manifest, proof []byte, pub ed25519.PublicKey) error {
	s, err := hex.DecodeString(string(bytes.TrimSpace(signature)))
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, setupSignaturePayload(repo, version, data), s) {
		return errors.New("Setup signature is missing or does not match the trusted key")
	}
	c, err := setupbundle.Read(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	p, err := pe.NewFile(c.Stub)
	if err != nil || p.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return errors.New("Setup is not a Windows x64 PE")
	}
	if h, ok := p.OptionalHeader.(*pe.OptionalHeader64); !ok || h.Subsystem != 2 {
		return errors.New("Setup is not a Windows GUI PE")
	}
	for i, r := range []*io.SectionReader{c.EXE, c.Manifest, c.Signature} {
		got, e := io.ReadAll(r)
		if e != nil || !bytes.Equal(got, [][]byte{exe, manifest, proof}[i]) {
			return errors.New("Setup does not contain the exact signed portable release")
		}
	}
	return nil
}
