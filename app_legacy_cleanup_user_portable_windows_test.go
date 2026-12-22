//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAppLegacyCleanupPortableBoundedCandidates(t *testing.T) {
	profile := `C:\Users\fixture`
	dirs := []string{`C:\Users\fixture\Desktop`, `C:\Users\fixture\Downloads`, `C:\Users\another\Downloads`}
	proofs := []appReleaseManifest{{Version: "0.7.29", Size: 1040, SHA256: "a"}, {Version: "0.7.30", Size: 1050, SHA256: "b"}}
	out, untrusted := appLegacyPortableCandidates(profile, dirs, []appLegacyPortableRunningHint{
		{Path: `C:\Users\fixture\Apps\my exact app.exe`, Size: 1050, SHA256: "b"},
		{Path: `C:\Users\another\app.exe`, Size: 1050, SHA256: "b"},
		{Path: `C:\Users\fixture\Apps\unknown.exe`, Size: 1050, SHA256: "a"},
	}, proofs)
	if !untrusted || len(out) != 7 {
		t.Fatalf("unexpected scope: %#v %v", out, untrusted)
	}
	names := map[string][]appReleaseManifest{}
	for _, c := range out {
		names[c.path] = c.proofs
	}
	if len(names[filepath.Join(dirs[0], "XProxy.exe")]) != 2 ||
		len(names[filepath.Join(dirs[0], "XProxy-0.7.29-x64.exe")]) != 1 ||
		len(names[filepath.Join(profile, "Apps", "my exact app.exe")]) != 1 ||
		len(names[filepath.Join(profile, "Apps", "unknown.exe")]) != 0 ||
		len(names[filepath.Join(dirs[2], "XProxy.exe")]) != 0 {
		t.Fatalf("candidate proof is not exact: %#v", names)
	}
}

func TestAppLegacyCleanupPortableNativeInTemp(t *testing.T) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	sid, err := appUpdatePortableTokenSID(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                          string
		wrong, link, foreign, missing bool
	}{
		{name: "exact"}, {name: "modified", wrong: true}, {name: "hard-linked", link: true},
		{name: "other-owner", foreign: true}, {name: "absent", missing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := appLegacyStartupTestPath(t)
			body := bytes.Repeat([]byte{0x18}, 2048)
			sum := sha256.Sum256(body)
			if tc.wrong {
				sum[0] ^= 1
			}
			if !tc.missing {
				if err := os.WriteFile(p, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link {
				if err := os.Link(p, p+".sentinel"); err != nil {
					t.Fatal(err)
				}
			}
			owner := sid
			if tc.foreign {
				owner = "S-1-5-7"
			}
			c := appLegacyPortableCandidate{p, []appReleaseManifest{{Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}}}
			removed, preserved := appLegacyPortableRemoveOne(c, owner)
			wantRemove := !tc.wrong && !tc.link && !tc.foreign && !tc.missing
			if removed != wantRemove || preserved != (tc.wrong || tc.link || tc.foreign) {
				t.Fatalf("unwanted result removed=%v preserved=%v", removed, preserved)
			}
			got, err := os.ReadFile(p)
			if wantRemove || tc.missing {
				if !os.IsNotExist(err) {
					t.Fatalf("expected no fixture file: %v", err)
				}
			} else if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("fixture changed: %v", err)
			}
		})
	}
}
