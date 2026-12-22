//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Native shell-link entry in a temp dir: no real Start menu, registry,
// Program Files, services or profiles are read or changed.
func TestAppSetupNativeShellLink(temp *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		temp.Fatal(err)
	}
	exe = finalBootstrapFixturePath(temp, exe)
	link := filepath.Join(finalBootstrapFixturePath(temp, temp.TempDir()), "XProxy.lnk")
	if proof, err := appSetupLinkProof(link); err != nil || proof != "" {
		temp.Fatalf("missing shortcut: %q, %v", proof, err)
	}
	if ok, err := appSetupShellLink(link, exe, true); !ok || err != nil {
		temp.Fatalf("create: %t, %v", ok, err)
	}
	proof, err := appSetupLinkProof(link)
	if err != nil || proof == "" {
		temp.Fatalf("proof: %q, %v", proof, err)
	}
	if ok, err := appSetupShellLink(link, exe, false); !ok || err != nil {
		temp.Fatalf("verify: %t, %v", ok, err)
	}
	if ok, _ := appSetupShellLink(link, filepath.Join(filepath.Dir(exe), "other.exe"), false); ok {
		temp.Fatal("foreign target accepted")
	}
	copyPath := filepath.Join(filepath.Dir(link), "foreign.lnk")
	b, err := os.ReadFile(link)
	if err != nil {
		temp.Fatal(err)
	}
	if err := os.WriteFile(copyPath, b, 0600); err != nil {
		temp.Fatal(err)
	}
	if other, err := appSetupLinkProof(copyPath); err != nil || other == proof {
		temp.Fatalf("different file reused ownership: %q, %v", other, err)
	}
}

func TestAppSetupUninstallRegistrationCommand(t *testing.T) {
	const base = `C:\Program Files\XProxyApp`
	command := appSetupUninstallString(base)
	if !strings.HasPrefix(command, `"C:\Program Files\XProxyApp\XProxy.exe" --xproxy-uninstall`) {
		t.Fatal(command)
	}
	if appSetupRemovePattern.MatchString("setup-remove-..") {
		t.Fatal("untrusted path accepted")
	}
	if !appSetupRemovePattern.MatchString("setup-remove-" + strings.Repeat("a", 32)) {
		t.Fatal("valid staging path rejected")
	}
}

func TestAppSetupIntentStore(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if s, err := appSetupReadIntent(base); s != nil || err != nil {
		t.Fatalf("missing journal: %+v %v", s, err)
	}
	want := appSetupIntent{Format: 1, Version: "0.7.21", Digest: strings.Repeat("e", 64), HadRegistration: true, LinkProof: "proof fixture"}
	if err := appSetupWriteIntent(base, &want); err != nil {
		t.Fatal(err)
	}
	if state, err := appSetupReadIntent(base); err != nil || state == nil || *state != want {
		t.Fatalf("unexpected journal: %+v %v", state, err)
	}
	if err := os.WriteFile(filepath.Join(base, appSetupIntentFile), []byte(`{"format":1,"version":"0.7.21","sha256":"../unknown-path"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := appSetupReadIntent(base); err == nil {
		t.Fatal("corrupt journal accepted")
	}
	if err := appSetupClearIntent(base); err != nil {
		t.Fatal(err)
	}
	if s, err := appSetupReadIntent(base); s != nil || err != nil {
		t.Fatalf("journal not gone: %+v %v", s, err)
	}
}

func TestAppSetupRemovalIntentStore(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if _, ok, err := appSetupReadRemovalIntent(base); ok || err != nil {
		t.Fatalf("missing journal: %t %v", ok, err)
	}
	want := appSetupProof{[]byte("manifest fixture"), []byte("signature fixture")}
	if err := appSetupWriteRemovalIntent(base, want); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := appSetupReadRemovalIntent(base); !ok || err != nil || string(p.manifest) != string(want.manifest) || string(p.signature) != string(want.signature) {
		t.Fatalf("unexpected journal: %+v %t %v", p, ok, err)
	}
	if err := appSetupClearRemovalIntent(base); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := appSetupReadRemovalIntent(base); ok || err != nil {
		t.Fatalf("journal still present: %t %v", ok, err)
	}
}

func TestAppSetupRegistrationClassUsesPreparedIntent(t *testing.T) {
	base := finalBootstrapFixturePath(t, t.TempDir())
	if _, err := appSetupRegistrationClass(base); err == nil {
		t.Fatal("registration creation without authenticated intent allowed")
	}
	state := &appSetupIntent{Format: 1, Version: "0.7.21", Digest: strings.Repeat("a", 64), RegistrationID: strings.Repeat("e", 32)}
	if err := appSetupWriteIntent(base, state); err != nil {
		t.Fatal(err)
	}
	got, err := appSetupRegistrationClass(base)
	if err != nil || !appSetupRegistrationClassMatches(got, got) {
		t.Fatalf("journal-bound class rejected: %q, %v", got, err)
	}
	for _, foreign := range []string{"", appSetupRegistrationClassPrefix, appSetupRegistrationClassPrefix + strings.Repeat("b", 32)} {
		if appSetupRegistrationClassMatches(got, foreign) {
			t.Fatalf("adopted mismatched empty/foreign registration %q", foreign)
		}
	}
}
