//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAppSetupDesktopClaimStrict(t *testing.T) {
	sid := "S-1-5-21-123-456-789-1001"
	path := strings.Repeat("a", 64)
	proof := "01234567:0123456789abcdef:" + strings.Repeat("b", 64)
	good := sid + "\n" + path + "\n" + proof
	for _, tcase := range []struct {
		name, body string
		valid      bool
	}{
		{"official-shape", good, true},
		{"path-instead-of-digest", sid + "\nC:\\Other\\Desktop\n" + proof, false},
		{"wrong-sid", "Local System\n" + path + "\n" + proof, false},
		{"malformed-proof", sid + "\n" + path + "\n" + proof[:len(proof)-1], false},
		{"trailing-data", good + "\nextra", false},
	} {
		t.Run(tcase.name, func(t *testing.T) {
			got, err := appSetupParseDesktopClaim([]byte(tcase.body))
			if tcase.valid && (err != nil || got != (appSetupDesktopClaim{sid, path, proof})) ||
				!tcase.valid && !errors.Is(err, errSetupDesktopUnsafe) {
				t.Fatalf("claim=%+v err=%v", got, err)
			}
		})
	}
}

func TestAppSetupDesktopNativeFixtureNoOverwriteAndBoundRemoval(t *testing.T) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	sid, err := appUpdatePortableTokenSID(token)
	if err != nil {
		t.Fatal(err)
	}
	root := finalBootstrapFixturePath(t, t.TempDir())
	target := filepath.Join(root, "Program Files fixture", appUpdateInstalledName)
	if err := os.Mkdir(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("inert fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(root, "signed-stage-fixture.lnk")
	if ok, err := appSetupShellLink(template, target, true); !ok || err != nil {
		t.Fatalf("template link: %t/%v", ok, err)
	}
	payload, err := os.ReadFile(template)
	if err != nil {
		t.Fatal(err)
	}
	desk := filepath.Join(root, "redirected Desktop fixture")
	if err := os.Mkdir(desk, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(desk, appSetupDesktopLeaf)
	pin, err := appUpdatePortablePinParents(filepath.Join(desk, appUpdateInstalledName))
	if err != nil {
		t.Fatal(err)
	}
	defer appUpdatePortableCloseParents(pin)
	physical, err := appUpdatePortablePhysicalParent(pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, []byte("User shortcut, not ours"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := appSetupPublishDesktopShortcut(sid, link, physical, pin, payload, ""); err == nil {
		t.Fatal("foreign XProxy.lnk was overwritten")
	}
	if b, err := os.ReadFile(link); err != nil || string(b) != "User shortcut, not ours" {
		t.Fatalf("foreign bytes changed: %q, %v", b, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	proof, err := appSetupPublishDesktopShortcut(sid, link, physical, pin, payload, "")
	if err != nil {
		t.Fatal(err)
	}
	claim := appSetupDesktopClaim{sid, appSetupDesktopPathDigest(link), proof}
	if ok, err := appSetupShellLink(link, target, false); !ok || err != nil {
		t.Fatalf("published link is not direct or passed arguments: %t/%v", ok, err)
	}
	if got, err := appSetupPublishDesktopShortcut(sid, link, physical, pin, payload, proof); err != nil || got != proof {
		t.Fatalf("matching receipt was not idempotent: %q, %v", got, err)
	}
	wrong := claim
	wrong.desktop = strings.Repeat("0", 64)
	if err := appSetupDeleteDesktopLinkAt(wrong, sid, link, physical, pin); !errors.Is(err, errSetupDesktopUnsafe) {
		t.Fatalf("removed or accepted link from a changed Desktop: %v", err)
	}
	if err := os.WriteFile(link, []byte("User edited this link"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := appSetupDeleteDesktopLinkAt(claim, sid, link, physical, pin); !errors.Is(err, errSetupDesktopUnsafe) {
		t.Fatalf("removed or accepted an edited link: %v", err)
	}
	if b, err := os.ReadFile(link); err != nil || !bytes.Equal(b, []byte("User edited this link")) {
		t.Fatalf("edited bytes changed: %q, %v", b, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	proof, err = appSetupPublishDesktopShortcut(sid, link, physical, pin, payload, "")
	if err != nil {
		t.Fatal(err)
	}
	claim.proof = proof
	if err := appSetupDeleteDesktopLinkAt(claim, sid, link, physical, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("unchanged own link was not removed: %v", err)
	}
}
