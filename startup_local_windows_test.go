//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const localFixtureSID = "S-1-5-21-120-340-560-1001"

func TestStartupLocalReceiptStrictAndNoPublisherClaim(t *testing.T) {
	base := `C:\Program Files\XProxyApp`
	r := startupLocalReceipt{Schema: 1, Kind: startupLocalReceiptKind, SID: localFixtureSID, Origin: `C:\Users\Me\Desktop\XProxy-0.7.46-local.exe`, Version: appVersion, Size: 4096, SHA256: strings.Repeat("a", 64), VolumeSerialNumber: 1, FileIndexHigh: 0, FileIndexLow: 3}
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	got, e := decodeStartupLocalReceipt(raw, base, localFixtureSID, appVersion)
	if e != nil || got != r {
		t.Fatalf("valid local receipt refused: %v", e)
	}
	for _, repair := range []func(*startupLocalReceipt){
		func(x *startupLocalReceipt) { x.Schema = 2 },
		func(x *startupLocalReceipt) { x.Kind = "github" },
		func(x *startupLocalReceipt) { x.Origin = localStartupCopy(base) },
		func(x *startupLocalReceipt) { x.Origin = protectedStartupCopy(base) },
		func(x *startupLocalReceipt) { x.Origin = appUpdateScheduledCopy(base) },
		func(x *startupLocalReceipt) { x.Origin = `\\server\share\XProxy.exe` },
		func(x *startupLocalReceipt) { x.SID = "S-1-5-21-1-2-3-4" },
		func(x *startupLocalReceipt) { x.VolumeSerialNumber = 0 },
		func(x *startupLocalReceipt) { x.FileIndexLow = 0 },
		func(x *startupLocalReceipt) { x.Size = 10 },
		func(x *startupLocalReceipt) { x.SHA256 = "bogus" },
		func(x *startupLocalReceipt) { x.Version = "9.9.9" },
	} {
		m := r
		repair(&m)
		b, _ := json.Marshal(m)
		if _, e := decodeStartupLocalReceipt(b, base, localFixtureSID, appVersion); e == nil {
			t.Fatalf("malformed receipt accepted: %#v", m)
		}
	}
	var fields map[string]any
	if e := json.Unmarshal(raw, &fields); e != nil {
		t.Fatal(e)
	}
	delete(fields, "FileIndexHigh")
	b, _ := json.Marshal(fields)
	if _, e := decodeStartupLocalReceipt(b, base, localFixtureSID, appVersion); e == nil {
		t.Fatal("missing zero half of FileID still accepted")
	}
	bad := append([]byte(`{"Schema":1,`), raw[1:]...)
	if _, e := decodeStartupLocalReceipt(bad, base, localFixtureSID, appVersion); e == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestStartupLocalEnrollmentRequiresExplicitMenuIntent(t *testing.T) {
	// No consent popup is necessary: the administrator-labelled enable
	// selection is the affirmative action. The generic/background path
	// and zero/default intent must fail before any actual Scheduler access.
	base := filepath.Join(t.TempDir(), "Program Files", "XProxyApp")
	for _, intent := range []startupLocalEnrollmentIntent{0, 2, 255} {
		if e := startupLocalEnrollmentAllowed(intent); !errors.Is(e, errStartupLocalConsent) {
			t.Fatalf("unapproved enrollment intent: %d %v", intent, e)
		}
		if e := copyStartupLocal(base, intent); !errors.Is(e, errStartupLocalConsent) {
			t.Fatalf("copy reached non-consented path: %v", e)
		}
	}
	if e := startupLocalEnrollmentAllowed(startupLocalExplicitMenuEnable); e != nil {
		t.Fatal(e)
	}
	if appLocalManualRelease {
		if e := copyStartupExecutableFor(base, "local"); !errors.Is(e, errStartupLocalConsent) {
			t.Fatalf("generic/background copy grants local consent: %v", e)
		}
	}
	if _, e := os.Stat(filepath.Dir(localStartupCopy(base))); !os.IsNotExist(e) {
		t.Fatalf("unapproved enrollment wrote a path: %v", e)
	}
}

func TestStartupLocalVerifiedTaskBuildCompareSameSemver(t *testing.T) {
	sum := sha256.Sum256([]byte("build A"))
	image := &startupLocalLaunch{sid: localFixtureSID, id: appUpdatePortableFileIdentity{Volume: 1, High: 2, Low: 3, Size: 8192, SHA: sum}}
	r := startupLocalReceipt{Schema: 1, Kind: startupLocalReceiptKind, SID: localFixtureSID, Origin: `C:\Desktop\XProxy.exe`, Version: appVersion, Size: image.id.Size, SHA256: hex.EncodeToString(sum[:]), VolumeSerialNumber: 1, FileIndexHigh: 2, FileIndexLow: 3}
	if !startupLocalReceiptMatchesBuild(r, appVersion, image, false) {
		t.Fatal("verified helper with current bytes marked previous")
	}
	// Byte-identical ordinary copies run the same program; FileID is still
	// required separately during explicit enrollment/copy, not UI display.
	movedCopy := *image
	movedCopy.id.Low++
	if !startupLocalReceiptMatchesBuild(r, appVersion, &movedCopy, false) {
		t.Fatal("same bytes copied to another file misreported stale")
	}
	changed := *image
	changed.id.SHA = sha256.Sum256([]byte("build B"))
	if startupLocalReceiptMatchesBuild(r, appVersion, &changed, false) {
		t.Fatal("same-semver stale helper reported current")
	}
	wrongSize := *image
	wrongSize.id.Size++
	if startupLocalReceiptMatchesBuild(r, appVersion, &wrongSize, false) {
		t.Fatal("different size reported current")
	}
	foreign := *image
	foreign.sid = "S-1-5-21-1-2-3-4"
	if startupLocalReceiptMatchesBuild(r, appVersion, &foreign, false) {
		t.Fatal("foreign source reported current")
	}
	if startupLocalReceiptMatchesBuild(r, appVersion, nil, false) {
		t.Fatal("unconfirmed current source reported current")
	}
	if startupLocalReceiptMatchesBuild(r, "9.9.9", image, false) {
		t.Fatal("wrong version reported current")
	}
	// Protected launch is used only after holdConfirmedStartupLocal and the
	// actual launch gate have already verified its own receipt and bytes.
	if !startupLocalReceiptMatchesBuild(r, appVersion, nil, true) {
		t.Fatal("verified protected helper not recognized")
	}
	if startupLocalReceiptMatchesBuild(r, "9.9.9", nil, true) {
		t.Fatal("old protected version reported current")
	}
}

func TestStartupLocalVerifiedHelperIndependentOfDeletedDesktopOriginal(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "Program Files", "XProxyApp")
	origin := filepath.Join(root, "Desktop", "XProxy-local.exe")
	helper := localStartupCopy(base)
	for _, dir := range []string{filepath.Dir(origin), filepath.Dir(helper)} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(self)
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{origin, helper} {
		if e := os.WriteFile(p, body, 0600); e != nil {
			t.Fatal(e)
		}
	}
	f, e := appUpdatePortableOpenOriginal(origin, false)
	if e != nil {
		t.Fatal(e)
	}
	id, e := appUpdatePortableIdentity(f)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	r := startupLocalReceipt{Schema: 1, Kind: startupLocalReceiptKind, SID: localFixtureSID, Origin: origin, Version: appVersion, Size: id.Size, SHA256: hex.EncodeToString(id.SHA[:]), VolumeSerialNumber: id.Volume, FileIndexHigh: id.High, FileIndexLow: id.Low}
	// The receipt binds the previous source identity but a confirmed helper
	// at sign-in never opens or executes that ordinary desktop path.
	if e := os.Remove(origin); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := decodeStartupLocalReceipt(raw, base, localFixtureSID, appVersion)
	if e != nil || decoded != r {
		t.Fatalf("missing original rejected a structurally valid receipt: %v", e)
	}
	h, _, release, e := appFullUninstallCoreOpenAccess(helper, false, false, false, true)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	if !startupLocalMatches(h, decoded) || !startupLocalReceiptMatchesBuild(decoded, appVersion, nil, true) {
		t.Fatal("verified helper improperly depends on the deleted source")
	}
	if _, e := os.Stat(origin); !os.IsNotExist(e) {
		t.Fatalf("desktop source unexpectedly recreated: %v", e)
	}
}

func TestStartupLocalMappedImageIsActualProcessBinary(t *testing.T) {
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	h, e := syscall.CreateFile(utf(self), 0x80, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.CloseHandle(h)
	if !startupLocalMatchesMappedImage(h) {
		t.Fatal("own test process mapped image not confirmed")
	}
	body, e := os.ReadFile(self)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), filepath.Base(self))
	if e := os.WriteFile(p, body, 0600); e != nil {
		t.Fatal(e)
	}
	other, e := syscall.CreateFile(utf(p), 0x80, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.CloseHandle(other)
	if startupLocalMatchesMappedImage(other) {
		t.Fatal("byte-identical sibling is not actual mapped image")
	}
}

func TestStartupLocalDesktopNativeIdentityAfterMove(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "Program Files", "XProxyApp")
	desk := filepath.Join(root, "Desktop")
	programs := filepath.Join(desk, "Programs")
	if e := os.MkdirAll(programs, 0700); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(desk, "XProxy-0.7.46-local.exe")
	dest := filepath.Join(programs, filepath.Base(source))
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(self)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(source, body, 0600); e != nil {
		t.Fatal(e)
	}
	f, e := appUpdatePortableOpenOriginal(source, false)
	if e != nil {
		t.Fatal(e)
	}
	id, e := appUpdatePortableIdentity(f)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	h, e := syscall.CreateFile(utf(source), 0x80, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		t.Fatal(e)
	}
	anchor := os.NewFile(uintptr(h), "fixture")
	defer anchor.Close()
	image := &startupLocalLaunch{source, localFixtureSID, anchor, id}
	receipt, b, closeAll, e := readStartupLocalSource(base, localFixtureSID, image)
	if e != nil || !bytes.Equal(b, body) || receipt.Origin != source {
		t.Fatalf("direct Desktop declined: %v", e)
	}
	closeAll()
	if e := os.Rename(source, dest); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(source, body, 0600); e != nil {
		t.Fatal(e)
	}
	moved, b, closeAll, e := readStartupLocalSource(base, localFixtureSID, image)
	if e != nil || !bytes.Equal(b, body) || moved.Origin != dest || !startupLocalSameConsent(receipt, moved) {
		t.Fatalf("moved actual image declined: %v", e)
	}
	closeAll()
	if _, _, _, e := readStartupLocalSource(base, "S-1-5-21-1-2-3-4", image); !errors.Is(e, errStartupLocalImage) {
		t.Fatal("foreign SID accepted")
	}
	if e := os.WriteFile(dest, bytes.Repeat([]byte{1}, len(body)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := readStartupLocalSource(base, localFixtureSID, image); !errors.Is(e, errStartupLocalImage) {
		t.Fatal("changed digest accepted")
	}
	sum := sha256.Sum256(body)
	if receipt.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("wrong bound digest")
	}
	if got := localStartupCopy(base); got != filepath.Join(filepath.Dir(base), "XProxy", "startup-local", "XProxy.exe") {
		t.Fatal("local startup not consolidated")
	}
}
