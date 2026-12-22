package main

import (
	"path"
	"strings"
	"testing"
)

// ARP provides one piece of evidence, not proof by itself. The caller must
// still verify the engine, SCM and exact MSI package in the machine context.
// These synthetic inputs do not query or change the Windows registry.
func TestLegacyProxiCleanupRecognizesOnlyUnambiguousRegistration(t *testing.T) {
	windowsBase := func(name string) string { return path.Base(strings.ReplaceAll(name, `\`, `/`)) }
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		t.Run(p.version, func(t *testing.T) {
			msi := externalFilterRegistration{Key: p.product, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL", Version: p.version, MSI: 1}
			burn := externalFilterRegistration{
				Key: p.bundle, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL", Version: p.version + ".0",
				BundleVersion: p.version + ".0", UpgradeCodes: []string{externalFilterBundleUpgradeCode}, Provider: p.bundle,
				CachePath: `C:\ProgramData\Package Cache\` + p.bundle + `\` + p.filename(),
			}
			badCache := burn
			badCache.CachePath += ".old"
			for _, fixture := range []struct {
				name    string
				entries []externalFilterRegistration
				want    legacyProxiMode
			}{
				{"standalone-verified-x64-msi-record", []externalFilterRegistration{msi}, legacyProxiMSIMode},
				{"burn-and-child-reverse-order", []externalFilterRegistration{msi, burn}, legacyProxiBundleMode},
				{"exact-burn-with-hidden-msi-child", []externalFilterRegistration{burn}, legacyProxiBundleMode},
				{"burn-record-with-wrong-cache-leaf", []externalFilterRegistration{badCache}, 0},
				{"burn-record-with-wrong-version", []externalFilterRegistration{legacyQAEditProxiRegistration(burn, "", "", "2.10.0")}, 0},
				{"duplicate-child", []externalFilterRegistration{burn, msi, msi}, 0},
				{"unexpected-x86-copy", []externalFilterRegistration{msi, legacyQAEditProxiRegistration(msi, "x86", "", "")}, 0},
				{"x86-only-copy", []externalFilterRegistration{legacyQAEditProxiRegistration(msi, "x86", "", "")}, 0},
				{"nonofficial-publisher", []externalFilterRegistration{legacyQAEditProxiRegistration(msi, "", "other publisher", "")}, 0},
				{"mixed-versions", []externalFilterRegistration{burn, legacyQAEditProxiRegistration(msi, "", "", "2.10.0")}, 0},
			} {
				t.Run(fixture.name, func(t *testing.T) {
					if got := legacyProxiRegistration(p, fixture.entries, windowsBase); got != fixture.want {
						t.Fatalf("classify registration: %v, want %v", got, fixture.want)
					}
				})
			}
			if p.registrationMatches([]externalFilterRegistration{msi}, windowsBase) {
				t.Fatal("cleanup-only recognition must not broaden external auto-update eligibility")
			}
		})
	}
}

func legacyQAEditProxiRegistration(reg externalFilterRegistration, view, publisher, version string) externalFilterRegistration {
	if view != "" {
		reg.View = view
	}
	if publisher != "" {
		reg.Manufacturer = publisher
	}
	if version != "" {
		reg.Version = version
	}
	return reg
}
