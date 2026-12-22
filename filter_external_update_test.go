package main

import (
	"errors"
	"strings"
	"testing"
)

func TestExternalFilterOfferRequiresPinnedPair(t *testing.T) {
	p := externalFilterTo
	u := componentUpdate{Found: true, Current: externalFilterFromVersion, Latest: p.version, Package: componentAsset{
		Name: p.filename(), State: "uploaded", URL: p.url(), Digest: "sha256:" + p.digest, Size: p.size,
	}}
	if !externalFilterOffer(u) {
		t.Fatal("official pinned pair was rejected")
	}
	for _, mutate := range []func(*componentUpdate){
		func(x *componentUpdate) { x.Latest = "2.12.0" },
		func(x *componentUpdate) { x.Current = "2.10.0" },
		func(x *componentUpdate) {
			x.Package.URL = strings.Replace(x.Package.URL, "wiresock/proxifyre", "elsewhere/proxifyre", 1)
		},
		func(x *componentUpdate) { x.Package.Digest = "sha256:" + strings.Repeat("a", 64) },
		func(x *componentUpdate) { x.Package.Name = "ProxiFyre-2.11.0-win-x64.msi" },
		func(x *componentUpdate) { x.Package.Size++ },
	} {
		c := u
		mutate(&c)
		if externalFilterOffer(c) {
			t.Fatalf("unapproved offer accepted: %+v", c)
		}
	}
}

func TestExternalFilterRegistrationRequiresOneBundleAndOneMSI(t *testing.T) {
	for _, p := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		bundle := externalFilterRegistration{
			Key: p.bundle, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL",
			Version: p.version, BundleVersion: p.version + ".0", Provider: p.bundle, CachePath: p.filename(), UpgradeCodes: []string{externalFilterBundleUpgradeCode},
		}
		msi := externalFilterRegistration{Key: p.product, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL", Version: p.version, MSI: 1}
		base := func(s string) string { return s }
		if !p.registrationMatches([]externalFilterRegistration{msi, bundle}, base) {
			t.Fatalf("%s registration not recognized", p.version)
		}
		if p.registrationMatches([]externalFilterRegistration{msi}, base) || p.registrationMatches([]externalFilterRegistration{msi, bundle, bundle}, base) {
			t.Fatal("ambiguous or standalone registration accepted")
		}
		bundle.Provider = "{other provider}"
		if p.registrationMatches([]externalFilterRegistration{msi, bundle}, base) {
			t.Fatal("modified Burn provider accepted")
		}
	}
}

func TestExternalFilterExitCodes(t *testing.T) {
	for _, code := range []uint32{1641, 3010, 0x80070669, 0x80070bc2} {
		if !errors.Is(externalFilterExit(code), errExternalFilterReboot) {
			t.Fatalf("reboot request missed: %d", code)
		}
	}
	if externalFilterExit(0) != nil || externalFilterExit(1603) == nil || externalFilterExit(0x80070643) == nil {
		t.Fatal("vendor installer result was misclassified")
	}
}

func TestExternalFilterInstalledIdentityUsesEngineAndBothRegistrations(t *testing.T) {
	for _, p := range [...]externalFilterPackage{externalFilterFrom, externalFilterTo} {
		reg := []externalFilterRegistration{
			{
				Key: p.bundle, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL",
				Version: p.version, BundleVersion: p.version + ".0", Provider: p.bundle, CachePath: p.filename(),
				UpgradeCodes: []string{externalFilterBundleUpgradeCode},
			},
			{Key: p.product, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL", Version: p.version, MSI: 1},
		}
		state := func(id string) int32 {
			if id == p.product {
				return 5
			}
			return -1
		}
		base := func(s string) string { return s }
		got, ok := matchExternalFilterInstallation(p.engineDigest, reg, base, state)
		if !ok || got != p {
			t.Fatalf("exact installed package %s not identified: %+v", p.version, got)
		}
		for _, bad := range []struct {
			engine string
			reg    []externalFilterRegistration
			state  func(string) int32
		}{
			{strings.Repeat("0", 64), reg, state},
			{p.engineDigest, reg[:1], state},
			{p.engineDigest, reg, func(string) int32 { return 5 }},
			{p.engineDigest, reg, func(string) int32 { return -2 }},
		} {
			if _, ok := matchExternalFilterInstallation(bad.engine, bad.reg, base, bad.state); ok {
				t.Fatal("incomplete or conflicting installed evidence was accepted")
			}
		}
	}
}

func TestProxiFyre211DriverCompatibility(t *testing.T) {
	for _, tt := range []struct {
		version [4]uint32
		want    string
	}{
		{[4]uint32{}, "не удалось определить"},
		{[4]uint32{3, 5, 9, 0}, "3.5.9.0 несовместим"},
		{[4]uint32{3, 6, 0, 65535}, "3.6.0.65535 несовместим"},
		{[4]uint32{3, 6, 1, 0}, ""},
		{[4]uint32{3, 6, 2, 1}, ""},
		{[4]uint32{3, 9, 0, 0}, ""},
		{[4]uint32{4, 0, 0, 0}, "4.0.0.0 несовместим"},
	} {
		got := filter211DriverIssue(tt.version)
		if tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
			t.Fatalf("ProxiFyre compatibility for %v: got %q; want %q", tt.version, got, tt.want)
		}
	}
}

func TestExternalFilterHiddenChildRequiresExactNativeProof(t *testing.T) {
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		t.Run(p.version, func(t *testing.T) {
			burn := externalFilterRegistration{
				Key: p.bundle, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL",
				Version: p.version, BundleVersion: p.version, Provider: p.bundle,
				CachePath: p.filename(), UpgradeCodes: []string{externalFilterBundleUpgradeCode},
			}
			msiOnly := externalFilterRegistration{Key: p.product, View: "native", Name: "ProxiFyre", Manufacturer: "NT KERNEL", Version: p.version, MSI: 1}
			foreign := burn
			foreign.Provider = "{UNKNOWN}"
			basename := func(s string) string { return s }
			for _, tt := range []struct {
				name         string
				digest       string
				entries      []externalFilterRegistration
				native, want bool
				calls        int
			}{
				{"exact-hidden-child", p.engineDigest, []externalFilterRegistration{burn}, true, true, 1},
				{"missing-or-conflicting-child", p.engineDigest, []externalFilterRegistration{burn}, false, false, 1},
				{"standalone-not-Burn-upgradeable", p.engineDigest, []externalFilterRegistration{msiOnly}, true, false, 0},
				{"wrong-engine", "wrong-bytes", []externalFilterRegistration{burn}, true, false, 0},
				{"foreign-bundle-provider", p.engineDigest, []externalFilterRegistration{foreign}, true, false, 0},
				{"duplicate-unchanged-ARP", p.engineDigest, []externalFilterRegistration{burn, burn}, true, false, 0},
			} {
				t.Run(tt.name, func(t *testing.T) {
					called := 0
					got, ok := matchExternalFilterHiddenChild(tt.digest, tt.entries, basename, func(proof externalFilterPackage) bool {
						called++
						if proof != p {
							t.Fatalf("foreign MSI identity chosen: %#v", proof)
						}
						return tt.native
					})
					if ok != tt.want || called != tt.calls || (ok && got != p) {
						t.Fatalf("got=%#v ok=%v called=%d want %v/%d", got, ok, called, tt.want, tt.calls)
					}
				})
			}
		})
	}
}
