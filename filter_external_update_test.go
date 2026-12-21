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
