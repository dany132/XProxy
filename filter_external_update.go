package main

import (
	"fmt"
	"strings"
)

// These first-party setup files are intentionally unsigned upstream. Never run
// a dynamically discovered installer or infer trust from its Publisher field.
// Any future pair needs a new reviewed pin and a native upgrade/rollback test.
const externalFilterFromVersion = "2.10.1"
const externalFilterToVersion = "2.11.0"
const externalFilterBundleUpgradeCode = "{7E9A39B2-7668-4FE8-AA08-DBD80733E986}"

type externalFilterPackage struct {
	version, bundle, product, digest, engineDigest string
	size                                           int64
}

var externalFilterFrom = externalFilterPackage{
	externalFilterFromVersion, "{664A1363-A48B-4184-8E66-C0819EA5EDD1}", "{7FFC2115-1AE3-5C04-AB19-9562FADFE28F}",
	"af88802a7b8ab204b7de60f021ad46bfbd84367fd79b13f412c9e2da3b5689c5",
	"db1656ba753a6a5226cc9094d6a8d31f2167ade0e12013bdaa4bb077824a67b9", 3159658,
}
var externalFilterTo = externalFilterPackage{
	externalFilterToVersion, "{4D8D46EE-71F4-4DD9-BB91-9CDAA5E397BB}", "{286F3844-BB37-5EC8-BABE-3F2E4E0AD8A4}",
	"4ffa415134d8ff3983b2cfa594bf7c2460751a97f19cdf7b7d4b7d7f401e5d7e",
	"971e6597c107ed06686901ba2f6ad319c3b5c4a57bc841fe17046f39509a07ac", 2985256,
}

func (p externalFilterPackage) filename() string {
	return "ProxiFyre-" + p.version + "-win-x64-setup.exe"
}
func (p externalFilterPackage) url() string {
	return "https://github.com/wiresock/proxifyre/releases/download/v" + p.version + "/" + p.filename()
}

func externalFilterOffer(u componentUpdate) bool {
	p := externalFilterTo
	return u.Found && u.Current == externalFilterFromVersion && u.Latest == p.version &&
		u.Package.Name == p.filename() && releaseURL(u.Package.URL, filterRepo, "/releases/download/v"+p.version+"/"+p.filename()) &&
		u.Package.State == "uploaded" && u.Package.Size == p.size && u.Package.Digest == "sha256:"+p.digest
}

type externalFilterRegistration struct {
	Key, View, Name, Manufacturer, Version, BundleVersion, CachePath, Provider string
	MSI                                                                        int
	UpgradeCodes                                                               []string
}

func filterVersionAtLeast(v, floor [4]uint32) bool {
	for i := range v {
		if v[i] != floor[i] {
			return v[i] > floor[i]
		}
	}
	return true
}

func filter211DriverIssue(v [4]uint32) string {
	if v[0] == 0 {
		return "не удалось определить версию драйвера Windows Packet Filter"
	}
	if v[0] != 3 || !filterVersionAtLeast(v, [4]uint32{3, 6, 1, 0}) {
		return fmt.Sprintf("Windows Packet Filter %d.%d.%d.%d несовместим с ProxiFyre 2.11.0: нужен драйвер от 3.6.1 до версии 4", v[0], v[1], v[2], v[3])
	}
	return ""
}

func externalFilterVersionMatches(got, expected string) bool {
	return got == expected || got == expected+".0"
}

func (p externalFilterPackage) registrationMatches(entries []externalFilterRegistration, basename func(string) string) bool {
	if len(entries) != 2 {
		return false
	}
	bundle, msi := false, false
	for _, r := range entries {
		if r.View != "native" || r.Name != "ProxiFyre" || r.Manufacturer != "NT KERNEL" ||
			!externalFilterVersionMatches(r.Version, p.version) {
			return false
		}
		switch {
		case strings.EqualFold(r.Key, p.bundle):
			bundle = r.MSI == 0 && externalFilterVersionMatches(r.BundleVersion, p.version) &&
				len(r.UpgradeCodes) == 1 && strings.EqualFold(r.UpgradeCodes[0], externalFilterBundleUpgradeCode) &&
				strings.EqualFold(r.Provider, p.bundle) && basename(r.CachePath) == p.filename()
		case strings.EqualFold(r.Key, p.product):
			msi = r.MSI == 1 && r.BundleVersion == "" && len(r.UpgradeCodes) == 0 && r.Provider == ""
		default:
			return false
		}
	}
	return bundle && msi
}

// Identity shared by the read-only UI and the stricter installer gate.
func matchExternalFilterInstallation(digest string, entries []externalFilterRegistration, basename func(string) string, productState func(string) int32) (externalFilterPackage, bool) {
	packages := [...]externalFilterPackage{externalFilterFrom, externalFilterTo}
	for i, p := range packages {
		if digest == p.engineDigest && p.registrationMatches(entries, basename) &&
			productState(p.product) == 5 && productState(packages[1-i].product) == -1 {
			return p, true
		}
	}
	return externalFilterPackage{}, false
}

// An exact Burn record is only a candidate, never sufficient on its own.
// Keep this fallback separate from the existing ARP/update offer predicate:
// an MSI-only install must not be sent through a Burn-owned upgrade/rollback.
func matchExternalFilterHiddenChild(digest string, entries []externalFilterRegistration, basename func(string) string,
	prove func(externalFilterPackage) bool,
) (externalFilterPackage, bool) {
	if len(entries) != 1 || prove == nil {
		return externalFilterPackage{}, false
	}
	for _, p := range []externalFilterPackage{externalFilterFrom, externalFilterTo} {
		if digest == p.engineDigest && legacyProxiRegistration(p, entries, basename) == legacyProxiBundleMode && prove(p) {
			return p, true
		}
	}
	return externalFilterPackage{}, false
}

type externalFilterPhase string

const (
	externalInstalling     externalFilterPhase = "installing"
	externalActivated      externalFilterPhase = "activated"
	externalDeinstalling   externalFilterPhase = "uninstalling-new"
	externalRestoring      externalFilterPhase = "installing-previous"
	externalRebootRequired externalFilterPhase = "reboot-required"
)

func externalFilterExit(code uint32) error {
	switch code {
	case 0:
		return nil
	case 1641, 3010, 0x80070669, 0x80070bc2:
		return errExternalFilterReboot
	default:
		return fmt.Errorf("официальный установщик ProxiFyre завершился с кодом 0x%08X", code)
	}
}

var errExternalFilterReboot = fmt.Errorf("установщик ProxiFyre запросил перезагрузку; XProxy её не выполняет")
