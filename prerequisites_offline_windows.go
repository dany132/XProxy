//go:build windows && offline_prerequisites && !public_release

package main

import _ "embed"

//go:embed payload/Windows.Packet.Filter.3.6.2.1.x64.msi
var driverInstaller []byte

//go:embed payload/VC_redist.x64.exe
var vcInstaller []byte

func embeddedPrerequisite(msi bool) []byte {
	if msi {
		return driverInstaller
	}
	return vcInstaller
}
