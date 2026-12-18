//go:build windows && !public_release

package main

import _ "embed"

//go:embed payload/xray.zip
var xrayArchive []byte

//go:embed payload/proxifyre.zip
var filterArchive []byte
