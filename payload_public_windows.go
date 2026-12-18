//go:build windows && public_release

package main

// Public release builds do not distribute third-party binaries.
var xrayArchive []byte
var filterArchive []byte
