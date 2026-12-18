//go:build windows && (!offline_prerequisites || public_release)

package main

func embeddedPrerequisite(msi bool) []byte { return nil }
