//go:build !windows

// SPDX-License-Identifier: MIT

package main

import "errors"

func readPublisherCredential() (string, error) {
	return "", errors.New("GitHub release publication uses the current user's Windows Credential Manager")
}
