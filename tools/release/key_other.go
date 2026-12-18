//go:build !windows

// SPDX-License-Identifier: MIT
package main

import "errors"

func protectSeed(_ []byte, _ bool) ([]byte, error) {
	return nil, errors.New("release signing requires Windows and the owner account's DPAPI")
}
