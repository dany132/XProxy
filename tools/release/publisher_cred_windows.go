//go:build windows

// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"
)

type publisherCredentialW struct {
	flags, typ              uint32
	target, comment         *uint16
	lastWritten             syscall.Filetime
	blobSize                uint32
	blob                    *byte
	persist, attributeCount uint32
	attributes              uintptr
	targetAlias, username   *uint16
}

func readPublisherCredential() (string, error) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	name, err := syscall.UTF16PtrFromString(publisherCredential)
	if err != nil {
		return "", errors.New("invalid XProxy publisher credential target")
	}
	var cred *publisherCredentialW
	ok, _, _ := advapi.NewProc("CredReadW").Call(
		uintptr(unsafe.Pointer(name)), 1, 0, uintptr(unsafe.Pointer(&cred)),
	)
	if ok == 0 || cred == nil {
		return "", errors.New("Windows Credential Manager has no readable generic credential named " + publisherCredential)
	}
	defer advapi.NewProc("CredFree").Call(uintptr(unsafe.Pointer(cred)))
	if cred.typ != 1 || cred.blob == nil || cred.blobSize == 0 || cred.blobSize > 1024 {
		return "", errors.New("Windows publisher credential has an invalid type or length")
	}
	b := unsafe.Slice(cred.blob, int(cred.blobSize))
	defer clear(b)
	// Windows Credential Manager uses UTF-16LE for text credentials. Also
	// accept a caller that saved the same ASCII token in a generic credential.
	if len(b)%2 == 0 && len(b) >= 2 && b[1] == 0 {
		copyBytes := make([]byte, len(b)/2)
		defer clear(copyBytes)
		for i := range copyBytes {
			if b[2*i+1] != 0 {
				return "", errors.New("Windows publisher credential is not an ASCII GitHub token")
			}
			copyBytes[i] = b[2*i]
		}
		return strings.TrimRight(string(copyBytes), "\x00"), nil
	}
	return strings.TrimRight(string(b), "\x00"), nil
}
