//go:build windows

// SPDX-License-Identifier: MIT
package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

type dpapiBlob struct {
	size uint32
	data *byte
}

func protectSeed(in []byte, encrypt bool) ([]byte, error) {
	if len(in) == 0 || len(in) > 65536 {
		return nil, fmt.Errorf("invalid DPAPI input length")
	}
	dll := syscall.NewLazyDLL("crypt32.dll")
	kernel := syscall.NewLazyDLL("kernel32.dll")
	name := "CryptUnprotectData"
	if encrypt {
		name = "CryptProtectData"
	}
	src := dpapiBlob{uint32(len(in)), &in[0]}
	var dst dpapiBlob
	r, _, e := dll.NewProc(name).Call(uintptr(unsafe.Pointer(&src)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&dst)))
	runtime.KeepAlive(in)
	if r == 0 {
		return nil, fmt.Errorf("Windows DPAPI: %w", e)
	}
	if dst.data == nil {
		return nil, fmt.Errorf("Windows DPAPI produced empty data")
	}
	defer kernel.NewProc("LocalFree").Call(uintptr(unsafe.Pointer(dst.data)))
	if dst.size == 0 || dst.size > 65536 {
		return nil, fmt.Errorf("invalid DPAPI data length")
	}
	b := unsafe.Slice(dst.data, int(dst.size))
	out := append([]byte(nil), b...)
	clear(b)
	return out, nil
}
