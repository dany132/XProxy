// SPDX-License-Identifier: MIT

// Package setupbundle packs the existing signed portable release into Setup.
// Its fixed trailer lets Setup verify the exact payload without unpacking it
// into an untrusted directory or accepting any paths from the bundle.
package setupbundle

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const MaxEXE = 96 << 20
const MaxManifest = 8192
const MaxSignature = 256
const footerSize = 8 + 4*8
const MinBundle = 2*1024 + 2 + footerSize
const MaxBundle = 2*MaxEXE + MaxManifest + MaxSignature + footerSize

var magic = [8]byte{'X', 'P', 'S', 'E', 'T', 'U', 'P', 1}

// SignaturePayload is the public signed envelope for the entire Setup file.
// The digest is computed by the caller over exactly size file bytes.
func SignaturePayload(repo, version string, size int64, digest [32]byte) []byte {
	return []byte(fmt.Sprintf("XProxy Setup v1\n%s\n%s\n%d\n%x\n", repo, version, size, digest))
}

// Read returns only bounded readers into the bundle. Signature and executable
// identity still need to be verified by the caller before any writes.
type Contents struct {
	Stub, EXE, Manifest, Signature *io.SectionReader
}

func valid(stub, exe, manifest, sig uint64) bool {
	return stub >= 1024 && stub <= MaxEXE && exe >= 1024 && exe <= MaxEXE &&
		manifest > 0 && manifest <= MaxManifest && sig > 0 && sig <= MaxSignature
}

func Read(r io.ReaderAt, size int64) (Contents, error) {
	var result Contents
	fail := errors.New("malformed XProxy Setup bundle")
	if size < MinBundle || size > MaxBundle {
		return result, fail
	}
	var footer [footerSize]byte
	if n, err := r.ReadAt(footer[:], size-footerSize); n != len(footer) || err != nil || !bytes.Equal(footer[:8], magic[:]) {
		return result, fail
	}
	length := func(i int) uint64 { return binary.LittleEndian.Uint64(footer[8+i*8:]) }
	a, b, c, d := length(0), length(1), length(2), length(3)
	// Individual bounds are validated before summing; malicious overflow is
	// impossible and every section must account for all bytes before footer.
	if !valid(a, b, c, d) || a+b+c+d != uint64(size-footerSize) {
		return result, fail
	}
	result.Stub = io.NewSectionReader(r, 0, int64(a))
	result.EXE = io.NewSectionReader(r, int64(a), int64(b))
	result.Manifest = io.NewSectionReader(r, int64(a+b), int64(c))
	result.Signature = io.NewSectionReader(r, int64(a+b+c), int64(d))
	return result, nil
}

func Write(w io.Writer, stub, exe io.Reader, stubLen, exeLen int64, manifest, signature []byte) error {
	if !valid(uint64(stubLen), uint64(exeLen), uint64(len(manifest)), uint64(len(signature))) {
		return errors.New("invalid Setup bundle section sizes")
	}
	if _, err := io.CopyN(w, stub, stubLen); err != nil {
		return err
	}
	if _, err := io.CopyN(w, exe, exeLen); err != nil {
		return err
	}
	if _, err := io.Copy(w, bytes.NewReader(manifest)); err != nil {
		return err
	}
	if _, err := io.Copy(w, bytes.NewReader(signature)); err != nil {
		return err
	}
	var footer [footerSize]byte
	copy(footer[:8], magic[:])
	for i, n := range []uint64{uint64(stubLen), uint64(exeLen), uint64(len(manifest)), uint64(len(signature))} {
		binary.LittleEndian.PutUint64(footer[8+i*8:], n)
	}
	_, err := io.Copy(w, bytes.NewReader(footer[:]))
	return err
}
