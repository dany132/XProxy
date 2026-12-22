package setupbundle

import (
	"bytes"
	"io"
	"testing"
)

func TestSetupBundleRoundTripAndBounds(t *testing.T) {
	stub := bytes.Repeat([]byte{0x23}, 2048)
	exe := bytes.Repeat([]byte{0x57}, 3072)
	m, s := []byte("manifest"), []byte("signature")
	var b bytes.Buffer
	if err := Write(&b, bytes.NewReader(stub), bytes.NewReader(exe), int64(len(stub)), int64(len(exe)), m, s); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	out, err := Read(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range []*io.SectionReader{out.Stub, out.EXE, out.Manifest, out.Signature} {
		got, e := io.ReadAll(r)
		if e != nil || !bytes.Equal(got, [][]byte{stub, exe, m, s}[i]) {
			t.Fatalf("section %d", i)
		}
	}
	for i, bad := range [][]byte{raw[:len(raw)-1], append(bytes.Clone(raw), 0), bytes.Clone(raw), bytes.Clone(raw)} {
		switch i {
		case 2:
			clear(bad[len(bad)-32:])
		case 3:
			for j := len(bad) - 8; j < len(bad); j++ {
				bad[j] = 0xff
			}
		}
		if _, e := Read(bytes.NewReader(bad), int64(len(bad))); e == nil {
			t.Fatalf("allowed malformed bundle %d", i)
		}
	}
	if e := Write(io.Discard, bytes.NewReader(stub), bytes.NewReader(exe), int64(len(stub)), -1, m, s); e == nil {
		t.Fatal("negative size accepted")
	}
}
