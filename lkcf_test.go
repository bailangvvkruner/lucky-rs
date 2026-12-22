package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLKCFRoundTrip(t *testing.T) {
	for _, size := range []int{0, 10, 1000, 16383, 16384, 20000, 100000} {
		plain := bytes.Repeat([]byte("{\"k\":\"v\"}"), size/8+1)[:size]
		enc, err := encodeLKCF(plain)
		if err != nil {
			t.Fatalf("encode %d: %v", size, err)
		}
		if string(enc[:4]) != "LKCF" || enc[4] != 2 || enc[5] != 1 {
			t.Fatalf("bad header for %d", size)
		}
		dec, err := decodeLKCF(enc)
		if err != nil {
			t.Fatalf("decode %d: %v", size, err)
		}
		if !bytes.Equal(plain, dec) {
			t.Fatalf("round trip mismatch at %d", size)
		}
		// Tampering must be detected.
		bad := append([]byte(nil), enc...)
		bad[30] ^= 0x55
		if _, err := decodeLKCF(bad); err == nil {
			t.Fatalf("tampered file decoded at %d", size)
		}
	}
}

func TestDecodeOfficialLKCF(t *testing.T) {
	data, err := os.ReadFile("/workspace/lucky-official/data/lucky_base.lkcf")
	if err != nil {
		t.Skip("official sample unavailable")
	}
	plain, err := decodeLKCF(data)
	if err != nil {
		t.Fatalf("decode official: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(plain, &m); err != nil {
		t.Fatalf("official plaintext not JSON: %v", err)
	}
	if m["AdminAccount"] != "666" {
		t.Fatalf("unexpected official account: %v", m["AdminAccount"])
	}
}

func TestLKCFCompressedFile(t *testing.T) {
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("0123456789abcdef"), 3000)
	p := filepath.Join(dir, "big.lkcf")
	if err := writeLKCFFile(p, plain); err != nil {
		t.Fatal(err)
	}
	enc, _ := os.ReadFile(p)
	if enc[6] != 1 {
		t.Fatalf("expected compressed large file, flag=%d", enc[6])
	}
	dec, err := decodeLKCF(enc)
	if err != nil || !bytes.Equal(dec, plain) {
		t.Fatalf("compressed round trip failed: %v", err)
	}
}
