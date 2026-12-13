package cbc

import (
	"bytes"
	"crypto/cipher"
	"math/rand"
	"testing"
)

// TestDecryptSectorsIVsAliasDst: the IVs may be laid out in the head of the
// output buffer (as EncryptECB can compute them in place); sector i is
// written before the IV of sector i+1 is read, so ivs must be read first.
func TestDecryptSectorsIVsAliasDst(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	const ss, n = 32, 4
	for _, c := range ciphers(t, rng) {
		ct := make([]byte, ss*n)
		rng.Read(ct)
		ivs := make([]byte, 16*n)
		rng.Read(ivs)
		want := make([]byte, len(ct))
		for i := range n {
			cipher.NewCBCDecrypter(c.b, ivs[16*i:16*i+16]).CryptBlocks(want[i*ss:(i+1)*ss], ct[i*ss:(i+1)*ss])
		}
		dst := make([]byte, len(ct))
		copy(dst, ivs)
		c.DecryptSectors(dst, ct, ss, dst[:16*n])
		if !bytes.Equal(dst, want) {
			t.Fatalf("%s: ivs inside dst gives a wrong plaintext", name(c, len(ct)))
		}
	}
}

// TestOverlapBoundaries: dst and src that share a single byte are refused,
// adjacent windows that share none are accepted, in both directions, for
// Decrypt and DecryptSectors.
func TestOverlapBoundaries(t *testing.T) {
	c, _ := NewCipher(make([]byte, 16))
	buf := make([]byte, 80)
	iv := make([]byte, 16)
	panics := func(f func()) (p bool) {
		defer func() { p = recover() != nil }()
		f()
		return
	}
	for label, tc := range map[string]struct {
		d, s int
		want bool
	}{
		"dst starts at last byte of src": {31, 0, true},
		"dst starts one past src":        {32, 0, false},
		"dst ends at first byte of src":  {0, 31, true},
		"dst ends one before src":        {0, 32, false},
		"exact overlap":                  {0, 0, false},
		"dst starts one byte into src":   {1, 0, true},
	} {
		dst, src := buf[tc.d:tc.d+32], buf[tc.s:tc.s+32]
		if got := panics(func() { c.Decrypt(dst, src, iv) }); got != tc.want {
			t.Errorf("Decrypt %s: panic=%v, want %v", label, got, tc.want)
		}
		if got := panics(func() { c.DecryptSectors(dst, src, 16, make([]byte, 32)) }); got != tc.want {
			t.Errorf("DecryptSectors %s: panic=%v, want %v", label, got, tc.want)
		}
	}
}

// TestPortablePathWhenNotAccelerated: with accelerated cleared and the
// kernel schedules gone, decryption and ECB must take the portable path,
// not dereference the missing schedules.
func TestPortablePathWhenNotAccelerated(t *testing.T) {
	key := make([]byte, 16)
	c, _ := NewCipher(key)
	ref, _ := NewCipher(key)
	ref.accelerated = false
	c.accelerated, c.dec, c.enc = false, nil, nil
	pt := make([]byte, 64)
	for i := range pt {
		pt[i] = byte(i)
	}
	iv := make([]byte, 16)
	got, want := make([]byte, 64), make([]byte, 64)
	c.Decrypt(got, pt, iv)
	ref.Decrypt(want, pt, iv)
	if !bytes.Equal(got, want) {
		t.Fatal("portable Decrypt differs")
	}
	c.EncryptECB(got, pt)
	ref.EncryptECB(want, pt)
	if !bytes.Equal(got, want) {
		t.Fatal("portable EncryptECB differs")
	}
}
