//go:build arm64

package cbc

import (
	"crypto/aes"
	"math/rand"
	"testing"
)

// TestSboxMatchesFIPS197: the computed S-box equals FIPS 197 figure 7 for
// every input. The oracle is written out independently of the package's
// code: the inverse comes from a log/antilog table of the generator 3, and
// the affine transform from section 5.1.1, plus four values read from the
// figure.
func TestSboxMatchesFIPS197(t *testing.T) {
	var exp, log [256]int
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = x
		log[x] = i
		// multiply by the generator 3
		y := x << 1
		if y&0x100 != 0 {
			y ^= 0x11b
		}
		x = y ^ x
	}
	for v := 0; v < 256; v++ {
		inv := 0
		if v != 0 {
			inv = exp[(255-log[v])%255]
		}
		r := inv
		want := byte(0x63)
		for k := 0; k < 5; k++ {
			want ^= byte(r<<k | r>>(8-k))
		}
		if got := sbox(byte(v)); got != want {
			t.Fatalf("sbox(%#02x) = %#02x, want %#02x", v, got, want)
		}
	}
	// spot values from FIPS 197 figure 7
	for in, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16} {
		if got := sbox(in); got != want {
			t.Errorf("sbox(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}

// TestKeyScheduleMatchesStdlib: the schedule agrees with crypto/aes, observed
// through a block encryption, for every key size.
func TestKeyScheduleMatchesStdlib(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	for _, n := range []int{16, 24, 32} {
		for range 20 {
			key := make([]byte, n)
			rng.Read(key)
			c, err := NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			ref, _ := aes.NewCipher(key)
			pt := make([]byte, 16*9)
			rng.Read(pt)
			got, want := make([]byte, len(pt)), make([]byte, len(pt))
			c.EncryptECB(got, pt)
			for i := 0; i < len(pt); i += 16 {
				ref.Encrypt(want[i:], pt[i:i+16])
			}
			if string(got) != string(want) {
				t.Fatalf("AES-%d: kernel schedule differs from crypto/aes", 8*n)
			}
		}
	}
}

// TestGmulXtime pins the branch-free field arithmetic: FIPS 197 section 4.2
// gives {57}.{83} = {c1} and xtime({80}) = {1b}.
func TestGmulXtime(t *testing.T) {
	if got := gmul(0x57, 0x83); got != 0xc1 {
		t.Errorf("gmul(57,83) = %#02x", got)
	}
	if got := gmul(0x83, 0x57); got != 0xc1 {
		t.Errorf("gmul(83,57) = %#02x", got)
	}
	for in, want := range map[byte]byte{0x80: 0x1b, 0x57: 0xae, 0xae: 0x47, 0x47: 0x8e, 0x8e: 0x07, 0x00: 0x00, 0xff: 0xe5} {
		if got := xtime(in); got != want {
			t.Errorf("xtime(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}
