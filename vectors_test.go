package cbc

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSP80038AVectors: NIST SP 800-38A appendix F.2.1 to F.2.6, the CBC
// known-answer examples for AES-128, AES-192 and AES-256, in both directions
// and through the portable path as well as the kernel.
func TestSP80038AVectors(t *testing.T) {
	const iv = "000102030405060708090a0b0c0d0e0f"
	const pt = "6bc1bee22e409f96e93d7e117393172a" +
		"ae2d8a571e03ac9c9eb76fac45af8e51" +
		"30c81c46a35ce411e5fbc1191a0a52ef" +
		"f69f2445df4f9b17ad2b417be66c3710"
	for _, v := range []struct{ name, key, ct string }{
		{"F.2.1/AES-128", "2b7e151628aed2a6abf7158809cf4f3c",
			"7649abac8119b246cee98e9b12e9197d" +
				"5086cb9b507219ee95db113a917678b2" +
				"73bed6b8e3c1743b7116e69e22229516" +
				"3ff1caa1681fac09120eca307586e1a7"},
		{"F.2.3/AES-192", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
			"4f021db243bc633d7178183a9fa071e8" +
				"b4d9ada9ad7dedf4e5e738763f69145a" +
				"571b242012fb7ae07fa9baac3df102e0" +
				"08b0e27988598881d920a9e64f5615cd"},
		{"F.2.5/AES-256", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
			"f58c4c04d6e5f1ba779eabfb5f7bfbd6" +
				"9cfc4e967edb808d679f777bc6702c7d" +
				"39f23369a9d9bacfa530e26304231461" +
				"b2eb05e2c39be9fcda6c19078c6a9d1b"},
	} {
		for _, portable := range []bool{false, true} {
			c, err := NewCipher(unhex(t, v.key))
			if err != nil {
				t.Fatal(err)
			}
			if portable {
				c.accelerated = false
			}
			ivb, ptb, ctb := unhex(t, iv), unhex(t, pt), unhex(t, v.ct)
			got := make([]byte, len(ptb))
			c.Encrypt(got, ptb, ivb)
			if !bytes.Equal(got, ctb) {
				t.Errorf("%s accelerated=%v: Encrypt = %x", v.name, c.accelerated, got)
			}
			c.Decrypt(got, ctb, ivb)
			if !bytes.Equal(got, ptb) {
				t.Errorf("%s accelerated=%v: Decrypt = %x", v.name, c.accelerated, got)
			}
		}
	}
}

// TestOverlap: the same buffer in place is allowed; a shifted overlap panics
// on every path, as crypto/cipher does, instead of corrupting the output on
// the kernel path only.
func TestOverlap(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for _, c := range ciphers(t, rng) {
		iv := make([]byte, 16)
		buf := make([]byte, 16*20)
		for label, f := range map[string]func(){
			"decrypt dst ahead":  func() { c.Decrypt(buf[16:16*17], buf[:16*16], iv) },
			"decrypt dst behind": func() { c.Decrypt(buf[:16*16], buf[16:16*17], iv) },
			"decrypt by one":     func() { c.Decrypt(buf[1:16*2+1], buf[:16*2], iv) },
			"encrypt dst ahead":  func() { c.Encrypt(buf[16:16*17], buf[:16*16], iv) },
			"ecb dst ahead":      func() { c.EncryptECB(buf[16:16*17], buf[:16*16]) },
		} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("%s accelerated=%v: no panic", label, c.accelerated)
					}
				}()
				f()
			}()
		}
		// exact overlap, and disjoint buffers one block apart, stay allowed
		c.Decrypt(buf[:16*4], buf[:16*4], iv)
		c.Decrypt(buf[16*4:16*8], buf[:16*4], iv)
	}
}
