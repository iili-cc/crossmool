package crossmool

// Tests for the 1.10.0 Seal facade. They mirror the cross-language contract
// (userdoc/1.10.0-seal-facade-contract.md §5 fixed vectors, §6 test list) so that
// every language binding asserts the same bytes and the same error behaviour.

import (
	"strings"
	"testing"
)

// Contract §5 fixed vector inputs — do not edit.
const (
	sealVecKey       = "00112233445566778899aabbccddeeff"
	sealVecIV        = "000102030405060708090a0b"
	sealVecPlain     = "crossmool facade 1.10"
	sealVecAAD       = "orderId=123"
	sealVecHmacKey   = "00112233445566778899aabbccddeeff"
	sealVecNoAADCT   = "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d"
	sealVecWithAADCT = "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd"
	sealVecDigest    = "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb"
	sealVecHmac      = "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360"
)

// 1. Fixed vector: encrypt without AAD is byte-for-byte equal.
func TestSeal_Encrypt_FixedVector_NoAAD(t *testing.T) {
	got, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Iv: sealVecIV})
	if err != nil {
		t.Fatalf("SealEncrypt: %v", err)
	}
	if got != sealVecNoAADCT {
		t.Fatalf("ciphertext mismatch\n got: %s\nwant: %s", got, sealVecNoAADCT)
	}
	if got != strings.ToLower(got) {
		t.Fatalf("ciphertext must be lowercase hex, got %s", got)
	}
}

// 2. Fixed vector: encrypt with AAD is byte-for-byte equal.
func TestSeal_Encrypt_FixedVector_WithAAD(t *testing.T) {
	got, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Iv: sealVecIV, Aad: sealVecAAD})
	if err != nil {
		t.Fatalf("SealEncrypt: %v", err)
	}
	if got != sealVecWithAADCT {
		t.Fatalf("ciphertext mismatch\n got: %s\nwant: %s", got, sealVecWithAADCT)
	}
}

// 3. Fixed vector: digest.
func TestSeal_Digest_FixedVector(t *testing.T) {
	if got := SealDigest(sealVecPlain); got != sealVecDigest {
		t.Fatalf("digest mismatch\n got: %s\nwant: %s", got, sealVecDigest)
	}
}

// 4. Fixed vector: hmac.
func TestSeal_Hmac_FixedVector(t *testing.T) {
	got, err := SealHmac(sealVecPlain, sealVecHmacKey)
	if err != nil {
		t.Fatalf("SealHmac: %v", err)
	}
	if got != sealVecHmac {
		t.Fatalf("hmac mismatch\n got: %s\nwant: %s", got, sealVecHmac)
	}
}

// 5. Omitting the IV yields two different ciphertexts that both decrypt back.
func TestSeal_Encrypt_RandomIVWhenOmitted(t *testing.T) {
	first, err := SealEncrypt(sealVecPlain, sealVecKey, nil)
	if err != nil {
		t.Fatalf("SealEncrypt #1: %v", err)
	}
	second, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{})
	if err != nil {
		t.Fatalf("SealEncrypt #2: %v", err)
	}
	if first == second {
		t.Fatalf("random IV path produced identical ciphertexts: %s", first)
	}
	for _, ct := range []string{first, second} {
		plain, err := SealDecrypt(ct, sealVecKey, nil)
		if err != nil {
			t.Fatalf("SealDecrypt(%s): %v", ct, err)
		}
		if plain != sealVecPlain {
			t.Fatalf("round trip mismatch: got %q want %q", plain, sealVecPlain)
		}
	}
}

// 6. decrypt auto-detects Base64 input.
func TestSeal_Decrypt_AutoDetectsBase64(t *testing.T) {
	raw, err := DecodeHexString(sealVecNoAADCT)
	if err != nil {
		t.Fatalf("decode fixed vector: %v", err)
	}
	b64 := EncodeBase64(raw)

	plain, err := SealDecrypt(b64, sealVecKey, nil)
	if err != nil {
		t.Fatalf("SealDecrypt(base64): %v", err)
	}
	if plain != sealVecPlain {
		t.Fatalf("base64 round trip mismatch: got %q want %q", plain, sealVecPlain)
	}

	// Base64 output from encrypt must also be readable by the same decrypt.
	ct, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Encoding: "base64"})
	if err != nil {
		t.Fatalf("SealEncrypt(base64): %v", err)
	}
	if IsHexString(ct) {
		t.Fatalf("encoding=base64 still returned hex: %s", ct)
	}
	plain, err = SealDecrypt(ct, sealVecKey, nil)
	if err != nil {
		t.Fatalf("SealDecrypt(encrypt-base64): %v", err)
	}
	if plain != sealVecPlain {
		t.Fatalf("base64 encrypt round trip mismatch: got %q want %q", plain, sealVecPlain)
	}
}

// 7. AAD mismatch is an error (B-8), never garbage plaintext.
func TestSeal_Decrypt_AADMismatchRejected(t *testing.T) {
	ct, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Aad: sealVecAAD})
	if err != nil {
		t.Fatalf("SealEncrypt: %v", err)
	}
	for name, opts := range map[string]*SealOpts{
		"no aad":        nil,
		"different aad": {Aad: "orderId=124"},
	} {
		if plain, err := SealDecrypt(ct, sealVecKey, opts); err == nil {
			t.Fatalf("%s: expected an authentication error, got plaintext %q", name, plain)
		}
	}
	// The matching AAD still works.
	plain, err := SealDecrypt(ct, sealVecKey, &SealOpts{Aad: sealVecAAD})
	if err != nil {
		t.Fatalf("SealDecrypt with matching aad: %v", err)
	}
	if plain != sealVecPlain {
		t.Fatalf("round trip mismatch: got %q want %q", plain, sealVecPlain)
	}
}

// 8. Invalid keys are parameter errors (B-1).
func TestSeal_InvalidKeyRejected(t *testing.T) {
	badKeys := []string{
		"",
		"00112233445566778899aabbccddee",    // 30 hex chars
		"00112233445566778899aabbccddeeff0", // 33 hex chars
		"zz112233445566778899aabbccddeeff",  // not hex
	}
	for _, key := range badKeys {
		if _, err := SealEncrypt("x", key, nil); err == nil {
			t.Fatalf("SealEncrypt accepted invalid key %q", key)
		} else if !isSealParamErr(err) {
			t.Fatalf("SealEncrypt(%q) error is not a parameter error: %v", key, err)
		}
		if _, err := SealDecrypt(sealVecNoAADCT, key, nil); err == nil {
			t.Fatalf("SealDecrypt accepted invalid key %q", key)
		}
		if _, err := SealHmac("x", key); err == nil {
			t.Fatalf("SealHmac accepted invalid key %q", key)
		}
	}
}

// 9. Wrong IV length is a parameter error (B-2).
func TestSeal_InvalidIVRejected(t *testing.T) {
	badIVs := []string{
		"000102030405060708090a",     // 22 hex chars (11 bytes)
		"000102030405060708090a0b0c", // 26 hex chars (13 bytes)
		"000102030405060708090a0",    // odd length
		"zz0102030405060708090a0b",   // not hex
	}
	for _, iv := range badIVs {
		if _, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Iv: iv}); err == nil {
			t.Fatalf("SealEncrypt accepted invalid iv %q", iv)
		} else if !isSealParamErr(err) {
			t.Fatalf("SealEncrypt(iv=%q) error is not a parameter error: %v", iv, err)
		}
	}
}

// 10. Empty plaintext round trip (B-3).
func TestSeal_EmptyPlaintextRoundTrip(t *testing.T) {
	ct, err := SealEncrypt("", sealVecKey, &SealOpts{Iv: sealVecIV})
	if err != nil {
		t.Fatalf("SealEncrypt(empty): %v", err)
	}
	plain, err := SealDecrypt(ct, sealVecKey, nil)
	if err != nil {
		t.Fatalf("SealDecrypt(empty): %v", err)
	}
	if plain != "" {
		t.Fatalf("empty plaintext round trip returned %q", plain)
	}
	// digest/hmac accept the empty string too (B-4).
	if got := SealDigest(""); len(got) != 64 {
		t.Fatalf("SealDigest(\"\") length = %d, want 64", len(got))
	}
	if got, err := SealHmac("", sealVecKey); err != nil || len(got) != 64 {
		t.Fatalf("SealHmac(\"\") = (%q, %v), want 64 hex chars", got, err)
	}
}

// 11. A tampered signature is false, not an error (B-7).
func TestSeal_Verify_TamperedSignatureIsFalse(t *testing.T) {
	pubHex, privHex, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex: %v", err)
	}
	sig, err := SealSign(sealVecPlain, privHex)
	if err != nil {
		t.Fatalf("SealSign: %v", err)
	}
	if len(sig) < 140 || len(sig) > 144 {
		t.Fatalf("signature hex length = %d, want 140..144", len(sig))
	}
	ok, err := SealVerify(sealVecPlain, sig, pubHex)
	if err != nil {
		t.Fatalf("SealVerify(valid): %v", err)
	}
	if !ok {
		t.Fatalf("SealVerify rejected a valid signature")
	}

	// Flip one hex character in the signature.
	last := sig[len(sig)-1:]
	replacement := "0"
	if last == "0" {
		replacement = "1"
	}
	tampered := sig[:len(sig)-1] + replacement
	ok, err = SealVerify(sealVecPlain, tampered, pubHex)
	if err != nil {
		t.Fatalf("SealVerify(tampered) returned an error, want (false, nil): %v", err)
	}
	if ok {
		t.Fatalf("SealVerify accepted a tampered signature")
	}

	// A different message is false as well.
	if ok, err = SealVerify(sealVecPlain+"x", sig, pubHex); err != nil || ok {
		t.Fatalf("SealVerify(other data) = (%v, %v), want (false, nil)", ok, err)
	}

	// A wrong but well-formed public key is false, not an error (§5).
	otherPub, _, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex #2: %v", err)
	}
	if ok, err = SealVerify(sealVecPlain, sig, otherPub); err != nil || ok {
		t.Fatalf("SealVerify(wrong public key) = (%v, %v), want (false, nil)", ok, err)
	}

	// Malformed arguments are errors.
	if _, err = SealVerify(sealVecPlain, "not-hex", pubHex); err == nil {
		t.Fatalf("SealVerify accepted a non-hex signature")
	}
	if _, err = SealVerify(sealVecPlain, sig, ""); err == nil {
		t.Fatalf("SealVerify accepted an empty public key")
	}
}

// 12. keygen output shape and freshness.
func TestSeal_Keygen(t *testing.T) {
	first := SealKeygen()
	second := SealKeygen()
	if len(first) != 32 {
		t.Fatalf("SealKeygen length = %d, want 32", len(first))
	}
	if !IsHexString(first) || first != strings.ToLower(first) {
		t.Fatalf("SealKeygen must return lowercase hex, got %s", first)
	}
	if first == second {
		t.Fatalf("two consecutive SealKeygen calls returned the same key: %s", first)
	}
	// The generated key is directly usable everywhere.
	ct, err := SealEncrypt(sealVecPlain, first, nil)
	if err != nil {
		t.Fatalf("SealEncrypt with generated key: %v", err)
	}
	if plain, err := SealDecrypt(ct, first, nil); err != nil || plain != sealVecPlain {
		t.Fatalf("round trip with generated key = (%q, %v)", plain, err)
	}
	if _, err := SealHmac(sealVecPlain, first); err != nil {
		t.Fatalf("SealHmac with generated key: %v", err)
	}
}

// Extra: invalid encoding value is a parameter error (§2 allows only hex/base64).
func TestSeal_InvalidEncodingRejected(t *testing.T) {
	if _, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Encoding: "utf8"}); err == nil {
		t.Fatalf(`SealEncrypt accepted encoding "utf8"`)
	}
	if _, err := SealEncrypt(sealVecPlain, sealVecKey, &SealOpts{Encoding: "HEX"}); err == nil {
		t.Fatalf(`SealEncrypt accepted encoding "HEX"`)
	}
}

// isSealParamErr reports whether err is (or wraps) ErrSealInvalidParam.
func isSealParamErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrSealInvalidParam.Error())
}
