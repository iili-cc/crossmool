package crossmool

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

func TestSM2_EncryptDecrypt_SignVerify(t *testing.T) {
	pubDER, privDER, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	msg := []byte("hello sm2")

	// Encrypt / Decrypt
	ct, err := EncryptBytes(pubDER, msg)
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}

	pt, err := DecryptBytes(privDER, ct)
	if err != nil {
		t.Fatalf("DecryptBytes failed: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("decrypted plaintext mismatch: got %x want %x", pt, msg)
	}

	// Sign / Verify
	sig, err := SignBytes(privDER, msg)
	if err != nil {
		t.Fatalf("SignBytes failed: %v", err)
	}
	ok, err := VerifyBytes(pubDER, msg, sig)
	if err != nil {
		t.Fatalf("VerifyBytes failed: %v", err)
	}
	if !ok {
		t.Fatalf("signature verify returned false")
	}
}

func TestSM2_StringHex_EncryptDecrypt_SignVerify(t *testing.T) {
	pubHex, privHex, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex failed: %v", err)
	}

	msg := "hello sm2 string hex"

	// Encrypt -> Hex output
	ctHex, err := EncryptDefault(pubHex, msg)
	if err != nil {
		t.Fatalf("EncryptDefault failed: %v", err)
	}

	// Decrypt
	pt, err := Decrypt(privHex, ctHex)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if pt != msg {
		t.Fatalf("Decrypt returned mismatch: got %q want %q", pt, msg)
	}

	// EncryptSign (Hex)
	pair, err := EncryptSignDefault(pubHex, privHex, msg)
	if err != nil {
		t.Fatalf("EncryptSignDefault failed: %v", err)
	}

	// Verify signature over ciphertext
	ok, err := Verify(pubHex, pair.Ciphertext, pair.Signature)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !ok {
		t.Fatalf("signature verify returned false")
	}

	// VerifyDecrypt
	dec, err := VerifyDecrypt(pubHex, privHex, pair.Ciphertext, pair.Signature)
	if err != nil {
		t.Fatalf("VerifyDecrypt failed: %v", err)
	}
	if dec != msg {
		t.Fatalf("VerifyDecrypt returned mismatch: got %q want %q", dec, msg)
	}
}

func TestSM2_StringBase64_EncryptDecrypt_SignVerify(t *testing.T) {
	pubB64, privB64, err := GenerateKeyPairBase64()
	if err != nil {
		t.Fatalf("GenerateKeyPairBase64 failed: %v", err)
	}

	msg := "hello sm2 string base64"

	// Encrypt -> Base64 output
	ctB64, err := Encrypt(pubB64, msg, true)
	if err != nil {
		t.Fatalf("Encrypt (base64) failed: %v", err)
	}

	// Decrypt
	pt, err := Decrypt(privB64, ctB64)
	if err != nil {
		t.Fatalf("Decrypt (base64) failed: %v", err)
	}
	if pt != msg {
		t.Fatalf("Decrypt returned mismatch: got %q want %q", pt, msg)
	}

	// EncryptSign (Base64)
	pair, err := EncryptSign(pubB64, privB64, msg, true)
	if err != nil {
		t.Fatalf("EncryptSign (base64) failed: %v", err)
	}

	// Verify signature over ciphertext
	ok, err := Verify(pubB64, pair.Ciphertext, pair.Signature)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !ok {
		t.Fatalf("signature verify returned false")
	}

	// VerifyDecrypt
	dec, err := VerifyDecrypt(pubB64, privB64, pair.Ciphertext, pair.Signature)
	if err != nil {
		t.Fatalf("VerifyDecrypt failed: %v", err)
	}
	if dec != msg {
		t.Fatalf("VerifyDecrypt returned mismatch: got %q want %q", dec, msg)
	}
}

// ========================
// Security regression tests (scalar bounds, empty plaintext, typed errors)
// ========================

// TestSM2_PrivateScalarBoundRejectsNMinusOne is the regression guard for the
// GB/T 32918.1 range: a raw private scalar must satisfy 1 <= d <= n-2.
// d == n-1 is not a cosmetic exclusion: SM2 signing needs the inverse of
// (1 + d) mod n, and d = n-1 gives (1 + d) ≡ 0 mod n, so such a key cannot
// sign at all. It is refused at import with a typed error.
func TestSM2_PrivateScalarBoundRejectsNMinusOne(t *testing.T) {
	n := sm2.P256().Params().N

	nMinus1 := new(big.Int).Sub(n, big.NewInt(1)).FillBytes(make([]byte, 32))
	nMinus2 := new(big.Int).Sub(n, big.NewInt(2)).FillBytes(make([]byte, 32))
	one := big.NewInt(1).FillBytes(make([]byte, 32))
	zero := make([]byte, 32)

	if _, err := parseRawPrivateKeyScalar(nMinus1); !errors.Is(err, ErrInvalidPrivateScalar) {
		t.Fatalf("d = n-1 must be rejected with ErrInvalidPrivateScalar, got err=%v", err)
	}
	if _, err := parseRawPrivateKeyScalar(zero); !errors.Is(err, ErrInvalidPrivateScalar) {
		t.Fatalf("d = 0 must be rejected with ErrInvalidPrivateScalar, got err=%v", err)
	}
	// Boundary values that must stay valid.
	for name, d := range map[string][]byte{"d = 1": one, "d = n-2": nMinus2} {
		if _, err := parseRawPrivateKeyScalar(d); err != nil {
			t.Fatalf("%s must be accepted, got err=%v", name, err)
		}
	}
}

// TestSM2_SignatureScalarRange checks the nonce-derived signature scalars
// against the GB/T 32918.2 range 1 <= r, s <= n-1.
func TestSM2_SignatureScalarRange(t *testing.T) {
	n := sm2.P256().Params().N
	valid := big.NewInt(1)
	if err := validateSignatureScalars(valid, new(big.Int).Sub(n, big.NewInt(1))); err != nil {
		t.Fatalf("valid signature scalars rejected: %v", err)
	}
	for name, r := range map[string]*big.Int{"r = 0": big.NewInt(0), "r = n": n, "r = -1": big.NewInt(-1)} {
		if err := validateSignatureScalars(r, valid); !errors.Is(err, ErrInvalidPrivateScalar) {
			t.Fatalf("%s must be rejected with ErrInvalidPrivateScalar, got err=%v", name, err)
		}
	}
	if err := validateSignatureScalars(valid, nil); !errors.Is(err, ErrInvalidPrivateScalar) {
		t.Fatalf("nil s must be rejected with ErrInvalidPrivateScalar, got err=%v", err)
	}
}

// TestSM2_EmptyPlaintextTypedError pins the cross-language contract for empty
// plaintext. The Java binding rejects it ("the content is null.") and the
// Python binding cannot round-trip it either, so Go returns a typed error
// instead of an empty ciphertext.
func TestSM2_EmptyPlaintextTypedError(t *testing.T) {
	pubRaw, _, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw failed: %v", err)
	}
	if _, err := EncryptBytes(pubRaw, []byte{}); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("EncryptBytes(empty) must return ErrEmptyPlaintext, got %v", err)
	}

	pubHex, privHex, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex failed: %v", err)
	}
	if _, err := Encrypt(pubHex, "", false); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("Encrypt(\"\") must return ErrEmptyPlaintext, got %v", err)
	}
	// A nil ciphertext must not decrypt into an empty plaintext with a nil error.
	if _, err := Decrypt(privHex, ""); err == nil {
		t.Fatal("Decrypt(\"\") must not succeed")
	}

	// Non-empty round-trip keeps working.
	ct, err := Encrypt(pubHex, "x", false)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if pt, err := Decrypt(privHex, ct); err != nil || pt != "x" {
		t.Fatalf("round-trip failed: pt=%q err=%v", pt, err)
	}
}

// TestSM2_C3TamperRejectedWithTypedError flips a bit inside C3 (the SM3 hash of
// the plaintext, located after the 65-byte C1) and requires the failure to be
// reported as ErrDecrypt.
func TestSM2_C3TamperRejectedWithTypedError(t *testing.T) {
	pubRaw, privRaw, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw failed: %v", err)
	}
	msg := []byte("c3 tamper target")
	ct, err := EncryptBytes(pubRaw, msg)
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}
	// C1C3C2 layout: C1 = 65 bytes (0x04||X||Y), C3 = 32 bytes, C2 = rest.
	if len(ct) != 65+32+len(msg) {
		t.Fatalf("unexpected ciphertext length %d", len(ct))
	}
	tampered := make([]byte, len(ct))
	copy(tampered, ct)
	tampered[65] ^= 0x01 // first byte of C3

	if _, err := DecryptBytes(privRaw, tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("C3 tamper must return ErrDecrypt, got %v", err)
	}
}

// TestSM2_WrongKeyRejectedWithTypedError decrypts with the wrong private key.
func TestSM2_WrongKeyRejectedWithTypedError(t *testing.T) {
	pubRaw, _, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw failed: %v", err)
	}
	_, wrongPriv, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw failed: %v", err)
	}
	ct, err := EncryptBytes(pubRaw, []byte("wrong key target"))
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}
	if _, err := DecryptBytes(wrongPriv, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key must return ErrDecrypt, got %v", err)
	}
	// The string API must propagate the same sentinel.
	pubHex, _, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex failed: %v", err)
	}
	_, wrongHex, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex failed: %v", err)
	}
	ctHex, err := Encrypt(pubHex, "wrong key target", false)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if _, err := Decrypt(wrongHex, ctHex); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Decrypt with wrong key must return ErrDecrypt, got %v", err)
	}
}

// TestSM2_ParseErrorsPreserveCause checks that parse failures keep the
// underlying cause reachable through errors.Is / errors.As instead of being
// flattened into an opaque string.
func TestSM2_ParseErrorsPreserveCause(t *testing.T) {
	// A 65-byte blob starting with 0x04 is routed to the raw parser, whose
	// error must be wrapped (not dropped).
	bogus := make([]byte, 65)
	bogus[0] = 0x04
	if _, err := parsePublicKeyFromBytes(bogus); err == nil {
		t.Fatal("expected parsePublicKeyFromBytes to fail on an off-curve point")
	} else if errors.Is(err, ErrDecrypt) {
		t.Fatalf("parse error must not be reported as ErrDecrypt: %v", err)
	}

	// Invalid DER that is neither PKCS#8 nor SEC1.
	junk := bytes.Repeat([]byte{0x30, 0x02, 0xAA, 0xBB}, 4)
	if _, err := parsePrivateKeyFromBytes(junk); err == nil {
		t.Fatal("expected parsePrivateKeyFromBytes to fail on junk DER")
	}
}
