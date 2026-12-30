package crossmool

import (
	"bytes"
	"errors"
	"testing"
)

// The 1.5.0 interop contract fixtures. They are shared byte-for-byte with the
// probe in cmd/interop150 and with the seven sibling language probes.
const (
	interopMSG = "Hello, 这是跨语言国密互通性测试数据"

	interopEncPubHex  = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356"
	interopSigPrivHex = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3"

	interopSM4KeyHex = "0123456789abcdeffedcba9876543210"
	interopSM4IVHex  = "000102030405060708090a0b"

	// interopSM4FixedIVCipherHex is the Hex(IV||CT||Tag) line produced with the
	// contract key and the contract IV. It pins the GCM wire format, the IV
	// position and the tag length so a layout change cannot ship silently.
	interopSM4FixedIVCipherHex = "000102030405060708090a0b1d4474fdde9d89f7db19653374b4d1fd60568445e8d15b24fb5106a974578192c99f2bda83ef889eef1ecad681216d1db40ec166553c21ff2876dadb9f951eac88"
)

// TestInterop150SM4FixedIVVectorIsStable pins the deterministic SM4-GCM vector
// used by the 1.5.0 interop probe: same key, same IV, same plaintext must
// produce the same wire line, prefixed by the IV itself.
func TestInterop150SM4FixedIVVectorIsStable(t *testing.T) {
	key, err := DecodeHexString(interopSM4KeyHex)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	iv, err := DecodeHexString(interopSM4IVHex)
	if err != nil {
		t.Fatalf("decode iv: %v", err)
	}

	first, err := EncryptGcmWithIV(key, []byte(interopMSG), iv, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV: %v", err)
	}
	second, err := EncryptGcmWithIV(key, []byte(interopMSG), iv, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV (repeat): %v", err)
	}
	if first != second {
		t.Fatalf("fixed-IV output is not deterministic:\n  first:  %s\n  second: %s", first, second)
	}
	if first != interopSM4FixedIVCipherHex {
		t.Fatalf("SM4-GCM wire vector drifted:\n  got:  %s\n  want: %s", first, interopSM4FixedIVCipherHex)
	}

	// Layout: Hex(IV || CT || Tag) with a 12-byte IV and a 16-byte tag.
	raw, err := DecodeHexString(first)
	if err != nil {
		t.Fatalf("decode cipher line: %v", err)
	}
	want := 12 + len(interopMSG) + 16
	if len(raw) != want {
		t.Fatalf("wire length = %d, want %d (IV 12 + CT %d + Tag 16)", len(raw), want, len(interopMSG))
	}
	if !bytes.HasPrefix(raw, iv) {
		t.Fatal("wire line must start with the IV")
	}

	pt, err := DecryptGcmToString(key, first)
	if err != nil {
		t.Fatalf("DecryptGcmToString: %v", err)
	}
	if pt != interopMSG {
		t.Fatalf("fixed-IV round-trip mismatch: got %q", pt)
	}
}

// TestInterop150EmptyPlaintextRejectedEverywhere asserts the cross-language
// contract for every SM2 encryption entry point: an empty plaintext is refused
// with ErrEmptyPlaintext instead of yielding an unusable empty ciphertext.
func TestInterop150EmptyPlaintextRejectedEverywhere(t *testing.T) {
	pubRaw, err := ConvertStringToBytes(interopEncPubHex)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	privRaw, err := ConvertStringToBytes(interopSigPrivHex)
	if err != nil {
		t.Fatalf("decode private key: %v", err)
	}
	pubB64 := EncodeBase64(pubRaw)
	privB64 := EncodeBase64(privRaw)

	cases := []struct {
		name string
		call func() error
	}{
		{"EncryptBytes", func() error { _, err := EncryptBytes(pubRaw, []byte{}); return err }},
		{"Encrypt", func() error { _, err := Encrypt(interopEncPubHex, "", false); return err }},
		{"EncryptDefault", func() error { _, err := EncryptDefault(interopEncPubHex, ""); return err }},
		{"EncryptSign", func() error {
			_, err := EncryptSign(interopEncPubHex, interopSigPrivHex, "", false)
			return err
		}},
		{"EncryptSignDefault", func() error {
			_, err := EncryptSignDefault(interopEncPubHex, interopSigPrivHex, "")
			return err
		}},
		{"EncryptSignWithHexKeys", func() error {
			_, err := EncryptSignWithHexKeys(interopEncPubHex, interopSigPrivHex, "")
			return err
		}},
		{"EncryptSignWithBase64Keys", func() error {
			_, err := EncryptSignWithBase64Keys(pubB64, privB64, "")
			return err
		}},
		{"EncryptSignWithSameFormatKeys", func() error {
			_, err := EncryptSignWithSameFormatKeys(interopEncPubHex, interopSigPrivHex, "")
			return err
		}},
	}

	for _, c := range cases {
		err := c.call()
		if err == nil {
			t.Errorf("%s accepted an empty plaintext", c.name)
			continue
		}
		if !errors.Is(err, ErrEmptyPlaintext) {
			t.Errorf("%s returned %v, want ErrEmptyPlaintext", c.name, err)
		}
	}
}

// TestSM4_GCMAuthTypedError pins the typed SM4-GCM authentication failure so
// callers can distinguish "not authentic" from "malformed input".
func TestSM4_GCMAuthTypedError(t *testing.T) {
	key, _ := DecodeHexString(interopSM4KeyHex)
	iv, _ := DecodeHexString(interopSM4IVHex)
	line, err := EncryptGcmWithIV(key, []byte(interopMSG), iv, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV: %v", err)
	}

	// Tag tamper: flip the last byte.
	tampered, err := DecodeHexString(line)
	if err != nil {
		t.Fatalf("decode line: %v", err)
	}
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptGcm(key, EncodeHex(tampered)); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("tag tamper must return ErrGCMAuth, got %v", err)
	}

	// Wrong key with the right layout.
	wrongKey := make([]byte, 16)
	copy(wrongKey, key)
	wrongKey[0] ^= 0xff
	if _, err := DecryptGcm(wrongKey, line); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("wrong key must return ErrGCMAuth, got %v", err)
	}

	// A malformed (too short) input is a format error, not an authentication
	// failure: reporting it as ErrGCMAuth would hide caller bugs.
	short := EncodeHex(make([]byte, 8))
	if _, err := DecryptGcm(key, short); err == nil || errors.Is(err, ErrGCMAuth) {
		t.Fatalf("too-short input must be a format error, got %v", err)
	}
}

// TestVersionReports190 keeps the probe's meta.version derivable from the
// library constant so the vector stamp cannot drift from the release.
func TestVersionReports190(t *testing.T) {
	if Version != "1.10.0" {
		t.Fatalf("Version = %q, want 1.9.0", Version)
	}
}
