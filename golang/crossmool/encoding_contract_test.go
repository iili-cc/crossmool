package crossmool

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
)

// TestBase64_UnpaddedAccepted pins the 1.5.0 input tolerance: the contract
// allows unpadded Base64 on input, while output stays padded standard Base64.
func TestBase64_UnpaddedAccepted(t *testing.T) {
	data := Digest([]byte("unpadded base64 fixture"))
	padded := EncodeBase64(data)
	unpadded := strings.TrimRight(padded, "=")
	if unpadded == padded {
		t.Fatalf("fixture does not exercise padding: %q", padded)
	}

	if !IsBase64String(padded) {
		t.Fatalf("padded Base64 must be recognised: %q", padded)
	}
	if !IsBase64String(unpadded) {
		t.Fatalf("unpadded Base64 must be recognised: %q", unpadded)
	}

	fromPadded, err := DecodeBase64String(padded)
	if err != nil {
		t.Fatalf("DecodeBase64String(padded): %v", err)
	}
	fromUnpadded, err := DecodeBase64String(unpadded)
	if err != nil {
		t.Fatalf("DecodeBase64String(unpadded): %v", err)
	}
	if !bytes.Equal(fromPadded, fromUnpadded) {
		t.Fatalf("padded and unpadded decode differ:\n  padded:   %x\n  unpadded: %x", fromPadded, fromUnpadded)
	}
	if !bytes.Equal(fromPadded, data) {
		t.Fatalf("decoded bytes differ from digest: got %x want %x", fromPadded, data)
	}

	// The heuristic decoder must accept unpadded input too, because keys and
	// ciphertexts travel through it.
	viaConvert, err := ConvertStringToBytes(unpadded)
	if err != nil {
		t.Fatalf("ConvertStringToBytes(unpadded base64): %v", err)
	}
	if !bytes.Equal(viaConvert, data) {
		t.Fatalf("ConvertStringToBytes mismatch: got %x want %x", viaConvert, data)
	}
}

// TestHex_OddLengthRejected pins the contract rule that odd-length Hex is a
// format error and is never silently reinterpreted as Base64 or padded.
func TestHex_OddLengthRejected(t *testing.T) {
	if _, err := DecodeHexString("abc"); err == nil {
		t.Fatal("DecodeHexString must reject odd-length input")
	}
	if _, err := ConvertStringToBytes("abc"); err == nil {
		t.Fatal("ConvertStringToBytes must reject odd-length hex input")
	}
	// Upper-case Hex input decodes; output is always lower-case.
	raw, err := DecodeHexString("ABCDEF")
	if err != nil {
		t.Fatalf("upper-case hex must decode: %v", err)
	}
	if got := EncodeHex(raw); got != "abcdef" {
		t.Fatalf("EncodeHex must be lower-case: got %q", got)
	}
}

// TestSM2_VerifyBytesAcceptsRawRS pins the parse-only compatibility form of
// the signature: the classic 64-byte big-endian `r||s` layout must verify,
// while the DER form remains the only produced form.
func TestSM2_VerifyBytesAcceptsRawRS(t *testing.T) {
	pubRaw, privRaw, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw: %v", err)
	}
	content := []byte("raw r||s signature acceptance")

	derSig, err := SignBytes(content, privRaw)
	if err != nil {
		t.Fatalf("SignBytes: %v", err)
	}
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(derSig, &rs)
	if err != nil || len(rest) != 0 {
		t.Fatalf("cannot decode produced DER signature: %v", err)
	}

	rawSig := make([]byte, 64)
	rs.R.FillBytes(rawSig[:32])
	rs.S.FillBytes(rawSig[32:])

	ok, err := VerifyBytes(content, rawSig, pubRaw)
	if err != nil {
		t.Fatalf("VerifyBytes(raw r||s): %v", err)
	}
	if !ok {
		t.Fatal("VerifyBytes must accept a valid 64-byte r||s signature")
	}

	// A tampered raw signature must not verify, and the DER form must still
	// verify unchanged.
	rawSig[63] ^= 0xff
	if ok, err := VerifyBytes(content, rawSig, pubRaw); err != nil || ok {
		t.Fatalf("tampered r||s must not verify: ok=%v err=%v", ok, err)
	}
	if ok, err := VerifyBytes(content, derSig, pubRaw); err != nil || !ok {
		t.Fatalf("DER signature must still verify: ok=%v err=%v", ok, err)
	}
}

// TestSM2_VerifyBytesRejectsBadSignatureEncodings pins that malformed
// signatures are reported as format errors instead of being reinterpreted.
func TestSM2_VerifyBytesRejectsBadSignatureEncodings(t *testing.T) {
	pubRaw, privRaw, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw: %v", err)
	}
	content := []byte("signature encoding rejection")

	derSig, err := SignBytes(content, privRaw)
	if err != nil {
		t.Fatalf("SignBytes: %v", err)
	}

	cases := []struct {
		name string
		sig  []byte
	}{
		{"empty", nil},
		{"short garbage", []byte{0x30, 0x01}},
		{"63 bytes", make([]byte, 63)},
		{"65 bytes", make([]byte, 65)},
		{"der with trailing byte", append(append([]byte{}, derSig...), 0x00)},
	}
	for _, c := range cases {
		if _, err := VerifyBytes(content, c.sig, pubRaw); err == nil {
			t.Errorf("%s: VerifyBytes must return a format error", c.name)
		}
	}
}
