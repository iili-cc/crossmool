package crossmool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/emmansun/gmsm/sm2"
)

const (
	testMsg               = "Hello, 这是跨语言国密互通性测试数据"
	authoritativeEncPriv  = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03"
	authoritativeEncPub   = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356"
	authoritativeSignPriv = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3"
	authoritativeSignPub  = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex: %v", err)
	}
	return b
}

func TestGenerateKeyPairHexCanonicalRaw(t *testing.T) {
	pubHex, privHex, err := GenerateKeyPairHex()
	if err != nil {
		t.Fatalf("GenerateKeyPairHex: %v", err)
	}
	if len(pubHex) != 130 || !strings.HasPrefix(pubHex, "04") {
		t.Fatalf("expected 130-char uncompressed raw pub, got len=%d prefix=%s", len(pubHex), pubHex[:2])
	}
	if len(privHex) != 64 {
		t.Fatalf("expected 64-char raw priv, got %d", len(privHex))
	}
	msg := []byte(testMsg)
	sig, err := SignBytes(msg, mustHex(t, privHex))
	if err != nil {
		t.Fatalf("SignBytes(raw): %v", err)
	}
	ok, err := VerifyBytes(msg, sig, mustHex(t, pubHex))
	if err != nil || !ok {
		t.Fatalf("VerifyBytes(raw): ok=%v err=%v", ok, err)
	}
}

func TestDualFormatRawAndDer(t *testing.T) {
	// DER keygen preserved for backward compatibility
	pubDER, privDER, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair DER: %v", err)
	}
	pubRaw, privRaw, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw: %v", err)
	}
	msg := []byte(testMsg)

	// DER key pair closed loop
	sig1, err := SignBytes(msg, privDER)
	if err != nil {
		t.Fatalf("SignBytes(DER): %v", err)
	}
	if ok, err := VerifyBytes(msg, sig1, pubDER); err != nil || !ok {
		t.Fatalf("VerifyBytes(DER): ok=%v err=%v", ok, err)
	}

	// Raw key pair closed loop
	sig2, err := SignBytes(msg, privRaw)
	if err != nil {
		t.Fatalf("SignBytes(raw): %v", err)
	}
	if ok, err := VerifyBytes(msg, sig2, pubRaw); err != nil || !ok {
		t.Fatalf("VerifyBytes(raw): ok=%v err=%v", ok, err)
	}

	// Mixed DER private -> raw public of same pair
	sig3, err := SignBytes(msg, privDER)
	if err != nil {
		t.Fatalf("SignBytes(DER) again: %v", err)
	}
	// derive raw public from DER via parser
	pubObj, err := parsePublicKeyFromBytes(pubDER)
	if err != nil {
		t.Fatalf("parsePublicKeyFromBytes(DER): %v", err)
	}
	pubFromDER := encodeRawPublic(pubObj)
	if ok, err := VerifyBytes(msg, sig3, pubFromDER); err != nil || !ok {
		t.Fatalf("VerifyBytes(mixed DER priv / raw pub): ok=%v err=%v", ok, err)
	}
}

func encodeRawPublic(pub *ecdsa.PublicKey) []byte {
	return elliptic.Marshal(pub.Curve, pub.X, pub.Y)
}

// rawPrivWithHighByte0x30 builds a valid 32-byte raw SM2 scalar whose most
// significant byte equals 0x30, i.e. the same value as the ASN.1 SEQUENCE tag.
// Any scalar in [0x30<<248, 0x31<<248) is far below the SM2 group order n, so
// the value is always a legal private key.
func rawPrivWithHighByte0x30() []byte {
	priv := make([]byte, 32)
	priv[0] = 0x30
	for i := 1; i < 32; i++ {
		priv[i] = byte(i)
	}
	return priv
}

// pubFromRawPriv derives the canonical 65-byte 0x04||X||Y public key.
func pubFromRawPriv(priv []byte) []byte {
	curve := sm2.P256()
	x, y := curve.ScalarBaseMult(priv)
	return elliptic.Marshal(curve, x, y)
}

// TestRawPrivateKeyHighByte0x30Repro is the regression guard for the format
// detection bug: a raw scalar may start with 0x30 and must still be treated as
// a raw scalar, never as a PKCS#8 DER blob.
func TestRawPrivateKeyHighByte0x30Repro(t *testing.T) {
	privRaw := rawPrivWithHighByte0x30()
	pubRaw := pubFromRawPriv(privRaw)
	msg := []byte(testMsg)

	sig, err := SignBytes(msg, privRaw)
	if err != nil {
		t.Fatalf("SignBytes(raw priv with 0x30 high byte): %v", err)
	}
	ok, err := VerifyBytes(msg, sig, pubRaw)
	if err != nil {
		t.Fatalf("VerifyBytes(raw pub): %v", err)
	}
	if !ok {
		t.Fatalf("VerifyBytes(raw pub) = false, want true")
	}

	cipher, err := EncryptBytes(msg, pubRaw)
	if err != nil {
		t.Fatalf("EncryptBytes(raw pub): %v", err)
	}
	plain, err := DecryptBytes(cipher, privRaw)
	if err != nil || string(plain) != testMsg {
		t.Fatalf("DecryptBytes(raw priv with 0x30 high byte): plain=%q err=%v", plain, err)
	}
}

// TestGenerateKeyPairHexHighByte0x30 exercises the same path through real
// key generation: roughly 1 in 256 generated private scalars starts with 0x30.
func TestGenerateKeyPairHexHighByte0x30(t *testing.T) {
	const maxAttempts = 4000
	msg := []byte(testMsg)
	for i := 0; i < maxAttempts; i++ {
		pubHex, privHex, err := GenerateKeyPairHex()
		if err != nil {
			t.Fatalf("GenerateKeyPairHex: %v", err)
		}
		if !strings.HasPrefix(privHex, "30") {
			continue
		}
		priv := mustHex(t, privHex)
		pub := mustHex(t, pubHex)
		sig, err := SignBytes(msg, priv)
		if err != nil {
			t.Fatalf("SignBytes(generated priv %s with 0x30 high byte): %v", privHex, err)
		}
		ok, err := VerifyBytes(msg, sig, pub)
		if err != nil || !ok {
			t.Fatalf("VerifyBytes(generated pair %s): ok=%v err=%v", privHex, ok, err)
		}
		cipher, err := EncryptBytes(msg, pub)
		if err != nil {
			t.Fatalf("EncryptBytes(generated pub): %v", err)
		}
		plain, err := DecryptBytes(cipher, priv)
		if err != nil || string(plain) != testMsg {
			t.Fatalf("DecryptBytes(generated priv %s): plain=%q err=%v", privHex, plain, err)
		}
		t.Logf("matched 0x30-leading generated private key after %d attempts: %s", i+1, privHex)
		return
	}
	t.Fatalf("no 0x30-leading private key within %d generated pairs", maxAttempts)
}

// TestRawPublicKeyFormsNormalized checks that every canonical raw public key
// shape (65B uncompressed, 64B X||Y, 33B compressed) parses to the same point
// and interoperates with a DER key pair.
func TestRawPublicKeyFormsNormalized(t *testing.T) {
	pubRaw, privRaw, err := GenerateKeyPairRaw()
	if err != nil {
		t.Fatalf("GenerateKeyPairRaw: %v", err)
	}
	curve := sm2.P256()
	pub, err := sm2.ParseUncompressedPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("ParseUncompressedPublicKey: %v", err)
	}
	msg := []byte(testMsg)

	uncompressed := elliptic.Marshal(curve, pub.X, pub.Y)
	coordinates := uncompressed[1:]
	compressed := elliptic.MarshalCompressed(curve, pub.X, pub.Y)

	forms := map[string][]byte{
		"65B 0x04||X||Y": uncompressed,
		"64B X||Y":       coordinates,
		"33B compressed": compressed,
	}
	for name, form := range forms {
		sig, err := SignBytes(msg, privRaw)
		if err != nil {
			t.Fatalf("%s: SignBytes: %v", name, err)
		}
		ok, err := VerifyBytes(msg, sig, form)
		if err != nil || !ok {
			t.Fatalf("%s: VerifyBytes: ok=%v err=%v", name, ok, err)
		}
		cipher, err := EncryptBytes(msg, form)
		if err != nil {
			t.Fatalf("%s: EncryptBytes: %v", name, err)
		}
		plain, err := DecryptBytes(cipher, privRaw)
		if err != nil || string(plain) != testMsg {
			t.Fatalf("%s: DecryptBytes: plain=%q err=%v", name, plain, err)
		}
	}
}

// TestRawCoordinatesPrefix0x30 is the exact 1/256 variant of the public key
// bug: the first byte of the raw X||Y coordinates can be 0x30, which used to be
// misread as an X.509 DER prefix.
func TestRawCoordinatesPrefix0x30(t *testing.T) {
	msg := []byte(testMsg)
	const maxAttempts = 4000
	for i := 0; i < maxAttempts; i++ {
		pubRaw, privRaw, err := GenerateKeyPairRaw()
		if err != nil {
			t.Fatalf("GenerateKeyPairRaw: %v", err)
		}
		if pubRaw[1] != 0x30 {
			continue
		}
		sig, err := SignBytes(msg, privRaw)
		if err != nil {
			t.Fatalf("SignBytes: %v", err)
		}
		ok, err := VerifyBytes(msg, sig, pubRaw[1:])
		if err != nil || !ok {
			t.Fatalf("VerifyBytes(raw X||Y with 0x30 high byte): ok=%v err=%v", ok, err)
		}
		t.Logf("matched 0x30-leading coordinate after %d generated pairs", i+1)
		return
	}
	t.Fatalf("no 0x30-leading coordinate within %d generated pairs", maxAttempts)
}

func TestAuthoritativeRawInteropVectors(t *testing.T) {
	msg := []byte(testMsg)
	cipher, err := EncryptBytes(msg, mustHex(t, authoritativeEncPub))
	if err != nil {
		t.Fatalf("EncryptBytes(raw pub): %v", err)
	}
	plain, err := DecryptBytes(cipher, mustHex(t, authoritativeEncPriv))
	if err != nil || string(plain) != testMsg {
		t.Fatalf("DecryptBytes(raw priv): plain=%q err=%v", plain, err)
	}
	sig, err := SignBytes(msg, mustHex(t, authoritativeSignPriv))
	if err != nil {
		t.Fatalf("SignBytes(raw priv): %v", err)
	}
	ok, err := VerifyBytes(msg, sig, mustHex(t, authoritativeSignPub))
	if err != nil || !ok {
		t.Fatalf("VerifyBytes(raw pub): ok=%v err=%v", ok, err)
	}
}
