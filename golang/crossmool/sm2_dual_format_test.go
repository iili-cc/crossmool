package crossmool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"strings"
	"testing"
)

const (
	testMsg       = "Hello, 这是跨语言国密互通性测试数据"
	authoritativeEncPriv = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03"
	authoritativeEncPub  = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356"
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
