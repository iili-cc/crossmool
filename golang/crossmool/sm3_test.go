package crossmool

import (
	"encoding/hex"
	"testing"
)

// ========================
// SM3 Digest — GB/T 32905 standard test vectors
// ========================

func TestSM3_Digest_GB32905_ABC(t *testing.T) {
	// GB/T 32905-2016 Appendix A.1: SM3("abc")
	input := []byte("abc")
	expected := "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"

	got := Digest(input)
	gotHex := hex.EncodeToString(got)

	if gotHex != expected {
		t.Fatalf("SM3(\"abc\") mismatch:\n  got:  %s\n  want: %s", gotHex, expected)
	}
}

func TestSM3_Digest_GB32905_Empty(t *testing.T) {
	// GB/T 32905-2016 Appendix A.1: SM3("")
	input := []byte("")
	expected := "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"

	got := Digest(input)
	gotHex := hex.EncodeToString(got)

	if gotHex != expected {
		t.Fatalf("SM3(\"\") mismatch:\n  got:  %s\n  want: %s", gotHex, expected)
	}
}

func TestSM3_Digest_GB32905_Long(t *testing.T) {
	// GB/T 32905-2016 Appendix A.2: SM3("abcd" repeated 16 times = 64 bytes)
	input := []byte("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd")
	expected := "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"

	got := Digest(input)
	gotHex := hex.EncodeToString(got)

	if gotHex != expected {
		t.Fatalf("SM3(64-byte) mismatch:\n  got:  %s\n  want: %s", gotHex, expected)
	}
}

func TestSM3_Digest_SingleByte(t *testing.T) {
	// Edge case: single byte input
	input := []byte{0x61} // "a"
	got := Digest(input)

	// Should produce 32-byte hash
	if len(got) != 32 {
		t.Fatalf("SM3 digest length should be 32 bytes, got %d", len(got))
	}
}

func TestSM3_Digest_Large(t *testing.T) {
	// Edge case: 1KB input
	input := make([]byte, 1024)
	for i := range input {
		input[i] = byte(i % 256)
	}

	got := Digest(input)

	if len(got) != 32 {
		t.Fatalf("SM3 digest length should be 32 bytes, got %d", len(got))
	}
}

// ========================
// SM3 DigestHex / DigestBase64
// ========================

func TestSM3_DigestHex(t *testing.T) {
	input := []byte("Hello, SM3")

	got := DigestHex(input)

	if !IsHexString(got) {
		t.Fatalf("DigestHex should return valid hex string, got: %s", got)
	}
	if len(got) != 64 {
		t.Fatalf("DigestHex length should be 64 (32 bytes hex), got %d", len(got))
	}
}

func TestSM3_DigestBase64(t *testing.T) {
	input := []byte("Hello, SM3")

	got := DigestBase64(input)

	if !IsBase64String(got) {
		t.Fatalf("DigestBase64 should return valid base64 string, got: %s", got)
	}
	if len(got) != 44 {
		t.Fatalf("DigestBase64 length should be 44 (32 bytes base64), got %d", len(got))
	}
}

func TestSM3_DigestHex_Consistency(t *testing.T) {
	input := []byte("same input")
	hex1 := DigestHex(input)
	hex2 := DigestHex(input)

	if hex1 != hex2 {
		t.Fatalf("DigestHex determinism failed:\n  call1: %s\n  call2: %s", hex1, hex2)
	}

	// Verify Digest and DigestHex agree
	raw := Digest(input)
	rawHex := hex.EncodeToString(raw)
	if hex1 != rawHex {
		t.Fatalf("DigestHex disagrees with Digest:\n  DigestHex: %s\n  Digest->hex: %s", hex1, rawHex)
	}
}

// ========================
// SM3 DigestToStr (string input convenience)
// ========================

func TestSM3_DigestToStr_Hex(t *testing.T) {
	input := "Hello, 這是SM3測試"
	got := DigestToStr(input, false)

	if !IsHexString(got) {
		t.Fatalf("DigestToStr(hex) should return valid hex, got: %s", got)
	}
	if len(got) != 64 {
		t.Fatalf("DigestToStr(hex) should return 64 hex chars, got %d: %s", len(got), got)
	}

	// Should match raw Digest
	rawHex := hex.EncodeToString(Digest([]byte(input)))
	if got != rawHex {
		t.Fatalf("DigestToStr disagrees with Digest:\n  DigestToStr: %s\n  Digest->hex: %s", got, rawHex)
	}
}

func TestSM3_DigestToStr_Base64(t *testing.T) {
	input := "Hello, 這是SM3測試"
	got := DigestToStr(input, true)

	if !IsBase64String(got) {
		t.Fatalf("DigestToStr(base64) should return valid base64, got: %s", got)
	}

	// Should match raw Digest
	rawB64 := EncodeBase64(Digest([]byte(input)))
	if got != rawB64 {
		t.Fatalf("DigestToStr disagrees with Digest:\n  DigestToStr: %s\n  Digest->b64: %s", got, rawB64)
	}
}

func TestSM3_DigestToStr_Empty(t *testing.T) {
	got := DigestToStr("", false)

	if !IsHexString(got) {
		t.Fatalf("DigestToStr on empty string should return valid hex, got: %s", got)
	}
	if len(got) != 64 {
		t.Fatalf("DigestToStr on empty string should return 64 chars, got %d", len(got))
	}
}

// ========================
// SM3 Chinese text / interoperability
// ========================

func TestSM3_Digest_Chinese_Interop(t *testing.T) {
	// Cross-language interoperability test vector
	msg := "Hello, 这是跨语言国密互通性测试数据"
	expected := "0880efb46176002c6cd1d94bcc3d9d9161488e099317d34a4d6b28b7becef36b"

	got := Digest([]byte(msg))
	gotHex := hex.EncodeToString(got)

	if gotHex != expected {
		t.Fatalf("SM3 interop mismatch:\n  got:  %s\n  want: %s", gotHex, expected)
	}
}

// ========================
// HMAC-SM3 — basic tests
// ========================

func TestSM3_HMAC_Basic(t *testing.T) {
	key := []byte("my-secret-key")
	data := []byte("Hello, HMAC-SM3")

	mac := HMAC(key, data)

	if len(mac) != 32 {
		t.Fatalf("HMAC-SM3 length should be 32 bytes, got %d", len(mac))
	}
}

func TestSM3_HMAC_Determinism(t *testing.T) {
	key := []byte("fixed-key-12345678901234567890123456")
	data := []byte("fixed message")

	mac1 := HMAC(key, data)
	mac2 := HMAC(key, data)

	if string(mac1) != string(mac2) {
		t.Fatalf("HMAC determinism failed")
	}
}

func TestSM3_HMAC_EmptyData(t *testing.T) {
	key := []byte("some-key")
	data := []byte("")

	mac := HMAC(key, data)

	if len(mac) != 32 {
		t.Fatalf("HMAC on empty data should produce 32-byte output, got %d", len(mac))
	}
}

func TestSM3_HMAC_DifferentKeyDifferentMAC(t *testing.T) {
	data := []byte("same message")
	key1 := []byte("key-aaaaaaaaaaaaaaaaaaaaaaaaaa")
	key2 := []byte("key-bbbbbbbbbbbbbbbbbbbbbbbbbb")

	mac1 := HMAC(key1, data)
	mac2 := HMAC(key2, data)

	if string(mac1) == string(mac2) {
		t.Fatal("HMAC with different keys should produce different outputs")
	}
}

// ========================
// HMAC-SM3 — interop test vector
// ========================

func TestSM3_HMAC_Interop(t *testing.T) {
	keyHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	msg := "Hello, 这是跨语言国密互通性测试数据"
	expected := "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6"

	key, _ := hex.DecodeString(keyHex)

	mac := HMAC(key, []byte(msg))
	macHex := hex.EncodeToString(mac)

	if macHex != expected {
		t.Fatalf("HMAC-SM3 interop mismatch:\n  got:  %s\n  want: %s", macHex, expected)
	}
}

// ========================
// HMACToStr — string convenience
// ========================

func TestSM3_HMACToStr_Hex(t *testing.T) {
	key := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	data := "Hello, 这是跨语言国密互通性测试数据"

	mac, err := HMACToStr(key, data, false)
	if err != nil {
		t.Fatalf("HMACToStr failed: %v", err)
	}

	if !IsHexString(mac) {
		t.Fatalf("HMACToStr(hex) should return valid hex, got: %s", mac)
	}
	if len(mac) != 64 {
		t.Fatalf("HMACToStr(hex) should return 64 chars, got %d", len(mac))
	}
}

func TestSM3_HMACToStr_Base64(t *testing.T) {
	key := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	data := "Hello, 这是跨语言国密互通性测试数据"

	mac, err := HMACToStr(key, data, true)
	if err != nil {
		t.Fatalf("HMACToStr(base64) failed: %v", err)
	}

	if !IsBase64String(mac) {
		t.Fatalf("HMACToStr(base64) should return valid base64, got: %s", mac)
	}
}

func TestSM3_HMACToStr_UTF8Data(t *testing.T) {
	// HMACToStr key must be Hex/Base64; data falls back to UTF-8
	key := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	data := "测试数据test data 中文"

	mac, err := HMACToStr(key, data, false)
	if err != nil {
		t.Fatalf("HMACToStr with UTF-8 data failed: %v", err)
	}

	if len(mac) != 64 {
		t.Fatalf("HMACToStr should return 64 hex chars, got %d", len(mac))
	}
}

func TestSM3_HMACToStr_Base64Key(t *testing.T) {
	key := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=" // base64 of the hex key above
	data := "Hello, 跨语言测试"

	mac, err := HMACToStr(key, data, false)
	if err != nil {
		t.Fatalf("HMACToStr with base64 key failed: %v", err)
	}

	if len(mac) != 64 {
		t.Fatalf("HMACToStr should return 64 hex chars, got %d", len(mac))
	}
}

func TestSM3_HMACToStr_Consistency(t *testing.T) {
	// Same key+data in hex vs raw bytes should give same HMAC
	keyHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	data := "Hello, SM3 HMAC"

	// Via string API
	macStr, err := HMACToStr(keyHex, data, false)
	if err != nil {
		t.Fatalf("HMACToStr failed: %v", err)
	}

	// Via raw bytes API
	keyBytes, _ := hex.DecodeString(keyHex)
	macRaw := HMAC(keyBytes, []byte(data))
	macRawHex := hex.EncodeToString(macRaw)

	if macStr != macRawHex {
		t.Fatalf("HMACToStr disagrees with HMAC:\n  HMACToStr: %s\n  HMAC:      %s", macStr, macRawHex)
	}
}

func TestSM3_HMACToStr_EmptyKey(t *testing.T) {
	_, err := HMACToStr("", "some data", false)
	if err == nil {
		t.Fatal("HMACToStr with empty key should return error")
	}
}

func TestSM3_HMACToStr_EmptyData(t *testing.T) {
	// 1.7.0 契约：空消息是合法 HMAC 输入（RFC 2104），必须与 bytes 重载一致。
	got, err := HMACToStr("0102030405060708090a0b0c0d0e0f10", "", false)
	if err != nil {
		t.Fatalf("HMACToStr with empty data should succeed, got error: %v", err)
	}
	key, keyErr := DecodeHexString("0102030405060708090a0b0c0d0e0f10")
	if keyErr != nil {
		t.Fatalf("hex decode: %v", keyErr)
	}
	want := EncodeHex(HMAC(key, []byte{}))
	if got != want {
		t.Fatalf("HMACToStr empty data = %s, want %s", got, want)
	}
}

// ========================
// GenerateHmacKey / GenerateHmacKeyToStr
// ========================

func TestSM3_GenerateHmacKey_Default(t *testing.T) {
	key, err := GenerateHmacKey(32)
	if err != nil {
		t.Fatalf("GenerateHmacKey(32) failed: %v", err)
	}

	if len(key) != 32 {
		t.Fatalf("GenerateHmacKey(32) should return 32 bytes, got %d", len(key))
	}
}

func TestSM3_GenerateHmacKey_RejectsShortLength(t *testing.T) {
	// 1.9.2: `length < 32` is a caller error, not a request to be rounded up.
	// Silent raising hid bugs and disagreed with the other seven bindings.
	for _, length := range []int{0, 1, 16, 31} {
		key, err := GenerateHmacKey(length)
		if err == nil {
			t.Fatalf("GenerateHmacKey(%d) should fail, got %d-byte key", length, len(key))
		}
		if key != nil {
			t.Fatalf("GenerateHmacKey(%d) must not return key material on error", length)
		}
	}

	if _, err := GenerateHmacKeyToStr(16, false); err == nil {
		t.Fatal("GenerateHmacKeyToStr(16) should fail")
	}
}

func TestSM3_GenerateHmacKey_Long(t *testing.T) {
	key, err := GenerateHmacKey(64)
	if err != nil {
		t.Fatalf("GenerateHmacKey(64) failed: %v", err)
	}

	if len(key) != 64 {
		t.Fatalf("GenerateHmacKey(64) should return 64 bytes, got %d", len(key))
	}
}

// TestSM3_GenerateHmacKey_Randomness is the regression guard for the removed
// zero-key fallback: a failing (or ignored) entropy source used to yield an
// all-zero key. Generated keys must be distinct, correctly sized and non-zero.
func TestSM3_GenerateHmacKey_Randomness(t *testing.T) {
	key1, err := GenerateHmacKey(32)
	if err != nil {
		t.Fatalf("GenerateHmacKey(32) failed: %v", err)
	}
	key2, err := GenerateHmacKey(32)
	if err != nil {
		t.Fatalf("GenerateHmacKey(32) failed: %v", err)
	}

	// Extremely unlikely two random 32-byte keys are identical
	if string(key1) == string(key2) {
		t.Fatal("two GenerateHmacKey calls returned identical keys (extremely unlikely)")
	}
	if len(key1) != 32 || len(key2) != 32 {
		t.Fatalf("GenerateHmacKey length mismatch: %d, %d", len(key1), len(key2))
	}
	for _, key := range [][]byte{key1, key2} {
		if isAllZero(key) {
			t.Fatalf("GenerateHmacKey returned an all-zero key: %x", key)
		}
	}
}

// isAllZero reports whether every byte of b is zero.
func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func TestSM3_GenerateHmacKeyToStr_Hex(t *testing.T) {
	got, err := GenerateHmacKeyToStr(32, false)
	if err != nil {
		t.Fatalf("GenerateHmacKeyToStr(32, false) failed: %v", err)
	}

	if !IsHexString(got) {
		t.Fatalf("GenerateHmacKeyToStr(hex) should return valid hex, got: %s", got)
	}
	if len(got) != 64 {
		t.Fatalf("GenerateHmacKeyToStr(hex) should return 64 chars for 32-byte key, got %d", len(got))
	}
}

func TestSM3_GenerateHmacKeyToStr_Base64(t *testing.T) {
	got, err := GenerateHmacKeyToStr(32, true)
	if err != nil {
		t.Fatalf("GenerateHmacKeyToStr(32, true) failed: %v", err)
	}

	if !IsBase64String(got) {
		t.Fatalf("GenerateHmacKeyToStr(base64) should return valid base64, got: %s", got)
	}
}

func TestSM3_GenerateHmacKeyToStr_Randomness(t *testing.T) {
	s1, err := GenerateHmacKeyToStr(32, false)
	if err != nil {
		t.Fatalf("GenerateHmacKeyToStr failed: %v", err)
	}
	s2, err := GenerateHmacKeyToStr(32, false)
	if err != nil {
		t.Fatalf("GenerateHmacKeyToStr failed: %v", err)
	}

	if s1 == s2 {
		t.Fatal("two GenerateHmacKeyToStr calls returned identical strings (extremely unlikely)")
	}
}

// ========================
// HMACVerify — constant-time comparison semantics
// ========================

const (
	verifyKey  = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	verifyData = "Hello, HMAC-SM3 verify"
)

func TestSM3_HMACVerify_Correct(t *testing.T) {
	mac, err := HMACToStr(verifyKey, verifyData, false)
	if err != nil {
		t.Fatalf("HMACToStr failed: %v", err)
	}

	ok, err := HMACVerify(verifyKey, verifyData, mac)
	if err != nil {
		t.Fatalf("HMACVerify on correct MAC returned error: %v", err)
	}
	if !ok {
		t.Fatal("HMACVerify on correct MAC returned false")
	}

	// A Base64-encoded received value must be accepted too (auto-detected).
	macB64, err := HMACToStr(verifyKey, verifyData, true)
	if err != nil {
		t.Fatalf("HMACToStr(base64) failed: %v", err)
	}
	ok, err = HMACVerify(verifyKey, verifyData, macB64)
	if err != nil {
		t.Fatalf("HMACVerify on correct base64 MAC returned error: %v", err)
	}
	if !ok {
		t.Fatal("HMACVerify on correct base64 MAC returned false")
	}
}

func TestSM3_HMACVerify_OneBitFlipRejected(t *testing.T) {
	mac, err := HMACToStr(verifyKey, verifyData, false)
	if err != nil {
		t.Fatalf("HMACToStr failed: %v", err)
	}
	raw, err := hex.DecodeString(mac)
	if err != nil {
		t.Fatalf("DecodeString failed: %v", err)
	}

	// Flip one bit in every byte position in turn: each must be rejected as a
	// plain mismatch (false, nil), never surfaced as an error.
	for i := 0; i < len(raw); i++ {
		for _, mask := range []byte{0x01, 0x80} {
			tampered := make([]byte, len(raw))
			copy(tampered, raw)
			tampered[i] ^= mask
			ok, err := HMACVerify(verifyKey, verifyData, hex.EncodeToString(tampered))
			if err != nil {
				t.Fatalf("HMACVerify(bit flip at byte %d, mask %#x) returned error: %v", i, mask, err)
			}
			if ok {
				t.Fatalf("HMACVerify accepted a one-bit-flipped MAC at byte %d, mask %#x", i, mask)
			}
		}
	}
}

func TestSM3_HMACVerify_TruncatedRejected(t *testing.T) {
	mac, err := HMACToStr(verifyKey, verifyData, false)
	if err != nil {
		t.Fatalf("HMACToStr failed: %v", err)
	}

	// A strict prefix has a different length: ConstantTimeCompare must reject it
	// without panicking and without turning it into an error.
	ok, err := HMACVerify(verifyKey, verifyData, mac[:len(mac)-2])
	if err != nil {
		t.Fatalf("HMACVerify(truncated) returned error: %v", err)
	}
	if ok {
		t.Fatal("HMACVerify accepted a truncated MAC")
	}
}

func TestSM3_HMACVerify_ErrorsAreDistinct(t *testing.T) {
	// Genuine input errors must surface as errors, not as a silent "false".
	if _, err := HMACVerify("", verifyData, "00"); err == nil {
		t.Fatal("HMACVerify with empty key should return an error")
	}
	if _, err := HMACVerify(verifyKey, verifyData, ""); err == nil {
		t.Fatal("HMACVerify with empty received value should return an error")
	}
	if _, err := HMACVerify(verifyKey, verifyData, "not-hex-not-base64!"); err == nil {
		t.Fatal("HMACVerify with undecodable received value should return an error")
	}
}

// ===== 1.7.0 跨语言 HMAC-SM3 契约向量（8 种语言共用同一组期望值） =====
const hmacKATKey = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func TestSM3_HMAC_Contract_Vectors(t *testing.T) {
	cases := []struct{ data, expected string }{
		{"跨语言 HMAC-SM3 一致性向量 v1.7.0", "fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b"},
		{"", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52"},
		{"deadbeef", "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30"},
	}
	for _, c := range cases {
		got, err := HMACToStr(hmacKATKey, c.data, false)
		if err != nil {
			t.Fatalf("HMACToStr(%q): %v", c.data, err)
		}
		if got != c.expected {
			t.Fatalf("HMACToStr(%q) = %s, want %s", c.data, got, c.expected)
		}
	}
}

func TestSM3_HMAC_DataIsUTF8AndKeyHasNoUTF8Fallback(t *testing.T) {
	hexLookalike, err := DecodeHexString("deadbeef")
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	keyBytes, err := DecodeHexString(hmacKATKey)
	if err != nil {
		t.Fatalf("hex decode key: %v", err)
	}
	fromString, err := HMACToStr(hmacKATKey, "deadbeef", false)
	if err != nil {
		t.Fatalf("HMACToStr: %v", err)
	}
	if fromString == EncodeHex(HMAC(keyBytes, hexLookalike)) {
		t.Fatal("string data must be taken as UTF-8, not decoded as Hex")
	}
	if _, err := HMACToStr("not-a-key", "data", false); err == nil {
		t.Fatal("key must not fall back to UTF-8")
	}
}
