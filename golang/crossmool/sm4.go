package crossmool

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/emmansun/gmsm/sm4"
)

const (
	gcmIVLength  = 12 // 96 bits
	gcmTagSize   = 16 // 128 bits
	sm4KeySize   = 16 // 128 bits
	sm4BlockSize = 16
)

// ErrGCMAuth marks a failed SM4-GCM authentication: a wrong key, a tampered
// IV/ciphertext/tag, or associated data that does not match the sealing side.
//
// It mirrors ErrDecrypt in the SM2 surface so callers can tell "not authentic"
// apart from "malformed input" with errors.Is instead of matching error text.
var ErrGCMAuth = errors.New("sm4: GCM authentication failed (wrong key, tampered data or AAD mismatch)")

// ========================
// Key generation
// ========================

// GenerateKey generates a 16-byte random SM4 key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, sm4KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate SM4 key: %w", err)
	}
	return key, nil
}

// ========================
// GCM mode
// ========================

// EncryptGcm encrypts plaintext using SM4-GCM with a random IV.
// Output: Hex(IV + ciphertext + Tag) by default, or Base64 when toBase64 is true.
func EncryptGcm(key, plain []byte, toBase64 bool) (string, error) {
	iv := make([]byte, gcmIVLength)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("failed to generate IV: %w", err)
	}
	return EncryptGcmWithIV(key, plain, iv, toBase64)
}

// EncryptGcmWithIV encrypts plaintext using SM4-GCM with a caller-supplied IV.
// Output: Hex(IV + ciphertext + Tag) by default, or Base64 when toBase64 is true.
//
// WARNING: the IV must never be reused with the same key. GCM security depends
// on per-key IV uniqueness; encrypting two different plaintexts under the same
// (key, IV) pair leaks the XOR of the plaintexts and destroys the tag's
// forgery resistance, and a repeated (key, IV, plaintext) triple produces an
// identical ciphertext. Use EncryptGcm (random IV) unless you are reproducing a
// fixed test vector or interoperating with a peer that supplies the IV, and
// ensure your IV source is a counter or a random value you cannot repeat.
//
// This variant authenticates with empty AAD. Use EncryptGcmWithIVAndAAD when
// associated data needs to be covered by the tag; both variants share the
// wire format Hex(IV || CT || Tag), so AAD protection is only verified by the
// party that knows the AAD.
func EncryptGcmWithIV(key, plain, iv []byte, toBase64 bool) (string, error) {
	return EncryptGcmWithIVAndAAD(key, plain, iv, nil, toBase64)
}

// EncryptGcmWithIVAndAAD encrypts plaintext using SM4-GCM with a specific IV
// and authenticates `aad` as GCM associated data.
// Output: Hex(IV + ciphertext + Tag) by default, or Base64 when toBase64 is true.
//
// The IV reuse warning of EncryptGcmWithIV applies unchanged. The AAD itself is
// not carried in the output: the decrypting side must supply the exact same AAD
// or the tag check fails.
func EncryptGcmWithIVAndAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	if len(iv) != gcmIVLength {
		return "", fmt.Errorf("GCM IV must be %d bytes", gcmIVLength)
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	aead, err := cipher.NewGCMWithTagSize(block, gcmTagSize)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	// Seal appends ciphertext+tag to dst, we prepend IV
	cipherWithTag := aead.Seal(nil, iv, plain, aad)
	result := make([]byte, 0, len(iv)+len(cipherWithTag))
	result = append(result, iv...)
	result = append(result, cipherWithTag...)

	if toBase64 {
		return EncodeBase64(result), nil
	}
	return EncodeHex(result), nil
}

// EncryptGcmHex encrypts plaintext using SM4-GCM and returns Hex encoded result.
// Convenience wrapper for EncryptGcm with toBase64=false.
func EncryptGcmHex(key, plain []byte) (string, error) {
	return EncryptGcm(key, plain, false)
}

// DecryptGcm decrypts SM4-GCM ciphertext.
// Input: auto-detects Hex or Base64 encoding of (IV + ciphertext + Tag)
func DecryptGcm(key []byte, encodedData string) ([]byte, error) {
	return DecryptGcmWithAAD(key, encodedData, nil)
}

// DecryptGcmWithAAD decrypts SM4-GCM ciphertext that was sealed with associated
// data and verifies `aad` as part of the tag check.
// Input: auto-detects Hex or Base64 encoding of (IV + ciphertext + Tag)
//
// The AAD is not encoded in the wire format, so a caller that passes different
// AAD than the encrypting side gets an authentication failure, not a plaintext.
func DecryptGcmWithAAD(key []byte, encodedData string, aad []byte) ([]byte, error) {
	data, err := ConvertStringToBytes(encodedData)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext: %w", err)
	}
	return openGCM(key, data, aad)
}

// DecryptGcmHex decrypts SM4-GCM ciphertext from Hex encoded input.
// Convenience wrapper that forces Hex decoding.
func DecryptGcmHex(key []byte, hexStr string) ([]byte, error) {
	data, err := DecodeHexString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex: %w", err)
	}
	return openGCM(key, data, nil)
}

// openGCM validates the key and the IV||CT||Tag layout, then verifies and opens
// the sealed payload with the given associated data.
func openGCM(key, data, aad []byte) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	if len(data) < gcmIVLength+gcmTagSize {
		return nil, fmt.Errorf("invalid GCM data: too short")
	}

	iv := data[:gcmIVLength]
	cipherWithTag := data[gcmIVLength:]

	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	aead, err := cipher.NewGCMWithTagSize(block, gcmTagSize)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	plain, err := aead.Open(nil, iv, cipherWithTag, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGCMAuth, err)
	}
	return plain, nil
}

// DecryptGcmToString decrypts SM4-GCM ciphertext and returns a UTF-8 string.
// Input auto-detects Hex or Base64 encoding.
func DecryptGcmToString(key []byte, encodedData string) (string, error) {
	plain, err := DecryptGcm(key, encodedData)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ========================
// helpers
// ========================

func validateKey(key []byte) error {
	if len(key) != sm4KeySize {
		return fmt.Errorf("SM4 key must be %d bytes (128 bits)", sm4KeySize)
	}
	return nil
}
