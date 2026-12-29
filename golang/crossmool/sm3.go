package crossmool

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"

	"github.com/emmansun/gmsm/sm3"
)

// Digest returns raw SM3 digest bytes
func Digest(data []byte) []byte {
	h := sm3.New()
	h.Write(data)
	return h.Sum(nil)
}

// DigestHex returns hex string of SM3 digest
func DigestHex(data []byte) string {
	return EncodeHex(Digest(data))
}

// DigestBase64 returns base64 string of SM3 digest
func DigestBase64(data []byte) string {
	return EncodeBase64(Digest(data))
}

// DigestToStr returns SM3 digest as Hex (default) or Base64 string.
// input is a string that will be encoded as UTF-8 bytes before digesting.
func DigestToStr(input string, toBase64 bool) string {
	digestBytes := Digest([]byte(input))
	if toBase64 {
		return EncodeBase64(digestBytes)
	}
	return EncodeHex(digestBytes)
}

// HMAC-SM3 using standard HMAC with SM3 as hash
func HMAC(key, data []byte) []byte {
	var mac hash.Hash = hmac.New(func() hash.Hash { return sm3.New() }, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// HMACToStr computes HMAC-SM3 with string key and data inputs.
//
// 1.7.0 cross-language contract (identical in all 8 languages):
//   - data is taken as UTF-8 verbatim, with no Hex/Base64 sniffing, and the
//     empty string is a legal message (RFC 2104 allows it);
//   - key must be Hex or strict Base64; it never falls back to UTF-8.
//
// Returns Hex by default, or Base64 when toBase64 is true.
func HMACToStr(key string, data string, toBase64 bool) (string, error) {
	if key == "" {
		return "", errors.New("HMAC-SM3: key cannot be empty")
	}
	keyBytes, err := ConvertStringToBytes(key)
	if err != nil {
		return "", err
	}
	dataBytes := []byte(data)
	hmacBytes := HMAC(keyBytes, dataBytes)
	if toBase64 {
		return EncodeBase64(hmacBytes), nil
	}
	return EncodeHex(hmacBytes), nil
}

// minHMACKeyLength is the smallest key length GenerateHmacKey will emit.
const minHMACKeyLength = 32

// GenerateHmacKey generates `length` cryptographically random key bytes.
//
// `length` must be at least 32 bytes: HMAC-SM3 keys shorter than the 32-byte
// SM3 digest weaken the PRF, and 1.9.2 rejects them instead of silently raising
// the request (silent raising hid caller bugs and disagreed with the other
// seven language bindings, which all reject `length < 32`).
//
// The error returned by crypto/rand is propagated: a key is only ever returned
// when the entropy source succeeded. Failure never degrades into a zeroed or
// partially filled key, because such a key would silently authenticate data
// with no secrecy at all.
func GenerateHmacKey(length int) ([]byte, error) {
	if length < minHMACKeyLength {
		return nil, fmt.Errorf(
			"HMAC-SM3 key length must be at least %d bytes, got %d",
			minHMACKeyLength, length,
		)
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to generate HMAC-SM3 key: %w", err)
	}
	return b, nil
}

// GenerateHmacKeyToStr generates a random HMAC key and returns it as
// Hex (default) or Base64 string.
//
// The error comes from the underlying randomness source; callers must not use
// an empty string as a substitute for a key.
func GenerateHmacKeyToStr(length int, toBase64 bool) (string, error) {
	keyBytes, err := GenerateHmacKey(length)
	if err != nil {
		return "", err
	}
	if toBase64 {
		return EncodeBase64(keyBytes), nil
	}
	return EncodeHex(keyBytes), nil
}

// HMACVerify computes HMAC-SM3 and compares it with the received value.
//
// The comparison is performed on decoded bytes with
// crypto/subtle.ConstantTimeCompare so that timing does not leak how many
// leading MAC bytes matched. A plain MAC mismatch is reported as
// (false, nil); an error is returned only for genuine failures (invalid key or
// data input, undecodable received value), so callers can tell "not
// authentic" apart from "could not evaluate".
func HMACVerify(key string, data string, receivedHmac string) (bool, error) {
	expected, err := HMACToStr(key, data, false)
	if err != nil {
		return false, fmt.Errorf("hmac verify: %w", err)
	}
	expectedBytes, err := DecodeHexString(expected)
	if err != nil {
		return false, fmt.Errorf("hmac verify: failed to decode expected value: %w", err)
	}
	receivedBytes, err := ConvertStringToBytes(receivedHmac)
	if err != nil {
		return false, fmt.Errorf("hmac verify: invalid received hmac: %w", err)
	}
	// ConstantTimeCompare returns 0 for different lengths as well.
	return subtle.ConstantTimeCompare(expectedBytes, receivedBytes) == 1, nil
}
