package crossmool

// Seal — the "fool-proof" facade introduced in 1.10.0.
//
// Seven package-level entry points that hide every SMx knob (mode, encoding,
// IV, AAD, padding) behind defaults that are identical in all eight crossmool
// languages:
//
//	SealKeygen()                                 -> 32-char lowercase hex SM4 key
//	SealEncrypt(plain, keyHex, opts)             -> Hex(IV(12)‖CT‖Tag(16))
//	SealDecrypt(sealed, keyHex, opts)            -> UTF-8 plaintext
//	SealDigest(data)                             -> 64-char hex SM3
//	SealHmac(data, keyHex)                       -> 64-char hex HMAC-SM3
//	SealSign(data, privateKeyHex)                -> hex DER (r,s) SM2 signature
//	SealVerify(data, signatureHex, publicKeyHex) -> bool
//
// This file is a facade only: every entry point delegates to the existing 1.9.3
// implementation in this package (GenerateKeyHex, EncryptGcmWithIVAndAAD,
// DecryptGcmWithAAD, DigestHex, HMACToStr, Sign, Verify). There is no second
// cipher implementation, so the wire format and the error semantics of the
// underlying API are preserved byte for byte.
//
// The names deliberately avoid the words gcm / cbc / ecb / hex / base64 / str /
// bytes / iv / aad (the facade contract's "不出现原则").

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// SealOpts carries the optional knobs of SealEncrypt / SealDecrypt.
//
// All three fields empty (or a nil *SealOpts) means the documented default:
// no AAD, a fresh random 12-byte IV, and Hex output.
//
//	Aad      — associated data, taken as UTF-8 bytes; authenticated by the tag
//	           but not carried in the ciphertext. Empty means "not used".
//	Iv       — 24-char Hex (12 bytes). Empty means "random". Only meaningful on
//	           SealEncrypt; SealDecrypt reads the IV from the sealed value.
//	Encoding — output encoding, "hex" (default) or "base64". SealDecrypt
//	           auto-detects Hex and Base64 instead of trusting this field.
type SealOpts struct {
	Aad      string
	Iv       string
	Encoding string
}

const (
	sealKeyHexLen     = 32  // 16-byte SM4 key
	sealIVHexLen      = 24  // 12-byte GCM IV
	sealPrivKeyHexLen = 64  // raw 32-byte SM2 private scalar
	sealPubKeyHexLen  = 130 // 04 ‖ X(32) ‖ Y(32)
)

// ErrSealInvalidParam marks a malformed Seal argument: bad hex, wrong length or
// an unsupported encoding. Callers can use errors.Is to tell "you passed
// something wrong" apart from "the operation failed" (e.g. ErrGCMAuth).
var ErrSealInvalidParam = errors.New("seal: invalid parameter")

// sealParamErr wraps a message in ErrSealInvalidParam.
func sealParamErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSealInvalidParam, fmt.Sprintf(format, args...))
}

// sealDecodeKey validates the 32-char Hex SM4 key shared by SealEncrypt,
// SealDecrypt and SealHmac (contract B-1 / B-5): empty, non-Hex and wrong length
// are all parameter errors.
func sealDecodeKey(keyHex string) ([]byte, error) {
	if keyHex == "" {
		return nil, sealParamErr("key must be a %d-character hex string, got empty", sealKeyHexLen)
	}
	if len(keyHex) != sealKeyHexLen {
		return nil, sealParamErr("key must be a %d-character hex string (16 bytes), got %d characters", sealKeyHexLen, len(keyHex))
	}
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return nil, sealParamErr("key must be hex: %v", err)
	}
	return key, nil
}

// sealDecodeIV validates opts.Iv (contract B-2): empty means "random", and any
// other value must be exactly 24 Hex characters.
func sealDecodeIV(ivHex string) ([]byte, error) {
	if ivHex == "" {
		return nil, nil
	}
	if len(ivHex) != sealIVHexLen {
		return nil, sealParamErr("iv must be a %d-character hex string (12 bytes), got %d characters", sealIVHexLen, len(ivHex))
	}
	iv, err := DecodeHexString(ivHex)
	if err != nil {
		return nil, sealParamErr("iv must be hex: %v", err)
	}
	return iv, nil
}

// sealUseBase64 maps opts.Encoding onto the underlying toBase64 flag. Only the
// empty string, "hex" and "base64" are accepted (contract §2).
func sealUseBase64(encoding string) (bool, error) {
	switch encoding {
	case "", "hex":
		return false, nil
	case "base64":
		return true, nil
	default:
		return false, sealParamErr(`encoding must be "hex" or "base64", got %q`, encoding)
	}
}

// sealAAD returns the UTF-8 bytes of opts.Aad, with empty meaning "no AAD".
func sealAAD(aad string) []byte {
	if aad == "" {
		return nil
	}
	return []byte(aad)
}

// SealKeygen returns a fresh random SM4 key as a 32-character lowercase Hex
// string (16 bytes), ready to be fed straight into every other Seal entry point.
//
// The signature carries no error on purpose: the only failure is the operating
// system entropy source, in which case an empty string is returned and the next
// call to any Seal function reports it (an unusable key never silently becomes a
// zeroed key).
func SealKeygen() string {
	keyHex, err := GenerateKeyHex()
	if err != nil {
		return ""
	}
	return keyHex
}

// SealEncrypt encrypts a UTF-8 plaintext with an SM4-GCM key and returns the
// sealed value as Hex by default, or Base64 when opts.Encoding is "base64".
//
// The wire format is unchanged from 1.9.3: Enc(IV(12) ‖ CT ‖ Tag(16)), with the
// IV prefixed so SealDecrypt needs no second argument. A nil opts means the
// defaults: no AAD, random IV, Hex output.
//
// An empty plaintext is legal and round-trips back to an empty string (B-3).
func SealEncrypt(plain, keyHex string, opts *SealOpts) (string, error) {
	key, err := sealDecodeKey(keyHex)
	if err != nil {
		return "", err
	}

	var (
		ivHex    string
		aad      string
		encoding string
	)
	if opts != nil {
		ivHex, aad, encoding = opts.Iv, opts.Aad, opts.Encoding
	}

	toBase64, err := sealUseBase64(encoding)
	if err != nil {
		return "", err
	}

	iv, err := sealDecodeIV(ivHex)
	if err != nil {
		return "", err
	}

	return EncryptGcmWithIVAndAAD(key, []byte(plain), iv, sealAAD(aad), toBase64)
}

// SealDecrypt decrypts a value produced by SealEncrypt and returns the UTF-8
// plaintext.
//
// The input encoding is auto-detected (Hex or Base64), exactly like the rest of
// this package, so callers never declare it; opts.Encoding is ignored here and
// opts.Iv is ignored too, because the IV travels inside the sealed value. Only
// opts.Aad matters: it must match the value used at seal time or the tag check
// fails with ErrGCMAuth (B-8).
//
// Plaintext that is not valid UTF-8 is reported as an error instead of being
// silently replaced (B-9).
func SealDecrypt(sealed, keyHex string, opts *SealOpts) (string, error) {
	key, err := sealDecodeKey(keyHex)
	if err != nil {
		return "", err
	}

	var aad string
	if opts != nil {
		aad = opts.Aad
	}

	plain, err := DecryptGcmWithAAD(key, sealed, sealAAD(aad))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(plain) {
		return "", errors.New("seal: decrypted data is not valid UTF-8")
	}
	return string(plain), nil
}

// SealDigest returns the SM3 digest of data (taken as UTF-8 bytes) as a
// 64-character lowercase Hex string. The empty string is a legal message (B-4).
func SealDigest(data string) string {
	return DigestHex([]byte(data))
}

// SealHmac returns the HMAC-SM3 of data under keyHex as a 64-character
// lowercase Hex string.
//
// keyHex must be the 32-character Hex string that SealKeygen returns, so the two
// functions compose directly (B-5).
func SealHmac(data, keyHex string) (string, error) {
	key, err := sealDecodeKey(keyHex)
	if err != nil {
		return "", err
	}
	return HMACToStr(EncodeHex(key), data, false)
}

// SealSign signs data (taken as UTF-8 bytes) with an SM2 private key and returns
// the DER-encoded (r,s) signature as a Hex string, identical to 1.9.3's
// sign_to_hex output.
//
// privateKeyHex is the 64-character Hex raw private scalar; PKCS#8 / SEC1 DER
// private keys are accepted as well, as in the underlying Sign.
func SealSign(data, privateKeyHex string) (string, error) {
	if privateKeyHex == "" {
		return "", sealParamErr("private key must not be empty")
	}
	if _, err := DecodeHexString(privateKeyHex); err != nil {
		return "", sealParamErr("private key must be hex: %v", err)
	}
	if len(privateKeyHex) < sealPrivKeyHexLen {
		return "", sealParamErr("private key must be a %d-character hex raw scalar (32 bytes) or a longer DER hex key, got %d characters", sealPrivKeyHexLen, len(privateKeyHex))
	}
	// Sign takes (key, content, toBase64); the facade takes (data, key) to match
	// the cross-language parameter order.
	return Sign(privateKeyHex, data, false)
}

// SealVerify reports whether signatureHex is a valid SM2 signature of data under
// publicKeyHex.
//
// Signature validity is the bool, never the error (B-7): a well-formed but wrong
// signature, a signature over different data, or a mismatched public key all
// return (false, nil). Only malformed arguments — non-Hex or wrong length —
// return an error. publicKeyHex is the 130-character Hex uncompressed point
// 04‖X‖Y (a 128-character unprefixed X‖Y is accepted as well).
func SealVerify(data, signatureHex, publicKeyHex string) (bool, error) {
	if publicKeyHex == "" {
		return false, sealParamErr("public key must not be empty")
	}
	pub, err := DecodeHexString(publicKeyHex)
	if err != nil {
		return false, sealParamErr("public key must be hex: %v", err)
	}
	switch len(pub) {
	case 65: // 04 ‖ X(32) ‖ Y(32)
	case 64: // unprefixed X ‖ Y
	case 33: // compressed point
	default:
		return false, sealParamErr("public key must be a %d-character hex uncompressed point (04‖X‖Y), got %d characters", sealPubKeyHexLen, len(publicKeyHex))
	}

	if signatureHex == "" {
		return false, sealParamErr("signature must not be empty")
	}
	sig, err := DecodeHexString(signatureHex)
	if err != nil {
		return false, sealParamErr("signature must be hex: %v", err)
	}
	// 64-byte r‖s (the legacy fixed-width form) or a DER SEQUENCE, whose length
	// ranges from 70 to 72 bytes for SM2 (padded scalars can stretch it).
	switch {
	case len(sig) == 64:
	case len(sig) >= 68 && len(sig) <= 80:
	default:
		return false, sealParamErr("signature must be a 128-character hex r||s value or a longer hex DER signature, got %d hex characters", len(signatureHex))
	}

	valid, err := Verify(EncodeHex(pub), data, EncodeHex(sig))
	if err != nil {
		// The argument formats were already validated above, so a parser error
		// here means the signature (or key point) is structurally unusable: that
		// is "signature invalid", not "caller error" (B-7).
		return false, nil
	}
	return valid, nil
}
