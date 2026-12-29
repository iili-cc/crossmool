package crossmool

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// Sentinels callers can test with errors.Is to tell a genuine authentication
// failure apart from an internal/format error.
var (
	// ErrDecrypt marks a decryption failure caused by a wrong key or by a
	// tampered/forged ciphertext (C3 hash mismatch, invalid curve point).
	ErrDecrypt = errors.New("SM2 decrypt failed: invalid ciphertext or wrong key")

	// ErrEmptyPlaintext is returned when the plaintext to encrypt is empty.
	// See EncryptBytes for the rationale.
	ErrEmptyPlaintext = errors.New("sm2: plaintext is empty")

	// ErrInvalidPrivateScalar is returned when a raw private scalar or a
	// signature scalar falls outside the range required by GB/T 32918.
	ErrInvalidPrivateScalar = errors.New("sm2: scalar out of range")

	// ErrVerify is returned by the verify-then-decrypt helper when the
	// signature does not authenticate the ciphertext.
	ErrVerify = errors.New("sm2: signature verification failed")
)

// GenerateKeyPair returns raw DER-encoded public and private keys.
//
// The public key is encoded as X.509 SubjectPublicKeyInfo (PKIX) and the
// private key is encoded as PKCS#8. Both encodings are SM2-aware and produced
// using the gmsm `smx509` helpers so they can be parsed by SM2-aware parsers.
func GenerateKeyPair() (pubDer []byte, privDer []byte, err error) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// priv is *sm2.PrivateKey which embeds ecdsa.PrivateKey
	pub := &priv.PublicKey

	pubDER, err := smx509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}

	// Marshal private as PKCS8 using the underlying ecdsa.PrivateKey
	// marshal as SM2-aware PKCS#8 using smx509 helpers
	privDER, err := smx509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pubDER, privDER, nil
}

// GenerateKeyPairRaw returns canonical raw SM2 keys: 65-byte uncompressed
// SEC1 public key (0x04||X||Y) and 32-byte big-endian private scalar.
// This is the cross-language canonical interchange format.
func GenerateKeyPairRaw() (pubRaw []byte, privRaw []byte, err error) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubRaw = elliptic.Marshal(sm2.P256(), priv.X, priv.Y)
	privRaw = make([]byte, 32)
	priv.D.FillBytes(privRaw)
	return pubRaw, privRaw, nil
}

// GenerateKeyPairHex returns canonical raw keys encoded as Hex strings
// (130 hex chars public, 64 hex chars private), matching all other Crossmool languages.
func GenerateKeyPairHex() (pubHex string, privHex string, err error) {
	pub, priv, err := GenerateKeyPairRaw()
	if err != nil {
		return "", "", err
	}
	return EncodeHex(pub), EncodeHex(priv), nil
}

// GenerateKeyPairBase64 returns canonical raw keys encoded as Base64 strings.
func GenerateKeyPairBase64() (pubB64 string, privB64 string, err error) {
	pub, priv, err := GenerateKeyPairRaw()
	if err != nil {
		return "", "", err
	}
	return EncodeBase64(pub), EncodeBase64(priv), nil
}

// parsePublicKeyFromBytes accepts canonical raw public keys (65B 0x04||X||Y,
// 64B unprefixed X||Y, 33B compressed 0x02/0x03||X) and X.509/PKIX DER public
// keys.
//
// Length decides the branch on purpose. Raw point coordinates may start with
// any byte value, including 0x04 or 0x30, so no prefix/tag heuristic is used to
// disqualify a valid raw point.
func parsePublicKeyFromBytes(b []byte) (*ecdsa.PublicKey, error) {
	switch {
	case len(b) == 65 && b[0] == 0x04:
		return sm2.ParseUncompressedPublicKey(b)
	case len(b) == 64:
		// Unprefixed X||Y: restore the SEC1 uncompressed marker.
		pointBytes := make([]byte, 65)
		pointBytes[0] = 0x04
		copy(pointBytes[1:], b)
		return sm2.ParseUncompressedPublicKey(pointBytes)
	case len(b) == 33 && (b[0] == 0x02 || b[0] == 0x03):
		x, y := elliptic.UnmarshalCompressed(sm2.P256(), b)
		if x == nil {
			return nil, errors.New("failed to parse sm2 public key: invalid compressed point")
		}
		return &ecdsa.PublicKey{Curve: sm2.P256(), X: x, Y: y}, nil
	}
	// try SM2-aware PKIX parse
	pk, err := smx509.ParsePKIXPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("failed to parse sm2 public key: %w", err)
	}
	if pub, ok := pk.(*ecdsa.PublicKey); ok {
		return pub, nil
	}
	return nil, fmt.Errorf("failed to parse sm2 public key: unsupported key type %T", pk)
}

// privateScalarUpperBound returns the exclusive upper bound n-1 for a private
// scalar. GB/T 32918.1-2016 requires a long-term private key to satisfy
// 1 <= d <= n-2, and the bound is not cosmetic: SM2 signing needs the inverse of
// (1 + d) mod n, and d = n-1 makes (1 + d) ≡ 0 mod n, i.e. the key cannot sign at
// all. So n-1 is rejected at import instead of exploding later inside the signer.
func privateScalarUpperBound() *big.Int {
	n := sm2.P256().Params().N
	return new(big.Int).Sub(n, big.NewInt(1))
}

// validatePrivateScalar enforces 1 <= d <= n-2 as required by GB/T 32918.1.
func validatePrivateScalar(d *big.Int) error {
	if d == nil {
		return fmt.Errorf("%w: private scalar is nil", ErrInvalidPrivateScalar)
	}
	if d.Sign() <= 0 || d.Cmp(privateScalarUpperBound()) >= 0 {
		return fmt.Errorf("%w: private scalar must satisfy 1 <= d <= n-2 (d = n-1 cannot produce the SM2 signature inverse of 1+d)", ErrInvalidPrivateScalar)
	}
	return nil
}

// validateSignatureScalars enforces the GB/T 32918.2 nonce range on the
// signature values derived from the nonce k: 1 <= r, s <= n-1 must hold, so an
// out-of-range k-derived value is reported instead of being emitted as a
// signature no compliant verifier would accept.
//
// The gmsm signer draws k internally, so its range cannot be influenced from
// this package; this is the reachable post-condition check.
func validateSignatureScalars(r, s *big.Int) error {
	n := sm2.P256().Params().N
	for _, v := range []*big.Int{r, s} {
		if v == nil || v.Sign() <= 0 || v.Cmp(n) >= 0 {
			return fmt.Errorf("%w: signature scalar derived from k must satisfy 1 <= value <= n-1", ErrInvalidPrivateScalar)
		}
	}
	return nil
}

// parseRawPrivateKeyScalar builds an SM2 private key from a raw 32-byte
// big-endian scalar, validating the GB/T 32918 range [1, n-2].
func parseRawPrivateKeyScalar(b []byte) (*sm2.PrivateKey, error) {
	d := new(big.Int).SetBytes(b)
	if err := validatePrivateScalar(d); err != nil {
		return nil, err
	}
	curve := sm2.P256()
	x, y := curve.ScalarBaseMult(b)
	return &sm2.PrivateKey{PrivateKey: ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         d,
	}}, nil
}

// parsePrivateKeyFromBytes accepts canonical raw 32-byte private scalar
// and PKCS#8/SEC1 DER private keys.
//
// Length is the only discriminator between a raw scalar and DER: a raw scalar
// is exactly 32 bytes while every accepted DER encoding is longer, and the
// scalar's most significant byte may legitimately be 0x30 (the ASN.1 SEQUENCE
// tag). Using that byte to classify the input rejects ~1 of 256 generated keys.
func parsePrivateKeyFromBytes(b []byte) (*sm2.PrivateKey, error) {
	if len(b) == 32 {
		return parseRawPrivateKeyScalar(b)
	}
	// try SM2-aware PKCS#8 parse
	key, pkcs8Err := smx509.ParsePKCS8PrivateKey(b)
	if pkcs8Err == nil {
		if kp, ok := key.(*sm2.PrivateKey); ok {
			return kp, nil
		}
		if ecdsaPriv, ok := key.(*ecdsa.PrivateKey); ok {
			return &sm2.PrivateKey{PrivateKey: *ecdsaPriv}, nil
		}
		if key != nil {
			pkcs8Err = fmt.Errorf("unsupported private key type %T", key)
		}
	}
	// try SEC1 EC private key parse (SM2 aware)
	kp2, sec1Err := smx509.ParseSM2PrivateKey(b)
	if sec1Err == nil {
		return kp2, nil
	}
	return nil, fmt.Errorf("failed to parse sm2 private key: %w", errors.Join(pkcs8Err, sec1Err))
}

// EncryptBytes encrypts `content` with the public key `pubDer` and returns the
// raw C1C3C2 ciphertext.
//
// An empty plaintext is rejected with ErrEmptyPlaintext. The underlying
// SM2 implementation emits no ciphertext at all for zero-length input (which
// then cannot be decrypted by any implementation), and the Java
// (SM2Util.encryptToBytes throws "the content is null.") and Python (gmssl
// returns no plaintext for an empty C2) bindings of this toolkit reject it as
// well. Returning a typed error keeps the cross-language contract honest
// instead of handing back an unusable empty ciphertext.
func EncryptBytes(pubDer []byte, content []byte) ([]byte, error) {
	if len(content) == 0 {
		return nil, ErrEmptyPlaintext
	}
	pub, err := parsePublicKeyFromBytes(pubDer)
	if err != nil {
		return nil, err
	}
	// use library Encrypt with randomness and plain encrypter opts (C1C3C2)
	opts := sm2.NewPlainEncrypterOpts(sm2.MarshalUncompressed, sm2.C1C3C2)
	ct, err := sm2.Encrypt(rand.Reader, pub, content, opts)
	if err != nil {
		return nil, fmt.Errorf("sm2 encrypt: %w", err)
	}
	return ct, nil
}

// DecryptBytes decrypts SM2 ciphertext using a private key in DER or raw
// 32-byte scalar form.
//
// `ciphertext` is the raw SM2 ciphertext bytes and `privDer` is the private
// key encoded in a PKCS#8 or SEC1 format that `smx509` can parse, or a raw
// 32-byte scalar.
//
// A wrong key or a tampered ciphertext (C3 mismatch, invalid curve point) is
// reported as an error wrapping ErrDecrypt, so callers can distinguish an
// authentication failure from a parsing/internal error. The underlying cause
// is preserved for diagnostics.
func DecryptBytes(privDer []byte, ciphertext []byte) ([]byte, error) {
	priv, err := parsePrivateKeyFromBytes(privDer)
	if err != nil {
		return nil, err
	}
	pt, err := sm2.Decrypt(priv, ciphertext)
	if err != nil {
		if errors.Is(err, sm2.ErrDecryption) {
			return nil, &decryptError{cause: err}
		}
		return nil, fmt.Errorf("sm2 decrypt: %w", err)
	}
	return pt, nil
}

// decryptError reports ErrDecrypt to callers while keeping the underlying cause
// reachable for diagnostics through errors.Unwrap/errors.As. The cause is
// deliberately kept out of Error(): a decryption failure has one fixed outward
// message, the same string every other crossmool language reports.
type decryptError struct{ cause error }

func (e *decryptError) Error() string { return ErrDecrypt.Error() }

func (e *decryptError) Unwrap() error { return e.cause }

func (e *decryptError) Is(target error) bool { return target == ErrDecrypt }

// defaultSM2UserID is the default USER_ID used for SM2 signing/verification,
// matching Java BouncyCastle's default "1234567812345678" (GB/T 32918 standard).
var defaultSM2UserID = []byte("1234567812345678")

// SignBytes signs `content` using a private key provided as DER bytes and
// returns the signature as ASN.1-encoded (r,s) bytes.
//
// The private key DER may be PKCS#8 or SEC1 and will be parsed via `smx509`.
// Signing uses the SM2 standard USER_ID "1234567812345678" to match Java
// BouncyCastle's behavior.
func SignBytes(privDer []byte, content []byte) ([]byte, error) {
	priv, err := parsePrivateKeyFromBytes(privDer)
	if err != nil {
		return nil, err
	}
	// sm2.SignWithSM2 follows GB/T 32918.2-2016, includes ZA calculation with uid
	r, s, err := sm2.SignWithSM2(rand.Reader, &priv.PrivateKey, defaultSM2UserID, content)
	if err != nil {
		return nil, fmt.Errorf("sm2 sign: %w", err)
	}
	if err := validateSignatureScalars(r, s); err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// VerifyBytes verifies a signature against `content` using the public key
// given in raw SEC1, compressed or DER-encoded PKIX form.
//
// The signature is parsed structurally first: a complete DER SEQUENCE{r,s} is
// the canonical and only produced form. Inputs that are not a complete DER
// sequence but are exactly 64 bytes are read as the fixed-width `r||s` form
// that historical peers emit; that fallback is length-discriminated, so a
// malformed DER signature of any other length is a format error rather than a
// silently reinterpreted value.
//
// Verification uses the SM2 standard USER_ID "1234567812345678" to match Java
// BouncyCastle's behavior.
func VerifyBytes(pubDer []byte, content []byte, signature []byte) (bool, error) {
	pub, err := parsePublicKeyFromBytes(pubDer)
	if err != nil {
		return false, err
	}
	r, s, err := parseSignature(signature)
	if err != nil {
		return false, err
	}
	return sm2.VerifyWithSM2(pub, defaultSM2UserID, content, r, s), nil
}

// parseSignature decodes a signature into its (r,s) scalars.
//
// Structure decides first: a full DER SEQUENCE wins, so a 64-byte DER encoding
// can never be mistaken for the fixed-width form. Only then does an exactly
// 64-byte input get read as big-endian `r||s`.
func parseSignature(signature []byte) (*big.Int, *big.Int, error) {
	if len(signature) == 0 {
		return nil, nil, errors.New("sm2: signature is empty")
	}
	var rs struct{ R, S *big.Int }
	rest, derErr := asn1.Unmarshal(signature, &rs)
	if derErr == nil && len(rest) == 0 && rs.R != nil && rs.S != nil {
		return rs.R, rs.S, nil
	}
	if len(signature) == 64 {
		return new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]), nil
	}
	if derErr != nil {
		return nil, nil, fmt.Errorf("sm2: invalid signature encoding: %w", derErr)
	}
	return nil, nil, errors.New("sm2: invalid signature encoding")
}

// CiphertextSignaturePair bundles ciphertext and signature strings as returned
// by the string-level convenience APIs.
type CiphertextSignaturePair struct {
	Ciphertext string
	Signature  string
}

// --- String-level convenience wrappers (Hex/Base64 + UTF-8 plaintext) ---

// Encrypt encrypts the UTF-8 `content` string using the provided public key
// string `encPublicKey` (accepted formats: Hex or Base64). The returned
// ciphertext is encoded as Hex by default, or Base64 when `toBase64` is true.
func Encrypt(encPublicKey string, content string, toBase64 bool) (string, error) {
	if encPublicKey == "" {
		return "", errors.New("sm2 encrypt error: public key is empty")
	}
	pubDer, err := ConvertStringToBytes(encPublicKey)
	if err != nil {
		return "", fmt.Errorf("sm2 encrypt error: invalid public key: %w", err)
	}
	plaintext := []byte(content)
	ct, err := EncryptBytes(pubDer, plaintext)
	if err != nil {
		return "", err
	}
	if toBase64 {
		return EncodeBase64(ct), nil
	}
	return EncodeHex(ct), nil
}

// EncryptDefault encrypts `content` and returns the ciphertext as a Hex
// string. This is a convenience wrapper around `Encrypt` with `toBase64=false`.
func EncryptDefault(encPublicKey string, content string) (string, error) {
	return Encrypt(encPublicKey, content, false)
}

// Decrypt decrypts a ciphertext string (Hex or Base64 auto-detected) using
// the provided private key string (Hex or Base64). The returned value is the
// plaintext decoded as a UTF-8 string.
func Decrypt(privKey string, ciphertext string) (string, error) {
	if privKey == "" {
		return "", errors.New("sm2 decrypt error: private key is empty")
	}
	ctBytes, err := ConvertStringToBytes(ciphertext)
	if err != nil {
		return "", fmt.Errorf("sm2 decrypt error: invalid ciphertext encoding: %w", err)
	}
	privDer, err := ConvertStringToBytes(privKey)
	if err != nil {
		return "", fmt.Errorf("sm2 decrypt error: invalid private key encoding: %w", err)
	}
	pt, err := DecryptBytes(privDer, ctBytes)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// Sign signs the UTF-8 `content` using the provided private key string
// (Hex or Base64). The signature is returned as a Hex string by default, or
// as Base64 when `toBase64` is true. The signature format is ASN.1 (r,s).
func Sign(signPrivateKey string, content string, toBase64 bool) (string, error) {
	if signPrivateKey == "" {
		return "", errors.New("sm2 sign error: private key is empty")
	}
	privDer, err := ConvertStringToBytes(signPrivateKey)
	if err != nil {
		return "", err
	}
	sigBytes, err := SignBytes(privDer, []byte(content))
	if err != nil {
		return "", err
	}
	if toBase64 {
		return EncodeBase64(sigBytes), nil
	}
	return EncodeHex(sigBytes), nil
}

// SignDefault signs `content` and returns the signature as a Hex string.
func SignDefault(signPrivateKey string, content string) (string, error) {
	return Sign(signPrivateKey, content, false)
}

// Verify verifies a signature string (Hex or Base64) over `content` using the
// provided public key string (Hex or Base64). The signature must be ASN.1
// (r,s) encoded.
func Verify(publicKey string, content string, signature string) (bool, error) {
	if publicKey == "" {
		return false, errors.New("sm2 verify error: public key is empty")
	}
	pubDer, err := ConvertStringToBytes(publicKey)
	if err != nil {
		return false, err
	}
	sigBytes, err := ConvertStringToBytes(signature)
	if err != nil {
		return false, err
	}
	return VerifyBytes(pubDer, []byte(content), sigBytes)
}

// EncryptSign encrypts `content` with `encPublicKey` then signs the
// ciphertext string with `signPrivateKey`. If `toBase64` is true outputs are
// Base64-encoded; otherwise they are Hex-encoded. Returns a
// `CiphertextSignaturePair` containing the ciphertext and signature strings.
func EncryptSign(encPublicKey string, signPrivateKey string, content string, toBase64 bool) (*CiphertextSignaturePair, error) {
	ct, err := Encrypt(encPublicKey, content, toBase64)
	if err != nil {
		return nil, err
	}
	// sign the ciphertext string (as Java implementation does)
	sig, err := Sign(signPrivateKey, ct, toBase64)
	if err != nil {
		return nil, err
	}
	return &CiphertextSignaturePair{Ciphertext: ct, Signature: sig}, nil
}

// EncryptSignDefault encrypts and signs `content`, returning Hex-encoded
// ciphertext and signature. It is a convenience wrapper for
// `EncryptSign(..., toBase64=false)`.
func EncryptSignDefault(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error) {
	return EncryptSign(encPublicKey, signPrivateKey, content, false)
}

// VerifyDecrypt verifies `signature` over `ciphertext` using `signPublicKey`.
// If verification succeeds the function decrypts `ciphertext` using
// `decPrivateKey` and returns the plaintext string. This mirrors the
// Java `SM2Util.verifyDecrypt` convenience method.
func VerifyDecrypt(signPublicKey string, decPrivateKey string, ciphertext string, signature string) (string, error) {
	ok, err := Verify(signPublicKey, ciphertext, signature)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: ciphertext signature mismatch", ErrVerify)
	}
	return Decrypt(decPrivateKey, ciphertext)
}

// EncryptSignWithHexKeys expects both `encPublicKey` and `signPrivateKey` to
// be Hex strings and returns Hex-encoded ciphertext and signature. This is a
// direct parity helper for the Java `encryptSignWithHexKeys` API.
func EncryptSignWithHexKeys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error) {
	hexEncPublicKey := IsHexString(encPublicKey)
	hexSignPrivateKey := IsHexString(signPrivateKey)
	if hexEncPublicKey && hexSignPrivateKey {
		return EncryptSign(encPublicKey, signPrivateKey, content, false)
	}
	return nil, errors.New("sm2 encryptSignWithHexKeys error: the encPublicKey and signPrivateKey must be both Hex string.")
}

// EncryptSignWithBase64Keys expects both `encPublicKey` and `signPrivateKey`
// to be Base64 strings and returns Base64-encoded ciphertext and signature.
func EncryptSignWithBase64Keys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error) {
	base64EncPublicKey := IsBase64String(encPublicKey)
	base64SignPrivateKey := IsBase64String(signPrivateKey)
	if base64EncPublicKey && base64SignPrivateKey {
		return EncryptSign(encPublicKey, signPrivateKey, content, true)
	}
	return nil, errors.New("sm2 encryptSignWithBase64Keys error: the encPublicKey and signPrivateKey must be both Base64 string.")
}

// EncryptSignWithSameFormatKeys accepts keys that are either both Hex or
// both Base64 and returns ciphertext/signature encoded in the same format as
// the input keys. This mirrors the Java `encryptSignWithSameFormatKeys`.
func EncryptSignWithSameFormatKeys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error) {
	hexEncPublicKey := IsHexString(encPublicKey)
	hexSignPrivateKey := IsHexString(signPrivateKey)
	if hexEncPublicKey && hexSignPrivateKey {
		return EncryptSign(encPublicKey, signPrivateKey, content, false)
	}
	base64EncPublicKey := IsBase64String(encPublicKey)
	base64SignPrivateKey := IsBase64String(signPrivateKey)
	if base64EncPublicKey && base64SignPrivateKey {
		return EncryptSign(encPublicKey, signPrivateKey, content, true)
	}
	return nil, errors.New("sm2 encryptSignWithSameFormatKeys error: the encPublicKey and signPrivateKey must be both Hex string or both Base64 string.")
}

// VerifyDecryptPair verifies a `CiphertextSignaturePair` with `signPublicKey`
// and, on successful verification, decrypts the ciphertext using
// `decPrivateKey` returning the plaintext string. Utility wrapper for the
// paired workflow.
func VerifyDecryptPair(signPublicKey string, decPrivateKey string, pair *CiphertextSignaturePair) (string, error) {
	if pair == nil {
		return "", errors.New("sm2 verifyDecryptPair error: nil pair")
	}
	return VerifyDecrypt(signPublicKey, decPrivateKey, pair.Ciphertext, pair.Signature)
}

// ExportPublicKeyPEM encodes DER public key bytes to PEM format (X.509 SubjectPublicKeyInfo).
func ExportPublicKeyPEM(pubDer []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDer})
}

// ExportPrivateKeyPEM encodes DER private key bytes to PEM format (PKCS#8 PrivateKeyInfo).
func ExportPrivateKeyPEM(privDer []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDer})
}

// ImportPublicKeyPEM decodes a PEM-encoded public key and returns the raw DER bytes.
func ImportPublicKeyPEM(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("failed to decode PEM block (expected PUBLIC KEY)")
	}
	return block.Bytes, nil
}

// ImportPrivateKeyPEM decodes a PEM-encoded private key and returns the raw DER bytes.
func ImportPrivateKeyPEM(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("failed to decode PEM block (expected PRIVATE KEY)")
	}
	return block.Bytes, nil
}
