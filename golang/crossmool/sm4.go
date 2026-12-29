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
//
// This is EncryptGcmWithIVAndAAD with a nil IV and a nil AAD: the no-AAD path is
// the AAD path with an empty associated-data value, and the random IV is the
// IV-argument path with an empty IV, not a separate implementation.
func EncryptGcm(key, plain []byte, toBase64 bool) (string, error) {
	return EncryptGcmWithAAD(key, plain, nil, nil, toBase64)
}

// EncryptGcmWithIV encrypts plaintext using SM4-GCM with a caller-supplied IV.
// Output: Hex(IV + ciphertext + Tag) by default, or Base64 when toBase64 is true.
//
// A nil or zero-length iv means "generate a fresh random 12-byte IV", exactly
// like EncryptGcmWithAAD and EncryptGcm; a non-empty iv that is not 12 bytes is
// still rejected with an error. This is the same IV rule for every EncryptGcm*
// entry point, so callers never have to remember which name treats nil as an
// error and which one treats it as "pick one for me".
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

// EncryptGcmWithIVAndAAD encrypts plaintext using SM4-GCM with a caller-supplied
// IV and authenticates `aad` as GCM associated data.
// Output: Hex(IV + ciphertext + Tag) by default, or Base64 when toBase64 is true.
//
// IV semantics are identical to EncryptGcmWithIV and EncryptGcmWithAAD: a nil or
// zero-length iv generates a fresh random 12-byte IV, a 12-byte iv is used
// verbatim, and any other non-empty length returns an error. All three entry
// points therefore share one rule and one implementation (resolveGCMIV).
//
// The IV reuse warning of EncryptGcmWithIV applies unchanged. The AAD itself is
// not carried in the output: the decrypting side must supply the exact same AAD
// or the tag check fails.
func EncryptGcmWithIVAndAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	iv, err := resolveGCMIV(iv)
	if err != nil {
		return "", err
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

// EncryptGcmWithAAD encrypts plaintext using SM4-GCM, authenticating aad as GCM
// associated data, and generates a fresh random 12-byte IV when iv is nil or
// empty (the same "nil or empty means random" rule as EncryptGcmWithIV and
// EncryptGcmWithIVAndAAD). Output: Hex(IV + ciphertext + Tag) by default, or
// Base64 when toBase64 is true.
//
// This is the crossmool-wide canonical GCM entry point shape
// (key, plaintext, iv, aad, to_base64) used by the other seven languages; Go
// has no function overloading, so the name carries the AAD suffix instead of
// adding a parameter to EncryptGcm. Both older functions are unchanged:
//
//	EncryptGcm(key, plain, toBase64)              // random IV, no AAD
//	EncryptGcmWithIV(key, plain, iv, toBase64)    // caller IV, no AAD
//
// 统一说明：不需要 AAD 就直接调不带 WithAAD 的同族函数，内部等价于 AAD 传 nil。
// 这些同族函数（EncryptGcm / EncryptGcmWithIV / EncryptGcmHex / EncryptGcmString
// 及其解密对应物）本身也是委托 AAD 版本、把 AAD 传 nil 实现的，因此两条路径
// 的密文与错误语义逐字节一致，不存在第二套实现。
// Association data semantics:
//   - The AAD is authenticated by the tag but is NOT part of the wire format
//     Hex|Base64(IV ‖ CT ‖ Tag), so the decrypting side must pass the exact
//     same bytes as DecryptGcmWithAAD, or the tag check fails.
//   - A nil or empty aad is byte-for-byte identical to the no-AAD functions
//     above, so adding AAD support never changes existing ciphertext.
//   - A non-empty aad must never be treated as empty: decrypting AAD-sealed
//     ciphertext without the AAD, or with different AAD, returns ErrGCMAuth.
//
// The IV reuse warning of EncryptGcmWithIV applies unchanged: pass an explicit
// iv only to reproduce a test vector or to interoperate with a peer that owns
// the IV. Production callers pass nil and let this function generate one.
func EncryptGcmWithAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error) {
	return EncryptGcmWithIVAndAAD(key, plain, iv, aad, toBase64)
}

// resolveGCMIV normalises the IV argument shared by every EncryptGcm* entry
// point: nil or a zero-length slice means "generate a fresh random 96-bit IV",
// and any other value must already be exactly gcmIVLength bytes. Keeping this
// rule in one place is what makes nil IV mean the same thing in EncryptGcm,
// EncryptGcmWithIV, EncryptGcmWithAAD and EncryptGcmWithIVAndAAD.
func resolveGCMIV(iv []byte) ([]byte, error) {
	if len(iv) == 0 {
		out := make([]byte, gcmIVLength)
		if _, err := rand.Read(out); err != nil {
			return nil, fmt.Errorf("failed to generate IV: %w", err)
		}
		return out, nil
	}
	if len(iv) != gcmIVLength {
		return nil, fmt.Errorf("GCM IV must be %d bytes (or nil/empty for a random IV), got %d", gcmIVLength, len(iv))
	}
	return iv, nil
}

// EncryptGcmHex encrypts plaintext using SM4-GCM and returns Hex encoded result.
// Convenience wrapper for EncryptGcmHexWithAAD with an empty AAD, so it is
// literally the "do not pass aad" form of the AAD entry point.
func EncryptGcmHex(key, plain []byte) (string, error) {
	return EncryptGcmHexWithAAD(key, plain, nil)
}

// EncryptGcmHexWithAAD encrypts plaintext using SM4-GCM with a random IV and
// authenticated associated data, returning Hex(IV ‖ CT ‖ Tag).
// Convenience wrapper for EncryptGcmWithAAD with toBase64=false.
func EncryptGcmHexWithAAD(key, plain, aad []byte) (string, error) {
	return EncryptGcmWithAAD(key, plain, nil, aad, false)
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
// Convenience wrapper that forces Hex decoding; it is the "do not pass aad"
// form of DecryptGcmHexWithAAD and therefore behaves identically with a nil AAD.
func DecryptGcmHex(key []byte, hexStr string) ([]byte, error) {
	return DecryptGcmHexWithAAD(key, hexStr, nil)
}

// DecryptGcmHexWithAAD decrypts Hex(IV ‖ CT ‖ Tag) and verifies aad as part of
// the tag check; it is the Hex-forced counterpart of DecryptGcmWithAAD.
//
// The AAD is not carried in the wire format, so a mismatched aad (including
// "sealed with AAD, decrypted without") returns ErrGCMAuth rather than a
// plaintext. A nil or empty aad behaves exactly like DecryptGcmHex, so
// ciphertext produced by the pre-AAD API stays readable through this function.
func DecryptGcmHexWithAAD(key []byte, hexStr string, aad []byte) ([]byte, error) {
	data, err := DecodeHexString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex: %w", err)
	}
	return openGCM(key, data, aad)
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
// Input auto-detects Hex or Base64 encoding. It is the string form of
// DecryptGcmWithAAD with an empty AAD.
func DecryptGcmToString(key []byte, encodedData string) (string, error) {
	plain, err := DecryptGcmWithAAD(key, encodedData, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// DecryptGcmToStringWithAAD decrypts SM4-GCM ciphertext that was sealed with
// associated data and returns the UTF-8 plaintext as a string. Input
// auto-detects Hex or Base64 encoding of (IV + ciphertext + Tag).
//
// It exists because "string plaintext + AAD" previously forced callers into
// DecryptGcmStringWithAAD, which takes a HEX key string, while the
// auto-detecting byte-key family stops at DecryptGcmWithAAD and hands back
// []byte. This name keeps the DecryptGcmToString shape and adds the AAD
// argument in the same trailing position as DecryptGcmWithAAD.
//
// It is a thin wrapper: it delegates to DecryptGcmWithAAD, the same AAD path
// DecryptGcmToString uses, so there is no second cipher implementation. When
// aad is nil or an empty slice the behaviour is byte-for-byte identical to
// DecryptGcmToString — same ciphertext acceptance, same plaintext, same error.
// A non-empty aad that differs from the sealing side (including "sealed with
// AAD, decrypted without") returns an error satisfying
// errors.Is(err, ErrGCMAuth) and no partial plaintext.
func DecryptGcmToStringWithAAD(key []byte, ciphertextEncoded string, aad []byte) (string, error) {
	plain, err := DecryptGcmWithAAD(key, ciphertextEncoded, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// GenerateKeyHex returns a fresh SM4 key as a 32-character HEX string (added in 1.5.1).
//
// The byte-oriented SM4 API forces callers to decode keys themselves, which is
// exactly the decision this toolkit exists to remove; every other language
// accepts a HEX key string directly. Pair it with EncryptGcmString /
// DecryptGcmString to work in the same string-shaped world as Java, C#, Python,
// Rust and JavaScript.
func GenerateKeyHex() (string, error) {
	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	return EncodeHex(key), nil
}

// EncryptGcmString encrypts a UTF-8 plaintext with a HEX SM4 key and returns the
// ciphertext as HEX (IV||CT||Tag). It is the string-to-string counterpart of
// EncryptGcm and matches Java's SM4Util.encrypt / C#'s SM4Util.EncryptGcmString
// argument order: key first.
//
// It is exactly EncryptGcmStringWithAAD with a nil AAD: callers that do not need
// associated data use this name, callers that do add the AAD argument.
func EncryptGcmString(keyHex string, plain string) (string, error) {
	return EncryptGcmStringWithAAD(keyHex, plain, nil)
}

// DecryptGcmString decrypts an SM4-GCM ciphertext produced by EncryptGcmString
// using the same HEX key, and returns the UTF-8 plaintext. It is exactly
// DecryptGcmStringWithAAD with a nil AAD.
func DecryptGcmString(keyHex string, cipherHex string) (string, error) {
	return DecryptGcmStringWithAAD(keyHex, cipherHex, nil)
}

// EncryptGcmStringWithAAD encrypts a UTF-8 plaintext with a HEX SM4 key, a
// random IV and authenticated associated data, returning Hex(IV ‖ CT ‖ Tag).
//
// It is the string-level counterpart of EncryptGcmString and mirrors C#'s
// SM4Util.EncryptGcmString(key, plainText, toBase64, aad). aad holds the raw
// associated-data bytes: pass []byte("order-42") for a UTF-8 literal, because
// the AAD is not text decoded from Hex/Base64. nil or empty aad produces exactly
// the same bytes as EncryptGcmString.
func EncryptGcmStringWithAAD(keyHex string, plainText string, aad []byte) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	return EncryptGcmWithAAD(key, []byte(plainText), nil, aad, false)
}

// DecryptGcmStringWithAAD decrypts a ciphertext sealed by EncryptGcmStringWithAAD
// (or any AAD-sealed hex/base64 record) with the same HEX key and AAD, returning
// the UTF-8 plaintext as a string.
//
// A mismatched aad returns an error (errors.Is(err, ErrGCMAuth)) and no partial
// plaintext; nil or empty aad matches the pre-AAD decrypt path exactly.
func DecryptGcmStringWithAAD(keyHex string, cipherHex string, aad []byte) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	plain, err := DecryptGcmWithAAD(key, cipherHex, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ========================
// CBC / ECB 兼容模式（已弃用）
// ========================

// ErrSM4Padding 表示 SM4-CBC / SM4-ECB 解密后的 PKCS#7 填充非法，
// 或数据长度不是分组长度的正整数倍。
//
// 与 ErrGCMAuth 一样，调用方可以用 errors.Is 判定“填充/长度错误”，
// 而不必去匹配错误文案。
var ErrSM4Padding = errors.New("sm4: invalid PKCS#7 padding or ciphertext length")

// GenerateCbcIv 生成一个 16 字节的随机 IV，供 SM4-CBC 使用。
func GenerateCbcIv() ([]byte, error) {
	iv := make([]byte, sm4BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("failed to generate CBC IV: %w", err)
	}
	return iv, nil
}

// Deprecated: SM4-CBC 没有完整性保护，仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// EncryptCbcString 用 32 位十六进制 key 加密 UTF-8 明文，内部生成随机 IV，
// 返回 Hex(IV‖C)。输入输出都是字符串，调用方不必自己编解码。
func EncryptCbcString(keyHex, plain string) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	iv, err := GenerateCbcIv()
	if err != nil {
		return "", err
	}
	return EncryptCbc(key, []byte(plain), iv)
}

// Deprecated: SM4-CBC 没有完整性保护，仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// EncryptCbcStringWithIV 用调用方指定的 16 字节 IV（32 位十六进制）加密，
// 返回 Hex(IV‖C)。参数序遵循 1.8.0 规范：(key, data, iv)。
// 同一 key+IV 复用会泄漏明文异或关系，只应用于复现测试向量
// 或对接由对方提供 IV 的老系统。
func EncryptCbcStringWithIV(keyHex, plain, ivHex string) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	iv, err := DecodeHexString(ivHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex IV: %w", err)
	}
	return EncryptCbc(key, []byte(plain), iv)
}

// Deprecated: SM4-CBC 没有完整性保护，仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// EncryptCbc 用显式 IV 做 SM4-CBC/PKCS#7 加密，输出 Hex(IV‖C)。
func EncryptCbc(key []byte, plain []byte, iv []byte) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	if len(iv) != sm4BlockSize {
		return "", fmt.Errorf("CBC IV must be %d bytes", sm4BlockSize)
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	padded := sm4PKCS7Pad(plain)
	// 线格式：IV 前置，后面是密文
	out := make([]byte, sm4BlockSize+len(padded))
	copy(out, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[sm4BlockSize:], padded)
	return EncodeHex(out), nil
}

// Deprecated: SM4-CBC 没有完整性保护，仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// DecryptCbcString 解密 EncryptCbcString 产生的密文，返回 UTF-8 明文。
func DecryptCbcString(keyHex, cipherHex string) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	plain, err := DecryptCbc(key, cipherHex)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Deprecated: SM4-CBC 没有完整性保护，仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// DecryptCbc 解密 Hex(IV‖C) 形式的 SM4-CBC 密文。
// 长度不合法、或 PKCS#7 填充不合法时返回错误，绝不返回未去填充的数据。
func DecryptCbc(key []byte, cipherHex string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}

	data, err := DecodeHexString(cipherHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex: %w", err)
	}
	// CBC 密文至少要有 IV + 一个块，且去掉 IV 后必须是整数块
	if len(data) < 2*sm4BlockSize || (len(data)-sm4BlockSize)%sm4BlockSize != 0 {
		return nil, fmt.Errorf("invalid CBC data: must be IV plus a positive multiple of %d bytes", sm4BlockSize)
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	iv := data[:sm4BlockSize]
	plain := make([]byte, len(data)-sm4BlockSize)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data[sm4BlockSize:])
	return sm4PKCS7Unpad(plain)
}

// Deprecated: SM4-ECB 没有完整性保护，且相同明文块会产生相同密文块（暴露明文结构），
// 仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// EncryptEcbString 用 32 位十六进制 key 做 SM4-ECB/PKCS#7 加密，
// 返回 Hex(C)（无 IV，同一明文得到同一密文）。
func EncryptEcbString(keyHex, plain string) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	return EncryptEcb(key, []byte(plain))
}

// Deprecated: SM4-ECB 没有完整性保护，且相同明文块会产生相同密文块（暴露明文结构），
// 仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// EncryptEcb 做 SM4-ECB/PKCS#7 加密，输出 Hex(C)。
// Go 标准库没有 ECB 模式，这里按 16 字节分组直接调用 cipher.Block 实现。
func EncryptEcb(key []byte, plain []byte) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	padded := sm4PKCS7Pad(plain)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += sm4BlockSize {
		block.Encrypt(out[i:i+sm4BlockSize], padded[i:i+sm4BlockSize])
	}
	return EncodeHex(out), nil
}

// Deprecated: SM4-ECB 没有完整性保护，且相同明文块会产生相同密文块（暴露明文结构），
// 仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// DecryptEcbString 解密 EncryptEcbString 产生的密文，返回 UTF-8 明文。
func DecryptEcbString(keyHex, cipherHex string) (string, error) {
	key, err := DecodeHexString(keyHex)
	if err != nil {
		return "", fmt.Errorf("invalid SM4 hex key: %w", err)
	}
	plain, err := DecryptEcb(key, cipherHex)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Deprecated: SM4-ECB 没有完整性保护，且相同明文块会产生相同密文块（暴露明文结构），
// 仅为兼容既有老系统而保留；新项目必须使用 SM4-GCM。
//
// DecryptEcb 解密 Hex(C) 形式的 SM4-ECB 密文。
// 长度不合法、或 PKCS#7 填充不合法时返回错误，绝不返回未去填充的数据。
func DecryptEcb(key []byte, cipherHex string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}

	data, err := DecodeHexString(cipherHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex: %w", err)
	}
	if len(data) == 0 || len(data)%sm4BlockSize != 0 {
		return nil, fmt.Errorf("invalid ECB data: must be a positive multiple of %d bytes", sm4BlockSize)
	}

	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create SM4 cipher: %w", err)
	}

	plain := make([]byte, len(data))
	for i := 0; i < len(data); i += sm4BlockSize {
		block.Decrypt(plain[i:i+sm4BlockSize], data[i:i+sm4BlockSize])
	}
	return sm4PKCS7Unpad(plain)
}

// sm4PKCS7Pad 按 PKCS#7（块长 16）补位：即使明文长度已是 16 的整数倍，
// 也追加一个完整的 0x10 块；空明文同样得到一个填充块。
func sm4PKCS7Pad(data []byte) []byte {
	pad := sm4BlockSize - len(data)%sm4BlockSize
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

// sm4PKCS7Unpad 校验并去掉 PKCS#7 填充。
//
// 校验按整块逐字节比较（不做提前返回），避免把填充检查变成可计时的预言；
// 任何不合法情况都返回错误，绝不返回未去填充的数据。
func sm4PKCS7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%sm4BlockSize != 0 {
		return nil, fmt.Errorf("invalid data: length %d is not a positive multiple of %d", len(data), sm4BlockSize)
	}

	padLen := int(data[len(data)-1])
	inRange := padLen >= 1 && padLen <= sm4BlockSize
	// 越界时也走完整块比较，用块长兜底下标，避免额外分支泄漏信息
	if !inRange {
		padLen = sm4BlockSize
	}

	last := data[len(data)-sm4BlockSize:]
	mismatch := 0
	for i := 0; i < sm4BlockSize; i++ {
		if i >= sm4BlockSize-padLen {
			mismatch |= int(last[i]) ^ padLen
		}
	}
	if !inRange || mismatch != 0 {
		return nil, ErrSM4Padding
	}

	out := make([]byte, len(data)-padLen)
	copy(out, data[:len(data)-padLen])
	return out, nil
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
