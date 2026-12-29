type KeyInput = string | Uint8Array;
declare function sm2PublicKeyToRawHex(publicKey: KeyInput): string;
/**
 * 私钥归一化为 32 字节裸标量 hex，并校验 1 <= d <= n-2。
 */
declare function sm2PrivateKeyToRawHex(privateKey: KeyInput): string;

interface CiphertextSignaturePair {
    ciphertext: string;
    signature: string;
}
interface KeyPair {
    publicKey: string;
    privateKey: string;
}
declare class SM2Util {
    /**
     * Generate SM2 key pair (hex format).
     * @returns KeyPair with publicKey (130 chars: 04+X+Y) and privateKey (64 chars).
     */
    static generateKeyPairHex(): KeyPair;
    /**
     * Generate SM2 key pair (Base64 format).
     * @returns KeyPair with publicKey and privateKey encoded as Base64.
     */
    static generateKeyPairBase64(): KeyPair;
    /**
     * Generate SM2 key pair as DER-encoded Hex.
     * Public key: Hex of X.509 SubjectPublicKeyInfo DER.
     * Private key: Hex of PKCS#8 PrivateKeyInfo DER.
     */
    static generateKeyPairRaw(): KeyPair;
    /**
     * Encrypt to raw bytes of the canonical wire format
     * 04 || C1(X||Y) || C3 || C2, i.e. the same bytes as `encryptToHex`.
     */
    static encryptToBytes(publicKey: KeyInput, content: Uint8Array): Uint8Array;
    static encryptToHex(publicKey: KeyInput, content: string | Uint8Array): string;
    static encryptToBase64(publicKey: KeyInput, content: string | Uint8Array): string;
    static encrypt(publicKey: KeyInput, content: string, toBase64?: boolean): string;
    static decryptToBytes(privateKey: KeyInput, cipherBytes: Uint8Array): Uint8Array;
    static decryptToUtf8(privateKey: KeyInput, cipherHexOrBase64: string): string;
    static decryptToBytesFromString(privateKey: KeyInput, cipherHexOrBase64: string): Uint8Array;
    static decrypt(privateKey: KeyInput, cipherHexOrBase64: string): string;
    static signToBytes(privateKey: KeyInput, content: Uint8Array): Uint8Array;
    static signToHex(privateKey: KeyInput, content: string | Uint8Array): string;
    static signToBase64(privateKey: KeyInput, content: string | Uint8Array): string;
    static sign(privateKey: KeyInput, content: string, toBase64?: boolean): string;
    static verify(publicKey: KeyInput, content: string | Uint8Array, signatureHexOrBase64: string): boolean;
    static encryptSign(encPublicKey: KeyInput, signPrivateKey: KeyInput, content: string, toBase64?: boolean): CiphertextSignaturePair;
    static encryptSignWithSameFormatKeys(encPublicKey: string, signPrivateKey: string, content: string): CiphertextSignaturePair;
    static verifyDecrypt(signPublicKey: KeyInput, decPrivateKey: KeyInput, ciphertext: string, signature: string): string;
    static verifyDecryptPair(signPublicKey: KeyInput, decPrivateKey: KeyInput, pair: CiphertextSignaturePair): string;
    /**
     * Encode DER public key bytes to PEM format.
     * @param pubDerHex hex string of X.509 SubjectPublicKeyInfo DER
     */
    static exportPublicKeyPEM(pubDerHex: string): string;
    /**
     * Encode DER private key bytes to PEM format.
     * @param privDerHex hex string of PKCS#8 PrivateKeyInfo DER
     */
    static exportPrivateKeyPEM(privDerHex: string): string;
    /**
     * Decode a PEM-encoded public key, returning the raw DER as hex.
     */
    static importPublicKeyPEM(pem: string): string;
    /**
     * Decode a PEM-encoded private key, returning the raw DER as hex.
     */
    static importPrivateKeyPEM(pem: string): string;
}

declare class SM3Util {
    static digestToBytes(input: Uint8Array): Uint8Array;
    static digestToHex(input: Uint8Array | string): string;
    static digestToBase64(input: Uint8Array | string): string;
    static digestFromBase64ToHex(base64: string): string;
    static digest(input: Uint8Array | string, toBase64?: boolean): string;
    static hmacBytes(key: Uint8Array, data: Uint8Array): Uint8Array;
    static hmacToHex(key: Uint8Array | string, data: Uint8Array | string): string;
    static hmacToBase64(key: Uint8Array | string, data: Uint8Array | string): string;
    static hmac(key: Uint8Array | string, data: Uint8Array | string, toBase64?: boolean): string;
    static generateHmacKeyBytes(keyLength?: number): Uint8Array;
    static generateHmacKeyHex(keyLength?: number): string;
    static generateHmacKeyBase64(keyLength?: number): string;
    static generateHmacKeyToStr(keyLength?: number | boolean, toBase64?: boolean): string;
    static hmacVerify(key: Uint8Array | string, data: Uint8Array | string, receivedHmac: string): boolean;
}

declare class SM4Util {
    static generateKeyBytes(): Uint8Array;
    static generateKeyHex(): string;
    static generateKeyBase64(): string;
    static parseHexKey(hexKey: string): Uint8Array;
    static generateGcmIV(): Uint8Array;
    /**
     * SM4 GCM encryption.
     *
     * Parameter order is `(key, plaintext, iv?, aad?, toBase64)` per the 1.9.0
     * canonical contract: keys first, then data, then iv, then aad, and the
     * output-encoding switch always last.
     *
     * Returns Hex(IV[12] + ciphertext + Tag[16]) by default, or Base64 if toBase64=true.
     * @param key 16-byte key, or its Hex/Base64 string form
     * @param plaintext plaintext bytes
     * @param iv optional 12-byte IV; omitting it, passing `undefined`, passing
     *           `null` and passing an empty `Uint8Array` are all equivalent and
     *           generate a random 12-byte IV. Any other non-12-byte length still
     *           throws.
     * @param aad optional additional authenticated data, authenticated but not encrypted.
     *            Omitting it, passing `undefined` and passing `null` are all the same
     *            "no AAD" call path: the shared GCM core receives an empty
     *            AAD (`new Uint8Array(0)`), so the output is byte-identical.
     * @param toBase64 return Base64 instead of Hex
     */
    static encryptGcm(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64?: boolean): string;
    /**
     * SM4 GCM encryption with an explicit IV.
     * Deterministic for a fixed (key, IV, plaintext) triple; useful for
     * cross-language test vectors. Never reuse an IV with the same key.
     *
     * Argument order follows the 1.9.0 canonical contract:
     * `(key, plaintext, iv?, aad?, toBase64)` — aad before the encoding switch.
     *
     * `iv` follows the same rule as {@link encryptGcm}: omitting it, passing
     * `undefined`, passing `null` and passing an empty `Uint8Array` all generate a
     * random 12-byte IV; an IV whose length is not 12 bytes throws.
     * @param iv 12-byte IV, or `null`/`undefined`/empty `Uint8Array` to generate a random one
     */
    static encryptGcmWithIv(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64?: boolean): string;
    /**
     * SM4 GCM encryption, always returns Hex.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string;
    /**
     * SM4 GCM encryption, always returns Base64.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string;
    /**
     * SM4 GCM decryption.
     * Input: Hex or Base64 encoded (IV[12] + ciphertext + Tag[16]), auto-detected.
     * Parameter order is (key, ciphertext) since 1.5.0.
     * @param key 16-byte key, or its Hex/Base64 string form
     * @param ciphertextHexOrBase64 IV||ciphertext||Tag as Hex or Base64
     * @param aad optional additional authenticated data; must match the value used for encryption.
     *            Omitting it / `undefined` / `null` all mean the canonical empty AAD.
     * @returns plaintext bytes
     */
    static decryptGcm(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): Uint8Array;
    /**
     * SM4 GCM decryption from Hex input only.
     */
    static decryptGcmFromHex(key: Uint8Array | string, ciphertextHex: string, aad?: Uint8Array | null): Uint8Array;
    /**
     * SM4 GCM decryption from Base64 input only.
     */
    static decryptGcmFromBase64(key: Uint8Array | string, ciphertextBase64: string, aad?: Uint8Array | null): Uint8Array;
    /**
     * SM4 GCM encrypt a UTF-8 string, returns Hex by default or Base64 if toBase64=true.
     * Canonical order `(key, plainText, iv?, aad?, toBase64)`: the encoding switch is last.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmString(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64?: boolean): string;
    /**
     * SM4 GCM decrypt to UTF-8 string
     * Input: Hex or Base64 encoded, auto-detected
     */
    static decryptGcmToString(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): string;
    /**
     * SM4 GCM encryption with AAD, canonical argument order `(key, plaintext, iv?, aad?)`.
     *
     * Returns Hex(IV[12] ‖ CT ‖ Tag[16]). Use {@link encryptGcmWithAadBase64} for Base64.
     *
     * Two call shapes share one implementation:
     *   - `(key, plaintext, iv)`          → the "no AAD" path
     *   - `(key, plaintext, iv, aad)`     → AAD is authenticated into the tag
     *
     * The no-AAD path is not a separate branch: it is this same function delegating
     * to the shared GCM core with the canonical empty AAD, so omitting `aad`,
     * passing `undefined` and passing `null` all yield byte-identical ciphertext
     * for a fixed IV.
     * @param key 16-byte key, or its Hex/Base64 string form
     * @param plaintext plaintext bytes
     * @param iv optional 12-byte IV; omitting it, passing `undefined`, passing
     *           `null` and passing an empty `Uint8Array` are all equivalent and
     *           generate a random 12-byte IV. Any other non-12-byte length still
     *           throws.
     * @param aad optional additional authenticated data (authenticated, not encrypted, not on the wire)
     */
    static encryptGcmWithAad(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string;
    static encryptGcmWithAad(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string;
    /**
     * SM4 GCM encryption with AAD, always returns Hex. Same shape as
     * {@link encryptGcmWithAad}; kept as an explicit encoding-named alias.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmWithAadHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string;
    static encryptGcmWithAadHex(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string;
    /**
     * SM4 GCM encryption with AAD, always returns Base64(IV[12] ‖ CT ‖ Tag[16]).
     * Covers the base64 + AAD combination, including a caller-supplied fixed IV.
     * Omitting `aad` is the "no AAD" path and equals passing the empty AAD.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmWithAadBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string;
    static encryptGcmWithAadBase64(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string;
    /**
     * SM4 GCM decryption with AAD, canonical order `(key, ciphertext, aad?)`.
     * Input is Hex or Base64 encoded (IV[12] ‖ CT ‖ Tag[16]), auto-detected.
     *
     * A different (or missing) AAD than the encrypting side throws; plaintext is
     * never returned on authentication failure. Two call shapes share one
     * implementation: `(key, ciphertext)` is the "no AAD" path and equals passing
     * the empty AAD / `undefined` / `null`.
     */
    static decryptGcmWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string): Uint8Array;
    static decryptGcmWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string, aad: Uint8Array | null | undefined): Uint8Array;
    /** SM4 GCM decryption with AAD, Hex input only. Omitted `aad` = empty AAD. */
    static decryptGcmWithAadFromHex(key: Uint8Array | string, ciphertextHex: string): Uint8Array;
    static decryptGcmWithAadFromHex(key: Uint8Array | string, ciphertextHex: string, aad: Uint8Array | null | undefined): Uint8Array;
    /** SM4 GCM decryption with AAD, Base64 input only. Omitted `aad` = empty AAD. */
    static decryptGcmWithAadFromBase64(key: Uint8Array | string, ciphertextBase64: string): Uint8Array;
    static decryptGcmWithAadFromBase64(key: Uint8Array | string, ciphertextBase64: string, aad: Uint8Array | null | undefined): Uint8Array;
    /**
     * SM4 GCM encrypt a UTF-8 string with AAD, `(key, text, iv?, aad?)`, returns Hex.
     * Use {@link encryptGcmStringWithAadBase64} for Base64.
     * Omitting `aad` is the "no AAD" path and equals passing the empty AAD.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmStringWithAad(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string;
    static encryptGcmStringWithAad(key: Uint8Array | string, plainText: string, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string;
    /**
     * SM4 GCM encrypt a UTF-8 string with AAD, returns Base64. Omitted `aad` = empty AAD.
     * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
     * any other length throws.
     */
    static encryptGcmStringWithAadBase64(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string;
    static encryptGcmStringWithAadBase64(key: Uint8Array | string, plainText: string, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string;
    /**
     * SM4 GCM decrypt to a UTF-8 string with AAD, `(key, ciphertext, aad?)`.
     * Input is Hex or Base64 (auto-detected via {@link decodeHexOrBase64ToBytes}),
     * so the Base64 string produced by {@link encryptGcmStringWithAadBase64} is
     * accepted directly. Omitted `aad` is the "no AAD" path = empty AAD.
     */
    static decryptGcmToStringWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string): string;
    static decryptGcmToStringWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string, aad: Uint8Array | null | undefined): string;
    /** 生成 16 字节随机 CBC IV。CBC 已废弃，新项目请用 SM4-GCM。 */
    static generateCbcIv(): Uint8Array;
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static encryptCbc(key: Uint8Array | string, plain: string | Uint8Array, iv?: Uint8Array | string): string;
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static encryptCbcHex(key: Uint8Array | string, plain: string | Uint8Array, iv: Uint8Array | string): string;
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static decryptCbc(key: Uint8Array | string, cipherHex: string): string;
    /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
    static decryptCbcToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array;
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static encryptEcb(key: Uint8Array | string, plain: string | Uint8Array): string;
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static encryptEcbHex(key: Uint8Array | string, plain: string | Uint8Array): string;
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static decryptEcb(key: Uint8Array | string, cipherHex: string): string;
    /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
    static decryptEcbToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array;
}
/**
 * 生成 16 字节（128 bit）随机 CBC IV。
 */
declare function generateCbcIv(): Uint8Array;
/**
 * SM4-CBC 加密（PKCS#7 填充），返回 Hex(IV[16] ‖ 密文)。
 * 省略 iv 时自动生成随机 IV；IV 已前置在输出中，解密无需再传。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 * @param key 16 字节密钥，或它的 Hex/Base64 字符串形式
 * @param plain 明文字节或 UTF-8 字符串
 * @param iv 可选 16 字节 IV，或它的 Hex/Base64 字符串形式；省略则随机生成
 */
declare function encryptCbc(key: Uint8Array | string, plain: string | Uint8Array, iv?: Uint8Array | string): string;
/**
 * SM4-CBC 加密（显式指定 IV），返回 Hex(IV[16] ‖ 密文)。
 * 固定 (key, iv, plain) 时输出确定，便于跨语言向量比对；同一 key 绝不可复用 IV。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function encryptCbcHex(key: Uint8Array | string, plain: string | Uint8Array, iv: Uint8Array | string): string;
/**
 * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，输出 UTF-8 字符串。
 * 填充非法、密文长度非法均抛错，不返回部分去填充的数据。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function decryptCbc(key: Uint8Array | string, cipherHex: string): string;
/**
 * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，输出去填充后的原始字节。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function decryptCbcToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array;
/**
 * SM4-ECB 加密（PKCS#7 填充），返回 Hex(密文)。
 * 无 IV，确定性输出（同一 key + 明文 → 同一密文），会暴露明文块结构。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 * @param key 16 字节密钥，或它的 Hex/Base64 字符串形式
 * @param plain 明文字节或 UTF-8 字符串
 */
declare function encryptEcb(key: Uint8Array | string, plain: string | Uint8Array): string;
/**
 * SM4-ECB 加密，始终返回 Hex(密文)。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function encryptEcbHex(key: Uint8Array | string, plain: string | Uint8Array): string;
/**
 * SM4-ECB 解密，输入 Hex(密文)，输出 UTF-8 字符串。
 * 填充非法、密文长度非法均抛错，不返回部分去填充的数据。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function decryptEcb(key: Uint8Array | string, cipherHex: string): string;
/**
 * SM4-ECB 解密，输入 Hex(密文)，输出去填充后的原始字节。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
declare function decryptEcbToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array;

type Bytes = Uint8Array;
declare function isHexString(input: string): boolean;
declare function isBase64String(input: string): boolean;
declare function hexToBytes(hex: string): Bytes;
declare function bytesToHex(bytes: Bytes): string;
declare function base64ToBytes(base64: string): Bytes;
declare function bytesToBase64(bytes: Bytes): string;
declare function utf8ToBytes(text: string): Bytes;
declare function bytesToUtf8(bytes: Bytes): string;
declare function decodeHexOrBase64ToBytes(input: string): Bytes;

export { type CiphertextSignaturePair, type KeyPair, SM2Util, SM3Util, SM4Util, base64ToBytes, bytesToBase64, bytesToHex, bytesToUtf8, decodeHexOrBase64ToBytes, decryptCbc, decryptCbcToBytes, decryptEcb, decryptEcbToBytes, encryptCbc, encryptCbcHex, encryptEcb, encryptEcbHex, generateCbcIv, hexToBytes, isBase64String, isHexString, sm2PrivateKeyToRawHex, sm2PublicKeyToRawHex, utf8ToBytes };
