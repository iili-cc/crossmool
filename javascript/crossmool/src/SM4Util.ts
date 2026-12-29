import { sm4 } from 'sm-crypto-v2';
import {
  bytesToBase64,
  bytesToHex,
  decodeHexOrBase64ToBytes,
  hexToBytes,
  utf8ToBytes,
  bytesToUtf8,
  base64ToBytes
} from './utils/encoding';

const KEY_SIZE_BYTES = 16;
const GCM_IV_SIZE = 12;   // 96 bits
const GCM_TAG_SIZE = 16;  // 128 bits
const BLOCK_SIZE = 16;

// "No AAD" is a fresh zero-length view per call, never a module-level shared
// buffer. A shared `Uint8Array` cannot be made reliably immutable (its indexed
// elements stay writable, and `Object.freeze` on a typed array with elements
// throws), so any accidental write would silently poison every later call.
// This module therefore keeps no mutable AAD state at all: the empty AAD is
// created on demand and is not exported, so no caller can ever hold — let
// alone modify — the buffer another call used.
function emptyAad(): Uint8Array {
  return new Uint8Array(0);
}

function normalizeKeyBytes(key: Uint8Array | string): Uint8Array {
  const keyBytes = typeof key === 'string' ? decodeHexOrBase64ToBytes(key) : key;
  if (keyBytes.length !== KEY_SIZE_BYTES) throw new Error('SM4 key must be 16 bytes (128 bits)');
  return keyBytes;
}

// AAD normalisation shared by every GCM entry point.
//
// - `undefined` / `null` mean "no AAD" and become a freshly created empty AAD
//   (see `emptyAad`): equal bytes every time, but never a shared instance.
// - Any byte buffer is used verbatim: no trim, no truthiness check, so
//   `new Uint8Array([0])` (one 0x00 byte) stays a 1-byte AAD and is never
//   silently downgraded to "no AAD".
// - Everything else is rejected loudly instead of being coerced.
function normalizeAad(aad?: Uint8Array | null): Uint8Array {
  if (aad === undefined || aad === null) return emptyAad();
  // Reject non-byte inputs loudly. Passing `true`/a string here used to reach
  // GHASH and fail with a NaN/BigInt error that named nothing useful.
  if (!(aad instanceof Uint8Array)) {
    throw new TypeError('GCM AAD must be a Uint8Array');
  }
  return aad;
}

// ========================
// GCM primitives
// ========================

function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const len = Math.min(a.length, b.length);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

function inc32(counter: Uint8Array): Uint8Array {
  const c = new Uint8Array(counter);
  // Increment the rightmost 32 bits (bytes 12-15)
  for (let i = 15; i >= 12; i--) {
    c[i] = (c[i]! + 1) & 0xff;
    if (c[i] !== 0) break;
  }
  return c;
}

// GF(2^128) multiplication with reduction polynomial x^128+x^7+x^2+x+1
function gf128Mul(x: bigint, y: bigint): bigint {
  const R = 0xE1000000000000000000000000000000n;
  const MASK = (1n << 128n) - 1n;
  let z = 0n;
  let v = y;
  for (let i = 0; i < 128; i++) {
    if (x & (1n << BigInt(127 - i))) {
      z ^= v;
    }
    if (v & 1n) {
      v = (v >> 1n) ^ R;
    } else {
      v >>= 1n;
    }
  }
  return z & MASK;
}

function bytesToBigint(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < b.length; i++) n = (n << 8n) | BigInt(b[i]!);
  return n;
}

function bigintToBytes(n: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function ghash(h: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const hInt = bytesToBigint(h);

  // Pad AAD to 16-byte boundary
  const aadPadLen = (16 - (aad.length % 16)) % 16;
  const aadPadded = new Uint8Array(aad.length + aadPadLen);
  aadPadded.set(aad);

  // Pad ciphertext to 16-byte boundary
  const ctPadLen = (16 - (ciphertext.length % 16)) % 16;
  const ctPadded = new Uint8Array(ciphertext.length + ctPadLen);
  ctPadded.set(ciphertext);

  // Length block: len(AAD)*8 || len(CT)*8 (each 64 bits big-endian)
  const lenBlock = new Uint8Array(16);
  const aadBitLen = BigInt(aad.length * 8);
  const ctBitLen = BigInt(ciphertext.length * 8);
  for (let i = 7; i >= 0; i--) {
    lenBlock[i] = Number(aadBitLen >> BigInt(7 - i) * 8n & 0xffn);
    lenBlock[8 + i] = Number(ctBitLen >> BigInt(7 - i) * 8n & 0xffn);
  }

  let y = 0n;
  for (let i = 0; i < aadPadded.length; i += 16) {
    y ^= bytesToBigint(aadPadded.subarray(i, i + 16));
    y = gf128Mul(y, hInt);
  }
  for (let i = 0; i < ctPadded.length; i += 16) {
    y ^= bytesToBigint(ctPadded.subarray(i, i + 16));
    y = gf128Mul(y, hInt);
  }
  y ^= bytesToBigint(lenBlock);
  y = gf128Mul(y, hInt);

  return bigintToBytes(y, 16);
}

// Encrypt a single 16-byte block using SM4 ECB (no padding)
// Internal helper for GCM - NOT a user-facing ECB mode
function sm4EcbEncryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  // padding: 'none' keeps the output at exactly one block; the result is copied
  // into a fresh Uint8Array so callers never alias a library-owned buffer.
  const encrypted = sm4.encrypt(block, key, { mode: 'ecb', padding: 'none', output: 'array' });
  const out = new Uint8Array(BLOCK_SIZE);
  out.set(encrypted.subarray(0, BLOCK_SIZE));
  return out;
}

function sm4CtrEncrypt(key: Uint8Array, counter: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const result = new Uint8Array(plaintext.length);
  let ctr = counter;
  for (let i = 0; i < plaintext.length; i += BLOCK_SIZE) {
    const keystream = sm4EcbEncryptBlock(key, ctr);
    const block = plaintext.subarray(i, Math.min(i + BLOCK_SIZE, plaintext.length));
    for (let j = 0; j < block.length; j++) {
      result[i + j] = block[j]! ^ keystream[j]!;
    }
    ctr = inc32(ctr);
  }
  return result;
}

function gcmEncryptCore(plaintext: Uint8Array, key: Uint8Array, iv: Uint8Array, aad: Uint8Array): { combined: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array } {
  // j0 = IV || 0x00000001
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;

  // H = SM4_ECB(key, 0^128)
  const h = sm4EcbEncryptBlock(key, new Uint8Array(16));

  // Ciphertext = SM4_CTR(key, inc32(j0), plaintext)
  const ciphertext = sm4CtrEncrypt(key, inc32(j0), plaintext);

  // Tag = GHASH(H, AAD, ciphertext) XOR SM4_ECB(key, j0)
  const ghashResult = ghash(h, aad, ciphertext);
  const j0Encrypted = sm4EcbEncryptBlock(key, j0);
  const tag = xorBytes(ghashResult, j0Encrypted);

  // Combine: IV + ciphertext + Tag
  const combined = new Uint8Array(iv.length + ciphertext.length + tag.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  combined.set(tag, iv.length + ciphertext.length);

  return { combined, ciphertext, tag };
}

function gcmDecryptCore(data: Uint8Array, key: Uint8Array, aad: Uint8Array): Uint8Array {
  if (data.length < GCM_IV_SIZE + GCM_TAG_SIZE) {
    throw new Error('Invalid GCM ciphertext: too short');
  }

  const iv = data.subarray(0, GCM_IV_SIZE);
  // Copy the tag out of the input buffer instead of keeping a view of it.
  const tag = new Uint8Array(GCM_TAG_SIZE);
  tag.set(data.subarray(data.length - GCM_TAG_SIZE));
  const ciphertext = data.subarray(GCM_IV_SIZE, data.length - GCM_TAG_SIZE);

  // j0 = IV || 0x00000001
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;

  // H = SM4_ECB(key, 0^128)
  const h = sm4EcbEncryptBlock(key, new Uint8Array(16));

  // Verify tag: GHASH(H, AAD, ciphertext) XOR SM4_ECB(key, j0)
  const ghashResult = ghash(h, aad, ciphertext);
  const j0Encrypted = sm4EcbEncryptBlock(key, j0);
  const computedTag = xorBytes(ghashResult, j0Encrypted);

  if (!tagEquals(computedTag, tag)) {
    throw new Error('SM4 GCM decryption failed (authentication failed)');
  }

  // Decrypt: SM4_CTR(key, inc32(j0), ciphertext)
  return sm4CtrEncrypt(key, inc32(j0), ciphertext);
}

export class SM4Util {
  static generateKeyBytes(): Uint8Array {
    const key = new Uint8Array(KEY_SIZE_BYTES);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(key);
      return key;
    }
    throw new Error('No secure RNG available: globalThis.crypto.getRandomValues is missing');
  }

  static generateKeyHex(): string {
    return bytesToHex(this.generateKeyBytes());
  }

  static generateKeyBase64(): string {
    return bytesToBase64(this.generateKeyBytes());
  }

  static parseHexKey(hexKey: string): Uint8Array {
    return hexToBytes(hexKey);
  }

  static generateGcmIV(): Uint8Array {
    const iv = new Uint8Array(GCM_IV_SIZE);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(iv);
      return iv;
    }
    throw new Error('No secure RNG available');
  }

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
  static encryptGcm(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64 = false): string {
    const k = normalizeKeyBytes(key);
    const actualIv = iv == null || iv.length === 0 ? SM4Util.generateGcmIV() : iv;
    if (actualIv.length !== GCM_IV_SIZE) {
      throw new Error(`GCM IV must be ${GCM_IV_SIZE} bytes`);
    }
    const { combined } = gcmEncryptCore(plaintext, k, actualIv, normalizeAad(aad));
    return toBase64 ? bytesToBase64(combined) : bytesToHex(combined);
  }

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
  static encryptGcmWithIv(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null,
    toBase64 = false
  ): string {
    return this.encryptGcm(key, plaintext, iv, aad, toBase64);
  }

  /**
   * SM4 GCM encryption, always returns Hex.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string {
    return this.encryptGcm(key, plaintext, iv, aad, false);
  }

  /**
   * SM4 GCM encryption, always returns Base64.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string {
    return this.encryptGcm(key, plaintext, iv, aad, true);
  }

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
  static decryptGcm(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): Uint8Array {
    const k = normalizeKeyBytes(key);
    const data = decodeHexOrBase64ToBytes(ciphertextHexOrBase64);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }

  /**
   * SM4 GCM decryption from Hex input only.
   */
  static decryptGcmFromHex(key: Uint8Array | string, ciphertextHex: string, aad?: Uint8Array | null): Uint8Array {
    const k = normalizeKeyBytes(key);
    const data = hexToBytes(ciphertextHex);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }

  /**
   * SM4 GCM decryption from Base64 input only.
   */
  static decryptGcmFromBase64(key: Uint8Array | string, ciphertextBase64: string, aad?: Uint8Array | null): Uint8Array {
    const k = normalizeKeyBytes(key);
    const data = base64ToBytes(ciphertextBase64);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }

  /**
   * SM4 GCM encrypt a UTF-8 string, returns Hex by default or Base64 if toBase64=true.
   * Canonical order `(key, plainText, iv?, aad?, toBase64)`: the encoding switch is last.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmString(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64 = false): string {
    return SM4Util.encryptGcm(key, utf8ToBytes(plainText), iv, aad, toBase64);
  }

  /**
   * SM4 GCM decrypt to UTF-8 string
   * Input: Hex or Base64 encoded, auto-detected
   */
  static decryptGcmToString(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): string {
    return bytesToUtf8(SM4Util.decryptGcm(key, ciphertextHexOrBase64, aad));
  }

  // ========================
  // Canonical AAD API (1.9.0)
  // ========================
  // Every language of crossmool exposes the same AAD shape:
  //   encrypt: (key, plaintext, iv?, aad?)   -> Hex, or the *Base64 variant
  //   decrypt: (key, ciphertext, aad?)       -> bytes
  // The wire format is unchanged: Hex|Base64(IV[12] ‖ CT ‖ Tag[16]). AAD is a
  // caller-side agreement, never encoded, and it feeds the tag computation.
  //
  // These are additive functions. The pre-AAD functions above keep their
  // names and semantics; the canonical tail order
  // `(key, data, iv?, aad?, toBase64)` — `aad` before the encoding switch — is
  // unchanged in 1.9.0, which only adds `iv: null` as an alias of the random-IV
  // path.
  // With an empty/omitted AAD the output is byte-identical to the legacy
  // functions.
  //
  // "No AAD" is always an available call path, never a duplicate implementation:
  // every *WithAad function is declared with two overloads — one without `aad`
  // and one with — pointing at the same single delegation to `encryptGcm` /
  // `decryptGcm`, which normalise `undefined` / `null` into a freshly created
  // empty AAD before the GCM core runs.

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
  static encryptGcmWithAad(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv: Uint8Array | null | undefined,
    aad: Uint8Array | null | undefined
  ): string;
  static encryptGcmWithAad(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null
  ): string {
    return SM4Util.encryptGcm(key, plaintext, iv, normalizeAad(aad), false);
  }

  /**
   * SM4 GCM encryption with AAD, always returns Hex. Same shape as
   * {@link encryptGcmWithAad}; kept as an explicit encoding-named alias.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmWithAadHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string;
  static encryptGcmWithAadHex(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv: Uint8Array | null | undefined,
    aad: Uint8Array | null | undefined
  ): string;
  static encryptGcmWithAadHex(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null
  ): string {
    return SM4Util.encryptGcmWithAad(key, plaintext, iv, aad);
  }

  /**
   * SM4 GCM encryption with AAD, always returns Base64(IV[12] ‖ CT ‖ Tag[16]).
   * Covers the base64 + AAD combination, including a caller-supplied fixed IV.
   * Omitting `aad` is the "no AAD" path and equals passing the empty AAD.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmWithAadBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string;
  static encryptGcmWithAadBase64(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv: Uint8Array | null | undefined,
    aad: Uint8Array | null | undefined
  ): string;
  static encryptGcmWithAadBase64(
    key: Uint8Array | string,
    plaintext: Uint8Array,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null
  ): string {
    return SM4Util.encryptGcm(key, plaintext, iv, normalizeAad(aad), true);
  }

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
  static decryptGcmWithAad(
    key: Uint8Array | string,
    ciphertextHexOrBase64: string,
    aad: Uint8Array | null | undefined
  ): Uint8Array;
  static decryptGcmWithAad(
    key: Uint8Array | string,
    ciphertextHexOrBase64: string,
    aad?: Uint8Array | null
  ): Uint8Array {
    return SM4Util.decryptGcm(key, ciphertextHexOrBase64, normalizeAad(aad));
  }

  /** SM4 GCM decryption with AAD, Hex input only. Omitted `aad` = empty AAD. */
  static decryptGcmWithAadFromHex(key: Uint8Array | string, ciphertextHex: string): Uint8Array;
  static decryptGcmWithAadFromHex(
    key: Uint8Array | string,
    ciphertextHex: string,
    aad: Uint8Array | null | undefined
  ): Uint8Array;
  static decryptGcmWithAadFromHex(
    key: Uint8Array | string,
    ciphertextHex: string,
    aad?: Uint8Array | null
  ): Uint8Array {
    return SM4Util.decryptGcmFromHex(key, ciphertextHex, normalizeAad(aad));
  }

  /** SM4 GCM decryption with AAD, Base64 input only. Omitted `aad` = empty AAD. */
  static decryptGcmWithAadFromBase64(key: Uint8Array | string, ciphertextBase64: string): Uint8Array;
  static decryptGcmWithAadFromBase64(
    key: Uint8Array | string,
    ciphertextBase64: string,
    aad: Uint8Array | null | undefined
  ): Uint8Array;
  static decryptGcmWithAadFromBase64(
    key: Uint8Array | string,
    ciphertextBase64: string,
    aad?: Uint8Array | null
  ): Uint8Array {
    return SM4Util.decryptGcmFromBase64(key, ciphertextBase64, normalizeAad(aad));
  }

  /**
   * SM4 GCM encrypt a UTF-8 string with AAD, `(key, text, iv?, aad?)`, returns Hex.
   * Use {@link encryptGcmStringWithAadBase64} for Base64.
   * Omitting `aad` is the "no AAD" path and equals passing the empty AAD.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmStringWithAad(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string;
  static encryptGcmStringWithAad(
    key: Uint8Array | string,
    plainText: string,
    iv: Uint8Array | null | undefined,
    aad: Uint8Array | null | undefined
  ): string;
  static encryptGcmStringWithAad(
    key: Uint8Array | string,
    plainText: string,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null
  ): string {
    return SM4Util.encryptGcm(key, utf8ToBytes(plainText), iv, normalizeAad(aad), false);
  }

  /**
   * SM4 GCM encrypt a UTF-8 string with AAD, returns Base64. Omitted `aad` = empty AAD.
   * `iv`: omitted / `undefined` / `null` / empty `Uint8Array` → random 12-byte IV;
   * any other length throws.
   */
  static encryptGcmStringWithAadBase64(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string;
  static encryptGcmStringWithAadBase64(
    key: Uint8Array | string,
    plainText: string,
    iv: Uint8Array | null | undefined,
    aad: Uint8Array | null | undefined
  ): string;
  static encryptGcmStringWithAadBase64(
    key: Uint8Array | string,
    plainText: string,
    iv?: Uint8Array | null,
    aad?: Uint8Array | null
  ): string {
    return SM4Util.encryptGcm(key, utf8ToBytes(plainText), iv, normalizeAad(aad), true);
  }

  /**
   * SM4 GCM decrypt to a UTF-8 string with AAD, `(key, ciphertext, aad?)`.
   * Input is Hex or Base64 (auto-detected via {@link decodeHexOrBase64ToBytes}),
   * so the Base64 string produced by {@link encryptGcmStringWithAadBase64} is
   * accepted directly. Omitted `aad` is the "no AAD" path = empty AAD.
   */
  static decryptGcmToStringWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string): string;
  static decryptGcmToStringWithAad(
    key: Uint8Array | string,
    ciphertextHexOrBase64: string,
    aad: Uint8Array | null | undefined
  ): string;
  static decryptGcmToStringWithAad(
    key: Uint8Array | string,
    ciphertextHexOrBase64: string,
    aad?: Uint8Array | null
  ): string {
    return bytesToUtf8(SM4Util.decryptGcmWithAad(key, ciphertextHexOrBase64, aad));
  }
// ---- CBC / ECB 兼容模式（DEPRECATED）----
  // 类上的静态方法与模块级函数是同一套实现的两张脸：老代码习惯
  // SM4Util.xxx(...)，新代码可以直接 import 具名函数。行为完全一致。

  /** 生成 16 字节随机 CBC IV。CBC 已废弃，新项目请用 SM4-GCM。 */
  static generateCbcIv(): Uint8Array {
    return generateCbcIv();
  }

  /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
  static encryptCbc(key: Uint8Array | string, plain: string | Uint8Array, iv?: Uint8Array | string): string {
    return encryptCbc(key, plain, iv);
  }

  /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
  static encryptCbcHex(key: Uint8Array | string, plain: string | Uint8Array, iv: Uint8Array | string): string {
    return encryptCbcHex(key, plain, iv);
  }

  /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
  static decryptCbc(key: Uint8Array | string, cipherHex: string): string {
    return decryptCbc(key, cipherHex);
  }

  /** @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。 */
  static decryptCbcToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array {
    return decryptCbcToBytes(key, cipherHex);
  }

  /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
  static encryptEcb(key: Uint8Array | string, plain: string | Uint8Array): string {
    return encryptEcb(key, plain);
  }

  /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
  static encryptEcbHex(key: Uint8Array | string, plain: string | Uint8Array): string {
    return encryptEcbHex(key, plain);
  }

  /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
  static decryptEcb(key: Uint8Array | string, cipherHex: string): string {
    return decryptEcb(key, cipherHex);
  }

  /** @deprecated 无完整性保护，明文结构在密文中暴露；新项目必须使用 SM4-GCM。 */
  static decryptEcbToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array {
    return decryptEcbToBytes(key, cipherHex);
  }
}
// ========================
// CBC / ECB（DEPRECATED：仅兼容老系统，新项目一律用 GCM）
// ========================
// 线格式与填充规则见 userdoc/sm4-cbc-ecb-spec.md：
//   CBC 输出 Hex(IV[16] ‖ 密文)，ECB 输出 Hex(密文)。
//   填充固定 PKCS#7，块长 16；空明文也产生恰好一个填充块。
// 说明：填充与去填充在这里自己做，不用底层的 pkcs#7，原因是底层在
// padding: 'none' 时对非整块输入会静默返回垃圾数据，长度校验必须由本库负责。

function normalizePlainBytes(plain: string | Uint8Array): Uint8Array {
  return typeof plain === 'string' ? utf8ToBytes(plain) : plain;
}

function normalizeIvBytes(iv: Uint8Array | string): Uint8Array {
  const ivBytes = typeof iv === 'string' ? decodeHexOrBase64ToBytes(iv) : iv;
  if (ivBytes.length !== BLOCK_SIZE) throw new Error(`SM4 CBC IV must be ${BLOCK_SIZE} bytes`);
  return ivBytes;
}

// PKCS#7 填充：L % 16 == 0 时追加整块 0x10；空明文产生一个填充块
function pkcs7Pad(data: Uint8Array): Uint8Array {
  const pad = BLOCK_SIZE - (data.length % BLOCK_SIZE);
  const out = new Uint8Array(data.length + pad);
  out.set(data);
  out.fill(pad, data.length);
  return out;
}

// PKCS#7 去填充：末字节 p 必须 1 ≤ p ≤ 16 且末尾 p 字节全为 p。
// 逐字节全量比较、不提前返回，避免把填充校验变成可计时的预言。
function pkcs7Unpad(data: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % BLOCK_SIZE !== 0) {
    throw new Error('SM4 PKCS#7 padding is invalid');
  }
  const pad = data[data.length - 1]!;
  let bad = pad < 1 || pad > BLOCK_SIZE ? 1 : 0;
  for (let i = 0; i < BLOCK_SIZE; i++) {
    const inPad = i < pad ? 1 : 0;
    const actual = data[data.length - 1 - i]!;
    bad |= inPad & ((actual ^ pad) === 0 ? 0 : 1);
  }
  if (bad !== 0) throw new Error('SM4 PKCS#7 padding is invalid');
  return data.slice(0, data.length - pad);
}

function cbcEncryptCore(plain: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const ciphertext = sm4.encrypt(pkcs7Pad(plain), key, {
    mode: 'cbc',
    iv,
    padding: 'none',
    output: 'array'
  });
  const out = new Uint8Array(iv.length + ciphertext.length);
  out.set(iv, 0);
  out.set(ciphertext, iv.length);
  return out;
}

function cbcDecryptCore(data: Uint8Array, key: Uint8Array): Uint8Array {
  // 密文至少 1 个 IV + 1 个整块，且去掉 IV 后必须是整块
  if (data.length < BLOCK_SIZE * 2 || (data.length - BLOCK_SIZE) % BLOCK_SIZE !== 0) {
    throw new Error('Invalid SM4 CBC ciphertext: a 16-byte IV must be followed by whole 16-byte blocks');
  }
  const iv = data.slice(0, BLOCK_SIZE);
  const ciphertext = data.subarray(BLOCK_SIZE);
  const raw = sm4.decrypt(ciphertext, key, {
    mode: 'cbc',
    iv,
    padding: 'none',
    output: 'array'
  });
  return pkcs7Unpad(new Uint8Array(raw));
}

function ecbEncryptCore(plain: Uint8Array, key: Uint8Array): Uint8Array {
  const ciphertext = sm4.encrypt(pkcs7Pad(plain), key, {
    mode: 'ecb',
    padding: 'none',
    output: 'array'
  });
  return new Uint8Array(ciphertext);
}

function ecbDecryptCore(data: Uint8Array, key: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % BLOCK_SIZE !== 0) {
    throw new Error('Invalid SM4 ECB ciphertext: length must be a non-zero multiple of 16 bytes');
  }
  const raw = sm4.decrypt(data, key, {
    mode: 'ecb',
    padding: 'none',
    output: 'array'
  });
  return pkcs7Unpad(new Uint8Array(raw));
}

/**
 * 生成 16 字节（128 bit）随机 CBC IV。
 */
export function generateCbcIv(): Uint8Array {
  const iv = new Uint8Array(BLOCK_SIZE);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(iv);
    return iv;
  }
  throw new Error('No secure RNG available: globalThis.crypto.getRandomValues is missing');
}

/**
 * SM4-CBC 加密（PKCS#7 填充），返回 Hex(IV[16] ‖ 密文)。
 * 省略 iv 时自动生成随机 IV；IV 已前置在输出中，解密无需再传。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 * @param key 16 字节密钥，或它的 Hex/Base64 字符串形式
 * @param plain 明文字节或 UTF-8 字符串
 * @param iv 可选 16 字节 IV，或它的 Hex/Base64 字符串形式；省略则随机生成
 */
export function encryptCbc(key: Uint8Array | string, plain: string | Uint8Array, iv?: Uint8Array | string): string {
  const keyBytes = normalizeKeyBytes(key);
  const ivBytes = iv === undefined ? generateCbcIv() : normalizeIvBytes(iv);
  return bytesToHex(cbcEncryptCore(normalizePlainBytes(plain), keyBytes, ivBytes));
}

/**
 * SM4-CBC 加密（显式指定 IV），返回 Hex(IV[16] ‖ 密文)。
 * 固定 (key, iv, plain) 时输出确定，便于跨语言向量比对；同一 key 绝不可复用 IV。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function encryptCbcHex(key: Uint8Array | string, plain: string | Uint8Array, iv: Uint8Array | string): string {
  return encryptCbc(key, plain, iv);
}

/**
 * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，输出 UTF-8 字符串。
 * 填充非法、密文长度非法均抛错，不返回部分去填充的数据。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function decryptCbc(key: Uint8Array | string, cipherHex: string): string {
  return bytesToUtf8(decryptCbcToBytes(key, cipherHex));
}

/**
 * SM4-CBC 解密，输入 Hex(IV[16] ‖ 密文)，输出去填充后的原始字节。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function decryptCbcToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array {
  const keyBytes = normalizeKeyBytes(key);
  return cbcDecryptCore(hexToBytes(cipherHex), keyBytes);
}

/**
 * SM4-ECB 加密（PKCS#7 填充），返回 Hex(密文)。
 * 无 IV，确定性输出（同一 key + 明文 → 同一密文），会暴露明文块结构。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 * @param key 16 字节密钥，或它的 Hex/Base64 字符串形式
 * @param plain 明文字节或 UTF-8 字符串
 */
export function encryptEcb(key: Uint8Array | string, plain: string | Uint8Array): string {
  return bytesToHex(ecbEncryptCore(normalizePlainBytes(plain), normalizeKeyBytes(key)));
}

/**
 * SM4-ECB 加密，始终返回 Hex(密文)。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function encryptEcbHex(key: Uint8Array | string, plain: string | Uint8Array): string {
  return encryptEcb(key, plain);
}

/**
 * SM4-ECB 解密，输入 Hex(密文)，输出 UTF-8 字符串。
 * 填充非法、密文长度非法均抛错，不返回部分去填充的数据。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function decryptEcb(key: Uint8Array | string, cipherHex: string): string {
  return bytesToUtf8(decryptEcbToBytes(key, cipherHex));
}

/**
 * SM4-ECB 解密，输入 Hex(密文)，输出去填充后的原始字节。
 *
 * @deprecated 无完整性保护，仅用于与既有老系统互通；新项目必须使用 SM4-GCM。
 */
export function decryptEcbToBytes(key: Uint8Array | string, cipherHex: string): Uint8Array {
  const keyBytes = normalizeKeyBytes(key);
  return ecbDecryptCore(hexToBytes(cipherHex), keyBytes);
}

// Constant-time tag comparison to prevent timing attacks
function tagEquals(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
