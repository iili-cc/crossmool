import { sm2, sm3 } from 'sm-crypto-v2';
import {
  bytesToBase64,
  bytesToHex,
  decodeHexOrBase64ToBytes,
  detectStringEncoding,
  hexToBytes,
  isHexString,
  utf8ToBytes,
  bytesToUtf8
} from './utils/encoding';
import {
  sm2PrivateKeyToRawHex,
  sm2PublicKeyToRawHex,
  SM2_ORDER_N_HEX,
  type KeyInput,
  encodePublicKeyToDer,
  encodePrivateKeyToDer
} from './utils/sm2KeyFormats';
import { DerReader } from './utils/der';

export interface CiphertextSignaturePair {
  ciphertext: string;
  signature: string;
}

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

const USER_ID = '1234567812345678';
const CIPHER_MODE_C1C3C2 = 1;

// Canonical wire format (shared by all crossmool languages):
//   04 || X(32) || Y(32) || C3(32) || C2(n)
// sm-crypto-v2 works on the bare form without the SEC1 04 tag.
const SEC1_UNCOMPRESSED_TAG = '04';
const C1_COORDINATES_HEX_LEN = 128; // X || Y, 64 bytes, without the 04 tag
const C3_HEX_LEN = 64;              // SM3 digest, 32 bytes
const MIN_CIPHERTEXT_HEX_LEN = C1_COORDINATES_HEX_LEN + C3_HEX_LEN;

// 对外唯一的解密失败文案（与 Python 完全一致）：C1 不可用 / KDF 全零 / C3 不匹配
// 三者的区分等于把解密状态泄露给调用方（可用来做 oracle 式探测）。细节只保留在
// 抛出对象的 cause 里，供日志与调试使用，不进入 message。
const DECRYPT_FAILED_ERROR = 'SM2 decrypt failed: invalid ciphertext or wrong key';

// 以下两条只在内部流转，不会出现在 message 中。
const DECRYPT_INTEGRITY_ERROR = 'C3 integrity check failed';
const DECRYPT_FORMAT_ERROR = 'C1 is not a valid SM2 curve point or the ciphertext is malformed';
const EMPTY_PLAINTEXT_ERROR = 'SM2 plaintext must not be empty';

interface ParsedCiphertext {
  /** C1 as X||Y hex (128 chars, no 04 tag) — the form sm-crypto-v2 expects. */
  c1Hex: string;
  c3Hex: string;
  c2Hex: string;
}

function isOnSm2Curve(pointHexWithTag: string): boolean {
  try {
    return sm2.verifyPublicKey(pointHexWithTag) === true;
  } catch {
    return false;
  }
}

/**
 * Split a C1C3C2 hex string into its parts.
 *
 * Both wire forms are accepted:
 *   04 || X || Y || C3 || C2  (canonical; Bouncy Castle / Go / Java output)
 *        X || Y || C3 || C2    (legacy sm-crypto-v2 output, no SEC1 tag)
 *
 * The two forms are exactly one byte apart, so the length alone cannot tell
 * them apart, and a bare ciphertext whose X coordinate happens to start with
 * 0x04 must not be treated as 04-prefixed. Each candidate interpretation is
 * therefore validated by checking that its C1 lands on the SM2 curve.
 */
function parseCiphertextHex(hex: string): ParsedCiphertext {
  if (!isHexString(hex)) throw new Error(DECRYPT_FORMAT_ERROR);

  const candidates: string[] = [];
  if (hex.startsWith(SEC1_UNCOMPRESSED_TAG)) candidates.push(hex.slice(2));
  candidates.push(hex);

  for (const bare of candidates) {
    if (bare.length < MIN_CIPHERTEXT_HEX_LEN) continue;
    const c1Hex = bare.slice(0, C1_COORDINATES_HEX_LEN);
    if (!isOnSm2Curve(SEC1_UNCOMPRESSED_TAG + c1Hex)) continue;
    return {
      c1Hex,
      c3Hex: bare.slice(C1_COORDINATES_HEX_LEN, MIN_CIPHERTEXT_HEX_LEN),
      c2Hex: bare.slice(MIN_CIPHERTEXT_HEX_LEN)
    };
  }

  throw new Error(DECRYPT_FORMAT_ERROR);
}

function ciphertextToStringHex(ciphertext: string): string {
  const enc = detectStringEncoding(ciphertext);
  if (enc === 'hex') return ciphertext.trim().toLowerCase();
  if (enc === 'base64') return bytesToHex(decodeHexOrBase64ToBytes(ciphertext));
  throw new Error('Ciphertext must be hex or base64');
}

/**
 * Verify C3 for a ciphertext that carries no C2 payload.
 *
 * sm-crypto-v2 returns a zero-length buffer both when the C3 check fails and
 * when the plaintext is legitimately empty, so this ambiguous case is resolved
 * here: SM3(x2 || M || y2) with M empty equals SM3(x2 || y2).
 */
function assertEmptyPlaintextIntegrity(parsed: ParsedCiphertext, privHex: string): void {
  if (parsed.c2Hex.length !== 0) throw new Error(DECRYPT_INTEGRITY_ERROR);
  const shared = sm2.ecdh(privHex, SEC1_UNCOMPRESSED_TAG + parsed.c1Hex, false); // 04 || x2 || y2
  const expectedC3 = sm3(shared.subarray(1));
  if (expectedC3.toLowerCase() !== parsed.c3Hex.toLowerCase()) {
    throw new Error(DECRYPT_INTEGRITY_ERROR);
  }
}

/** Attach an internal cause to a public error (ErrorOptions is not in lib ES2020). */
function withCause(message: string, cause: unknown): Error {
  const err = new Error(message);
  (err as { cause?: unknown }).cause = cause instanceof Error ? cause : new Error(String(cause));
  return err;
}

function decryptCipherHexToBytesInternal(cipherHex: string, privHex: string): Uint8Array {
  const parsed = parseCiphertextHex(cipherHex);
  let plain: Uint8Array;
  try {
    plain = sm2.doDecrypt(
      parsed.c1Hex + parsed.c3Hex + parsed.c2Hex,
      privHex,
      CIPHER_MODE_C1C3C2,
      { output: 'array', asn1: false }
    );
  } catch (err) {
    throw withCause(DECRYPT_INTEGRITY_ERROR, err);
  }
  // A successful decryption of a non-empty C2 is always non-empty; the library
  // only returns a zero-length buffer when C3 does not match (or C2 is empty).
  if (plain.length === 0) assertEmptyPlaintextIntegrity(parsed, privHex);
  return plain;
}

/** Wrap an internal decryption failure into the single public failure message. */
function decryptionFailure(detail: unknown): Error {
  return withCause(DECRYPT_FAILED_ERROR, detail);
}

function decryptCipherHexToBytes(cipherHex: string, privHex: string): Uint8Array {
  try {
    return decryptCipherHexToBytesInternal(cipherHex, privHex);
  } catch (err) {
    throw decryptionFailure(err);
  }
}

// ────────────────── signature scalar range (§5-待核实①) ──────────────────

const SM2_ORDER_N = BigInt('0x' + SM2_ORDER_N_HEX);

function bytesToBigInt(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt('0x' + bytesToHex(bytes));
}

/**
 * Parse the two INTEGERs of a DER-encoded SM2 signature.
 * Returns null when the input is not a self-consistent SEQUENCE{r, s}.
 */
function readDerSignatureScalars(sigHex: string): { r: bigint; s: bigint } | null {
  try {
    const top = new DerReader(hexToBytes(sigHex));
    const seq = top.readSequence();
    if (!top.eof()) return null;
    const r = bytesToBigInt(seq.readIntegerBytes());
    const s = bytesToBigInt(seq.readIntegerBytes());
    if (!seq.eof()) return null;
    return { r, s };
  } catch {
    return null;
  }
}

function isSignatureScalarInRange(value: bigint): boolean {
  return value >= 1n && value < SM2_ORDER_N;
}

// ────────────────── CSPRNG readiness (§5-待核实④) ──────────────────

/**
 * Name of the cryptographically secure random source this runtime offers, or
 * null when there is none. sm-crypto-v2 needs one for keys and nonces; without
 * it the library fails with "random number pool is not ready", which looks like
 * a transient bug instead of a missing security primitive.
 */
function detectCsprng(): string | null {
  const g = globalThis as {
    crypto?: { getRandomValues?: unknown };
    wx?: { getRandomValues?: unknown };
    require?: (id: string) => { webcrypto?: { getRandomValues?: unknown } };
  };
  // A present but non-functional crypto object must not count as available.
  if (g.crypto && typeof g.crypto.getRandomValues === 'function') return 'globalThis.crypto';
  if (g.wx && typeof g.wx.getRandomValues === 'function') return 'wx.getRandomValues';
  // CJS bundle on a runtime that only exposes webcrypto through node:crypto
  // (Node 18 without --experimental-global-webcrypto). Guarded so bundlers do
  // not try to resolve node:crypto for the browser build.
  if (typeof g.require === 'function') {
    try {
      const nodeCrypto = g.require('node:crypto');
      if (nodeCrypto?.webcrypto && typeof nodeCrypto.webcrypto.getRandomValues === 'function') {
        return 'node:crypto.webcrypto';
      }
    } catch {
      /* keep looking */
    }
  }
  return null;
}

/**
 * Refuse to generate keys or nonces when no CSPRNG exists.
 *
 * Deferring to the underlying library is not enough: its error text is about an
 * exhausted pool, and a caller could easily retry instead of fixing the
 * environment. There is no fallback to Math.random on purpose — weak randomness
 * in SM2 key generation is a total loss of security.
 */
function assertCsprngAvailable(): void {
  if (detectCsprng() !== null) return;
  throw new Error(
    'SM2 requires a cryptographically secure RNG, but no CSPRNG is available: ' +
      'globalThis.crypto.getRandomValues is missing. Refusing to generate keys or nonces.'
  );
}

function normalizeSignatureToHex(signature: string): string {
  const enc = detectStringEncoding(signature);
  if (enc === 'hex') return signature.trim().toLowerCase();
  if (enc === 'base64') return bytesToHex(decodeHexOrBase64ToBytes(signature));
  throw new Error('Signature must be hex or base64');
}

/**
 * SM2 encryption rejects empty plaintext since 1.5.0, in line with the other
 * crossmool languages. Signing an empty message stays allowed: a signature
 * over a zero-length message is a legitimate use case and is not ambiguous.
 */
function assertEncryptPlaintextNotEmpty(content: string | Uint8Array): void {
  if (content.length === 0) throw new Error(EMPTY_PLAINTEXT_ERROR);
}

export class SM2Util {
  /**
   * Generate SM2 key pair (hex format).
   * @returns KeyPair with publicKey (130 chars: 04+X+Y) and privateKey (64 chars).
   */
  static generateKeyPairHex(): KeyPair {
    assertCsprngAvailable();
    return sm2.generateKeyPairHex();
  }

  /**
   * Generate SM2 key pair (Base64 format).
   * @returns KeyPair with publicKey and privateKey encoded as Base64.
   */
  static generateKeyPairBase64(): KeyPair {
    assertCsprngAvailable();
    const kp = sm2.generateKeyPairHex();
    return {
      publicKey: bytesToBase64(hexToBytes(kp.publicKey)),
      privateKey: bytesToBase64(hexToBytes(kp.privateKey))
    };
  }

  /**
   * Generate SM2 key pair as DER-encoded Hex.
   * Public key: Hex of X.509 SubjectPublicKeyInfo DER.
   * Private key: Hex of PKCS#8 PrivateKeyInfo DER.
   */
  static generateKeyPairRaw(): KeyPair {
    assertCsprngAvailable();
    const kp = sm2.generateKeyPairHex();
    return {
      publicKey: encodePublicKeyToDer(kp.publicKey),
      privateKey: encodePrivateKeyToDer(kp.privateKey, kp.publicKey)
    };
  }

  /**
   * Encrypt to raw bytes of the canonical wire format
   * 04 || C1(X||Y) || C3 || C2, i.e. the same bytes as `encryptToHex`.
   */
  static encryptToBytes(publicKey: KeyInput, content: Uint8Array): Uint8Array {
    return hexToBytes(this.encryptToHex(publicKey, content));
  }

  static encryptToHex(publicKey: KeyInput, content: string | Uint8Array): string {
    assertEncryptPlaintextNotEmpty(content);
    // Encryption needs a fresh CSPRNG nonce as well.
    assertCsprngAvailable();
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    if (!isOnSm2Curve(pubHex)) throw new Error('SM2 加密失败：公钥不在 SM2 曲线上');
    const cipherHex = sm2.doEncrypt(typeof content === 'string' ? utf8ToBytes(content) : content, pubHex, CIPHER_MODE_C1C3C2);
    // sm-crypto-v2 produces C1 without the SEC1 tag (X||Y only).
    // The unified cross-language wire format requires C1 = 04 || X || Y.
    return SEC1_UNCOMPRESSED_TAG + cipherHex;
  }

  static encryptToBase64(publicKey: KeyInput, content: string | Uint8Array): string {
    const hex = this.encryptToHex(publicKey, content);
    return bytesToBase64(hexToBytes(hex));
  }

  static encrypt(publicKey: KeyInput, content: string, toBase64 = false): string {
    return toBase64 ? this.encryptToBase64(publicKey, content) : this.encryptToHex(publicKey, content);
  }

  static decryptToBytes(privateKey: KeyInput, cipherBytes: Uint8Array): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(bytesToHex(cipherBytes), privHex);
  }

  static decryptToUtf8(privateKey: KeyInput, cipherHexOrBase64: string): string {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return bytesToUtf8(decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex));
  }

  static decryptToBytesFromString(privateKey: KeyInput, cipherHexOrBase64: string): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex);
  }

  static decrypt(privateKey: KeyInput, cipherHexOrBase64: string): string {
    return this.decryptToUtf8(privateKey, cipherHexOrBase64);
  }

  static signToBytes(privateKey: KeyInput, content: Uint8Array): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    assertCsprngAvailable();
    const sigHex = sm2.doSignature(content, privHex, { der: true, hash: true, userId: USER_ID });
    return hexToBytes(sigHex);
  }

  static signToHex(privateKey: KeyInput, content: string | Uint8Array): string {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    assertCsprngAvailable();
    return sm2.doSignature(typeof content === 'string' ? utf8ToBytes(content) : content, privHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }

  static signToBase64(privateKey: KeyInput, content: string | Uint8Array): string {
    const sigHex = this.signToHex(privateKey, content);
    return bytesToBase64(hexToBytes(sigHex));
  }

  static sign(privateKey: KeyInput, content: string, toBase64 = false): string {
    return toBase64 ? this.signToBase64(privateKey, content) : this.signToHex(privateKey, content);
  }

  static verify(publicKey: KeyInput, content: string | Uint8Array, signatureHexOrBase64: string): boolean {
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    const sigHex = normalizeSignatureToHex(signatureHexOrBase64);

    // §5-待核实①: sm-crypto-v2's doVerifySignature applies no 1 <= r,s < n check
    // of its own. Verified against sm-crypto-v2 1.15.1: (r, s+n) and (r, 0) throw
    // "invalid scalar: out of range" from @noble/curves, while (r+n, s) and
    // (0, s) merely happen to evaluate to false. A verification API must answer
    // false for every out-of-range signature, so the range is checked here first.
    const scalars = readDerSignatureScalars(sigHex);
    if (scalars && (!isSignatureScalarInRange(scalars.r) || !isSignatureScalarInRange(scalars.s))) {
      return false;
    }

    return sm2.doVerifySignature(typeof content === 'string' ? utf8ToBytes(content) : content, sigHex, pubHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }

  static encryptSign(encPublicKey: KeyInput, signPrivateKey: KeyInput, content: string, toBase64 = false): CiphertextSignaturePair {
    assertEncryptPlaintextNotEmpty(content);
    const ciphertext = this.encrypt(encPublicKey, content, toBase64);
    // Java signs the ciphertext string bytes in UTF-8
    const signature = this.sign(signPrivateKey, ciphertext, toBase64);
    return { ciphertext, signature };
  }

  static encryptSignWithSameFormatKeys(encPublicKey: string, signPrivateKey: string, content: string): CiphertextSignaturePair {
    const enc = detectStringEncoding(encPublicKey);
    const sigEnc = detectStringEncoding(signPrivateKey);
    if (enc === 'hex' && sigEnc === 'hex') return this.encryptSign(encPublicKey, signPrivateKey, content, false);
    if (enc === 'base64' && sigEnc === 'base64') return this.encryptSign(encPublicKey, signPrivateKey, content, true);
    throw new Error('encPublicKey and signPrivateKey must be both hex or both base64');
  }

  static verifyDecrypt(signPublicKey: KeyInput, decPrivateKey: KeyInput, ciphertext: string, signature: string): string {
    const ok = this.verify(signPublicKey, ciphertext, signature);
    if (!ok) throw new Error(`SM2 verify failed: ${ciphertext}`);
    return this.decrypt(decPrivateKey, ciphertext);
  }

  static verifyDecryptPair(signPublicKey: KeyInput, decPrivateKey: KeyInput, pair: CiphertextSignaturePair): string {
    return this.verifyDecrypt(signPublicKey, decPrivateKey, pair.ciphertext, pair.signature);
  }

  /**
   * Encode DER public key bytes to PEM format.
   * @param pubDerHex hex string of X.509 SubjectPublicKeyInfo DER
   */
  static exportPublicKeyPEM(pubDerHex: string): string {
    const der = hexToBytes(pubDerHex);
    return derToPEM('PUBLIC KEY', der);
  }

  /**
   * Encode DER private key bytes to PEM format.
   * @param privDerHex hex string of PKCS#8 PrivateKeyInfo DER
   */
  static exportPrivateKeyPEM(privDerHex: string): string {
    const der = hexToBytes(privDerHex);
    return derToPEM('PRIVATE KEY', der);
  }

  /**
   * Decode a PEM-encoded public key, returning the raw DER as hex.
   */
  static importPublicKeyPEM(pem: string): string {
    const der = pemToDER(pem, 'PUBLIC KEY');
    return bytesToHex(der);
  }

  /**
   * Decode a PEM-encoded private key, returning the raw DER as hex.
   */
  static importPrivateKeyPEM(pem: string): string {
    const der = pemToDER(pem, 'PRIVATE KEY');
    return bytesToHex(der);
  }
}

// ────────────────── PEM helpers ──────────────────

function derToPEM(type: string, der: Uint8Array): string {
  const b64 = bytesToBase64(der);
  const lines: string[] = [`-----BEGIN ${type}-----`];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push(`-----END ${type}-----`);
  return lines.join('\n');
}

function pemToDER(pem: string, type: string): Uint8Array {
  const begin = `-----BEGIN ${type}-----`;
  const end = `-----END ${type}-----`;
  const start = pem.indexOf(begin);
  const finish = pem.indexOf(end);
  if (start === -1 || finish === -1) {
    throw new Error(`Invalid PEM: missing ${type} boundaries`);
  }
  const b64 = pem.slice(start + begin.length, finish).replace(/\s/g, '');
  return decodeHexOrBase64ToBytes(b64);
}
