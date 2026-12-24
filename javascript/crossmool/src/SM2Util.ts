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
import { sm2PrivateKeyToRawHex, sm2PublicKeyToRawHex, type KeyInput, encodePublicKeyToDer, encodePrivateKeyToDer } from './utils/sm2KeyFormats';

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

const DECRYPT_INTEGRITY_ERROR = 'SM2 解密失败：完整性校验未通过';
const DECRYPT_FORMAT_ERROR = 'SM2 解密失败：密文格式无效或 C1 不在 SM2 曲线上';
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

function decryptCipherHexToBytes(cipherHex: string, privHex: string): Uint8Array {
  const parsed = parseCiphertextHex(cipherHex);
  let plain: Uint8Array;
  try {
    plain = sm2.doDecrypt(
      parsed.c1Hex + parsed.c3Hex + parsed.c2Hex,
      privHex,
      CIPHER_MODE_C1C3C2,
      { output: 'array', asn1: false }
    );
  } catch {
    throw new Error(DECRYPT_INTEGRITY_ERROR);
  }
  // A successful decryption of a non-empty C2 is always non-empty; the library
  // only returns a zero-length buffer when C3 does not match (or C2 is empty).
  if (plain.length === 0) assertEmptyPlaintextIntegrity(parsed, privHex);
  return plain;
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
    return sm2.generateKeyPairHex();
  }

  /**
   * Generate SM2 key pair (Base64 format).
   * @returns KeyPair with publicKey and privateKey encoded as Base64.
   */
  static generateKeyPairBase64(): KeyPair {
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
  static encryptToBytes(content: Uint8Array, publicKey: KeyInput): Uint8Array {
    return hexToBytes(this.encryptToHex(content, publicKey));
  }

  static encryptToHex(content: string | Uint8Array, publicKey: KeyInput): string {
    assertEncryptPlaintextNotEmpty(content);
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    if (!isOnSm2Curve(pubHex)) throw new Error('SM2 加密失败：公钥不在 SM2 曲线上');
    const cipherHex = sm2.doEncrypt(typeof content === 'string' ? utf8ToBytes(content) : content, pubHex, CIPHER_MODE_C1C3C2);
    // sm-crypto-v2 produces C1 without the SEC1 tag (X||Y only).
    // The unified cross-language wire format requires C1 = 04 || X || Y.
    return SEC1_UNCOMPRESSED_TAG + cipherHex;
  }

  static encryptToBase64(content: string | Uint8Array, publicKey: KeyInput): string {
    const hex = this.encryptToHex(content, publicKey);
    return bytesToBase64(hexToBytes(hex));
  }

  static encrypt(content: string, publicKey: KeyInput, toBase64 = false): string {
    return toBase64 ? this.encryptToBase64(content, publicKey) : this.encryptToHex(content, publicKey);
  }

  static decryptToBytes(cipherBytes: Uint8Array, privateKey: KeyInput): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(bytesToHex(cipherBytes), privHex);
  }

  static decryptToUtf8(cipherHexOrBase64: string, privateKey: KeyInput): string {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return bytesToUtf8(decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex));
  }

  static decryptToBytesFromString(cipherHexOrBase64: string, privateKey: KeyInput): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex);
  }

  static decrypt(cipherHexOrBase64: string, privateKey: KeyInput): string {
    return this.decryptToUtf8(cipherHexOrBase64, privateKey);
  }

  static signToBytes(content: Uint8Array, privateKey: KeyInput): Uint8Array {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    const sigHex = sm2.doSignature(content, privHex, { der: true, hash: true, userId: USER_ID });
    return hexToBytes(sigHex);
  }

  static signToHex(content: string | Uint8Array, privateKey: KeyInput): string {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return sm2.doSignature(typeof content === 'string' ? utf8ToBytes(content) : content, privHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }

  static signToBase64(content: string | Uint8Array, privateKey: KeyInput): string {
    const sigHex = this.signToHex(content, privateKey);
    return bytesToBase64(hexToBytes(sigHex));
  }

  static sign(content: string, privateKey: KeyInput, toBase64 = false): string {
    return toBase64 ? this.signToBase64(content, privateKey) : this.signToHex(content, privateKey);
  }

  static verify(content: string | Uint8Array, publicKey: KeyInput, signatureHexOrBase64: string): boolean {
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    const sigHex = normalizeSignatureToHex(signatureHexOrBase64);
    return sm2.doVerifySignature(typeof content === 'string' ? utf8ToBytes(content) : content, sigHex, pubHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }

  static encryptSign(content: string, encPublicKey: KeyInput, signPrivateKey: KeyInput, toBase64 = false): CiphertextSignaturePair {
    assertEncryptPlaintextNotEmpty(content);
    const ciphertext = this.encrypt(content, encPublicKey, toBase64);
    // Java signs the ciphertext string bytes in UTF-8
    const signature = this.sign(ciphertext, signPrivateKey, toBase64);
    return { ciphertext, signature };
  }

  static encryptSignWithSameFormatKeys(content: string, encPublicKey: string, signPrivateKey: string): CiphertextSignaturePair {
    const enc = detectStringEncoding(encPublicKey);
    const sigEnc = detectStringEncoding(signPrivateKey);
    if (enc === 'hex' && sigEnc === 'hex') return this.encryptSign(content, encPublicKey, signPrivateKey, false);
    if (enc === 'base64' && sigEnc === 'base64') return this.encryptSign(content, encPublicKey, signPrivateKey, true);
    throw new Error('encPublicKey and signPrivateKey must be both hex or both base64');
  }

  static verifyDecrypt(ciphertext: string, signature: string, signPublicKey: KeyInput, decPrivateKey: KeyInput): string {
    const ok = this.verify(ciphertext, signPublicKey, signature);
    if (!ok) throw new Error(`SM2 verify failed: ${ciphertext}`);
    return this.decrypt(ciphertext, decPrivateKey);
  }

  static verifyDecryptPair(pair: CiphertextSignaturePair, signPublicKey: KeyInput, decPrivateKey: KeyInput): string {
    return this.verifyDecrypt(pair.ciphertext, pair.signature, signPublicKey, decPrivateKey);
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
