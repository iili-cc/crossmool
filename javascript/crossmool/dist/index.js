"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  SM2Util: () => SM2Util,
  SM3Util: () => SM3Util,
  SM4Util: () => SM4Util,
  base64ToBytes: () => base64ToBytes,
  bytesToBase64: () => bytesToBase64,
  bytesToHex: () => bytesToHex,
  bytesToUtf8: () => bytesToUtf8,
  decodeHexOrBase64ToBytes: () => decodeHexOrBase64ToBytes,
  hexToBytes: () => hexToBytes,
  isBase64String: () => isBase64String,
  isHexString: () => isHexString,
  sm2PrivateKeyToRawHex: () => sm2PrivateKeyToRawHex,
  sm2PublicKeyToRawHex: () => sm2PublicKeyToRawHex,
  utf8ToBytes: () => utf8ToBytes
});
module.exports = __toCommonJS(index_exports);

// src/SM2Util.ts
var import_sm_crypto_v2 = require("sm-crypto-v2");

// src/utils/encoding.ts
var HEX_RE = /^[0-9a-fA-F]+$/;
function isHexString(input) {
  const s = input.trim();
  return s.length > 0 && s.length % 2 === 0 && HEX_RE.test(s);
}
function isBase64String(input) {
  const s = input.trim();
  if (s.length === 0 || s.length % 4 !== 0) return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return false;
  try {
    base64ToBytes(s);
    return true;
  } catch {
    return false;
  }
}
function hexToBytes(hex) {
  const s = hex.trim();
  if (!isHexString(s)) throw new Error("Invalid hex string");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}
function hasBuffer() {
  return typeof globalThis.Buffer !== "undefined";
}
function base64ToBytes(base64) {
  const s = base64.trim();
  if (hasBuffer()) {
    const B = globalThis.Buffer;
    return new Uint8Array(B.from(s, "base64"));
  }
  if (typeof globalThis.atob !== "function") {
    throw new Error("No base64 decoder available (Buffer/atob missing)");
  }
  const bin = globalThis.atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToBase64(bytes) {
  if (hasBuffer()) {
    const B = globalThis.Buffer;
    return B.from(bytes).toString("base64");
  }
  if (typeof globalThis.btoa !== "function") {
    throw new Error("No base64 encoder available (Buffer/btoa missing)");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return globalThis.btoa(bin);
}
function utf8ToBytes(text) {
  if (typeof globalThis.TextEncoder !== "undefined") return new TextEncoder().encode(text);
  if (hasBuffer()) {
    const B = globalThis.Buffer;
    return new Uint8Array(B.from(text, "utf8"));
  }
  throw new Error("No UTF-8 encoder available");
}
function bytesToUtf8(bytes) {
  if (typeof globalThis.TextDecoder !== "undefined") return new TextDecoder().decode(bytes);
  if (hasBuffer()) {
    const B = globalThis.Buffer;
    return B.from(bytes).toString("utf8");
  }
  throw new Error("No UTF-8 decoder available");
}
function detectStringEncoding(input) {
  if (isHexString(input)) return "hex";
  if (isBase64String(input)) return "base64";
  return "unknown";
}
function decodeHexOrBase64ToBytes(input) {
  const enc = detectStringEncoding(input);
  if (enc === "hex") return hexToBytes(input);
  if (enc === "base64") return base64ToBytes(input);
  throw new Error("Input must be hex or base64 string");
}

// src/utils/der.ts
var DerReader = class _DerReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }
  eof() {
    return this.offset >= this.bytes.length;
  }
  readByte() {
    if (this.offset >= this.bytes.length) throw new Error("DER: out of range");
    return this.bytes[this.offset++];
  }
  readLength() {
    const first = this.readByte();
    if ((first & 128) === 0) return first;
    const numBytes = first & 127;
    if (numBytes === 0) throw new Error("DER: indefinite length not supported");
    let len = 0;
    for (let i = 0; i < numBytes; i++) len = len << 8 | this.readByte();
    return len;
  }
  readValue(tag) {
    const actual = this.readByte();
    if (actual !== tag) throw new Error(`DER: expected tag 0x${tag.toString(16)}, got 0x${actual.toString(16)}`);
    const len = this.readLength();
    const start = this.offset;
    const end = start + len;
    if (end > this.bytes.length) throw new Error("DER: length out of range");
    this.offset = end;
    return this.bytes.slice(start, end);
  }
  readSequence() {
    const content = this.readValue(48);
    return new _DerReader(content);
  }
  readIntegerBytes() {
    return this.readValue(2);
  }
  readOctetString() {
    return this.readValue(4);
  }
  readBitString() {
    const content = this.readValue(3);
    if (content.length === 0) throw new Error("DER: invalid BIT STRING");
    const unusedBits = content[0];
    return { unusedBits, data: content.slice(1) };
  }
  readOID() {
    const content = this.readValue(6);
    if (content.length === 0) throw new Error("DER: empty OID");
    const first = content[0];
    const parts = [Math.floor(first / 40), first % 40];
    let value = 0;
    for (let i = 1; i < content.length; i++) {
      const b = content[i];
      value = value << 7 | b & 127;
      if ((b & 128) === 0) {
        parts.push(value);
        value = 0;
      }
    }
    return parts.join(".");
  }
  readContextSpecific(tagNumber) {
    const tag = 160 + tagNumber;
    const content = this.readValue(tag);
    return new _DerReader(content);
  }
  peekTag() {
    if (this.offset >= this.bytes.length) throw new Error("DER: out of range");
    return this.bytes[this.offset];
  }
  skipAny() {
    this.readByte();
    const len = this.readLength();
    this.offset += len;
    if (this.offset > this.bytes.length) throw new Error("DER: length out of range");
  }
};

// src/utils/sm2KeyFormats.ts
var OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
var OID_SM2_CURVE = "1.2.156.10197.1.301";
var OID_SM2_WITH_SM3 = "1.2.156.10197.1.501";
function concatArrays(...arrays) {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}
function encodeLength(len) {
  if (len < 128) return new Uint8Array([len]);
  const parts = [];
  let v = len;
  while (v > 0) {
    parts.unshift(v & 255);
    v >>>= 8;
  }
  return new Uint8Array([128 | parts.length, ...parts]);
}
function encodeTaggedValue(tag, content) {
  return concatArrays(new Uint8Array([tag]), encodeLength(content.length), content);
}
function encodeInteger(value) {
  let start = 0;
  while (start < value.length && value[start] === 0) start++;
  if (start === value.length) return encodeTaggedValue(2, new Uint8Array([0]));
  const trimmed = value.slice(start);
  if (trimmed[0] >= 128) {
    return encodeTaggedValue(2, concatArrays(new Uint8Array([0]), trimmed));
  }
  return encodeTaggedValue(2, trimmed);
}
function encodeOID(oid) {
  const parts = oid.split(".").map(Number);
  const result = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const stack = [v & 127];
    v >>>= 7;
    while (v > 0) {
      stack.unshift(v & 127 | 128);
      v >>>= 7;
    }
    result.push(...stack);
  }
  return encodeTaggedValue(6, new Uint8Array(result));
}
function encodeOctetString(data) {
  return encodeTaggedValue(4, data);
}
function encodeBitString(data, unusedBits = 0) {
  return encodeTaggedValue(3, concatArrays(new Uint8Array([unusedBits]), data));
}
function encodeSequence(content) {
  return encodeTaggedValue(48, content);
}
function encodeContextSpecific(tagNumber, content) {
  return encodeTaggedValue(160 | tagNumber, content);
}
function encodePublicKeyToDer(pubHex) {
  const raw = ensureUncompressedPublicKeyHex(pubHex);
  const pubPoint = hexToBytes(raw);
  const algSeq = encodeSequence(concatArrays(
    encodeOID(OID_EC_PUBLIC_KEY),
    encodeOID(OID_SM2_CURVE)
  ));
  const spki = encodeSequence(concatArrays(
    algSeq,
    encodeBitString(pubPoint, 0)
  ));
  return bytesToHex(spki);
}
function encodePrivateKeyToDer(privHex, pubHex) {
  const d = hexToBytes(ensureRawPrivateKeyHex(privHex));
  const pubPoint = hexToBytes(ensureUncompressedPublicKeyHex(pubHex));
  const ecPrivKey = encodeSequence(concatArrays(
    encodeInteger(new Uint8Array([1])),
    // version = 1
    encodeOctetString(d),
    // private key
    encodeContextSpecific(1, encodeBitString(pubPoint, 0))
    // [1] public key
  ));
  const algSeq = encodeSequence(concatArrays(
    encodeOID(OID_EC_PUBLIC_KEY),
    encodeOID(OID_SM2_CURVE)
  ));
  const pki = encodeSequence(concatArrays(
    encodeInteger(new Uint8Array([0])),
    // version
    algSeq,
    encodeOctetString(ecPrivKey)
  ));
  return bytesToHex(pki);
}
function ensureRawPrivateKeyHex(privHex) {
  const s = privHex.trim().toLowerCase();
  if (!isHexString(s)) throw new Error("Private key must be hex");
  if (s.length === 64) return s;
  throw new Error("Unsupported SM2 private key hex length");
}
function toBytes(input) {
  if (typeof input !== "string") return input;
  return decodeHexOrBase64ToBytes(input);
}
function looksLikeDer(bytes) {
  return bytes.length > 2 && bytes[0] === 48;
}
function ensureUncompressedPublicKeyHex(pubHex) {
  const s = pubHex.trim().toLowerCase();
  if (!isHexString(s)) throw new Error("Public key must be hex");
  if (s.length === 128) return `04${s}`;
  if (s.length === 130 && s.startsWith("04")) return s;
  throw new Error("Unsupported SM2 public key hex length");
}
function leftPadHexToBytes(hex, lengthBytes) {
  const s = hex.trim().toLowerCase();
  if (!isHexString(s)) throw new Error("Invalid hex");
  const bytes = hexToBytes(s);
  if (bytes.length > lengthBytes) {
    const isPositivePad = bytes.length === lengthBytes + 1 && bytes[0] === 0;
    if (!isPositivePad) {
      throw new Error(`Integer value is ${bytes.length} bytes, expected at most ${lengthBytes} bytes`);
    }
    return bytes.slice(1);
  }
  if (bytes.length === lengthBytes) return bytes;
  const out = new Uint8Array(lengthBytes);
  out.set(bytes, lengthBytes - bytes.length);
  return out;
}
function readSpkiCurveOid(alg) {
  const algOid = alg.readOID();
  if (algOid === OID_SM2_CURVE) return algOid;
  if (algOid !== OID_EC_PUBLIC_KEY) {
    throw new Error(`Unsupported public key algorithm OID: ${algOid}`);
  }
  if (alg.eof()) {
    throw new Error("Missing SM2 curve parameters in public key AlgorithmIdentifier");
  }
  const curveOid = alg.readOID();
  if (curveOid !== OID_SM2_CURVE) {
    throw new Error(`Unsupported EC curve OID: ${curveOid} (expected SM2 ${OID_SM2_CURVE})`);
  }
  return curveOid;
}
function readPkcs8CurveOid(alg) {
  const algOid = alg.readOID();
  if (algOid === OID_SM2_WITH_SM3) return;
  if (algOid === OID_SM2_CURVE) return;
  if (algOid !== OID_EC_PUBLIC_KEY) {
    throw new Error(`Unsupported private key algorithm OID: ${algOid}`);
  }
  if (alg.eof()) {
    throw new Error("Missing SM2 curve parameters in private key AlgorithmIdentifier");
  }
  const curveOid = alg.readOID();
  if (curveOid !== OID_SM2_CURVE) {
    throw new Error(`Unsupported EC curve OID: ${curveOid} (expected SM2 ${OID_SM2_CURVE})`);
  }
}
function sm2PublicKeyToRawHex(publicKey) {
  const bytes = toBytes(publicKey);
  if (!looksLikeDer(bytes)) {
    return ensureUncompressedPublicKeyHex(typeof publicKey === "string" ? publicKey : bytesToHex(bytes));
  }
  const spki = new DerReader(bytes).readSequence();
  const alg = spki.readSequence();
  readSpkiCurveOid(alg);
  const { unusedBits, data } = spki.readBitString();
  if (unusedBits !== 0) throw new Error("Unsupported BIT STRING with unused bits");
  const raw = bytesToHex(data);
  return ensureUncompressedPublicKeyHex(raw);
}
function sm2PrivateKeyToRawHex(privateKey) {
  const bytes = toBytes(privateKey);
  if (!looksLikeDer(bytes)) {
    const hex = typeof privateKey === "string" ? privateKey.trim().toLowerCase() : bytesToHex(bytes);
    if (isHexString(hex)) {
      if (hex.length === 64) return hex;
      if (hex.length < 64) return bytesToHex(leftPadHexToBytes(hex, 32));
      if (hex.startsWith("30")) return sm2PrivateKeyToRawHex(hexToBytes(hex));
    }
    throw new Error("Unsupported SM2 private key format");
  }
  const pki = new DerReader(bytes).readSequence();
  pki.readIntegerBytes();
  const alg = pki.readSequence();
  readPkcs8CurveOid(alg);
  const privateKeyOctets = pki.readOctetString();
  const ec = new DerReader(privateKeyOctets).readSequence();
  ec.readIntegerBytes();
  const dOctets = ec.readOctetString();
  const dHex = bytesToHex(dOctets);
  return bytesToHex(leftPadHexToBytes(dHex, 32));
}

// src/SM2Util.ts
var USER_ID = "1234567812345678";
var CIPHER_MODE_C1C3C2 = 1;
var SEC1_UNCOMPRESSED_TAG = "04";
var C1_COORDINATES_HEX_LEN = 128;
var C3_HEX_LEN = 64;
var MIN_CIPHERTEXT_HEX_LEN = C1_COORDINATES_HEX_LEN + C3_HEX_LEN;
var DECRYPT_INTEGRITY_ERROR = "SM2 \u89E3\u5BC6\u5931\u8D25\uFF1A\u5B8C\u6574\u6027\u6821\u9A8C\u672A\u901A\u8FC7";
var DECRYPT_FORMAT_ERROR = "SM2 \u89E3\u5BC6\u5931\u8D25\uFF1A\u5BC6\u6587\u683C\u5F0F\u65E0\u6548\u6216 C1 \u4E0D\u5728 SM2 \u66F2\u7EBF\u4E0A";
var EMPTY_PLAINTEXT_ERROR = "SM2 plaintext must not be empty";
function isOnSm2Curve(pointHexWithTag) {
  try {
    return import_sm_crypto_v2.sm2.verifyPublicKey(pointHexWithTag) === true;
  } catch {
    return false;
  }
}
function parseCiphertextHex(hex) {
  if (!isHexString(hex)) throw new Error(DECRYPT_FORMAT_ERROR);
  const candidates = [];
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
function ciphertextToStringHex(ciphertext) {
  const enc = detectStringEncoding(ciphertext);
  if (enc === "hex") return ciphertext.trim().toLowerCase();
  if (enc === "base64") return bytesToHex(decodeHexOrBase64ToBytes(ciphertext));
  throw new Error("Ciphertext must be hex or base64");
}
function assertEmptyPlaintextIntegrity(parsed, privHex) {
  if (parsed.c2Hex.length !== 0) throw new Error(DECRYPT_INTEGRITY_ERROR);
  const shared = import_sm_crypto_v2.sm2.ecdh(privHex, SEC1_UNCOMPRESSED_TAG + parsed.c1Hex, false);
  const expectedC3 = (0, import_sm_crypto_v2.sm3)(shared.subarray(1));
  if (expectedC3.toLowerCase() !== parsed.c3Hex.toLowerCase()) {
    throw new Error(DECRYPT_INTEGRITY_ERROR);
  }
}
function decryptCipherHexToBytes(cipherHex, privHex) {
  const parsed = parseCiphertextHex(cipherHex);
  let plain;
  try {
    plain = import_sm_crypto_v2.sm2.doDecrypt(
      parsed.c1Hex + parsed.c3Hex + parsed.c2Hex,
      privHex,
      CIPHER_MODE_C1C3C2,
      { output: "array", asn1: false }
    );
  } catch {
    throw new Error(DECRYPT_INTEGRITY_ERROR);
  }
  if (plain.length === 0) assertEmptyPlaintextIntegrity(parsed, privHex);
  return plain;
}
function normalizeSignatureToHex(signature) {
  const enc = detectStringEncoding(signature);
  if (enc === "hex") return signature.trim().toLowerCase();
  if (enc === "base64") return bytesToHex(decodeHexOrBase64ToBytes(signature));
  throw new Error("Signature must be hex or base64");
}
function assertEncryptPlaintextNotEmpty(content) {
  if (content.length === 0) throw new Error(EMPTY_PLAINTEXT_ERROR);
}
var SM2Util = class {
  /**
   * Generate SM2 key pair (hex format).
   * @returns KeyPair with publicKey (130 chars: 04+X+Y) and privateKey (64 chars).
   */
  static generateKeyPairHex() {
    return import_sm_crypto_v2.sm2.generateKeyPairHex();
  }
  /**
   * Generate SM2 key pair (Base64 format).
   * @returns KeyPair with publicKey and privateKey encoded as Base64.
   */
  static generateKeyPairBase64() {
    const kp = import_sm_crypto_v2.sm2.generateKeyPairHex();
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
  static generateKeyPairRaw() {
    const kp = import_sm_crypto_v2.sm2.generateKeyPairHex();
    return {
      publicKey: encodePublicKeyToDer(kp.publicKey),
      privateKey: encodePrivateKeyToDer(kp.privateKey, kp.publicKey)
    };
  }
  /**
   * Encrypt to raw bytes of the canonical wire format
   * 04 || C1(X||Y) || C3 || C2, i.e. the same bytes as `encryptToHex`.
   */
  static encryptToBytes(content, publicKey) {
    return hexToBytes(this.encryptToHex(content, publicKey));
  }
  static encryptToHex(content, publicKey) {
    assertEncryptPlaintextNotEmpty(content);
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    if (!isOnSm2Curve(pubHex)) throw new Error("SM2 \u52A0\u5BC6\u5931\u8D25\uFF1A\u516C\u94A5\u4E0D\u5728 SM2 \u66F2\u7EBF\u4E0A");
    const cipherHex = import_sm_crypto_v2.sm2.doEncrypt(typeof content === "string" ? utf8ToBytes(content) : content, pubHex, CIPHER_MODE_C1C3C2);
    return SEC1_UNCOMPRESSED_TAG + cipherHex;
  }
  static encryptToBase64(content, publicKey) {
    const hex = this.encryptToHex(content, publicKey);
    return bytesToBase64(hexToBytes(hex));
  }
  static encrypt(content, publicKey, toBase64 = false) {
    return toBase64 ? this.encryptToBase64(content, publicKey) : this.encryptToHex(content, publicKey);
  }
  static decryptToBytes(cipherBytes, privateKey) {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(bytesToHex(cipherBytes), privHex);
  }
  static decryptToUtf8(cipherHexOrBase64, privateKey) {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return bytesToUtf8(decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex));
  }
  static decryptToBytesFromString(cipherHexOrBase64, privateKey) {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return decryptCipherHexToBytes(ciphertextToStringHex(cipherHexOrBase64), privHex);
  }
  static decrypt(cipherHexOrBase64, privateKey) {
    return this.decryptToUtf8(cipherHexOrBase64, privateKey);
  }
  static signToBytes(content, privateKey) {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    const sigHex = import_sm_crypto_v2.sm2.doSignature(content, privHex, { der: true, hash: true, userId: USER_ID });
    return hexToBytes(sigHex);
  }
  static signToHex(content, privateKey) {
    const privHex = sm2PrivateKeyToRawHex(privateKey);
    return import_sm_crypto_v2.sm2.doSignature(typeof content === "string" ? utf8ToBytes(content) : content, privHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }
  static signToBase64(content, privateKey) {
    const sigHex = this.signToHex(content, privateKey);
    return bytesToBase64(hexToBytes(sigHex));
  }
  static sign(content, privateKey, toBase64 = false) {
    return toBase64 ? this.signToBase64(content, privateKey) : this.signToHex(content, privateKey);
  }
  static verify(content, publicKey, signatureHexOrBase64) {
    const pubHex = sm2PublicKeyToRawHex(publicKey);
    const sigHex = normalizeSignatureToHex(signatureHexOrBase64);
    return import_sm_crypto_v2.sm2.doVerifySignature(typeof content === "string" ? utf8ToBytes(content) : content, sigHex, pubHex, {
      der: true,
      hash: true,
      userId: USER_ID
    });
  }
  static encryptSign(content, encPublicKey, signPrivateKey, toBase64 = false) {
    assertEncryptPlaintextNotEmpty(content);
    const ciphertext = this.encrypt(content, encPublicKey, toBase64);
    const signature = this.sign(ciphertext, signPrivateKey, toBase64);
    return { ciphertext, signature };
  }
  static encryptSignWithSameFormatKeys(content, encPublicKey, signPrivateKey) {
    const enc = detectStringEncoding(encPublicKey);
    const sigEnc = detectStringEncoding(signPrivateKey);
    if (enc === "hex" && sigEnc === "hex") return this.encryptSign(content, encPublicKey, signPrivateKey, false);
    if (enc === "base64" && sigEnc === "base64") return this.encryptSign(content, encPublicKey, signPrivateKey, true);
    throw new Error("encPublicKey and signPrivateKey must be both hex or both base64");
  }
  static verifyDecrypt(ciphertext, signature, signPublicKey, decPrivateKey) {
    const ok = this.verify(ciphertext, signPublicKey, signature);
    if (!ok) throw new Error(`SM2 verify failed: ${ciphertext}`);
    return this.decrypt(ciphertext, decPrivateKey);
  }
  static verifyDecryptPair(pair, signPublicKey, decPrivateKey) {
    return this.verifyDecrypt(pair.ciphertext, pair.signature, signPublicKey, decPrivateKey);
  }
  /**
   * Encode DER public key bytes to PEM format.
   * @param pubDerHex hex string of X.509 SubjectPublicKeyInfo DER
   */
  static exportPublicKeyPEM(pubDerHex) {
    const der = hexToBytes(pubDerHex);
    return derToPEM("PUBLIC KEY", der);
  }
  /**
   * Encode DER private key bytes to PEM format.
   * @param privDerHex hex string of PKCS#8 PrivateKeyInfo DER
   */
  static exportPrivateKeyPEM(privDerHex) {
    const der = hexToBytes(privDerHex);
    return derToPEM("PRIVATE KEY", der);
  }
  /**
   * Decode a PEM-encoded public key, returning the raw DER as hex.
   */
  static importPublicKeyPEM(pem) {
    const der = pemToDER(pem, "PUBLIC KEY");
    return bytesToHex(der);
  }
  /**
   * Decode a PEM-encoded private key, returning the raw DER as hex.
   */
  static importPrivateKeyPEM(pem) {
    const der = pemToDER(pem, "PRIVATE KEY");
    return bytesToHex(der);
  }
};
function derToPEM(type, der) {
  const b64 = bytesToBase64(der);
  const lines = [`-----BEGIN ${type}-----`];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push(`-----END ${type}-----`);
  return lines.join("\n");
}
function pemToDER(pem, type) {
  const begin = `-----BEGIN ${type}-----`;
  const end = `-----END ${type}-----`;
  const start = pem.indexOf(begin);
  const finish = pem.indexOf(end);
  if (start === -1 || finish === -1) {
    throw new Error(`Invalid PEM: missing ${type} boundaries`);
  }
  const b64 = pem.slice(start + begin.length, finish).replace(/\s/g, "");
  return decodeHexOrBase64ToBytes(b64);
}

// src/SM3Util.ts
var import_sm_crypto_v22 = require("sm-crypto-v2");
var HMAC_KEY_MIN_LENGTH = 32;
var SM3Util = class {
  static digestToBytes(input) {
    const hex = (0, import_sm_crypto_v22.sm3)(input);
    return hexToBytes(hex);
  }
  static digestToHex(input) {
    const bytes = typeof input === "string" ? utf8ToBytes(input) : input;
    return (0, import_sm_crypto_v22.sm3)(bytes);
  }
  static digestToBase64(input) {
    const hex = this.digestToHex(input);
    return bytesToBase64(hexToBytes(hex));
  }
  static digestFromBase64ToHex(base64) {
    return bytesToHex(this.digestToBytes(base64ToBytes(base64)));
  }
  static digest(input, toBase64 = false) {
    return toBase64 ? this.digestToBase64(input) : this.digestToHex(input);
  }
  static hmacBytes(data, key) {
    const blockSize = 64;
    let k = key;
    if (k.length > blockSize) {
      k = this.digestToBytes(k);
    }
    if (k.length < blockSize) {
      const padded = new Uint8Array(blockSize);
      padded.set(k);
      k = padded;
    }
    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i++) {
      ipad[i] = k[i] ^ 54;
      opad[i] = k[i] ^ 92;
    }
    const innerData = new Uint8Array(blockSize + data.length);
    innerData.set(ipad);
    innerData.set(data, blockSize);
    const innerHash = this.digestToBytes(innerData);
    const outerData = new Uint8Array(blockSize + innerHash.length);
    outerData.set(opad);
    outerData.set(innerHash, blockSize);
    return this.digestToBytes(outerData);
  }
  static hmacToHex(data, key) {
    const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
    const dataBytes = typeof data === "string" ? utf8ToBytes(data) : data;
    return bytesToHex(this.hmacBytes(dataBytes, keyBytes));
  }
  static hmacToBase64(data, key) {
    const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
    const dataBytes = typeof data === "string" ? utf8ToBytes(data) : data;
    return bytesToBase64(this.hmacBytes(dataBytes, keyBytes));
  }
  static hmac(data, key, toBase64 = false) {
    return toBase64 ? this.hmacToBase64(data, key) : this.hmacToHex(data, key);
  }
  static generateHmacKeyBytes(keyLength = HMAC_KEY_MIN_LENGTH) {
    if (keyLength < HMAC_KEY_MIN_LENGTH) {
      throw new Error(`HMAC key length must be at least ${HMAC_KEY_MIN_LENGTH} bytes`);
    }
    const key = new Uint8Array(keyLength);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(key);
      return key;
    }
    throw new Error("No secure RNG available: globalThis.crypto.getRandomValues is missing");
  }
  static generateHmacKeyHex(keyLength = HMAC_KEY_MIN_LENGTH) {
    return bytesToHex(this.generateHmacKeyBytes(keyLength));
  }
  static generateHmacKeyBase64(keyLength = HMAC_KEY_MIN_LENGTH) {
    return bytesToBase64(this.generateHmacKeyBytes(keyLength));
  }
  static generateHmacKeyToStr(keyLength = HMAC_KEY_MIN_LENGTH, toBase64 = false) {
    if (typeof keyLength === "boolean") {
      return this.generateHmacKeyToStr(HMAC_KEY_MIN_LENGTH, keyLength);
    }
    const keyBytes = this.generateHmacKeyBytes(keyLength);
    return toBase64 ? bytesToBase64(keyBytes) : bytesToHex(keyBytes);
  }
  static hmacVerify(data, key, receivedHmac) {
    const computed = this.hmacBytes(
      typeof data === "string" ? utf8ToBytes(data) : data,
      typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key
    );
    const enc = detectStringEncoding(receivedHmac);
    let receivedBytes;
    if (enc === "hex") {
      receivedBytes = hexToBytes(receivedHmac);
    } else if (enc === "base64") {
      receivedBytes = base64ToBytes(receivedHmac);
    } else {
      throw new Error("receivedHmac must be hex or base64 string");
    }
    if (computed.length !== receivedBytes.length) return false;
    let diff = 0;
    for (let i = 0; i < computed.length; i++) diff |= computed[i] ^ receivedBytes[i];
    return diff === 0;
  }
};

// src/SM4Util.ts
var import_sm_crypto_v23 = require("sm-crypto-v2");
var KEY_SIZE_BYTES = 16;
var GCM_IV_SIZE = 12;
var GCM_TAG_SIZE = 16;
var BLOCK_SIZE = 16;
var EMPTY_AAD = new Uint8Array(0);
function normalizeKeyBytes(key) {
  const keyBytes = typeof key === "string" ? decodeHexOrBase64ToBytes(key) : key;
  if (keyBytes.length !== KEY_SIZE_BYTES) throw new Error("SM4 key must be 16 bytes (128 bits)");
  return keyBytes;
}
function normalizeAad(aad) {
  return aad ?? EMPTY_AAD;
}
function xorBytes(a, b) {
  const len = Math.min(a.length, b.length);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = a[i] ^ b[i];
  return out;
}
function inc32(counter) {
  const c = new Uint8Array(counter);
  for (let i = 15; i >= 12; i--) {
    c[i] = c[i] + 1 & 255;
    if (c[i] !== 0) break;
  }
  return c;
}
function gf128Mul(x, y) {
  const R = 0xE1000000000000000000000000000000n;
  const MASK = (1n << 128n) - 1n;
  let z = 0n;
  let v = y;
  for (let i = 0; i < 128; i++) {
    if (x & 1n << BigInt(127 - i)) {
      z ^= v;
    }
    if (v & 1n) {
      v = v >> 1n ^ R;
    } else {
      v >>= 1n;
    }
  }
  return z & MASK;
}
function bytesToBigint(b) {
  let n = 0n;
  for (let i = 0; i < b.length; i++) n = n << 8n | BigInt(b[i]);
  return n;
}
function bigintToBytes(n, len) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}
function ghash(h, aad, ciphertext) {
  const hInt = bytesToBigint(h);
  const aadPadLen = (16 - aad.length % 16) % 16;
  const aadPadded = new Uint8Array(aad.length + aadPadLen);
  aadPadded.set(aad);
  const ctPadLen = (16 - ciphertext.length % 16) % 16;
  const ctPadded = new Uint8Array(ciphertext.length + ctPadLen);
  ctPadded.set(ciphertext);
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
function sm4EcbEncryptBlock(key, block) {
  const encrypted = import_sm_crypto_v23.sm4.encrypt(block, key, { mode: "ecb", padding: "none", output: "array" });
  const out = new Uint8Array(BLOCK_SIZE);
  out.set(encrypted.subarray(0, BLOCK_SIZE));
  return out;
}
function sm4CtrEncrypt(key, counter, plaintext) {
  const result = new Uint8Array(plaintext.length);
  let ctr = counter;
  for (let i = 0; i < plaintext.length; i += BLOCK_SIZE) {
    const keystream = sm4EcbEncryptBlock(key, ctr);
    const block = plaintext.subarray(i, Math.min(i + BLOCK_SIZE, plaintext.length));
    for (let j = 0; j < block.length; j++) {
      result[i + j] = block[j] ^ keystream[j];
    }
    ctr = inc32(ctr);
  }
  return result;
}
function gcmEncryptCore(plaintext, key, iv, aad) {
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;
  const h = sm4EcbEncryptBlock(key, new Uint8Array(16));
  const ciphertext = sm4CtrEncrypt(key, inc32(j0), plaintext);
  const ghashResult = ghash(h, aad, ciphertext);
  const j0Encrypted = sm4EcbEncryptBlock(key, j0);
  const tag = xorBytes(ghashResult, j0Encrypted);
  const combined = new Uint8Array(iv.length + ciphertext.length + tag.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  combined.set(tag, iv.length + ciphertext.length);
  return { combined, ciphertext, tag };
}
function gcmDecryptCore(data, key, aad) {
  if (data.length < GCM_IV_SIZE + GCM_TAG_SIZE) {
    throw new Error("Invalid GCM ciphertext: too short");
  }
  const iv = data.subarray(0, GCM_IV_SIZE);
  const tag = new Uint8Array(GCM_TAG_SIZE);
  tag.set(data.subarray(data.length - GCM_TAG_SIZE));
  const ciphertext = data.subarray(GCM_IV_SIZE, data.length - GCM_TAG_SIZE);
  const j0 = new Uint8Array(16);
  j0.set(iv, 0);
  j0[15] = 1;
  const h = sm4EcbEncryptBlock(key, new Uint8Array(16));
  const ghashResult = ghash(h, aad, ciphertext);
  const j0Encrypted = sm4EcbEncryptBlock(key, j0);
  const computedTag = xorBytes(ghashResult, j0Encrypted);
  if (!tagEquals(computedTag, tag)) {
    throw new Error("SM4 GCM decryption failed (authentication failed)");
  }
  return sm4CtrEncrypt(key, inc32(j0), ciphertext);
}
var SM4Util = class _SM4Util {
  static generateKeyBytes() {
    const key = new Uint8Array(KEY_SIZE_BYTES);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(key);
      return key;
    }
    throw new Error("No secure RNG available: globalThis.crypto.getRandomValues is missing");
  }
  static generateKeyHex() {
    return bytesToHex(this.generateKeyBytes());
  }
  static generateKeyBase64() {
    return bytesToBase64(this.generateKeyBytes());
  }
  static parseHexKey(hexKey) {
    return hexToBytes(hexKey);
  }
  static generateGcmIV() {
    const iv = new Uint8Array(GCM_IV_SIZE);
    if (globalThis.crypto?.getRandomValues) {
      globalThis.crypto.getRandomValues(iv);
      return iv;
    }
    throw new Error("No secure RNG available");
  }
  /**
   * SM4 GCM encryption.
   *
   * Parameter order is (key, plaintext) since 1.5.0, matching every other
   * crossmool language implementation.
   *
   * Returns Hex(IV[12] + ciphertext + Tag[16]) by default, or Base64 if toBase64=true.
   * @param key 16-byte key, or its Hex/Base64 string form
   * @param plaintext plaintext bytes
   * @param iv optional 12-byte IV; a random IV is generated when omitted
   * @param toBase64 return Base64 instead of Hex
   * @param aad optional additional authenticated data, authenticated but not encrypted
   */
  static encryptGcm(key, plaintext, iv, toBase64 = false, aad) {
    const k = normalizeKeyBytes(key);
    const actualIv = iv ?? _SM4Util.generateGcmIV();
    if (actualIv.length !== GCM_IV_SIZE) {
      throw new Error(`GCM IV must be ${GCM_IV_SIZE} bytes`);
    }
    const { combined } = gcmEncryptCore(plaintext, k, actualIv, normalizeAad(aad));
    return toBase64 ? bytesToBase64(combined) : bytesToHex(combined);
  }
  /**
   * SM4 GCM encryption with an explicit IV, always returns Hex.
   * Deterministic for a fixed (key, IV, plaintext) triple; useful for
   * cross-language test vectors. Never reuse an IV with the same key.
   */
  static encryptGcmWithIv(key, plaintext, iv, aad) {
    if (!iv || iv.length !== GCM_IV_SIZE) {
      throw new Error(`GCM IV must be ${GCM_IV_SIZE} bytes`);
    }
    return this.encryptGcm(key, plaintext, iv, false, aad);
  }
  /**
   * SM4 GCM encryption, always returns Hex.
   */
  static encryptGcmHex(key, plaintext, iv, aad) {
    return this.encryptGcm(key, plaintext, iv, false, aad);
  }
  /**
   * SM4 GCM encryption, always returns Base64.
   */
  static encryptGcmBase64(key, plaintext, iv, aad) {
    return this.encryptGcm(key, plaintext, iv, true, aad);
  }
  /**
   * SM4 GCM decryption.
   * Input: Hex or Base64 encoded (IV[12] + ciphertext + Tag[16]), auto-detected.
   * Parameter order is (key, ciphertext) since 1.5.0.
   * @param key 16-byte key, or its Hex/Base64 string form
   * @param ciphertextHexOrBase64 IV||ciphertext||Tag as Hex or Base64
   * @param aad optional additional authenticated data; must match the value used for encryption
   * @returns plaintext bytes
   */
  static decryptGcm(key, ciphertextHexOrBase64, aad) {
    const k = normalizeKeyBytes(key);
    const data = decodeHexOrBase64ToBytes(ciphertextHexOrBase64);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }
  /**
   * SM4 GCM decryption from Hex input only.
   */
  static decryptGcmFromHex(key, ciphertextHex, aad) {
    const k = normalizeKeyBytes(key);
    const data = hexToBytes(ciphertextHex);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }
  /**
   * SM4 GCM decryption from Base64 input only.
   */
  static decryptGcmFromBase64(key, ciphertextBase64, aad) {
    const k = normalizeKeyBytes(key);
    const data = base64ToBytes(ciphertextBase64);
    return gcmDecryptCore(data, k, normalizeAad(aad));
  }
  /**
   * SM4 GCM encrypt a UTF-8 string, returns Hex by default or Base64 if toBase64=true
   */
  static encryptGcmString(key, plainText, iv, toBase64 = false, aad) {
    return _SM4Util.encryptGcm(key, utf8ToBytes(plainText), iv, toBase64, aad);
  }
  /**
   * SM4 GCM decrypt to UTF-8 string
   * Input: Hex or Base64 encoded, auto-detected
   */
  static decryptGcmToString(key, ciphertextHexOrBase64, aad) {
    return bytesToUtf8(_SM4Util.decryptGcm(key, ciphertextHexOrBase64, aad));
  }
};
function tagEquals(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
//# sourceMappingURL=index.js.map