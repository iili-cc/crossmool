/**
 * crossmool 1.10.0 — 「Seal 傻瓜门面」(JavaScript / TypeScript)
 *
 * 契约：userdoc/1.10.0-seal-facade-contract.md（唯一权威口径）
 *
 * 设计原则：本文件**只做门面**，一行密码算法都不实现。全部能力复用仓库里
 * 已有的类实现：
 *   - SM4-GCM  → SM4Util.encryptGcm / decryptGcm（线格式 Hex|Base64(IV‖CT‖Tag)）
 *   - SM3      → SM3Util.digestToHex / hmacToHex
 *   - SM2      → SM2Util.signToHex / verify
 * 不新增第二套底层实现，也不改变任何既有公开 API 的语义。
 *
 * 默认行为（I-2，8 语言一致）：SM4-GCM + 随机 12 字节 IV + Hex 输出，
 * 线格式 `Hex(IV(12) ‖ CT ‖ Tag(16))`。
 */
import { SM2Util } from './SM2Util';
import { SM3Util } from './SM3Util';
import { SM4Util } from './SM4Util';
import {
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  isHexString,
  utf8ToBytes
} from './utils/encoding';

/** `encrypt` / `decrypt` 的可选参数。字段名、默认值与其余 7 种语言一致。 */
export interface SealOpts {
  /** 附加认证数据（UTF-8 取字节，只进 Tag 不进密文）。默认空 = 不参与。 */
  aad?: string;
  /** 24 位 Hex（12 字节）IV；省略/空 → 随机。只允许在 `encrypt` 上给。 */
  iv?: string;
  /** 输出编码，只允许 `"hex"`（默认）或 `"base64"`；`decrypt` 忽略它。 */
  encoding?: 'hex' | 'base64';
}

const KEY_HEX_LEN = 32;   // 16 字节
const IV_HEX_LEN = 24;    // 12 字节
const HMAC_KEY_HEX_LEN = 32;
const SM2_PRIVATE_KEY_HEX_LEN = 64;   // 32 字节裸标量
const SM2_PUBLIC_KEY_HEX_LEN = 130;   // 04 ‖ X ‖ Y
const SM2_PUBLIC_KEY_BARE_HEX_LEN = 128; // X ‖ Y（向后兼容的等价形式）
const SM2_SIGNATURE_MIN_HEX_LEN = 136; // DER SEQUENCE + 两个 INTEGER 的理论下限
const SM2_SIGNATURE_MAX_HEX_LEN = 144;

const HEX_LOWER_RE = /^[0-9a-fA-F]+$/;

// ────────────────── 入参校验（B-1 / B-2 / B-5 / B-6 / B-7） ──────────────────
// 所有「入参格式非法」一律 TypeError，与契约 §3「错误抛 Error（入参 TypeError）」一致。
// 注意这里只判断**格式**，不判断密码学有效性：曲线、标量范围等仍由底层负责。

function assertString(value: unknown, name: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`Seal: ${name} must be a string`);
  }
  return value;
}

function assertHexOfLength(value: unknown, name: string, hexLen: number): string {
  assertString(value, name);
  const s = value as string;
  if (s.length !== hexLen || !HEX_LOWER_RE.test(s)) {
    throw new TypeError(`Seal: ${name} must be ${hexLen} hex characters (${hexLen / 2} bytes)`);
  }
  return s;
}

function assertSealOpts(opts: unknown): SealOpts {
  if (opts === undefined || opts === null) return {};
  if (typeof opts !== 'object') {
    throw new TypeError('Seal: opts must be an object');
  }
  const o = opts as SealOpts;
  if (o.aad !== undefined && typeof o.aad !== 'string') {
    throw new TypeError('Seal: opts.aad must be a string');
  }
  if (o.iv !== undefined && typeof o.iv !== 'string') {
    throw new TypeError('Seal: opts.iv must be a string');
  }
  if (o.encoding !== undefined && o.encoding !== 'hex' && o.encoding !== 'base64') {
    throw new TypeError('Seal: opts.encoding must be "hex" or "base64"');
  }
  return o;
}

/** 空字符串与省略等价：都是「没有 AAD / 没有固定 IV」。 */
function aadBytes(opts: SealOpts): Uint8Array | undefined {
  const aad = opts.aad;
  if (aad === undefined || aad.length === 0) return undefined;
  return utf8ToBytes(aad);
}

function ivBytes(opts: SealOpts): Uint8Array | undefined {
  const iv = opts.iv;
  if (iv === undefined || iv.length === 0) return undefined;
  return hexToBytes(assertHexOfLength(iv, 'opts.iv', IV_HEX_LEN));
}

// ────────────────── UTF-8 严格解码（B-9） ──────────────────
// 仓库既有的 bytesToUtf8 走 `new TextDecoder()`，对非法字节序列会**静默替换**
// 成 U+FFFD；门面契约 B-9 要求报错，所以这里单独做一次严格解码，不改既有函数。

function decodeUtf8Strict(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      throw new Error('Seal: decrypted plaintext is not valid UTF-8');
    }
  }
  // 没有 TextDecoder 的运行时：用「解码后再编码，比对字节」反证合法性。
  const text = bytesToUtf8(bytes);
  const roundTrip = utf8ToBytes(text);
  if (bytesToHex(roundTrip) !== bytesToHex(bytes)) {
    throw new Error('Seal: decrypted plaintext is not valid UTF-8');
  }
  return text;
}

// ────────────────── 7 个入口 ──────────────────

/** SM4 随机密钥，32 位小写 Hex（16 字节）。 */
export function keygen(): string {
  return SM4Util.generateKeyHex();
}

/**
 * 加密：默认 SM4-GCM + 随机 12 字节 IV + Hex 输出，线格式 `Hex(IV‖CT‖Tag)`。
 * @param plain 明文（UTF-8；允许空字符串）
 * @param keyHex 32 位 Hex 密钥
 * @param opts 可选 `{ aad?, iv?, encoding? }`
 */
export function encrypt(plain: string, keyHex: string, opts?: SealOpts): string {
  assertString(plain, 'plain');
  const key = assertHexOfLength(keyHex, 'key', KEY_HEX_LEN);
  const o = assertSealOpts(opts);
  const toBase64 = o.encoding === 'base64';

  return SM4Util.encryptGcm(
    hexToBytes(key),
    utf8ToBytes(plain),
    ivBytes(o),
    aadBytes(o),
    toBase64
  );
}

/**
 * 解密：输入 Hex 或 Base64（自动识别），返回 UTF-8 明文。
 * `opts.encoding` 被忽略；`opts.iv` 不参与解密（IV 已在线格式里）。
 * @param sealed Hex 或 Base64 的 `IV‖CT‖Tag`
 * @param keyHex 32 位 Hex 密钥
 * @param opts 只需与加密侧一致的 `aad`
 */
export function decrypt(sealed: string, keyHex: string, opts?: SealOpts): string {
  assertString(sealed, 'sealed');
  const key = assertHexOfLength(keyHex, 'key', KEY_HEX_LEN);
  const o = assertSealOpts(opts);

  const plain = SM4Util.decryptGcm(hexToBytes(key), sealed, aadBytes(o));
  return decodeUtf8Strict(plain);
}

/** SM3 摘要，64 位小写 Hex。 */
export function digest(data: string): string {
  assertString(data, 'data');
  return SM3Util.digestToHex(data);
}

/** HMAC-SM3，64 位小写 Hex；`key` 是 32 位 Hex（与 `keygen` 输出可互喂）。 */
export function hmac(data: string, keyHex: string): string {
  assertString(data, 'data');
  const key = assertHexOfLength(keyHex, 'key', HMAC_KEY_HEX_LEN);
  return SM3Util.hmacToHex(hexToBytes(key), data);
}

/** SM2 签名，返回 DER 编码的 Hex（长度 140~144，与 1.9.3 `sign_to_hex` 一致）。 */
export function sign(data: string, privateKeyHex: string): string {
  assertString(data, 'data');
  const priv = assertHexOfLength(privateKeyHex, 'privateKey', SM2_PRIVATE_KEY_HEX_LEN);
  return SM2Util.signToHex(priv, data);
}

/** 归一化公钥：接受 130 位 Hex（04‖X‖Y），兼容 128 位裸 X‖Y。 */
function normalizePublicKeyHex(publicKeyHex: string): string {
  assertString(publicKeyHex, 'publicKey');
  const s = publicKeyHex as string;
  if (!HEX_LOWER_RE.test(s)) {
    throw new TypeError('Seal: publicKey must be a hex string');
  }
  const lower = s.toLowerCase();
  if (lower.length === SM2_PUBLIC_KEY_HEX_LEN && lower.startsWith('04')) return lower;
  if (lower.length === SM2_PUBLIC_KEY_BARE_HEX_LEN) return `04${lower}`;
  throw new TypeError(
    `Seal: publicKey must be ${SM2_PUBLIC_KEY_HEX_LEN} hex characters (04||X||Y)`
  );
}

function normalizeSignatureHex(signatureHex: string): string {
  assertString(signatureHex, 'signature');
  const s = signatureHex as string;
  if (!HEX_LOWER_RE.test(s) || s.length % 2 !== 0) {
    throw new TypeError('Seal: signature must be a hex string');
  }
  if (s.length < SM2_SIGNATURE_MIN_HEX_LEN || s.length > SM2_SIGNATURE_MAX_HEX_LEN) {
    throw new TypeError(
      `Seal: signature must be ${SM2_SIGNATURE_MIN_HEX_LEN}-${SM2_SIGNATURE_MAX_HEX_LEN} hex characters`
    );
  }
  return s.toLowerCase();
}

/**
 * SM2 验签。
 * 返回**布尔**：签名无效 → `false`（不抛错，B-7）；只有入参格式非法才抛 TypeError。
 */
export function verify(data: string, signatureHex: string, publicKeyHex: string): boolean {
  assertString(data, 'data');
  const sig = normalizeSignatureHex(signatureHex);
  const pub = normalizePublicKeyHex(publicKeyHex);

  try {
    // 底层是 (publicKey, content, signature)，门面是 (data, signature, publicKey)：
    // 顺序差异只在这一行里换算（§2 的参数顺序不能漂移）。
    return SM2Util.verify(pub, data, sig) === true;
  } catch {
    // 格式合法但 DER/标量不可解 → 依旧是「签名无效」，按 B-7 返回 false。
    return false;
  }
}

/** 门面对象：`Seal.encrypt(...)` / `Seal.verify(...)`，与其余 7 种语言同构。 */
export const Seal = {
  keygen,
  encrypt,
  decrypt,
  digest,
  hmac,
  sign,
  verify
};