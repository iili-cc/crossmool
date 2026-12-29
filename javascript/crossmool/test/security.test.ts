import { afterEach, describe, expect, test, vi } from 'vitest';
import { sm2 } from 'sm-crypto-v2';
import { SM2Util } from '../src/SM2Util';
import { SM3Util } from '../src/SM3Util';
import { SM4Util } from '../src/SM4Util';
import { base64ToBytes, bytesToHex, bytesToUtf8, hexToBytes, utf8ToBytes } from '../src/utils/encoding';
import {
  encodePrivateKeyToDer,
  encodePublicKeyToDer,
  sm2PrivateKeyToRawHex,
  sm2PublicKeyToRawHex
} from '../src/utils/sm2KeyFormats';

// ────────────────── minimal DER builder (test-only) ──────────────────

function derLength(len: number): number[] {
  if (len < 0x80) return [len];
  const parts: number[] = [];
  let v = len;
  while (v > 0) {
    parts.unshift(v & 0xff);
    v >>>= 8;
  }
  return [0x80 | parts.length, ...parts];
}

function derTlv(tag: number, content: number[]): number[] {
  return [tag, ...derLength(content.length), ...content];
}

function derSeq(...parts: number[][]): number[] {
  return derTlv(0x30, parts.flat());
}

function derOctetString(content: number[]): number[] {
  return derTlv(0x04, content);
}

function derInteger(content: number[]): number[] {
  return derTlv(0x02, content);
}

// id-ecPublicKey (1.2.840.10045.2.1) and SM2 curve (1.2.156.10197.1.301)
const OID_EC_PUBLIC_KEY_DER = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SM2_CURVE_DER = [0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x82, 0x2d];

/** Build a PKCS#8 PrivateKeyInfo carrying `d` as the EC private key value. */
function buildPkcs8(dBytes: number[]): string {
  const ecPrivateKey = derSeq(derInteger([0x01]), derOctetString(dBytes));
  const algId = derSeq(OID_EC_PUBLIC_KEY_DER, OID_SM2_CURVE_DER);
  const pkcs8 = derSeq(derInteger([0x00]), algId, derOctetString(ecPrivateKey));
  return bytesToHex(Uint8Array.from(pkcs8));
}

// ────────────────── SM2 decryption must not fail open ──────────────────

describe('SM2 decryption integrity', () => {
  const keyPair = SM2Util.generateKeyPairHex();
  const otherKeyPair = SM2Util.generateKeyPairHex();

  test('wrong private key throws instead of returning empty plaintext', () => {
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'secret payload');
    expect(() => SM2Util.decrypt(otherKeyPair.privateKey, ciphertext)).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
    expect(() => SM2Util.decryptToBytesFromString(otherKeyPair.privateKey, ciphertext)).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
    expect(() => SM2Util.decryptToBytes(otherKeyPair.privateKey, hexToBytes(ciphertext))).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
  });

  test('tampered C3 throws', () => {
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'secret payload');
    const c3Start = 2 + 128; // 04 tag + C1(X||Y)
    const flipped = ciphertext.slice(c3Start, c3Start + 2) === 'ff' ? '00' : 'ff';
    const tampered = ciphertext.slice(0, c3Start) + flipped + ciphertext.slice(c3Start + 2);
    expect(() => SM2Util.decrypt(keyPair.privateKey, tampered)).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
  });

  test('tampered final byte throws', () => {
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'secret payload');
    const last = ciphertext.slice(-2) === 'ff' ? '00' : 'ff';
    const tampered = ciphertext.slice(0, -2) + last;
    expect(() => SM2Util.decrypt(keyPair.privateKey, tampered)).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
  });

  test('legacy empty-plaintext ciphertext decrypts, but a tampered C3 throws', () => {
    // Since 1.5.0 the library refuses to encrypt empty plaintext, so the
    // ciphertext is built directly with the underlying primitive to keep
    // coverage of the empty-C2 decryption path.
    const ciphertext = '04' + sm2.doEncrypt(new Uint8Array(0), sm2PublicKeyToRawHex(keyPair.publicKey), 1);
    expect(SM2Util.decrypt(keyPair.privateKey, ciphertext)).toBe('');
    const c3Start = 2 + 128;
    const flipped = ciphertext.slice(c3Start, c3Start + 2) === 'aa' ? 'bb' : 'aa';
    const tampered = ciphertext.slice(0, c3Start) + flipped + ciphertext.slice(c3Start + 2);
    expect(() => SM2Util.decrypt(keyPair.privateKey, tampered)).toThrow(/SM2 decrypt failed: invalid ciphertext or wrong key/);
  });
});

// ────────────────── SM2 ciphertext prefix symmetry ──────────────────

describe('SM2 ciphertext wire format', () => {
  const keyPair = SM2Util.generateKeyPairHex();

  test('encryptToHex and encryptToBytes both emit the 04 SEC1 tag', () => {
    const plain = utf8ToBytes('binary payload');
    const hex = SM2Util.encryptToHex(keyPair.publicKey, plain);
    const raw = SM2Util.encryptToBytes(keyPair.publicKey, plain);
    expect(hex.startsWith('04')).toBe(true);
    expect(bytesToHex(raw).startsWith('04')).toBe(true);
    expect(hexToBytes(hex).length).toBe(65 + 32 + plain.length);
  });

  test('04-prefixed and bare ciphertext both decrypt', () => {
    const message = 'prefix symmetry';
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, message);
    const bare = ciphertext.slice(2);

    expect(SM2Util.decrypt(keyPair.privateKey, ciphertext)).toBe(message);
    expect(SM2Util.decrypt(keyPair.privateKey, bare)).toBe(message);
    expect(SM2Util.decryptToBytesFromString(keyPair.privateKey, bare)).toEqual(utf8ToBytes(message));
    expect(SM2Util.decryptToBytes(keyPair.privateKey, hexToBytes(ciphertext))).toEqual(utf8ToBytes(message));
    expect(SM2Util.decryptToBytes(keyPair.privateKey, hexToBytes(bare))).toEqual(utf8ToBytes(message));
  });

  test('bare ciphertext whose C1 X coordinate starts with 0x04 is not misparsed', () => {
    // Regression for the removed `startsWith('04') && length > 130` heuristic.
    // C1 X is random per encryption, so sample until one starts with 0x04.
    let sampled: { ciphertext: string; bare: string } | undefined;
    for (let i = 0; i < 4096 && !sampled; i++) {
      const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'x');
      const bare = ciphertext.slice(2);
      if (bare.startsWith('04')) sampled = { ciphertext, bare };
    }
    expect(sampled).toBeDefined();
    const { bare } = sampled!;
    expect(bare.startsWith('04')).toBe(true);
    expect(SM2Util.decrypt(keyPair.privateKey, bare)).toBe('x');
  });

  test('off-curve public key is rejected', () => {
    const offCurve = '04' + '11'.repeat(64);
    expect(() => SM2Util.encryptToHex(offCurve, 'data')).toThrow();
    expect(() => SM2Util.encryptToBytes(offCurve, utf8ToBytes('data'))).toThrow();
  });

  test('garbage ciphertext is rejected', () => {
    expect(() => SM2Util.decrypt(keyPair.privateKey, 'not-a-ciphertext')).toThrow();
    expect(() => SM2Util.decrypt(keyPair.privateKey, '04' + '00'.repeat(96))).toThrow();
  });
});

// ────────────────── SM2 key format strictness ──────────────────

describe('SM2 key format validation', () => {
  const keyPair = SM2Util.generateKeyPairHex();

  test('SPKI with a non-SM2 curve OID is rejected', () => {
    const spkiHex = encodePublicKeyToDer(keyPair.publicKey);
    const sm2OidHex = bytesToHex(Uint8Array.from(OID_SM2_CURVE_DER));
    const p256OidHex = bytesToHex(Uint8Array.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    expect(spkiHex).toContain(sm2OidHex);
    const tampered = spkiHex.replace(sm2OidHex, p256OidHex);
    expect(() => sm2PublicKeyToRawHex(tampered)).toThrow(/curve OID/);
  });

  test('PKCS#8 with a non-SM2 curve OID is rejected', () => {
    const pkcs8Hex = encodePrivateKeyToDer(keyPair.privateKey, keyPair.publicKey);
    const sm2OidHex = bytesToHex(Uint8Array.from(OID_SM2_CURVE_DER));
    const p256OidHex = bytesToHex(Uint8Array.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    const tampered = pkcs8Hex.replace(sm2OidHex, p256OidHex);
    expect(() => sm2PrivateKeyToRawHex(tampered)).toThrow(/curve OID/);
  });

  test('over-long private key INTEGER is rejected, leading 0x00 pad is accepted', () => {
    const rawHex = sm2PrivateKeyToRawHex(keyPair.privateKey);
    const d = hexToBytes(rawHex);

    const padded = buildPkcs8([0x00, ...d]);
    expect(sm2PrivateKeyToRawHex(padded)).toBe(rawHex);

    const overLong = buildPkcs8([0x01, ...Array.from({ length: 33 }, () => 0x11)]);
    expect(() => sm2PrivateKeyToRawHex(overLong)).toThrow(/expected at most 32 bytes/);
  });
});

// ────────────────── SM3 known vector ──────────────────

describe('SM3 known vector', () => {
  test('SM3("abc") lowercase hex', () => {
    expect(SM3Util.digestToHex('abc')).toBe('66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0');
  });
});

// ────────────────── SM4-GCM authenticated data ──────────────────

describe('SM4 GCM AAD', () => {
  const key = hexToBytes('0123456789abcdeffedcba9876543210');
  const iv = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  const aad = utf8ToBytes('tenant=acme;v=1');

  test('AAD round-trip keeps the IV||CT||Tag wire format', () => {
    const plain = utf8ToBytes('payload with aad');
    const ciphertext = SM4Util.encryptGcm(key, plain, iv, aad, false);
    expect(hexToBytes(ciphertext).length).toBe(12 + plain.length + 16);
    expect(bytesToUtf8(SM4Util.decryptGcm(key, ciphertext, aad))).toBe('payload with aad');
    expect(bytesToUtf8(SM4Util.decryptGcmFromHex(key, ciphertext, aad))).toBe('payload with aad');
  });

  test('AAD mismatch is rejected', () => {
    const ciphertext = SM4Util.encryptGcm(key, utf8ToBytes('payload'), iv, aad, false);
    expect(() => SM4Util.decryptGcm(key, ciphertext)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcm(key, ciphertext, utf8ToBytes('tenant=acme;v=2'))).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmToString(key, ciphertext, new Uint8Array(0))).toThrow(/authentication failed/);
  });

  test('omitted AAD is equivalent to an empty AAD', () => {
    const plain = utf8ToBytes('no aad');
    expect(SM4Util.encryptGcm(key, plain, iv)).toBe(SM4Util.encryptGcm(key, plain, iv, new Uint8Array(0), false));
  });

  test('AAD does not leak into the ciphertext body', () => {
    const plain = utf8ToBytes('same plaintext');
    const withAad = SM4Util.encryptGcm(key, plain, iv, aad, false);
    const withoutAad = SM4Util.encryptGcm(key, plain, iv);
    // Same IV/key -> same ciphertext, different tag.
    expect(withAad.slice(0, 12 * 2 + plain.length * 2)).toBe(withoutAad.slice(0, 12 * 2 + plain.length * 2));
    expect(withAad).not.toBe(withoutAad);
  });
});

// ────────────────── SM4 parameter order (key first, 1.5.0) ──────────────────

describe('SM4 parameter order (key, plaintext)', () => {
  const keyHex = '0123456789abcdeffedcba9876543210';
  const iv = hexToBytes('000102030405060708090a0b');

  test('key-first calls work for every GCM variant', () => {
    const plain = utf8ToBytes('key first');
    const asBytes = hexToBytes(keyHex);

    const hex = SM4Util.encryptGcmHex(keyHex, plain, iv);
    expect(bytesToUtf8(SM4Util.decryptGcm(keyHex, hex))).toBe('key first');
    expect(bytesToUtf8(SM4Util.decryptGcmFromHex(keyHex, hex))).toBe('key first');

    const b64 = SM4Util.encryptGcmBase64(asBytes, plain, iv);
    expect(bytesToUtf8(SM4Util.decryptGcm(asBytes, b64))).toBe('key first');
    expect(bytesToUtf8(SM4Util.decryptGcmFromBase64(asBytes, b64))).toBe('key first');

    const str = SM4Util.encryptGcmString(keyHex, 'key first', iv);
    expect(SM4Util.decryptGcmToString(keyHex, str)).toBe('key first');
  });

  test('explicit-IV helper is deterministic and embeds the IV in the wire format', () => {
    const plain = utf8ToBytes('fixed iv');
    const ct = SM4Util.encryptGcmWithIv(keyHex, plain, iv);
    expect(ct).toBe(SM4Util.encryptGcmWithIv(keyHex, plain, iv));
    expect(ct).toBe(SM4Util.encryptGcmHex(keyHex, plain, iv));
    expect(ct.startsWith('000102030405060708090a0b')).toBe(true);
    expect(bytesToUtf8(SM4Util.decryptGcm(keyHex, ct))).toBe('fixed iv');
  });

  test('reversed argument order fails on the key length instead of encrypting', () => {
    const plain = utf8ToBytes('wrong order');
    // Legacy (plaintext, key) order: the first argument is not a 16-byte key.
    expect(() => (SM4Util.encryptGcmHex as any)(plain, keyHex)).toThrow(/SM4 key must be 16 bytes/);
    expect(() => (SM4Util.encryptGcm as any)(plain, keyHex)).toThrow(/SM4 key must be 16 bytes/);
    // A plaintext string as the first argument is rejected by key decoding.
    expect(() => (SM4Util.encryptGcmString as any)('wrong order', keyHex)).toThrow(
      /SM4 key must be 16 bytes|Input must be hex or base64 string/
    );
    expect(() => (SM4Util.decryptGcm as any)('00'.repeat(40), keyHex)).toThrow(/SM4 key must be 16 bytes/);
    expect(() => (SM4Util.decryptGcmFromHex as any)('00'.repeat(40), keyHex)).toThrow(/SM4 key must be 16 bytes/);
  });
});

// ────────────────── SM2 empty plaintext is rejected ──────────────────

describe('Base64 decoding is strict', () => {
  test('illegal characters and misplaced padding are rejected', () => {
    // Buffer.from(s, 'base64') silently drops illegal characters; 1.7.0 rejects them
    // so JS behaves like C/C++/Java/C#/Go/Rust/Python instead of decrypting garbage.
    expect(() => base64ToBytes('AAEC*AwQF')).toThrow(/Invalid base64 string/);
    expect(() => base64ToBytes('AAECAwQ=F')).toThrow(/Invalid base64 string/);
    expect(() => base64ToBytes('A')).toThrow(/Invalid base64 string/);
    expect(() => base64ToBytes('')).toThrow(/Invalid base64 string/);
  });

  test('unpadded input still decodes (RFC 4648 unpadded form)', () => {
    expect(bytesToHex(base64ToBytes('AAECAwQF'))).toBe('000102030405');
  });
});

describe('SM2 empty plaintext rejection', () => {  const keyPair = SM2Util.generateKeyPairHex();

  test('encryption APIs throw on empty plaintext', () => {
    expect(() => SM2Util.encryptToHex(keyPair.publicKey, '')).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encrypt(keyPair.publicKey, '')).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptToBase64(keyPair.publicKey, '')).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptToBytes(keyPair.publicKey, new Uint8Array(0))).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptSign(keyPair.publicKey, keyPair.privateKey, '')).toThrow(
      'SM2 plaintext must not be empty'
    );
  });

  test('signing an empty message is still allowed', () => {
    const sig = SM2Util.signToHex(keyPair.privateKey, '');
    expect(SM2Util.verify(keyPair.publicKey, '', sig)).toBe(true);
  });
});

// —— SM2 私钥标量范围 / 裸 64 字节公钥（跨语言一致性） ——

describe('SM2 key material acceptance range', () => {
  const N_HEX = 'fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123';
  const N_MINUS_1_HEX = 'fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122';

  test('d = n-1 is rejected: (1+d) has no inverse mod n, so the key can never sign', () => {
    expect(() => sm2PrivateKeyToRawHex(N_MINUS_1_HEX)).toThrow(/scalar out of range \[1, n-2\]/);
    expect(() => sm2PrivateKeyToRawHex(N_HEX)).toThrow(/scalar out of range \[1, n-2\]/);
    expect(() => sm2PrivateKeyToRawHex('0'.repeat(64))).toThrow(/scalar out of range \[1, n-2\]/);
  });

  test('d = 1 and d = n-2 are accepted', () => {
    const one = '0'.repeat(63) + '1';
    expect(sm2PrivateKeyToRawHex(one)).toBe(one);
    const nMinus2 = N_MINUS_1_HEX.slice(0, -2) + '21';
    expect(sm2PrivateKeyToRawHex(nMinus2)).toBe(nMinus2);
  });

  test('bare 64-byte X||Y public key behaves like the 0x04-prefixed form', () => {
    const keyPair = SM2Util.generateKeyPairHex();
    const raw64 = sm2PublicKeyToRawHex(keyPair.publicKey).slice(2);
    expect(raw64.length).toBe(128);

    const message = 'raw64 public key';
    const ciphertext = SM2Util.encryptToHex(raw64, message);
    expect(SM2Util.decrypt(keyPair.privateKey, ciphertext)).toBe(message);

    const sig = SM2Util.signToHex(keyPair.privateKey, message);
    expect(SM2Util.verify(raw64, message, sig)).toBe(true);
  });
});

// ────────────────── P1-6：首字节为 0x30 的裸公钥 / 裸标量 ──────────────────

describe('SM2 raw key whose first byte happens to be 0x30 (P1-6)', () => {
  test('bare 64-byte public key starting with 0x30 is raw, not DER', () => {
    // X 坐标每个密钥随机，首字节 0x30 约 1/256；采样到为止（4096 次未命中的概率约 1e-7）。
    let sampled: { publicKey: string; raw64: string; privateKey: string } | undefined;
    for (let i = 0; i < 8192 && !sampled; i++) {
      const kp = SM2Util.generateKeyPairHex();
      const raw64 = kp.publicKey.slice(2);
      if (raw64.startsWith('30')) sampled = { publicKey: kp.publicKey, raw64, privateKey: kp.privateKey };
    }
    expect(sampled).toBeDefined();
    const { publicKey, raw64, privateKey } = sampled!;

    // 判别只看长度：裸 64 字节进、同样的裸 64 字节出，不会被当成 DER SEQUENCE 解析。
    expect(sm2PublicKeyToRawHex(raw64)).toBe(publicKey);

    const message = 'first byte is 0x30';
    expect(SM2Util.decrypt(privateKey, SM2Util.encryptToHex(raw64, message))).toBe(message);
    expect(SM2Util.verify(raw64, message, SM2Util.signToHex(privateKey, message))).toBe(true);
  });

  test('a 64-byte blob starting with 0x30 that is not a curve point is rejected as raw', () => {
    const notAPoint = '30' + '00'.repeat(63);
    // 仍是裸 X||Y（按长度），所以报的是"不在曲线上"，而不是 DER 解析错误。
    expect(sm2PublicKeyToRawHex(notAPoint)).toBe('04' + notAPoint);
    expect(() => SM2Util.encryptToHex(notAPoint, 'x')).toThrow(/曲线上/);
  });

  test('raw private scalar starting with 0x30 is accepted (was misread as DER)', () => {
    // 32 字节裸标量首字节 0x30：修前按首字节判定 DER，直接 "DER: expected tag 0x30" 失败。
    const d = '30' + '0'.repeat(61) + '1';
    expect(sm2PrivateKeyToRawHex(d)).toBe(d);
    const publicKey = (sm2 as unknown as { getPublicKeyFromPrivateKey(k: string): string }).getPublicKeyFromPrivateKey(d);
    const signature = SM2Util.signToHex(d, 'scalar 0x30');
    expect(SM2Util.verify(publicKey, 'scalar 0x30', signature)).toBe(true);
  });
});

// ────────────────── P2-12：解密失败只给一句话 ──────────────────

describe('SM2 decryption reports a single failure message (P2-12)', () => {
  const EXPECTED = 'SM2 decrypt failed: invalid ciphertext or wrong key';
  const keyPair = SM2Util.generateKeyPairHex();
  const otherKeyPair = SM2Util.generateKeyPairHex();

  function failureMessage(fn: () => unknown): string {
    try {
      fn();
    } catch (err) {
      return (err as Error).message;
    }
    throw new Error('expected the call to fail');
  }

  test('wrong key, tampered C3 and unusable C1 all produce exactly the same message', () => {
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'payload');
    const c3Start = 2 + 128;
    const flipped = ciphertext.slice(c3Start, c3Start + 2) === 'ff' ? '00' : 'ff';
    const tamperedC3 = ciphertext.slice(0, c3Start) + flipped + ciphertext.slice(c3Start + 2);
    const unusableC1 = '04' + '11'.repeat(32) + '22'.repeat(32) + '00'.repeat(32) + '41'.repeat(16);

    expect(failureMessage(() => SM2Util.decrypt(otherKeyPair.privateKey, ciphertext))).toBe(EXPECTED);
    expect(failureMessage(() => SM2Util.decrypt(keyPair.privateKey, tamperedC3))).toBe(EXPECTED);
    expect(failureMessage(() => SM2Util.decrypt(keyPair.privateKey, unusableC1))).toBe(EXPECTED);
  });

  test('the internal reason survives in cause for logs, not in the public message', () => {
    const ciphertext = SM2Util.encryptToHex(keyPair.publicKey, 'payload');
    let caught: Error | undefined;
    try {
      SM2Util.decrypt(otherKeyPair.privateKey, ciphertext);
    } catch (err) {
      caught = err as Error;
    }
    expect(caught?.message).toBe(EXPECTED);
    const cause = (caught as unknown as { cause?: { message?: string } }).cause;
    expect(String(cause?.message)).toMatch(/C3 integrity check failed/);
  });
});

// ────────────────── §5-待核实①：r/s 范围校验 ──────────────────

function bigintToDerIntegerBytes(value: bigint): number[] {
  let hex = value.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const bytes = Array.from(hexToBytes(hex));
  if (bytes.length === 0) return [0];
  return bytes[0]! & 0x80 ? [0, ...bytes] : bytes;
}

function derSignatureHex(r: bigint, s: bigint): string {
  return bytesToHex(
    Uint8Array.from(derSeq(derInteger(bigintToDerIntegerBytes(r)), derInteger(bigintToDerIntegerBytes(s))))
  );
}

describe('SM2 signature scalar range is enforced before verification (§5-待核实①)', () => {
  const N = BigInt('0xfffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123');
  const keyPair = SM2Util.generateKeyPairHex();
  const message = 'scalar range of r and s';

  function rawScalars(): { r: bigint; s: bigint } {
    const raw = (sm2 as unknown as { doSignature(...args: unknown[]): string }).doSignature(
      message,
      keyPair.privateKey,
      { hash: true, der: false, userId: '1234567812345678' }
    );
    return { r: BigInt('0x' + raw.slice(0, 64)), s: BigInt('0x' + raw.slice(64)) };
  }

  test('a signature with 1 <= r,s < n verifies', () => {
    const { r, s } = rawScalars();
    expect(r >= 1n && r < N && s >= 1n && s < N).toBe(true);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(r, s))).toBe(true);
  });

  test('out-of-range rs return false instead of throwing (sm-crypto-v2 throws for s+n)', () => {
    const { r, s } = rawScalars();
    // (r, s+n) 与 (r, 0) 在 sm-crypto-v2 1.15.1 里会抛 "invalid scalar: out of range"。
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(r, s + N))).toBe(false);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(r, 0n))).toBe(false);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(0n, s))).toBe(false);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(r + N, s))).toBe(false);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(N, N))).toBe(false);
    expect(SM2Util.verify(keyPair.publicKey, message, derSignatureHex(r, N))).toBe(false);
  });
});

// ────────────────── §5-待核实④：无 CSPRNG 时明确报错 ──────────────────

describe('SM2 refuses to run without a CSPRNG (§5-待核实④)', () => {
  const privateKey = '0'.repeat(63) + '1';
  const publicKey = (sm2 as unknown as { getPublicKeyFromPrivateKey(k: string): string }).getPublicKeyFromPrivateKey(
    privateKey
  );

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test('key generation, encryption and signing throw a clear error instead of degrading', () => {
    // 先在有随机源的正常环境算一个签名，用于验证"无 RNG 时仍能校验"。
    const signature = SM2Util.signToHex(privateKey, 'x');

    vi.stubGlobal('crypto', undefined);
    vi.stubGlobal('wx', undefined);

    expect(() => SM2Util.generateKeyPairHex()).toThrow(/no CSPRNG is available/);
    expect(() => SM2Util.generateKeyPairBase64()).toThrow(/no CSPRNG is available/);
    expect(() => SM2Util.generateKeyPairRaw()).toThrow(/no CSPRNG is available/);
    expect(() => SM2Util.encryptToHex(publicKey, 'x')).toThrow(/no CSPRNG is available/);
    expect(() => SM2Util.signToHex(privateKey, 'x')).toThrow(/no CSPRNG is available/);
    // 没有 Math.random 兜底：校验与解密不依赖随机源，仍然可用。
    expect(SM2Util.verify(publicKey, 'x', signature)).toBe(true);
  });
});
