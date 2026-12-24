import { describe, expect, test } from 'vitest';
import { sm2 } from 'sm-crypto-v2';
import { SM2Util } from '../src/SM2Util';
import { SM3Util } from '../src/SM3Util';
import { SM4Util } from '../src/SM4Util';
import { bytesToHex, bytesToUtf8, hexToBytes, utf8ToBytes } from '../src/utils/encoding';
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
    const ciphertext = SM2Util.encryptToHex('secret payload', keyPair.publicKey);
    expect(() => SM2Util.decrypt(ciphertext, otherKeyPair.privateKey)).toThrow(/完整性校验未通过/);
    expect(() => SM2Util.decryptToBytesFromString(ciphertext, otherKeyPair.privateKey)).toThrow(/完整性校验未通过/);
    expect(() => SM2Util.decryptToBytes(hexToBytes(ciphertext), otherKeyPair.privateKey)).toThrow(/完整性校验未通过/);
  });

  test('tampered C3 throws', () => {
    const ciphertext = SM2Util.encryptToHex('secret payload', keyPair.publicKey);
    const c3Start = 2 + 128; // 04 tag + C1(X||Y)
    const flipped = ciphertext.slice(c3Start, c3Start + 2) === 'ff' ? '00' : 'ff';
    const tampered = ciphertext.slice(0, c3Start) + flipped + ciphertext.slice(c3Start + 2);
    expect(() => SM2Util.decrypt(tampered, keyPair.privateKey)).toThrow(/完整性校验未通过/);
  });

  test('tampered final byte throws', () => {
    const ciphertext = SM2Util.encryptToHex('secret payload', keyPair.publicKey);
    const last = ciphertext.slice(-2) === 'ff' ? '00' : 'ff';
    const tampered = ciphertext.slice(0, -2) + last;
    expect(() => SM2Util.decrypt(tampered, keyPair.privateKey)).toThrow(/完整性校验未通过/);
  });

  test('legacy empty-plaintext ciphertext decrypts, but a tampered C3 throws', () => {
    // Since 1.5.0 the library refuses to encrypt empty plaintext, so the
    // ciphertext is built directly with the underlying primitive to keep
    // coverage of the empty-C2 decryption path.
    const ciphertext = '04' + sm2.doEncrypt(new Uint8Array(0), sm2PublicKeyToRawHex(keyPair.publicKey), 1);
    expect(SM2Util.decrypt(ciphertext, keyPair.privateKey)).toBe('');
    const c3Start = 2 + 128;
    const flipped = ciphertext.slice(c3Start, c3Start + 2) === 'aa' ? 'bb' : 'aa';
    const tampered = ciphertext.slice(0, c3Start) + flipped + ciphertext.slice(c3Start + 2);
    expect(() => SM2Util.decrypt(tampered, keyPair.privateKey)).toThrow(/完整性校验未通过/);
  });
});

// ────────────────── SM2 ciphertext prefix symmetry ──────────────────

describe('SM2 ciphertext wire format', () => {
  const keyPair = SM2Util.generateKeyPairHex();

  test('encryptToHex and encryptToBytes both emit the 04 SEC1 tag', () => {
    const plain = utf8ToBytes('binary payload');
    const hex = SM2Util.encryptToHex(plain, keyPair.publicKey);
    const raw = SM2Util.encryptToBytes(plain, keyPair.publicKey);
    expect(hex.startsWith('04')).toBe(true);
    expect(bytesToHex(raw).startsWith('04')).toBe(true);
    expect(hexToBytes(hex).length).toBe(65 + 32 + plain.length);
  });

  test('04-prefixed and bare ciphertext both decrypt', () => {
    const message = 'prefix symmetry';
    const ciphertext = SM2Util.encryptToHex(message, keyPair.publicKey);
    const bare = ciphertext.slice(2);

    expect(SM2Util.decrypt(ciphertext, keyPair.privateKey)).toBe(message);
    expect(SM2Util.decrypt(bare, keyPair.privateKey)).toBe(message);
    expect(SM2Util.decryptToBytesFromString(bare, keyPair.privateKey)).toEqual(utf8ToBytes(message));
    expect(SM2Util.decryptToBytes(hexToBytes(ciphertext), keyPair.privateKey)).toEqual(utf8ToBytes(message));
    expect(SM2Util.decryptToBytes(hexToBytes(bare), keyPair.privateKey)).toEqual(utf8ToBytes(message));
  });

  test('bare ciphertext whose C1 X coordinate starts with 0x04 is not misparsed', () => {
    // Regression for the removed `startsWith('04') && length > 130` heuristic.
    // C1 X is random per encryption, so sample until one starts with 0x04.
    let sampled: { ciphertext: string; bare: string } | undefined;
    for (let i = 0; i < 4096 && !sampled; i++) {
      const ciphertext = SM2Util.encryptToHex('x', keyPair.publicKey);
      const bare = ciphertext.slice(2);
      if (bare.startsWith('04')) sampled = { ciphertext, bare };
    }
    expect(sampled).toBeDefined();
    const { bare } = sampled!;
    expect(bare.startsWith('04')).toBe(true);
    expect(SM2Util.decrypt(bare, keyPair.privateKey)).toBe('x');
  });

  test('off-curve public key is rejected', () => {
    const offCurve = '04' + '11'.repeat(64);
    expect(() => SM2Util.encryptToHex('data', offCurve)).toThrow();
    expect(() => SM2Util.encryptToBytes(utf8ToBytes('data'), offCurve)).toThrow();
  });

  test('garbage ciphertext is rejected', () => {
    expect(() => SM2Util.decrypt('not-a-ciphertext', keyPair.privateKey)).toThrow();
    expect(() => SM2Util.decrypt('04' + '00'.repeat(96), keyPair.privateKey)).toThrow();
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
    const ciphertext = SM4Util.encryptGcm(key, plain, iv, false, aad);
    expect(hexToBytes(ciphertext).length).toBe(12 + plain.length + 16);
    expect(bytesToUtf8(SM4Util.decryptGcm(key, ciphertext, aad))).toBe('payload with aad');
    expect(bytesToUtf8(SM4Util.decryptGcmFromHex(key, ciphertext, aad))).toBe('payload with aad');
  });

  test('AAD mismatch is rejected', () => {
    const ciphertext = SM4Util.encryptGcm(key, utf8ToBytes('payload'), iv, false, aad);
    expect(() => SM4Util.decryptGcm(key, ciphertext)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcm(key, ciphertext, utf8ToBytes('tenant=acme;v=2'))).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmToString(key, ciphertext, new Uint8Array(0))).toThrow(/authentication failed/);
  });

  test('omitted AAD is equivalent to an empty AAD', () => {
    const plain = utf8ToBytes('no aad');
    expect(SM4Util.encryptGcm(key, plain, iv)).toBe(SM4Util.encryptGcm(key, plain, iv, false, new Uint8Array(0)));
  });

  test('AAD does not leak into the ciphertext body', () => {
    const plain = utf8ToBytes('same plaintext');
    const withAad = SM4Util.encryptGcm(key, plain, iv, false, aad);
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

describe('SM2 empty plaintext rejection', () => {
  const keyPair = SM2Util.generateKeyPairHex();

  test('encryption APIs throw on empty plaintext', () => {
    expect(() => SM2Util.encryptToHex('', keyPair.publicKey)).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encrypt('', keyPair.publicKey)).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptToBase64('', keyPair.publicKey)).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptToBytes(new Uint8Array(0), keyPair.publicKey)).toThrow('SM2 plaintext must not be empty');
    expect(() => SM2Util.encryptSign('', keyPair.publicKey, keyPair.privateKey)).toThrow(
      'SM2 plaintext must not be empty'
    );
  });

  test('signing an empty message is still allowed', () => {
    const sig = SM2Util.signToHex('', keyPair.privateKey);
    expect(SM2Util.verify('', keyPair.publicKey, sig)).toBe(true);
  });
});