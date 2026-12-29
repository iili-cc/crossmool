import { createCipheriv, type CipherGCM } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { SM4Util } from '../src/SM4Util';
import * as SM4Module from '../src/SM4Util';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  utf8ToBytes
} from '../src/utils/encoding';

// ────────────────────────────────────────────────────────────────────────────
// SM4-GCM AAD contract (crossmool, all 8 languages)
//
// Wire format is unchanged: Hex|Base64( IV[12] ‖ CT ‖ Tag[16] ). AAD is never
// encoded; both sides agree on it out-of-band. Empty AAD (omitted / empty
// bytes) must be byte-identical to the pre-AAD API.
//
// Known-answer vectors below were produced by an independent implementation
// (OpenSSL `sm4-gcm` through Node's crypto, IV = 000102…0b, key = 0123…3210)
// so they are a real oracle for "AAD genuinely feeds the tag", not a
// self-consistency check.
// ────────────────────────────────────────────────────────────────────────────

const KEY = '0123456789abcdeffedcba9876543210';
const IV = hexToBytes('000102030405060708090a0b');

interface AadVector {
  id: string;
  plainText: string;
  aad: Uint8Array;
  wireHex: string;
  wireBase64: string;
}

const VECTORS: AadVector[] = [
  {
    id: 'aad_ascii',
    plainText: 'SM4-GCM AAD interop payload',
    aad: utf8ToBytes('tenant=acme;v=1'),
    wireHex:
      '000102030405060708090a0b066c2cbcf6f2e43f25c1c78bb2321230fa96598d3030c7d329d5cd91b978f93039cdf896dc16af56b73ff5',
    wireBase64:
      'AAECAwQFBgcICQoLBmwsvPby5D8lwceLsjISMPqWWY0wMMfTKdXNkbl4+TA5zfiW3BavVrc/9Q=='
  },
  {
    id: 'aad_empty',
    plainText: 'no aad payload',
    aad: new Uint8Array(0),
    wireHex:
      '000102030405060708090a0b3b4e38f0d0d5896f05f9efc4ba38c93e1eaf91f4450e30ba290a3afd89e1',
    wireBase64: 'AAECAwQFBgcICQoLO0448NDViW8F+e/EujjJPh6vkfRFDjC6KQo6/Ynh'
  },
  {
    id: 'aad_zero_byte',
    plainText: 'zero byte aad',
    aad: new Uint8Array([0x00]),
    wireHex:
      '000102030405060708090a0b2f446afe91d3d06b01a0e2cabf61d7edbdee3e06141952e018691d6f92',
    wireBase64: 'AAECAwQFBgcICQoLL0Rq/pHT0GsBoOLKv2HX7b3uPgYUGVLgGGkdb5I='
  },
  {
    id: 'aad_long',
    plainText: 'long aad payload',
    aad: new Uint8Array(33).fill(0x5a),
    wireHex:
      '000102030405060708090a0b394e76f691d0c87b44f0e2d2b73307315267cc65b93df3daf7760c801251a06d',
    wireBase64: 'AAECAwQFBgcICQoLOU529pHQyHtE8OLStzMHMVJnzGW5PfPa93YMgBJRoG0='
  }
];

// Independent oracle: OpenSSL's SM4-GCM via Node's crypto module.
// `sm4-gcm` is accepted by OpenSSL but is not in @types/node's GCM type union,
// hence the cast to CipherGCM for setAAD/getAuthTag.
function opensslGcmWire(key: Uint8Array, iv: Uint8Array, plain: Uint8Array, aad: Uint8Array): string {
  const cipher = createCipheriv('sm4-gcm', Buffer.from(key), Buffer.from(iv)) as CipherGCM;
  cipher.setAAD(Buffer.from(aad));
  const sealed = Buffer.concat([cipher.update(Buffer.from(plain)), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from(iv), sealed, tag]).toString('hex');
}

describe('SM4 GCM AAD — known-answer vectors (OpenSSL sm4-gcm oracle)', () => {
  for (const v of VECTORS) {
    test(`${v.id}: encrypt with AAD matches the independent oracle`, () => {
      const plain = utf8ToBytes(v.plainText);
      expect(SM4Util.encryptGcmWithAad(KEY, plain, IV, v.aad)).toBe(v.wireHex);
      expect(SM4Util.encryptGcmWithAadHex(KEY, plain, IV, v.aad)).toBe(v.wireHex);
      expect(SM4Util.encryptGcmWithAadBase64(KEY, plain, IV, v.aad)).toBe(v.wireBase64);
      expect(opensslGcmWire(hexToBytes(KEY), IV, plain, v.aad)).toBe(v.wireHex);
    });

    test(`${v.id}: decrypt with the same AAD returns the plaintext`, () => {
      expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, v.wireHex, v.aad))).toBe(v.plainText);
      expect(bytesToUtf8(SM4Util.decryptGcmWithAadFromHex(KEY, v.wireHex, v.aad))).toBe(v.plainText);
      expect(bytesToUtf8(SM4Util.decryptGcmWithAadFromBase64(KEY, v.wireBase64, v.aad))).toBe(v.plainText);
    });
  }
});

describe('SM4 GCM AAD — canonical shapes round-trip (Hex and Base64)', () => {
  const key = hexToBytes(KEY);
  const plain = utf8ToBytes('payload with aad');
  const aad = utf8ToBytes('tenant=acme;v=1');

  test('encryptGcmWithAad / decryptGcmWithAad (auto-detect Hex)', () => {
    const ct = SM4Util.encryptGcmWithAad(key, plain, IV, aad);
    expect(hexToBytes(ct).length).toBe(12 + plain.length + 16);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, ct, aad))).toBe('payload with aad');
  });

  test('encryptGcmWithAadBase64 + fixed IV + aad, decrypt from Base64', () => {
    const ct = SM4Util.encryptGcmWithAadBase64(key, plain, IV, aad);
    expect(base64ToBytes(ct).length).toBe(12 + plain.length + 16);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAadFromBase64(KEY, ct, aad))).toBe('payload with aad');
    // Base64 and Hex variants are two encodings of the same wire bytes.
    expect(bytesToHex(base64ToBytes(ct))).toBe(SM4Util.encryptGcmWithAadHex(key, plain, IV, aad));
  });

  test('string helpers carry AAD in both encodings', () => {
    const hex = SM4Util.encryptGcmStringWithAad(KEY, '字符串 AAD', IV, aad);
    expect(SM4Util.decryptGcmToStringWithAad(KEY, hex, aad)).toBe('字符串 AAD');
    const b64 = SM4Util.encryptGcmStringWithAadBase64(KEY, '字符串 AAD', IV, aad);
    expect(bytesToBase64(hexToBytes(hex))).toBe(b64);
    expect(() => SM4Util.decryptGcmToStringWithAad(KEY, hex)).toThrow(/authentication failed/);
  });

  test('omitted IV still works with AAD (random IV) and round-trips', () => {
    const ct = SM4Util.encryptGcmWithAad(KEY, plain, undefined, aad);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, ct, aad))).toBe('payload with aad');
  });
});

describe('SM4 GCM AAD — mismatch must fail, never return plaintext', () => {
  const key = hexToBytes(KEY);
  const plain = utf8ToBytes('payload');
  const aad = utf8ToBytes('tenant=acme;v=1');

  test('missing, wrong and empty AAD all fail authentication', () => {
    const ct = SM4Util.encryptGcmWithAad(key, plain, IV, aad);
    expect(() => SM4Util.decryptGcmWithAad(key, ct, undefined)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAad(key, ct, new Uint8Array(0))).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAad(key, ct, utf8ToBytes('tenant=acme;v=2'))).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAadFromHex(key, ct, utf8ToBytes('x'))).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAadFromBase64(key, bytesToBase64(hexToBytes(ct)), utf8ToBytes('x')))
      .toThrow(/authentication failed/);
    // Legacy decrypt entry points must also reject, not silently ignore AAD.
    expect(() => SM4Util.decryptGcm(key, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmToString(key, ct)).toThrow(/authentication failed/);
  });

  test('a one-byte 0x00 AAD is not "empty AAD"', () => {
    const zeroAad = new Uint8Array([0x00]);
    const ctZero = SM4Util.encryptGcmWithAad(key, plain, IV, zeroAad);
    const ctNone = SM4Util.encryptGcmWithAad(key, plain, IV);
    expect(ctZero).not.toBe(ctNone);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(key, ctZero, zeroAad))).toBe('payload');
    expect(() => SM4Util.decryptGcmWithAad(key, ctZero, new Uint8Array(0))).toThrow(/authentication failed/);
  });

  test('non-byte AAD is rejected loudly instead of being coerced', () => {
    expect(() => SM4Util.encryptGcmWithAad(KEY, plain, IV, 'aad' as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => SM4Util.decryptGcmWithAad(KEY, 'aa', 0 as unknown as Uint8Array)).toThrow(TypeError);
  });
});

describe('SM4 GCM AAD — empty AAD is byte-identical to the legacy API', () => {
  const plain = utf8ToBytes('backwards compatible payload');

  test('omitted AAD, empty bytes and null all equal the pre-AAD output', () => {
    const legacyHex = SM4Util.encryptGcmHex(KEY, plain, IV);
    expect(SM4Util.encryptGcmWithAad(KEY, plain, IV)).toBe(legacyHex);
    expect(SM4Util.encryptGcmWithAad(KEY, plain, IV, new Uint8Array(0))).toBe(legacyHex);
    expect(SM4Util.encryptGcmWithAad(KEY, plain, IV, null)).toBe(legacyHex);

    const legacyBase64 = SM4Util.encryptGcmBase64(KEY, plain, IV);
    expect(SM4Util.encryptGcmWithAadBase64(KEY, plain, IV)).toBe(legacyBase64);
    expect(SM4Util.encryptGcmWithAadBase64(KEY, plain, IV, new Uint8Array(0))).toBe(legacyBase64);
    expect(SM4Util.encryptGcmWithAadBase64(KEY, plain, IV, null)).toBe(legacyBase64);

    // And it equals the independent oracle's no-AAD output.
    expect(legacyHex).toBe(opensslGcmWire(hexToBytes(KEY), IV, plain, new Uint8Array(0)));
  });

  test('AAD never enters the wire format: length and ciphertext body unchanged', () => {
    const aad = utf8ToBytes('tenant=acme;v=1');
    const withAad = SM4Util.encryptGcmWithAad(KEY, plain, IV, aad);
    const withoutAad = SM4Util.encryptGcmWithAad(KEY, plain, IV);
    expect(withAad.length).toBe(withoutAad.length);
    const ivAndCtHexLen = (12 + plain.length) * 2;
    expect(withAad.slice(0, ivAndCtHexLen)).toBe(withoutAad.slice(0, ivAndCtHexLen));
    expect(withAad.slice(ivAndCtHexLen)).not.toBe(withoutAad.slice(ivAndCtHexLen));
  });

  test('legacy decrypt accepts ciphertext produced by the AAD API with empty AAD', () => {
    const ct = SM4Util.encryptGcmWithAad(KEY, plain, IV, new Uint8Array(0));
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct))).toBe('backwards compatible payload');
    expect(bytesToUtf8(SM4Util.decryptGcmFromBase64(KEY, bytesToBase64(hexToBytes(ct))))).toBe(
      'backwards compatible payload'
    );
  });
});

describe('SM4 GCM canonical tail order (1.9.0: aad before the encoding switch)', () => {
  const plain = utf8ToBytes('legacy call sites');
  const aad = utf8ToBytes('legacy-aad');

  test('encryptGcm is (key, plaintext, iv, aad, toBase64)', () => {
    const hexDefault = SM4Util.encryptGcm(KEY, plain, IV);
    const hexExplicit = SM4Util.encryptGcm(KEY, plain, IV, undefined, false);
    const base64 = SM4Util.encryptGcm(KEY, plain, IV, undefined, true);
    expect(hexDefault).toBe(hexExplicit);
    expect(bytesToBase64(hexToBytes(hexDefault))).toBe(base64);
    // aad comes before the encoding flag; toBase64 stays last.
    expect(SM4Util.encryptGcm(KEY, plain, IV, aad, false)).toBe(
      SM4Util.encryptGcmWithAad(KEY, plain, IV, aad)
    );
  });

  test('encryptGcmHex / encryptGcmBase64 keep aad in slot 4', () => {
    expect(SM4Util.encryptGcmHex(KEY, plain, IV, aad)).toBe(
      SM4Util.encryptGcmWithAadHex(KEY, plain, IV, aad)
    );
    expect(SM4Util.encryptGcmBase64(KEY, plain, IV, aad)).toBe(
      SM4Util.encryptGcmWithAadBase64(KEY, plain, IV, aad)
    );
  });

  test('encryptGcmWithIv is (key, plaintext, iv, aad, toBase64)', () => {
    expect(SM4Util.encryptGcmWithIv(KEY, plain, IV, aad, false)).toBe(
      SM4Util.encryptGcmWithAad(KEY, plain, IV, aad)
    );
    expect(SM4Util.encryptGcmWithIv(KEY, plain, IV, new Uint8Array(0), true)).toBe(
      SM4Util.encryptGcmBase64(KEY, plain, IV)
    );
  });

  test('decryptGcm* keep aad in the last slot, string helper puts aad before the flag', () => {
    const ct = SM4Util.encryptGcmHex(KEY, plain, IV, aad);
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct, aad))).toBe('legacy call sites');
    expect(bytesToUtf8(SM4Util.decryptGcmFromHex(KEY, ct, aad))).toBe('legacy call sites');
    expect(bytesToUtf8(SM4Util.decryptGcmFromBase64(KEY, bytesToBase64(hexToBytes(ct)), aad))).toBe(
      'legacy call sites'
    );
    const strHex = SM4Util.encryptGcmString(KEY, 'legacy string', IV, aad, false);
    expect(SM4Util.decryptGcmToString(KEY, strHex, aad)).toBe('legacy string');
  });

  test('CBC/ECB still take no AAD and keep their deterministic vectors', () => {
    const cbcHex = SM4Util.encryptCbc(KEY, 'hello', hexToBytes('000102030405060708090a0b0c0d0e0f'));
    expect(SM4Util.decryptCbc(KEY, cbcHex)).toBe('hello');
    const ecbHex = SM4Util.encryptEcbHex(KEY, hexToBytes('0123456789abcdeffedcba9876543210'));
    expect(ecbHex.startsWith('681edf34d206965e86b3e94f536e4246')).toBe(true);
  });
});

// ────────────────────────────────────────────────────────────────────────────
// "No AAD" is a call path, not a second implementation.
//
// Requirement: every function that takes `aad` must offer a call shape without
// it, and that shape must be the AAD-taking shape fed the empty value. These
// tests pin the observable part of that contract at a fixed 12-byte IV:
// omitted / `undefined` / `null` / `new Uint8Array(0)` are one and the same
// byte stream, and an AAD-bound ciphertext can never be opened without it.
// ────────────────────────────────────────────────────────────────────────────
describe('SM4 GCM — the omitted-AAD path is the same core with empty AAD', () => {
  const pt = utf8ToBytes('no-aad path payload');
  const text = 'no-aad path payload';
  const aad = utf8ToBytes('tenant=acme;v=1');

  test('a: encryptGcm(key, pt, iv) === empty AAD === undefined (byte-identical)', () => {
    const omitted = SM4Util.encryptGcm(KEY, pt, IV);
    // Fixed IV ⇒ deterministic output, so these are byte comparisons, not just
    // "both decrypt": omitted, new Uint8Array(0), undefined and null agree.
    expect(SM4Util.encryptGcm(KEY, pt, IV, new Uint8Array(0))).toBe(omitted);
    expect(SM4Util.encryptGcm(KEY, pt, IV, undefined)).toBe(omitted);
    expect(SM4Util.encryptGcm(KEY, pt, IV, null)).toBe(omitted);
    expect(SM4Util.encryptGcm(KEY, pt, IV, new Uint8Array(0), false)).toBe(omitted);
    // Every wrapper resolves onto that same GCM core, so they agree too.
    expect(SM4Util.encryptGcmHex(KEY, pt, IV)).toBe(omitted);
    expect(SM4Util.encryptGcmWithIv(KEY, pt, IV)).toBe(omitted);
    expect(SM4Util.encryptGcmString(KEY, text, IV)).toBe(omitted);
    expect(bytesToBase64(hexToBytes(omitted))).toBe(SM4Util.encryptGcmBase64(KEY, pt, IV));
    expect(SM4Util.encryptGcmBase64(KEY, pt, IV, undefined)).toBe(SM4Util.encryptGcmBase64(KEY, pt, IV));
  });

  test('b: encryptGcmWithAad without aad equals the explicit undefined/empty AAD form', () => {
    const omitted = SM4Util.encryptGcmWithAad(KEY, pt, IV);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, undefined)).toBe(omitted);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, new Uint8Array(0))).toBe(omitted);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, null)).toBe(omitted);
    // The *WithAad family's no-AAD path is literally the base family's path.
    expect(omitted).toBe(SM4Util.encryptGcm(KEY, pt, IV));
    expect(SM4Util.encryptGcmWithAadHex(KEY, pt, IV)).toBe(omitted);
    expect(SM4Util.encryptGcmStringWithAad(KEY, text, IV)).toBe(omitted);
    expect(bytesToBase64(hexToBytes(omitted))).toBe(SM4Util.encryptGcmWithAadBase64(KEY, pt, IV));
    expect(bytesToBase64(hexToBytes(omitted))).toBe(SM4Util.encryptGcmStringWithAadBase64(KEY, text, IV));
  });

  test('c: a ciphertext bound to a non-empty AAD cannot be decrypted without AAD', () => {
    const ct = SM4Util.encryptGcmWithAad(KEY, pt, IV, aad);
    expect(() => SM4Util.decryptGcm(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcm(KEY, ct, undefined)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcm(KEY, ct, null)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmFromHex(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmFromBase64(KEY, bytesToBase64(hexToBytes(ct)))).toThrow(
      /authentication failed/
    );
    expect(() => SM4Util.decryptGcmToString(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAad(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAadFromHex(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcmWithAadFromBase64(KEY, bytesToBase64(hexToBytes(ct)))).toThrow(
      /authentication failed/
    );
    expect(() => SM4Util.decryptGcmToStringWithAad(KEY, ct)).toThrow(/authentication failed/);
  });

  test('d: an omitted-AAD encryption opens with an explicit empty AAD, same plaintext', () => {
    const ct = SM4Util.encryptGcm(KEY, pt, IV);
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct, new Uint8Array(0)))).toBe(text);
    expect(bytesToUtf8(SM4Util.decryptGcmFromHex(KEY, ct, new Uint8Array(0)))).toBe(text);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, ct, new Uint8Array(0)))).toBe(text);
    expect(SM4Util.decryptGcmToString(KEY, ct, new Uint8Array(0))).toBe(text);
    expect(SM4Util.decryptGcmToStringWithAad(KEY, ct, new Uint8Array(0))).toBe(text);
    // ... and with the AAD slot simply left alone / null, which is the same path.
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct))).toBe(text);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, ct, null))).toBe(text);

    const b64 = SM4Util.encryptGcmWithAadBase64(KEY, pt, IV);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAadFromBase64(KEY, b64, new Uint8Array(0)))).toBe(text);
  });

  test('decryptGcmToStringWithAad accepts Base64 input (auto-detected), with and without AAD', () => {
    // Completeness check for the string family: encrypt has both a Hex
    // (encryptGcmStringWithAad) and a Base64 (…Base64) producer, and the single
    // decrypt entry point reads either encoding.
    const hex = SM4Util.encryptGcmStringWithAadBase64(KEY, text, IV, aad);
    expect(SM4Util.decryptGcmToStringWithAad(KEY, hex, aad)).toBe(text);
    const hexNoAad = SM4Util.encryptGcmStringWithAadBase64(KEY, text, IV);
    expect(SM4Util.decryptGcmToStringWithAad(KEY, hexNoAad)).toBe(text);
    expect(SM4Util.decryptGcmToString(KEY, hexNoAad, new Uint8Array(0))).toBe(text);
  });
});

// ────────────────────────────────────────────────────────────────────────────
// 1.9.0 usability fixes (two "easy to trip over" traps closed).
//
// 1. `iv: null` now means exactly what omitting `iv` means: generate a random
//    IV. Before 1.9.0 `aad: null` was accepted but `iv: null` reached the
//    12-byte length check and threw, so the two neighbouring optional byte
//    parameters disagreed. Only a non-null IV of the wrong length still throws.
// 1.9.2 extends the same rule (R1): *no IV* means omitted / `undefined` / `null`
//    *or a zero-length `Uint8Array`* → random 12-byte IV; any other length throws.
// 2. The empty AAD is no longer a module-level shared `Uint8Array`. A shared
//    typed array cannot be made reliably read-only (its elements stay writable
//    and Object.freeze throws on it), so the "no AAD" value is created fresh on
//    demand and is never exported: there is no buffer for anyone to poison.
// ────────────────────────────────────────────────────────────────────────────

function embeddedIvHex(wireHex: string): string {
  return wireHex.slice(0, 24);
}

describe('SM4 GCM 1.9.0 — iv: null is "generate a random IV", like omitted iv', () => {
  const pt = utf8ToBytes('iv null payload');
  const text = 'iv null payload';
  const aad = utf8ToBytes('tenant=acme;v=1');
  const wireLen = 12 + pt.length + 16;

  test('every iv-taking GCM entry point accepts iv: null and embeds a fresh 12-byte IV', () => {
    const cases: Array<[string, string, boolean]> = [
      ['encryptGcm', SM4Util.encryptGcm(KEY, pt, null), false],
      ['encryptGcmWithIv', SM4Util.encryptGcmWithIv(KEY, pt, null), false],
      ['encryptGcmHex', SM4Util.encryptGcmHex(KEY, pt, null), false],
      ['encryptGcmWithAad', SM4Util.encryptGcmWithAad(KEY, pt, null), false],
      ['encryptGcmWithAadHex', SM4Util.encryptGcmWithAadHex(KEY, pt, null), false],
      ['encryptGcmString', SM4Util.encryptGcmString(KEY, text, null), true],
      ['encryptGcmStringWithAad', SM4Util.encryptGcmStringWithAad(KEY, text, null), true]
    ];
    for (const [name, wire, isString] of cases) {
      expect(wire.length, name).toBe(wireLen * 2);
      expect(embeddedIvHex(wire), name).not.toBe(bytesToHex(IV));
      // A null IV must still produce a decryptable payload (random, not broken).
      expect(isString ? SM4Util.decryptGcmToString(KEY, wire) : bytesToUtf8(SM4Util.decryptGcm(KEY, wire)), name).toBe(text);
    }

    // null is "random", not "reuse": two calls must not share an IV.
    expect(embeddedIvHex(SM4Util.encryptGcm(KEY, pt, null))).not.toBe(
      embeddedIvHex(SM4Util.encryptGcm(KEY, pt, null))
    );

    const b64 = SM4Util.encryptGcmBase64(KEY, pt, null);
    expect(base64ToBytes(b64).length).toBe(wireLen);
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, b64))).toBe(text);

    const b64Aad = SM4Util.encryptGcmWithAadBase64(KEY, pt, null, aad);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAadFromBase64(KEY, b64Aad, aad))).toBe(text);
    expect(
      SM4Util.decryptGcmToStringWithAad(KEY, SM4Util.encryptGcmStringWithAadBase64(KEY, text, null, aad), aad)
    ).toBe(text);
  });

  test('iv: null combined with AAD still authenticates the AAD (null is not "drop the AAD")', () => {
    const ct = SM4Util.encryptGcm(KEY, pt, null, aad);
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct, aad))).toBe(text);
    expect(() => SM4Util.decryptGcm(KEY, ct)).toThrow(/authentication failed/);

    const ctWithAad = SM4Util.encryptGcmWithAad(KEY, pt, null, aad);
    expect(bytesToUtf8(SM4Util.decryptGcmWithAad(KEY, ctWithAad, aad))).toBe(text);
    expect(() => SM4Util.decryptGcmWithAad(KEY, ctWithAad, null)).toThrow(/authentication failed/);
  });

  test('omitted, undefined and null iv are the same call path; a 12-byte IV is still deterministic', () => {
    // Fixed IV keeps the deterministic/vector contract, unchanged by the 1.9.0
    // `iv: null` relaxation: 12 bytes are still 12 bytes.
    expect(SM4Util.encryptGcm(KEY, pt, IV)).toBe(opensslGcmWire(hexToBytes(KEY), IV, pt, new Uint8Array(0)));
    expect(SM4Util.encryptGcmWithIv(KEY, pt, IV)).toBe(SM4Util.encryptGcm(KEY, pt, IV));
    // undefined / omitted are the random-IV path, same as null (no fixed IV).
    expect(embeddedIvHex(SM4Util.encryptGcm(KEY, pt, undefined))).not.toBe(bytesToHex(IV));
    expect(embeddedIvHex(SM4Util.encryptGcm(KEY, pt))).not.toBe(bytesToHex(IV));
  });

  test('a non-null IV of the wrong length still throws (null/undefined/empty are the only lenient values)', () => {
    for (const bad of [new Uint8Array(11), new Uint8Array(13), new Uint8Array(15), new Uint8Array(16), new Uint8Array(17)]) {
      expect(() => SM4Util.encryptGcm(KEY, pt, bad)).toThrow(/GCM IV must be 12 bytes/);
      expect(() => SM4Util.encryptGcmWithIv(KEY, pt, bad)).toThrow(/GCM IV must be 12 bytes/);
      expect(() => SM4Util.encryptGcmHex(KEY, pt, bad)).toThrow(/GCM IV must be 12 bytes/);
      expect(() => SM4Util.encryptGcmBase64(KEY, pt, bad)).toThrow(/GCM IV must be 12 bytes/);
      expect(() => SM4Util.encryptGcmWithAad(KEY, pt, bad, aad)).toThrow(/GCM IV must be 12 bytes/);
      expect(() => SM4Util.encryptGcmString(KEY, text, bad)).toThrow(/GCM IV must be 12 bytes/);
    }
  });

  // 1.9.2 rule R1: an IV of length 0 is "not provided" — the same random-IV path
  // as omitted / undefined / null — while every other non-12-byte length throws.
  test('an empty Uint8Array iv is the random-IV path, not an error', () => {
    const ctA = SM4Util.encryptGcm(KEY, pt, new Uint8Array(0));
    const ctB = SM4Util.encryptGcm(KEY, pt, new Uint8Array(0));
    expect(ctA.length).toBe(wireLen * 2);
    expect(embeddedIvHex(ctA)).not.toBe(bytesToHex(IV));
    // Random, not reused: two empty-IV calls must not share an IV.
    expect(embeddedIvHex(ctA)).not.toBe(embeddedIvHex(ctB));
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ctA))).toBe(text);

    // Every entry point that reaches the shared GCM core takes the same path.
    const cases: Array<[string, string, boolean]> = [
      ['encryptGcmWithIv', SM4Util.encryptGcmWithIv(KEY, pt, new Uint8Array(0)), false],
      ['encryptGcmHex', SM4Util.encryptGcmHex(KEY, pt, new Uint8Array(0)), false],
      ['encryptGcmBase64', SM4Util.encryptGcmBase64(KEY, pt, new Uint8Array(0)), true],
      ['encryptGcmWithAad', SM4Util.encryptGcmWithAad(KEY, pt, new Uint8Array(0)), false],
      ['encryptGcmWithAadHex', SM4Util.encryptGcmWithAadHex(KEY, pt, new Uint8Array(0)), false],
      ['encryptGcmWithAadBase64', SM4Util.encryptGcmWithAadBase64(KEY, pt, new Uint8Array(0)), true],
      ['encryptGcmString', SM4Util.encryptGcmString(KEY, text, new Uint8Array(0)), false],
      ['encryptGcmStringWithAad', SM4Util.encryptGcmStringWithAad(KEY, text, new Uint8Array(0)), false],
      [
        'encryptGcmStringWithAadBase64',
        SM4Util.encryptGcmStringWithAadBase64(KEY, text, new Uint8Array(0)),
        true
      ]
    ];
    for (const [name, wire, isBase64] of cases) {
      const wireHex = isBase64 ? bytesToHex(base64ToBytes(wire)) : wire;
      expect(wireHex.length, name).toBe(wireLen * 2);
      expect(embeddedIvHex(wireHex), name).not.toBe(bytesToHex(IV));
      expect(bytesToUtf8(SM4Util.decryptGcm(KEY, wire)), name).toBe(text);
    }
  });

  test('encryptGcm with an empty Uint8Array iv and a non-empty AAD succeeds', () => {
    // Guards the parameter positions too: slot 3 is `iv`, slot 4 is `aad`, so an
    // empty IV must not swallow (or be confused with) the real AAD.
    const ct = SM4Util.encryptGcm(KEY, pt, new Uint8Array(0), aad);
    expect(ct.length).toBe(wireLen * 2);
    expect(embeddedIvHex(ct)).not.toBe(bytesToHex(IV));
    expect(bytesToUtf8(SM4Util.decryptGcm(KEY, ct, aad))).toBe(text);
    // The AAD is still authenticated: without it the payload must not open.
    expect(() => SM4Util.decryptGcm(KEY, ct)).toThrow(/authentication failed/);
    expect(() => SM4Util.decryptGcm(KEY, ct, new Uint8Array(0))).toThrow(/authentication failed/);
  });
});

describe('SM4 GCM 1.9.0 — the empty AAD is not shared mutable module state', () => {
  const pt = utf8ToBytes('empty aad is not shared');
  const baseline = SM4Util.encryptGcm(KEY, pt, IV); // fixed IV ⇒ byte comparison works

  test('the module exposes no AAD buffer, so there is nothing an outsider could rewrite', () => {
    expect('EMPTY_AAD' in SM4Module).toBe(false);
    const exportedByteBuffers = Object.values(SM4Module as unknown as Record<string, unknown>).filter(
      (value) => value instanceof Uint8Array
    );
    expect(exportedByteBuffers).toHaveLength(0);
  });

  test('no poisoning path: every "no AAD" call stays byte-identical, caller buffers are never aliased', () => {
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV)).toBe(baseline);

    // A caller-owned empty buffer is read once per call; the library keeps no
    // reference to it, and rewriting it afterwards changes nothing.
    const callerEmpty = new Uint8Array(0);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, callerEmpty)).toBe(baseline);
    callerEmpty[0] = 0xff; // out-of-range write on a 0-length view: ignored
    expect(callerEmpty.byteLength).toBe(0);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, callerEmpty)).toBe(baseline);

    // 100 repeated empty-AAD calls: no drift, i.e. no accumulating shared state.
    for (let i = 0; i < 100; i++) {
      expect(SM4Util.encryptGcmWithAad(KEY, pt, IV)).toBe(baseline);
      expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, null)).toBe(baseline);
      expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, new Uint8Array(0))).toBe(baseline);
    }
  });

  test('immutability does not rely on Object.freeze (which cannot lock typed-array elements)', () => {
    // Object.freeze on a typed array that owns elements throws, so "freeze the
    // shared empty buffer" is not a workable lock; the module uses "no shared
    // buffer" instead, and a frozen empty view behaves like any other empty AAD.
    expect(() => Object.freeze(new Uint8Array(1))).toThrow(TypeError);
    const frozenEmpty = Object.freeze(new Uint8Array(0)) as unknown as Uint8Array;
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV, frozenEmpty)).toBe(baseline);
    expect(SM4Util.encryptGcmWithAad(KEY, pt, IV)).toBe(baseline);
  });
});