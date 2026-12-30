import { describe, expect, test } from 'vitest';
import { Seal, type SealOpts } from '../src/seal';
import { Seal as SealFromIndex } from '../src/index';
import { SM2Util } from '../src/SM2Util';
import { SM4Util } from '../src/SM4Util';
import { base64ToBytes, bytesToBase64, hexToBytes } from '../src/utils/encoding';

// ────────────────────────────────────────────────────────────────────────────
// Seal 傻瓜门面契约测试（userdoc/1.10.0-seal-facade-contract.md）
// §5 固定向量逐字断言 + §6 全部 12 条行为项 + §4 B-1..B-10。
// 向量来自契约正文，任何语言都必须逐字节相等——这里不做自洽性校验。
// ────────────────────────────────────────────────────────────────────────────

const KEY = '00112233445566778899aabbccddeeff';
const IV = '000102030405060708090a0b';
const PLAIN = 'crossmool facade 1.10';
const AAD = 'orderId=123';
const SM4KEY_HMAC = '00112233445566778899aabbccddeeff';

const VEC_NO_AAD =
  '000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d';
const VEC_WITH_AAD =
  '000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd';
const VEC_DIGEST = 'add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb';
const VEC_HMAC = '2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360';

const HEX_RE = /^[0-9a-f]+$/;
const BOGUS_PUB = `04${'11'.repeat(64)}`;

function randomKeyPair(): { publicKey: string; privateKey: string } {
  const kp = SM2Util.generateKeyPairHex();
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

describe('§5 固定向量（8 语言逐字节相等）', () => {
  // 1. 无 AAD 的 encrypt 逐字节相等
  test('1. encrypt(PLAIN, KEY, iv=IV) 等于契约向量', () => {
    expect(Seal.encrypt(PLAIN, KEY, { iv: IV })).toBe(VEC_NO_AAD);
  });

  // 2. 带 AAD 的 encrypt 逐字节相等
  test('2. encrypt(PLAIN, KEY, iv=IV, aad=AAD) 等于契约向量', () => {
    expect(Seal.encrypt(PLAIN, KEY, { iv: IV, aad: AAD })).toBe(VEC_WITH_AAD);
  });

  // 3. digest 相等
  test('3. digest(PLAIN) 等于契约向量', () => {
    expect(Seal.digest(PLAIN)).toBe(VEC_DIGEST);
  });

  // 4. hmac 相等
  test('4. hmac(PLAIN, SM4KEY_HMAC) 等于契约向量', () => {
    expect(Seal.hmac(PLAIN, SM4KEY_HMAC)).toBe(VEC_HMAC);
  });
});

describe('§6 行为项 5-12', () => {
  // 5. 省略 iv → 随机，两次结果不同，且都能解密回原文
  test('5. 省略 iv 时两次密文不同（随机 12 字节 IV），且都能 decrypt 回原文', () => {
    const a = Seal.encrypt(PLAIN, KEY);
    const b = Seal.encrypt(PLAIN, KEY);
    expect(a).not.toBe(b);
    expect(a).not.toBe(VEC_NO_AAD);
    expect(a.length).toBe(VEC_NO_AAD.length);
    expect(Seal.decrypt(a, KEY)).toBe(PLAIN);
    expect(Seal.decrypt(b, KEY)).toBe(PLAIN);
  });

  // 6. decrypt 自动识别 Base64 输入
  test('6. decrypt 自动识别 Base64 输入（无需声明 encoding）', () => {
    const wireBase64 = bytesToBase64(hexToBytes(VEC_NO_AAD));
    expect(wireBase64).not.toBe(VEC_NO_AAD);
    expect(Seal.decrypt(wireBase64, KEY)).toBe(PLAIN);

    const base64WithAad = bytesToBase64(hexToBytes(VEC_WITH_AAD));
    expect(Seal.decrypt(base64WithAad, KEY, { aad: AAD })).toBe(PLAIN);
    expect(base64ToBytes(wireBase64).length).toBe(hexToBytes(VEC_NO_AAD).length);
  });

  // 7. AAD 不匹配 → 报错（B-8）
  test('7. AAD 不匹配或缺失 → 认证失败报错，绝不返回乱码（B-8）', () => {
    expect(() => Seal.decrypt(VEC_WITH_AAD, KEY)).toThrow(Error);
    expect(() => Seal.decrypt(VEC_WITH_AAD, KEY, { aad: 'orderId=999' })).toThrow(Error);
    expect(() => Seal.decrypt(VEC_NO_AAD, KEY, { aad: AAD })).toThrow(Error);
    expect(Seal.decrypt(VEC_WITH_AAD, KEY, { aad: AAD })).toBe(PLAIN);
  });

  // 8. key 非法 → 入参错误（B-1）
  test('8. key 非 32 位 Hex → TypeError（B-1）', () => {
    const badKeys = [
      '',
      '00112233445566778899aabbccddeef', // 31 位
      '00112233445566778899aabbccddeeff0', // 33 位
      '00112233445566778899aabbccddeeZZ', // 非 Hex
      'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz'
    ];
    for (const bad of badKeys) {
      expect(() => Seal.encrypt(PLAIN, bad)).toThrow(TypeError);
      expect(() => Seal.decrypt(VEC_NO_AAD, bad)).toThrow(TypeError);
      expect(() => Seal.hmac(PLAIN, bad)).toThrow(TypeError);
    }
    expect(() => Seal.encrypt(PLAIN, 42 as unknown as string)).toThrow(TypeError);
  });

  // 9. iv 长度错 → 入参错误（B-2）
  test('9. opts.iv 非 24 位 Hex → TypeError（B-2）', () => {
    const badIv: SealOpts[] = [
      { iv: '000102030405060708090a' }, // 11 字节
      { iv: '000102030405060708090a0b0c' }, // 13 字节
      { iv: '000102030405060708090a0' }, // 奇数长度
      { iv: '000102030405060708090z0b' } // 非 Hex
    ];
    for (const opts of badIv) {
      expect(() => Seal.encrypt(PLAIN, KEY, opts)).toThrow(TypeError);
    }
    // 空 iv 等价于省略 → 随机
    expect(Seal.decrypt(Seal.encrypt(PLAIN, KEY, { iv: '' }), KEY)).toBe(PLAIN);
    // encoding 只允许 hex / base64
    expect(() => Seal.encrypt(PLAIN, KEY, { encoding: 'utf8' as unknown as 'hex' })).toThrow(TypeError);
  });

  // 10. 空明文往返（B-3）
  test('10. 空明文往返仍得到空串（B-3）', () => {
    const sealed = Seal.encrypt('', KEY, { iv: IV });
    // 线格式：IV(12) + CT(0) + Tag(16) = 28 字节 = 56 hex
    expect(sealed.length).toBe(56);
    expect(sealed.startsWith(IV)).toBe(true);
    expect(Seal.decrypt(sealed, KEY)).toBe('');
    const sealedAad = Seal.encrypt('', KEY, { iv: IV, aad: AAD });
    expect(Seal.decrypt(sealedAad, KEY, { aad: AAD })).toBe('');
  });

  // 11. verify 篡改签名 → false（B-7）
  test('11. verify 签名无效返回 false，格式非法才抛 TypeError（B-7）', () => {
    const { publicKey, privateKey } = randomKeyPair();
    const signature = Seal.sign(PLAIN, privateKey);
    expect(Seal.verify(PLAIN, signature, publicKey)).toBe(true);
    expect(Seal.verify('', signature, publicKey)).toBe(false);

    // 非 Hex / 长度不符 → 入参错误，而不是 false
    expect(() => Seal.verify(PLAIN, 'zz'.repeat(70), publicKey)).toThrow(TypeError);
    expect(() => Seal.verify(PLAIN, 'aabb', publicKey)).toThrow(TypeError);
    expect(() => Seal.verify(PLAIN, signature, 'abcd')).toThrow(TypeError);
  });

  // 12. keygen 输出 32 位小写 Hex，两次不同
  test('12. keygen 输出 32 位小写 Hex，两次调用不相同', () => {
    const a = Seal.keygen();
    const b = Seal.keygen();
    expect(a).toMatch(HEX_RE);
    expect(a.length).toBe(32);
    expect(a).toBe(a.toLowerCase());
    expect(a).not.toBe(b);
    // keygen 输出可直接互喂 encrypt / hmac（B-5）
    expect(Seal.decrypt(Seal.encrypt(PLAIN, a), a)).toBe(PLAIN);
    expect(Seal.hmac(PLAIN, a)).toMatch(HEX_RE);
  });
});

describe('§3 形态：7 个入口同构 + §5 SM2 验签要求', () => {
  test('Seal 对象与 7 个具名导出同构，且 index.ts 同时导出', () => {
    expect(Object.keys(Seal)).toEqual([
      'keygen',
      'encrypt',
      'decrypt',
      'digest',
      'hmac',
      'sign',
      'verify'
    ]);
    for (const name of ['keygen', 'encrypt', 'decrypt', 'digest', 'hmac', 'sign', 'verify'] as const) {
      expect(typeof Seal[name]).toBe('function');
    }
    expect(SealFromIndex.digest(PLAIN)).toBe(VEC_DIGEST);
    expect(SealFromIndex.encrypt(PLAIN, KEY, { iv: IV })).toBe(VEC_NO_AAD);
  });

  test('sign/verify：自签自验 true、篡改任一 hex 字符 false、错误公钥 false', () => {
    const { publicKey, privateKey } = randomKeyPair();

    const signature = Seal.sign(PLAIN, privateKey);
    expect(signature).toMatch(HEX_RE);
    // 契约 §2：DER 编码 Hex，长度 140~144
    expect(signature.length).toBeGreaterThanOrEqual(140);
    expect(signature.length).toBeLessThanOrEqual(144);
    expect(Seal.verify(PLAIN, signature, publicKey)).toBe(true);

    // 篡改任一 hex 字符 → false（换成另一个仍合法的 hex 字符，长度不变）
    const idx = signature.length - 1;
    const original = signature[idx]!;
    const replacement = original === '0' ? '1' : '0';
    const tampered = signature.slice(0, idx) + replacement + signature.slice(idx + 1);
    expect(Seal.verify(PLAIN, tampered, publicKey)).toBe(false);

    // 错误公钥 → false
    const other = randomKeyPair();
    expect(Seal.verify(PLAIN, signature, other.publicKey)).toBe(false);

    // 数据被改 → false
    expect(Seal.verify(`${PLAIN}x`, signature, publicKey)).toBe(false);
  });
});

describe('§4 B-9 / B-10 与编码开关', () => {
  test('B-10：所有输出为小写 Hex、无分隔、无前缀', () => {
    const sealed = Seal.encrypt(PLAIN, KEY, { iv: IV, aad: AAD });
    for (const out of [sealed, Seal.digest(PLAIN), Seal.hmac(PLAIN, KEY), Seal.keygen()]) {
      expect(out).toMatch(HEX_RE);
    }
    expect(sealed.startsWith('0x')).toBe(false);
  });

  test('encoding=base64 时 encrypt 输出 Base64，decrypt 仍可解开', () => {
    const sealedB64 = Seal.encrypt(PLAIN, KEY, { iv: IV, encoding: 'base64' });
    expect(sealedB64).toBe(bytesToBase64(hexToBytes(VEC_NO_AAD)));
    expect(Seal.decrypt(sealedB64, KEY)).toBe(PLAIN);
  });

  test('B-9：明文不是合法 UTF-8 时 decrypt 报错，不静默替换', () => {
    // 用底层 API 加密非法 UTF-8 字节 0xff 0xfe，再走门面 decrypt
    const wire = SM4Util.encryptGcmHex(hexToBytes(KEY), new Uint8Array([0xff, 0xfe]), hexToBytes(IV));
    expect(() => Seal.decrypt(wire, KEY)).toThrow(Error);
    expect(() => Seal.decrypt(wire, KEY)).toThrow(/UTF-8/);
  });

  test('B-4：digest/hmac/sign 接受空字符串', () => {
    // SM3("") 的公开标准值
    expect(Seal.digest('')).toBe(
      '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b'
    );
    expect(Seal.hmac('', KEY)).toMatch(HEX_RE);

    const { publicKey, privateKey } = randomKeyPair();
    const sig = Seal.sign('', privateKey);
    expect(Seal.verify('', sig, publicKey)).toBe(true);
  });

  test('B-6：verify 接受 130 位 Hex（04‖X‖Y）公钥；sign 拒绝非 64 位 Hex 私钥', () => {
    const { publicKey, privateKey } = randomKeyPair();
    expect(publicKey.length).toBe(130);
    const sig = Seal.sign(PLAIN, privateKey);
    expect(Seal.verify(PLAIN, sig, publicKey)).toBe(true);

    // 大小写不敏感（输入宽容、输出严格小写）
    expect(Seal.verify(PLAIN, sig.toUpperCase(), publicKey.toUpperCase())).toBe(true);

    for (const badPriv of ['', 'aa', 'zz'.repeat(32), 'aa'.repeat(33)]) {
      expect(() => Seal.sign(PLAIN, badPriv)).toThrow(TypeError);
    }
    expect(Seal.verify(PLAIN, sig, BOGUS_PUB)).toBe(false);
  });
});