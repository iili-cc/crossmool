import { describe, expect, test } from 'vitest';
import {
  SM4Util,
  generateCbcIv,
  encryptCbc,
  encryptCbcHex,
  decryptCbc,
  decryptCbcToBytes,
  encryptEcb,
  encryptEcbHex,
  decryptEcb,
  decryptEcbToBytes
} from '../src/SM4Util';
import { bytesToHex, hexToBytes, utf8ToBytes, bytesToUtf8 } from '../src/utils/encoding';

// 向量来自 testcase/sm4-modes/vectors.json（C 参考实现生成，8 语言必须逐字节复现）
// 规范：userdoc/sm4-cbc-ecb-spec.md
const KEY_HEX = '0123456789abcdeffedcba9876543210';
const IV_HEX = '000102030405060708090a0b0c0d0e0f';

// GB/T 32907-2016 附录 A 单块标准向量（不依赖任何实现产物）
const GB_STANDARD_CIPHER_BLOCK = '681edf34d206965e86b3e94f536e4246';

const VECTORS = [
  {
    id: 'ecb_16b',
    mode: 'ecb' as const,
    plainHex: '0123456789abcdeffedcba9876543210',
    cipherHex: '681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2'
  },
  {
    id: 'cbc_16b',
    mode: 'cbc' as const,
    plainHex: '0123456789abcdeffedcba9876543210',
    cipherHex:
      '000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae'
  },
  {
    id: 'cbc_utf8',
    mode: 'cbc' as const,
    plainText: 'hello 国密 CBC',
    plainHex: '68656c6c6f20e59bbde5af8620434243',
    cipherHex:
      '000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299'
  },
  {
    id: 'ecb_empty',
    mode: 'ecb' as const,
    plainHex: '',
    cipherHex: '002a8a4efa863ccad024ac0300bb40d2'
  }
];

function plainBytesOf(vector: (typeof VECTORS)[number]): Uint8Array {
  if (vector.plainHex === '') return new Uint8Array(0);
  return vector.plainText ? utf8ToBytes(vector.plainText) : hexToBytes(vector.plainHex);
}

// 单独成函数，避免 TypeScript 按字面量收窄 mode 后把分支判成死代码
function isEcb(vector: { mode: 'ecb' | 'cbc' }): boolean {
  return vector.mode === 'ecb';
}

describe('SM4-ECB / SM4-CBC 向量（vectors.json 逐字节复现）', () => {
  test('GB/T 32907 标准单块向量是 ecb_16b 的首块', () => {
    const ecb16 = VECTORS.find((v) => v.id === 'ecb_16b')!;
    expect(ecb16.cipherHex.slice(0, 32)).toBe(GB_STANDARD_CIPHER_BLOCK);
  });

  for (const vector of VECTORS) {
    test(`${vector.id} 加密得到规范中的 cipherHex`, () => {
      const plain = plainBytesOf(vector);
      const cipherHex =
        vector.mode === 'ecb'
          ? encryptEcb(KEY_HEX, plain)
          : encryptCbc(KEY_HEX, plain, IV_HEX);
      expect(cipherHex).toBe(vector.cipherHex);
      // 文本形态入参必须与字节形态等价（同一 UTF-8 编码）
      if (vector.plainText !== undefined) {
        expect(isEcb(vector) ? encryptEcb(KEY_HEX, vector.plainText) : encryptCbc(KEY_HEX, vector.plainText, IV_HEX)).toBe(
          vector.cipherHex
        );
      }
    });

    test(`${vector.id} 解密还原原始字节与文本`, () => {
      const plainBytes = plainBytesOf(vector);
      const decrypted =
        vector.mode === 'ecb'
          ? decryptEcbToBytes(KEY_HEX, vector.cipherHex)
          : decryptCbcToBytes(KEY_HEX, vector.cipherHex);
      expect(bytesToHex(decrypted)).toBe(bytesToHex(plainBytes));
      if (vector.plainText !== undefined) {
        expect(isEcb(vector) ? decryptEcb(KEY_HEX, vector.cipherHex) : decryptCbc(KEY_HEX, vector.cipherHex)).toBe(
          vector.plainText
        );
      }
    });

    test(`${vector.id} 缺省 IV 的 CBC 加密同样可解密（仅 CBC）`, () => {
      if (vector.mode !== 'cbc') return;
      const plain = plainBytesOf(vector);
      const randomIvCipher = encryptCbc(KEY_HEX, plain);
      // 随机 IV 前缀 16 字节，其后密文体量与固定 IV 用例一致
      expect(randomIvCipher.length).toBe(vector.cipherHex.length);
      expect(bytesToHex(decryptCbcToBytes(KEY_HEX, randomIvCipher))).toBe(bytesToHex(plain));
    });
  }

  test('ECB 是确定性输出（同 key + 明文 → 同密文）', () => {
    const plain = utf8ToBytes('deterministic');
    expect(encryptEcb(KEY_HEX, plain)).toBe(encryptEcb(KEY_HEX, plain));
    expect(encryptEcbHex(KEY_HEX, plain)).toBe(encryptEcb(KEY_HEX, plain));
  });

  test('空明文合法：恰好一个 PKCS#7 填充块', () => {
    expect(encryptEcb(KEY_HEX, new Uint8Array(0))).toBe('002a8a4efa863ccad024ac0300bb40d2');
    expect(decryptEcbToBytes(KEY_HEX, encryptEcb(KEY_HEX, new Uint8Array(0))).length).toBe(0);
    expect(decryptEcb(KEY_HEX, encryptEcb(KEY_HEX, ''))).toBe('');
  });

  test('整块明文末尾追加完整的 0x10 填充块（密文 32 字节）', () => {
    const cipherHex = encryptEcb(KEY_HEX, hexToBytes(KEY_HEX));
    expect(cipherHex.length).toBe(64);
    expect(hexToBytes(cipherHex).length).toBe(32);
  });

  test('UTF-8 文本进、字符串出', () => {
    const cipherHex = encryptCbc(KEY_HEX, 'hello 国密 CBC');
    expect(decryptCbc(KEY_HEX, cipherHex)).toBe('hello 国密 CBC');
    expect(decryptEcb(KEY_HEX, encryptEcb(KEY_HEX, '国密 ECB 中文'))).toBe('国密 ECB 中文');
  });

  test('key 支持 Uint8Array 与 Hex 字符串两种形态', () => {
    const keyBytes = hexToBytes(KEY_HEX);
    const plain = utf8ToBytes('same key, two forms');
    expect(encryptEcb(keyBytes, plain)).toBe(encryptEcb(KEY_HEX, plain));
    expect(decryptEcbToBytes(KEY_HEX, encryptEcb(keyBytes, plain))).toEqual(plain);
  });

  test('CBC 解密也可从 Uint8Array 形态的 key 还原', () => {
    const cipherHex = encryptCbcHex(hexToBytes(KEY_HEX), 'bytes key', IV_HEX);
    expect(decryptCbc(hexToBytes(KEY_HEX), cipherHex)).toBe('bytes key');
  });

  test('generateCbcIv 返回 16 字节随机 IV', () => {
    const a = generateCbcIv();
    const b = generateCbcIv();
    expect(a.length).toBe(16);
    expect(b.length).toBe(16);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });

  test('两次随机 IV 的 CBC 加密结果不同，但都能解密', () => {
    const plain = 'random iv payload';
    const first = encryptCbc(KEY_HEX, plain);
    const second = encryptCbc(KEY_HEX, plain);
    expect(first).not.toBe(second);
    expect(decryptCbc(KEY_HEX, first)).toBe(plain);
    expect(decryptCbc(KEY_HEX, second)).toBe(plain);
  });

  test('显式 IV 的 CBC 加密是确定性的', () => {
    const plain = utf8ToBytes('fixed iv');
    expect(encryptCbc(KEY_HEX, plain, IV_HEX)).toBe(encryptCbc(KEY_HEX, plain, hexToBytes(IV_HEX)));
    expect(encryptCbcHex(KEY_HEX, plain, IV_HEX)).toBe(encryptCbc(KEY_HEX, plain, IV_HEX));
  });
});

describe('SM4-ECB / SM4-CBC 负向用例（vectors.json negativeCases）', () => {
  test('ecb_bad_padding：填充非法必须抛错，不返回明文', () => {
    const badCipher = '681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3';
    expect(() => decryptEcbToBytes(KEY_HEX, badCipher)).toThrow(/padding/i);
    expect(() => decryptEcb(KEY_HEX, badCipher)).toThrow(/padding/i);
  });

  test('cbc_short：密文短于一个 IV + 一个整块必须抛错', () => {
    expect(() => decryptCbcToBytes(KEY_HEX, '00112233')).toThrow(/ciphertext|IV/i);
    expect(() => decryptCbc(KEY_HEX, '00112233')).toThrow(/ciphertext|IV/i);
  });

  test('cbc 长度不是整块时必须抛错', () => {
    const oneIvOnly = IV_HEX; // 只有 IV，没有密文块
    expect(() => decryptCbcToBytes(KEY_HEX, oneIvOnly)).toThrow(/ciphertext|IV/i);
    const ivPlusHalfBlock = IV_HEX + '0011223344556677';
    expect(() => decryptCbcToBytes(KEY_HEX, ivPlusHalfBlock)).toThrow(/ciphertext|IV/i);
  });

  test('ecb 密文长度非法必须抛错', () => {
    expect(() => decryptEcbToBytes(KEY_HEX, '')).toThrow(/Invalid hex string|ECB ciphertext/i);
    expect(() => decryptEcbToBytes(KEY_HEX, '00112233')).toThrow(/ECB ciphertext/i);
    expect(() => decryptEcbToBytes(KEY_HEX, '00'.repeat(17))).toThrow(/ECB ciphertext/i);
  });

  test('key_bad_hex：非 Hex 密钥必须抛错', () => {
    expect(() => encryptEcb('zz', hexToBytes(KEY_HEX))).toThrow(/hex or base64/i);
    expect(() => decryptEcb('zz', '002a8a4efa863ccad024ac0300bb40d2')).toThrow(/hex or base64/i);
  });

  test('key_short：密钥长度不符必须抛错，不得静默补齐或截断', () => {
    expect(() => encryptEcb('00112233', hexToBytes(KEY_HEX))).toThrow(/16 bytes/);
    expect(() => encryptCbc('00112233', hexToBytes(KEY_HEX), IV_HEX)).toThrow(/16 bytes/);
    expect(() => decryptEcbToBytes('00'.repeat(17), '002a8a4efa863ccad024ac0300bb40d2')).toThrow(/16 bytes/);
  });

  test('IV 长度非法（显式传入）必须抛错', () => {
    expect(() => encryptCbc(KEY_HEX, hexToBytes(KEY_HEX), '00112233')).toThrow(/IV must be 16 bytes/);
    expect(() => encryptCbcHex(KEY_HEX, hexToBytes(KEY_HEX), '00'.repeat(17))).toThrow(/IV must be 16 bytes/);
  });

  test('错误 key 无法解密他人密文（填充校验兜底）', () => {
    const cipherHex = encryptEcb(KEY_HEX, 'secret');
    expect(() => decryptEcb('ff'.repeat(16), cipherHex)).toThrow();
    const cbcCipher = encryptCbc(KEY_HEX, 'secret');
    expect(() => decryptCbc('ff'.repeat(16), cbcCipher)).toThrow();
  });

  test('与 GCM 互不干扰：GCM 仍可正常工作', () => {
    const cipherHex = SM4Util.encryptGcmString(KEY_HEX, 'gcm still fine');
    expect(SM4Util.decryptGcmToString(KEY_HEX, cipherHex)).toBe('gcm still fine');
    expect(bytesToUtf8(SM4Util.decryptGcm(hexToBytes(KEY_HEX), SM4Util.encryptGcmHex(hexToBytes(KEY_HEX), utf8ToBytes('x'))))).toBe('x');
  });
});