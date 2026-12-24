# crossmool

A cross-language toolkit for the Chinese national cryptographic standards **SM2** / **SM3** / **SM4**.
This is the JavaScript/TypeScript implementation, built on top of [sm-crypto-v2](https://www.npmjs.com/package/sm-crypto-v2).

The name comes from **cross [S]M [T]ool**: it lets you encrypt in one language and decrypt in
another, with a single unified data format across all supported languages (Java, Python,
JavaScript, Go, Rust, C, C++, C#).

## Features

- **SM2** — asymmetric encryption / decryption, signing / verification, combined encrypt-then-sign
- **SM3** — 256-bit hash and HMAC-SM3 message authentication
- **SM4** — symmetric encryption in GCM mode (authenticated, tamper-evident)
- **Cross-language interop** — C1C3C2 ciphertext layout, X.509 public key / PKCS#8 private key (DER),
  PEM import/export, HEX (default) and Base64 encodings
- **TypeScript-first** — full type declarations, ESM + CommonJS + IIFE (browser) builds

## Installation

```bash
npm install crossmool
```

## Quick start

```ts
import { SM2Util, SM3Util, SM4Util } from 'crossmool';

// --- SM2: encrypt / decrypt ---
const { publicKey, privateKey } = SM2Util.generateKeyPairHex();
const ciphertext = SM2Util.encryptToHex('hello 简体中文 繁體中文', publicKey);
const plaintext = SM2Util.decrypt(ciphertext, privateKey);

// --- SM2: sign / verify ---
const signature = SM2Util.signToHex(plaintext, privateKey);
const ok = SM2Util.verify(plaintext, publicKey, signature);

// --- SM3: digest + HMAC ---
const hash = SM3Util.digest(plaintext);            // 64-char HEX
const key = SM3Util.generateHmacKeyToStr();
const mac = SM3Util.hmac(plaintext, key);
const valid = SM3Util.hmacVerify(plaintext, key, mac);

// --- SM4: GCM encrypt / decrypt (key first, 1.5.0) ---
const sm4Key = SM4Util.generateKeyHex();
const sm4Cipher = SM4Util.encryptGcmString(sm4Key, plaintext);
const sm4Plain = SM4Util.decryptGcmToString(sm4Key, sm4Cipher);
```

## API overview

| Utility | Method | Description |
|---------|--------|-------------|
| `SM2Util` | `generateKeyPairHex()` / `generateKeyPairRaw()` | Generate key pair (HEX / raw DER) |
| | `encryptToHex` / `encryptToBase64` | Encrypt with public key |
| | `decrypt` | Decrypt with private key |
| | `signToHex` / `signToBase64` | Sign with private key |
| | `verify` | Verify with public key |
| | `encryptSign` / `verifyDecrypt` | Combined encrypt-then-sign |
| | `exportPublicKeyPEM` / `exportPrivateKeyPEM` / `importPublicKeyPEM` | PEM import/export |
| `SM3Util` | `digest` / `digestToHex` | SM3 hash |
| | `generateHmacKeyToStr` / `hmac` / `hmacVerify` | HMAC-SM3 |
| `SM4Util` | `generateKeyHex` / `generateKeyBase64` | Generate 128-bit key |
| | `encryptGcmString(key, plaintext)` / `decryptGcmToString(key, ciphertext)` | SM4-GCM encrypt/decrypt |
| | `encryptGcmHex` / `encryptGcmBase64` / `encryptGcmWithIv` | GCM encrypt (Hex / Base64 / explicit IV) |
| | `decryptGcm` / `decryptGcmFromHex` / `decryptGcmFromBase64` | GCM decrypt (auto-detect / Hex / Base64) |

All SM4-GCM methods take the **key first**: `(key, plaintext)` for encryption and
`(key, ciphertext)` for decryption.

## 1.5.0 变更（Breaking）

1. **SM4 参数顺序统一为 `(key, plaintext)` / `(key, ciphertext)`**（报告 R5）。
   1.4.x 的 `encryptGcm*` 是 `(plaintext, key)`、`decryptGcm*` 是 `(ciphertext, key)`，
   与其余 7 种语言相反，已经在跨语言移植中导致过实际错误。1.5.0 起：

   | 1.4.x（旧） | 1.5.0（新） |
   |-------------|-------------|
   | `encryptGcm(plaintext, key, iv?, toBase64?, aad?)` | `encryptGcm(key, plaintext, iv?, toBase64?, aad?)` |
   | `encryptGcmHex(plaintext, key, iv?, aad?)` | `encryptGcmHex(key, plaintext, iv?, aad?)` |
   | `encryptGcmBase64(plaintext, key, iv?, aad?)` | `encryptGcmBase64(key, plaintext, iv?, aad?)` |
   | `encryptGcmString(plainText, key, iv?, toBase64?, aad?)` | `encryptGcmString(key, plainText, iv?, toBase64?, aad?)` |
   | `decryptGcm(ciphertext, key, aad?)` | `decryptGcm(key, ciphertext, aad?)` |
   | `decryptGcmFromHex(ciphertext, key, aad?)` | `decryptGcmFromHex(key, ciphertext, aad?)` |
   | `decryptGcmToString(ciphertext, key, aad?)` | `decryptGcmToString(key, ciphertext, aad?)` |

   旧调用不会静默算出错误结果：参数顺序传反时，第一个参数不满足 16 字节密钥长度，
   会直接抛出 `SM4 key must be 16 bytes (128 bits)`。**升级必须逐个检查调用点。**

   新增 `encryptGcmWithIv(key, plaintext, iv, aad?)`（始终返回 Hex），用于固定 IV 的
   跨语言对拍；生产环境仍需每个密钥使用唯一 IV。新增 `decryptGcmFromBase64(key, ciphertext, aad?)`。

2. **SM2 加密拒绝空明文**。`encryptToHex` / `encryptToBase64` / `encryptToBytes` /
   `encrypt` / `encryptSign` 遇到空字符串或零长度字节数组时抛出
   `SM2 plaintext must not be empty`，与其余语言一致。**签名空消息不拦截**，
   `sign*` / `verify` 对空消息依旧可用。

## Cross-language interoperability

Data formats are unified across all 8 language implementations:

- SM2 public key: X.509 (DER), private key: PKCS#8 (DER)
- SM2 ciphertext: `C1C3C2` layout
- SM4: GCM mode only (IV 12 bytes, tag 128 bits)
- Output: HEX by default, Base64 optional

For the full function-by-function specification, see
[`userdoc/public_function_specification.md`](../../userdoc/public_function_specification.md).

## 安全边界（1.5.0）

本库是**纯 JavaScript/TypeScript 运行时实现**，其安全能力有明确边界：

- **无法保证密钥内存擦除。** JS 没有可控的零化原语：`Uint8Array` 一旦被 GC 判定不可达，
  回收时机由引擎决定；`string` 不可变，密钥/明文/签名的十六进制与 Base64 表示会作为
  字符串在堆上长期驻留（实习字符串、内部化副本、JIT 常量池都可能延长生命周期）。
  `fill(0)` 只能擦除当前持有者，无法擦除引擎或第三方库产生的副本。
- **堆内密钥可被同源脚本或内存转储读取。** 同源（甚至同进程）脚本、浏览器扩展、
  DevTools 堆快照、Node.js `--inspect` 与 core dump 都可能取到驻留的密钥材料；
  本库不提供也不打算提供针对这些攻击面的防护。
- **不适用于对密钥驻留有强要求的场景。** 若合规要求密钥不可导出、用后即焚或
  具备物理隔离，应把密钥放在 **HSM / KMS / 后端服务**，JS 侧只持有短期句柄或
  经后端代理解密后的结果，不要把长期密钥交给浏览器/Node 进程。
- **不要把密钥写进 `localStorage` / `sessionStorage` / Cookie / 日志 / 上报。**
  本库不会打印密钥、明文或签名；示例与调试代码同样不得输出这些值。错误信息只包含
  格式/长度/完整性结论，但仍应避免把密文与密钥一起写进日志。
- **`sm-crypto-v2` 版本锁定策略。** `sm-crypto-v2` 是唯一底层依赖，密码学实现细节
  直接影响全部输出向量：`package.json` 中的依赖范围只能收紧不能放宽，
  `package-lock.json` 是权威锁定文件，CI 与发布一律使用 `npm ci`（不要 `npm install`
  就地漂移）。**任何 `sm-crypto-v2` 升级都必须重跑 `npm test` 与
  `testcase/interop-150/interop_js.mjs` 互探针，并与其它语言 ref 交叉验证后再发布。**
  提交到仓库的 `dist/` 必须由同一把锁文件构建产出。

## Requirements

- Node.js 22 or newer

## License

[LGPL-3.0](./LICENSE)
