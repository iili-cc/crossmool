# crossmool

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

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

> **1.9.3 (current)**: **no code change on the JavaScript / TypeScript side.** `package.json`'s `version` moves `1.9.2` → `1.9.3`; every exported name, function signature, argument order, error message and wire format is identical to 1.9.2, so no calling code changes and no interop re-run is needed. The substance of 1.9.3 lands in C (two fail-open verify functions deleted), C++ (a build without GmSSL is now a compile-time `#error`) and C# (string-key entry points). The 1.9.2 empty-IV rule (`new Uint8Array(0)` = random 12-byte IV) stays as documented. Test count is still **149** (`npx vitest run`); it was re-run for 1.9.3: 149 passed in 4 test files.

> **1.9.2 (superseded banner, rule still in force)**: the empty-IV rule below still holds on 1.9.3; only the version number moved.

> **1.9.2 (historical)**: one behaviour change and a dev-toolchain upgrade. An **empty** `Uint8Array` (`new Uint8Array(0)`) IV now means "generate a random 12-byte IV" in the whole GCM family, matching omitted / `undefined` / `null`; 1.9.1 and earlier threw on an empty array. A non-empty IV that is not 12 bytes still throws `GCM IV must be 12 bytes`, and the wire format `Hex|Base64(IV[12]‖CT‖Tag[16])` is unchanged. Dev tooling: `vitest` 2.1.9 → 5.1.2 with a transitive `esbuild` override to 0.28.2 (`npm audit` reports 0 vulnerabilities). The `dist/` + lockfile discipline below is unchanged.

## 1.9.3 changes (JavaScript / TypeScript: none)

Version bump only: `version` in `package.json` is `1.9.3`. Runtime dependencies (`sm-crypto-v2`, exact pin) and the dev toolchain (`vitest` 5.1.2, `esbuild` override 0.28.2) are untouched, so `dist/` output vectors are unchanged.

## 1.9.2 changes (empty IV = random IV + dev-toolchain upgrade)

1.9.2 leaves every function name, argument order, exported type and wire format from 1.9.1 alone.

1. **An empty IV array means "random IV" (behaviour change).** In the GCM family —
   `SM4Util.encryptGcm`, `encryptGcmWithIv`, `encryptGcmHex`, `encryptGcmBase64`,
   `encryptGcmString`, `encryptGcmWithAad`, `encryptGcmWithAadHex`, `encryptGcmWithAadBase64`,
   `encryptGcmStringWithAad` and `encryptGcmStringWithAadBase64` (all of them delegate to
   `encryptGcm`, which normalises the IV once) —
   `new Uint8Array(0)` is treated exactly like omitting the argument / `undefined` / `null`:
   the library generates a random 12-byte IV. 1.9.1 and earlier threw
   `GCM IV must be 12 bytes` for a zero-length array, so "read an optional env/config IV and
   pass it straight through" behaviour is now uniform across the eight languages.
   A supplied non-empty IV of any length other than 12 bytes still throws the same error text.

2. **Nothing else moves on the API.** `aad` stays the 4th parameter, the wire format stays
   `Hex|Base64(IV[12]‖CT‖Tag[16])`, `iv` stays `Uint8Array | null`, and Hex/Base64 output is
   byte-identical for the same key/IV/plaintext/aad.

3. **Dev toolchain.** `vitest` 2.1.9 → 5.1.2, plus a `package.json` `overrides` entry pinning
   the transitive `esbuild` to 0.28.2 (`npm audit`: 0 vulnerabilities; audit trail in
   [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)). Runtime dependencies are
   unchanged: `sm-crypto-v2` keeps its exact pin, so `dist/` output vectors are unaffected.
   Test count: **149** (`npm test`).

## 1.9.0 changes (`iv` accepts `null`; signature-identical otherwise)

1.9.0 leaves every function name, argument order, return type and wire format from 1.8.0
alone. One typing/behavior change:

1. **`iv` is `Uint8Array | null` across the whole GCM family** — `encryptGcm`,
   `encryptGcmHex`, `encryptGcmBase64`, `encryptGcmString`, `encryptGcmWithAad`,
   `encryptGcmWithAadHex`, `encryptGcmWithAadBase64`. Passing `null` is now exactly
   equivalent to omitting the argument: the library generates a random 12-byte IV. Before,
   TypeScript rejected `null` at compile time (and a JS caller passing `null` by accident hit
   the length check). It matters in practice because `null` is what you get from reading an
   optional config/env value — `encryptGcm(key, plain, cfg.iv ?? null)` now type-checks and
   behaves as "pick a random IV".
2. **Nothing else moves.** A supplied IV that is not 12 bytes still throws the same error
   text, `GCM IV must be 12 bytes`; the wire format is still `Hex|Base64(IV[12]‖CT‖Tag[16])`,
   and `aad` stays the 4th parameter.
3. SM4-GCM keeps **AAD off by default** — see the AAD section below; decision rules live in
   `userdoc/public_function_specification.md` §2.5, and per-entry call samples for all eight
   languages in `userdoc/sm4-gcm-call-samples.md`.
4. Measured test count for this release: **147** (`npm test`).

## 1.8.0 argument order (breaking change)

1.8.0 makes all eight languages use one argument order: **key first, data second, then
IV / signature / AAD, then encoding flags**. Function names, signatures' arity, return
types, thrown errors and wire formats are unchanged.

| Old call (1.7.x) | New call (1.8.0) |
|---|---|
| `SM2Util.encryptToHex(content, publicKey)` | `SM2Util.encryptToHex(publicKey, content)` |
| `SM2Util.decrypt(ciphertext, privateKey)` | `SM2Util.decrypt(privateKey, ciphertext)` |
| `SM2Util.signToHex(content, privateKey)` | `SM2Util.signToHex(privateKey, content)` |
| `SM2Util.verify(content, publicKey, signature)` | `SM2Util.verify(publicKey, content, signature)` |
| `SM2Util.encryptSign(content, encPublicKey, signPrivateKey)` | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content)` |
| `SM2Util.verifyDecrypt(ciphertext, signature, signPublicKey, decPrivateKey)` | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` |
| `SM3Util.hmac(data, key)` | `SM3Util.hmac(key, data)` |
| `SM3Util.hmacVerify(data, key, received)` | `SM3Util.hmacVerify(key, data, received)` |
| `SM4Util.encryptCbc(plain, key[, iv])` | `SM4Util.encryptCbc(key, plain[, iv])` |
| `SM4Util.decryptCbc(cipherHex, key)` | `SM4Util.decryptCbc(key, cipherHex)` |
| `SM4Util.encryptEcbHex(plain, key)` / `decryptEcb(cipherHex, key)` | `SM4Util.encryptEcbHex(key, plain)` / `decryptEcb(key, cipherHex)` |

> ⚠️ **Adjacent parameters of the same type can be swapped and still compile.** Every
> signature above is `(string, string)` or `(Uint8Array, Uint8Array)`; `tsc` reports
> nothing and `eslint` reports nothing, so a swapped call silently produces wrong data.
> Check every call site by hand before upgrading.
>
> Full cross-language migration table: [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md);
> canonical spec: [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md).

## Installation

```bash
npm install crossmool@1.9.3
```

## Quick start

```ts
import { SM2Util, SM3Util, SM4Util } from 'crossmool';

// --- SM2: encrypt / decrypt (key first) ---
const { publicKey, privateKey } = SM2Util.generateKeyPairHex();
const ciphertext = SM2Util.encryptToHex(publicKey, 'hello 简体中文 繁體中文');
const plaintext = SM2Util.decrypt(privateKey, ciphertext);

// --- SM2: sign / verify - (key, content, signature) ---
const signature = SM2Util.signToHex(privateKey, plaintext);
const ok = SM2Util.verify(publicKey, plaintext, signature);

// --- SM3: digest + HMAC (HMAC is key-first too) ---
const hash = SM3Util.digest(plaintext);            // 64-char HEX
const key = SM3Util.generateHmacKeyToStr();
const mac = SM3Util.hmac(key, plaintext);
const valid = SM3Util.hmacVerify(key, plaintext, mac);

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
| | `encryptGcmWithAad` / `encryptGcmWithAadHex` / `encryptGcmWithAadBase64` | GCM encrypt with optional AAD (`aad` after `iv`) |
| | `decryptGcmWithAad` / `decryptGcmWithAadFromHex` / `decryptGcmWithAadFromBase64` | GCM decrypt with optional AAD |
| | `encryptGcmStringWithAad` / `encryptGcmStringWithAadBase64` / `decryptGcmToStringWithAad` | String in/out with optional AAD |

All SM4-GCM methods take the **key first**: `(key, plaintext)` for encryption and
`(key, ciphertext)` for decryption.

### SM4-GCM optional AAD (1.7.0; `aad` sits after `iv`, before `toBase64`)

`aad` (additional authenticated data) is a **trailing optional parameter** in all eight
languages: omitted / `null` / empty array means no AAD, and the output is **byte-identical** to
the equivalent call without AAD. The wire format is unchanged — `Hex|Base64(IV[12]‖CT‖Tag[16])`
— AAD only enters the tag and never the ciphertext, so it **cannot travel with the ciphertext**;
the business protocol has to agree on it separately (e.g. an `orderId` header field). A
mismatched AAD makes the tag check fail, so decryption throws instead of returning a wrong
plaintext; there is no silent fallback to empty AAD. CBC/ECB do **not** support AAD.

```typescript
// encryptGcm(key, plaintext, iv?, aad?, toBase64?) — aad is the 4th parameter
const aad = new TextEncoder().encode('orderId=20261228');
const ct = SM4Util.encryptGcmStringWithAad(keyHex, 'hello 国密', undefined, aad);
const pt = SM4Util.decryptGcmToStringWithAad(keyHex, ct, aad);
```

> `aad` must be a `Uint8Array`; anything else throws `TypeError`. Passing `null` or omitting it
> means "no AAD".

**AAD off by default.** Reach for AAD only when the context does *not* travel with the
ciphertext, can be recomputed deterministically by the receiver, and needs replay protection
or binding to the ciphertext (a header `orderId`, a protocol version). When in doubt, omit the
`aad` argument — an empty AAD is byte-identical to no AAD. Full contract:
`userdoc/public_function_specification.md` §2.5; per-entry call samples for all eight
languages: `userdoc/sm4-gcm-call-samples.md`.

**不关心 AAD 就不传**：`encryptGcm` / `encryptGcmHex` / `encryptGcmBase64` / `encryptGcmString`
（以及对应的 `decrypt*`）本来就带可选 `aad?`，直接省略第 4 个参数即可；`*WithAad` 家族也支持省略。
省略、传 `undefined`、传 `null`、传空 `Uint8Array` 四种写法在固定 IV 下**输出逐字节相同**，
因为它们都走同一条 `gcmEncryptCore` + `normalizeAad` 路径（有回归测试钉住）。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**新项目禁止使用这两个模式，一律用 SM4-GCM。** 唯一保留理由是兼容老系统：对方系统十年
前就把 `SM4/CBC/PKCS7` / `SM4/ECB/PKCS7` 固化进报文，改造成本落在不受本库控制的团队身上。
库不提供，调用方只能自己拼底层库甚至手写轮函数——填充、IV 拼接、字节序各写各的，那才是
真正的风险来源。所以：提供，但明确标死弃用。

**为什么弃用**，不是"旧"，是它们在密码学上不够用：

- **无完整性保护**：没有 MAC、没有认证标签。密文被改一位也能解出"看起来正常"的结果，
  篡改发现不了。GCM 自带 tag，这是分水岭。
- **ECB 泄漏明文结构**：相同明文块 → 相同密文块。结构化报文（金额、账号、重复字段）
  的轮廓直接留在密文里。
- **CBC 填充预言与块重排**：解密端的填充错误会成为可观测信号（padding oracle），攻击者
  可以逐字节恢复明文；密文块还能被重排、剪接、重放而不被察觉。
- PKCS#7 校验只能降低伤害（末字节 `p` 必须 `1 ≤ p ≤ 16` 且末尾 `p` 字节全等于 `p`，
  按字节全量比较、不提前返回），**不构成认证加密**。要认证就上 GCM。

**TS/JS 的弃用标注是 JSDoc `@deprecated`**（`SM4Util` 静态方法与模块级导出函数都标了）。
编辑器会把调用处划上删除线；`tsc` **不会**因此报错——它只是提示，不是编译错误；`eslint`
可以用 `deprecation/deprecation` 规则把它升级成 lint 错误拦在 CI 里。

**看到删除线不是让你加 `@ts-ignore` 就完事。** 删除线的意思是"这段代码需要有人解释为什么
还留着"：确认调用点确实是对接老系统报文 → 在调用处写清对接哪个系统、报文格式出处 →
在迁移计划里排期换 GCM。给弃用 API 套一层 `@ts-ignore` 只是把提示关掉，风险一点没减。

**契约**（细则见 [`userdoc/sm4-cbc-ecb-spec.md`](../../userdoc/sm4-cbc-ecb-spec.md)）：

- **key**：32 个十六进制字符（16 字节）或 16 字节 `Uint8Array`（字符串形态也接受 Base64，
  `Hex` 与 `Base64` 走同一解析路径）；长度不符直接抛
  `SM4 key must be 16 bytes (128 bits)`，不静默截断、不补零。
- **填充**：固定 PKCS#7，块长 16，没有选项。明文长度正好 16 的倍数时追加整块
  `0x10 × 16`；空明文合法，产生恰好一个填充块。
- **线格式**：CBC 输出 `Hex(IV[16] ‖ 密文)`（IV 前置在输出里，解密不用再传 IV）；
  ECB 输出 `Hex(密文)`，无 IV、确定性输出。
- **非法必须 throw**：填充非法、密文长度非法（CBC 少于"1 个 IV + 1 个整块"、ECB 不是 16
  的正整数倍）、显式 IV 不是 16 字节，全部抛错，**不返回部分数据、不返回空串**。

**为什么 PKCS#7 由本库自己实现，而不是交给 `sm-crypto-v2`**：底层在 `padding: 'none'`
下对非整块输入**不报错**，而是静默返回垃圾数据——例如 4 字节输入会返回 0 字节的"成功"
结果。这种失败不会出现在异常里，只会出现在对端解密后的乱码里。所以补/去填充与长度、
填充校验都由本库自己做，底层只负责纯块运算。

**示例**（1.8.0 起参数顺序统一为 `(key, plain, iv?)`，与 GCM 一致；1.7.x 是反过来的
`(plain, key, iv?)`，从旧版本或旧文档抄代码时最容易在这里静默出错）：

```ts
import { SM4Util, encryptCbcHex, encryptEcbHex } from 'crossmool';

const key = '0123456789abcdeffedcba9876543210';   // 32 hex chars = 16 bytes
const text = 'hello 国密 CBC';

// --- CBC 加密：不传 IV 时随机生成，IV 已前置在输出中 ---
const cbc = SM4Util.encryptCbc(key, text);         // Hex(IV[16] ‖ ciphertext)
const plain = SM4Util.decryptCbc(key, cbc);        // 填充非法 / 长度非法 -> throw
const bytes = SM4Util.decryptCbcToBytes(key, cbc); // 去填充后的原始字节（前 16 字节即 IV）

// --- CBC 固定 IV：只用于复现跨语言测试向量 ---
const ivHex = '000102030405060708090a0b0c0d0e0f';
const fixed = SM4Util.encryptCbcHex(key, '0123456789abcdeffedcba9876543210', ivHex);
// => '000102030405060708090a0b0c0d0e0f' + 2 个密文块，见 testcase/sm4-modes/vectors.json

// --- ECB：无 IV，同一 key + 明文 → 同一密文 ---
const ecb = SM4Util.encryptEcbHex(key, text);      // Hex(ciphertext)
const ecbText = SM4Util.decryptEcb(key, ecb);

// --- 两种调用形态等价：类静态方法与模块级具名函数是同一实现，参数顺序与返回类型相同 ---
const sameCbc = encryptCbcHex(key, '0123456789abcdeffedcba9876543210', ivHex);  // === fixed
const sameEcb = encryptEcbHex(key, text);          // === ecb
```

具名导出函数与 `SM4Util` 静态方法一一对应：

| 函数 | 签名 | 返回 |
| --- | --- | --- |
| `encryptCbc` | `(key, plain, iv?)` | `string`，`Hex(IV ‖ 密文)` |
| `encryptCbcHex` | `(key, plain, iv)`（IV 必填） | `string`，`Hex(IV ‖ 密文)` |
| `decryptCbc` | `(key, cipherHex)` | `string`，UTF-8 明文 |
| `decryptCbcToBytes` | `(key, cipherHex)` | `Uint8Array` |
| `encryptEcb` / `encryptEcbHex` | `(key, plain)` | `string`，`Hex(密文)` |
| `decryptEcb` | `(key, cipherHex)` | `string`，UTF-8 明文 |
| `decryptEcbToBytes` | `(key, cipherHex)` | `Uint8Array` |
| `generateCbcIv` | `()` | `Uint8Array`（16 字节，来自 `crypto.getRandomValues`） |

**固定 IV 只用于复现测试向量**（跨语言对拍、bug 复现）。生产环境每个 key 必须用唯一 IV，
`encryptCbc` 默认随机 IV 就是为了让你少犯错；固定 IV 复用会让相同明文产生相同密文，
等于把 ECB 的结构泄漏问题搬进 CBC。

向量与检查点：[`testcase/sm4-modes/vectors.json`](../../testcase/sm4-modes/vectors.json)
（含 GB/T 32907 附录 A 单块标准向量 `681edf34d206965e86b3e94f536e4246`、CBC/ECB 向量与
4 条负向用例）。

## 1.8.0 变更（Breaking：仅参数顺序）

1. **全语言统一参数顺序：密钥在前、数据在后、IV / 签名 / AAD 居中、编码开关垫底。**
   `SM2Util` 的 encrypt / decrypt / sign / verify / encryptSign / verifyDecrypt、
   `SM3Util.hmac*`，以及 SM4-CBC / SM4-ECB 的 9 个入口全部改为 key 在前；
   GCM 的 `aad` 明确落在 `iv` 之后、`toBase64` 之前。逐个对照见上文「1.8.0 argument order」。
2. **不变的部分**：函数名（不提供兼容别名、不加转发层）、参数个数、返回类型、抛出的错误
   （`SM4 key must be 16 bytes (128 bits)`、`SM2 plaintext must not be empty` 等）、
   `@deprecated` 标注、以及全部线格式。1.7.x 与 1.8.0 产出的密文/签名逐字节一致，互通不受影响。
3. 包版本 `1.8.0`。跨语言迁移表见
   [`userdoc/1.8.0-release-notes.md`](../../userdoc/1.8.0-release-notes.md)，规范原文见
   [`userdoc/1.9.0-canonical-api.md`](../../userdoc/1.9.0-canonical-api.md)。

## 1.6.0 变更

1. **新增 SM4-CBC / SM4-ECB 兼容模式（DEPRECATED）**，只为对接已固化
   `SM4/CBC/PKCS7` 报文的既有老系统：填充固定 PKCS#7，CBC 输出 `Hex(IV[16] ‖ 密文)`，
   ECB 输出 `Hex(密文)`，填充与长度非法一律抛错。TS/JS 侧用 JSDoc `@deprecated` 标注，
   **新项目一律用 SM4-GCM**，理由与契约见上文「SM4-CBC / SM4-ECB」一节。
2. **GCM / SM2 / SM3 无行为变化**，1.5.0 的 `(key, plaintext)` 参数顺序继续有效；
   CBC/ECB 的 `(plain, key, iv?)` 是独立的一套命名，不复用也不影响 GCM 的参数顺序，
   升级到 1.6.0 不需要改动既有调用点。
3. 包版本 `1.6.0`。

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
   注意：上表是 1.5.0 当时的状态；1.8.0 又把同一批签名里的 `aad` 移到 `toBase64`
   之前（现行形态 `encryptGcm(key, plaintext, iv?, aad?, toBase64?)`），现行顺序见
   开头「1.8.0 argument order」一节。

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
- SM4: GCM by default (IV 12 bytes, tag 128 bits); CBC/ECB exist only as deprecated compatibility modes for legacy peers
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
