# SM4 CBC / ECB 兼容模式规范（crossmool 1.6.0）

> **状态：DEPRECATED / 兼容专用。**
> 这两个模式**只为互通既有老系统**而存在。它们没有完整性保护（无 MAC/认证标签），
> CBC 还额外允许填充预言（padding oracle）与块重排攻击，ECB 更是会暴露明文结构
> （相同明文块 → 相同密文块）。
> **所有新建项目禁止使用；新项目唯一推荐 `SM4-GCM`。**
> 每个语言的 API 都带明确的弃用标注（`__declspec(deprecated)` / `[[deprecated]]` /
> `@Deprecated` / `[Obsolete]` / `// Deprecated:` / `@deprecated` / `#[deprecated]`），
> 编译器或 IDE 会直接提示调用方。

本文件是 8 个语言实现的**唯一事实来源**。任何语言的实现与本文件不符即为 bug。

## 1. 为什么必须有

跨系统集成的现实：对方系统 10 年前选了 `SM4/CBC/PKCS5Padding` 或 `SM4/ECB/PKCS5Padding`
并固化在报文里，改造成本由不受本库控制的团队承担。库不提供这两个模式，调用方只能自己
拼 `javax.crypto` / OpenSSL / 手写轮函数——那才是真正的风险来源（填充、IV 拼接、字节序
各写各的）。因此：**提供，但明确标死弃用。**

## 2. 密钥

- 16 字节（128 bit）原始密钥。
- 字符串形态：32 个十六进制字符（`Hex`），与 GCM 完全一致；解析规则、错误信息复用现有
  GCM 的 key 解析路径（大小写不敏感、非 hex / 长度不符 → 报错，不许静默截断）。

## 3. 填充：PKCS#7（强制，无选项）

块长 16 字节：

- 明文长度 `L`，`pad = 16 - (L mod 16)`，`pad ∈ [1,16]`；追加 `pad` 个值为 `pad` 的字节。
- `L % 16 == 0` 时追加整块 `0x10 * 16`（这是 PKCS#7 的正确行为，也必须如此，否则解密侧
  无法区分"有填充"与"无填充"）。
- `L == 0`（空明文）合法 → 产生恰好一个填充块（16 字节密文）。GCM 允许空明文，这里保持一致。
- 解密后**必须**校验填充：末字节 `p` 必须满足 `1 ≤ p ≤ 16`，且末尾 `p` 个字节全部等于 `p`；
  任一不满足 → 报错（`ErrDecrypt` / `CROSSMOOL_ERR_DECRYPT` / `IllegalArgumentException` /
  `InvalidPadding` / `CryptographicException` / `Error`），**不得**返回未去填充的数据。
  校验要按字节全量比较（不做提前返回），避免把填充检查变成可计时的预言。
  > 说明：即使做了这些，CBC 仍然不是认证加密，主动攻击者依旧能区分"填充错误"与"其他错误"。
  > 这只是把伤害降到最低，不构成安全认证。新项目用 GCM。
- 注意：Java 习惯写 `PKCS5Padding`，JDK/BC 对 16 字节块实际执行的就是 PKCS#7。本库不暴露
  这个命名差异，统一称 PKCS#7。

## 4. 线格式（wire format）

| 模式 | 输出 | 说明 |
| --- | --- | --- |
| CBC | `Hex(IV ‖ C)`，IV 16 字节前置 | 默认随机 IV；解密取前 32 个 hex 字符作为 IV |
| ECB | `Hex(C)` | 无 IV，确定性输出（同一 key+明文 → 同一密文） |

- `IV` 长度固定 16 字节；CBC 密文总长度必须 `≥ 32` 字节且 `(len - 16) % 16 == 0`，
  否则报错（不要"猜"）。
- ECB 密文长度必须 `> 0` 且 `% 16 == 0`。
- 跨语言互通的**规定编码是 Hex，而且只有 Hex**：8 种语言的 CBC/ECB 入口一律只收/只发 Hex
  字符串（含 CBC 的 IV 前缀），不做 Base64、不做 Hex/Base64 自动识别。Base64 只存在于
  SM4-GCM（8 语言都有，那才是统一的）。任何一端给 CBC/ECB 加 Base64 开关都是线格式分叉，
  矩阵会立刻变红。
- **不做** `C1C2C3` 那类自动识别：CBC/ECB 的密文没有任何魔数可用于判别模式，调用方必须
  明确选用哪个函数。

## 5. 已知测试向量（KAT，8 语言测试必须内嵌并断言）

```
key   = 0123456789abcdeffedcba9876543210
plain = 0123456789abcdeffedcba9876543210      （16 字节，PKCS#7 追加整块 0x10×16）
```

- 单块标准向量：`E(key, plain) = 681edf34d206965e86b3e94f536e4246`（GB/T 32907 附录 A）。
- 完整用例向量由 C 参考实现生成并写入 `testcase/sm4-modes/vectors.json`，其余 7 个语言
  必须逐字复现，且**优先断言**上面这条 GB/T 标准向量（不依赖任何实现产物）。

## 6. API 命名（各语言镜像命名，避免记忆负担）

模式名放在算法名之后、编码之前：`EncryptCbc*` / `DecryptCbc*` / `EncryptEcb*` / `DecryptEcb*`。

| 语言 | 加密 | 解密 |
| --- | --- | --- |
| C | `crossmool_sm4_encrypt_cbc_hex(key_hex, plain, &out)`（随机 IV）<br>`crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plain, plain_len, iv_hex, &out)`<br>`crossmool_sm4_encrypt_ecb_hex(key_hex, plain, &out)` | `crossmool_sm4_decrypt_cbc_hex(key_hex, cipher_hex, &out)`<br>`crossmool_sm4_decrypt_ecb_hex(key_hex, cipher_hex, &out)` |
| C++ | `SM4Util::encryptCbcHex(keyHex, plain)` / `encryptCbcHex(keyHex, plain, ivHex)` / `encryptEcbHex` | `SM4Util::decryptCbcHex(keyHex, cipher)` / `decryptCbcBytes` / `decryptEcbHex` / `decryptEcbBytes` |
| C# | `SM4Util.EncryptCbc(key, plain)`（随机 IV）<br>`SM4Util.EncryptCbc(key, plain, iv)`<br>`SM4Util.EncryptCbcHex(key, plain, iv)` / `EncryptCbcString(key, text)`<br>`SM4Util.EncryptEcb(key, plain)` / `EncryptEcbHex` / `EncryptEcbString` | `SM4Util.DecryptCbc(key, cipherHex)` → `byte[]`<br>`DecryptCbcToString(key, cipherHex)`<br>`DecryptEcb(key, cipherHex)` / `DecryptEcbToString` |
| Go | `EncryptCbcString(keyHex, plain string) (string, error)` / `EncryptCbcStringWithIV(keyHex, plain string, ivHex string)` / `EncryptEcbString(keyHex, plain string)` | `DecryptCbcString(keyHex, cipherHex string) (string, error)` / `DecryptEcbString` |
| Java | `SM4Util.encryptCbc(byte[] key, byte[] plain[, byte[] iv])` / `encryptCbcHex(String keyHex, String plain)` / `encryptEcb(byte[] key, byte[] plain)` / `encryptEcbHex(String keyHex, String plain)` | `SM4Util.decryptCbc(byte[] key, String cipher)` / `decryptCbcHex(String keyHex, String cipher)` / `decryptCbcToBytes` / `decryptEcb` / `decryptEcbHex` / `decryptEcbToBytes` |
| JS/TS | `encryptCbc(key, plain, iv?)` / `encryptCbcHex(key, plain, iv)` / `encryptEcb(key, plain)` / `encryptEcbHex(key, plain)` | `decryptCbc(key, cipher)` / `decryptCbcToBytes` / `decryptEcb` / `decryptEcbToBytes` |
| Python | `encrypt_cbc_hex(key_hex, plain)` / `encrypt_cbc_hex_iv(key_hex, plain, iv_hex)` / `encrypt_ecb_hex(key_hex, plain)` | `decrypt_cbc_hex(key_hex, cipher_hex)` → `bytes` / `decrypt_cbc_to_str`<br>`decrypt_ecb_hex(...)` → `bytes` / `decrypt_ecb_to_str` |
| Rust | `encrypt_cbc(key, plain)` / `encrypt_cbc_with_iv(key, plain, iv)` / `encrypt_ecb(key, plain)` | `decrypt_cbc(key, cipher_hex)` / `decrypt_ecb(key, cipher_hex)`（严格 Hex） |

**IV 生成助手**：C `crossmool_sm4_generate_cbc_iv`、C++ `generateCbcIvHex()`、C# `GenerateCbcIv()`、
Go `GenerateCbcIv()`、Java `generateCbcIv()`、JS `generateCbcIv()`、Python `generate_cbc_iv()`、
Rust `generate_cbc_iv()`。它们**一律不标 deprecated**（生成随机数是中性操作），且都返回 16 字节；
GCM 的 12 字节 IV 不能拿来给 CBC 用（长度校验会拒绝）。

实现语言自身的命名惯例优先于本表，但**模式词位置与语义必须一致**；每语言都要有一个
"字符串进、字符串出 + 十六进制 key" 的最短路，让调用方不用自己编解码。

## 7. 错误语义

- 密钥非法 → 与 GCM 相同的密钥错误（`invalid SM4 hex key` / 对应语言同类错误）。
- 密文长度/格式非法 → 明确报错，不返回部分结果、不返回空串。
- 填充非法 → 报错（见 §3），错误信息可以区分"长度错误"与"填充错误"（互通测试按检查点
  判定，不按文案判定）。
- 编码非法 → 报错。Hex 解析必须严格（奇数长度、非 hex 字符都要拒绝），**不得**回落到
  Base64 猜测。
- IV 长度非法（CBC 显式传入时）→ 报错。
- **异常类型必须落在各语言既有契约内**，不许把第三方库异常泄漏给调用方：
  C# 实现内部捕获 BouncyCastle 的 `InvalidCipherTextException`，对外抛
  `System.Security.Cryptography.CryptographicException`（original 异常保留在
  `InnerException`）——否则调用方按契约 `catch (ArgumentException / CryptographicException)`
  会漏抓填充失败，并且 catch 块被绑死到 BouncyCastle。
- 内存：C/C++ 的明文缓冲用库 allocator 释放（`crossmool_free`），与既有约定一致。

## 8. 互通验证（进矩阵，不是加法说明）

`testcase/interop-150` 矩阵的检查点从 7 个扩展到 9 个：

- `sm4_cbc_dec_ok`：生产者用固定 key + 固定 IV（`000102...0f`）加密，消费者解密后逐字节比对。
- `sm4_ecb_dec_ok`：同上，无 IV。

另外矩阵在**生产阶段**做一次确定性密文比对（`run-matrix.mjs` 的 1.5 步）：8 个探针用同一份
UTF-8 明文、同一 key、同一固定 IV，ECB 与 CBC 的密文必须逐字节相等，并与矩阵内钉住的
参考值一致。互通解密只能证明"双方能互相解开"，证明不了线格式没漂移（例如某端多垫一个
填充块、双方都能容忍）；密文比对补上这一刀。

只要有一个语言的线格式/填充与规范不符，64 个组合里对应行立刻变红——这是本功能唯一的
可信验收方式，不能只靠各语言自测。

## 9. 明确不提供

- 不做 `CBC` + `HMAC-SM3` 的"自己拼 Encrypt-then-MAC"组合（要认证就上 GCM）。
- 不做 `ZeroPadding` / `NoPadding`（老系统的"无填充"其实是把长度写进业务报文，属于业务层
  约定，库内不接受歧义输入）。
- 不做 `CFB/OFB/CTR`（GCM 已覆盖需求，CTR 无认证）。
- 不做自动模式识别、不做"探测对方用什么模式"。