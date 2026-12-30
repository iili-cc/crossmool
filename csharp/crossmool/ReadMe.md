# Crossmool.Crypto（C#）

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

跨语言国密工具箱的 .NET 实现：SM2 / SM3 / SM4-GCM，与 Java、Go、Python、JavaScript、C、C++、Rust **逐字节互通**。

完整的安装、快速开始、格式约定与安全边界见包内文档：[src/Crossmool.Crypto/ReadMe.md](src/Crossmool.Crypto/ReadMe.md)（该文件会随 NuGet 包发布，是最终用户看到的那一份）。

## 1.8.0 参数顺序变更（破坏性：只改顺序）

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。C# 此前那批"数据在前、密钥在后"的重载全部改成密钥在前。方法名、返回类型、异常类型与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `SM2Util.encryptToHex("hello 国密", publicKey)` | `SM2Util.encryptToHex(publicKey, "hello 国密")` |
| `SM2Util.decrypt(cipher, privateKey)` | `SM2Util.decrypt(privateKey, cipher)` |
| `SM2Util.signToHex("hello 国密", privateKey)` | `SM2Util.signToHex(privateKey, "hello 国密")` |
| `SM2Util.verify("hello 国密", signature, publicKey)` | `SM2Util.verify(publicKey, "hello 国密", signature)` |
| `SM2Util.encryptSign("order=42", publicKey, privateKey)` | `SM2Util.encryptSign(publicKey, privateKey, "order=42")` |
| `SM2Util.verifyDecrypt(cipher, sig, publicKey, privateKey)` | `SM2Util.verifyDecrypt(publicKey, privateKey, cipher, sig)` |
| `SM3Util.hmacToStr("abc", hmacKey)` | `SM3Util.hmacToStr(hmacKey, "abc")` |
| `SM3Util.hmacVerify("abc", hmacKey, mac)` | `SM3Util.hmacVerify(hmacKey, "abc", mac)` |
| `SM4Util.EncryptGcm(key, plain, toBase64, aad)`（1.7.0 顺序） | `SM4Util.EncryptGcm(key, plain, aad, toBase64)` |
| `SM4Util.EncryptCbc(key, plain)` / `DecryptCbc(key, ctHex)` | 不变（1.6.0 起就是 key 在前） |

> ⚠️ **同类型相邻参数换序，编译器不会报错**：`string,string`、`byte[],byte[]`、`bool,bool`
> 互换后 `dotnet build` 一行警告都没有，只会静默产出错误数据或抛 `CryptographicException`。
> 必须逐个核对调用点（`samples/Crossmool.Crypto.Sample` 是已按 1.8.0 顺序改好的对照）。
>
> 完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## 安装

> **1.9.3（当前）**：**无破坏性变更、无参数顺序变化、无线格式变化**，新增 **9 个字符串密钥入口**（8 语言 API 对齐）+ `EncryptGcmRaw` 由 `private` 改 `public`。新入口全部是「解析 `keyHex` → 委托既有 `byte[]` 重载」，**不含算法逻辑**，所以行为与你手写 `EncodingUtils.FromHex(keyHex)` 后调用老重载完全一致：`EncryptGcmString(keyHex, plainText[, aad][, toBase64])`、`DecryptGcmToString(keyHex, ciphertextEncoded[, aad])`、`EncryptCbcString(keyHex, plainText[, ivHex])`、`DecryptCbcToString(keyHex, ciphertextHex)`、`EncryptEcbString(keyHex, plainText)`、`DecryptEcbToString(keyHex, ciphertextHex)`；`keyHex` 必须 32 个十六进制字符（16 字节）、`ivHex` 必须 32 个，空/非法/长度不符统一抛带形参名的 `ArgumentException`。CBC/ECB 新入口与既有 CBC/ECB 一样带 `[Obsolete]`。`EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)` 现为 `public`，返回 `IV(12)‖CT‖Tag(16)` 原始字节（对齐 Python `encrypt_gcm(...) -> bytes`）。本轮实测 **162** 项测试全绿。

```bash
dotnet add package Crossmool.Crypto --version 1.9.3
```

```xml
<ItemGroup>
  <PackageReference Include="Crossmool.Crypto" Version="1.10.0" />
</ItemGroup>
```

## 最小可运行示例

```csharp
using Crossmool.Crypto;

var (publicKey, privateKey) = SM2Util.generateKeyPairHex();
string cipher    = SM2Util.encryptToHex(publicKey, "hello 国密");        // C1C3C2
string plain     = SM2Util.decrypt(privateKey, cipher);
string signature = SM2Util.signToHex(privateKey, "hello 国密");
bool   ok        = SM2Util.verify(publicKey, "hello 国密", signature);   // 公钥, 原文, 签名
```

> `verify` 的参数顺序是 **(公钥, 原文, 签名)**，8 种语言一致（1.8.0 起）。1.7.x 的 **(原文, 签名, 公钥)** 已作废，从旧文档复制代码前先核对顺序。

## SM4-GCM 可选 AAD（`aad` 在 `iv` 之后、`toBase64` 之前）

`aad`（附加认证数据）只进入 Tag、不进入密文记录（`Hex|Base64(IV[12]‖CT‖Tag[16])`），
双方必须在协议层另行约定（如报文头里的 `orderId`）。AAD 不一致必然抛
`CryptographicException("Invalid SM4-GCM authentication tag")`，不会静默退回空 AAD，
也不会返回错误明文。**CBC/ECB 不支持 AAD。**

| 重载 | 用途 |
|---|---|
| `EncryptGcm(key, plain, byte[]? aad, toBase64 = false)` | 随机 IV；`aad = null` 即无 AAD |
| `EncryptGcmWithIV(key, plain, iv, byte[]? aad, toBase64 = false)` | 固定 IV（复现向量） |
| `EncryptGcmHex(key, plain, byte[]? aad)` | 随机 IV + Hex 出口 |
| `EncryptGcmString(key, plain, byte[]? aad, toBase64 = false)` / `(…, string? aad, toBase64 = false)` | 字符串入口（1.9.0 起末位可省略） |
| `DecryptGcm(key, ct, byte[]? aad)` / `DecryptGcmFromHex(key, ct, byte[]? aad)` | 解密为字节 |
| `DecryptGcmToString(key, ct, byte[]? aad)` / `(…, string? aad)` | 解密为字符串 |

**不需要 AAD 就别传**：每个带 aad 的重载都有一个同名、少传 aad 的兄弟（`EncryptGcm(key, plain)`、
`EncryptGcmWithIV(key, plain, iv)`、`EncryptGcmHex(key, plain)`、`EncryptGcmString(key, plain)`、
`DecryptGcm(key, ct)`、`DecryptGcmFromHex(key, ct)`、`DecryptGcmToString(key, ct)`），
它们内部就是调带 aad 的重载并传 `null`，输出与「传空 AAD」逐字节相同。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）。决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。

> 三个坑（1.9.0 后只剩第一个）：
> `EncryptGcm(key, plain, false, null)` 参数错位，**编不过**（正确写法 `EncryptGcm(key, plain, null, false)`，或者干脆用两参重载）；
> `EncryptGcm(key, plain, null)` / `EncryptGcmWithIV(key, plain, iv, null)` 在 1.8.0 编不过（CS1503），1.9.0 起可编译且 = 无 AAD（末位 `toBase64` 有了默认值 `false`）；
> `DecryptGcmToString(key, ct, null)` 1.8.0 是 CS0121 二义，1.9.0 起唯一解析到 `byte[]? aad` 重载 = 无 AAD，不需要显式转型。

## 老系统兼容模式（SM4-CBC / SM4-ECB，1.6.0 新增）

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**结论先行：新项目禁止使用这两个模式，一律用 SM4-GCM（`EncryptGcm*` / `DecryptGcm*`）。** 它们存在的唯一理由是对方系统十年前就把 `SM4/CBC/PKCS7` 或 `SM4/ECB/PKCS7` 固化进了报文，而改造那套系统不归你控制。

为什么弃用：

- **没有完整性保护。** 没有 MAC、没有认证标签：密文被翻转比特、截断或拼接都不会被发现，解密照样返回"看起来正常"的明文。
- **ECB 泄漏明文结构。** 相同明文块 → 相同密文块，图片与结构化报文的分组特征直接外泄。
- **CBC 有填充预言与块重排。** 只要攻击者能区分"填充错误"与"其他错误"，就能借助反馈逐字节恢复明文；密文块的剪切/重排本来就不需要密钥。
- **PKCS#7 严格校验只降低伤害，不等于安全。** 本库用定长全量比较替代可变长度检查，减少了计时泄露；但 CBC 仍然不是认证加密，主动攻击者依旧能区分填充错误与其他错误。

C# 里弃用标注是 `[Obsolete]`，`SM4Util` 的 CBC/ECB 成员全部带该标注，调用处会产生 **CS0618 警告**。只在确需互通的最小范围内局部消警：

```csharp
#pragma warning disable CS0618   // 入口：确实要与老系统互通
// ... 仅在兼容路径内调用 SM4Util.EncryptCbc / DecryptCbc ...
#pragma warning restore CS0618
```

消警只是让编译安静，**不改变安全性**；不要因为"编译没警告了"就把这两个模式再用进新代码。

#### 契约（以源码为准）

| 项目 | 约定 |
| --- | --- |
| key | 16 字节 `byte[]`；字符串形态为 32 个 hex 字符，先 `SM4Util.ParseHexKey(hex)` 转换（非 hex 或长度不符直接抛异常，不静默截断） |
| 填充 | 固定 PKCS#7，块长 16，无选项；明文长度为 16 的整数倍时追加整块 `0x10×16`；空明文合法，产生恰好一个填充块 |
| CBC 输出 | `Hex(IV[16] ‖ 密文)`，默认随机 IV 前置；**解密只吃一个字符串**，IV 就在串里，不需要另外传 |
| ECB 输出 | `Hex(密文)`，无 IV，确定性输出（同一 key+明文 → 同一密文） |
| 填充非法 | 抛 `System.Security.Cryptography.CryptographicException`（消息 `Invalid SM4 PKCS#7 padding`，**inner 是 BouncyCastle 的 `InvalidCipherTextException`**），**不返回任何部分明文** |
| 长度/格式非法 | 抛 `ArgumentException`（CBC：至少 IV+1 块且 `(len-16)%16==0`；ECB：非空且 `%16==0`；非严格 hex / 奇数长度同样抛 `ArgumentException`），与填充错误可区分 |
| 编码路径 | **只有 Hex 一条**（输入输出都是 Hex 字符串 / 原始 `byte[]`），与另外 7 种语言一致；**Base64 只存在于 SM4-GCM**，CBC/ECB 不再提供 `toBase64` 开关，也不接受 `TextFormat` 参数 |

带 `[Obsolete]` 的成员共 11 个（签名逐字对照 `src/Crossmool.Crypto/SM4Util.cs`）：

| 方法 | 说明 |
| --- | --- |
| `EncryptCbc(byte[] key, byte[] plaintext)` | 随机 16 字节 IV，输出 `Hex(IV‖C)` |
| `EncryptCbc(byte[] key, byte[] plaintext, byte[] iv)` | 指定 IV；`iv` 为 null 或长度≠16 抛 `ArgumentException`（不静默随机化） |
| `EncryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)` | 与上一个等价（保留兼容既有调用） |
| `EncryptCbcString(byte[] key, string plainText)` | UTF-8 字符串明文，随机 IV（无指定 IV 重载） |
| `DecryptCbc(byte[] key, string ciphertextHex)` | 返回 `byte[]`；输入必须是 `Hex(IV‖C)` |
| `DecryptCbcToString(byte[] key, string ciphertextHex)` | 返回 UTF-8 字符串 |
| `EncryptEcb(byte[] key, byte[] plaintext)` | 输出 `Hex(C)` |
| `EncryptEcbHex(byte[] key, byte[] plaintext)` | 与上一个等价 |
| `EncryptEcbString(byte[] key, string plainText)` | UTF-8 字符串明文 |
| `DecryptEcb(byte[] key, string ciphertextHex)` | 返回 `byte[]` |
| `DecryptEcbToString(byte[] key, string ciphertextHex)` | 返回 UTF-8 字符串 |

**唯一没有 `[Obsolete]` 的 CBC 相关成员**：`SM4Util.GenerateCbcIv()`（`byte[]`，16 字节随机 IV）。随机数生成本身不决定模式，所以它和另外 7 种语言的 `generateCbcIv*` 一样中性可用；不要把 SM4-GCM 的 12 字节 IV 用于 CBC——长度会被直接拒绝。要显式传 IV 就走 `EncryptCbc(Key, plain, SM4Util.GenerateCbcIv())`。

#### 可编译示例

```csharp
using System;
using System.Text;
using Crossmool.Crypto;

internal static class LegacySm4
{
    private static readonly byte[] Key = SM4Util.ParseHexKey("0123456789abcdeffedcba9876543210");
    private static readonly byte[] Iv  = SM4Util.ParseHexKey("000102030405060708090a0b0c0d0e0f");

    public static void Demo()
    {
#pragma warning disable CS0618
        byte[] plain = Encoding.UTF8.GetBytes("hello 国密 CBC");

        // 1) CBC 随机 IV：结果 = Hex(IV[16] ‖ 密文)
        string cbc  = SM4Util.EncryptCbc(Key, plain);
        byte[] back = SM4Util.DecryptCbc(Key, cbc);              // 解密只吃这一个字符串
        string text = SM4Util.DecryptCbcToString(Key, cbc);      // 与 back 等价的 UTF-8 便捷版

        // 2) 固定 IV：只用于复现测试向量，生产不要这么用
        string kat     = SM4Util.EncryptCbcHex(Key, plain, Iv);
        string katText = SM4Util.DecryptCbcToString(Key, kat);
        // testcase/sm4-modes/vectors.json → cbc_utf8：kat 应等于
        // "000102030405060708090a0b0c0d0e0f" 再接 "76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299"

        // 3) ECB：无 IV，确定性输出 Hex(密文)
        string ecb     = SM4Util.EncryptEcb(Key, plain);
        string ecbText = SM4Util.DecryptEcbToString(Key, ecb);
#pragma warning restore CS0618

        Console.WriteLine($"{text} | {katText} | {ecbText} | {back.Length} | {ecb.Length}");
    }
}
```

> **固定 IV 只用于复现向量与联调排错。** 生产流程一律用随机 IV（不传 `iv` 即随机）：固定 IV 会让相同明文得到相同密文，把 ECB 的结构泄露问题搬到 CBC。
>
> **CBC/ECB 只有 Hex 一条编码路径，与另外 7 种语言一致；Base64 只存在于 SM4-GCM。** 密文串必须是严格 Hex（非严格 hex / 奇数长度直接 `ArgumentException`），不做 Base64 兜底。

权威契约见 [userdoc/sm4-cbc-ecb-spec.md](../../userdoc/sm4-cbc-ecb-spec.md)，跨语言测试向量见 [testcase/sm4-modes/vectors.json](../../testcase/sm4-modes/vectors.json)。

## 仓库内构建与测试

```bash
cd csharp/crossmool
dotnet build -c Release
dotnet test  -c Release          # 162 个用例
dotnet pack  -c Release -o ../../.artifacts     # 产出 Crossmool.Crypto.1.10.0.nupkg
```

## 本地验证包的做法（不推 nuget.org 也能试）

```xml
<!-- nuget.config：指向本地 feed -->
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="..\artifacts" />
  </packageSources>
</configuration>
```

然后 `dotnet add package Crossmool.Crypto --version 1.9.3` 即可，示例代码与线上包完全一致。

## 变更记录

- **1.9.3**：**纯增量——无破坏性变更、无参数顺序变化、无线格式变化。**（1）**新增 9 个字符串密钥入口**，让 C# 与另外 7 种语言「密钥直接收十六进制字符串」的写法对齐：`EncryptGcmString(string keyHex, string plainText, bool toBase64 = false)`、`EncryptGcmString(string keyHex, string plainText, string? aad, bool toBase64 = false)`、`DecryptGcmToString(string keyHex, string ciphertextEncoded)`、`DecryptGcmToString(string keyHex, string ciphertextEncoded, string? aad)`、`EncryptCbcString(string keyHex, string plainText)`、`EncryptCbcString(string keyHex, string plainText, string ivHex)`、`DecryptCbcToString(string keyHex, string ciphertextHex)`、`EncryptEcbString(string keyHex, string plainText)`、`DecryptEcbToString(string keyHex, string ciphertextHex)`。这些入口**只做「解析 Hex → 委托既有 `byte[]` 重载」**，没有第二份算法实现，因此输出与你手写 `EncodingUtils.FromHex(keyHex)` 再调老重载逐字节相同；`keyHex` 必须 32 个十六进制字符（16 字节）、`ivHex` 必须 32 个，空串 / 非法字符 / 长度不符统一抛**带形参名**的 `ArgumentException`，不会静默填空。CBC/ECB 新入口与既有 CBC/ECB 一致带 `[Obsolete]`（CS0618）。（2）**`SM4Util.EncryptGcmRaw` 由 `private` 改为 `public`**：`public static byte[] EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)`，返回未编码的 `IV(12)‖CT‖Tag(16)` 原始字节（`iv` 省略 = 随机 12 字节），对齐 Python `SM4Util.encrypt_gcm(...) -> bytes` 这类「拿原始字节自行编排」的用法；不传 `iv` 时仍走同一随机源，密文与 `EncryptGcm(key, plaintext, aad, false)` 同构。（3）既有成员一个未删、一个未改签名。本轮实测 **162** 项测试全绿。
- **1.9.2**：**无新增公开成员、无参数顺序变化，有 1 处行为变更 + 依赖升级。**（1）**IV 空值语义统一（行为变更）**：`SM4Util.EncryptGcmWithIV(key, plaintext, iv)` 与 `EncryptGcmWithIV(key, plaintext, iv, aad, toBase64)` 的 `iv` 传 `null` 或 `Array.Empty<byte>()` 时，现在**生成随机 12 字节 IV**——1.9.1 及更早 `null` 抛 `ArgumentNullException`；`iv` 非空且不是 12 字节仍抛 `ArgumentException("GCM IV must be 12 bytes")`。IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` **不变**。影响面：只影响"本来就传空 IV"的调用点，正常传 12 字节固定 IV（复现向量/老报文互通）与不传 IV 的入口行为完全不变。（2）HMAC 密钥长度：`SM3Util.generateHmacKey` / `generateHmacKeyToStr` 本就要求 `>= 32` 字节，1.9.2 只补文档与回归用例，行为未变。（3）依赖：`BouncyCastle.Cryptography` 2.6.2 → 2.7.0（OSV 中 2.6.2 无 CVE 记录，属例行跟进；审计口径见 [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)）。本轮实测 152 项测试全绿。
- **1.9.1**：打包与门禁治理，公开 API 零变化（版本号推进、`testcase/` 入库、C 示例所有权改用 `crossmool_free()`）。
- **1.9.0**：**只降低 GCM 调用摩擦，方法名/参数顺序/线格式/异常类型全部不变。**（1）全部带 AAD 的 SM4-GCM 加密重载（`EncryptGcm(key, plain, aad[, toBase64])`、`EncryptGcmWithIV(key, plain, iv, aad[, toBase64])`、`EncryptGcmString(key, text, aad[, toBase64])`）的末位 `toBase64` 补默认值 `false`：只想给 AAD 时不必再写 `, false`，`EncryptGcm(key, plain, null)` / `EncryptGcmWithIV(key, plain, iv, null)` 从 CS1503 变为可编译（= 无 AAD）。（2）`DecryptGcmToString(byte[] key, string ct, null)` 从 **CS0121 二义** 变为唯一解析（= 无 AAD）：UTF-8 AAD 那个重载的形参加了 `in` 修饰（`in string?`，只读引用），重载解析在"同参数类型、一个按值一个按 `in`"的两个候选之间优先按值传入的那个，于是裸 `null` 只解析到 `byte[]?` 重载；既有 `"aad"`／`string` 变量／字符串表达式／`(string?)null` 调用一行都不用改（`in` 形参照旧可以接收字面量与表达式，按值传入，调用点不必写 `in`），UTF-8 编码与 Tag 语义不变。空 AAD 与不带 AAD 的密文仍逐字节相同。本轮实测 150 项测试全绿。
- **1.8.0**：**破坏性：仅参数顺序。** 全部 SM2/SM3 公开成员改为**密钥在前、数据在后、签名在原文之后**；SM4-GCM 的 AAD 重载改为 `(key, plaintext[, iv], aad, toBase64)`。方法名、重载数量、返回类型、异常类型与全部线格式不变；1.7.x 与 1.8.0 的密文/签名逐字节一致。迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)。
- **1.7.0**：SM4-GCM 新增**可选 AAD**（8 个重载：`EncryptGcm` / `EncryptGcmWithIV` / `EncryptGcmHex` / `EncryptGcmString`（`byte[]? aad` 与 `string? aad`）与 `DecryptGcm` / `DecryptGcmFromHex` / `DecryptGcmToString`）。AAD 只进 Tag、不进线格式（仍是 `Hex(IV‖CT‖Tag)`），不带 AAD 的输出与旧接口逐字节相同，AAD 不一致抛 `CryptographicException`。详见 [userdoc/1.7.0-release-notes.md](../../userdoc/1.7.0-release-notes.md) §4.1。
- **1.6.0**：新增 SM4-CBC / SM4-ECB 两种兼容模式，全部标 `[Obsolete]`（调用处 CS0618 警告），仅用于对接固化 `SM4/CBC/PKCS7`、`SM4/ECB/PKCS7` 的老系统，新项目一律用 SM4-GCM；契约见 [userdoc/sm4-cbc-ecb-spec.md](../../userdoc/sm4-cbc-ecb-spec.md)。GCM 既有接口与线格式不变。同版补齐的一致性改动：CBC/ECB **只保留 Hex 一条编码路径**（删掉 `toBase64` / `TextFormat`，Base64 仅存在于 GCM）；新增未弃用的 `GenerateCbcIv()`；**不再向调用方泄漏 BouncyCastle 异常**——SM4-CBC/ECB 与 SM4-GCM 抛 `CryptographicException`、`SM2Util.decrypt` 抛本库的 `SM2AuthenticationException`，原始异常保留在 `InnerException`。
- **1.5.1**：`SM4Util` 保持 PascalCase 命名，未改名以免破坏已有代码。
- **1.5.0**：显式声明安全边界与三条行为契约（空明文拒绝、`TextFormat` 显式判别、密钥解析异常收窄）。