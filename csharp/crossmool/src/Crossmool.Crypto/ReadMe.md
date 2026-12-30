# Crossmool.Crypto

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

跨语言国密工具箱的 .NET 实现：SM2 / SM3 / SM4（GCM），与 Java、Go、Python、JS、C、C++、Rust 七个实现**逐字节互通**。

- 密钥/密文/签名/摘要全部是**可直接存库、可直接跨服务传输**的字符串（HEX 默认，Base64 可选）
- 没有"选哪个格式""要不要 DER""Padding 怎么填"这类决定：默认值就是互通值
- 目标框架 `net8.0`；唯一依赖 `BouncyCastle.Cryptography` 2.7.0（`dotnet add package` 时自动还原，无需手动引用）

## 1.8.0 参数顺序变更（破坏性：只改顺序）

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。C# 此前那批"数据在前、密钥在后"的重载全部改成密钥在前——其它语言同样是本版拉齐的。方法名、返回类型、异常类型与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `SM2Util.encrypt("hello", publicKey)` | `SM2Util.encrypt(publicKey, "hello")` |
| `SM2Util.decrypt(cipher, privateKey)` | `SM2Util.decrypt(privateKey, cipher)` |
| `SM2Util.signToHex("hello", privateKey)` | `SM2Util.signToHex(privateKey, "hello")` |
| `SM2Util.verify("hello", signature, publicKey)` | `SM2Util.verify(publicKey, "hello", signature)` |
| `SM2Util.encryptSign("hello", publicKey, privateKey)` | `SM2Util.encryptSign(publicKey, privateKey, "hello")` |
| `SM2Util.verifyDecrypt(cipher, sig, signPublicKey, decPrivateKey)` | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, cipher, sig)` |
| `SM3Util.hmac("abc", hmacKey)` / `hmacToStr("abc", hmacKey)` | `SM3Util.hmac(hmacKey, "abc")` / `hmacToStr(hmacKey, "abc")` |
| `SM3Util.hmacVerify("abc", hmacKey, mac)` | `SM3Util.hmacVerify(hmacKey, "abc", mac)` |
| `SM4Util.EncryptGcm(key, plain, toBase64, aad)` | `SM4Util.EncryptGcm(key, plain, aad, toBase64)` |
| `SM4Util.EncryptGcmWithIV(key, plain, iv, toBase64, aad)` | `SM4Util.EncryptGcmWithIV(key, plain, iv, aad, toBase64)` |
| `SM4Util.EncryptGcmString(key, text, toBase64, aad)` | `SM4Util.EncryptGcmString(key, text, aad, toBase64)` |

`SM4Util` 的 SM4-CBC / SM4-ECB 成员**本来就是 key 在前**（1.6.0 起），本版不变。

> ⚠️ **同类型相邻参数换序，编译器不会报错**：`string,string`、`byte[],byte[]`、`bool,bool`
> 换来换去完全能编译，`dotnet build` 一行警告都没有（现在连 CS0618 都只在弃用成员上出现），
> 结果只是静默产出错误数据或抛 `CryptographicException`。必须逐个核对调用点。
>
> 完整迁移表见 [userdoc/1.8.0-release-notes.md](../../../../userdoc/1.8.0-release-notes.md)，
> 规范原文见 [userdoc/1.9.0-canonical-api.md](../../../../userdoc/1.9.0-canonical-api.md)。

## 安装

```bash
dotnet add package Crossmool.Crypto --version 1.9.3
```

或在 `.csproj` 里：

```xml
<ItemGroup>
  <PackageReference Include="Crossmool.Crypto" Version="1.10.0" />
</ItemGroup>
```

> **1.9.3（当前）**：纯增量——**既有成员一个未删、签名一个未改、参数顺序与线格式不变**，升级不需要改调用代码。新增 9 个**字符串密钥入口**（`keyHex` 直接传十六进制字符串，对齐另外 7 种语言），并把 `SM4Util.EncryptGcmRaw` 由 `private` 改为 `public`；详见下方「字符串密钥入口（1.9.3 新增）」一节与变更记录。本轮实测 162 项测试全绿。

## 60 秒快速开始

```csharp
using Crossmool.Crypto;

// 1. 生成密钥对（HEX：公钥 130 字符 04||X||Y，私钥 64 字符）
var (publicKey, privateKey) = SM2Util.generateKeyPairHex();

// 2. 加密 / 解密（key 在前）
string cipher = SM2Util.encryptToHex(publicKey, "hello 国密");   // C1C3C2
string plain  = SM2Util.decrypt(privateKey, cipher);             // "hello 国密"

// 3. 签名 / 验签（签名是 DER 编码的 HEX；key 在前、签名在原文之后）
string signature = SM2Util.signToHex(privateKey, "hello 国密");
bool ok = SM2Util.verify(publicKey, "hello 国密", signature);     // true
```

> ⚠️ `verify` 是 **`(公钥, 原文, 签名)`**，8 种语言一致（1.8.0 起）。1.7.x 的 `(原文, 签名, 公钥)` 已作废；从旧文档或别的语言的老代码复制时，第一件事就是核对这三个参数顺序。

## 常用操作

```csharp
// 加密并签名（一次调用，签名对象是"输出的密文串"，与其它 7 种语言完全一致）
var (cipher2, sig) = SM2Util.encryptSign(publicKey, privateKey, "order=42");
string back = SM2Util.verifyDecrypt(publicKey, privateKey, cipher2, sig);  // "order=42"

// SM3 摘要（HEX，64 字符）与 HMAC-SM3（key 在前）
string digest = SM3Util.digest("abc");
string hmacKey = SM3Util.generateHmacKeyToStr();          // 32 字节 → 64 字符 HEX
string mac = SM3Util.hmacToStr(hmacKey, "abc");
bool macOk = SM3Util.hmacVerify(hmacKey, "abc", mac);     // true

// SM4-GCM（只支持 GCM：12 字节 IV + 128 位 tag，输出 Hex(IV||CT||Tag)）
byte[] key = SM4Util.ParseHexKey(SM4Util.GenerateKeyAsHex());
string sm4Cipher = SM4Util.EncryptGcmString(key, "hello 国密");
string sm4Plain  = SM4Util.DecryptGcmToString(key, sm4Cipher);
```

## SM4-GCM 可选 AAD（1.7.0 新增；`aad` 在 `iv` 之后、`toBase64` 之前）

`aad`（附加认证数据）在 8 种语言里都是**居中可选参数**：位置在 `iv` 之后、`toBase64`
之前（不传 IV 的变体就是明文之后）；不传 / `null` / 空数组 = 无 AAD，输出与不带 AAD 的
旧接口**逐字节相同**；线格式不变，仍是 `Hex(IV[12]‖密文‖Tag[16])`，AAD 只进 Tag、不进密文，
所以**不能随密文传给对端，必须由业务协议另行约定**（例如报文头里的 `orderId`）。
AAD 不一致抛 `CryptographicException`，不会静默当成空 AAD，也不会解出错误明文。
CBC / ECB **不支持** AAD。

| 成员 | 用途 |
|------|------|
| `SM4Util.EncryptGcm(key, plaintext, aad, toBase64 = false)` | 随机 IV 加密（`byte[]? aad`） |
| `SM4Util.EncryptGcmWithIV(key, plaintext, iv, aad, toBase64 = false)` | 固定 IV 加密 |
| `SM4Util.EncryptGcmHex(key, plaintext, aad)` | 随机 IV、Hex 输出 |
| `SM4Util.EncryptGcmString(key, plainText, aad, toBase64 = false)` | 字符串明文；`aad` 亦可是 `string?`（按 UTF-8 取字节）；1.9.0 起末位可省略 |
| `SM4Util.DecryptGcm(key, ciphertextEncoded, aad)` | 解密字节；亦有 `(…, aad, TextFormat)` |
| `SM4Util.DecryptGcmFromHex(key, ciphertextHex, aad)` | 只吃 Hex 记录 |
| `SM4Util.DecryptGcmToString(key, ciphertextEncoded, aad)` | 解密为字符串；亦有 `string? aad` / `(…, aad, TextFormat)` |

```csharp
byte[] aad = Encoding.UTF8.GetBytes("orderId=20261228");
string sealedCipher = SM4Util.EncryptGcmString(key, "hello 国密", aad, false);
string openedPlain  = SM4Util.DecryptGcmToString(key, sealedCipher, aad);
```

> `byte[] aad` 是**原始字节**，`string aad` 是**UTF-8 字面量**，两者不要混用。

### IV 传空值是什么意思（1.9.2 统一，行为变更）

带 IV 形参的两个重载——`SM4Util.EncryptGcmWithIV(key, plaintext, iv)` 与 `EncryptGcmWithIV(key, plaintext, iv, aad, toBase64)`——`iv` 传 `null` 或 `Array.Empty<byte>()`（长度 0）时，**由库生成随机 12 字节 IV**；`iv` 非空但不是 12 字节时抛 `ArgumentException("GCM IV must be 12 bytes")`。IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变。

| `iv` 实参 | 1.9.2 行为 | 1.9.1 及更早 |
|---|---|---|
| `null` | 生成随机 12 字节 IV | 抛 `ArgumentNullException` |
| `Array.Empty<byte>()`（长度 0） | 生成随机 12 字节 IV | 抛 `ArgumentException("GCM IV must be 12 bytes")` |
| 长度恰为 12 | 原样使用 | 原样使用 |
| 非空且 ≠12 | 抛 `ArgumentException("GCM IV must be 12 bytes")` | 抛 `ArgumentException`（措辞相同） |

影响面：只影响"本来就传空 IV"的调用点。**固定 IV 复现向量（含 AAD 版）与不传 IV 的入口行为完全不变**；生产环境的安全要求不变——要随机 IV 就直接用不带 `iv` 形参的重载（`EncryptGcm` / `EncryptGcmString` / `EncryptGcmHex`）。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止
重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）；拿不准就调不带
`aad` 的重载，空 AAD 与不带 AAD 逐字节相同。决策规则见
[userdoc/public_function_specification.md](../../../../userdoc/public_function_specification.md) §2.5，
8 语言逐入口调用样例见 [userdoc/sm4-gcm-call-samples.md](../../../../userdoc/sm4-gcm-call-samples.md)。

## 字符串密钥入口（1.9.3 新增）

以前 C# 只收 `byte[]` 密钥，另外 7 种语言都直接收十六进制字符串——跨语言抄示例时最常卡的一步就是「我这里还得先 `ParseHexKey` / `FromHex`」。1.9.3 补上这层门面，**密钥可以直接传 `keyHex` 字符串**：

| 成员 | 说明 |
|------|------|
| `SM4Util.EncryptGcmString(string keyHex, string plainText, bool toBase64 = false)` | GCM 加密，随机 IV |
| `SM4Util.EncryptGcmString(string keyHex, string plainText, string? aad, bool toBase64 = false)` | GCM 加密 + 字符串 AAD（UTF-8） |
| `SM4Util.DecryptGcmToString(string keyHex, string ciphertextEncoded)` | GCM 解密为字符串 |
| `SM4Util.DecryptGcmToString(string keyHex, string ciphertextEncoded, string? aad)` | GCM 解密 + 字符串 AAD |
| `SM4Util.EncryptCbcString(string keyHex, string plainText)` | CBC 加密（随机 16 字节 IV）— `[Obsolete]` |
| `SM4Util.EncryptCbcString(string keyHex, string plainText, string ivHex)` | CBC 加密 + 固定 IV — `[Obsolete]` |
| `SM4Util.DecryptCbcToString(string keyHex, string ciphertextHex)` | CBC 解密 — `[Obsolete]` |
| `SM4Util.EncryptEcbString(string keyHex, string plainText)` | ECB 加密 — `[Obsolete]` |
| `SM4Util.DecryptEcbToString(string keyHex, string ciphertextHex)` | ECB 解密 — `[Obsolete]` |

```csharp
using Crossmool.Crypto;

string keyHex = "0123456789abcdeffedcba9876543210";   // 32 个 hex 字符 = 16 字节

string sealedText = SM4Util.EncryptGcmString(keyHex, "hello 国密");
string plainText   = SM4Util.DecryptGcmToString(keyHex, sealedText);   // "hello 国密"

// 带 AAD：仍是「AAD 在 toBase64 之前」
string sealed2 = SM4Util.EncryptGcmString(keyHex, "hello 国密", "orderId=20261228");
string plain2  = SM4Util.DecryptGcmToString(keyHex, sealed2, "orderId=20261228");
```

三条使用约束：

- **只解析，不重新实现**：新入口内部就是「`EncodingUtils.FromHex(keyHex)` → 调既有 `byte[]` 重载」，没有第二份算法。同一密钥下，`EncryptGcmString(keyHex, text)` 与 `EncryptGcm(EncodingUtils.FromHex(keyHex), Encoding.UTF8.GetBytes(text))` 的输出同构，可混用。
- **长度必须是硬要求**：`keyHex` 32 个十六进制字符（16 字节），`ivHex` 32 个（CBC 的 IV 是 16 字节，不是 GCM 的 12）。空串、非法字符、长度不符统一抛**带形参名**的 `ArgumentException`（形参名帮助直接定位是密钥还是 IV 传错），不会静默补零或截断。
- **CBC / ECB 的新入口同样带 `[Obsolete]`**：1.9.3 只是让密钥写法更顺手，没有改变 CBC/ECB 的安全结论（无完整性保护），新项目仍然一律用 GCM。

另外把 `SM4Util.EncryptGcmRaw` 从 `private` 提升为 `public`：

```csharp
public static byte[] EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)
```

返回**未编码**的原始记录 `IV(12)‖CT‖Tag(16)`（`iv` 省略 = 随机 12 字节），供「要自己决定怎么编码、怎么拼报文」的调用方使用（对齐 Python `SM4Util.encrypt_gcm(...) -> bytes`）。日常调用仍然用 `EncryptGcm` / `EncryptGcmString` 这类带编码的重载。

## 老系统兼容模式（SM4-CBC / SM4-ECB，1.6.0 新增）

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**新项目禁止使用这两个模式，一律用 SM4-GCM；它们唯一的用途是对接十年前就固化 `SM4/CBC/PKCS7`、`SM4/ECB/PKCS7` 报文的老系统。** 弃用原因：没有完整性保护（无 MAC/认证标签），ECB 泄漏明文结构，CBC 存在填充预言与块重排风险；PKCS#7 的定长全量校验只是降低伤害，不构成安全认证。`SM4Util` 的 11 个 CBC/ECB 成员都带 `[Obsolete]`，调用处会产生 **CS0618 警告**——只在兼容入口用 `#pragma warning disable CS0618` / `#pragma warning restore CS0618` 局部消警，消警不等于安全。

契约（以源码为准）：key 是 16 字节 `byte[]`（32 hex 字符先过 `SM4Util.ParseHexKey`）；填充固定 PKCS#7、块长 16，无选项；CBC 输出 `Hex(IV[16]‖密文)`、解密只吃一个字符串；ECB 输出 `Hex(密文)`、无 IV 且确定性；填充非法抛 `System.Security.Cryptography.CryptographicException`（inner 是 BouncyCastle 的 `InvalidCipherTextException`），**不返回部分明文**；长度或 hex 非法抛 `ArgumentException`。**CBC/ECB 只有 Hex 一条编码路径，与另外 7 种语言一致；Base64 只存在于 SM4-GCM。** 唯一**不带** `[Obsolete]` 的 CBC 相关成员是 `SM4Util.GenerateCbcIv()`（16 字节随机 IV，随机数生成不决定模式；GCM 的 12 字节 IV 不能用于 CBC）。完整成员表与示例见仓库根 [ReadMe.md](../../ReadMe.md)，契约权威版本见 [userdoc/sm4-cbc-ecb-spec.md](../../../../userdoc/sm4-cbc-ecb-spec.md)，向量见 [testcase/sm4-modes/vectors.json](../../../../testcase/sm4-modes/vectors.json)。

```csharp
using System.Text;
using Crossmool.Crypto;

byte[] key = SM4Util.ParseHexKey("0123456789abcdeffedcba9876543210");

#pragma warning disable CS0618   // 仅兼容老系统
string cbc  = SM4Util.EncryptCbc(key, Encoding.UTF8.GetBytes("hello 国密 CBC")); // 随机 IV，Hex(IV‖C)
byte[] back = SM4Util.DecryptCbc(key, cbc);                                      // 只吃 Hex 字符串
string text = SM4Util.DecryptCbcToString(key, cbc);
string ecb  = SM4Util.EncryptEcb(key, Encoding.UTF8.GetBytes("hello 国密 CBC")); // 确定性，Hex(C)
byte[] ecbBack = SM4Util.DecryptEcb(key, ecb);
#pragma warning restore CS0618

// 固定 IV 只用于复现向量（生产用随机 IV）：
byte[] iv  = SM4Util.ParseHexKey("000102030405060708090a0b0c0d0e0f");
#pragma warning disable CS0618
string kat = SM4Util.EncryptCbcHex(key, Encoding.UTF8.GetBytes("hello 国密 CBC"), iv);
#pragma warning restore CS0618

System.Console.WriteLine($"{text} | {Encoding.UTF8.GetString(back)} | {ecb} | {ecbBack.Length} | {kat}");
```

## 格式约定（与其它语言一致，不需要自己决定）

| 项目 | 约定 |
| --- | --- |
| SM2 公钥 | 非压缩点 `04‖X‖Y`，HEX 130 字符（也接受 DER/Base64 输入） |
| SM2 私钥 | 裸标量 64 字符 HEX（也接受 PKCS#8 输入） |
| 密文顺序 | **C1C3C2**（`C1‖C3‖C2`，非 SM2 旧标准的 C1C2C3） |
| 签名 | DER 编码后转 HEX（8 种语言一致） |
| USER_ID | `1234567812345678`（固定，签名/验签两端必须相同） |
| SM4 | 默认且推荐 GCM：12 字节随机 IV、128 位 tag，`Hex(IV‖CT‖Tag)`；CBC/ECB 仅兼容老系统（已弃用，见上节） |
| 字符集 | 默认 UTF-8；输出默认 HEX，可选 Base64 |

## 安全边界（1.5.0 起显式声明，属于使用契约）

- **托管堆上的密钥无法保证擦除。** 私钥、SM4 密钥、HMAC 密钥都以 `byte[]` 形式存在于托管堆；GC 可能已复制、或清除后仍有历史副本残留在各代空间、LOH、栈帧与进程转储中。`CryptographicOperations.ZeroMemory` 只能缩小窗口，**不能证明**密钥已从进程内存消失。
- **`string` 不可变，明文与密钥可能长期驻留。** 所有接受/返回 `string` 的重载都会让明文或密钥以不可变字符串停留在托管堆，生命周期由 GC 决定，调用方**无法主动清零**。
- **建议用法：** 密钥与敏感明文优先用 `byte[]` 重载，用完立刻 `CryptographicOperations.ZeroMemory(...)`；不要把私钥/明文写进 `string`、异常消息、日志或序列化对象。
- **适用性结论：** 本库**不适用于**要求"密钥最小驻留 / 不可恢复擦除"的强合规场景（如 FIPS 140-3 或商用密码检测中的密钥生命周期条款）。此类场景请把密钥放在 HSM / TEE / 智能卡 / 操作系统密钥库，本库只承担算法与格式职责。

## 1.5.0 起的三条行为契约

- **空明文一律拒绝**：`encrypt` / `encryptSign` 遇到空明文抛 `ArgumentException("plaintext must not be empty", paramName)`；签名空消息仍然允许。
- **格式判别显式化**：`TextFormat { Auto, Hex, Base64 }`；显式指定时不做启发式，编码不符抛 `FormatException`（认证失败抛 `SM2AuthenticationException`），不会静默返回错误明文。
- **密钥解析异常收窄**：非法公钥/私钥抛 `InvalidSM2PublicKeyException` / `InvalidSM2PrivateKeyException`（均继承 `ArgumentException`），不再用宽 `catch (Exception)` 吞掉致命异常。

## 常见坑

- `SM4Util` 的方法名是 **PascalCase**（`EncryptGcmString`），而 `SM2Util` / `SM3Util` 是 camelCase —— 这是历史命名，1.5.1 未改名以免破坏已有代码。
- SM4 不接受 `string` 密钥：先 `SM4Util.ParseHexKey(hex)` 得到 `byte[16]`（长度不是 16 字节会直接抛异常，不会静默截断）。
- 解密跨语言数据时，若对方用 C1C2C3 顺序，本库不会自动识别，会以解密失败告终——请让对方改成 C1C3C2。

## 变更记录

- **1.9.3**：**纯增量——无破坏性变更、无参数顺序变化、无线格式变化，升级不用改调用代码。**（1）**新增 9 个字符串密钥入口**（含 CBC 的固定 IV 重载）：`EncryptGcmString(string keyHex, string plainText, bool toBase64 = false)`、`EncryptGcmString(string keyHex, string plainText, string? aad, bool toBase64 = false)`、`DecryptGcmToString(string keyHex, string ciphertextEncoded)`、`DecryptGcmToString(string keyHex, string ciphertextEncoded, string? aad)`、`EncryptCbcString(string keyHex, string plainText)`、`EncryptCbcString(string keyHex, string plainText, string ivHex)`、`DecryptCbcToString(string keyHex, string ciphertextHex)`、`EncryptEcbString(string keyHex, string plainText)`、`DecryptEcbToString(string keyHex, string ciphertextHex)`。它们**只做「解析 Hex → 委托既有 `byte[]` 重载」**，不引入第二份算法实现，输出与手写 `EncodingUtils.FromHex(keyHex)` 后调老重载同构；`keyHex` 必须 32 个十六进制字符（16 字节）、`ivHex` 必须 32 个，空串/非法字符/长度不符统一抛带形参名的 `ArgumentException`；CBC/ECB 这几个新入口与既有 CBC/ECB 一样带 `[Obsolete]`。（2）**`SM4Util.EncryptGcmRaw` 由 `private` 改为 `public`**：`byte[] EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)`，返回未编码的 `IV(12)‖CT‖Tag(16)`，对齐 Python `encrypt_gcm(...) -> bytes` 那类「自行编排报文」的用法。（3）既有成员一个未删、签名一个未改。本轮实测 162 项测试全绿。
- **1.9.2**：**无新增公开成员、无参数顺序变化，有 1 处行为变更 + 依赖升级。**（1）**IV 空值语义统一（行为变更）**：`EncryptGcmWithIV` 的两个重载在 `iv` 为 `null` 或 `Array.Empty<byte>()` 时改为**生成随机 12 字节 IV**（此前 `null` 抛 `ArgumentNullException`、空数组抛 `ArgumentException`），非空非 12 字节仍抛 `ArgumentException("GCM IV must be 12 bytes")`；IV 输出与线格式不变，详见上文「IV 传空值是什么意思」。（2）HMAC 密钥长度：`SM3Util.generateHmacKey` / `generateHmacKeyToStr` 本就要求 `>= 32` 字节，1.9.2 只补文档与回归用例，行为未变。（3）依赖：`BouncyCastle.Cryptography` 2.6.2 → 2.7.0（OSV 中 2.6.2 无 CVE 记录，属例行跟进；审计口径见 [userdoc/1.9.2-cve-audit.md](../../../../userdoc/1.9.2-cve-audit.md)）。本轮实测 152 项测试全绿。
- **1.9.1**：**无 API、无行为变化。** `<Version>` 推进到 `1.9.1`；1.9.0 的 `toBase64` 默认值与 `in string?` 消歧原样保留。当时实测 150 项测试全绿。
- **1.9.0**：**只降低 SM4-GCM 调用摩擦，方法名/参数顺序/线格式/异常类型全部不变。**（1）全部带 AAD 的加密重载（`EncryptGcm(key, plain, aad[, toBase64])`、`EncryptGcmWithIV(key, plain, iv, aad[, toBase64])`、`EncryptGcmString(key, text, aad[, toBase64])`）的末位 `toBase64` 补默认值 `false`，只想给 AAD 时不必再写 `, false`；`EncryptGcm(key, plain, null)` / `EncryptGcmWithIV(key, plain, iv, null)` 从 CS1503 变为可编译（= 无 AAD）。（2）`DecryptGcmToString(key, ct, null)` 从 **CS0121 二义** 变为唯一解析（= 无 AAD）：UTF-8 AAD 重载的形参加了 `in` 修饰（`in string?`，只读引用），重载解析在"同参数类型、一个按值一个按 `in`"的两个候选之间优先按值传入的那个，裸 `null` 于是只解析到 `byte[]?` 重载；既有 `"aad"`／`string` 变量／字符串表达式／`(string?)null` 调用无需修改（`in` 形参照样接收字面量与表达式，按值传入，调用点不必写 `in`），UTF-8 编码与 Tag 语义不变，空 AAD 与不带 AAD 的密文仍逐字节相同。本轮实测 150 项测试全绿。
- **1.8.0**：**破坏性：仅参数顺序。** 全部 SM2/SM3 公开成员改为**密钥在前、数据在后、签名在原文之后**；SM4-GCM 的 AAD 重载改为 `(key, plaintext[, iv], aad, toBase64)`（1.7.0 里 `aad` 排在 `toBase64` 之后）。方法名、重载数量、返回类型、异常类型与全部线格式不变；1.7.x 与 1.8.0 的密文/签名逐字节一致。迁移表见 [userdoc/1.8.0-release-notes.md](../../../../userdoc/1.8.0-release-notes.md)，规范见 [userdoc/1.9.0-canonical-api.md](../../../../userdoc/1.9.0-canonical-api.md)。
- **1.7.0**：SM4-GCM 新增**可选 AAD**。AAD 只进 Tag、不进线格式（仍是 `Hex(IV‖CT‖Tag)`），不带 AAD 的输出与旧接口逐字节相同。
- **1.6.0**：新增 SM4-CBC / SM4-ECB，均标 `[Obsolete]`（CS0618 警告），仅用于兼容固化 `SM4/CBC/PKCS7`、`SM4/ECB/PKCS7` 的老系统；新项目一律用 SM4-GCM。GCM 行为与线格式不变。
- **1.5.1**：`SM4Util` 保持 PascalCase 命名，未改名以免破坏已有代码。
- **1.5.0**：显式声明安全边界与三条行为契约（空明文拒绝、`TextFormat` 显式判别、密钥解析异常收窄）。
