# Crossmool 公有函数接口规范

> 本文档为 Crossmool 跨语言国密工具集（SM2 / SM3 / SM4）的公有函数接口规范。
> 涵盖 8 种编程语言实现：C、C++、C#、Java、Python、Go、Rust、JavaScript。
>
> **版本**: v1.1 | **文档日期**: 2026-12-29 | **对应产品版本**: **1.9.3（现行；1.9.3 不改任何参数顺序，但 C 侧有破坏性删除：`crossmool_sm2_verify()` / `crossmool_sm2_verify_bytes()` 已移除，改用 `crossmool_sm2_verify_ex()`；C# 新增 9 个字符串密钥入口，属纯增量）**
>
> 🔴 **1.9.3 变更摘要（必读）**：
> 1. **C：两个验签函数已删除（破坏性）**：`crossmool_sm2_verify()` 与 `crossmool_sm2_verify_bytes()` 在 1.9.3 **已从源码与头文件中移除**，`c/crossmool/include/crossmool_sm2.h` 的注释记录了删除位置与替代函数。原因：它们把「签名无效」写成返回值 `0`，而 `0` 又等于 `CROSSMOOL_SUCCESS`，调用方按「`0` = 成功」判就会把伪造签名当通过——fail-open。替代：`crossmool_sm2_verify_ex(public_key, content, content_charset, signature, &signature_valid)`，**返回值只是执行状态，判据是 `rc == CROSSMOOL_SUCCESS && signature_valid == 1`**；`signature_valid` 传 `NULL` 返回 `CROSSMOOL_ERR_INVALID_PARAM`（不允许把结论丢掉）。含解密的一体化入口 `crossmool_sm2_verify_decrypt(...)` 把结论折进返回码：`0` = 验签通过且解密成功，`CROSSMOOL_ERR_SIGN_VERIFY` = 签名无效。迁移见 §3.1 与各语言 `ReadMe.md` 的 1.9.3 一节。
> 2. **C：库返回的内存一律用 `crossmool_free()` 释放**：1.9.3 起 C 示例与测试统一走 `crossmool_free()`（`test_all.c` 里 119 处裸 `free()` 已替换，4 处本地 `malloc` 的 `free()` 保留），`crossmool_free(NULL)` 是安全的。影响面：只有「拿到库返回的指针后用 `free()` 释放」的调用点（跨 CRT / 不同 VS 运行时版本会破坏堆）。
> 3. **C#：新增 9 个字符串密钥入口（纯增量）**：`keyHex` 直接传十六进制字符串（32 个字符 = 16 字节），内部只做「解析 Hex → 委托既有 `byte[]` 重载」；同时 `SM4Util.EncryptGcmRaw` 由 `private` 改为 `public`。既有成员一个未删、签名一个未改。见 §5.3。
> 4. **C++：无 GmSSL 时改为编译期失败**：删除 `#else` 桩实现，用 `#error`（MSVC `C1189`）在编译期直接拒绝无 GmSSL 构建，不再提供「编译通过但运行时假实现」的路径。
> 5. **版本一致性门禁**：C/C++ 的 CMake 改为读仓库根 `VERSION` 派生版本号，不一致时 `FATAL_ERROR`（本版就因此抓到 `CROSSMOOL_CPP_VERSION_PATCH` 仍写着 2 的真实漂移）。
>
> ⚠️ **1.9.2 行为变更摘要（历史，规则仍然有效；细则已并入对应语言小节）**：
> 1. **IV 空值 = 随机 IV（8 语言统一）**：C `iv == NULL`、C++ 空 `std::vector<unsigned char>`、C# `null`/`Array.Empty<byte>()`、Java `null`/`new byte[0]`、JS `new Uint8Array(0)`、Python `iv=b''`、Rust `&[]` 由「报错」改为「随机 12 字节 IV」；非空且 ≠12 字节仍显式报错；IV 始终随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变。Go 自 1.9.0 起即为随机，本项无变化。
> 2. **Go HMAC 密钥长度**：`GenerateHmacKey(length int) ([]byte, error)` / `GenerateHmacKeyToStr(length int, toBase64 bool) (string, error)`，`length < 32` 由「静默抬到 32」改为返回 `error`（其余 7 种语言一直就是 `< 32` 报错）。
> 3. **C 验签弃用 → 1.9.3 已删除**：`crossmool_sm2_verify()` / `crossmool_sm2_verify_bytes()` 在 1.9.2 只是标注弃用（行为不变），**1.9.3 已实际移除**，见上方 1.9.3 摘要第 1 条。
> 4. **C++ 花括号兜底**：`SM3Util::generateHmacKey({})` / `digestToStr("abc", {})` / `SM2Util::sign(key, content, {})` 等 5 处花括号会静默绑到 `bool` 形参的成员已 `= delete`，改为编译期报错（MSVC `C2280`）。
>
> ⚠️ **1.5.0 增量说明（2026-12-24）**：下列 1.5.0 新增/变更的签名已并入正文各语言小节（本轮 1.8.0 回填时逐条对齐源码），规范原文仍见 [`contract-1.5.0.md`](contract-1.5.0.md)、[`1.5.0-release-notes.md`](1.5.0-release-notes.md)：
>
> | 语言 | 1.5.0 变更 |
> |---|---|
> | C | 新增 `crossmool_secure_zero()`、`crossmool_sm4_encrypt_gcm_hex_iv()`、`crossmool_sm4_encrypt_gcm_base64_iv()`（1.7.0）；SM2 空明文返回 `CROSSMOOL_ERR_INVALID_PARAM` |
> | C++ | 新增 `crossmool::secureZero()` / `ScopedZero`、`SM4Util::encryptGcmWithIv()`；SM2 空明文抛 `std::invalid_argument("plaintext must not be empty")` |
> | C# | 新增 `TextFormat` 枚举与 `decrypt(..., TextFormat)` / `verifyDecrypt(..., TextFormat)` / `SM4Util.DecryptGcm(..., TextFormat)` 重载；密钥异常收敛为 `InvalidSM2PublicKeyException` / `InvalidSM2PrivateKeyException` |
> | Java | `SM2KeyUtil` 增加 `(byte[], boolean allowExplicitParams)` 重载；曲线 OID 强校验；空明文 `IllegalArgumentException("plaintext must not be empty")` |
> | Python | `SM4Util.encrypt_gcm(..., iv=None)` / `encrypt_gcm_hex(..., iv=None)` 新增可选 IV |
> | Go | 新增 `ErrGCMAuth` 哨兵；`VerifyBytes` 兼容 64 字节 `r‖s`；删除 `cmd/interop_test`、`cmd/interop_data`、`cmd/sm2_cross_test` |
> | JavaScript | SM4 `encryptGcm*` / `decryptGcm*` 参数顺序改为 **key 在前**；新增 `encryptGcmWithIv()`、`decryptGcmFromBase64()` |
> | Rust | `encrypt_sign` 改为签名「密文 hex 文本」并输出 DER hex；新增 `sign_bytes_der` / `verify_bytes_der` 与裸密钥 API |
>
> ⚠️ **1.7.0 增量说明（SM4-GCM 可选 AAD，8/8 语言已落地）**：`aad` 一律在编码开关之前的**可选**参数，缺省 / `NULL` / 空数组 = 无 AAD；线格式不变（AAD 只进 Tag，不进记录）。**完整契约只写一次**，见 [2.5 SM4-GCM 可选 AAD 契约](#25-sm4-gcm-可选-aad-契约8-语言一致)；各语言 SM4 小节只列入门与一行调用示例。
>
> 🔴 **1.8.0 统一参数序说明（必读）**：自 1.8.0 起，8 种语言的公有 API 参数顺序**统一**为「**密钥组 → 数据组 → `iv` → `sig` → `aad` → 编码开关/出参**」，即密钥永远在第一位，编码开关（`toBase64`）或 `out`/`out_len` 永远是最后一位：
>
> | 功能 | 1.8.0 参数序 |
> |---|---|
> | 加解密 | `encrypt(公钥, 数据[, charset][, toBase64])` / `decrypt(私钥, 密文[, charset])` |
> | 签名验签 | `sign(私钥, 数据[, userId][, toBase64])` / `verify(公钥, 数据, 签名[, charset])` |
> | 组合 | `encryptSign(加密公钥, 签名私钥, 数据[, toBase64])` / `verifyDecrypt(验签公钥, 解密私钥, 密文, 签名[, charset])` |
> | HMAC | `hmac(密钥, 数据)` / `hmacVerify(密钥, 数据, 收到的 MAC)` |
> | SM4-GCM | `encryptGcm(密钥, 数据, iv?, aad?, toBase64?)` / `decryptGcm(密钥, 密文, aad?)` |
>
> 本文档各语言的签名列**已按 1.8.0 官方包参数序回填**，可直接照抄。**1.7.x 及更早（数据在前、密钥在后）的参数序见 [`1.8.0-release-notes.md`](1.8.0-release-notes.md) 第 3 节迁移对照表。**
>
> ⚠️ **升级必读**：把相邻的同类型参数互换位置（如 `encrypt(String content, String publicKey)` → `encrypt(String publicKey, String content)`）**编译器/类型检查不会报错**——两处都是 `String`（或都是 `byte[]`/`&[u8]`/指针），代码照样编译通过，只会在运行时抛密钥解析异常、验签失败或解出乱码。因此升级 1.8.0 时**必须逐处人工审计所有调用点**，不能依赖编译期检查发现漏改。
>
> 🟢 **1.9.0 增量说明（必读）**：本文各语言的签名列已**逐条对齐 1.9.0 源码**（校验方式：`node testcase/check-api-drift.mjs` 通过）。上文的「1.5.0 / 1.7.0 / 1.8.0 起」一律是**特性引入版本**的历史标注，**保持原样不动**；凡本文写「当前版本 / 本版本」处均指 **1.9.0**。1.9.0 的公有面变化（**旧函数一个不删、参数顺序一个不改**）：
>
> | 语言 | 1.9.0 变化 |
> |---|---|
> | C | 公有签名无变化；文档层修正两处易错点：出参一律用 `crossmool_free()` 释放（**不要用 `free()`**，跨 CRT / 不同 VS 运行时版本会破坏堆），成功判据只认 `CROSSMOOL_SUCCESS`（本库**没有** `CROSSMOOL_OK` 宏） |
> | C++ | 新增花括号处理：`std::initializer_list<unsigned char>` **转发**重载（花括号落在 `aad` 位置 = 空 AAD / 真实 AAD，语义正确）+ 3 个 `= delete` 兜底（花括号落在 `bool toBase64` 位置 = 编译错误 C2280）。本文 §4.3 同时补齐此前漏列的既有重载（`generateKeyAsBase64`、`encryptGcmWithIv`、无 AAD 的 `encryptGcmWithAad`、2 参 `decryptGcmWithAad` / `encryptGcmStringWithAad` / `decryptGcmToStringWithAad`） |
> | C# | 4 个带编码开关的 AAD 重载补默认值 `bool toBase64 = false`（`EncryptGcm`、`EncryptGcmWithIV`、两个 `EncryptGcmString`）；两个 `string? aad` 形参加 `in`（`EncryptGcmString`、`DecryptGcmToString`），使裸 `null` 唯一绑定 `byte[]?` 重载、CS0121 消失。⚠️ **加 `in` 是签名变化**：源码级调用点不变，但已编译的二进制需重新编译 |
> | Java | **公有签名与 1.8.0 完全一致**（54 个 `public static` 方法，`javap` 核验）：1.9.0 只补齐本文 §6.3 漏列的重载行，并把 GCM 实现收敛为私有 `gcmSeal` / `gcmOpen` / `wireGcm` / `splitGcmWire` |
> | Python | `encrypt_gcm_string` 追加**关键字专用** `iv`：`(key, plain_text, aad=b'', to_base64=False, *, iv=None)`。原有位置参数调用逐字节不变 |
> | Go | 新增 `DecryptGcmToStringWithAAD(key, ciphertextEncoded, aad)`；**IV 形参语义统一**（`nil`/空 = 随机 12 字节，非空且 ≠12 字节报错）——这是 1.9.0 的**行为变更**，见 §8.3 |
> | JavaScript | `iv` / `aad` 形参类型放宽为 `Uint8Array \| null`：省略 / `undefined` / `null` 三者等价（`iv` 三者都 = 随机 12 字节 IV）；不再共享可变的 `EMPTY_AAD` 实例（改为每次 `emptyAad()` 新建） |
> | Rust | crate 根新增再导出：`pub use hex;` + `pub use encoding::*; pub use sm2::*; pub use sm3::*; pub use sm4::*;`，故 `crossmool::encrypt_gcm_hex` 与新写法并存，旧写法 `crossmool::sm4::encrypt_gcm_hex` **仍然可用**，`crossmool::hex::decode` 也可直接用 |

---

## 目录

- [1. 概述](#1-概述)
- [2. 通用约定](#2-通用约定)
- [3. C 语言接口](#3-c-语言接口)
  - [3.1 SM2](#31-c--sm2)
  - [3.2 SM3](#32-c--sm3)
  - [3.3 SM4](#33-c--sm4)
  - [3.4 工具函数](#34-c--工具函数)
- [4. C++ 语言接口](#4-c-语言接口)
  - [4.1 SM2Util](#41-c--sm2util)
  - [4.2 SM3Util](#42-c--sm3util)
  - [4.3 SM4Util](#43-c--sm4util)
  - [4.4 工具类](#44-c--工具类)
- [5. C# 语言接口](#5-c-语言接口)
  - [5.1 SM2Util](#51-c--sm2util)
  - [5.2 SM3Util](#52-c--sm3util)
  - [5.3 SM4Util](#53-c--sm4util)
  - [5.4 EncodingUtils](#54-encodingutils)
- [6. Java 语言接口](#6-java-语言接口)
  - [6.1 SM2Util](#61-java--sm2util)
  - [6.2 SM3Util](#62-java--sm3util)
  - [6.3 SM4Util](#63-java--sm4util)
  - [6.4 工具类](#64-java--工具类)
- [7. Python 语言接口](#7-python-语言接口)
  - [7.1 SM2Util](#71-python--sm2util)
  - [7.2 SM3Util](#72-python--sm3util)
  - [7.3 SM4Util](#73-python--sm4util)
  - [7.4 辅助函数](#74-python--辅助函数)
- [8. Go 语言接口](#8-go-语言接口)
  - [8.1 SM2](#81-go--sm2)
  - [8.2 SM3](#82-go--sm3)
  - [8.3 SM4](#83-go--sm4)
  - [8.4 工具函数](#84-go--工具函数)
- [9. Rust 语言接口](#9-rust-语言接口)
  - [9.1 SM2 模块](#91-rust--sm2-模块)
  - [9.2 SM3 模块](#92-rust--sm3-模块)
  - [9.3 SM4 模块](#93-rust--sm4-模块)
  - [9.4 Encoding 模块](#94-rust--encoding-模块)
- [10. JavaScript/TypeScript 语言接口](#10-javascripttypescript-语言接口)
  - [10.1 SM2Util](#101-js--sm2util)
  - [10.2 SM3Util](#102-js--sm3util)
  - [10.3 SM4Util](#103-js--sm4util)
  - [10.4 工具函数](#104-js--工具函数)
- [11. SM4-CBC / SM4-ECB 兼容模式（DEPRECATED）](#11-sm4-cbc--sm4-ecb-兼容模式deprecated)
- [附录 A: 错误码参考](#附录-a-错误码参考)
- [附录 B: 数据格式说明](#附录-b-数据格式说明)

---

## 1. 概述

Crossmool 是一个基于国密算法（SM2 / SM3 / SM4）的跨语言工具集，旨在让应用软件开发人员可以**直接调用工具类或函数**，无需关心 mode、encode 模式、跨语言互通性等底层细节。

### 核心设计原则

- **一致的 API 风格**：所有语言提供相同概念的方法（加密/解密、签名/验签、摘要/HMAC）
- **自动格式检测**：密钥和密文输入自动识别 HEX 或 Base64 编码
- **跨语言互通**：所有语言共享统一的数据格式，确保互相可解码
- **开箱即用**：默认参数已设定，无需额外配置

### 算法实现

| 算法 | 用途 | 关键参数 |
|------|------|----------|
| SM2 | 非对称加密/签名 | C1C3C2 格式, USER_ID = "1234567812345678" |
| SM3 | 哈希摘要 / HMAC | 输出 32 字节 |
| SM4 | 对称加密 | GCM 模式, IV=12字节, Tag=16字节 |

---

## 2. 通用约定

### 2.1 编码格式

- **HEX**：十六进制小写字符串（如 `04a1b2...`）
- **Base64**：标准 Base64 编码
- 各语言库均提供自动检测，支持 HEX 和 Base64 混合输入

### 2.2 密钥格式

| 密钥类型 | 编码格式 |
|----------|----------|
| SM2 公钥 | X.509 SubjectPublicKeyInfo DER |
| SM2 私钥 | PKCS#8 PrivateKeyInfo DER |
| SM4 密钥 | 16 字节原始密钥 |

### 2.3 输出格式

| 操作 | 默认输出 | 可选输出 |
|------|----------|----------|
| SM2 加密 | HEX(C1C3C2) | Base64(C1C3C2) |
| SM2 签名 | HEX(DER) | Base64(DER) |
| SM3 摘要 | HEX(32字节) | Base64(32字节) |
| SM4 GCM 加密 | HEX(IV[12]+密文+Tag[16]) | Base64(IV[12]+密文+Tag[16]) |

### 2.4 字符集

- 默认字符集：**UTF-8**
- 明文/密文字符串均以 UTF-8 编码处理

### 2.5 SM4-GCM 可选 AAD 契约（8 语言一致）

`aad`（附加认证数据）在 8 种语言里**一律是紧跟在 `iv` 之后、编码开关之前的可选参数**（1.8.0 参数序：`key → data → iv → aad → toBase64`，`toBase64` 等编码开关永远是最后一个参数），缺省 / `NULL` / 空数组 = "无 AAD"。本节是 AAD 语义的唯一表述，各语言 SM4 小节只列入口与一行调用示例；取舍与门禁见 [`1.7.0-release-notes.md`](1.7.0-release-notes.md) §4.1。

| 项 | 约定 |
|------|------|
| 参数位置 | `aad` 在 **`iv` 之后、编码开关（`toBase64`）之前**，可选；缺省 / `NULL` / 空数组 / 空 `[]byte` / `b''` = 无 AAD。`toBase64` 永远是最后一个参数，不要写成 `(key, 明文, toBase64, aad)` 这种旧序 |
| 线格式 | **不变**：仍是 `Hex\|Base64(IV[12] ‖ 密文 ‖ Tag[16])`；AAD 只进 Tag，不进记录 |
| 空 AAD | 输出与旧接口**逐字节相同**（老密文可解；新空 AAD 密文可被旧接口解） |
| AAD 不一致 | **必须认证失败**：不许静默当空 AAD，也不许解出错误明文 |
| 兼容 | 旧函数 / 旧重载**一个不删**，参数位置不动 |
| 传递 | AAD **不能随密文传递**，必须由业务协议另行约定（例如报文头里的 `orderId`） |
| 不适用 | CBC / ECB **不支持** AAD（仅为老系统兼容，已在 API 层废弃，见第 11 章） |
| 不传 aad 的写法 | 每门语言都有一条「不传 aad」的等价入口：C/Go/Rust 是同族不带 `_aad` / `WithAAD` / `_with_aad` 的函数，C++/C#/Java 是少传 aad 的同名重载，JS 直接省略参数（或传 `undefined`/`null`），Python 用默认 `b''`。它们**只是带 aad 版本的薄包装**（内部传空值），不得复制密码逻辑；8 语言完整对照表见 [`1.9.0-canonical-api.md` §6](1.9.0-canonical-api.md) |

**AAD 与 IV 是两套规则，别混用**：本节只约束 `aad`。`iv` 的「缺省是什么意思」在 **1.9.2 已全语言统一**：省略 / `NULL` / `null` / `nil` / `None` / 长度 0 的数组或切片都表示**随机 12 字节 IV**；给了 IV 但不是 12 字节则一律显式报错（C++ `std::invalid_argument("SM4 GCM IV must be 12 bytes (96 bits)")`、C# `ArgumentException("GCM IV must be 12 bytes")`、Java `IllegalArgumentException("GCM IV must be 12 bytes")`、JS `GCM IV must be 12 bytes`、Python `ValueError('SM4 GCM IV must be 12 bytes')`、Rust `Err("GCM IV must be 12 bytes")`、C `CROSSMOOL_ERR_INVALID_PARAM`）。1.9.1 及更早不是这样：Go（1.9.0 起）与 JavaScript（`null`）把缺省当随机，但 C / C++ / C# / Java / JS 的空数组、Python 的 `iv=b''`、Rust 的 `&[]` 都**报错**——同一个「没给 IV」的意图得到两种结果，1.9.2 把这一处拉平。线格式不受影响，IV 始终随密文输出。逐语言落地表见 [`1.9.0-canonical-api.md` §6.1 之后](1.9.0-canonical-api.md)。

**要不要用 AAD？按这四问决定，默认答案是"不用"**（普通业务报文占绝大多数，传 AAD 只是给自己的互通埋一个必须两侧严格对齐的隐性契约）：

1. **这段上下文会不会跟着密文一起传输？** 会 → **不要用 AAD**（它已经在密文里，Tag 已经认证过了）。
2. **双方能不能确定性重算出同一个值？** 不能（时钟、随机数、本地计数器）→ **不要用 AAD**，改用报文里的显式字段并在业务层校验。
3. **密文会不会脱离这段上下文被搬到别的场景重放？** 会（例如把租户 A 的密文塞进租户 B 的请求）→ **该用 AAD**，把租户/订单号/协议版本放进 AAD。
4. **跨语言/跨系统对接，对方实现能否稳定传同一个 AAD？** 不确定 → **不要用 AAD**，先保证互通，再按需加固。

一句话记法：**AAD 是"给密文绑一条不随密文走、但双方都能算出来的绳索"。绑不上或算不齐，就不要绑。**

**固定向量**（16 字节 key、12 字节 IV；与 `python/crossmool/tests/test_sm4_aad.py`、`javascript/crossmool/test/sm4-aad.test.ts` 的 `aad_ascii` 常量逐字一致，向量由独立实现 OpenSSL `sm4-gcm` 冻结）：

```text
key       = 0123456789abcdeffedcba9876543210
iv        = 000102030405060708090a0b
aad       = tenant=acme;v=1
plaintext = SM4-GCM AAD interop payload

Hex 密文  = 000102030405060708090a0b066c2cbcf6f2e43f25c1c78bb2321230fa96598d3030c7d3
            29d5cd91b978f93039cdf896dc16af56b73ff5
Base64    = AAECAwQFBgcICQoLBmwsvPby5D8lwceLsjISMPqWWY0wMMfTKdXNkbl4+TA5zfiW3BavVrc/9Q==
```

同一组 `(key, 明文, iv)` 下，"不传 AAD"与"传空 AAD"两条密文逐字节相同；把 `aad` 换成别的值，解密立刻失败（各自语言的失败形态见下表）。密文前缀 12 字节就是 IV，AAD 不出现在密文里——这是"线格式不变"的直接证据。

| 语言 | AAD 不一致时的失败形态 |
|------|------|
| C | 返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT` |
| C++ | 抛 `std::runtime_error("SM4 GCM decryption failed (authentication failed)")` |
| C# | 抛 `CryptographicException` |
| Java | 抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", cause)` |
| Go | `errors.Is(err, ErrGCMAuth)` |
| Python | 抛 `ValueError` |
| Rust | 返回 `Err(String)` |
| JavaScript | 抛 `Error('SM4 GCM decryption failed (authentication failed)')` |

---

## 3. C 语言接口

**头文件位置**: `c/crossmool/include/`  
**链接库**: `libcrossmool` (基于 GmSSL)

**两条全局约定（1.9.0 文档明确）**：

**① 成功判据**：所有返回 `int` 的入口，`CROSSMOOL_SUCCESS`（值为 `0`）为成功，负数为错误码；本库**没有** `CROSSMOOL_OK` 宏（写 `CROSSMOOL_OK` 会编译不过）。

```c
#include "crossmool_error.h"   /* 或直接包含 crossmool.h */

if (ret != CROSSMOOL_SUCCESS) {   /* 不要写 CROSSMOOL_OK */
    /* 失败处理 */
}
```

**② 内存释放**：凡标注「由库内分配」的出参（`ciphertext_hex`、`plaintext`、`key_hex`、`digest_hex`、`pem_out` …）**必须**用 `crossmool_free()` 释放，**不要**用 `free()`——库与调用方的 CRT / VS 运行时版本可能不同，直接用 `free()` 会破坏堆。例外：`crossmool_sm2_keypair_t*` / `crossmool_sm2_cipher_sig_pair_t*` 这类**整结构体由库分配**的指针，用对应的 `crossmool_sm2_keypair_free()` / `crossmool_sm2_cipher_sig_pair_free()` 释放（它们内部逐个成员 `crossmool_free()` 后再释放结构体本身）。

### 3.1 C — SM2

#### 3.1.1 密钥生成

##### `crossmool_sm2_generate_keypair`

生成 SM2 密钥对（指针模式，自动分配内存）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_generate_keypair(crossmool_sm2_keypair_t** keypair)` |
| **入参** | `keypair` — 输出参数，指向密钥对指针的指针 |
| **出参** | `*keypair` — 生成的密钥对结构体 |
| **返回值** | 成功返回 0，失败返回负数错误码 |
| **注意** | 调用者需调用 `crossmool_sm2_keypair_free()` 释放内存 |

##### `crossmool_sm2_generate_keypair_hex`

生成 SM2 密钥对（HEX 编码，直接结构体）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_generate_keypair_hex(crossmool_sm2_keypair_t* keypair)` |
| **入参** | `keypair` — 输出参数，存储生成的密钥对 |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm2_generate_keypair_base64`

生成 SM2 密钥对（Base64 编码，直接结构体）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_generate_keypair_base64(crossmool_sm2_keypair_t* keypair)` |
| **入参** | `keypair` — 输出参数，存储生成的密钥对 |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm2_keypair_to_hex`

将密钥对转换为 HEX 格式（填充 `private_key_hex` / `public_key_hex` 字段）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_keypair_to_hex(crossmool_sm2_keypair_t* keypair)` |
| **入参** | `keypair` — 已生成的密钥对 |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm2_keypair_to_base64`

将密钥对转换为 Base64 格式（填充 `private_key_base64` / `public_key_base64` 字段）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_keypair_to_base64(crossmool_sm2_keypair_t* keypair)` |
| **入参** | `keypair` — 已生成的密钥对 |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm2_keypair_free`

释放密钥对内存。

| 字段 | 描述 |
|------|------|
| **签名** | `void crossmool_sm2_keypair_free(crossmool_sm2_keypair_t* keypair)` |
| **入参** | `keypair` — 要释放的密钥对指针 |

**结构体定义**：

```c
typedef struct {
    char* private_key;          // 原始私钥 (Base64 或 HEX)
    char* public_key;           // 原始公钥 (Base64 或 HEX)
    char* private_key_hex;      // HEX 格式私钥
    char* public_key_hex;       // HEX 格式公钥
    char* private_key_base64;   // Base64 格式私钥
    char* public_key_base64;    // Base64 格式公钥
} crossmool_sm2_keypair_t;

typedef struct {
    char* ciphertext;           // 密文 (与加密时格式一致)
    char* signature;            // 签名 (与签名时格式一致)
    char* ciphertext_hex;       // HEX 格式密文
    char* signature_hex;        // HEX 格式签名
    char* ciphertext_base64;    // Base64 格式密文
    char* signature_base64;     // Base64 格式签名
} crossmool_sm2_cipher_sig_pair_t;
```

**调用示例**：

```c
#include "crossmool_sm2.h"

// 生成密钥对
crossmool_sm2_keypair_t* keypair = NULL;
int ret = crossmool_sm2_generate_keypair(&keypair);
if (ret == 0) {
    printf("Public key: %s\n", keypair->public_key);
    printf("Private key: %s\n", keypair->private_key);
    crossmool_sm2_keypair_free(keypair);
}
```

---

#### 3.1.2 加密 / 解密

##### `crossmool_sm2_encrypt`

SM2 加密（字符串输入，输出 HEX 密文）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt(const char* public_key, const char* content, const char* charset, char** ciphertext_hex)` |
| **入参** | `public_key` — 公钥（支持 HEX 或 Base64） |
| | `content` — 明文字符串（C 字符串，null 结尾） |
| | `charset` — 字符集（NULL 表示 UTF-8） |
| **出参** | `ciphertext_hex` — HEX 格式密文 |
| **返回值** | 成功返回 0，失败返回负数错误码 |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `ciphertext_hex`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm2_decrypt`

SM2 解密（自动检测格式，输出字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_decrypt(const char* private_key, const char* ciphertext, const char* charset, char** plaintext_str)` |
| **入参** | `private_key` — 私钥（支持 HEX 或 Base64） |
| | `ciphertext` — 密文（HEX 或 Base64 字符串） |
| | `charset` — 字符集（NULL 表示 UTF-8） |
| **出参** | `plaintext_str` — 明文字符串 |
| **返回值** | 成功返回 0，失败返回负数错误码 |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `plaintext_str`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm2_encrypt_bytes`

SM2 加密（字节数组输入，返回字节数组）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt_bytes(const char* public_key, const unsigned char* content, size_t content_len, unsigned char** ciphertext, size_t* ciphertext_len)` |
| **入参** | `public_key` — 公钥 |
| | `content` — 明文数据, `content_len` — 明文长度 |
| **出参** | `ciphertext` — 密文字节, `ciphertext_len` — 密文长度 |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm2_encrypt_to_hex`

SM2 加密（字节数组输入，返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt_to_hex(const char* public_key, const unsigned char* content, size_t content_len, const char* charset, char** ciphertext_hex)` |

##### `crossmool_sm2_encrypt_to_base64`

SM2 加密（字节数组输入，返回 Base64 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt_to_base64(const char* public_key, const unsigned char* content, size_t content_len, const char* charset, char** ciphertext_base64)` |

##### `crossmool_sm2_decrypt_bytes`

SM2 解密（返回字节数组）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_decrypt_bytes(const char* private_key, const char* ciphertext, unsigned char** plaintext, size_t* plaintext_len)` |

##### `crossmool_sm2_decrypt_to_string`

SM2 解密并转为字符串。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_decrypt_to_string(const char* private_key, const char* ciphertext, const char* charset, char** plaintext_str)` |

**调用示例**：

```c
#include "crossmool_sm2.h"

// 加密
char* ciphertext_hex = NULL;
int ret = crossmool_sm2_encrypt(public_key_hex, "Hello, SM2!", NULL, &ciphertext_hex);
if (ret == 0) {
    printf("Ciphertext: %s\n", ciphertext_hex);

    // 解密
    char* plaintext = NULL;
    ret = crossmool_sm2_decrypt(private_key, ciphertext_hex, NULL, &plaintext);
    if (ret == 0) {
        printf("Plaintext: %s\n", plaintext);
        crossmool_free(plaintext);
    }
    crossmool_free(ciphertext_hex);
}
```

---

#### 3.1.3 签名 / 验签

##### `crossmool_sm2_sign`

SM2 签名（字符串输入，输出 HEX 签名）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_sign(const char* private_key, const char* content, const char* charset, char** signature_hex)` |
| **入参** | `private_key` — 私钥（HEX 或 Base64） |
| | `content` — 待签名数据 |
| | `charset` — 字符集（NULL 表示 UTF-8） |
| **出参** | `signature_hex` — HEX 格式签名 |
| **返回值** | 成功返回 0，失败返回负数错误码 |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `signature_hex`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm2_verify_ex`

SM2 验签（**1.9.3 起 C 的唯一字符串验签入口**；已删除的 `crossmool_sm2_verify()` 的替代）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_verify_ex(const char* public_key, const char* content, const char* charset, const char* signature, int* signature_valid)` |
| **入参** | `public_key` — 公钥（HEX 或 Base64） |
| | `content` — 原始数据, `charset` — 字符集（NULL 表示 UTF-8） |
| | `signature` — 签名（HEX 或 Base64） |
| **出参** | `signature_valid` — `1` = 签名有效，`0` = 签名无效；调用前会被清零。**必须传入非 `NULL` 指针**（传 `NULL` 返回 `CROSSMOOL_ERR_INVALID_PARAM`） |
| **返回值** | 仅表示**执行状态**：`0` = 函数已执行完（结论看 `signature_valid`），负数 = 执行/参数错误 |
| **判据** | **`rc == CROSSMOOL_SUCCESS && signature_valid == 1` 才算验签通过**；只看 `rc` 会把无效签名当通过 |
| **⚠️ 破坏性** | 1.9.2 及更早的 `crossmool_sm2_verify(public_key, content, charset, signature)` 把「签名无效」写成返回值 `0`，而 `0` 又等于 `CROSSMOOL_SUCCESS`，`if (ret != CROSSMOOL_SUCCESS) 失败` 会把伪造签名当成功（fail-open）。该函数已在 **1.9.3 移除**（见头文件注释）；迁移写法见下表 |

迁移对照（1.9.2 及更早 → 1.9.3）：

| 1.9.2 及更早 | 1.9.3 |
|---|---|
| `int ok = crossmool_sm2_verify(pub, data, cs, sig); if (ok == 1) 通过;` | `int valid = 0; int rc = crossmool_sm2_verify_ex(pub, data, cs, sig, &valid); if (rc == CROSSMOOL_SUCCESS && valid == 1) 通过;` |
| `crossmool_sm2_verify_bytes(pub, data, len, sig)`（已删除） | **C 侧不再有字节入参的验签入口**：把数据按业务编码（如 HEX）转成字符串后调 `crossmool_sm2_verify_ex()`，判据同上；或在 C++ / 其它语言侧用对应的 `verify` 重载 |

```c
int valid = 0;
int rc = crossmool_sm2_verify_ex(public_key, content, NULL, signature, &valid);
if (rc != CROSSMOOL_SUCCESS) {
    /* 执行/参数错误：不是「验证不通过」，要按错误处理 */
} else if (valid) {
    /* 签名有效 */
} else {
    /* 签名无效 */
}
```

##### `crossmool_sm2_sign_bytes`

SM2 签名（字节数组输入，返回字节数组）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_sign_bytes(const char* private_key, const unsigned char* content, size_t content_len, unsigned char** signature, size_t* signature_len)` |

##### `crossmool_sm2_sign_to_hex` / `crossmool_sm2_sign_to_base64`

字节数组输入，返回 HEX 或 Base64 签名。

##### `crossmool_sm2_verify_bytes`（**1.9.3 已删除**）

| 字段 | 描述 |
|------|------|
| **状态** | **已移除**：1.9.2 及更早期标注弃用，1.9.3 连同 `crossmool_sm2_verify()` 一并从源码与头文件删除 |
| **原因** | 与 `crossmool_sm2_verify()` 同一 fail-open 陷阱：`0` 既表示「签名无效」又等于 `CROSSMOOL_SUCCESS` |
| **替代** | 字节数据按业务编码转字符串后调 `crossmool_sm2_verify_ex()`（判据 `rc == CROSSMOOL_SUCCESS && valid == 1`）；C 侧没有字节入参的验签入口 |

---

#### 3.1.4 加密签名组合 / 验签解密

##### `crossmool_sm2_encrypt_sign`

加密并签名（字符串输入，输出 HEX 密文和签名）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt_sign(const char* enc_public_key, const char* sign_private_key, const char* content, const char* charset, crossmool_sm2_cipher_sig_pair_t** result)` |
| **入参** | `enc_public_key` — 加密公钥 |
| | `sign_private_key` — 签名私钥 |
| | `content` — 明文, `charset` — 字符集 |
| **出参** | `result` — 密文签名对（指针） |
| **返回值** | 成功返回 0，失败返回负数错误码 |
| **注意** | 调用者需调用 `crossmool_sm2_cipher_sig_pair_free()` 释放 |

##### `crossmool_sm2_verify_decrypt`

验签并解密（输出明文字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_verify_decrypt(const char* sign_public_key, const char* dec_private_key, const char* ciphertext, const char* signature, const char* charset, char** plaintext)` |
| **入参** | `sign_public_key` — 验签公钥 |
| | `dec_private_key` — 解密私钥 |
| | `ciphertext` — 密文, `signature` — 签名 |
| | `charset` — 字符集（NULL 表示 UTF-8） |
| **出参** | `plaintext` — 明文字符串 |
| **返回值** | `0` = **验签通过且解密成功**；`CROSSMOOL_ERR_SIGN_VERIFY` = **签名无效**（此时**不会**尝试解密，`plaintext` 不会被写出）；其它负数 = 执行/参数错误 |
| **注意** | 这是 C 侧「验签 + 解密」的一体化入口：验签结论折进返回码，不存在「验签失败返回 0」的歧义。调用者需调用 `crossmool_free()` 释放 `plaintext`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm2_encrypt_sign_ex`

加密签名（扩展版，支持 HEX/Base64 输出选择）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm2_encrypt_sign_ex(const char* enc_public_key, const char* sign_private_key, const unsigned char* content, size_t content_len, const char* charset, int to_base64, crossmool_sm2_cipher_sig_pair_t* result)` |

##### `crossmool_sm2_cipher_sig_pair_free`

释放密文签名对内存。

| 字段 | 描述 |
|------|------|
| **签名** | `void crossmool_sm2_cipher_sig_pair_free(crossmool_sm2_cipher_sig_pair_t* pair)` |

---

### 3.2 C — SM3

**常量**：`CROSSMOOL_SM3_DIGEST_SIZE = 32`

#### 3.2.1 杂凑

##### `crossmool_sm3_digest`

SM3 杂凑（字节数组输入，返回字节数组）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_digest(const unsigned char* data, size_t data_len, unsigned char* digest)` |
| **入参** | `data` — 输入数据, `data_len` — 数据长度 |
| **出参** | `digest` — 杂凑值（至少 32 字节） |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm3_digest_to_hex`

SM3 杂凑（字节数组输入，返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_digest_to_hex(const unsigned char* data, size_t data_len, char** digest_hex)` |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `digest_hex`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm3_digest_to_base64`

SM3 杂凑（字节数组输入，返回 Base64 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_digest_to_base64(const unsigned char* data, size_t data_len, char** digest_base64)` |

##### `crossmool_sm3_digest_str`

SM3 杂凑（字符串输入，返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_digest_str(const char* str, const char* charset, char** digest_hex)` |
| **入参** | `str` — 输入字符串, `charset` — 字符集（NULL 表示 UTF-8） |

##### `crossmool_sm3_digest_str_to_base64`

SM3 杂凑（字符串输入，返回 Base64 字符串）。

**调用示例**：

```c
#include "crossmool_sm3.h"

unsigned char data[] = "Hello, SM3!";
unsigned char digest[32];
crossmool_sm3_digest(data, strlen((char*)data), digest);

// 或直接对字符串杂凑
char* digest_hex = NULL;
crossmool_sm3_digest_str("Hello, SM3!", NULL, &digest_hex);
printf("SM3: %s\n", digest_hex);
crossmool_free(digest_hex);
```

---

#### 3.2.2 HMAC-SM3

##### `crossmool_sm3_generate_hmac_key`

生成 HMAC 密钥。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_generate_hmac_key(size_t key_length, unsigned char** key)` |
| **入参** | `key_length` — 密钥长度（**至少 32 字节**；下限常量 `CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH` = 32） |
| **出参** | `key` — 生成的密钥 |
| **返回值** | 成功返回 0；`key_length < 32` 返回 `CROSSMOOL_ERR_INVALID_PARAM`（8 语言统一口径） |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `key`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm3_hmac`

HMAC-SM3（字节数组输入，返回字节数组）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_hmac(const unsigned char* key, size_t key_len, const unsigned char* data, size_t data_len, unsigned char* mac)` |
| **入参** | `key` — HMAC 密钥, `key_len` — 密钥长度 |
| | `data` — 输入数据, `data_len` — 数据长度 |
| **出参** | `mac` — HMAC 值（至少 32 字节） |

##### `crossmool_sm3_hmac_hex`

HMAC-SM3（HEX 密钥 + 字节数据，返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_hmac_hex(const char* key_hex, const unsigned char* data, size_t data_len, char** hmac_hex)` |

##### `crossmool_sm3_hmac_str`

HMAC-SM3（字符串密钥和数据，返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_hmac_str(const char* key_str, const char* charset, const char* data_str, const char* data_charset, char** hmac_hex)` |

##### `crossmool_sm3_hmac_to_hex` / `crossmool_sm3_hmac_to_base64`

字符串接口，返回 HEX 或 Base64 HMAC。

##### `crossmool_sm3_hmac_verify`

HMAC 验证。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm3_hmac_verify(const char* key, const char* charset, const char* data, const char* data_charset, const char* received_mac)` |
| **返回值** | 验证成功返回 1，失败返回 0，错误返回负数 |

---

### 3.3 C — SM4

**常量**：

| 常量 | 值 | 含义 |
|------|-----|------|
| `CROSSMOOL_SM4_KEY_SIZE` | 16 | 密钥长度（字节） |
| `CROSSMOOL_SM4_GCM_IV_SIZE` | 12 | GCM IV 长度（字节） |
| `CROSSMOOL_SM4_GCM_TAG_SIZE` | 16 | GCM Tag 长度（字节） |

#### 3.3.1 密钥管理

##### `crossmool_sm4_generate_key`

生成 SM4 密钥。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_generate_key(unsigned char* key)` |
| **入参** | `key` — 输出参数，存储密钥（至少 16 字节） |
| **返回值** | 成功返回 0，失败返回负数错误码 |

##### `crossmool_sm4_generate_key_hex`

生成 SM4 密钥（返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_generate_key_hex(char** key_hex)` |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `key_hex`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm4_parse_hex_key`

解析 HEX 密钥字符串。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_parse_hex_key(const char* hex_key, unsigned char* key)` |
| **入参** | `hex_key` — HEX 编码的密钥 |
| **出参** | `key` — 解析后的密钥（至少 16 字节） |

##### `crossmool_sm4_generate_iv`

生成随机 IV（12 字节）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_generate_iv(unsigned char* iv)` |

#### 3.3.2 GCM 加密/解密

##### `crossmool_sm4_encrypt_gcm_hex` ⭐ 推荐

SM4 GCM 加密（返回 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_encrypt_gcm_hex(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_hex)` |
| **入参** | `key` — 密钥（16 字节） |
| | `plaintext` — 明文数据, `plaintext_len` — 明文长度 |
| **出参** | `ciphertext_hex` — HEX(IV[12]+密文+Tag[16]) |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `ciphertext_hex`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm4_encrypt_gcm_base64`

SM4 GCM 加密（返回 Base64 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_encrypt_gcm_base64(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_base64)` |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `ciphertext_base64`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm4_encrypt_gcm_base64_iv`

SM4 GCM 加密（调用方指定 IV，返回 Base64 字符串），与 `crossmool_sm4_encrypt_gcm_hex_iv` 对称：同一组 `(key, plaintext, iv)` 下，Hex 与 Base64 两个出口编码的是同一串 `IV‖CT‖Tag` 字节。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_encrypt_gcm_base64_iv(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* iv, char** ciphertext_base64)` |
| **入参** | `key` — 密钥（16 字节）；`plaintext`/`plaintext_len` — 明文；`iv` — IV（12 字节） |
| **出参** | `ciphertext_base64` — Base64(IV‖密文‖Tag) |
| **注意** | 需 `crossmool_free()` 释放；用于复现固定 IV 的 Base64 向量，常规业务用不带 `_iv` 的版本 |

##### `crossmool_sm4_decrypt_gcm_hex` ⭐ 推荐

SM4 GCM 解密（从 HEX 字符串）。

| 字段 | 描述 |
|------|------|
| **签名** | `int crossmool_sm4_decrypt_gcm_hex(const unsigned char* key, const char* ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)` |
| **入参** | `key` — 密钥（16 字节） |
| | `ciphertext_hex` — HEX(IV+密文+Tag) |
| **出参** | `plaintext` — 明文, `plaintext_len` — 明文长度 |
| **注意** | 调用者需调用 `crossmool_free()` 释放 `plaintext`；不要用 `free()`（跨 CRT / 不同 VS 运行时版本会破坏堆） |

##### `crossmool_sm4_decrypt_gcm_base64`

SM4 GCM 解密（从 Base64 字符串）。

**调用示例**：

```c
#include "crossmool_sm4.h"

unsigned char key[16];
crossmool_sm4_generate_key(key);

unsigned char plaintext[] = "Hello, SM4!";
char* ciphertext_hex = NULL;
crossmool_sm4_encrypt_gcm_hex(key, plaintext, strlen((char*)plaintext), &ciphertext_hex);
printf("Ciphertext: %s\n", ciphertext_hex);

unsigned char* decrypted = NULL;
size_t decrypted_len = 0;
crossmool_sm4_decrypt_gcm_hex(key, ciphertext_hex, &decrypted, &decrypted_len);
printf("Decrypted: %.*s\n", (int)decrypted_len, decrypted);

crossmool_free(ciphertext_hex);
crossmool_free(decrypted);
```

#### 3.3.3 GCM 带 AAD（`aad` 在 `iv` 之后、编码开关之前）

语义只写一次：[2.5 SM4-GCM 可选 AAD 契约](#25-sm4-gcm-可选-aad-契约8-语言一致)——`aad` 紧跟在 `iv` 之后、`out`/`out_len` 等出参之前、编码开关之前，空=无 AAD、只进 Tag 不进线格式、AAD 不一致必须失败。`aad = NULL` 时 `aad_len` 必须为 0，否则返回 `CROSSMOOL_ERR_INVALID_PARAM`。

| 函数 | 什么时候用 |
|------|------|
| `crossmool_sm4_encrypt_gcm_hex_aad(key, plaintext, plaintext_len, aad, aad_len, &ct_hex)` | 随机 IV + Hex 出口；**只有需要绑定上下文（订单号/租户/序号等）时才选这条**，普通业务报文用无 AAD 的 `crossmool_sm4_encrypt_gcm_hex` |
| `crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plaintext, plaintext_len, iv, aad, aad_len, &ct_hex)` | 固定 IV + Hex 出口，只用于复现向量 |
| `crossmool_sm4_encrypt_gcm_base64_aad(key, plaintext, plaintext_len, aad, aad_len, &ct_b64)` | 随机 IV + Base64 出口 |
| `crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plaintext, plaintext_len, iv, aad, aad_len, &ct_b64)` | 固定 IV + Base64 出口 |
| `crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex, aad, aad_len, &pt, &pt_len)` | 解 Hex 记录；AAD 不一致返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT` |
| `crossmool_sm4_decrypt_gcm_base64_aad(key, ct_b64, aad, aad_len, &pt, &pt_len)` | 解 Base64 记录；语义同上 |
| `crossmool_sm4_encrypt_gcm_str_hex_aad(key, plaintext_str, aad, aad_len, &ct_hex)` | UTF-8 字符串进、随机 IV + Hex 出 |
| `crossmool_sm4_encrypt_gcm_str_base64_aad(key, plaintext_str, aad, aad_len, &ct_b64)` | UTF-8 字符串进、随机 IV + Base64 出 |
| `crossmool_sm4_decrypt_gcm_hex_str_aad(key, ct_hex, aad, aad_len, &pt_str)` | Hex 记录 → UTF-8 字符串（NUL 结尾，调用方 `free`） |
| `crossmool_sm4_decrypt_gcm_base64_str_aad(key, ct_b64, aad, aad_len, &pt_str)` | Base64 记录 → UTF-8 字符串 |

**不需要 AAD 时**：上述每个函数都有一一对应命名的「无 AAD 版」——即去掉 `_aad` 且去掉 `aad, aad_len` 两个参数（如 `crossmool_sm4_encrypt_gcm_str_hex`、`crossmool_sm4_decrypt_gcm_hex`）。它们内部就是调带 `_aad` 的版本并传 `NULL, 0`，输出与「传空 AAD」逐字节相同，也与 1.7.x 的无 AAD 输出一致。判断标准：**只要不关心 AAD，一律用不带 `_aad` 的版本**，不要自己传 `NULL, 0`。

**调用示例**：

```c
const unsigned char aad[] = "orderId=20261228";
char* ciphertext_hex = NULL;
/* 输出仍是 Hex(IV[12] ‖ 密文 ‖ Tag[16])，AAD 不出现在密文里 */
crossmool_sm4_encrypt_gcm_hex_aad(key, plaintext, plaintext_len,
                                  aad, sizeof(aad) - 1, &ciphertext_hex);

unsigned char* plaintext_out = NULL;
size_t plaintext_out_len = 0;
int rc = crossmool_sm4_decrypt_gcm_hex_aad(key, ciphertext_hex,
                                           aad, sizeof(aad) - 1,
                                           &plaintext_out, &plaintext_out_len);
if (rc == CROSSMOOL_ERR_ENCRYPT_DECRYPT) { /* AAD 或密文被改过，不返回明文 */ }

crossmool_free(ciphertext_hex);
crossmool_free(plaintext_out);
```

---

### 3.4 C — 工具函数

##### `crossmool_error_string`

获取错误描述。

| 字段 | 描述 |
|------|------|
| **签名** | `const char* crossmool_error_string(int error_code)` |
| **入参** | `error_code` — 错误码 |
| **出参** | 错误描述字符串（静态，无需释放） |

##### `crossmool_version`

获取库版本号。

| 字段 | 描述 |
|------|------|
| **签名** | `const char* crossmool_version(void)` |
| **出参** | 版本号字符串（格式：`major.minor.patch`） |

##### `crossmool_is_hex_string` / `crossmool_is_base64_string`

判断字符串是否为 HEX / Base64 格式。

##### `crossmool_hex_encode` / `crossmool_hex_decode`

HEX 编解码。

##### `crossmool_base64_encode` / `crossmool_base64_decode`

Base64 编解码。

##### `crossmool_string_to_bytes` / `crossmool_bytes_to_string`

字符串与字节数组转换（支持字符集）。

##### `crossmool_cleanup`

清理全局资源。

---

## 4. C++ 语言接口

**头文件位置**: `cpp/crossmool/include/`  
**命名空间**: 全局（无命名空间）  
**底层库**: GmSSL（C++ 封装）

### 4.1 C++ — SM2Util

**类**: `SM2Util`（所有方法为 `static`）

**内部结构体**：

```cpp
struct KeyPair {
    std::string publicKey;
    std::string privateKey;
};

struct CiphertextSignaturePair {
    std::string ciphertext;
    std::string signature;
};
```

#### 4.1.1 密钥生成

##### `generateKeyPairBase64`

| 字段 | 描述 |
|------|------|
| **签名** | `static KeyPair generateKeyPairBase64()` |
| **入参** | 无 |
| **出参** | `KeyPair` — Base64 编码的公私钥对 |

##### `generateKeyPairHex`

| 字段 | 描述 |
|------|------|
| **签名** | `static KeyPair generateKeyPairHex()` |
| **出参** | `KeyPair` — HEX 编码的公私钥对（公钥 130 字符 hex，私钥 64 字符 hex） |

##### `generateKeyPairRaw`

| 字段 | 描述 |
|------|------|
| **签名** | `static KeyPair generateKeyPairRaw()` |
| **入参** | 无 |
| **出参** | `KeyPair` — X.509/PKCS#8 DER 的 HEX 编码公私钥对 |
| **说明** | 公钥为 X.509 SubjectPublicKeyInfo DER 的 HEX 编码，私钥为 PKCS#8 PrivateKeyInfo DER 的 HEX 编码。与 Go `GenerateKeyPair()` / Rust `generate_keypair()` 输出格式兼容。 |

**调用示例**：

```cpp
#include "SM2Util.h"

auto keypair = SM2Util::generateKeyPairHex();
std::cout << "Public: " << keypair.publicKey << std::endl;
std::cout << "Private: " << keypair.privateKey << std::endl;

// 或生成 DER 原始格式
auto rawKeypair = SM2Util::generateKeyPairRaw();
```

---

#### 4.1.2 加密 / 解密

##### `encrypt` / `encryptToBytes` / `encryptToHex` / `encryptToBase64`

| 方法 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `encryptToBytes` | `static std::vector<unsigned char> encryptToBytes(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content)` | `publicKey` — 公钥字节, `content` — 明文字节 | 密文字节 |
| `encryptToBytes` | `static std::vector<unsigned char> encryptToBytes(const std::string& publicKey, const std::string& content, const std::string& charset = "UTF-8")` | `publicKey` — 公钥字符串, `content` — 明文字符串 | 密文字节 |
| `encryptToHex` | `static std::string encryptToHex(const std::string& publicKey, const std::string& content)` | 同上 | HEX 密文 |
| `encryptToBase64` | `static std::string encryptToBase64(const std::string& publicKey, const std::string& content)` | 同上 | Base64 密文 |
| `encrypt` | `static std::string encrypt(const std::string& publicKey, const std::string& content, bool toBase64 = false)` | `toBase64` — false=HEX, true=Base64 | HEX 或 Base64 密文 |

##### `decrypt` / `decryptToBytes` / `decryptToCharset`

| 方法 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `decryptToBytes` | `static std::vector<unsigned char> decryptToBytes(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content)` | 私钥字节 + 密文字节 | 明文字节 |
| `decryptToBytes` | `static std::vector<unsigned char> decryptToBytes(const std::string& privateKey, const std::string& content)` | 私钥字符串 + 密文字符串 | 明文字节 |
| `decryptToCharset` | `static std::string decryptToCharset(const std::string& privateKey, const std::string& content, const std::string& charset = "UTF-8")` | 同上 + `charset` | 明文字符串 |
| `decrypt` | `static std::string decrypt(const std::string& privateKey, const std::string& content)` | 私钥字符串 + 密文字符串 | UTF-8 明文 |

**调用示例**：

```cpp
auto keypair = SM2Util::generateKeyPairHex();

// 加密
std::string ciphertext = SM2Util::encrypt(keypair.publicKey, "Hello, SM2!");
std::cout << "Encrypted: " << ciphertext << std::endl;

// 解密
std::string plaintext = SM2Util::decrypt(keypair.privateKey, ciphertext);
std::cout << "Decrypted: " << plaintext << std::endl;
```

---

#### 4.1.3 签名 / 验签

| 方法 | 签名 | 出参 |
|------|------|------|
| `sign` | `static std::vector<unsigned char> sign(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content)` | 签名字节 |
| `sign` | `static std::vector<unsigned char> sign(const std::string& privateKey, const std::string& content, const std::string& charset = "UTF-8")` | 签名字节 |
| `signToHex` | `static std::string signToHex(const std::string& privateKey, const std::string& content)` | HEX 签名 |
| `signToBase64` | `static std::string signToBase64(const std::string& privateKey, const std::string& content)` | Base64 签名 |
| `sign` | `static std::string sign(const std::string& privateKey, const std::string& content, bool toBase64 = false)` | HEX 或 Base64 签名 |
| `verify` | `static bool verify(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content, const std::vector<unsigned char>& signature)` | 验证结果 |
| `verify` | `static bool verify(const std::string& publicKey, const std::string& content, const std::string& signature, const std::string& charset = "UTF-8")` | 验证结果 |

#### 4.1.4 加密签名组合

| 方法 | 签名 |
|------|------|
| `encryptSign` | `static CiphertextSignaturePair encryptSign(const std::string& encPublicKey, const std::string& signPrivateKey, const std::string& content, bool toBase64 = false)` |
| `verifyDecrypt` | `static std::string verifyDecrypt(const std::string& signPublicKey, const std::string& decPrivateKey, const std::string& content, const std::string& signature)` |

---

### 4.2 C++ — SM3Util

**类**: `SM3Util`（所有方法为 `static`）

#### 杂凑

| 方法 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `digest` | `static std::vector<unsigned char> digest(const std::vector<unsigned char>& input)` | `input` — 输入字节 | 杂凑字节 |
| `digestToHex` | `static std::string digestToHex(const std::vector<unsigned char>& input)` | `input` — 输入字节 | HEX 杂凑值 |
| `digestToStr` | `static std::string digestToStr(const std::vector<unsigned char>& input, bool toBase64 = false)` | `toBase64` — false=HEX, true=Base64 | HEX/Base64 杂凑值 |
| `digestToStr` | `static std::string digestToStr(const std::string& input, const std::string& charset = "UTF-8", bool toBase64 = false)` | 字符串输入 + 字符集 | HEX/Base64 杂凑值 |
| `digestToStr` | `static std::string digestToStr(const std::string& input)` | 字符串输入（UTF-8） | HEX 杂凑值（默认） |

#### HMAC-SM3

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateHmacKey` | `static std::vector<unsigned char> generateHmacKey(int keyLengthInBytes = 32)` | 随机 HMAC 密钥 |
| `generateHmacKeyToStr` | `static std::string generateHmacKeyToStr(int keyLengthInBytes = 32, bool toBase64 = false)` | HEX/Base64 密钥 |
| `hmac` | `static std::vector<unsigned char> hmac(const std::vector<unsigned char>& key, const std::vector<unsigned char>& data)` | HMAC 字节 |
| `hmac` | `static std::vector<unsigned char> hmac(const std::string& key, const std::string& data)` | HMAC 字节 |
| `hmacToStr` | `static std::string hmacToStr(const std::vector<unsigned char>& key, const std::vector<unsigned char>& data, bool toBase64 = false)` | HEX/Base64 HMAC |
| `hmacToStr` | `static std::string hmacToStr(const std::string& key, const std::string& data, bool toBase64 = false)` | HEX/Base64 HMAC |
| `hmacVerify` | `static bool hmacVerify(const std::string& key, const std::string& data, const std::string& receivedHmac)` | 验证结果 |

**调用示例**：

```cpp
#include "SM3Util.h"

std::string hash = SM3Util::digestToStr("Hello, SM3!");
std::cout << "SM3: " << hash << std::endl;

auto key = SM3Util::generateHmacKey();
auto mac = SM3Util::hmacToStr(key, std::vector<unsigned char>(data, data+len));
```

---

### 4.3 C++ — SM4Util

**类**: `SM4Util`（所有方法为 `static`）

| 方法 | 签名 | 出参 |
|------|------|------|
下表为 `cpp/crossmool/include/SM4Util.h` 的**全部** GCM 相关 `public static` 重载（含 `= delete` 的兜底项），共 21 行：

| 方法 | 签名 | 出参 / 说明 |
|------|------|------|
| `generateKey` | `static std::vector<unsigned char> generateKey()` | 16 字节随机密钥 |
| `generateKeyAsHex` | `static std::string generateKeyAsHex()` | HEX 密钥 |
| `generateKeyAsBase64` | `static std::string generateKeyAsBase64()` | Base64 密钥 |
| `parseHexKey` | `static std::vector<unsigned char> parseHexKey(const std::string& hexKey)` | 解析后的密钥字节 |
| `encryptGcm` | `static std::string encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64 = false)` | HEX/Base64 密文（随机 IV） |
| `encryptGcm`（**删除**） | `static std::string encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, std::initializer_list<unsigned char> ambiguousBraces) = delete` | **不存在**：`{}` 落在 `toBase64` 位置 → 编译错误 C2280 |
| `encryptGcmWithIv` | `static std::string encryptGcmWithIv(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)` | HEX/Base64 密文（指定 12 字节 IV） |
| `encryptGcmWithIv`（**删除**） | `static std::string encryptGcmWithIv(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, std::initializer_list<unsigned char> ambiguousBraces) = delete` | **不存在**：`{}` 落在 `toBase64` 位置 → C2280 |
| `encryptGcmWithAad` | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& aad, bool toBase64 = false)` | HEX/Base64 密文（指定 IV + AAD） |
| **`encryptGcmWithAad`（花括号转发 ⭐）** | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, std::initializer_list<unsigned char> aad)` | HEX 密文；**转发**到上一行的 vector 版本：`{}` = 空 AAD、`{0x61,0x62}` = 2 字节 AAD |
| `encryptGcmWithAad`（无 AAD 重载） | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)` | HEX/Base64 密文（等价空 AAD） |
| `encryptGcmWithAad`（**删除**） | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& aad, std::initializer_list<unsigned char> ambiguousBraces) = delete` | **不存在**：`{}` 落在第 5 参 `toBase64` 位置 → C2280 |
| `encryptGcmString` | `static std::string encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText)` | **HEX** 密文（随机 IV） |
| `decryptGcm` | `static std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 明文字节（自动检测 HEX/Base64） |
| `decryptGcmWithAad` | `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)` | 明文字节（自动检测 HEX/Base64） |
| `decryptGcmWithAad`（无 AAD 重载） | `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 明文字节（等价空 AAD，与 `decryptGcm` 完全等价） |
| `encryptGcmStringWithAad` | `static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText, const std::vector<unsigned char>& aad)` | HEX 密文（随机 IV） |
| `encryptGcmStringWithAad`（无 AAD 重载） | `static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText)` | HEX 密文（等价空 AAD，与 `encryptGcmString` 逐字节相同） |
| `decryptGcmToString` | `static std::string decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | UTF-8 明文（自动检测 HEX/Base64） |
| `decryptGcmToStringWithAad` | `static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)` | UTF-8 明文 |
| `decryptGcmToStringWithAad`（无 AAD 重载） | `static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | UTF-8 明文（等价空 AAD） |

所有 AAD 入口的 `aad` 均位于 `iv`（或明文）之后、`toBase64` 之前；`toBase64` 是最后一个参数，编码开关不会出现在 `aad` 之前。空 `std::vector` / 空花括号 `{}` = 无 AAD（语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)）；AAD 不一致抛 `std::runtime_error`；无 GmSSL 构建下带 AAD 调用同样抛 `std::runtime_error`（不会退化成假实现）。

**⚠️ 花括号 `{}` 在 C++ 里的两种归宿（1.9.0 必读，这是 C++ 与其他语言最大的差别）**

`std::vector<unsigned char>` 可由 `{...}` 构造，`bool` 也能由 `{}`（值初始化 = `false`）得到，所以「同一个 `{}` 落在不同形参位置」在 1.8.0 会被静默解析成两种完全不同的语义。1.9.0 按位置把规则**定死**，不再靠调用方记头文件：

| 花括号出现在 | 例子 | 1.9.0 结果 |
|---|---|---|
| **`aad` 位置（第 4 参）** | `encryptGcmWithAad(key, in, iv, {})` / `encryptGcmWithAad(key, in, iv, {0x61,0x62})` | **转发**重载接住花括号 → 构造 `std::vector` → 转调 vector 版本：`{}` = **空 AAD**（无 AAD），`{0x61,0x62}` = **2 字节 AAD**。语义正确、零歧义，1.8.0 合法的非空花括号写法继续可用 |
| **`bool toBase64` 位置（第 3 / 第 5 参）** | `encryptGcm(key, in, {})` / `encryptGcmWithIv(key, in, iv, {})` / `encryptGcmWithAad(key, in, iv, aad, {})` | **`= delete`** → **MSVC C2280 编译错误**。那里没有「空 AAD / 空数据」的合理语义，静默取 `toBase64=false` 只会让调用方误判输出编码 |

正确写法一览：

```cpp
// ① 想要默认输出（Hex）：不写编码开关
std::string c1 = SM4Util::encryptGcm(key, in);            // Hex
// ② 想要 Base64：显式写 true，不要用 {}
std::string c2 = SM4Util::encryptGcm(key, in, true);      // Base64
// ③ 要空明文：显式构造空容器，不要用 {}
std::string c3 = SM4Util::encryptGcm(key, std::vector<unsigned char>());
// ④ 要传 AAD：写在 aad 位置（花括号或容器都行）
std::string c4 = SM4Util::encryptGcmWithAad(key, in, iv, {});                 // 空 AAD
std::string c5 = SM4Util::encryptGcmWithAad(key, in, iv, {'o','r','d'});      // 3 字节 AAD
std::string c6 = SM4Util::encryptGcmWithAad(key, in, iv, {'o','r','d'}, true); // 3 字节 AAD + Base64
```

**调用示例**：

```cpp
#include "SM4Util.h"

auto key = SM4Util::generateKey();
std::string encrypted = SM4Util::encryptGcm(key, std::vector<unsigned char>(plaintext, plaintext+len));
auto decrypted = SM4Util::decryptGcm(key, encrypted);

/* 带 AAD：固定 IV 便于复现向量，aad 在 iv 之后、toBase64 之前；空 aad 与不带 AAD 的密文逐字节相同 */
std::vector<unsigned char> iv(12, 0x00), aad{'o','r','d','e','r','I','d','=','2','0','2','6','1','2','2','8'};
std::string sealed = SM4Util::encryptGcmWithAad(key, std::vector<unsigned char>(plaintext, plaintext+len), iv, aad);
auto opened = SM4Util::decryptGcmWithAad(key, sealed, aad);
```

---

### 4.4 C++ — 工具类

#### Base64Util

| 方法 | 签名 |
|------|------|
| `encodeBase64Str` | `static std::string encodeBase64Str(const std::vector<unsigned char>& bytes)` |
| `decodeBase64Str` | `static std::vector<unsigned char> decodeBase64Str(const std::string& base64)` |
| `isBase64String` | `static bool isBase64String(const std::string& str)` |

#### HexUtil

| 方法 | 签名 |
|------|------|
| `encodeHexStr` | `static std::string encodeHexStr(const std::vector<unsigned char>& bytes)` |
| `decodeHexStr` | `static std::vector<unsigned char> decodeHexStr(const std::string& hex)` |
| `isHexString` | `static bool isHexString(const std::string& str)` |

#### StringUtil

| 方法 | 签名 |
|------|------|
| `stringToBytes` | `static std::vector<unsigned char> stringToBytes(const std::string& str, const std::string& charset = "UTF-8")` |
| `bytesToString` | `static std::string bytesToString(const std::vector<unsigned char>& bytes, const std::string& charset = "UTF-8")` |
| `isHexString` | `static bool isHexString(const std::string& str)` |
| `isBase64String` | `static bool isBase64String(const std::string& str)` |

---

## 5. C# 语言接口

**命名空间**: `Crossmool.Crypto`  
**底层库**: BouncyCastle (Org.BouncyCastle)

### 5.1 C# — SM2Util

**类**: `public static class SM2Util`

#### 5.1.1 密钥生成

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateKeyPair` | `public static string generateKeyPair()` | JSON 格式密钥（`{"privateKeyHex":"...","publicKeyHex":"..."}`） |
| `exportPrivateKeyPem` | `public static string exportPrivateKeyPem(byte[] privateKeyBytes)` | PEM 格式私钥 |
| `exportPublicKeyPem` | `public static string exportPublicKeyPem(byte[] publicKeyBytes)` | PEM 格式公钥 |
| `importPrivateKeyPem` | `public static byte[] importPrivateKeyPem(string pem)` | 私钥字节 |
| `importPublicKeyPem` | `public static byte[] importPublicKeyPem(string pem)` | 公钥字节 |

#### 5.1.2 加密 / 解密

| 方法 | 签名 | 出参 |
|------|------|------|
| `encrypt` | `public static byte[] encrypt(byte[] publicKeyBytes, byte[] originalTextBytes)` | 密文字节 |
| `encrypt` | `public static string encrypt(string publicKeyString, string originalText, bool toBase64 = false)` | HEX/Base64 密文 |
| `encryptToHex` | `public static string encryptToHex(string publicKeyString, string originalText)` | HEX 密文 |
| `encryptToBase64` | `public static string encryptToBase64(string publicKeyString, string originalText)` | Base64 密文 |
| `decrypt` | `public static byte[] decrypt(byte[] privateKeyBytes, byte[] encryptedTextBytes)` | 明文字节 |
| `decrypt` | `public static string decrypt(string privateKeyString, string encryptedText)` | UTF-8 明文 |
| `decryptFromHex` | `public static string decryptFromHex(string privateKeyString, string encryptedTextHex)` | UTF-8 明文 |

#### 5.1.3 签名 / 验签

| 方法 | 签名 | 出参 |
|------|------|------|
| `sign` | `public static byte[] sign(byte[] privateKeyBytes, byte[] messageBytes)` | 签名字节 |
| `sign` | `public static string sign(string privateKeyString, string message, bool toBase64 = false)` | HEX/Base64 签名 |
| `signToHex` | `public static string signToHex(string privateKeyString, string message)` | HEX 签名 |
| `signToBase64` | `public static string signToBase64(string privateKeyString, string message)` | Base64 签名 |
| `verify` | `public static bool verify(byte[] publicKeyBytes, byte[] messageBytes, byte[] signatureBytes)` | 验证结果 |
| `verify` | `public static bool verify(string publicKeyString, string message, string signatureString)` | 验证结果 |

#### 5.1.4 加密签名组合

| 方法 | 签名 |
|------|------|
| `encryptSign` | `public static (byte[] ciphertext, byte[] signature) encryptSign(byte[] publicKeyBytes, byte[] privateKeyBytes, byte[] messageBytes)` |
| `encryptSign` | `public static (string ciphertext, string signature) encryptSign(string publicKeyString, string privateKeyString, string message, bool toBase64 = false)` |
| `verifyDecrypt` | `public static string verifyDecrypt(string signPublicKeyString, string decPrivateKeyString, string ciphertextString, string signatureString)` |

**调用示例**：

```csharp
using Crossmool.Crypto;

string jsonKeyPair = SM2Util.generateKeyPair();
// {"privateKeyHex":"...", "publicKeyHex":"..."}

string encrypted = SM2Util.encrypt(publicKeyHex, "Hello, SM2!");
string decrypted = SM2Util.decrypt(privateKeyHex, encrypted);
Console.WriteLine(decrypted);

string signature = SM2Util.sign(privateKeyHex, "Hello");
bool valid = SM2Util.verify(publicKeyHex, "Hello", signature);
```

---

### 5.2 C# — SM3Util

**类**: `public static class SM3Util`

#### 杂凑

| 方法 | 签名 | 出参 |
|------|------|------|
| `digest` | `public static byte[] digest(byte[] input)` | 杂凑字节 |
| `digestToStr` | `public static string digestToStr(byte[] input, bool toBase64 = false)` | HEX/Base64 杂凑 |
| `digest` | `public static string digest(string input, bool toBase64 = false)` | HEX/Base64 杂凑 |
| `digestBase64` | `public static string digestBase64(string input)` | Base64 杂凑 |

#### HMAC-SM3

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateHmacKey` | `public static byte[] generateHmacKey(int keyLengthInBytes = 32)` | 随机 HMAC 密钥 |
| `generateHmacKeyToStr` | `public static string generateHmacKeyToStr(int keyLengthInBytes = 32, bool toBase64 = false)` | HEX/Base64 密钥 |
| `hmac` | `public static byte[] hmac(byte[] key, byte[] data)` | HMAC 字节 |
| `hmac` | `public static byte[] hmac(string key, string data)` | HMAC 字节 |
| `hmacToStr` | `public static string hmacToStr(byte[] key, byte[] data, bool toBase64 = false)` | HEX/Base64 HMAC |
| `hmacToStr` | `public static string hmacToStr(string key, string data, bool toBase64 = false)` | HEX/Base64 HMAC |
| `hmacVerify` | `public static bool hmacVerify(string key, string data, string receivedHmac)` | 验证结果 |

---

### 5.3 C# — SM4Util

**类**: `public static class SM4Util`

| 方法 | 签名 | 出参 |
|------|------|------|
| `GenerateKey` | `public static byte[] GenerateKey()` | 16 字节随机密钥 |
| `GenerateKeyAsHex` | `public static string GenerateKeyAsHex()` | HEX 密钥 |
| `GenerateKeyAsBase64` | `public static string GenerateKeyAsBase64()` | Base64 密钥 |
| `ParseHexKey` | `public static byte[] ParseHexKey(string hexKey)` | 解析后的密钥 |
| `EncryptGcm` | `public static string EncryptGcm(byte[] key, byte[] plaintext, bool toBase64 = false)` | HEX/Base64(IV+密文+Tag) |
| `EncryptGcmWithIV` | `public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, bool toBase64 = false)` | HEX/Base64(IV+密文+Tag) |
| `EncryptGcmHex` | `public static string EncryptGcmHex(byte[] key, byte[] plaintext)` | HEX(IV+密文+Tag) |
| `DecryptGcm` | `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded)` | 明文字节（自动检测） |
| `DecryptGcmFromHex` | `public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex)` | 明文字节 |
| `EncryptGcmString` | `public static string EncryptGcmString(byte[] key, string plainText, bool toBase64 = false)` | HEX/Base64 密文 |
| `DecryptGcmToString` | `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded)` | UTF-8 明文 |
| `EncryptGcm`（AAD 重载） | `public static string EncryptGcm(byte[] key, byte[] plaintext, byte[]? aad, bool toBase64 = false)` | HEX/Base64(IV+密文+Tag) |
| `EncryptGcmWithIV`（AAD 重载） | `public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, byte[]? aad, bool toBase64 = false)` | HEX/Base64(IV+密文+Tag) |
| `EncryptGcmHex`（AAD 重载） | `public static string EncryptGcmHex(byte[] key, byte[] plaintext, byte[]? aad)` | HEX(IV+密文+Tag) |
| `DecryptGcm`（`TextFormat` 重载） | `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)` | 明文字节 |
| `DecryptGcm`（AAD 重载） | `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad)` / `(..., byte[]? aad, TextFormat ciphertextFormat)` | 明文字节 |
| `DecryptGcmFromHex`（AAD 重载） | `public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex, byte[]? aad)` | 明文字节 |
| `EncryptGcmString`（AAD 重载 · **`in string?`** ⭐） | `public static string EncryptGcmString(byte[] key, string plainText, in string? aad, bool toBase64 = false)` | HEX/Base64 密文（字符串 AAD 按 UTF-8 取字节） |
| `EncryptGcmString`（AAD 重载 · `byte[]?`） | `public static string EncryptGcmString(byte[] key, string plainText, byte[]? aad, bool toBase64 = false)` | HEX/Base64 密文（字节 AAD） |
| `DecryptGcmToString`（AAD 重载） | `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad)` | UTF-8 明文 |
| `DecryptGcmToString`（AAD 重载 · **`in string?`** ⭐） | `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, in string? aad)` | UTF-8 明文 |
| `DecryptGcmToString`（AAD + `TextFormat`） | `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)` | UTF-8 明文 |
| `DecryptGcmToString`（`TextFormat` 重载） | `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)` | UTF-8 明文 |
| `EncryptGcmRaw` ⭐（**1.9.3 起 `public`**） | `public static byte[] EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)` | 裸字节（IV‖密文‖Tag，**不带编码**） |
| `EncryptGcmString`（**字符串密钥**，1.9.3 新增） | `public static string EncryptGcmString(string keyHex, string plainText, bool toBase64 = false)` | HEX/Base64 密文 |
| `EncryptGcmString`（**字符串密钥** + AAD，1.9.3 新增） | `public static string EncryptGcmString(string keyHex, string plainText, string? aad, bool toBase64 = false)` | HEX/Base64 密文（字符串 AAD 按 UTF-8 取字节） |
| `DecryptGcmToString`（**字符串密钥**，1.9.3 新增） | `public static string DecryptGcmToString(string keyHex, string ciphertextEncoded)` | UTF-8 明文 |
| `DecryptGcmToString`（**字符串密钥** + AAD，1.9.3 新增） | `public static string DecryptGcmToString(string keyHex, string ciphertextEncoded, string? aad)` | UTF-8 明文 |
| `EncryptCbcString`（**字符串密钥**，1.9.3 新增，`[Obsolete]`） | `public static string EncryptCbcString(string keyHex, string plainText)` | Hex(IV‖密文) |
| `EncryptCbcString`（**字符串密钥** + IV，1.9.3 新增，`[Obsolete]`） | `public static string EncryptCbcString(string keyHex, string plainText, string ivHex)` | Hex(IV‖密文) |
| `DecryptCbcToString`（**字符串密钥**，1.9.3 新增，`[Obsolete]`） | `public static string DecryptCbcToString(string keyHex, string ciphertextHex)` | UTF-8 明文 |
| `EncryptEcbString`（**字符串密钥**，1.9.3 新增，`[Obsolete]`） | `public static string EncryptEcbString(string keyHex, string plainText)` | Hex(密文) |
| `DecryptEcbToString`（**字符串密钥**，1.9.3 新增，`[Obsolete]`） | `public static string DecryptEcbToString(string keyHex, string ciphertextHex)` | UTF-8 明文 |

C# 的 `aad` 位于 `iv`/密文之后、`toBase64` 与 `TextFormat` 之前（参数序 `key → data → iv → aad → toBase64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)）：`byte[] aad` 是**原始字节**，`string aad` 按 **UTF-8 字面量**取字节；AAD 不一致抛 `CryptographicException`；空 AAD 走旧路径，密文逐字节不变。

**⚠️ 两个 1.9.0 关键细节**

1. **`toBase64` 一律有默认值 `= false`**：只想传 AAD 时直接写 `EncryptGcm(key, plain, aad)`，不用补 `false`。
2. **`in string? aad` 是为了消 `null` 二义**：`EncryptGcmString` / `DecryptGcmToString` 同时有 `byte[]? aad` 与 `string? aad` 两个重载，裸 `null` 会同时匹配两者（CS0121）。`in` 形参**不接收 `null` 字面量**，于是：
   - `EncryptGcmString(key, text, null)` / `EncryptGcmToString(key, ct, null)` → 唯一解析到 **`byte[]? aad`** 重载（= 无 AAD），1.8.0 的 CS0121 消失；
   - 传字符串 AAD 照旧：`EncryptGcmString(key, text, "orderId=1")` 绑定 `in string?` 重载（调用点**不需要**写 `in` 关键字，`string` 变量与表达式同样可用）；
   - 显式声明「无 AAD」也可以写 `(byte[]?)null` 或 `Array.Empty<byte>()`；
   - 反射取形参时该形参类型是 `String&`（`in` 即 `[In] ref`）。
   该 `in` 修饰属于**签名变化**：源码级调用点不变，但已编译的程序集需依赖方重新编译。

**调用示例**：

```csharp
byte[] key = SM4Util.GenerateKey();
string encrypted = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello, SM4!"));
byte[] decrypted = SM4Util.DecryptGcm(key, encrypted);
Console.WriteLine(Encoding.UTF8.GetString(decrypted));

// 带 AAD：编码开关前传字节数组（字符串重载按 UTF-8 取字节），失败抛 CryptographicException
byte[] aad = Encoding.UTF8.GetBytes("orderId=20261228");
string sealed_ = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello, SM4!"), aad, false);
byte[] opened = SM4Util.DecryptGcm(key, sealed_, aad);

// 1.9.0：toBase64 有默认值，只想传 AAD 时不用补 false
string sealed2 = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello, SM4!"), aad);

// 1.9.0：裸 null 不再 CS0121 —— in string? 不接收 null，唯一解析到 byte[]? 重载（= 无 AAD）
string noAad = SM4Util.EncryptGcmString(key, "Hello, SM4!", null);
string plain1 = SM4Util.DecryptGcmToString(key, noAad, null);

// 字符串 AAD 照旧绑定 in string? 重载，调用点不写 in
string textAad = SM4Util.EncryptGcmString(key, "Hello, SM4!", "orderId=20261228");
string plain2 = SM4Util.DecryptGcmToString(key, textAad, "orderId=20261228");
```

**⭐ 1.9.3 新增：9 个字符串密钥入口**

C# 一直是 8 种语言里唯一「只收 `byte[]` 密钥」的实现，与其它 7 种语言的 `keyHex` 入口不对称。1.9.3 补上 9 个重载（GCM 4 个 + CBC 3 个 + ECB 2 个），并把 `EncryptGcmRaw` 由 `private` 改为 `public`：

```csharp
// keyHex = 32 个十六进制字符（16 字节密钥）；ivHex = 32 个十六进制字符（16 字节 IV）
string keyHex = SM4Util.GenerateKeyAsHex();

string sealedGcm = SM4Util.EncryptGcmString(keyHex, "Hello, SM4!");
string openedGcm = SM4Util.DecryptGcmToString(keyHex, sealedGcm);

// GCM + 字符串 AAD
string sealedAad = SM4Util.EncryptGcmString(keyHex, "Hello, SM4!", "orderId=20261228");
string openedAad = SM4Util.DecryptGcmToString(keyHex, sealedAad, "orderId=20261228");

// 裸字节（不带 Hex/Base64 编码），1.9.3 起 public
byte[] raw = SM4Util.EncryptGcmRaw(SM4Util.ParseHexKey(keyHex), Encoding.UTF8.GetBytes("Hello, SM4!"));
```

三条约束（照 1.9.3 源码）：

1. **只做「解析 Hex → 委托既有 `byte[]` 重载」**：解析出来的字节直接交给同名 `byte[]` 版本，不复制一份实现，所以密文/明文与「自己 `ParseHexKey` 再调 `byte[]` 重载」逐字节相同。
2. **长度是硬要求**：`keyHex` 必须是 32 个十六进制字符；CBC 的 `ivHex` 同样必须是 32 个十六进制字符（CBC 的 IV 是 16 字节，不是 GCM 的 12 字节）。空串、非法字符、长度不对一律抛 `ArgumentException`，异常消息里带形参名（`keyHex` / `ivHex`），不会静默补齐或截断。
3. **CBC / ECB 的 5 个字符串入口仍标 `[Obsolete]`**，与既有 `byte[]` 版本同一理由：CBC/ECB 无认证，仅用于兼容老系统；新代码用 GCM。标 `[Obsolete]` 不等于删除，调用能编译（按项目设置可能产生告警）。

影响面：纯增量——既有成员一个未删、签名一个未改，所以升级 1.9.3 **不需要改任何既有调用代码**。

---

### 5.4 EncodingUtils

**类**: `public static class EncodingUtils`（位于 `Crossmool.Crypto.Utils` 命名空间）

| 方法 | 签名 |
|------|------|
| `Utf8GetBytes` | `public static byte[] Utf8GetBytes(string s)` |
| `Utf8GetString` | `public static string Utf8GetString(byte[] bytes)` |
| `ToBase64` | `public static string ToBase64(byte[] bytes)` |
| `FromBase64` | `public static byte[] FromBase64(string base64)` |
| `ToHex` | `public static string ToHex(byte[] bytes)` |
| `FromHex` | `public static byte[] FromHex(string hex)` |
| `LooksLikeHex` | `public static bool LooksLikeHex(string s)` |
| `ParseBase64OrHex` | `public static byte[] ParseBase64OrHex(string s)` |

---

## 6. Java 语言接口

**包名**: `cc.iili.tools.crossmool`  
**底层库**: BouncyCastle (org.bouncycastle)

### 6.1 Java — SM2Util

**类**: `public class SM2Util`（静态方法类）

**数据类**：

```java
// cc.iili.tools.crossmool.bean.SerialKeyPair
public class SerialKeyPair {
    private String publicKey;
    private String privateKey;
    // + getters/setters/constructors
}

// cc.iili.tools.crossmool.bean.CiphertextSignaturePair
public class CiphertextSignaturePair {
    private String ciphertext;
    private String signature;
    // + getters/setters/constructors
}
```

#### 6.1.1 密钥生成

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateKeyPair` | `public static KeyPair generateKeyPair()` | `java.security.KeyPair` (JCA) |
| `generateKeyPairBase64` | `public static SerialKeyPair generateKeyPairBase64()` | Base64 编码密钥对 |
| `generateKeyPairHex` | `public static SerialKeyPair generateKeyPairHex()` | HEX 编码密钥对 |

#### 6.1.2 加密 / 解密

| 方法 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `encryptToBytes` | `public static byte[] encryptToBytes(byte[] publicKey, byte[] content)` | 公钥字节 + 明文字节 | 密文字节 |
| `encryptToBytes` | `public static byte[] encryptToBytes(String publicKey, String content, Charset charset)` | 公钥 + 明文字符串 + 字符集 | 密文字节 |
| `encryptToBytes` | `public static byte[] encryptToBytes(String publicKey, String content)` | 公钥 + 明文字符串（UTF-8） | 密文字节 |
| `encryptToHex` | `public static String encryptToHex(String publicKey, String content)` | 同上 | HEX 密文 |
| `encryptToBase64` | `public static String encryptToBase64(String publicKey, String content)` | 同上 | Base64 密文 |
| `encrypt` | `public static String encrypt(String publicKey, String content, boolean toBase64)` | `toBase64` — false=HEX, true=Base64 | HEX/Base64 密文 |
| **`encrypt` ⭐** | `public static String encrypt(String publicKey, String content)` | 同上（默认 HEX） | HEX 密文 |
| `decryptToBytes` | `public static byte[] decryptToBytes(byte[] privateKey, byte[] content)` | 私钥字节 + 密文字节 | 明文字节 |
| `decryptToBytes` | `public static byte[] decryptToBytes(String privateKey, String content)` | 私钥 + 密文字符串（HEX/Base64） | 明文字节 |
| `decryptToCharset` | `public static String decryptToCharset(String privateKey, String content, Charset charset)` | 同上 + 字符集 | 明文字符串 |
| **`decrypt` ⭐** | `public static String decrypt(String privateKey, String content)` | 同上（UTF-8 输出） | 明文字符串 |

#### 6.1.3 签名 / 验签

| 方法 | 签名 | 出参 |
|------|------|------|
| `sign` | `public static byte[] sign(byte[] privateKey, byte[] content)` | 签名字节 |
| `sign` | `public static byte[] sign(byte[] privateKey, byte[] content, byte[] userId)` | 签名字节（自定义 userID） |
| `sign` | `public static byte[] sign(String privateKey, String content, Charset charset)` | 签名字节 |
| `sign` | `public static byte[] sign(String privateKey, String content, String userId, Charset charset)` | 签名字节（自定义 userID） |
| `signToHex` | `public static String signToHex(String privateKey, String content)` | HEX 签名 |
| `signToBase64` | `public static String signToBase64(String privateKey, String content)` | Base64 签名 |
| `sign` | `public static String sign(String privateKey, String content, boolean toBase64)` | HEX/Base64 签名 |
| **`sign` ⭐** | `public static String sign(String privateKey, String content)` | HEX 签名（默认） |
| `verify` | `public static boolean verify(byte[] publicKeyBytes, byte[] content, byte[] signature)` | 验证结果 |
| `verify` | `public static boolean verify(byte[] publicKeyBytes, byte[] content, byte[] signature, byte[] userId)` | 验证结果（自定义 userID） |
| `verify` | `public static boolean verify(String publicKey, String content, String signature, Charset charset)` | 验证结果 |
| `verify` | `public static boolean verify(String publicKey, String content, String signature, String userId)` | 验证结果（自定义 userID，UTF-8） |
| **`verify` ⭐** | `public static boolean verify(String publicKey, String content, String signature)` | 验证结果（UTF-8） |

#### 6.1.4 加密签名组合

| 方法 | 签名 |
|------|------|
| `encryptSign` | `public static CiphertextSignaturePair encryptSign(String encPublicKey, String signPrivateKey, String content, boolean toBase64)` |
| **`encryptSign` ⭐** | `public static CiphertextSignaturePair encryptSign(String encPublicKey, String signPrivateKey, String content)` |
| `encryptSignWithHexKeys` | `public static CiphertextSignaturePair encryptSignWithHexKeys(String encPublicKey, String signPrivateKey, String content)` |
| `encryptSignWithBase64Keys` | `public static CiphertextSignaturePair encryptSignWithBase64Keys(String encPublicKey, String signPrivateKey, String content)` |
| `encryptSignWithSameFormatKeys` | `public static CiphertextSignaturePair encryptSignWithSameFormatKeys(String encPublicKey, String signPrivateKey, String content)` |
| **`verifyDecrypt` ⭐** | `public static String verifyDecrypt(String signPublicKey, String decPrivateKey, String content, String signature)` |
| `verifyDecrypt` | `public static String verifyDecrypt(String signPublicKey, String decPrivateKey, CiphertextSignaturePair cipherSigPair)` |

**调用示例**：

```java
import cc.iili.tools.crossmool.tool.SM2Util;
import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;

// 生成密钥对
SerialKeyPair keypair = SM2Util.generateKeyPairHex();
System.out.println("Public: " + keypair.getPublicKey());
System.out.println("Private: " + keypair.getPrivateKey());

// 加密/解密
String encrypted = SM2Util.encrypt(keypair.getPublicKey(), "Hello, SM2!");
String decrypted = SM2Util.decrypt(keypair.getPrivateKey(), encrypted);
System.out.println(decrypted);  // Hello, SM2!

// 签名/验签
String signature = SM2Util.sign(keypair.getPrivateKey(), "Hello");
boolean valid = SM2Util.verify(keypair.getPublicKey(), "Hello", signature);

// 加密签名组合
CiphertextSignaturePair pair = SM2Util.encryptSign(publicKey, privateKey, "Hello");
String plain = SM2Util.verifyDecrypt(pubKey, privKey, pair.getCiphertext(), pair.getSignature());
```

---

### 6.2 Java — SM3Util

**类**: `public class SM3Util`

#### 杂凑

| 方法 | 签名 | 出参 |
|------|------|------|
| `digest` | `public static byte[] digest(byte[] input)` | 杂凑字节 |
| `digestToHex` | `public static String digestToHex(byte[] input)` | HEX 杂凑 |
| `digestToStr` | `public static String digestToStr(byte[] input, boolean toBase64)` | HEX/Base64 杂凑 |
| `digestToStr` | `public static String digestToStr(byte[] input)` | HEX 杂凑（默认） |
| `digestToStr` | `public static String digestToStr(String input, Charset charset, boolean toBase64)` | HEX/Base64 杂凑 |
| **`digestToStr` ⭐** | `public static String digestToStr(String input, boolean toBase64)` | HEX/Base64 杂凑（UTF-8） |
| **`digestToStr` ⭐** | `public static String digestToStr(String input)` | HEX 杂凑（默认, UTF-8） |

> 同时提供 `messageDigest*` 系列方法使用 JCA API。

#### HMAC-SM3

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateHmacKey` | `public static byte[] generateHmacKey(int keyLengthInBytes)` | 随机密钥（≥32字节） |
| `generateHmacKey` | `public static byte[] generateHmacKey()` | 32 字节密钥（默认） |
| `generateHmacKeyToStr` | `public static String generateHmacKeyToStr(int keyLengthInBytes, boolean toBase64)` | HEX/Base64 密钥 |
| `generateHmacKeyToStr` | `public static String generateHmacKeyToStr(boolean toBase64)` | 32 字节 HEX/Base64 密钥 |
| `hmac` | `public static byte[] hmac(byte[] key, byte[] data)` | HMAC 字节 |
| `hmac` | `public static byte[] hmac(String key, String data)` | HMAC 字节 |
| `hmacToStr` | `public static String hmacToStr(byte[] key, byte[] data, boolean toBase64)` | HEX/Base64 HMAC |
| **`hmacToStr` ⭐** | `public static String hmacToStr(byte[] key, byte[] data)` | HEX HMAC（默认） |
| `hmacToStr` | `public static String hmacToStr(String key, String data, boolean toBase64)` | HEX/Base64 HMAC |
| **`hmacToStr` ⭐** | `public static String hmacToStr(String key, String data)` | HEX HMAC（默认） |
| `hmacVerify` | `public static boolean hmacVerify(String key, String data, String receivedHmac)` | 验证结果 |

**调用示例**：

```java
import cc.iili.tools.crossmool.tool.SM3Util;

String hash = SM3Util.digestToStr("Hello, SM3!");
System.out.println(hash);  // HEX 杂凑值

byte[] hmacKey = SM3Util.generateHmacKey();
String mac = SM3Util.hmacToStr(hmacKey, someData);
```

---

### 6.3 Java — SM4Util

**类**: `public class SM4Util`

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateKey` | `public static byte[] generateKey()` | 16 字节随机密钥 |
| `generateKeyAsHex` | `public static String generateKeyAsHex()` | HEX 密钥 |
| `generateKeyAsBase64` | `public static String generateKeyAsBase64()` | Base64 密钥 |
| `parseHexKey` | `public static byte[] parseHexKey(String hexKey)` | 解析后的密钥 |
| `parseBase64Key` | `public static byte[] parseBase64Key(String base64Key)` | 解析后的密钥 |
| `parseKey` | `public static byte[] parseKey(String key)` | 自动检测 HEX/Base64 |
| `generateKeyAsString` | `public static String generateKeyAsString(boolean toBase64)` | `true` = Base64 密钥，`false` = HEX 密钥 |
| `generateGcmIv` | `public static byte[] generateGcmIv()` | 12 字节随机 IV |
| `encryptGcmNative` | `public static String encryptGcmNative(byte[] key, byte[] input)` | Base64(IV+密文) |
| `encryptGcmNative` | `public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv)` | Base64(IV+密文) |
| `decryptGcmNative` | `public static byte[] decryptGcmNative(byte[] key, String encodedData)` | 明文字节 |
| `decryptGcmNativeToString` | `public static String decryptGcmNativeToString(byte[] key, String encodedData)` | UTF-8 明文 |
| `encryptGcmJca` | `public static String encryptGcmJca(byte[] key, String plainText)` | Base64(IV+密文) |
| `encryptGcmJca` | `public static String encryptGcmJca(byte[] key, String plainText, byte[] iv)` | Base64(IV+密文) |
| `decryptGcmJca` | `public static String decryptGcmJca(byte[] key, String encodedData)` | UTF-8 明文 |
| `decryptGcmJcaToBytes` | `public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData)` | 明文字节 |
| `encryptGcmHex` | `public static String encryptGcmHex(byte[] key, byte[] plaintext)` | HEX(IV+密文+Tag)，随机 IV |
| `encryptGcmBase64` | `public static String encryptGcmBase64(byte[] key, byte[] plaintext)` | Base64(IV+密文+Tag)，随机 IV |
| `encryptGcmHex`（固定 IV） | `public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv)` | HEX(IV+密文+Tag) |
| `encryptGcmBase64`（固定 IV） | `public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv)` | Base64(IV+密文+Tag) |
| `encryptToHex` | `public static String encryptToHex(byte[] key, byte[] plaintext)` | HEX 密文（= `encryptGcmHex` 随机 IV 语义） |
| `encryptToBase64` | `public static String encryptToBase64(byte[] key, byte[] plaintext)` | Base64 密文（= `encryptGcmBase64` 随机 IV 语义） |
| **`encrypt` ⭐** | `public static String encrypt(byte[] key, byte[] plaintext, boolean toBase64)` | HEX/Base64 密文 |
| **`encrypt` ⭐** | `public static String encrypt(byte[] key, byte[] plaintext)` | HEX 密文 |
| **`encrypt` ⭐** | `public static String encrypt(String key, String plaintext, boolean toBase64)` | HEX/Base64 密文 |
| **`encrypt` ⭐** | `public static String encrypt(String key, String plaintext)` | HEX 密文 |
| **`decrypt` ⭐** | `public static String decrypt(byte[] key, String ciphertext)` | UTF-8 明文 |
| **`decrypt` ⭐** | `public static String decrypt(String key, String ciphertext)` | UTF-8 明文 |
| `decryptToBytes` | `public static byte[] decryptToBytes(byte[] key, String ciphertext)` | 明文字节 |
| `decryptGcm` | `public static byte[] decryptGcm(byte[] key, String encodedData)` | 明文字节（自动检测 HEX/Base64） |
| `encryptGcmNative`（AAD 重载） | `public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv, byte[] aad)` | Base64(IV+密文+Tag) |
| `decryptGcmNative`（AAD 重载） | `public static byte[] decryptGcmNative(byte[] key, String encodedData, byte[] aad)` | 明文字节 |
| `decryptGcmNativeToString`（AAD 重载） | `public static String decryptGcmNativeToString(byte[] key, String encodedData, byte[] aad)` | UTF-8 明文 |
| `encryptGcmJca`（AAD 重载） | `public static String encryptGcmJca(byte[] key, String plainText, byte[] iv, byte[] aad)` | Base64(IV+密文+Tag) |
| `decryptGcmJcaToBytes`（AAD 重载） | `public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData, byte[] aad)` | 明文字节 |
| `decryptGcmJca`（AAD 重载） | `public static String decryptGcmJca(byte[] key, String encodedData, byte[] aad)` | UTF-8 明文 |
| `encryptGcmHex`（AAD 重载） | `public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv, byte[] aad)` | HEX(IV+密文+Tag) |
| `encryptGcmBase64`（AAD 重载） | `public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv, byte[] aad)` | Base64(IV+密文+Tag) |
| `decryptToBytes`（AAD 重载） | `public static byte[] decryptToBytes(byte[] key, String ciphertext, byte[] aad)` | 明文字节 |
| `decryptGcm`（AAD 重载） | `public static byte[] decryptGcm(byte[] key, String encodedData, byte[] aad)` | 明文字节 |

Java 的 `aad` 位于 `iv` 之后、编码开关之前（参数序 `key → data → iv → aad → toBase64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)），`null` = 无 AAD；Native 路径走 BC `AEADParameters`、JCA 路径走 `Cipher.updateAAD`（`GCMParameterSpec(...,aad)` 要到 JDK 22 才有）；失败统一抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", cause)`。
注意：全表参数顺序已按 1.8.0 统一为**密钥在前、数据在后**（`encryptGcmNative(key, input, iv, aad)`、`encryptGcmJca(key, plainText, iv, aad)`、`encrypt(key, plaintext, toBase64)`）；1.5.0 之前的 `(input, key)` 旧序已不再支持。

**1.9.0 说明（文档补齐，不是 API 变更）**：

- 本表已按 `SM4Util.java` 的 `public static` 成员逐条补齐：GCM 与密钥管理共 **40** 个入口（含上面新补的 `generateKeyAsString`、`encryptToHex`、`encryptToBase64`、`decryptToBytes`、`decryptGcm`、`encryptGcmHex` / `encryptGcmBase64` 的 2 参与 3 参版本、`decryptGcmJcaToBytes` 2 参版本），另有 14 个 CBC / ECB 入口（已在第 11 章标注废弃），合计 **54** 个 `public static` 方法，与 `javap -public` 输出一致（本类无 public 字段）。
- **公有签名与 1.8.0 完全一致**：1.9.0 只把内部 GCM 实现收敛为 4 个**私有**辅助方法——`gcmSeal(key, iv, plain, aad)`、`gcmOpen(key, iv, cipherText, aad)`、`wireGcm(iv, cipherText)`、`splitGcmWire(data)`。它们是 `private static`，**不属于公有 API**，上层调用方不需要（也无法）直接使用；这里写出名称只为解释「为什么各行实现看起来都只有一行委托」，旧代码无需改动。

**调用示例**：

```java
import cc.iili.tools.crossmool.tool.SM4Util;

String hexKey = SM4Util.generateKeyAsHex();
String encrypted = SM4Util.encrypt(hexKey, "Hello, SM4!");
System.out.println(encrypted);
String decrypted = SM4Util.decrypt(hexKey, encrypted);
System.out.println(decrypted);  // Hello, SM4!

// 带 AAD：aad 紧跟 iv，空/null 即无 AAD，不一致抛 SecurityException
byte[] key = SM4Util.parseHexKey(hexKey);
byte[] aad = "orderId=20261228".getBytes(StandardCharsets.UTF_8);
String sealed = SM4Util.encryptGcmHex(key, "Hello, SM4!".getBytes(StandardCharsets.UTF_8), iv, aad);
byte[] opened = SM4Util.decryptGcm(key, sealed, aad);
```

---

### 6.4 Java — 工具类

#### HexUtil

| 方法 | 签名 |
|------|------|
| `isHexString` | `public static boolean isHexString(String str)` |
| `encodeHexStr` | `public static String encodeHexStr(byte[] data)` |
| `decodeHexStr` | `public static byte[] decodeHexStr(String hex)` |

#### Base64Util

| 方法 | 签名 |
|------|------|
| `isBase64String` | `public static boolean isBase64String(String str)` |
| `encodeBase64Str` | `public static String encodeBase64Str(byte[] data)` |
| `decodeBase64Str` | `public static byte[] decodeBase64Str(String base64)` |

---

## 7. Python 语言接口

**包名**: `crossmool`  
**导入方式**: `from crossmool import ...`  
**底层库**: gmssl

### 7.1 Python — SM2Util

**类**: `SM2Util`（所有方法为 `@staticmethod`）

#### 7.1.1 密钥生成

| 方法 | 签名 | 出参 |
|------|------|------|
| `generate_keypair_raw` | `@staticmethod generate_keypair_raw() -> (str, str)` | `(private_hex, public_hex)` |

#### 7.1.2 加密 / 解密

| 方法 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `encrypt_to_hex` | `@staticmethod encrypt_to_hex(public_key, content: bytes) -> str` | `public_key` — 公钥（HEX/Base64/bytes）, `content` — 明文字节 | HEX 密文 |
| `encrypt_to_base64` | `@staticmethod encrypt_to_base64(public_key, content: bytes) -> str` | 同上 | Base64 密文 |
| `decrypt_from_hex` | `@staticmethod decrypt_from_hex(private_key, cipher_hex: str, public_key=None) -> bytes` | `private_key` — 私钥, `cipher_hex` — HEX 密文 | 明文字节 |
| `decrypt_from_base64` | `@staticmethod decrypt_from_base64(private_key, cipher_b64: str) -> bytes` | 私钥 + Base64 密文 | 明文字节 |
| **`encrypt` ⭐** | `@staticmethod encrypt(public_key, content: str, to_base64: bool = False) -> str` | `content` — UTF-8 字符串 | HEX/Base64 密文 |
| **`decrypt` ⭐** | `@staticmethod decrypt(private_key, cipher_text: str) -> str` | 自动检测 HEX/Base64 | UTF-8 明文 |

#### 7.1.3 签名 / 验签

| 方法 | 签名 | 出参 |
|------|------|------|
| `sign_to_der` | `@staticmethod sign_to_der(private_key, content: bytes) -> bytes` | DER 签名字节 |
| `sign_to_hex` | `@staticmethod sign_to_hex(private_key, content: bytes) -> str` | HEX 签名 |
| `sign_to_base64` | `@staticmethod sign_to_base64(private_key, content: bytes) -> str` | Base64 签名 |
| `verify` | `@staticmethod verify(public_key, content: bytes, signature) -> bool` | 验证结果 |
| **`sign` ⭐** | `@staticmethod sign(private_key, content: str, to_base64: bool = False) -> str` | HEX/Base64 签名 |
| **`verify_str` ⭐** | `@staticmethod verify_str(public_key, content: str, signature: str) -> bool` | 验证结果 |

**调用示例**：

```python
from crossmool import SM2Util

# 生成密钥对
priv_hex, pub_hex = SM2Util.generate_keypair_raw()

# 加密/解密
encrypted = SM2Util.encrypt(pub_hex, "Hello, SM2!")
decrypted = SM2Util.decrypt(priv_hex, encrypted)
print(decrypted)  # Hello, SM2!

# 签名/验签
sig = SM2Util.sign(priv_hex, "Hello")
valid = SM2Util.verify_str(pub_hex, "Hello", sig)
print(valid)  # True
```

---

### 7.2 Python — SM3Util

**类**: `SM3Util`

#### 杂凑

| 方法 | 签名 | 出参 |
|------|------|------|
| `digest` | `@staticmethod digest(data: bytes) -> bytes` | 杂凑字节 |
| `digest_to_hex` | `@staticmethod digest_to_hex(data: bytes) -> str` | HEX 杂凑 |
| `digest_to_base64` | `@staticmethod digest_to_base64(data: bytes) -> str` | Base64 杂凑 |
| `digest_to_str` | `@staticmethod digest_to_str(data: bytes, to_base64: bool = False) -> str` | HEX/Base64 杂凑 |
| **`digest_str` ⭐** | `@staticmethod digest_str(input_str: str, to_base64: bool = False) -> str` | HEX/Base64 杂凑 |

#### HMAC-SM3

| 方法 | 签名 | 出参 |
|------|------|------|
| `generate_hmac_key` | `@staticmethod generate_hmac_key(key_length: int = 32) -> bytes` | 随机密钥 |
| `generate_hmac_key_to_str` | `@staticmethod generate_hmac_key_to_str(key_length: int = 32, to_base64: bool = False) -> str` | HEX/Base64 密钥 |
| `hmac` | `@staticmethod hmac(key: bytes, data: bytes) -> bytes` | HMAC 字节 |
| `hmac_from_str` | `@staticmethod hmac_from_str(key_str: str, data_str: str) -> bytes` | HMAC 字节 |
| `hmac_to_hex` | `@staticmethod hmac_to_hex(key: bytes, data: bytes) -> str` | HEX HMAC |
| `hmac_to_base64` | `@staticmethod hmac_to_base64(key: bytes, data: bytes) -> str` | Base64 HMAC |
| `hmac_to_str` | `@staticmethod hmac_to_str(key: bytes, data: bytes, to_base64: bool = False) -> str` | HEX/Base64 HMAC |
| **`hmac_str` ⭐** | `@staticmethod hmac_str(key_str: str, data_str: str, to_base64: bool = False) -> str` | HEX/Base64 HMAC |
| `hmac_verify` | `@staticmethod hmac_verify(key_str: str, data_str: str, received_hmac: str) -> bool` | 验证结果 |

**调用示例**：

```python
from crossmool import SM3Util

hash_hex = SM3Util.digest_str("Hello, SM3!")
print(hash_hex)

key = SM3Util.generate_hmac_key()
mac = SM3Util.hmac_to_hex(key, b"data")
```

---

### 7.3 Python — SM4Util

**类**: `SM4Util`

| 方法 | 签名 | 出参 |
|------|------|------|
| `generate_key` | `@staticmethod generate_key() -> bytes` | 16 字节随机密钥 |
| `generate_key_hex` | `@staticmethod generate_key_hex() -> str` | HEX 密钥 |
| `generate_key_base64` | `@staticmethod generate_key_base64() -> str` | Base64 密钥 |
| `parse_hex_key` | `@staticmethod parse_hex_key(hex_key: str) -> bytes` | 解析后的密钥 |
| `encrypt_gcm` | `@staticmethod encrypt_gcm(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'', to_base64: bool = False) -> str` | HEX/Base64 密文 |
| `encrypt_gcm_hex` | `@staticmethod encrypt_gcm_hex(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str` | HEX 密文 |
| `decrypt_gcm` | `@staticmethod decrypt_gcm(key: bytes, ciphertext_str: str, aad: Optional[bytes] = b'') -> bytes` | 明文字节（自动检测） |
| `decrypt_gcm_from_hex` | `@staticmethod decrypt_gcm_from_hex(key: bytes, hex_str: str, aad: Optional[bytes] = b'') -> bytes` | 明文字节 |
| **`encrypt_gcm_string` ⭐** | `@staticmethod encrypt_gcm_string(key: bytes, plain_text: str, aad: Optional[bytes] = b'', to_base64: bool = False, *, iv: Optional[bytes] = None) -> str` | HEX/Base64 密文；`iv` 是 **1.9.0 新增关键字专用**参数 |
| **`decrypt_gcm_to_string` ⭐** | `@staticmethod decrypt_gcm_to_string(key: bytes, ciphertext_str: str, aad: Optional[bytes] = b'') -> str` | UTF-8 明文 |
| `encrypt_gcm_base64` | `@staticmethod encrypt_gcm_base64(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str` | Base64 密文 |
| `decrypt_gcm_from_base64` | `@staticmethod decrypt_gcm_from_base64(key: bytes, base64_str: str, aad: Optional[bytes] = b'') -> bytes` | 明文字节（仅 Base64 输入） |
| `encrypt_gcm_string_with_iv` | `@staticmethod encrypt_gcm_string_with_iv(key: bytes, plain_text: str, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str` | HEX 密文（固定 IV） |
| `encrypt_gcm_string_with_iv_base64` | `@staticmethod encrypt_gcm_string_with_iv_base64(key: bytes, plain_text: str, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str` | Base64 密文（固定 IV） |

Python 的 `aad` 位于 `iv` 之后、`to_base64` 之前（参数序 `key → plaintext → iv → aad → to_base64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)）：`aad=None` 等同空 AAD（`b''`）；传 `str` 抛 `TypeError`；AAD 不一致抛 `ValueError`。

**⚠️ 1.9.0：`encrypt_gcm_string` 的 `iv` 是「关键字专用」（`*` 之后）**

```python
# 位置参数顺序一个字没变（1.8.0 老代码逐字节不变）
ct1 = SM4Util.encrypt_gcm_string(key, "Hello", b"orderId=1", True)
# 想指定 IV 只能写关键字（1.9.0 新增能力）
ct2 = SM4Util.encrypt_gcm_string(key, "Hello", iv=b"\x00" * 12, aad=b"orderId=1")
# ct3 = SM4Util.encrypt_gcm_string(key, "Hello", b"orderId=1", True, b"\x00"*12)  # ❌ TypeError
```

`iv=None`（默认）或 `iv=b''`（长度 0，**1.9.2 起**）= 随机 12 字节 IV；给了非空 IV 就**必须**正好 12 字节，否则抛 `ValueError('SM4 GCM IV must be 12 bytes')`。固定 IV 只用于可复现场景（已知答案测试、跨语言夹具、老报文互通），生产调用方必须省略。

**调用示例**：

```python
from crossmool import SM4Util

key = SM4Util.generate_key()
encrypted = SM4Util.encrypt_gcm_string(key, "Hello, SM4!")
decrypted = SM4Util.decrypt_gcm_to_string(key, encrypted)
print(decrypted)  # Hello, SM4!

# 带 AAD：aad 在 to_base64 之前，None / b'' 即无 AAD，不一致抛 ValueError
sealed = SM4Util.encrypt_gcm_string(key, "Hello, SM4!", aad=b"orderId=20261228")
opened = SM4Util.decrypt_gcm_to_string(key, sealed, aad=b"orderId=20261228")
```

---

### 7.4 Python — 辅助函数

**模块**: `crossmool.encoding`

| 函数 | 签名 |
|------|------|
| `is_hex_string` | `(s: str) -> bool` |
| `is_base64_string` | `(s: str) -> bool` |
| `hex_to_bytes` | `(hex_str: str) -> bytes` |
| `bytes_to_hex` | `(b: bytes) -> str` |
| `base64_to_bytes` | `(s: str) -> bytes` |
| `bytes_to_base64` | `(b: bytes) -> str` |
| `detect_string_encoding` | `(s: str) -> "hex" \| "base64" \| "unknown"` |
| `utf8_to_bytes` | `(s: str) -> bytes` |
| `bytes_to_utf8` | `(b: bytes) -> str` |

**SM2 密钥转换函数** (`sm2_util` 模块):

| 函数 | 签名 |
|------|------|
| `sm2_public_key_to_raw_hex` | `(key_input) -> str` (uncompressed 格式: 04+X+Y) |
| `sm2_private_key_to_raw_hex` | `(key_input) -> str` (32 字节 HEX) |

---

## 8. Go 语言接口

**包名**: `crossmool`  
**导入**: `import "..."`（包路径取决于项目结构）  
**底层库**: `github.com/emmansun/gmsm`

### 8.1 Go — SM2

#### 8.1.1 类型定义

```go
type CiphertextSignaturePair struct {
    Ciphertext string
    Signature  string
}
```

#### 8.1.2 密钥生成

| 函数 | 签名 | 出参 |
|------|------|------|
| `GenerateKeyPair` | `func GenerateKeyPair() (pubDer []byte, privDer []byte, err error)` | X.509/PKCS#8 DER 编码 |
| `GenerateKeyPairHex` | `func GenerateKeyPairHex() (pubHex string, privHex string, err error)` | HEX 密钥 |
| `GenerateKeyPairBase64` | `func GenerateKeyPairBase64() (pubB64 string, privB64 string, err error)` | Base64 密钥 |

#### 8.1.3 底层字节接口

| 函数 | 签名 | 出参 |
|------|------|------|
| `EncryptBytes` | `func EncryptBytes(pubDer []byte, content []byte) ([]byte, error)` | C1C3C2 密文字节 |
| `DecryptBytes` | `func DecryptBytes(privDer []byte, ciphertext []byte) ([]byte, error)` | 明文字节 |
| `SignBytes` | `func SignBytes(privDer []byte, content []byte) ([]byte, error)` | ASN.1 签名字节 |
| `VerifyBytes` | `func VerifyBytes(pubDer []byte, content []byte, signature []byte) (bool, error)` | 验证结果 |

#### 8.1.4 字符串接口（推荐）

| 函数 | 签名 | 入参 | 出参 |
|------|------|------|------|
| `Encrypt` | `func Encrypt(encPublicKey string, content string, toBase64 bool) (string, error)` | `toBase64` — false=HEX, true=Base64 | HEX/Base64 密文 |
| **`EncryptDefault` ⭐** | `func EncryptDefault(encPublicKey string, content string) (string, error)` | HEX 公钥 | HEX 密文 |
| **`Decrypt` ⭐** | `func Decrypt(privKey string, ciphertext string) (string, error)` | 自动检测 HEX/Base64 | UTF-8 明文 |
| `Sign` | `func Sign(signPrivateKey string, content string, toBase64 bool) (string, error)` | `toBase64` — false=HEX, true=Base64 | HEX/Base64 签名 |
| **`SignDefault` ⭐** | `func SignDefault(signPrivateKey string, content string) (string, error)` | HEX/Base64 私钥 | HEX 签名 |
| **`Verify` ⭐** | `func Verify(publicKey string, content string, signature string) (bool, error)` | 自动检测 HEX/Base64 | 验证结果 |
| `EncryptSign` | `func EncryptSign(encPublicKey string, signPrivateKey string, content string, toBase64 bool) (*CiphertextSignaturePair, error)` | | 密文签名对 |
| **`EncryptSignDefault` ⭐** | `func EncryptSignDefault(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error)` | | HEX 密文签名对 |
| **`VerifyDecrypt` ⭐** | `func VerifyDecrypt(signPublicKey string, decPrivateKey string, ciphertext string, signature string) (string, error)` | | UTF-8 明文 |
| `EncryptSignWithHexKeys` | `func EncryptSignWithHexKeys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error)` |
| `EncryptSignWithBase64Keys` | `func EncryptSignWithBase64Keys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error)` |
| `EncryptSignWithSameFormatKeys` | `func EncryptSignWithSameFormatKeys(encPublicKey string, signPrivateKey string, content string) (*CiphertextSignaturePair, error)` |
| `VerifyDecryptPair` | `func VerifyDecryptPair(signPublicKey string, decPrivateKey string, pair *CiphertextSignaturePair) (string, error)` |

**调用示例**：

```go
import "crossmool"

pubHex, privHex, _ := crossmool.GenerateKeyPairHex()

encrypted, _ := crossmool.EncryptDefault(pubHex, "Hello, SM2!")
decrypted, _ := crossmool.Decrypt(privHex, encrypted)
fmt.Println(decrypted)  // Hello, SM2!

sig, _ := crossmool.SignDefault(privHex, "Hello")
valid, _ := crossmool.Verify(pubHex, "Hello", sig)
fmt.Println(valid)  // true
```

---

### 8.2 Go — SM3

| 函数 | 签名 | 出参 |
|------|------|------|
| `Digest` | `func Digest(data []byte) []byte` | 杂凑字节 |
| `DigestHex` | `func DigestHex(data []byte) string` | HEX 杂凑 |
| `DigestBase64` | `func DigestBase64(data []byte) string` | Base64 杂凑 |
| **`DigestToStr` ⭐** | `func DigestToStr(input string, toBase64 bool) string` | HEX/Base64 杂凑 |
| `HMAC` | `func HMAC(key, data []byte) []byte` | HMAC 字节 |
| **`HMACToStr` ⭐** | `func HMACToStr(key string, data string, toBase64 bool) (string, error)` | HEX/Base64 HMAC |
| `HMACVerify` | `func HMACVerify(key string, data string, receivedHmac string) (bool, error)` | 验证结果 |
| `GenerateHmacKey` | `func GenerateHmacKey(length int) ([]byte, error)` | 随机密钥（`length ≥ 32`；不足返回 `error`） |
| `GenerateHmacKeyToStr` | `func GenerateHmacKeyToStr(length int, toBase64 bool) (string, error)` | HEX/Base64 密钥（同上下限） |

**调用示例**：

```go
hash := crossmool.DigestToStr("Hello, SM3!", false)
fmt.Println(hash)  // HEX 杂凑值

key, err := crossmool.GenerateHmacKey(32)   // 1.9.2 起返回 error
if err != nil {
    log.Fatal(err)   // length < 32
}
mac, _ := crossmool.HMACToStr(EncodeHex(key), "data", false)
```

> **⚠️ 1.9.2 行为变更（Go）**：`GenerateHmacKey` / `GenerateHmacKeyToStr` 的返回类型由 `[]byte` / `string` 变为 `([]byte, error)` / `(string, error)`。`length < 32` 在 1.9.1 及更早会被**静默抬到 32** 并返回密钥（与文档写的「至少 32 字节」不符，也与另外 7 种语言的行为相反），1.9.2 起返回 `error`：`"HMAC-SM3 key length must be at least 32 bytes, got N"`。`length ≥ 32` 产出的密钥逐字节不变；调用点必须处理新增的错误返回值（编译器会强制）。

---

### 8.3 Go — SM4

| 函数 | 签名 | 出参 |
|------|------|------|
| `GenerateKey` | `func GenerateKey() ([]byte, error)` | 16 字节随机密钥 |
| `GenerateKeyHex` | `func GenerateKeyHex() (string, error)` | HEX 密钥 |
| `EncryptGcm` | `func EncryptGcm(key, plain []byte, toBase64 bool) (string, error)` | HEX/Base64 密文（随机 IV = `EncryptGcmWithAAD(key, plain, nil, nil, toBase64)`） |
| `EncryptGcmWithIV` | `func EncryptGcmWithIV(key, plain, iv []byte, toBase64 bool) (string, error)` | HEX/Base64 密文（IV 规则见下） |
| `EncryptGcmWithIVAndAAD` | `func EncryptGcmWithIVAndAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error)` | HEX/Base64 密文（`iv=nil`/空 → 随机 12 字节） |
| `EncryptGcmWithAAD` | `func EncryptGcmWithAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error)` | HEX/Base64 密文（等价 `EncryptGcmWithIVAndAAD`） |
| `EncryptGcmHex` | `func EncryptGcmHex(key, plain []byte) (string, error)` | HEX 密文 |
| `EncryptGcmHexWithAAD` | `func EncryptGcmHexWithAAD(key, plain, aad []byte) (string, error)` | HEX 密文（随机 IV） |
| `DecryptGcm` | `func DecryptGcm(key []byte, encodedData string) ([]byte, error)` | 明文字节（自动检测 HEX/Base64） |
| `DecryptGcmWithAAD` | `func DecryptGcmWithAAD(key []byte, encodedData string, aad []byte) ([]byte, error)` | 明文字节（自动检测） |
| `DecryptGcmHex` | `func DecryptGcmHex(key []byte, hexStr string) ([]byte, error)` | 明文字节（仅 HEX 输入） |
| `DecryptGcmHexWithAAD` | `func DecryptGcmHexWithAAD(key []byte, hexStr string, aad []byte) ([]byte, error)` | 明文字节（仅 HEX 输入） |
| **`DecryptGcmToString` ⭐** | `func DecryptGcmToString(key []byte, encodedData string) (string, error)` | UTF-8 明文 |
| **`DecryptGcmToStringWithAAD` ⭐（1.9.0 新增）** | `func DecryptGcmToStringWithAAD(key []byte, ciphertextEncoded string, aad []byte) (string, error)` | UTF-8 明文 |
| `EncryptGcmString` | `func EncryptGcmString(keyHex string, plain string) (string, error)` | HEX 密文；**`keyHex` 是 HEX 字符串**（不是 `[]byte`） |
| `DecryptGcmString` | `func DecryptGcmString(keyHex string, cipherHex string) (string, error)` | UTF-8 明文；`keyHex` / `cipherHex` 都是字符串 |
| `EncryptGcmStringWithAAD` | `func EncryptGcmStringWithAAD(keyHex string, plainText string, aad []byte) (string, error)` | HEX 密文（随机 IV） |
| `DecryptGcmStringWithAAD` | `func DecryptGcmStringWithAAD(keyHex string, cipherHex string, aad []byte) (string, error)` | UTF-8 明文 |

Go 的 AAD 入口把 `aad` 放在明文/密文之后、`toBase64` 之前（参数序 `key → data → iv → aad → toBase64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)），`nil` / `[]byte{}` = 无 AAD；Go 无重载，故为独立函数，`EncryptGcmWithAAD` 只是 `EncryptGcmWithIVAndAAD` 的同签名转发（两者完全等价）；AAD 不一致时 `errors.Is(err, ErrGCMAuth)` 为真，不返回明文。

**⚠️ 1.9.0 行为变更：IV 形参语义统一（`resolveGCMIV`）**

四个带 IV 形参的入口——`EncryptGcm`、`EncryptGcmWithIV`、`EncryptGcmWithAAD`、`EncryptGcmWithIVAndAAD`——现在共用**同一条规则、同一份实现**（`resolveGCMIV`）：

| `iv` 实参 | 1.9.0 行为 | 1.8.0 行为 |
|---|---|---|
| `nil` 或 `[]byte{}`（长度 0） | **生成随机 12 字节 IV** | `EncryptGcmWithIV` / `EncryptGcmWithIVAndAAD` 返回**错误** |
| 长度恰为 12 | 原样使用 | 原样使用 |
| 非空且 ≠12 | 返回错误：`GCM IV must be 12 bytes (or nil/empty for a random IV), got N` | 返回错误（措辞不同） |

即：`EncryptGcmWithIV(key, plain, nil, false)` 在 1.8.0 会失败，在 1.9.0 会**成功**并自动随机 IV。曾经靠「传 nil 报错」做参数校验的调用方需注意这一变化（IV 不复用的安全要求不变：生产必须传 `nil` 让库生成）。变更前只有 `EncryptGcm`（内部传 `nil`）和 `EncryptGcmWithAAD` 把 `nil` 当随机，`EncryptGcmWithIV` / `EncryptGcmWithIVAndAAD` 直接报错——「`nil` 是什么意思」取决于函数名，调用方无法从签名推断；1.9.0 把这处不对称收敛为一条规则。

> **1.9.2 补充（Go 本身无变化）**：1.9.2 把这条「空值 = 随机 12 字节 IV」的规则推广到**其余 7 种语言**（C `iv == NULL`、C++ 空 vector、C# `null`/`Array.Empty`、Java `null`/`new byte[0]`、JS 空 `Uint8Array`、Python `iv=b''`、Rust `&[]`），非空且不是 12 字节的 IV 在 8 种语言里一律显式报错。因此本表第 1 行在 1.9.2 是**全语言一致**的口径，跨语言移植可以直接照搬；Go 自 1.9.0 起就是该行为，无需改动。

**调用示例**：

```go
key, _ := crossmool.GenerateKey()
encrypted, _ := crossmool.EncryptGcm(key, []byte("Hello, SM4!"), false)
decrypted, _ := crossmool.DecryptGcmToString(key, encrypted)
fmt.Println(decrypted)  // Hello, SM4!

// 带 AAD：iv 传 nil 即随机 IV（1.9.0 起四个入口都是这个规则），aad 在 toBase64 之前
sealed, _ := crossmool.EncryptGcmWithAAD(key, []byte("Hello, SM4!"), nil, []byte("orderId=20261228"), false)
opened, err := crossmool.DecryptGcm(key, sealed)  // 空 AAD → 认证失败
if errors.Is(err, crossmool.ErrGCMAuth) { /* AAD 不同 */ }
opened, err = crossmool.DecryptGcmWithAAD(key, sealed, []byte("orderId=20261228"))
text, err := crossmool.DecryptGcmToStringWithAAD(key, sealed, []byte("orderId=20261228")) // 1.9.0 新增

// 固定 IV 复现测试向量：长度必须恰为 12
fixed, err := crossmool.EncryptGcmWithIV(key, []byte("Hello, SM4!"), make([]byte, 12), false)
```

---

### 8.4 Go — 工具函数

| 函数 | 签名 |
|------|------|
| `IsHexString` | `func IsHexString(s string) bool` |
| `IsBase64String` | `func IsBase64String(s string) bool` |
| `DecodeHexString` | `func DecodeHexString(s string) ([]byte, error)` |
| `EncodeHex` | `func EncodeHex(data []byte) string` |
| `DecodeBase64String` | `func DecodeBase64String(s string) ([]byte, error)` |
| `EncodeBase64` | `func EncodeBase64(data []byte) string` |
| `ConvertStringToBytes` | `func ConvertStringToBytes(s string) ([]byte, error)` |

---

## 9. Rust 语言接口

**Crate**: `crossmool`  
**模块**: `sm2`, `sm3`, `sm4`, `encoding`（另再导出 `hex`）  
**底层库**: `sm2`, `sm3`, `sm4`, `hmac`

**⚠️ 1.9.0：crate 根新增再导出，两种调用路径都合法**

`rust/crossmool/src/lib.rs` 现在除了声明 4 个模块，还在 crate 根做了 glob 再导出：

```rust
pub use hex;                 // 直接用 crossmool::hex::decode / encode
pub use encoding::*;
pub use sm2::*;
pub use sm3::*;
pub use sm4::*;
```

因此下面所有函数既可以写全模块路径，也可以直接从 crate 根调用，**两者指向同一实现、可混用**：

```rust
// 等价的两行（任选其一，不需要为了升级改老代码）
let a = crossmool::sm4::encrypt_gcm_hex(&key, b"Hello")?;   // 老写法，继续可用
let b = crossmool::encrypt_gcm_hex(&key, b"Hello")?;        // 1.9.0 新写法
```

注意：`pub use encoding::*;` 与 `pub use sm4::*;` 同名项在 crate 根是同一批符号，不存在两套 API；若调用方自己 `use crossmool::*;` 后与本地同名项冲突，改用显式模块路径即可。

### 9.1 Rust — SM2 模块

#### 9.1.1 类型定义

```rust
#[derive(Debug, Clone)]
pub struct SerialKeyPair {
    pub public_key_pem: String,
    pub private_key_pem: String,
}
```

#### 9.1.2 密钥生成

| 函数 | 签名 | 出参 |
|------|------|------|
| `generate_keypair` | `pub fn generate_keypair() -> Result<SerialKeyPair, String>` | PEM 编码密钥对 |

#### 9.1.3 加密 / 解密

| 函数 | 签名 | 出参 |
|------|------|------|
| `encrypt_with_public_pem` | `pub fn encrypt_with_public_pem(public_pem: &str, plaintext: &[u8]) -> Result<Vec<u8>, String>` | C1C3C2 密文字节 |
| `encrypt_with_public_pem_hex` | `pub fn encrypt_with_public_pem_hex(public_pem: &str, plaintext: &[u8]) -> Result<String, String>` | HEX 密文 |
| `encrypt_with_public_pem_base64` | `pub fn encrypt_with_public_pem_base64(public_pem: &str, plaintext: &[u8]) -> Result<String, String>` | Base64 密文 |
| `decrypt_with_private_pem` | `pub fn decrypt_with_private_pem(private_pem: &str, ciphertext: &[u8]) -> Result<Vec<u8>, String>` | 明文字节 |
| `decrypt_with_private_pem_hex` | `pub fn decrypt_with_private_pem_hex(private_pem: &str, ciphertext_hex: &str) -> Result<Vec<u8>, String>` | 明文字节 |
| `decrypt_with_private_pem_base64` | `pub fn decrypt_with_private_pem_base64(private_pem: &str, ciphertext_b64: &str) -> Result<Vec<u8>, String>` | 明文字节 |
| `encrypt_with_publickey` | `pub fn encrypt_with_publickey(pk: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, String>` | C1C3C2 密文字节 |

#### 9.1.4 签名 / 验签

| 函数 | 签名 | 出参 |
|------|------|------|
| `sign_bytes` | `pub fn sign_bytes(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, String>` | 签名字节（64 字节） |
| `sign_with_private_pem` | `pub fn sign_with_private_pem(private_pkcs8_pem: &str, msg: &[u8]) -> Result<Vec<u8>, String>` | 签名字节 |
| `verify_with_public_pem` | `pub fn verify_with_public_pem(public_pem: &str, msg: &[u8], signature: &[u8]) -> Result<bool, String>` | 验证结果 |
| `verify_bytes` | `pub fn verify_bytes(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool, String>` | 验证结果 |

**调用示例**：

```rust
use crossmool::sm2;

let keypair = sm2::generate_keypair().unwrap();
println!("Public: {}", keypair.public_key_pem);
println!("Private: {}", keypair.private_key_pem);

let ct_hex = sm2::encrypt_with_public_pem_hex(
    &keypair.public_key_pem,
    b"Hello, SM2!"
).unwrap();

let plain = sm2::decrypt_with_private_pem_hex(
    &keypair.private_key_pem,
    &ct_hex
).unwrap();
println!("{}", String::from_utf8_lossy(&plain));

let sig = sm2::sign_with_private_pem(&keypair.private_key_pem, b"Hello").unwrap();
let valid = sm2::verify_with_public_pem(&keypair.public_key_pem, b"Hello", &sig).unwrap();
```

---

### 9.2 Rust — SM3 模块

#### 杂凑

| 函数 | 签名 | 出参 |
|------|------|------|
| `digest_bytes` | `pub fn digest_bytes(data: &[u8]) -> Vec<u8>` | 杂凑字节 |
| `digest_hex` | `pub fn digest_hex(data: &[u8]) -> String` | HEX 杂凑 |
| `digest_base64` | `pub fn digest_base64(data: &[u8]) -> String` | Base64 杂凑 |
| `digest_to_str` | `pub fn digest_to_str(data: &[u8], to_base64: bool) -> String` | HEX/Base64 杂凑 |
| `digest_str` | `pub fn digest_str(input: &str, to_base64: bool) -> String` | HEX/Base64 杂凑 |
| **`digest_str_default` ⭐** | `pub fn digest_str_default(input: &str) -> String` | HEX 杂凑（默认） |

#### HMAC-SM3

| 函数 | 签名 | 出参 |
|------|------|------|
| `hmac_bytes` | `pub fn hmac_bytes(key: &[u8], data: &[u8]) -> Vec<u8>` | HMAC 字节 |
| `hmac_hex` | `pub fn hmac_hex(key: &[u8], data: &[u8]) -> String` | HEX HMAC |
| `hmac_base64` | `pub fn hmac_base64(key: &[u8], data: &[u8]) -> String` | Base64 HMAC |
| `hmac_to_str` | `pub fn hmac_to_str(key: &[u8], data: &[u8], to_base64: bool) -> String` | HEX/Base64 HMAC |
| `hmac_from_str` | `pub fn hmac_from_str(key: &str, data: &str) -> Result<Vec<u8>, String>` | HMAC 字节 |
| **`hmac_str` ⭐** | `pub fn hmac_str(key: &str, data: &str, to_base64: bool) -> Result<String, String>` | HEX/Base64 HMAC |
| `hmac_str_default` | `pub fn hmac_str_default(key: &str, data: &str) -> Result<String, String>` | HEX HMAC（默认） |
| `hmac_verify` | `pub fn hmac_verify(key: &str, data: &str, received_hmac: &str) -> Result<bool, String>` | 验证结果 |
| `generate_hmac_key` | `pub fn generate_hmac_key(length: usize) -> Result<Vec<u8>, String>` | 随机密钥（≥32 字节） |
| `generate_hmac_key_to_str` | `pub fn generate_hmac_key_to_str(length: usize, to_base64: bool) -> Result<String, String>` | HEX/Base64 密钥 |
| `generate_hmac_key_str` | `pub fn generate_hmac_key_str(to_base64: bool) -> Result<String, String>` | HEX/Base64 32 字节密钥 |

---

### 9.3 Rust — SM4 模块

| 函数 | 签名 | 出参 |
|------|------|------|
| `generate_key` | `pub fn generate_key() -> Vec<u8>` | 16 字节随机密钥 |
| `encrypt_gcm` | `pub fn encrypt_gcm(key: &[u8], plain: &[u8], to_base64: bool) -> Result<String, String>` | HEX/Base64 密文 |
| `encrypt_gcm_with_iv` | `pub fn encrypt_gcm_with_iv(key: &[u8], plain: &[u8], iv: &[u8], to_base64: bool) -> Result<String, String>` | HEX/Base64 密文 |
| `encrypt_gcm_hex` | `pub fn encrypt_gcm_hex(key: &[u8], plain: &[u8]) -> Result<String, String>` | HEX 密文 |
| `encrypt_gcm_hex_with_iv` | `pub fn encrypt_gcm_hex_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>` | HEX 密文 |
| `encrypt_gcm_base64` | `pub fn encrypt_gcm_base64(key: &[u8], plain: &[u8]) -> Result<String, String>` | Base64 密文 |
| `encrypt_gcm_base64_with_iv` | `pub fn encrypt_gcm_base64_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>` | Base64 密文 |
| `decrypt_gcm` | `pub fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<Vec<u8>, String>` | 明文字节（自动检测） |
| `decrypt_gcm_from_hex` | `pub fn decrypt_gcm_from_hex(key: &[u8], hex_str: &str) -> Result<Vec<u8>, String>` | 明文字节 |
| `decrypt_gcm_base64` | `pub fn decrypt_gcm_base64(key: &[u8], encoded: &str) -> Result<Vec<u8>, String>` | 明文字节 |
| **`encrypt_gcm_string` ⭐** | `pub fn encrypt_gcm_string(key: &[u8], plain: &str, to_base64: bool) -> Result<String, String>` | HEX/Base64 密文 |
| **`decrypt_gcm_to_string` ⭐** | `pub fn decrypt_gcm_to_string(key: &[u8], encoded: &str) -> Result<String, String>` | UTF-8 明文 |
| **`decrypt_gcm_base64_to_string` ⭐** | `pub fn decrypt_gcm_base64_to_string(key: &[u8], encoded: &str) -> Result<String, String>` | UTF-8 明文 |
| `encrypt_gcm_with_aad` | `pub fn encrypt_gcm_with_aad(key: &[u8], plain: &[u8], aad: &[u8], to_base64: bool) -> Result<String, String>` | HEX/Base64 密文（随机 IV） |
| `encrypt_gcm_iv_with_aad` | `pub fn encrypt_gcm_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8], to_base64: bool) -> Result<String, String>` | HEX/Base64 密文（固定 IV） |
| `encrypt_gcm_hex_with_aad` | `pub fn encrypt_gcm_hex_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String>` | HEX 密文 |
| `encrypt_gcm_hex_iv_with_aad` | `pub fn encrypt_gcm_hex_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8]) -> Result<String, String>` | HEX 密文（固定 IV） |
| `encrypt_gcm_base64_with_aad` | `pub fn encrypt_gcm_base64_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String>` | Base64 密文 |
| `encrypt_gcm_base64_iv_with_aad` | `pub fn encrypt_gcm_base64_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8]) -> Result<String, String>` | Base64 密文（固定 IV） |
| `encrypt_gcm_string_with_aad` | `pub fn encrypt_gcm_string_with_aad(key: &[u8], plain: &str, aad: &[u8], to_base64: bool) -> Result<String, String>` | HEX/Base64 密文 |
| `decrypt_gcm_with_aad` | `pub fn decrypt_gcm_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<Vec<u8>, String>` | 明文字节（自动检测） |
| `decrypt_gcm_from_hex_with_aad` | `pub fn decrypt_gcm_from_hex_with_aad(key: &[u8], hex_str: &str, aad: &[u8]) -> Result<Vec<u8>, String>` | 明文字节 |
| `decrypt_gcm_base64_with_aad` | `pub fn decrypt_gcm_base64_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<Vec<u8>, String>` | 明文字节 |
| `decrypt_gcm_to_string_with_aad` | `pub fn decrypt_gcm_to_string_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<String, String>` | UTF-8 明文 |
| `decrypt_gcm_base64_to_string_with_aad` | `pub fn decrypt_gcm_base64_to_string_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<String, String>` | UTF-8 明文 |

Rust 的 `aad` 位于 `iv`（或明文）之后、`to_base64` 之前（参数序 `key → data → iv → aad → to_base64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)），空切片 `&[]` / `b""` = 无 AAD；全部返回 `Result<_, String>`，AAD 不一致时是 `Err(String)`，不返回明文。

**IV 规则（1.9.2 起与 C / C++ / C# / Java / JS / Python 完全一致）**：带 `iv` 形参的入口（`encrypt_gcm_with_iv`、`encrypt_gcm_hex_with_iv`、`encrypt_gcm_base64_with_iv`、`encrypt_gcm_iv_with_aad`、`encrypt_gcm_hex_iv_with_aad`、`encrypt_gcm_base64_iv_with_aad`）传 `&[]` = **随机 12 字节 IV**（1.9.1 及更早是 `Err`，**行为变更**）；IV 非空且 `iv.len() != 12` 返回 `Err("GCM IV must be 12 bytes")`。要随机 IV 也可以用不带 `iv` 形参的版本（`encrypt_gcm` / `encrypt_gcm_hex` / `encrypt_gcm_with_aad` …），两者结果一致。IV 始终随密文输出，线格式 `Hex/Base64(IV[12]‖CT‖Tag[16])` 不变。

**调用示例**：

```rust
use crossmool::sm4;   // 也可以不用这行，直接写 crossmool::encrypt_gcm_string(...)（1.9.0 再导出）

let key = sm4::generate_key();
let encrypted = sm4::encrypt_gcm_string(&key, "Hello, SM4!", false).unwrap();
let decrypted = sm4::decrypt_gcm_to_string(&key, &encrypted).unwrap();
println!("{}", decrypted);  // Hello, SM4!

// 1.9.0：crate 根再导出后，下面两种写法完全等价
let via_module = crossmool::sm4::encrypt_gcm_hex(&key, b"Hello, SM4!").unwrap();
let via_root = crossmool::encrypt_gcm_hex(&key, b"Hello, SM4!").unwrap();
assert_eq!(crossmool::decrypt_gcm_from_hex(&key, &via_module).unwrap(), b"Hello, SM4!");

// 带 AAD：aad 在 to_base64 之前；空 aad 与不带 AAD 的密文逐字节相同
let sealed = sm4::encrypt_gcm_string_with_aad(&key, "Hello, SM4!", b"orderId=20261228", false).unwrap();
let opened = sm4::decrypt_gcm_to_string_with_aad(&key, &sealed, b"orderId=20261228").unwrap();

// 固定 IV：长度为 12 时按给定值使用；传 &[] 在 1.9.2 起表示「随机 IV」，非空非 12 字节仍是错误
let fixed = sm4::encrypt_gcm_hex_with_iv(&key, b"Hello, SM4!", &[0u8; 12]).unwrap();
```

---

### 9.4 Rust — Encoding 模块

| 函数 | 签名 |
|------|------|
| `to_hex` | `pub fn to_hex(bytes: &[u8]) -> String` |
| `from_hex` | `pub fn from_hex(hexstr: &str) -> Result<Vec<u8>, hex::FromHexError>` |
| `to_base64` | `pub fn to_base64(bytes: &[u8]) -> String` |
| `from_base64` | `pub fn from_base64(b64: &str) -> Result<Vec<u8>, base64::DecodeError>` |
| `is_hex` | `pub fn is_hex(s: &str) -> bool` |
| `is_base64` | `pub fn is_base64(s: &str) -> bool` |

---

## 10. JavaScript/TypeScript 语言接口

**包名**: `crossmool`  
**导入**: `import { SM2Util, SM3Util, SM4Util } from 'crossmool'`  
**底层库**: `sm-crypto-v2`

### 10.1 JS — SM2Util

**类**: `export class SM2Util`（所有方法为 `static`）

**类型定义**：

```typescript
export interface CiphertextSignaturePair {
  ciphertext: string;
  signature: string;
}

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}
```

#### 10.1.1 密钥生成

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateKeyPairHex` | `static generateKeyPairHex(): KeyPair` | `KeyPair{ publicKey, privateKey }`（公钥 130 字符 hex，私钥 64 字符 hex） |
| `generateKeyPairBase64` | `static generateKeyPairBase64(): KeyPair` | `KeyPair{ publicKey, privateKey }`（Base64 编码） |
| `generateKeyPairRaw` | `static generateKeyPairRaw(): KeyPair` | `KeyPair{ publicKey, privateKey }`（HEX of X.509/PKCS#8 DER） |

#### 10.1.2 加密 / 解密

| 方法 | 签名 | 出参 |
|------|------|------|
| `encryptToBytes` | `static encryptToBytes(publicKey: KeyInput, content: Uint8Array): Uint8Array` | 密文字节 |
| `encryptToHex` | `static encryptToHex(publicKey: KeyInput, content: string \| Uint8Array): string` | HEX 密文 |
| `encryptToBase64` | `static encryptToBase64(publicKey: KeyInput, content: string \| Uint8Array): string` | Base64 密文 |
| **`encrypt` ⭐** | `static encrypt(publicKey: KeyInput, content: string, toBase64 = false): string` | HEX/Base64 密文 |
| `decryptToBytes` | `static decryptToBytes(privateKey: KeyInput, cipherBytes: Uint8Array): Uint8Array` | 明文字节 |
| `decryptToUtf8` | `static decryptToUtf8(privateKey: KeyInput, cipherHexOrBase64: string): string` | UTF-8 明文 |
| `decryptToBytesFromString` | `static decryptToBytesFromString(privateKey: KeyInput, cipherHexOrBase64: string): Uint8Array` | 明文字节 |
| **`decrypt` ⭐** | `static decrypt(privateKey: KeyInput, cipherHexOrBase64: string): string` | UTF-8 明文 |

#### 10.1.3 签名 / 验签

| 方法 | 签名 | 出参 |
|------|------|------|
| `signToBytes` | `static signToBytes(privateKey: KeyInput, content: Uint8Array): Uint8Array` | 签名字节 |
| `signToHex` | `static signToHex(privateKey: KeyInput, content: string \| Uint8Array): string` | HEX 签名 |
| `signToBase64` | `static signToBase64(privateKey: KeyInput, content: string \| Uint8Array): string` | Base64 签名 |
| **`sign` ⭐** | `static sign(privateKey: KeyInput, content: string, toBase64 = false): string` | HEX/Base64 签名 |
| **`verify` ⭐** | `static verify(publicKey: KeyInput, content: string \| Uint8Array, signatureHexOrBase64: string): boolean` | 验证结果 |

#### 10.1.4 加密签名组合

| 方法 | 签名 |
|------|------|
| **`encryptSign` ⭐** | `static encryptSign(encPublicKey: KeyInput, signPrivateKey: KeyInput, content: string, toBase64 = false): CiphertextSignaturePair` |
| `encryptSignWithSameFormatKeys` | `static encryptSignWithSameFormatKeys(encPublicKey: string, signPrivateKey: string, content: string): CiphertextSignaturePair` |
| **`verifyDecrypt` ⭐** | `static verifyDecrypt(signPublicKey: KeyInput, decPrivateKey: KeyInput, ciphertext: string, signature: string): string` |
| `verifyDecryptPair` | `static verifyDecryptPair(signPublicKey: KeyInput, decPrivateKey: KeyInput, pair: CiphertextSignaturePair): string` |

**调用示例**：

```typescript
import { SM2Util } from 'crossmool';

// 加密/解密
const encrypted = SM2Util.encrypt(publicKeyHex, 'Hello, SM2!');
const decrypted = SM2Util.decrypt(privateKeyHex, encrypted);
console.log(decrypted);  // Hello, SM2!

// 签名/验签
const sig = SM2Util.sign(privateKeyHex, 'Hello');
const valid = SM2Util.verify(publicKeyHex, 'Hello', sig);
console.log(valid);  // true

// 加密签名组合
const pair = SM2Util.encryptSign(encPubKey, signPrivKey, 'Hello');
const plain = SM2Util.verifyDecrypt(signPubKey, decPrivKey, pair.ciphertext, pair.signature);
```

---

### 10.2 JS — SM3Util

**类**: `export class SM3Util`

#### 杂凑

| 方法 | 签名 | 出参 |
|------|------|------|
| `digestToBytes` | `static digestToBytes(input: Uint8Array): Uint8Array` | 杂凑字节 |
| `digestToHex` | `static digestToHex(input: Uint8Array \| string): string` | HEX 杂凑 |
| `digestToBase64` | `static digestToBase64(input: Uint8Array \| string): string` | Base64 杂凑 |
| `digestFromBase64ToHex` | `static digestFromBase64ToHex(base64: string): string` | HEX 杂凑 |
| **`digest` ⭐** | `static digest(input: Uint8Array \| string, toBase64 = false): string` | HEX/Base64 杂凑 |

#### HMAC-SM3

| 方法 | 签名 | 出参 |
|------|------|------|
| `hmacBytes` | `static hmacBytes(key: Uint8Array, data: Uint8Array): Uint8Array` | HMAC 字节 |
| `hmacToHex` | `static hmacToHex(key: Uint8Array \| string, data: Uint8Array \| string): string` | HEX HMAC |
| `hmacToBase64` | `static hmacToBase64(key: Uint8Array \| string, data: Uint8Array \| string): string` | Base64 HMAC |
| **`hmac` ⭐** | `static hmac(key: Uint8Array \| string, data: Uint8Array \| string, toBase64 = false): string` | HEX/Base64 HMAC |
| `generateHmacKeyBytes` | `static generateHmacKeyBytes(keyLength = 32): Uint8Array` | 随机密钥 |
| `generateHmacKeyHex` | `static generateHmacKeyHex(keyLength = 32): string` | HEX 密钥 |
| `generateHmacKeyBase64` | `static generateHmacKeyBase64(keyLength = 32): string` | Base64 密钥 |
| `generateHmacKeyToStr` | `static generateHmacKeyToStr(keyLength: number \| boolean = 32, toBase64 = false): string` | HEX/Base64 密钥 |
| `hmacVerify` | `static hmacVerify(key: Uint8Array \| string, data: Uint8Array \| string, receivedHmac: string): boolean` | 验证结果 |

---

### 10.3 JS — SM4Util

**类**: `export class SM4Util`

| 方法 | 签名 | 出参 |
|------|------|------|
| `generateKeyBytes` | `static generateKeyBytes(): Uint8Array` | 16 字节随机密钥 |
| `generateKeyHex` | `static generateKeyHex(): string` | HEX 密钥 |
| `generateKeyBase64` | `static generateKeyBase64(): string` | Base64 密钥 |
| `parseHexKey` | `static parseHexKey(hexKey: string): Uint8Array` | 解析后的密钥 |
| `generateGcmIV` | `static generateGcmIV(): Uint8Array` | 12 字节随机 IV |
| `encryptGcm` | `static encryptGcm(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null, toBase64 = false): string` | HEX/Base64 密文（随机 IV） |
| `encryptGcmWithIv` | `static encryptGcmWithIv(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null, toBase64 = false): string` | HEX/Base64 密文（`iv` 语义同 `encryptGcm`） |
| `encryptGcmHex` | `static encryptGcmHex(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | HEX 密文 |
| `encryptGcmBase64` | `static encryptGcmBase64(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | Base64 密文 |
| `decryptGcm` | `static decryptGcm(key: Uint8Array \| string, ciphertextHexOrBase64: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（自动检测 HEX/Base64） |
| `decryptGcmFromHex` | `static decryptGcmFromHex(key: Uint8Array \| string, ciphertextHex: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（仅 Hex） |
| `decryptGcmFromBase64` | `static decryptGcmFromBase64(key: Uint8Array \| string, ciphertextBase64: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（仅 Base64） |
| **`encryptGcmString` ⭐** | `static encryptGcmString(key: Uint8Array \| string, plainText: string, iv?: Uint8Array \| null, aad?: Uint8Array \| null, toBase64 = false): string` | HEX/Base64 密文 |
| **`decryptGcmToString` ⭐** | `static decryptGcmToString(key: Uint8Array \| string, ciphertextHexOrBase64: string, aad?: Uint8Array \| null): string` | UTF-8 明文 |
| `encryptGcmWithAad` | `static encryptGcmWithAad(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | HEX 密文 |
| `encryptGcmWithAadHex` | `static encryptGcmWithAadHex(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | HEX 密文（同上的显式编码别名） |
| `encryptGcmWithAadBase64` | `static encryptGcmWithAadBase64(key: Uint8Array \| string, plaintext: Uint8Array, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | Base64 密文 |
| `decryptGcmWithAad` | `static decryptGcmWithAad(key: Uint8Array \| string, ciphertextHexOrBase64: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（自动检测） |
| `decryptGcmWithAadFromHex` | `static decryptGcmWithAadFromHex(key: Uint8Array \| string, ciphertextHex: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（仅 Hex） |
| `decryptGcmWithAadFromBase64` | `static decryptGcmWithAadFromBase64(key: Uint8Array \| string, ciphertextBase64: string, aad?: Uint8Array \| null): Uint8Array` | 明文字节（仅 Base64） |
| `encryptGcmStringWithAad` | `static encryptGcmStringWithAad(key: Uint8Array \| string, plainText: string, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | HEX 密文 |
| `encryptGcmStringWithAadBase64` | `static encryptGcmStringWithAadBase64(key: Uint8Array \| string, plainText: string, iv?: Uint8Array \| null, aad?: Uint8Array \| null): string` | Base64 密文 |
| `decryptGcmToStringWithAad` | `static decryptGcmToStringWithAad(key: Uint8Array \| string, ciphertextHexOrBase64: string, aad?: Uint8Array \| null): string` | UTF-8 明文 |

JS 的 `aad` 位于 `iv` 之后、`toBase64` 之前（参数序 `key → plaintext → iv → aad → toBase64`，语义见 [2.5](#25-sm4-gcm-可选-aad-契约8-语言一致)）。

**⚠️ 1.9.0：`iv` 与 `aad` 的类型都放宽为 `Uint8Array | null`**

| 实参 | `iv`（1.9.0） | `aad`（1.9.0） |
|---|---|---|
| 省略 / `undefined` / `null` | 三者**完全等价** → 生成随机 12 字节 IV | 三者**完全等价** → 无 AAD（内部 `new Uint8Array(0)`），密文逐字节与不带 AAD 相同 |
| `Uint8Array`，长度 12 | 原样使用 | 原样参与 Tag |
| `Uint8Array`，其他长度 | 抛 `Error('GCM IV must be 12 bytes')` | 任意长度都合法（含 `new Uint8Array([0])` = 1 字节 AAD，不会被当成「无 AAD」） |
| 其他类型（`true`、字符串等） | — | 抛 `TypeError('GCM AAD must be a Uint8Array')`，不再把错误值送进 GHASH 后报无意义的 NaN/BigInt 错误 |

其它要点：

- 1.8.0 时 `iv` / `aad` 的声明是 `Uint8Array`（不带 `| null`），传 `null` 在 TypeScript 下报类型错；1.9.0 明确 `null` = 省略，**不需要**再写 `iv ?? undefined` 之类的绕行。
- **不再有共享的 `EMPTY_AAD` 常量**：1.8.0 内部用模块级 `const EMPTY_AAD = new Uint8Array(0)`，所有「无 AAD」调用拿到的是**同一个可变对象**（一旦被某处写入，后续所有调用都会带上脏 AAD）。1.9.0 改成每次由工厂 `emptyAad()` 现场新建空 `Uint8Array`，字节等价但互不共享。
- 注意：1.8.0 起主入口已是 `encryptGcm(key, plaintext, iv?, aad?, toBase64?)`，编码开关移到参数表末位；1.7.0 及更早的 `encryptGcm(..., toBase64?, aad?)` 写法需按 [1.8.0 迁移对照表](1.8.0-release-notes.md#3-迁移对照表) 调整——这两个参数一个是布尔、一个是 `Uint8Array`，位置颠倒至少会抛 `TypeError`，比同类型相邻参数更容易暴露。

**调用示例**：

```typescript
import { SM4Util } from 'crossmool';

const encrypted = SM4Util.encryptGcmString(keyHex, 'Hello, SM4!');
const decrypted = SM4Util.decryptGcmToString(keyHex, encrypted);
console.log(decrypted);  // Hello, SM4!

// 带 AAD：aad 在 iv 之后、toBase64 之前，传 Uint8Array（非 Uint8Array 抛 TypeError）
const aad = new TextEncoder().encode('orderId=20261228');
const sealed = SM4Util.encryptGcmStringWithAad(keyHex, 'Hello, SM4!', undefined, aad);
const opened = SM4Util.decryptGcmToStringWithAad(keyHex, sealed, aad);
```

---

### 10.4 JS — 工具函数

**导出位置**: `crossmool` 包的顶层导出

| 函数 | 签名 |
|------|------|
| `bytesToBase64` | `(bytes: Bytes) => string` |
| `bytesToHex` | `(bytes: Bytes) => string` |
| `base64ToBytes` | `(base64: string) => Bytes` |
| `hexToBytes` | `(hex: string) => Bytes` |
| `isBase64String` | `(input: string) => boolean` |
| `isHexString` | `(input: string) => boolean` |
| `utf8ToBytes` | `(text: string) => Bytes` |
| `bytesToUtf8` | `(bytes: Bytes) => string` |
| `decodeHexOrBase64ToBytes` | `(input: string) => Bytes` |
| `sm2PublicKeyToRawHex` | `(publicKey: KeyInput) => string` |
| `sm2PrivateKeyToRawHex` | `(privateKey: KeyInput) => string` |

---

## 11. SM4-CBC / SM4-ECB 兼容模式（DEPRECATED）

> **状态：DEPRECATED（自 1.6.0 起）。**
> **所有新项目禁止使用 SM4-CBC 与 SM4-ECB；新项目只允许使用 SM4-GCM。**
> 本组接口收录的唯一目的，是兼容十多年前就把模式固化进报文、改造成本不在本库一侧的既有老系统。
> 规范原文：[`sm4-cbc-ecb-spec.md`](sm4-cbc-ecb-spec.md)；跨语言固定向量：`testcase/sm4-modes/vectors.json`。

### 11.1 风险与使用边界

| 风险 | 说明 |
|------|------|
| 无完整性保护 | CBC / ECB 都不产生认证标签，密文被篡改、被拼接、被截断，解密侧无法发现 |
| ECB 泄漏明文结构 | 相同明文块 → 相同密文块；同一 key+明文永远得到同一密文（确定性加密） |
| CBC 填充预言 | 攻击者可利用"填充错误"与"其他错误"的差异逐字节恢复明文 |
| CBC 块重排 | 分组之间没有绑定关系，攻击者可以重排/拼接密文块，解密侧无法察觉 |

- 本库对 PKCS#7 做填充校验（且按块全量比较、不提前返回），**这只是把伤害降到最低，不构成认证加密**；
  主动攻击者依旧能区分"填充错误"和"其他错误"。新项目用 SM4-GCM。
- 不提供 `CBC + HMAC-SM3` 之类的 Encrypt-then-MAC 助手；需要认证就上 GCM。
- 固定 IV 只用于复现测试向量与互通测试；业务报文由对方系统约束 IV 时，IV 复用会泄漏明文异或关系。

### 11.2 线格式契约

| 项 | 契约 |
|------|------|
| 密钥 | 16 字节（128 bit）；字符串形态为 32 个十六进制字符，解析规则与 GCM 完全一致 |
| 填充 | 固定 PKCS#7，块长 16 字节，**没有选项**（无 NoPadding / ZeroPadding） |
| CBC 输出 | `Hex(IV[16] ‖ 密文)`，IV 前置；解密取前 32 个 hex 字符作为 IV |
| ECB 输出 | `Hex(密文)`，无 IV，确定性 |
| CBC 解密长度校验 | 字节串长度 ≥ 32 且 `(len - 16) % 16 == 0`，否则报错（不猜） |
| ECB 解密长度校验 | 长度 > 0 且 `% 16 == 0`，否则报错 |
| 密钥错误 | 非 hex / 长度不是 16 字节 → 报错，不静默截断、不补零 |
| 编码 | 跨语言互通的**规定编码是 Hex，而且只有 Hex**：8 种语言的 CBC/ECB 入口一律只收/只发 Hex 字符串（CBC 含 IV 前缀），**不提供 Base64 开关、不做 Hex/Base64 自动识别**。Base64 只存在于 SM4-GCM（8 语言一致） |
| 模式识别 | 不做自动模式识别：CBC/ECB 密文没有魔数，调用方必须显式选择函数 |

### 11.3 填充规则（PKCS#7，块长 16）

- 明文长度 `L`，`pad = 16 - (L mod 16)`，`pad ∈ [1,16]`，追加 `pad` 个值为 `pad` 的字节。
- `L % 16 == 0` 时**追加一整块** `0x10 × 16`（否则解密侧无法区分"有填充"与"无填充"）。
- `L == 0`（空明文）**合法**，产生恰好一个填充块，即 16 字节密文；ECB 空明文向量即 `ecb_empty`。
- 解密必须校验填充：末字节 `p` 满足 `1 ≤ p ≤ 16`，且末尾 `p` 个字节全等于 `p`；任一不满足 → 报错，
  **不返回部分明文、不返回未去填充的数据、不返回空串冒充成功**。
- 本库实现统一按 16 字节全量比较（固定循环、无数据相关提前返回），与规范 §3 一致。

### 11.4 错误语义

| 语言 | 密钥/长度/IV 错误 | 填充错误 |
|------|------|------|
| C | `CROSSMOOL_ERR_ENCRYPT_DECRYPT`（-3）或 `CROSSMOOL_ERR_KEY_INVALID`（-6） | `CROSSMOOL_ERR_ENCRYPT_DECRYPT`（-3） |
| C++ | `std::invalid_argument` | `std::runtime_error` |
| C# | `ArgumentException` / `ArgumentNullException` | `System.Security.Cryptography.CryptographicException`（原始 BouncyCastle `InvalidCipherTextException` 放在 `InnerException`） |
| Java | `IllegalArgumentException` | `IllegalArgumentException` |
| Python | `ValueError` / `TypeError` | `ValueError` |
| Go | `error`（可 `errors.Is(err, ErrSM4Padding)` 判定） | `ErrSM4Padding` |
| Rust | `Err(String)` | `Err(String)` |
| JavaScript | `Error` | `Error` |

**第三方异常不外泄（C# 专项）**：C# 的公开面只用 .NET 与本库自有类型，BouncyCastle 的异常一律包装后放进 `InnerException`，调用方不必为了 `catch` 而去引用 BouncyCastle。已覆盖三个入口族：

| 入口 | 触发条件 | 对外抛出 | `InnerException` |
|------|----------|----------|------------------|
| SM4-CBC / SM4-ECB 解密 | 填充非法、密文长度非法 | `System.Security.Cryptography.CryptographicException` | `Org.BouncyCastle.Crypto.InvalidCipherTextException` |
| SM4-GCM 解密 | Tag 校验失败 | `System.Security.Cryptography.CryptographicException` | 同上（或 GmSSL/BouncyCastle 侧异常） |
| SM2 解密 | C3 完整性校验失败、密文残缺 | `SM2AuthenticationException`（本库类型，继承 `Exception`） | 原始 `InvalidCipherTextException` / `CryptoException` |

- 错误文案可以区分"长度错误"与"填充错误"，但互通测试按检查点判定，不按文案判定。
- C 的密文/明文输出缓冲由库分配，调用方用 `crossmool_free()` 释放；失败路径不产生输出缓冲。

### 11.5 各语言 API

函数名、参数顺序、返回类型与源码逐字一致（源码为首要事实来源）。

#### 11.5.1 C

头文件 `crossmool_sm4.h`；常量 `CROSSMOOL_SM4_CBC_IV_SIZE` = 16、`CROSSMOOL_SM4_BLOCK_SIZE` = 16。

| 函数 | 签名 | 返回 |
|------|------|------|
| `crossmool_sm4_generate_cbc_iv` | `int crossmool_sm4_generate_cbc_iv(unsigned char* iv)` | 0 / 负错误码；填入 16 字节 CSPRNG IV，**不弃用**（与 12 字节的 GCM `crossmool_sm4_generate_iv` 区分） |
| `crossmool_sm4_encrypt_cbc_hex` | `int crossmool_sm4_encrypt_cbc_hex(const char* key_hex, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_hex)` | 0 / 负错误码；`ciphertext_hex` = Hex(IV‖密文)，随机 IV |
| `crossmool_sm4_encrypt_cbc_hex_iv` | `int crossmool_sm4_encrypt_cbc_hex_iv(const char* key_hex, const unsigned char* plaintext, size_t plaintext_len, const char* iv_hex, char** ciphertext_hex)` | 0 / 负错误码；`ciphertext_hex` = Hex(IV‖密文) |
| `crossmool_sm4_decrypt_cbc_hex` | `int crossmool_sm4_decrypt_cbc_hex(const char* key_hex, const char* ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)` | 0 / 负错误码；填充非法时不产生输出 |
| `crossmool_sm4_encrypt_ecb_hex` | `int crossmool_sm4_encrypt_ecb_hex(const char* key_hex, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_hex)` | 0 / 负错误码；`ciphertext_hex` = Hex(密文) |
| `crossmool_sm4_decrypt_ecb_hex` | `int crossmool_sm4_decrypt_ecb_hex(const char* key_hex, const char* ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)` | 0 / 负错误码；填充非法时不产生输出 |

#### 11.5.2 C++

类 `SM4Util`（`static` 方法）；CBC/ECB 的 9 个加解密入口带 `[[deprecated("...")]]`，
`generateCbcIvHex()` 例外（生成随机 IV 是中性操作，不弃用）。

| 方法 | 签名 | 返回 |
|------|------|------|
| `encryptCbcHex` | `static std::string encryptCbcHex(const std::string& keyHex, const std::string& plaintext)` | Hex(IV[16]‖密文)，随机 IV |
| `encryptCbcHex` | `static std::string encryptCbcHex(const std::string& keyHex, const std::string& plaintext, const std::string& ivHex)` | Hex(IV[16]‖密文) |
| `encryptCbcHex` | `static std::string encryptCbcHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext, const std::string& ivHex)` | Hex(IV[16]‖密文) |
| `decryptCbcHex` | `static std::string decryptCbcHex(const std::string& keyHex, const std::string& cipherHex)` | UTF-8 明文 |
| `decryptCbcBytes` | `static std::vector<unsigned char> decryptCbcBytes(const std::string& keyHex, const std::string& cipherHex)` | 明文原始字节 |
| `generateCbcIvHex` | `static std::string generateCbcIvHex()` | 32 个 hex 字符的随机 IV |
| `encryptEcbHex` | `static std::string encryptEcbHex(const std::string& keyHex, const std::string& plaintext)` | Hex(密文) |
| `encryptEcbHex` | `static std::string encryptEcbHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext)` | Hex(密文) |
| `decryptEcbHex` | `static std::string decryptEcbHex(const std::string& keyHex, const std::string& cipherHex)` | UTF-8 明文 |
| `decryptEcbBytes` | `static std::vector<unsigned char> decryptEcbBytes(const std::string& keyHex, const std::string& cipherHex)` | 明文原始字节 |

#### 11.5.3 C#

类 `SM4Util`，加解密入口全部带 `[Obsolete(CbcEcbObsoleteMessage)]`；`GenerateCbcIv()` **不弃用**（生成随机 IV 是中性操作）。

| 方法 | 签名 | 返回 |
|------|------|------|
| `GenerateCbcIv` | `public static byte[] GenerateCbcIv()` | 16 字节随机 CBC IV（**不带 `[Obsolete]`**；勿与 12 字节 GCM IV 混用） |
| `EncryptCbc` | `public static string EncryptCbc(byte[] key, byte[] plaintext)` | Hex(IV[16]‖密文)，随机 IV |
| `EncryptCbc` | `public static string EncryptCbc(byte[] key, byte[] plaintext, byte[] iv)` | 同上；`iv` 为 null 或长度非 16 抛 `ArgumentException` |
| `EncryptCbcHex` | `public static string EncryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)` | Hex(IV[16]‖密文) |
| `EncryptCbcString` | `public static string EncryptCbcString(byte[] key, string plainText)` | Hex(IV[16]‖密文)，明文按 UTF-8，随机 IV |
| `DecryptCbc` | `public static byte[] DecryptCbc(byte[] key, string ciphertextHex)` | 明文字节 |
| `DecryptCbcToString` | `public static string DecryptCbcToString(byte[] key, string ciphertextHex)` | UTF-8 明文 |
| `EncryptEcb` | `public static string EncryptEcb(byte[] key, byte[] plaintext)` | Hex(密文) |
| `EncryptEcbHex` | `public static string EncryptEcbHex(byte[] key, byte[] plaintext)` | Hex(密文) |
| `EncryptEcbString` | `public static string EncryptEcbString(byte[] key, string plainText)` | Hex(密文)，明文按 UTF-8 |
| `DecryptEcb` | `public static byte[] DecryptEcb(byte[] key, string ciphertextHex)` | 明文字节 |
| `DecryptEcbToString` | `public static string DecryptEcbToString(byte[] key, string ciphertextHex)` | UTF-8 明文 |

#### 11.5.4 Java

类 `SM4Util`，加解密入口全部带 `@Deprecated`；`generateCbcIv()` 不弃用。
加密与解密两侧都提供 hex 字符串最短路：1.6.0 补齐了原先解密侧缺 hex-key 重载的缺口，两侧现在对称。

| 方法 | 签名 | 返回 |
|------|------|------|
| `generateCbcIv` | `public static byte[] generateCbcIv()` | 16 字节随机 IV |
| `encryptCbc` | `public static String encryptCbc(byte[] key, byte[] plaintext)` | Hex(IV‖密文)，随机 IV |
| `encryptCbc` | `public static String encryptCbc(byte[] key, byte[] plaintext, byte[] iv)` | Hex(IV‖密文)；`iv` 为 null 时随机 |
| `encryptCbcHex` | `public static String encryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)` | Hex(IV‖密文) |
| `encryptCbcHex` | `public static String encryptCbcHex(String keyHex, String plaintext)` | Hex(IV‖密文)；明文按 UTF-8 |
| `decryptCbcToBytes` | `public static byte[] decryptCbcToBytes(byte[] key, String ciphertextHex)` | 明文字节 |
| `decryptCbc` | `public static String decryptCbc(byte[] key, String ciphertextHex)` | UTF-8 明文 |
| `decryptCbcHex` | `public static String decryptCbcHex(String keyHex, String ciphertextHex)` | UTF-8 明文（hex 字符串最短路） |
| `encryptEcb` | `public static String encryptEcb(byte[] key, byte[] plaintext)` | Hex(密文) |
| `encryptEcbHex` | `public static String encryptEcbHex(byte[] key, byte[] plaintext)` | Hex(密文) |
| `encryptEcbHex` | `public static String encryptEcbHex(String keyHex, String plaintext)` | Hex(密文)；明文按 UTF-8 |
| `decryptEcbToBytes` | `public static byte[] decryptEcbToBytes(byte[] key, String ciphertextHex)` | 明文字节 |
| `decryptEcb` | `public static String decryptEcb(byte[] key, String ciphertextHex)` | UTF-8 明文 |
| `decryptEcbHex` | `public static String decryptEcbHex(String keyHex, String ciphertextHex)` | UTF-8 明文（hex 字符串最短路） |

#### 11.5.5 Python

模块级函数（`crossmool.sm4_util`）与 `SM4Util` 的同名 `@staticmethod` 转发入口；均只在 docstring 首行标注
`Deprecated since 1.6.0`，**刻意不触发 `DeprecationWarning`**。

| 函数 | 签名 | 返回 |
|------|------|------|
| `generate_cbc_iv` | `generate_cbc_iv() -> bytes` | 16 字节随机 IV |
| `encrypt_cbc_hex` | `encrypt_cbc_hex(key_hex: str, plaintext: Union[str, bytes]) -> str` | Hex(IV‖密文)，随机 IV |
| `encrypt_cbc_hex_iv` | `encrypt_cbc_hex_iv(key_hex: str, plaintext: Union[str, bytes], iv_hex: str) -> str` | Hex(IV‖密文) |
| `decrypt_cbc_hex` | `decrypt_cbc_hex(key_hex: str, ciphertext_hex: str) -> bytes` | 明文字节 |
| `decrypt_cbc_to_str` | `decrypt_cbc_to_str(key_hex: str, ciphertext_hex: str) -> str` | UTF-8 明文 |
| `encrypt_ecb_hex` | `encrypt_ecb_hex(key_hex: str, plaintext: Union[str, bytes]) -> str` | Hex(密文) |
| `decrypt_ecb_hex` | `decrypt_ecb_hex(key_hex: str, ciphertext_hex: str) -> bytes` | 明文字节 |
| `decrypt_ecb_to_str` | `decrypt_ecb_to_str(key_hex: str, ciphertext_hex: str) -> str` | UTF-8 明文 |

#### 11.5.6 Go

包 `crossmool`；每个函数文档注释的**首行**为 `// Deprecated: ...`；哨兵 `ErrSM4Padding`。

| 函数 | 签名 | 返回 |
|------|------|------|
| `GenerateCbcIv` | `func GenerateCbcIv() ([]byte, error)` | 16 字节随机 IV |
| `EncryptCbcString` | `func EncryptCbcString(keyHex, plain string) (string, error)` | Hex(IV‖C)，随机 IV |
| `EncryptCbcStringWithIV` | `func EncryptCbcStringWithIV(keyHex, plain, ivHex string) (string, error)` | Hex(IV‖C) |
| `EncryptCbc` | `func EncryptCbc(key []byte, plain []byte, iv []byte) (string, error)` | Hex(IV‖C) |
| `DecryptCbcString` | `func DecryptCbcString(keyHex, cipherHex string) (string, error)` | UTF-8 明文 |
| `DecryptCbc` | `func DecryptCbc(key []byte, cipherHex string) ([]byte, error)` | 明文字节 |
| `EncryptEcbString` | `func EncryptEcbString(keyHex, plain string) (string, error)` | Hex(C) |
| `EncryptEcb` | `func EncryptEcb(key []byte, plain []byte) (string, error)` | Hex(C) |
| `DecryptEcbString` | `func DecryptEcbString(keyHex, cipherHex string) (string, error)` | UTF-8 明文 |
| `DecryptEcb` | `func DecryptEcb(key []byte, cipherHex string) ([]byte, error)` | 明文字节 |

#### 11.5.7 Rust

模块 `crossmool::sm4`；CBC/ECB 的 11 个加解密入口带 `#[deprecated(note = "...")]`，库内部转发处用
`#[allow(deprecated)]`；`generate_cbc_iv` **不弃用**。

| 函数 | 签名 | 返回 |
|------|------|------|
| `generate_cbc_iv` | `pub fn generate_cbc_iv() -> [u8; SM4_BLOCK_LEN]` | 16 字节随机 IV |
| `encrypt_cbc` | `pub fn encrypt_cbc(key: &[u8], plain: &[u8]) -> Result<String, String>` | Hex(IV‖C)，随机 IV |
| `encrypt_cbc_with_iv` | `pub fn encrypt_cbc_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>` | Hex(IV‖C)；`iv` 长度非 16 → `Err` |
| `encrypt_cbc_hex` | `pub fn encrypt_cbc_hex(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>` | Hex(IV‖C)（等价别名） |
| `encrypt_cbc_string` | `pub fn encrypt_cbc_string(key: &[u8], plain: &str) -> Result<String, String>` | Hex(IV‖C)，随机 IV |
| `decrypt_cbc` | `pub fn decrypt_cbc(key: &[u8], cipher_hex: &str) -> Result<Vec<u8>, String>` | 明文字节（严格 Hex，非法/Base64 → `Err`） |
| `decrypt_cbc_to_string` | `pub fn decrypt_cbc_to_string(key: &[u8], cipher_hex: &str) -> Result<String, String>` | UTF-8 明文 |
| `encrypt_ecb` | `pub fn encrypt_ecb(key: &[u8], plain: &[u8]) -> Result<String, String>` | Hex(C) |
| `encrypt_ecb_hex` | `pub fn encrypt_ecb_hex(key: &[u8], plain: &[u8]) -> Result<String, String>` | Hex(C)（等价别名） |
| `encrypt_ecb_string` | `pub fn encrypt_ecb_string(key: &[u8], plain: &str) -> Result<String, String>` | Hex(C) |
| `decrypt_ecb` | `pub fn decrypt_ecb(key: &[u8], cipher_hex: &str) -> Result<Vec<u8>, String>` | 明文字节（严格 Hex） |
| `decrypt_ecb_to_string` | `pub fn decrypt_ecb_to_string(key: &[u8], cipher_hex: &str) -> Result<String, String>` | UTF-8 明文 |

#### 11.5.8 JavaScript / TypeScript

`SM4Util` 的 `static` 方法与包顶层导出的同名函数签名一致；均带 JSDoc `@deprecated`。

| 方法 | 签名 | 返回 |
|------|------|------|
| `generateCbcIv` | `static generateCbcIv(): Uint8Array` | 16 字节随机 IV |
| `encryptCbc` | `static encryptCbc(key: Uint8Array \| string, plain: string \| Uint8Array, iv?: Uint8Array \| string): string` | Hex(IV[16]‖密文)，省略 iv 时随机 |
| `encryptCbcHex` | `static encryptCbcHex(key: Uint8Array \| string, plain: string \| Uint8Array, iv: Uint8Array \| string): string` | Hex(IV[16]‖密文) |
| `decryptCbc` | `static decryptCbc(key: Uint8Array \| string, cipherHex: string): string` | UTF-8 明文 |
| `decryptCbcToBytes` | `static decryptCbcToBytes(key: Uint8Array \| string, cipherHex: string): Uint8Array` | 明文字节 |
| `encryptEcb` | `static encryptEcb(key: Uint8Array \| string, plain: string \| Uint8Array): string` | Hex(密文) |
| `encryptEcbHex` | `static encryptEcbHex(key: Uint8Array \| string, plain: string \| Uint8Array): string` | Hex(密文) |
| `decryptEcb` | `static decryptEcb(key: Uint8Array \| string, cipherHex: string): string` | UTF-8 明文 |
| `decryptEcbToBytes` | `static decryptEcbToBytes(key: Uint8Array \| string, cipherHex: string): Uint8Array` | 明文字节 |

### 11.6 弃用机制（逐语言，可机器检查）

| 语言 | 标注方式 | 关闭方式 |
|------|----------|----------|
| C | `CROSSMOOL_DEPRECATED(msg)`：MSVC → `__declspec(deprecated(msg))`，GCC/Clang → `__attribute__((deprecated(msg)))`，其他编译器展开为空；声明形如 `CROSSMOOL_API CROSSMOOL_DEPRECATED("...") int f(...)` | 定义 `CROSSMOOL_ALLOW_DEPRECATED` 后宏展开为空（库内 `sm4.c` 与测试即用此方式） |
| C++ | `[[deprecated("...")]]` | 无宏开关 |
| C# | `[Obsolete(CbcEcbObsoleteMessage)]`（默认 CS0618 警告） | `#pragma warning disable CS0618` |
| Java | `@Deprecated` | `@SuppressWarnings("deprecation")` |
| Go | 文档注释首行 `// Deprecated: ...` | 无（godoc / linter 提示） |
| JavaScript/TypeScript | JSDoc `@deprecated` | 无（IDE 删除线提示） |
| Python | 仅 docstring 标注 `Deprecated since 1.6.0`，**刻意不发 `DeprecationWarning`**（8 语言手段保持一致，避免运行时行为差异） | 无需关闭 |
| Rust | `#[deprecated(note = "...")]` | `#[allow(deprecated)]` |

### 11.7 固定向量（照抄 `testcase/sm4-modes/vectors.json`）

标准向量（GB/T 32907-2016 附录 A，8 语言都必须优先断言，不依赖任何实现产物）：

```
key         = 0123456789abcdeffedcba9876543210
plainBlock  = 0123456789abcdeffedcba9876543210
cipherBlock = 681edf34d206965e86b3e94f536e4246
```

正向向量：

| id | 模式 | key | iv | 明文 | 输出 |
|----|------|-----|----|------|------|
| `ecb_16b` | ECB | `0123456789abcdeffedcba9876543210` | — | `0123456789abcdeffedcba9876543210` | `681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2` |
| `cbc_16b` | CBC | `0123456789abcdeffedcba9876543210` | `000102030405060708090a0b0c0d0e0f` | `0123456789abcdeffedcba9876543210` | `000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae` |
| `cbc_utf8` | CBC | `0123456789abcdeffedcba9876543210` | `000102030405060708090a0b0c0d0e0f` | `hello 国密 CBC`（`68656c6c6f20e59bbde5af8620434243`，16 字节对齐） | `000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299` |
| `ecb_empty` | ECB | `0123456789abcdeffedcba9876543210` | — | 空（`""`） | `002a8a4efa863ccad024ac0300bb40d2` |

- `ecb_16b` 的首块等于 GB/T 标准向量；16 字节对齐明文会再追加一整块 `0x10×16`，故密文为 2 块。
- `cbc_utf8` 的明文恰好 16 字节，同样追加整块，记录为 IV + 2 块；非对齐明文的逐字节一致性由互通矩阵覆盖
  （矩阵共享报文不是块对齐的）。
- `ecb_empty` 证明空明文合法，且产生恰好一个填充块。

否定用例（必须报错、不得返回明文）：

| id | 模式 | key | 输入 | 期望 |
|----|------|-----|------|------|
| `ecb_bad_padding` | ECB | `0123456789abcdeffedcba9876543210` | 密文 `681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3` | 解密报错，不返回明文 |
| `cbc_short` | CBC | `0123456789abcdeffedcba9876543210` | 密文 `00112233`（短于 IV + 一个块） | 解密报错 |
| `key_bad_hex` | ECB | `zz` | 明文 `0123456789abcdeffedcba9876543210` | 密钥错误 |
| `key_short` | ECB | `00112233` | 明文 `0123456789abcdeffedcba9876543210` | 密钥错误（不得静默补齐或截断） |

### 11.8 验收条件

1. 8 个语言的单元测试都必须内嵌并断言 §11.7 的 4 条正向向量与 4 条否定用例，输出逐字节相等（含 IV 前缀）。
2. 8 个语言都必须优先断言 GB/T 32907 附录 A 单块向量 `681edf34d206965e86b3e94f536e4246`。
3. 填充相关断言必须覆盖：16 字节对齐明文补整块、空明文产生一个填充块、非法填充报错且无输出。
4. 互通矩阵 `testcase/interop-150` 的检查点从 7 个扩展到 9 个，新增 `sm4_cbc_dec_ok` 与 `sm4_ecb_dec_ok`
   （生产者用固定 key + 固定 IV 加密，消费者解密后逐字节比对），矩阵共 8 生产者 × 8 消费者 = 64 格必须全过；
   任一语言的线格式或填充与规范不符，对应行立即失败。
5. 弃用标注可机器检查：C 编译需能在调用点产生 deprecated 告警（可用 `CROSSMOOL_ALLOW_DEPRECATED` 关闭），
   C++/C#/Java/Rust 分别出现 `[[deprecated]]`/`[Obsolete]`/`@Deprecated`/`#[deprecated]` 诊断，
   Go 的 `// Deprecated:` 首行注释、JS 的 `@deprecated`、Python docstring 标注需能被 grep 命中。

---

## 附录 A: 错误码参考

**适用范围**: C 语言接口

| 错误码 | 常量名 | 含义 |
|--------|--------|------|
| 0 | `CROSSMOOL_SUCCESS` | 成功 |
| -1 | `CROSSMOOL_ERR_INVALID_PARAM` | 参数错误 |
| -2 | `CROSSMOOL_ERR_MEMORY_ALLOC` | 内存分配失败 |
| -3 | `CROSSMOOL_ERR_ENCRYPT_DECRYPT` | 加密/解密失败 |
| -4 | `CROSSMOOL_ERR_SIGN_VERIFY` | 签名/验签失败 |
| -5 | `CROSSMOOL_ERR_FORMAT_CONVERSION` | 格式转换错误 |
| -6 | `CROSSMOOL_ERR_KEY_INVALID` | 密钥无效 |
| -7 | `CROSSMOOL_ERR_CHARSET_INVALID` | 字符集不支持 |

> 其他语言通过异常（Java/C#/Python）、错误返回值（Go/Rust/JS）或异常抛出方式处理错误。

---

## 附录 B: 数据格式说明

### B.1 SM2 C1C3C2 密文格式

```
C1(65字节: 04 + X坐标32字节 + Y坐标32字节) + C3(32字节: SM3哈希) + C2(与明文等长)
```

### B.2 SM2 签名格式

- DER 编码: `30 || len || 02 || r_len || r || 02 || s_len || s`（与 Java BouncyCastle 兼容）
- USER_ID 默认为 `"1234567812345678"`（GB/T 32918 标准），签名/验签支持传入自定义 userID（如身份证号、手机号等）

### B.3 SM4 GCM 密文格式

```
IV(12字节) + 密文(N字节) + Tag(16字节)
```

编码为 HEX 或 Base64 后输出，解密时自动检测编码格式。

### B.4 SM2 密钥格式

| 格式 | 公钥 | 私钥 |
|------|------|------|
| X.509 / PKCS#8 | SubjectPublicKeyInfo DER | PrivateKeyInfo DER |
| 原始 HEX | 130 字符 (04+X+Y) | 64 字符 |

### B.5 SM4 密钥格式

16 字节（128 bits）原始密钥，可表示为 32 字符 HEX 或 Base64 字符串。

---

> **文档结束** — 如有问题请参考各语言目录下的 README.md 或示例代码。
