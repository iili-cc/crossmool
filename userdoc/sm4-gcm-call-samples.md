# SM4-GCM 全量调用示例（8 种语言 · 逐函数）

> 适用版本：**crossmool 1.9.0**。本文件是"照着抄就能跑"的示例集：8 种语言里**每一个公开的 SM4-GCM 入口**都有一条示例。
> 参数顺序沿用现行契约（1.8.0 确立，1.9.0 沿用）：`key → data(→ iv → aad) → 编码开关/出参`，以 [`1.9.0-canonical-api.md`](1.9.0-canonical-api.md) 为准。
> AAD 语义（含"不传 aad 的写法"）见同文件 §6 与 [`public_function_specification.md`](public_function_specification.md) §2.5。

## 本次覆盖的 1.9.0 增量

1. **Go**：新增 `DecryptGcmToStringWithAAD`，与 `EncryptGcmHexWithAAD` 配对 → §Go 第 16 条。
2. **Go IV 语义（行为变更）**：所有 `EncryptGcm*` 统一「`nil`/空切片 = 随机 12 字节 IV，非空且 ≠12 字节报错」；`EncryptGcmWithIV` / `EncryptGcmWithIVAndAAD` 的 `nil` 由「报错」改为「随机」→ §Go 开头的 IV 说明。
3. **C++**：`aad` 位的 `std::initializer_list<unsigned char>` **转发**重载，`{}` 可直接当空 AAD、`{0x61,0x62}` 当 2 字节 AAD → §C++ 第 14 条（与第 2/3/4 条配套读）。
4. **C#**：带 AAD 加密重载末位 `bool toBase64 = false`，`EncryptGcm(k,p,aad)` 现在可编 → §C# 第 2/8/9 条。
5. **C#**：`DecryptGcmToString(k,ct,null)` 不再二义（`in string? aad`）→ §C# 第 17/18 条。
6. **JS/TS**：全系列 `iv: Uint8Array | null`，`null` ≡ 省略 ≡ 随机 IV → §JS 易错点与第 2/3 条。
7. **Python**：`encrypt_gcm_string(..., *, iv=None)` 新增关键字专用 `iv`，固定 IV 不必再换函数 → §Python 第 7 条。
8. **Rust**：`pub use hex;` + `sm2/sm3/sm4/encoding` 全根重导出，**不必自己加 `hex` 依赖** → §Rust 常量段。
9. **C**：成功判据 `CROSSMOOL_SUCCESS`、释放统一 `crossmool_free()`（**无** `CROSSMOOL_OK`、**无** 裸 `free()`）→ §C 公共准备。

以上全部是**新增/放宽**：未经改动的老代码编译与密文输出都不受影响（固定 key/IV/明文/AAD 的密文仍与 §2 两条 KAT 逐字节一致）。

## 0. 怎么用这份文件

**目录**

| 段 | 内容 |
|---|---|
| 本次覆盖的 1.9.0 增量 | 9 条新增/放宽入口速查（逐条指向下面的章节） |
| §1 | 选入口（三问决事）——先看这里 |
| §2 | 统一常量 + 已知答案向量（抄完自检用） |
| §3 | 8 语言入口数总览（166 条） |
| §4 | 失败形态（各语言异常/错误码） |
| §C / §C++ / §C# / §Java / §Go / §JavaScript / §Python / §Rust | 逐函数示例（22 / 14 / 20 / 32 / 16 / 28 / 10 / 24 条） |
| §5 | 跨语言实测证据（同一密文 8 语言一致） |
| §6 | 编写时发现的文档/实现不一致（9 条，逐条标注 1.9.0 已修/仍开放） |
| §7 | 复算与排错 |

1. **先看 §1 选入口**，不要从函数清单里挑名字。
2. 找到你的语言所在章节，抄对应示例。
3. 8 种语言用的是**同一组常量**（§2），所以同一功能跨语言的输入输出可以逐字节对照，这也是互通验证的方式。

## 1. 选入口（三问决事）

| 你的情况 | 该用哪一类 | 说明 |
|---|---|---|
| 普通业务报文、不关心 AAD | **不传 aad 的入口**（同族去掉 `_aad`/`WithAAD`/`_with_aad`，或同名重载少传 aad，JS 省略参数，Python 用默认 `b''`） | 这是**默认选择**。绝大部分用户属于这一行 |
| 需要绑定"不随密文传输的上下文"（订单号、租户、协议版本、单调序号） | **带 aad 的入口** | AAD 只进 Tag，不进线格式；双方必须能确定性重算 |
| 需要固定 IV（对账、复算、KAT 测试、跨系统复现同一密文） | 名字里带 `iv` / `IV` / `WithIv` 的入口 | **生产随机 IV 才是默认**；固定 IV 只用于可复现场景，重复使用同一 (key, iv) 会毁掉 GCM 安全性 |

关于 AAD 的三个硬事实（决定你选哪条路）：

- AAD **不在密文里**（线格式恒为 `Hex|Base64(IV[12]‖CT‖Tag[16])`），传错就会解密失败，且与"密钥错/密文被改"表现相同。
- 传空 AAD（`NULL,0` / `null` / `nil` / `b""` / `''` / 空数组）与不传 AAD **输出逐字节相同**，可互解。
- 如果那个上下文值已经在你加密的明文里，就**不需要** AAD。

## 2. 统一常量（全语言共用，本文所有示例都用这组）

```text
key      (16 字节 hex) = 0123456789abcdeffedcba9876543210
plaintext (UTF-8)      = "hello 国密"
aad       (UTF-8)      = "orderId=20261228"
iv        (12 字节 hex)= 000102030405060708090a0b
```

**已知答案向量（实测）**：固定 `iv` 下

```text
无 AAD / 空 AAD → 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
带上述 AAD     → 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
                                 └────── IV[12] ──────┘└──── CT[12] ────┘└── Tag[16] ──┘
```

两点解读：

- 前 12 字节是 IV，明文 12 字节（`hello ` + 国密 6 字节）所以 CT 也是 12 字节，Tag 恒 16 字节 → 总计 40 字节 = 80 hex 字符。
- **AAD 只改 Tag**：两条密文的 CT 完全相同，只有最后 16 字节不同。这是"线格式不变"的最直接证据。

你抄完示例后，把结果与这两行对照——不一致说明没按常量/顺序调用。

## 3. 各语言入口数总览

| 语言 | 公开 GCM 入口 | 无 aad 的写法 | 有 aad 的写法 | 计数口径 |
|---|---|---|---|---|
| C | 22（含 2 个 deprecated） | 同族去掉 `_aad` 与 `aad, aad_len` | 函数名带 `_aad` | 字节层 6 + 带 AAD 6 + 弃用 raw 2 + 字符串层 8 |
| C++ | 14 | 同名重载少传 aad | 方法名带 `WithAad` | 4 组同名重载各按签名单独成节（含 1 条 `std::initializer_list<unsigned char>` 转发重载，3 条花括号落 `bool` 的重载 `= delete` 不计入） |
| C# | 20 | 同名重载少传 aad（`null`） | 方法名带 `WithAad` | 加密 9 + 解密出字节 6 + 解密出字符串 5 |
| Java | 32（含 7 个 `@Deprecated`） | 同名重载少传 aad（`null`） | 同名重载多传 `aad` | 32 条重载；去重纯别名后语义入口 23 个 |
| Go | 16 | 同族去掉 `WithAAD` | 函数名带 `WithAAD` | 加密 8 + 解密 8（含 1.9.0 新增 `DecryptGcmToStringWithAAD`） |
| JavaScript / TypeScript | 28 条可调用形式 | 省略参数 / `undefined` / `null` | 方法名带 `WithAad` 或传第 4 参 | 19 个方法名 + 28 条类型声明（`dist/index.d.ts` 实测 28 条 `static ...Gcm...` 行） |
| Python | 10 | `aad` 默认 `b''` | 传 `aad=` | 无 `_with_aad` 命名，AAD 是普通参数 |
| Rust | 24 | 同族去掉 `_with_aad` | 函数名带 `_with_aad` | 加密 14 + 解密 10 |

合计 **166 条**（22 + 14 + 20 + 32 + 16 + 28 + 10 + 24）可调用入口逐条给了示例。（1.8.0 时为 164 条；1.9.0 因 C++ 新增 1 条 `{}` 转发重载、Go 新增 1 条 `DecryptGcmToStringWithAAD` 而 +2。）

四类语言差异（不是口径不一致，是语言能力差异）：**C/Go/Rust 无重载** → 只能靠命名区分（`_aad` / `WithAAD` / `_with_aad`）；**C++/C#/Java 有重载** → 靠参数个数区分；**JS 可选参数**、**Python 默认参数** → 一个函数搞定两种情况。共同约束只有一条：**无 aad 入口必须是"调带 aad 入口 + 传空值"的薄包装，不得复制密码逻辑**。

## 4. 失败形态（8 语言不一致是语言习惯，不是缺陷）

| 语言 | AAD 不一致 / 密文被改时 |
|---|---|
| C | 返回 `CROSSMOOL_ERR_*`（如 `CROSSMOOL_ERR_INVALID_PARAM`） |
| C++ | 抛 `std::runtime_error("SM4 GCM decryption failed (authentication failed)")` |
| C# | 抛 `CryptographicException("Invalid SM4-GCM authentication tag")` |
| Java | 抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with")` |
| Go | 返回 error，`errors.Is(err, crossmool.ErrGCMAuth)` 为真 |
| JS/TS | 抛 `Error`，消息匹配 `/authentication failed/` |
| Python | 抛 `ValueError("SM4 GCM decryption failed (authentication failed)")` |
| Rust | 返回 `Err(String)` |

**互通前提**：不要靠异常文案做业务判断，用错误码/错误类型（C 看 `rc`，Go 用 `errors.Is`，其余捕获对应类型后统一处理）。

---

## C

本语言公开 SM4-GCM 入口：22 个（其中 deprecated 2 个）。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data(+len) → iv → aad(+len) → 出参。

> **编译与链接**：头文件 `crossmool_sm4.h` / `crossmool_util.h` / `crossmool_error.h`；DLL 方式编译须定义 `CROSSMOOL_USE_DLL`，并链接 `crossmool.lib`，运行时 `crossmool.dll` 与 `gmssl.dll` 同目录。
> 成功判据是 `CROSSMOOL_SUCCESS`（= 0，见 `crossmool_error.h:44`）。本库**没有** `CROSSMOOL_OK` 这个宏，写 `CROSSMOOL_OK` 会编译失败。
> 出参内存由库分配，统一用 `crossmool_free()` 释放（跨 CRT 安全），不要用应用侧 `free()`。

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `crossmool_sm4_encrypt_gcm_hex` | 加密 | 随机 12B | Hex(`char*`) | 无 |
| 2 | `crossmool_sm4_encrypt_gcm_hex_iv` | 加密 | 固定 12B | Hex(`char*`) | 无 |
| 3 | `crossmool_sm4_encrypt_gcm_base64` | 加密 | 随机 12B | Base64(`char*`) | 无 |
| 4 | `crossmool_sm4_encrypt_gcm_base64_iv` | 加密 | 固定 12B | Base64(`char*`) | 无 |
| 5 | `crossmool_sm4_decrypt_gcm_hex` | 解密 | 密文内自带 | 字节(`unsigned char**`+`size_t*`) | 无 |
| 6 | `crossmool_sm4_decrypt_gcm_base64` | 解密 | 密文内自带 | 字节(`unsigned char**`+`size_t*`) | 无 |
| 7 | `crossmool_sm4_encrypt_gcm_hex_aad` | 加密 | 随机 12B | Hex(`char*`) | 有 |
| 8 | `crossmool_sm4_encrypt_gcm_hex_iv_aad` | 加密 | 固定 12B | Hex(`char*`) | 有 |
| 9 | `crossmool_sm4_encrypt_gcm_base64_aad` | 加密 | 随机 12B | Base64(`char*`) | 有 |
| 10 | `crossmool_sm4_encrypt_gcm_base64_iv_aad` | 加密 | 固定 12B | Base64(`char*`) | 有 |
| 11 | `crossmool_sm4_decrypt_gcm_hex_aad` | 解密 | 密文内自带 | 字节(`unsigned char**`+`size_t*`) | 有 |
| 12 | `crossmool_sm4_decrypt_gcm_base64_aad` | 解密 | 密文内自带 | 字节(`unsigned char**`+`size_t*`) | 有 |
| 13 | `crossmool_sm4_encrypt_gcm`（deprecated） | 加密 | 随机 12B | Base64(`char*`) | 无 |
| 14 | `crossmool_sm4_decrypt_gcm`（deprecated） | 解密 | 密文内自带 | 字节(`unsigned char**`+`size_t*`) | 无 |
| 15 | `crossmool_sm4_encrypt_gcm_str_hex` | 加密（UTF-8 串输入） | 随机 12B | Hex(`char*`) | 无 |
| 16 | `crossmool_sm4_encrypt_gcm_str_hex_aad` | 加密（UTF-8 串输入） | 随机 12B | Hex(`char*`) | 有 |
| 17 | `crossmool_sm4_encrypt_gcm_str_base64` | 加密（UTF-8 串输入） | 随机 12B | Base64(`char*`) | 无 |
| 18 | `crossmool_sm4_encrypt_gcm_str_base64_aad` | 加密（UTF-8 串输入） | 随机 12B | Base64(`char*`) | 有 |
| 19 | `crossmool_sm4_decrypt_gcm_hex_str` | 解密（出 UTF-8 串） | 密文内自带 | 字符串(`char*`) | 无 |
| 20 | `crossmool_sm4_decrypt_gcm_hex_str_aad` | 解密（出 UTF-8 串） | 密文内自带 | 字符串(`char*`) | 有 |
| 21 | `crossmool_sm4_decrypt_gcm_base64_str` | 解密（出 UTF-8 串） | 密文内自带 | 字符串(`char*`) | 无 |
| 22 | `crossmool_sm4_decrypt_gcm_base64_str_aad` | 解密（出 UTF-8 串） | 密文内自带 | 字符串(`char*`) | 有 |

### 0. 公共准备（22 段示例共用）

```c
#include <stdio.h>
#include <string.h>
#include "crossmool_error.h"
#include "crossmool_sm4.h"
#include "crossmool_util.h"

/* 统一常量（8 语言共用） */
#define KEY_HEX "0123456789abcdeffedcba9876543210"   /* 16 字节密钥 */
#define IV_HEX  "000102030405060708090a0b"           /* 12 字节固定 IV */
#define PLAIN   "hello 国密"                          /* UTF-8，12 字节 */
#define AAD     "orderId=20261228"                   /* UTF-8，16 字节 */

/* 固定 IV 的跨语言基准向量（1.8.0 实测，8 语言应一致） */
#define CT_HEX     "000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d"
#define CT_B64     "AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ=="
#define CT_HEX_AAD "000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991"
#define CT_B64_AAD "AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ=="

/* 字节态：key 16B、iv 12B；aad 直接指向字面量 */
unsigned char* key = NULL; size_t key_len = 0;
unsigned char* iv  = NULL; size_t iv_len  = 0;
const unsigned char* aad = (const unsigned char*)AAD;
size_t aad_len = sizeof(AAD) - 1;    /* = 16，不要用 strlen 的歧义写法 */

/* 在 main 开头调用一次：把 hex 常量解成字节 */
static int prepare(void) {
    int rc = crossmool_hex_decode(KEY_HEX, &key, &key_len);   /* key_len == 16 */
    if (rc != CROSSMOOL_SUCCESS) { return rc; }
    return crossmool_hex_decode(IV_HEX, &iv, &iv_len);        /* iv_len  == 12 */
}
```

> 说明：`key` / `iv` 由 `crossmool_hex_decode` 分配，结束时 `crossmool_free(key); crossmool_free(iv);`。C 源码文件必须是 UTF-8 无 BOM，否则 `"hello 国密"` 的字面量字节数会变，密文对不上。

### 1. `int crossmool_sm4_encrypt_gcm_hex(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_hex)`

Hex 记录加密，随机 IV（= 传空 AAD 的 `_hex_aad`）。

```c
/* 可直接替换 main 的片段；示例假设已有 key[] 与明文 */
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_hex(key, (const unsigned char*)PLAIN, strlen(PLAIN), &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
/* ct_hex: 调用方负责释放，用 crossmool_free（不要用 free） */
crossmool_free(ct_hex);
```

> 说明：输出 `Hex(IV[12]‖CT‖Tag[16])`；失败返回 `CROSSMOOL_ERR_*`；`ct_hex` 由调用方 `free`。

### 2. `int crossmool_sm4_encrypt_gcm_hex_iv(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* iv, char** ciphertext_hex)`

固定 IV 的 Hex 加密，用于复现密文与跨语言互通验证。

```c
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_hex_iv(key, (const unsigned char*)PLAIN, strlen(PLAIN), iv, &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", ct_hex); }   /* 应等于 CT_HEX */
crossmool_free(ct_hex);
```

> 说明：**固定 IV**（`iv` 必须 12 字节，生产环境不要复用它）；出口 `Hex(IV‖CT‖Tag)`；出参 `crossmool_free`；1.8.0 参数顺序为 `(key, 明文, len, iv, out)`，旧序 `(key, iv, 明文)` 已破坏性变更。

### 3. `int crossmool_sm4_encrypt_gcm_base64(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_base64)`

Base64 记录加密，随机 IV。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_base64(key, (const unsigned char*)PLAIN, strlen(PLAIN), &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_b64);
```

> 说明：**随机 IV**；出口 `Base64(IV‖CT‖Tag)`，与 `_hex` 编码的是同一串字节，只是外层编码不同；出参 `crossmool_free`。

### 4. `int crossmool_sm4_encrypt_gcm_base64_iv(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* iv, char** ciphertext_base64)`

固定 IV 的 Base64 加密。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_base64_iv(key, (const unsigned char*)PLAIN, strlen(PLAIN), iv, &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", ct_b64); }   /* 应等于 CT_B64 */
crossmool_free(ct_b64);
```

> 说明：**固定 IV**；出口 `Base64(IV‖CT‖Tag)`，与 `_hex_iv` 同字节、不同外层编码；出参 `crossmool_free`；参数顺序同样为 1.8.0 的 `(key, 明文, len, iv, out)`。

### 5. `int crossmool_sm4_decrypt_gcm_hex(const unsigned char* key, const char* ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)`

从 Hex 密文解密，出字节明文。

```c
unsigned char* pt = NULL; size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm_hex(key, CT_HEX, &pt, &pt_len);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("pt_len=%zu\n", pt_len); }   /* 12，且不是以 '\0' 结尾的串 */
crossmool_free(pt);
```

> 说明：IV 从密文前 12 字节读，无需外部传入；出口是**字节**（`unsigned char**` + `size_t*`，不保证 NUL 结尾），要当字符串用请走 `#19`；Tag/密文被篡改返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`(-3)；出参 `crossmool_free`。

### 6. `int crossmool_sm4_decrypt_gcm_base64(const unsigned char* key, const char* ciphertext_base64, unsigned char** plaintext, size_t* plaintext_len)`

从 Base64 密文解密，出字节明文。

```c
unsigned char* pt = NULL; size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm_base64(key, CT_B64, &pt, &pt_len);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(pt);
```

> 说明：IV 内嵌在密文中；出口**字节**（`unsigned char**` + `size_t*`）；Base64 非法返回 `CROSSMOOL_ERR_FORMAT_CONVERSION`(-5)，Tag 校验失败返回 `-3`；出参 `crossmool_free`。

### 7. `int crossmool_sm4_encrypt_gcm_hex_aad(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* aad, size_t aad_len, char** ciphertext_hex)`

带 AAD 的 Hex 加密，随机 IV。

```c
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_hex_aad(key, (const unsigned char*)PLAIN, strlen(PLAIN),
                                           aad, aad_len, &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_hex);
```

> 说明：**随机 IV**；AAD 只参与 Tag 计算、**不写入密文**，线格式仍是 `Hex(IV‖CT‖Tag)`，长度与不带 AAD 时完全相同；`aad=NULL`/`aad_len=0` 时逐字节等于 `#1`；出参 `crossmool_free`。

### 8. `int crossmool_sm4_encrypt_gcm_hex_iv_aad(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* iv, const unsigned char* aad, size_t aad_len, char** ciphertext_hex)`

带 AAD + 固定 IV 的 Hex 加密，跨语言互通的基准入口。

```c
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_hex_iv_aad(key, (const unsigned char*)PLAIN, strlen(PLAIN),
                                              iv, aad, aad_len, &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", ct_hex); }   /* 应等于 CT_HEX_AAD */
crossmool_free(ct_hex);
```

> 说明：**固定 IV**；AAD 不写入密文；1.8.0 顺序为 `(key, 明文, len, iv, aad, aad_len, out)`；出参 `crossmool_free`；`aad` 为 NULL 时 `aad_len` 必须为 0，否则 `CROSSMOOL_ERR_INVALID_PARAM`(-1)。

### 9. `int crossmool_sm4_encrypt_gcm_base64_aad(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* aad, size_t aad_len, char** ciphertext_base64)`

带 AAD 的 Base64 加密，随机 IV。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_base64_aad(key, (const unsigned char*)PLAIN, strlen(PLAIN),
                                              aad, aad_len, &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_b64);
```

> 说明：**随机 IV**；出口 `Base64(IV‖CT‖Tag)`；AAD 不写入密文；解密端必须提供完全相同的 AAD（含长度）；出参 `crossmool_free`。

### 10. `int crossmool_sm4_encrypt_gcm_base64_iv_aad(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, const unsigned char* iv, const unsigned char* aad, size_t aad_len, char** ciphertext_base64)`

带 AAD + 固定 IV 的 Base64 加密。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_base64_iv_aad(key, (const unsigned char*)PLAIN, strlen(PLAIN),
                                                 iv, aad, aad_len, &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", ct_b64); }   /* 应等于 CT_B64_AAD */
crossmool_free(ct_b64);
```

> 说明：**固定 IV**；出口 `Base64(IV‖CT‖Tag)`，与 `#8` 同字节不同编码；出参 `crossmool_free`。

### 11. `int crossmool_sm4_decrypt_gcm_hex_aad(const unsigned char* key, const char* ciphertext_hex, const unsigned char* aad, size_t aad_len, unsigned char** plaintext, size_t* plaintext_len)`

带 AAD 的 Hex 解密，出字节明文。

```c
unsigned char* pt = NULL; size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm_hex_aad(key, CT_HEX_AAD, aad, aad_len, &pt, &pt_len);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d (%s)\n", rc, crossmool_error_string(rc)); }
crossmool_free(pt);

/* 负向：AAD 不一致（或 Tag 被改）→ -3，且不解出任何明文 */
unsigned char* bad = NULL; size_t bad_len = 0;
const unsigned char* wrong_aad = (const unsigned char*)"orderId=20261229";
rc = crossmool_sm4_decrypt_gcm_hex_aad(key, CT_HEX_AAD, wrong_aad, 16, &bad, &bad_len);
if (rc == CROSSMOOL_ERR_ENCRYPT_DECRYPT && bad == NULL) { printf("AAD 不一致已拒绝\n"); }
```

> 说明：IV 内嵌；出口**字节**（`unsigned char**` + `size_t*`）；AAD 必须与加密端完全一致（内容 + 长度），否则 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`(-3) 且 `plaintext` 保持 NULL，绝不返回错误明文；出参 `crossmool_free`。

### 12. `int crossmool_sm4_decrypt_gcm_base64_aad(const unsigned char* key, const char* ciphertext_base64, const unsigned char* aad, size_t aad_len, unsigned char** plaintext, size_t* plaintext_len)`

带 AAD 的 Base64 解密，出字节明文。

```c
unsigned char* pt = NULL; size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm_base64_aad(key, CT_B64_AAD, aad, aad_len, &pt, &pt_len);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(pt);
```

> 说明：语义与 `#11` 完全一致（IV 内嵌、AAD 必须一致、失败 -3）；区别仅入口为 Base64；出口**字节**；出参 `crossmool_free`。

### 13. `int crossmool_sm4_encrypt_gcm(const unsigned char* key, const unsigned char* plaintext, size_t plaintext_len, char** ciphertext_base64)`

**deprecated**：老命名的 Base64 加密，仅在对接历史代码时使用。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm(key, (const unsigned char*)PLAIN, strlen(PLAIN), &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_b64);
```

> 说明：**已 deprecated**，等价于 `#3` 的 `crossmool_sm4_encrypt_gcm_base64`（随机 IV、Base64 出口），新代码请直接用 `#3`；本页为兼容旧调用保留；出参 `crossmool_free`。

### 14. `int crossmool_sm4_decrypt_gcm(const unsigned char* key, const char* ciphertext_base64, unsigned char** plaintext, size_t* plaintext_len)`

**deprecated**：老命名的 Base64 解密。

```c
unsigned char* pt = NULL; size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm(key, CT_B64, &pt, &pt_len);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(pt);
```

> 说明：**已 deprecated**，等价于 `#6` 的 `crossmool_sm4_decrypt_gcm_base64`；入口 Base64、出口**字节**；失败 `-3`/`-5`；出参 `crossmool_free`。

### 15. `int crossmool_sm4_encrypt_gcm_str_hex(const unsigned char* key, const char* plaintext_str, char** ciphertext_hex)`

UTF-8 字符串输入、Hex 输出，随机 IV（长度由 `strlen` 决定，不能加密含 `\0` 的二进制）。

```c
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_str_hex(key, PLAIN, &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_hex);
```

> 说明：**随机 IV**；字符串便捷层，明文长度由 `strlen` 决定（等价于 `_str_hex_aad(..., NULL, 0, ...)`）；出口 `Hex(IV‖CT‖Tag)`；出参 `crossmool_free`。

### 16. `int crossmool_sm4_encrypt_gcm_str_hex_aad(const unsigned char* key, const char* plaintext_str, const unsigned char* aad, size_t aad_len, char** ciphertext_hex)`

UTF-8 字符串输入、Hex 输出、带 AAD，随机 IV。

```c
char* ct_hex = NULL;
int rc = crossmool_sm4_encrypt_gcm_str_hex_aad(key, PLAIN, aad, aad_len, &ct_hex);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_hex);
```

> 说明：**随机 IV**；明文长度由 `strlen` 决定，AAD 长度由 `aad_len` 决定；AAD 不写入密文；需要在 `#20` 传同一 AAD 才能解开；出参 `crossmool_free`。

### 17. `int crossmool_sm4_encrypt_gcm_str_base64(const unsigned char* key, const char* plaintext_str, char** ciphertext_base64)`

UTF-8 字符串输入、Base64 输出，随机 IV。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_str_base64(key, PLAIN, &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_b64);
```

> 说明：**随机 IV**；字符串便捷层（长度 `strlen`）；出口 `Base64(IV‖CT‖Tag)`；出参 `crossmool_free`。

### 18. `int crossmool_sm4_encrypt_gcm_str_base64_aad(const unsigned char* key, const char* plaintext_str, const unsigned char* aad, size_t aad_len, char** ciphertext_base64)`

UTF-8 字符串输入、Base64 输出、带 AAD，随机 IV。

```c
char* ct_b64 = NULL;
int rc = crossmool_sm4_encrypt_gcm_str_base64_aad(key, PLAIN, aad, aad_len, &ct_b64);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(ct_b64);
```

> 说明：**随机 IV**；字符串便捷层；AAD 不写入密文；解密端须在 `#22` 传同一 AAD；出参 `crossmool_free`。

### 19. `int crossmool_sm4_decrypt_gcm_hex_str(const unsigned char* key, const char* ciphertext_hex, char** plaintext_str)`

从 Hex 密文解密，出 NUL 结尾的 UTF-8 字符串。

```c
char* pt_str = NULL;
int rc = crossmool_sm4_decrypt_gcm_hex_str(key, CT_HEX, &pt_str);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", pt_str); }   /* hello 国密 */
crossmool_free(pt_str);
```

> 说明：IV 内嵌；出口是 **NUL 结尾字符串**（`char*`，含 `\0` 的明文请改用 `#5` 取字节 + 长度）；Tag 校验失败返回 `-3`；出参 `crossmool_free`。

### 20. `int crossmool_sm4_decrypt_gcm_hex_str_aad(const unsigned char* key, const char* ciphertext_hex, const unsigned char* aad, size_t aad_len, char** plaintext_str)`

从 Hex 密文解密，带 AAD，出 UTF-8 字符串。

```c
char* pt_str = NULL;
int rc = crossmool_sm4_decrypt_gcm_hex_str_aad(key, CT_HEX_AAD, aad, aad_len, &pt_str);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(pt_str);

/* 负向：AAD 不一致 → -3，且不解出字符串 */
char* bad = NULL;
rc = crossmool_sm4_decrypt_gcm_hex_str_aad(key, CT_HEX_AAD,
        (const unsigned char*)"orderId=20261229", 16, &bad);
if (rc == CROSSMOOL_ERR_ENCRYPT_DECRYPT && bad == NULL) { printf("AAD 不一致已拒绝\n"); }
```

> 说明：IV 内嵌；出口 **NUL 结尾字符串**；AAD 必须与加密端完全一致，否则 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`(-3) 且不解出任何明文；出参 `crossmool_free`。

### 21. `int crossmool_sm4_decrypt_gcm_base64_str(const unsigned char* key, const char* ciphertext_base64, char** plaintext_str)`

从 Base64 密文解密，出 UTF-8 字符串。

```c
char* pt_str = NULL;
int rc = crossmool_sm4_decrypt_gcm_base64_str(key, CT_B64, &pt_str);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
crossmool_free(pt_str);
```

> 说明：IV 内嵌；入口 Base64、出口 **NUL 结尾字符串**；非法 Base64 → `-5`，Tag 校验失败 → `-3`；出参 `crossmool_free`。

### 22. `int crossmool_sm4_decrypt_gcm_base64_str_aad(const unsigned char* key, const char* ciphertext_base64, const unsigned char* aad, size_t aad_len, char** plaintext_str)`

从 Base64 密文解密，带 AAD，出 UTF-8 字符串。

```c
char* pt_str = NULL;
int rc = crossmool_sm4_decrypt_gcm_base64_str_aad(key, CT_B64_AAD, aad, aad_len, &pt_str);
if (rc != CROSSMOOL_SUCCESS) { fprintf(stderr, "err=%d\n", rc); }
else { printf("%s\n", pt_str); }   /* hello 国密 */
crossmool_free(pt_str);
```

> 说明：IV 内嵌；出口 **NUL 结尾字符串**；`aad=NULL` 时 `aad_len` 必须为 0；语义与 `#20` 一致（AAD 不一致 -3）；出参 `crossmool_free`。

---

## C++

本语言公开 SM4-GCM 入口：14 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad → 编码开关。

（另有 4 个与密钥/十六进制相关的通用静态工具 `generateKey` / `generateKeyAsHex` / `generateKeyAsBase64` / `parseHexKey`，见「统一常量」，不计入这 14 个 GCM 入口。）

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `static std::string encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64 = false)` | 字节入参加密，随机 IV | 库内随机 12 字节 | `std::string`：Hex(IV‖密文‖Tag) 或 Base64 | 无 |
| 2 | `static std::string encryptGcmWithIv(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)` | 字节入参加密，固定 IV | 调用方指定 12 字节 | `std::string`：Hex/Base64 | 无 |
| 3 | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& aad, bool toBase64 = false)` | 字节入参加密，固定 IV + AAD | 调用方指定 12 字节 | `std::string`：Hex/Base64 | 必传 |
| 4 | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)` | 同上但不传 AAD（同名重载） | 调用方指定 12 字节 | `std::string`：Hex/Base64 | 空向量 |
| 5 | `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)` | 解密为字节，带 AAD | 从密文前 12 字节取 | `std::vector<unsigned char>` | 必传 |
| 6 | `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 解密为字节，不传 AAD（同名重载） | 从密文前 12 字节取 | `std::vector<unsigned char>` | 空向量 |
| 7 | `static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText, const std::vector<unsigned char>& aad)` | 字符串入参加密，随机 IV + AAD | 库内随机 12 字节 | `std::string`：Hex | 必传 |
| 8 | `static std::string encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText)` | 字符串入参加密，随机 IV，不传 AAD（同名重载） | 库内随机 12 字节 | `std::string`：Hex | 空向量 |
| 9 | `static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)` | 解密为 UTF-8 字符串，带 AAD | 从密文前 12 字节取 | `std::string` | 必传 |
| 10 | `static std::string decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 解密为字符串，不传 AAD（同名重载） | 从密文前 12 字节取 | `std::string` | 空向量 |
| 11 | `static std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 解密为字节（1.7.x 老名字） | 从密文前 12 字节取 | `std::vector<unsigned char>` | 无 |
| 12 | `static std::string encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText)` | 字符串入参加密，随机 IV，固定 Hex 出口 | 库内随机 12 字节 | `std::string`：Hex | 无 |
| 13 | `static std::string decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)` | 解密为字符串（1.7.x 老名字） | 从密文前 12 字节取 | `std::string` | 无 |
| 14 | `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, std::initializer_list<unsigned char> aad)` | **1.9.0 新增**：`aad` 位的花括号**转发**重载（`{}` = 空 AAD，`{0x61,0x62}` = 2 字节 AAD） | 调用方指定 12 字节 | `std::string`：Hex(IV‖密文‖Tag) | 花括号列表 |

> 本语言 GCM 家族**没有**返回 `bool` 的入口：全部以返回值给出结果，失败抛异常。
> key 一律收 `std::vector<unsigned char>`（16 字节原始字节），**不**收 hex 字符串；hex 字符串请先过 `SM4Util::parseHexKey`。
> **另有 3 条 `= delete` 的重载不计入上表**（1.9.0 新增，专门用来在编译期拦住"花括号落进 `bool toBase64`"的写法）：`encryptGcm(key, input, {})`、`encryptGcmWithIv(key, input, iv, {})`、`encryptGcmWithAad(key, input, iv, aad, {})`——这三处 `{}` 会被静默绑成 `toBase64 = false`，所以头文件把它们显式删除，MSVC 报 **C2280**。详见第 14 条。

### 统一常量

```cpp
#include "SM4Util.h"
#include <string>
#include <vector>

// key：16 字节原始字节。源码收 std::vector<unsigned char>，不是 hex 字符串。
const std::string keyHex = "0123456789abcdeffedcba9876543210";
std::vector<unsigned char> key = SM4Util::parseHexKey(keyHex);
// 等价写法（不依赖 parseHexKey，便于核对字节序）：
std::vector<unsigned char> keyLiteral = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
                                         0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};

// 明文："hello 国密"（源文件必须 UTF-8 无 BOM；MSVC 需加 /utf-8，否则中文字面量会按 GBK 编码）
const std::string plaintext = "hello 国密";                     // 12 字节
std::vector<unsigned char> data(plaintext.begin(), plaintext.end());

// AAD："orderId=20261228"（16 字节）
const std::string aadPlain = "orderId=20261228";
std::vector<unsigned char> aad(aadPlain.begin(), aadPlain.end());

// 固定 IV：12 字节（24 个 hex 字符）。GCM 的 IV 就是 12 字节，和 CBC 的 16 字节不通用。
std::vector<unsigned char> iv = SM4Util::parseHexKey("000102030405060708090a0b");
```

密钥/工具相关的 4 个非 GCM 入口（示例里用来造 key）：

```cpp
std::vector<unsigned char> fresh = SM4Util::generateKey();      // 16 字节 CSPRNG 随机 key
std::string freshHex = SM4Util::generateKeyAsHex();             // 32 个 hex 字符
std::string freshB64 = SM4Util::generateKeyAsBase64();          // Base64 的 16 字节
std::vector<unsigned char> parsed = SM4Util::parseHexKey("0123456789abcdeffedcba9876543210");
```

构建与运行（实测通过的编译行，MSVC 18 / x64；`/std:c++17` 与 `/std:c++20` 均已各编一次通过）：

```bat
call vcvars64.bat
cl /nologo /EHsc /std:c++17 /utf-8 /MD /DCROSSMOOL_USE_DLL ^
   /I"cpp\crossmool\include" /I"<gmssl_install>\include" demo.cpp ^
   /link /LIBPATH:"cpp\crossmool\build131\lib\Release" /LIBPATH:"<gmssl_install>\lib" ^
   crossmool.lib gmssl.lib
:: 换成 /std:c++20 同样编过（两条标准下本文件所有示例代码一致）
:: 运行时把 crossmool.dll 与 gmssl.dll 放到 exe 同目录（或加进 PATH）
```

> 1.8.0 确立、1.9.0 沿用的结构：所有「不传 AAD」的入口内部都是「带 AAD 的版本 + 空 AAD」，真正的 GCM 实现只在 `encryptGcmWithAad` / `decryptGcmWithAad` 里。所以「不传 AAD」与「AAD 传空向量」的密文与 Tag 逐字节相同，也与 1.7.x 输出一致。
> **空 AAD 怎么写（1.9.0 起放宽）**：`encryptGcmWithAad(key, data, iv, {})` 现在**语义正确**——`aad` 位的 `std::initializer_list<unsigned char>` 重载把它**转发**成 `std::vector<unsigned char>({})`，即空 AAD；`{0x61,0x62}` 就是 2 字节 AAD `"ab"`。旧的显式写法 `std::vector<unsigned char>()` 仍然可用，两者输出逐字节相同。
> **但花括号落到 `bool toBase64` 位置就是编不过的**：`encryptGcm(key, data, {})`、`encryptGcmWithIv(key, data, iv, {})`、`encryptGcmWithAad(key, data, iv, aad, {})` 这三处 1.9.0 已 `= delete`（MSVC `C2280`：尝试引用已删除的函数）。想要默认 Hex 就**直接少写这个参数**，想要 Base64 就写 `true`。

### 1. `static std::string SM4Util::encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64 = false)`

最常用入口：随机 12 字节 IV 加密字节入参，默认输出 Hex(IV‖密文‖Tag)。

```cpp
std::string ct = SM4Util::encryptGcm(key, data);        // 随机 IV，Hex 出口
std::string ctB64 = SM4Util::encryptGcm(key, data, true); // 随机 IV，Base64 出口
// ct 长度 = (12 + 明文字节数 + 16) * 2 = (12+12+16)*2 = 80
std::vector<unsigned char> back = SM4Util::decryptGcm(key, ct);
assert(back == data);
```

> 说明：IV 由库内 CSPRNG 生成，同 key 同明文两次调用密文必然不同（随机 IV）。输出前 12 字节就是 IV，解密端不需要另传。key 不是 16 字节抛 `std::invalid_argument`；GmSSL 加密失败抛 `std::runtime_error`。

### 2. `static std::string SM4Util::encryptGcmWithIv(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)`

固定 IV 加密字节入参，用于跨语言向量复现；输出格式与 `encryptGcm` 完全相同。

```cpp
std::string ct = SM4Util::encryptGcmWithIv(key, data, iv);        // 固定 IV，Hex
std::string ctB64 = SM4Util::encryptGcmWithIv(key, data, iv, true); // 固定 IV，Base64
std::vector<unsigned char> back = SM4Util::decryptGcm(key, ct);
assert(back == data);
```

> 说明：IV 必须恰好 12 字节，否则抛 `std::invalid_argument`（"SM4 GCM IV must be 12 bytes (96 bits)"）。固定 IV 只用于互通测试与向量复现，常规业务请用 `encryptGcm` 让库生成随机 IV。实测（key=统一常量、明文 `hello 国密`、IV `000102030405060708090a0b`）输出：
> `000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d`

### 3. `static std::string SM4Util::encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, const std::vector<unsigned char>& aad, bool toBase64 = false)`

带 AAD 的固定 IV 加密（AAD 参与 Tag 计算、不写入密文）。

```cpp
std::string ct = SM4Util::encryptGcmWithAad(key, data, iv, aad);        // Hex
std::string ctB64 = SM4Util::encryptGcmWithAad(key, data, iv, aad, true); // Base64
std::vector<unsigned char> back = SM4Util::decryptGcmWithAad(key, ct, aad);
assert(back == data);
```

> 说明：AAD 只影响 Tag 与密文，不占明文长度，也不进记录格式；解密方必须提供完全一致的 AAD（含长度），否则抛 `std::runtime_error("SM4 GCM decryption failed (authentication failed)")`——不会解出错误明文，也不区分是 AAD 错还是密文错。AAD 为空向量时，输出与 `encryptGcmWithIv(key, data, iv, toBase64)` 逐字节相同。实测（同一 key/明文/IV，AAD=`orderId=20261228`）：`000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991`——可见密文部分与第 2 条相同，只有 Tag 变了。

### 4. `static std::string SM4Util::encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, bool toBase64 = false)`

第 3 条的同名重载：少传一个 aad，等价于传空 AAD。

```cpp
std::string ct = SM4Util::encryptGcmWithAad(key, data, iv);          // 等价于空 AAD + Hex
std::string ctB64 = SM4Util::encryptGcmWithAad(key, data, iv, true); // 等价于空 AAD + Base64
// 与 encryptGcmWithIv 逐字节相同
assert(ct == SM4Util::encryptGcmWithIv(key, data, iv));
```

> 说明：**两者调用形式不同，必须靠第四参类型区分**——带 AAD 版本第四参是 `const std::vector<unsigned char>& aad`，本重载第四参是 `bool toBase64`。**1.9.0 起 `{}` 不再有害**：`encryptGcmWithAad(key, data, iv, {})` 会被第 14 条那个 `std::initializer_list<unsigned char>` 转发重载接住，语义 = 空 AAD（与 `std::vector<unsigned char>()` 输出逐字节相同）；`{0x61,0x62}` 则是 2 字节 AAD。但**不要把花括号写到第五参**（`..., aad, {}`）或 `encryptGcm` / `encryptGcmWithIv` 的 `bool` 位，那三个位置已 `= delete`（MSVC `C2280`）。

### 5. `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)`

带 AAD 解密为原始字节，密文自动识别 Hex 或 Base64。

```cpp
std::vector<unsigned char> plainBytes = SM4Util::decryptGcmWithAad(key, ct, aad);
std::string asText(plainBytes.begin(), plainBytes.end());
assert(asText == plaintext);
```

> 说明：入参名是 `ciphertextEncoded` 而不是 `ciphertextBase64`——Hex 与 Base64 都收，按形态自动判断。AAD 必须与加密端逐字节一致（空 AAD 写 `std::vector<unsigned char>()` 或 `{}`，两者等价）。AAD 不一致、Tag 被篡改、密文短于 28 字节都会抛 `std::runtime_error`；key 不是 16 字节抛 `std::invalid_argument`。认证失败时底层 GmSSL 还会往 stderr 打一行 `sm4_gcm_decrypt(): ...`，属于正常现象，不代表你的 catch 没生效。

### 6. `static std::vector<unsigned char> decryptGcmWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)`

第 5 条的同名重载：不传 AAD，等价于传空 AAD，也等价于 `decryptGcm(key, ct)`。

```cpp
std::vector<unsigned char> plainBytes = SM4Util::decryptGcmWithAad(key, ct);
assert(plainBytes == SM4Util::decryptGcm(key, ct));
// 显式空 AAD 要写完整类型，不能写 {}
assert(plainBytes == SM4Util::decryptGcmWithAad(key, ct, std::vector<unsigned char>()));
```

> 说明：本重载与第 5 条只差一个参数，调用形式不同（两参 vs 三参），不存在解析歧义；歧义只出现在把 `{}` 当 AAD 传的时候。用 AAD 加密出来的密文，用本重载解密必然抛 `std::runtime_error`（认证失败），这是设计行为。

### 7. `static std::string SM4Util::encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText, const std::vector<unsigned char>& aad)`

字符串入参（UTF-8 直接取字节）+ 随机 IV + AAD，输出 Hex。

```cpp
std::string ct = SM4Util::encryptGcmStringWithAad(key, plaintext, aad);
std::string back = SM4Util::decryptGcmToStringWithAad(key, ct, aad);
assert(back == plaintext);
```

> 说明：明文按 UTF-8 编码成字节，不做其它转换；输出固定为 Hex(IV‖密文‖Tag)（本入口没有 `toBase64` 参数，要 Base64 请走第 3 条 `encryptGcmWithAad(..., true)`）。每次调用 IV 都是新的。AAD 留空请用第 8 条，不要传 `{}`。

### 8. `static std::string SM4Util::encryptGcmStringWithAad(const std::vector<unsigned char>& key, const std::string& plainText)`

第 7 条的同名重载：不传 AAD，随机 IV，输出形态与 `encryptGcmString(key, plainText)` 一致（Hex）。

```cpp
std::string ct = SM4Util::encryptGcmStringWithAad(key, plaintext);
assert(SM4Util::decryptGcmToString(key, ct) == plaintext);
assert(SM4Util::decryptGcmToStringWithAad(key, ct) == plaintext);  // 两个解密入口都行
```

> 说明：两参与三参调用形式不同，签名能明确区分；输出仍是 80 个 hex 字符（12+12+16 字节）。它和 `encryptGcmString` 的差别只在实现路径（一个显式传空 AAD、一个委托），密文形态与可解性完全一致。

### 9. `static std::string SM4Util::decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded, const std::vector<unsigned char>& aad)`

带 AAD 解密并把字节按 UTF-8 转成字符串返回。

```cpp
std::string ct = SM4Util::encryptGcmWithAad(key, data, iv, aad);
std::string back = SM4Util::decryptGcmToStringWithAad(key, ct, aad);
assert(back == plaintext);
```

> 说明：内部先 `decryptGcmWithAad` 再按 UTF-8 解码，认证失败时先抛 `std::runtime_error`，不会返回空串或乱码字符串。密文可以是 Hex 也可以是 Base64。

### 10. `static std::string SM4Util::decryptGcmToStringWithAad(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)`

第 9 条的同名重载：不传 AAD，等价于传空 AAD，也等价于 `decryptGcmToString(key, ct)`。

```cpp
std::string back = SM4Util::decryptGcmToStringWithAad(key, ct);
assert(back == SM4Util::decryptGcmToString(key, ct));
```

> 说明：两参/三参区分明确；要传显式空 AAD，写 `std::vector<unsigned char>()` **或** `{}` 都可以（1.9.0 起同为空 AAD）。但**不要**把花括号写到 `bool toBase64` 位（`decryptGcmToString` 没有 bool 位，所以这里安全；`encryptGcm` / `encryptGcmWithIv` / `encryptGcmWithAad(…)` 的 bool 位已 `= delete`，见第 14 条）。

### 11. `static std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)`

1.7.x 老名字：解密为原始字节，不传 AAD。

```cpp
std::string ct = SM4Util::encryptGcm(key, data);
std::vector<unsigned char> back = SM4Util::decryptGcm(key, ct);
assert(back == data);
```

> 说明：1.8.0 起等价于 `decryptGcmWithAad(key, ct, 空 AAD)`，密文 Hex/Base64 均可，返回的是字节（不做 UTF-8 解码），要用字符串请用第 13 条。认证失败抛 `std::runtime_error`。

### 12. `static std::string SM4Util::encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText)`

1.7.x 老名字：字符串入参、随机 IV，输出固定为 Hex（不是 Base64）。

```cpp
std::string ct = SM4Util::encryptGcmString(key, plaintext);
assert(ct.size() == 80u);                                  // 12+12+16 字节的 Hex
assert(SM4Util::decryptGcmToString(key, ct) == plaintext);
```

> 说明：本入口没有 `toBase64` 开关，需要 Base64 请调 `encryptGcm(key, data, true)`。等价于 `encryptGcmStringWithAad(key, plaintext, 空 AAD)`，因此与 1.7.x 输出逐字节一致。

### 13. `static std::string SM4Util::decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded)`

1.7.x 老名字：解密并按 UTF-8 返回字符串。

```cpp
std::string back = SM4Util::decryptGcmToString(key, ct);
assert(back == plaintext);
// Hex 与 Base64 密文都能解
std::string ctB64 = SM4Util::encryptGcm(key, data, true);
assert(SM4Util::decryptGcmToString(key, ctB64) == plaintext);
```

> 说明：参数名是 `ciphertextEncoded`，Hex 或 Base64 自动识别——不是"只收 Base64"。等价于 `decryptGcmToStringWithAad(key, ct, 空 AAD)`。认证失败抛 `std::runtime_error`。

### 14. `static std::string encryptGcmWithAad(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, const std::vector<unsigned char>& iv, std::initializer_list<unsigned char> aad, bool toBase64 = false)`（1.9.0 新增）

`aad` 位的**花括号转发重载**：把 `{...}` 原样转发成 `std::vector<unsigned char>`，于是"空 AAD 怎么写"不再需要背 `std::vector<unsigned char>()`。

```cpp
// 空 AAD：{} 现在语义正确，与 std::vector<unsigned char>() 逐字节相同
std::string ctEmpty1 = SM4Util::encryptGcmWithAad(key, data, iv, {});
std::string ctEmpty2 = SM4Util::encryptGcmWithAad(key, data, iv, std::vector<unsigned char>());
assert(ctEmpty1 == ctEmpty2);
assert(ctEmpty1 == SM4Util::encryptGcmWithIv(key, data, iv));   // 也等于无 AAD 入口
assert(ctEmpty1 == "000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d");

// 非空 AAD：直接写字节列表，再也不必先造 vector 再 begin()/end()
std::string ctAad = SM4Util::encryptGcmWithAad(key, data, iv, {0x6f,0x72,0x64,0x65,0x72,0x49,0x64,0x3d,
                                                            0x32,0x30,0x32,0x36,0x31,0x32,0x32,0x38});
assert(ctAad == "000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991");

// 短 AAD 同样可用（2 字节 "ab"），解密侧要传同样的 2 字节
std::string ct2 = SM4Util::encryptGcmWithAad(key, data, iv, {0x61, 0x62});
std::vector<unsigned char> back2 = SM4Util::decryptGcmWithAad(key, ct2, {0x61, 0x62});
assert(back2 == data);

// 编码开关仍是第 5 参，且必须显式 true（花括号不能落在 bool 位）
std::string ctB64 = SM4Util::encryptGcmWithAad(key, data, iv, {0x61, 0x62}, true);
```

> 说明：本重载**只做转发**，实现一行 `return encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(aad), toBase64);`，`toBase64` 默认值与 `std::vector` 版本一致（`false` = Hex），GCM 逻辑仍只在第 3 条里，不存在第二套实现。因此 `{}` 与 `std::vector<unsigned char>()`、`{0x61,0x62}` 与手写 `std::vector<unsigned char>{0x61,0x62}` 的输出逐字节相同，"花括号 AAD + Base64"也只需再加一个 `true`。
> **三条禁止写法（1.9.0 起在编译期拦下，MSVC `C2280`：尝试引用已删除的函数）**：`encryptGcm(key, data, {})`、`encryptGcmWithIv(key, data, iv, {})`、`encryptGcmWithAad(key, data, iv, aad, {})` —— 这三处的 `{}` 语法上要落进 `bool toBase64`（`{}` → `0` → `false` 属于标准转换，优先级高于构造容器），语义会被静默改写成"编码开关=false"，所以头文件把对应重载 `= delete`。正确写法只有两种：**想要默认 Hex 就不写这个参数**，**想要 Base64 就写 `true`**。
> 编译实测：`cl /std:c++17` 与 `cl /std:c++20` 各编一次，本条四条正向用例全部编过并运行通过；三条禁止写法在两个标准下都稳定报 `C2280`（`initializer_list` 转发与 `= delete` 都不依赖 C++20）。

### 完整可跑示例（含负向用例）

```cpp
#include "SM4Util.h"
#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main() {
    std::vector<unsigned char> key = SM4Util::parseHexKey("0123456789abcdeffedcba9876543210");
    std::vector<unsigned char> iv  = SM4Util::parseHexKey("000102030405060708090a0b");
    const std::string plaintext = "hello 国密";
    std::vector<unsigned char> data(plaintext.begin(), plaintext.end());
    const std::string aadPlain = "orderId=20261228";
    std::vector<unsigned char> aad(aadPlain.begin(), aadPlain.end());

    // 随机 IV + AAD：字符串路径
    std::string ct = SM4Util::encryptGcmStringWithAad(key, plaintext, aad);
    assert(SM4Util::decryptGcmToStringWithAad(key, ct, aad) == plaintext);

    // 固定 IV：跨语言向量
    assert(SM4Util::encryptGcmWithIv(key, data, iv) ==
           "000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d");

    // AAD 不一致 → 必须抛异常
    bool threw = false;
    try {
        std::vector<unsigned char> wrong(aadPlain.begin(), aadPlain.end());
        wrong.back() = '9';                                  // orderId=20261229
        SM4Util::decryptGcmWithAad(key, ct, wrong);
    } catch (const std::runtime_error& e) {
        threw = true;
        std::cerr << "expected: " << e.what() << "\n";
    }
    assert(threw);
    return 0;
}
```

---

## C#

本语言公开 SM4-GCM 入口：20 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad → 编码开关。

> 目标库：`Crossmool.Crypto` 1.9.0（`net8.0`，`Nullable=enable`），类 `Crossmool.Crypto.SM4Util`（命名空间 `Crossmool.Crypto`）。
> 本文覆盖该版本**全部 20 个** `public static` SM4-GCM 入口（反射清点，`count=20`）；CBC/ECB 入口不在本文范围。
>
> **签名事实（以源码 + 反射为准，与常见假设不同）**：C# 版 `key` **只有 `byte[]` 一种形态**，没有 `string key` 重载
> （Hex 字符串请用 `SM4Util.ParseHexKey` 解码）；也**没有** public 的 `EncryptGcmRaw` / `*Bytes` 版本
> （`EncryptGcmRaw` 是 private 实现细节），字节入口由 `DecryptGcm*` 系列承担。

### 统一常量（下文所有示例共用）

```csharp
using System;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto;

byte[] key = SM4Util.ParseHexKey("0123456789abcdeffedcba9876543210"); // 16 字节 SM4 key
byte[] iv  = SM4Util.ParseHexKey("000102030405060708090a0b");         // 固定 12 字节 GCM IV
const string plainText = "hello 国密";                                // UTF-8 共 12 字节
byte[] plain = Encoding.UTF8.GetBytes(plainText);
const string aadText = "orderId=20261228";
byte[] aad = Encoding.UTF8.GetBytes(aadText);
```

线格式统一为 `Hex/Base64(IV[12] ‖ 密文 ‖ Tag[16])`，Tag 恒 128 bit；**AAD 只参与 Tag 计算，不进入线格式**，
因此解密侧必须提供完全相同的 AAD 字节，否则抛 `CryptographicException`（文案 `"Invalid SM4-GCM authentication tag"`），绝不返回明文。

### 入口总表

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `EncryptGcm(byte[] key, byte[] plaintext, bool toBase64 = false)` | 字节明文加密，无 AAD | 库内随机 12B | `string` Hex/Base64 | 无 |
| 2 | `EncryptGcm(byte[] key, byte[] plaintext, byte[]? aad, bool toBase64 = false)` | 字节明文加密 + 原始字节 AAD | 库内随机 12B | `string` Hex/Base64 | `byte[]?` |
| 3 | `EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, bool toBase64 = false)` | 字节明文加密，指定 IV，无 AAD | 调用方给定 12B | `string` Hex/Base64 | 无 |
| 4 | `EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, byte[]? aad, bool toBase64)` | 字节明文加密，指定 IV + AAD | 调用方给定 12B | `string` Hex/Base64 | `byte[]?` |
| 5 | `EncryptGcmHex(byte[] key, byte[] plaintext)` | 字节明文加密，出口锁 Hex，无 AAD | 库内随机 12B | `string` Hex | 无 |
| 6 | `EncryptGcmHex(byte[] key, byte[] plaintext, byte[]? aad)` | 字节明文加密，出口锁 Hex + AAD | 库内随机 12B | `string` Hex | `byte[]?` |
| 7 | `EncryptGcmString(byte[] key, string plainText, bool toBase64 = false)` | UTF-8 字符串明文，无 AAD | 库内随机 12B | `string` Hex/Base64 | 无 |
| 8 | `EncryptGcmString(byte[] key, string plainText, in string? aad, bool toBase64 = false)` | 字符串明文 + **UTF-8 字符串** AAD | 库内随机 12B | `string` Hex/Base64 | `string?` |
| 9 | `EncryptGcmString(byte[] key, string plainText, byte[]? aad, bool toBase64 = false)` | 字符串明文 + **原始字节** AAD | 库内随机 12B | `string` Hex/Base64 | `byte[]?` |
| 10 | `DecryptGcm(byte[] key, string ciphertextEncoded)` | 解密出字节，无 AAD，自动判 Hex/Base64 | 取自线格式 | `byte[]` | 无 |
| 11 | `DecryptGcm(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)` | 解密出字节，无 AAD，显式编码 | 取自线格式 | `byte[]` | 无 |
| 12 | `DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad)` | 解密出字节 + 原始字节 AAD | 取自线格式 | `byte[]` | `byte[]?` |
| 13 | `DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)` | 解密出字节 + AAD + 显式编码 | 取自线格式 | `byte[]` | `byte[]?` |
| 14 | `DecryptGcmFromHex(byte[] key, string ciphertextHex)` | 解密出字节，强制 Hex 输入，无 AAD | 取自线格式 | `byte[]` | 无 |
| 15 | `DecryptGcmFromHex(byte[] key, string ciphertextHex, byte[]? aad)` | 解密出字节，强制 Hex 输入 + AAD | 取自线格式 | `byte[]` | `byte[]?` |
| 16 | `DecryptGcmToString(byte[] key, string ciphertextEncoded)` | 解密出 UTF-8 字符串，无 AAD | 取自线格式 | `string` | 无 |
| 17 | `DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad)` | 解密出字符串 + 原始字节 AAD | 取自线格式 | `string` | `byte[]?` |
| 18 | `DecryptGcmToString(byte[] key, string ciphertextEncoded, in string? aad)` | 解密出字符串 + **UTF-8 字符串** AAD | 取自线格式 | `string` | `string?` |
| 19 | `DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)` | 解密出字符串 + AAD + 显式编码 | 取自线格式 | `string` | `byte[]?` |
| 20 | `DecryptGcmToString(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)` | 解密出字符串，无 AAD，显式编码 | 取自线格式 | `string` | 无 |

### 1. `public static string EncryptGcm(byte[] key, byte[] plaintext, bool toBase64 = false)`

字节明文加密，无 AAD；IV 由库内随机生成，默认 Hex 出口。

```csharp
string ct    = SM4Util.EncryptGcm(key, plain);        // 随机 IV，Hex
string ctB64 = SM4Util.EncryptGcm(key, plain, true);  // 随机 IV，Base64
```

> 说明：每次调用随机 12 字节 IV，同一 key/明文两次结果不同；`toBase64` 只是出口编码开关。

### 2. `public static string EncryptGcm(byte[] key, byte[] plaintext, byte[]? aad, bool toBase64 = false)`

字节明文加密 + **原始字节** AAD（不是 Hex/Base64 文本）；IV 由库内随机生成。

```csharp
string ct      = SM4Util.EncryptGcm(key, plain, aad);          // 1.9.0：只给 AAD，toBase64 默认 false → Hex
string ctB64   = SM4Util.EncryptGcm(key, plain, aad, true);    // 随机 IV + AAD，Base64
string ctNoAad = SM4Util.EncryptGcm(key, plain, null);         // 裸 null 唯一解析到本重载 = 无 AAD
```

> 说明：`aad` 为 `null` 或零长度数组等价于「无 AAD」，密文与入口 1 逐字节相同。
> **1.9.0 放宽**：末位 `toBase64` 现在有默认值 `false`（它始终是本重载最后一个形参，加默认值不破坏参数顺序），所以**只想给 AAD 时写 `EncryptGcm(key, plain, aad)` 即可**——1.8.0 时必须写 `EncryptGcm(key, plain, aad, false)`。
> 又因为第三参是 `byte[]?`，`EncryptGcm(key, plain, null)` 唯一解析到本重载（`bool toBase64` 不接受 `null`），语义 = 无 AAD。
> 仍然**不能**写成 `EncryptGcm(key, plain, false, null)` —— 那会实测报 `CS1503: 参数 3: 无法从"bool"转换为"byte[]?"` 与 `CS1503: 参数 4: 无法从"<null>"转换为"bool"`（AAD 永远在编码开关之前）。
> 兼容写法：旧的 `EncryptGcm(key, plain, aad, false)` 现在照样编过，一行不用改。

### 3. `public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, bool toBase64 = false)`

字节明文加密，指定 12 字节 IV，无 AAD。

```csharp
string ct    = SM4Util.EncryptGcmWithIV(key, plain, iv);        // 固定 IV，Hex
string ctB64 = SM4Util.EncryptGcmWithIV(key, plain, iv, true);  // 固定 IV，Base64
```

> 说明：IV 必须恰好 12 字节，否则抛 `ArgumentException`，消息以 `GCM IV must be 12 bytes` 开头（实测传入 16 字节 IV 触发：`GCM IV must be 12 bytes (Parameter 'iv')`）；
> 固定 IV 下同一 key/明文得到确定性密文，便于跨语言比对，但**生产环境禁止复用 IV**。

### 4. `public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[] iv, byte[]? aad, bool toBase64)`

字节明文加密，指定 12 字节 IV + 原始字节 AAD。

```csharp
string ct = SM4Util.EncryptGcmWithIV(key, plain, iv, aad, false); // 固定 IV + AAD，Hex
```

> 说明：固定 IV 下 AAD 只改尾部 Tag——实测 12 字节 IV 前缀与 12 字节密文体与「无 AAD」完全相同，仅 16 字节 Tag 不同。

### 5. `public static string EncryptGcmHex(byte[] key, byte[] plaintext)`

字节明文加密，出口锁定 Hex，无 AAD。

```csharp
string ct = SM4Util.EncryptGcmHex(key, plain);   // 随机 IV，必为 Hex
```

> 说明：等价于入口 1 的 `toBase64: false`，只是省掉编码开关、意图更明确。

### 6. `public static string EncryptGcmHex(byte[] key, byte[] plaintext, byte[]? aad)`

字节明文加密，出口锁定 Hex + 原始字节 AAD。

```csharp
string ct = SM4Util.EncryptGcmHex(key, plain, aad); // 随机 IV + AAD，必为 Hex
```

> 说明：`null`/空 AAD 时与入口 5 逐字节相同（库内走同一条不带 associated text 的路径）。

### 7. `public static string EncryptGcmString(byte[] key, string plainText, bool toBase64 = false)`

UTF-8 字符串明文加密，无 AAD。

```csharp
string ct = SM4Util.EncryptGcmString(key, plainText); // 随机 IV，Hex
```

> 说明：明文按 UTF-8 编码（`"hello 国密"` → 12 字节）；`null` 字符串按空明文处理。

### 8. `public static string EncryptGcmString(byte[] key, string plainText, in string? aad, bool toBase64 = false)`

UTF-8 字符串明文加密 + **UTF-8 字符串** AAD。

```csharp
string ct     = SM4Util.EncryptGcmString(key, plainText, aadText);         // AAD 按 UTF-8 编码，Hex
string ctB64  = SM4Util.EncryptGcmString(key, plainText, aadText, true);   // Base64
string ctNone = SM4Util.EncryptGcmString(key, plainText, null);            // 1.9.0：裸 null 不再二义 = 无 AAD
```

> 说明：`string?` 与 `byte[]?` 两个 AAD 重载并列，1.8.0 时传裸 `null` 会 `CS0121` 二义。
> **1.9.0 起不再二义**：本重载形参带 `in` 修饰（`in string? aad`），**`in` 形参不接收字面量 `null`**，于是 `EncryptGcmString(key, plainText, null)` 唯一解析到 `byte[]? aad` 重载（= 无 AAD）。
> 调用点**不用写 `in`**（`string` 变量/字面量/表达式照旧按值传入），编码与 Tag 语义与 1.8.0 完全一致。
> 兼容写法：旧的显式转型 `(string?)null` 仍可编（它明确要求走本重载）；`(byte[]?)null` 也仍可编。

### 9. `public static string EncryptGcmString(byte[] key, string plainText, byte[]? aad, bool toBase64 = false)`

UTF-8 字符串明文加密 + **原始字节** AAD。

```csharp
string ct    = SM4Util.EncryptGcmString(key, plainText, aad);        // 1.9.0：toBase64 默认 false → Hex
string ctB64 = SM4Util.EncryptGcmString(key, plainText, aad, true);  // Base64
```

> 说明：AAD 不是 UTF-8 文本（二进制上下文）时用本重载；UTF-8 文本下与入口 8 结果一致。1.9.0 起末位 `toBase64` 有默认值 `false`，且第三参是 `byte[]?`，所以裸 `null` 唯一解析到本重载。

### 10. `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded)`

解密出原始字节，无 AAD，输入自动判 Hex/Base64。

```csharp
byte[] pt = SM4Util.DecryptGcm(key, ct);   // ct 为 Hex 或 Base64 均可
```

> 说明：自动判定先看结构（解出 ≥ 12+16 字节），再以可解码性兜底；认证失败抛
> `CryptographicException("Invalid SM4-GCM authentication tag")`，篡改密文实测即触发且不返回明文。

### 11. `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)`

解密出原始字节，无 AAD，显式指定密文编码。

```csharp
byte[] pt = SM4Util.DecryptGcm(key, ctB64, TextFormat.Base64); // 编码不符抛 FormatException
```

> 说明：显式 `Hex`/`Base64` 时不做启发式、也不回退到另一种编码（实测用 `TextFormat.Hex` 解 Base64 记录抛 `FormatException`）。

### 12. `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad)`

解密出原始字节 + 原始字节 AAD，自动判编码。

```csharp
byte[] pt = SM4Util.DecryptGcm(key, ct, aad);  // AAD 必须与加密侧逐字节相同
```

> 说明：AAD 不一致（含内容不同）抛 `CryptographicException`，文案 `"Invalid SM4-GCM authentication tag"`。

### 13. `public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)`

解密出原始字节 + AAD + 显式编码。

```csharp
byte[] pt = SM4Util.DecryptGcm(key, ct, aad, TextFormat.Hex);
```

> 说明：参数顺序 `(key, ciphertext, aad, format)` —— AAD 在编码枚举之前，编码开关恒垫底。

### 14. `public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex)`

解密出原始字节，强制 Hex 输入，无 AAD。

```csharp
byte[] pt = SM4Util.DecryptGcmFromHex(key, ct);   // ct 必须是 Hex
```

> 说明：等价于入口 11 传 `TextFormat.Hex`；传 Base64 记录会抛 `FormatException`（实测）。

### 15. `public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex, byte[]? aad)`

解密出原始字节，强制 Hex 输入 + 原始字节 AAD。

```csharp
byte[] pt = SM4Util.DecryptGcmFromHex(key, ct, aad);
```

> 说明：与入口 13 的显式 Hex 路径完全等价，只是 AAD 语义更紧凑。

### 16. `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded)`

解密出 UTF-8 字符串，无 AAD，自动判编码。

```csharp
string s = SM4Util.DecryptGcmToString(key, ct);   // 明文按 UTF-8 解码
```

> 说明：明文非 UTF-8 时解码会出现替换字符，需要原始字节请用入口 10。

### 17. `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad)`

解密出 UTF-8 字符串 + **原始字节** AAD。

```csharp
string s     = SM4Util.DecryptGcmToString(key, ct, aad);         // 正常写法
string sNull = SM4Util.DecryptGcmToString(key, ct, null);        // 1.9.0：裸 null 唯一解析到本重载 = 无 AAD
string sCast = SM4Util.DecryptGcmToString(key, ct, (byte[]?)null);// 兼容写法（旧文档要求的显式转型，仍可编）
```

> 说明：**1.8.0 最容易踩的一条，1.9.0 已修**——旧版直接写 `DecryptGcmToString(key, ct, null)` 会
> `CS0121: 以下方法或属性之间的调用具有二义性：DecryptGcmToString(byte[], string, byte[]?) 和
> DecryptGcmToString(byte[], string, string?)`。
> 1.9.0 起 `string? aad` 那个重载的形参标了 `in`（入口 18），**`in` 形参不接收字面量**，所以裸 `null` 唯一命中本重载（`byte[]?`），语义 = 无 AAD，不再是二义。
> 旧的显式转型写法 `(byte[]?)null` / `(string?)null` 仍然有效，属于"兼容写法"；不传第 3 个参数当然更清晰（走入口 16）。

### 18. `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, in string? aad)`

解密出 UTF-8 字符串 + **UTF-8 字符串** AAD。

```csharp
string s = SM4Util.DecryptGcmToString(key, ct, aadText);                // AAD 按 UTF-8 编码
string s2 = SM4Util.DecryptGcmToString(key, ct, (string?)null);          // 兼容写法：要本重载的 null 就显式转型
```

> 说明：AAD 与加密侧不一致时抛 `CryptographicException`，不返回明文。
> **1.9.0 起形参带 `in`**（`in string? aad`）：目的是让裸 `null` 不再匹配本重载，从而消除入口 17 的 `CS0121` 二义。调用点不用写 `in`，`string` 值照旧直接传。

### 19. `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)`

解密出 UTF-8 字符串 + AAD + 显式编码。

```csharp
string s = SM4Util.DecryptGcmToString(key, ct, aad, TextFormat.Hex);
```

> 说明：4 参形态无二义问题；`aad` 传 `(byte[]?)null` 表示无 AAD。

### 20. `public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)`

解密出 UTF-8 字符串，无 AAD，显式指定编码。

```csharp
string s = SM4Util.DecryptGcmToString(key, ctB64, TextFormat.Base64);
```

> 说明：编码不符抛 `FormatException`，不会静默回退；与入口 16 的区别只在编码是否显式。

### 参考向量（本机实测，可直接做跨语言比对）

```text
key    = 0123456789abcdeffedcba9876543210   (16 字节)
IV     = 000102030405060708090a0b           (固定 12 字节)
明文   = "hello 国密"                        (UTF-8，12 字节)
AAD    = "orderId=20261228"                 (UTF-8，16 字节)

无 AAD / 空 AAD  → EncryptGcmWithIV(key, plain, iv)
000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d

带 AAD          → EncryptGcmWithIV(key, plain, iv, aad, false)
000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
```

两条记录都是 12B IV + 12B 密文 + 16B Tag = 40 字节（80 个 hex 字符）；AAD 只改最后 16 字节 Tag，
前 24 字节（IV + 密文体）完全一致，这是 GCM 的正确行为。

---

## Java

本语言公开 SM4-GCM 入口：32 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad → 编码开关。

32 = **25 个非弃用重载 + 7 个 `@Deprecated` 兼容重载**；25 个非弃用重载里有 2 个（`encryptToHex` / `encryptToBase64`）是 `encrypt(...)` 的纯别名，按语义去重后是 **23 个功能入口**，与总览表「Java 23」对得上。本文 32 条**逐条全列**，弃用项也保留（老代码还在调）。

所有入口都在 `cc.iili.tools.crossmool.tool.SM4Util`（`public class`，方法全为 `public static`）。线格式恒为 `Hex|Base64(IV[12] ‖ CT ‖ Tag[16])`：**AAD 不进入线格式**，只参与 Tag 计算，双方必须能确定性重算同一个 AAD 值；`aad` 传 `null` 或空数组与"不传 aad"逐字节等价。认证失败统一抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", cause)`，**绝不返回未通过认证的明文**；参数/格式问题抛 `IllegalArgumentException`，内部库异常抛 `RuntimeException("SM4 GCM ... failed", cause)`。

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `encryptGcmNative(byte[], byte[])` ⚠️弃用 | BC 原生 API 加密（字节） | 随机 12 字节 | `String`，Base64 | 无 |
| 2 | `encryptGcmNative(byte[], byte[], byte[])` ⚠️弃用 | BC 原生 API 加密（字节，显式 IV） | 可空（`null`→随机） | `String`，Base64 | 无 |
| 3 | `encryptGcmNative(byte[], byte[], byte[], byte[])` | BC 原生 API 加密（字节，显式 IV + AAD） | 可空（`null`→随机） | `String`，Base64 | **有** |
| 4 | `decryptGcmNative(byte[], String)` ⚠️弃用 | BC 原生 API 解密为字节 | 从线格式读 | `byte[]` | 无 |
| 5 | `decryptGcmNative(byte[], String, byte[])` | BC 原生 API 解密为字节（校验 AAD） | 从线格式读 | `byte[]` | **有** |
| 6 | `decryptGcmNativeToString(byte[], String)` ⚠️弃用 | BC 原生 API 解密为 UTF-8 字符串 | 从线格式读 | `String` | 无 |
| 7 | `decryptGcmNativeToString(byte[], String, byte[])` | BC 原生 API 解密为 UTF-8 字符串（校验 AAD） | 从线格式读 | `String` | **有** |
| 8 | `encryptGcmJca(byte[], String)` ⚠️弃用 | JCA 标准 API 加密（明文字符串） | 随机 12 字节 | `String`，Base64 | 无 |
| 9 | `encryptGcmJca(byte[], String, byte[])` ⚠️弃用 | JCA 加密（明文字符串，显式 IV） | 可空（`null`→随机） | `String`，Base64 | 无 |
| 10 | `encryptGcmJca(byte[], String, byte[], byte[])` | JCA 加密（明文字符串，显式 IV + AAD） | 可空（`null`→随机） | `String`，Base64 | **有** |
| 11 | `decryptGcmJcaToBytes(byte[], String)` | JCA 解密为字节 | 从线格式读 | `byte[]` | 无 |
| 12 | `decryptGcmJcaToBytes(byte[], String, byte[])` | JCA 解密为字节（校验 AAD） | 从线格式读 | `byte[]` | **有** |
| 13 | `decryptGcmJca(byte[], String)` ⚠️弃用 | JCA 解密为 UTF-8 字符串 | 从线格式读 | `String` | 无 |
| 14 | `decryptGcmJca(byte[], String, byte[])` | JCA 解密为 UTF-8 字符串（校验 AAD） | 从线格式读 | `String` | **有** |
| 15 | `encryptToHex(byte[], byte[])` | 别名：加密为 Hex | 随机 12 字节 | `String`，Hex | 无 |
| 16 | `encryptToBase64(byte[], byte[])` | 别名：加密为 Base64 | 随机 12 字节 | `String`，Base64 | 无 |
| 17 | `encrypt(byte[], byte[], boolean)` | 加密，编码开关决定 Hex/Base64 | 随机 12 字节 | `String` | 无 |
| 18 | `encryptGcmHex(byte[], byte[])` ⭐1.8.0 | **最短路径**：加密为 Hex（随机 IV，无 AAD） | 随机 12 字节 | `String`，Hex | 无 |
| 19 | `encryptGcmBase64(byte[], byte[])` ⭐1.8.0 | **最短路径**：加密为 Base64（随机 IV，无 AAD） | 随机 12 字节 | `String`，Base64 | 无 |
| 20 | `encryptGcmHex(byte[], byte[], byte[])` | 加密为 Hex（显式 IV） | 可空（`null`→随机） | `String`，Hex | 无 |
| 21 | `encryptGcmHex(byte[], byte[], byte[], byte[])` | 加密为 Hex（显式 IV + AAD） | 可空（`null`→随机） | `String`，Hex | **有** |
| 22 | `encryptGcmBase64(byte[], byte[], byte[])` | 加密为 Base64（显式 IV） | 可空（`null`→随机） | `String`，Base64 | 无 |
| 23 | `encryptGcmBase64(byte[], byte[], byte[], byte[])` | 加密为 Base64（显式 IV + AAD） | 可空（`null`→随机） | `String`，Base64 | **有** |
| 24 | `encrypt(byte[], byte[])` | 加密为 Hex（字节密钥） | 随机 12 字节 | `String`，Hex | 无 |
| 25 | `encrypt(String, String, boolean)` | 字符串密钥 + 明文字符串，编码开关 | 随机 12 字节 | `String` | 无 |
| 26 | `encrypt(String, String)` | 字符串密钥 + 明文字符串，默认 Hex | 随机 12 字节 | `String`，Hex | 无 |
| 27 | `decryptToBytes(byte[], String)` | 解密为字节（自动识别 Hex/Base64） | 从线格式读 | `byte[]` | 无 |
| 28 | `decryptToBytes(byte[], String, byte[])` | 解密为字节（校验 AAD） | 从线格式读 | `byte[]` | **有** |
| 29 | `decrypt(byte[], String)` | 解密为 UTF-8 字符串（字节密钥） | 从线格式读 | `String` | 无 |
| 30 | `decrypt(String, String)` | 解密为 UTF-8 字符串（字符串密钥） | 从线格式读 | `String` | 无 |
| 31 | `decryptGcm(byte[], String)` | **规范入口**：解密为字节 | 从线格式读 | `byte[]` | 无 |
| 32 | `decryptGcm(byte[], String, byte[])` | **规范入口**：解密为字节（校验 AAD） | 从线格式读 | `byte[]` | **有** |

### 0. 无 aad 重载 ↔ 有 aad 重载 的对应关系（最常查的一张表）

Java 用**同名重载多传 `aad`** 表达 AAD。无 aad 版本内部就是"调有 aad 版本 + 传 `null`"，不存在第二套密码逻辑，因此下面每一行左右两条的输出**逐字节相同**（相同 IV 下）。

| 无 aad 重载 | 对应有 aad 重载 | 差异 |
|---|---|---|
| `encryptGcmNative(key, input)` | `encryptGcmNative(key, input, null, aad)` | 3/4 参版本；随机 IV |
| `encryptGcmNative(key, input, iv)` | `encryptGcmNative(key, input, iv, aad)` | 仅多第 4 个参数 |
| `decryptGcmNative(key, data)` | `decryptGcmNative(key, data, aad)` | 仅多第 3 个参数 |
| `decryptGcmNativeToString(key, data)` | `decryptGcmNativeToString(key, data, aad)` | 仅多第 3 个参数 |
| `encryptGcmJca(key, text)` | `encryptGcmJca(key, text, null, aad)` | 3/4 参版本；随机 IV |
| `encryptGcmJca(key, text, iv)` | `encryptGcmJca(key, text, iv, aad)` | 仅多第 4 个参数 |
| `decryptGcmJcaToBytes(key, data)` | `decryptGcmJcaToBytes(key, data, aad)` | 仅多第 3 个参数 |
| `decryptGcmJca(key, data)` | `decryptGcmJca(key, data, aad)` | 仅多第 3 个参数 |
| `encryptGcmHex(key, plain)` | `encryptGcmHex(key, plain, null, aad)` | 随机 IV + AAD |
| `encryptGcmHex(key, plain, iv)` | `encryptGcmHex(key, plain, iv, aad)` | 仅多第 4 个参数 |
| `encryptGcmBase64(key, plain)` | `encryptGcmBase64(key, plain, null, aad)` | 随机 IV + AAD |
| `encryptGcmBase64(key, plain, iv)` | `encryptGcmBase64(key, plain, iv, aad)` | 仅多第 4 个参数 |
| `encryptToHex` / `encryptToBase64` / `encrypt(byte[],byte[])` / `encrypt(byte[],byte[],boolean)` / `encrypt(String,String)` / `encrypt(String,String,boolean)` | 无 aad 重载（`aad` 参数位已被"编码开关"占用） | 要 AAD 请改用 `encryptGcmHex/Base64` 的 3/4 参重载 |
| `decryptToBytes(key, data)` | `decryptToBytes(key, data, aad)` | 仅多第 3 个参数 |
| `decryptGcm(key, data)` | `decryptGcm(key, data, aad)` | 仅多第 3 个参数 |
| `decrypt(byte[],String)` / `decrypt(String,String)` | 无 aad 重载（签名只到 2 参） | 要 AAD 请改用 `decryptGcm` / `decryptToBytes` / `decryptGcmNative` / `decryptGcmJcaToBytes` 的带 aad 重载 |

> 参数位置提醒：Java 的 `aad` 在 **`iv` 之后、编码开关之前**（`key → data → iv → aad → toBase64`）。`encryptGcmHex(key, plain, aad)` 是**不存在**的签名——第 3 个参数永远是 IV，想把 AAD 放第 3 位会编译不过（`byte[]` 对 `byte[]`），不会静默传错。

### 0.1 本文共用常量（每节示例都以此为前提，逐条可编译运行）

```java
import cc.iili.tools.crossmool.tool.SM4Util;   // SM4Util / HexUtil / Base64Util 都在这个包里
import java.nio.charset.StandardCharsets;

byte[] key = SM4Util.parseHexKey("0123456789abcdeffedcba9876543210"); // 16 字节密钥（Hex→byte[]）
byte[] pt  = "hello 国密".getBytes(StandardCharsets.UTF_8);            // 明文，UTF-8 共 12 字节
byte[] aad = "orderId=20261228".getBytes(StandardCharsets.UTF_8);     // AAD
byte[] iv  = SM4Util.parseHexKey("000102030405060708090a0b");        // 固定 12 字节 IV
```

> Hex→`byte[]` 用 `SM4Util.parseHexKey(...)`（内部即 `HexUtil.decodeHexStr`）；本库 `Base64Util` **没有** `hexToBytes`，只有 `isBase64String` / `encodeBase64Str` / `decodeBase64Str`，Hex 双向转换在 `HexUtil`（`isHexString` / `encodeHexStr` / `decodeHexStr`）。

固定 IV 下（`key`/`pt`/`iv` 同上）的实测答案向量，抄完可逐字节对照：

```text
无 AAD / 空 AAD → 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
带上述 AAD     → 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
同一串的 Base64 → AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==
```

### 1. `public static String encryptGcmNative(byte[] key, byte[] input)`

BC 原生 API 加密，随机 12 字节 IV，出口是 **Base64**（`@Deprecated`：与全库"默认 Hex"契约不一致）。

```java
String ct = SM4Util.encryptGcmNative(key, pt);            // 随机 IV，Base64(IV‖CT‖Tag)
byte[] back = SM4Util.decryptGcmNative(key, ct);          // 解密回 byte[]
```

> 说明：随机 IV 每次都不同；等价于 `encryptGcmNative(key, pt, null, null)`。新代码请用第 18 条 `encryptGcmHex`（Hex 默认）或第 19 条 `encryptGcmBase64`。

### 2. `public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv)`

BC 原生 API 加密，可指定 IV，出口 Base64（`@Deprecated`）。

```java
String ct = SM4Util.encryptGcmNative(key, pt, iv);        // 固定 IV，同参数可复现同一密文
assert ct.equals(SM4Util.encryptGcmNative(key, pt, iv, null)); // 3 参 = 4 参传 null aad
```

> 说明：`iv` 传 `null` 即随机；传非 12 字节抛 `IllegalArgumentException("GCM IV must be 12 bytes")`。固定 IV 只用于对账/复算/KAT，生产务必随机。

### 3. `public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv, byte[] aad)`

BC 原生 API 加密，显式 IV + AAD（AAD 走 BC `AEADParameters` 原生支持，不降级）。

```java
byte[] aadOrder = "orderId=20261228".getBytes(StandardCharsets.UTF_8);
String sealed = SM4Util.encryptGcmNative(key, pt, iv, aadOrder);
byte[] opened = SM4Util.decryptGcmNative(key, sealed, aadOrder);
```

> 说明：`aad` 为 `null`/空数组时输出与第 2 条逐字节相同（空 AAD 不进 GHASH）。AAD 与密文绑定：AAD 不一致、或"加密用了 AAD 而解密没传"都抛 `SecurityException`。

### 4. `public static byte[] decryptGcmNative(byte[] key, String encodedData)`

BC 原生 API 解密为字节，入参自动识别 Hex / Base64（Hex 优先）（`@Deprecated`）。

```java
byte[] plain = SM4Util.decryptGcmNative(key, "000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d");
// plain 即 "hello 国密" 的 UTF-8 字节
```

> 说明：所有入口的线格式互通——任一处加密的结果都能在这里解。密文短于 28 字节（IV 12 + Tag 16）抛 `IllegalArgumentException`。`@Deprecated` 的官方理由是"legacy native 入口，请改用 `decryptGcm` / `decryptToBytes`"（线格式没变）。

### 5. `public static byte[] decryptGcmNative(byte[] key, String encodedData, byte[] aad)`

BC 原生 API 解密为字节，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
byte[] plain = SM4Util.decryptGcmNative(key, sealed, aad);              // 通过
// SM4Util.decryptGcmNative(key, sealed, new byte[0]);                  // 抛 SecurityException
```

> 说明：空 AAD 被归一化为"无 AAD"，所以用它解 AAD 记录会认证失败——这正是防降级的地方，不会"猜"成空 AAD 蒙过去。

### 6. `public static String decryptGcmNativeToString(byte[] key, String encodedData)`

BC 原生 API 解密为 UTF-8 字符串（`@Deprecated`：只适用于 UTF-8 文本，二进制明文会被静默破坏）。

```java
String text = SM4Util.decryptGcmNativeToString(key, SM4Util.encryptGcmHex(key, pt));
assert "hello 国密".equals(text);
```

> 说明：二进制明文请用第 4/31 条返回 `byte[]`；字符串出口仅在确认是文本时使用。

### 7. `public static String decryptGcmNativeToString(byte[] key, String encodedData, byte[] aad)`

BC 原生 API 解密为 UTF-8 字符串，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
String text = SM4Util.decryptGcmNativeToString(key, sealed, aad);
assert "hello 国密".equals(text);
```

> 说明：AAD 不一致抛 `SecurityException`（与密文被篡改同一形态）；同样只适用于文本明文。

### 8. `public static String encryptGcmJca(byte[] key, String plainText)`

JCA 标准 API 加密（明文是 `String`，内部按 UTF-8 编码），随机 IV，出口 Base64（`@Deprecated`）。

```java
String ct = SM4Util.encryptGcmJca(key, "hello 国密");      // 随机 IV，Base64
String back = SM4Util.decryptGcmJca(key, ct);             // "hello 国密"
```

> 说明：明文参数是 `String` 而非 `byte[]`；内部 `Cipher.getInstance("SM4/GCM/NoPadding", "BC")`。明文 `null` 抛 `IllegalArgumentException("plaintext must not be null")`。

### 9. `public static String encryptGcmJca(byte[] key, String plainText, byte[] iv)`

JCA 加密，可指定 IV，出口 Base64（`@Deprecated`）。

```java
String ct = SM4Util.encryptGcmJca(key, "hello 国密", iv);
assert ct.equals(SM4Util.encryptGcmJca(key, "hello 国密", iv, null));  // 3 参 = 4 参传 null aad
```

> 说明：与第 20 条 `encryptGcmHex(key, pt, iv)` 在相同 key/IV/明文下编码的是同一串 `IV‖CT‖Tag` 字节，只是出口一个是 Base64、一个是 Hex。

### 10. `public static String encryptGcmJca(byte[] key, String plainText, byte[] iv, byte[] aad)`

JCA 加密，显式 IV + AAD（AAD 通过 `Cipher.updateAAD` 送进 Tag；`GCMParameterSpec(...,aad)` 要 JDK 22 才有，本库按 JDK 17/21 构建）。

```java
byte[] aadOrder = "orderId=20261228".getBytes(StandardCharsets.UTF_8);
String sealed = SM4Util.encryptGcmJca(key, "hello 国密", iv, aadOrder);
// 与 BC 原生路径完全互通：JCA 加密 → Native 解密
byte[] opened = SM4Util.decryptGcmNative(key, sealed, aadOrder);
```

> 说明：`aad` 为 `null`/空数组时与第 9 条逐字节相同；JCA 与 Native 两条路径对同一 `(key, iv, aad, 明文)` 产出相同的 `IV‖CT‖Tag`。

### 11. `public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData)`

JCA 解密为字节，自动识别 Hex / Base64；认证失败抛 `SecurityException`（`cause` 是 `AEADBadTagException`）。

```java
byte[] plain = SM4Util.decryptGcmJcaToBytes(key, SM4Util.encryptGcmHex(key, pt));
assert java.util.Arrays.equals(pt, plain);
// 也可解 Native 路径的密文
byte[] plain2 = SM4Util.decryptGcmJcaToBytes(key, SM4Util.encryptGcmNative(key, pt));
```

> 说明：二进制明文的首选 JCA 出口（不经过 `String`）；错误分型靠 `cause`（认证失败`AEADBadTagException`）。

### 12. `public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData, byte[] aad)`

JCA 解密为字节，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmBase64(key, pt, iv, aad);
byte[] plain = SM4Util.decryptGcmJcaToBytes(key, sealed, aad);
// SM4Util.decryptGcmJcaToBytes(key, sealed, "orderId=20261229".getBytes(StandardCharsets.UTF_8)); // SecurityException
```

> 说明：AAD 错、AAD 缺、AAD 多传三种情况都只表现为认证失败（RFC 5116 的语义），不会泄露"哪一段不匹配"。

### 13. `public static String decryptGcmJca(byte[] key, String encodedData)`

JCA 解密为 UTF-8 字符串（`@Deprecated`：文本专用）。

```java
String text = SM4Util.decryptGcmJca(key, SM4Util.encryptGcmJca(key, "hello 国密"));
assert "hello 国密".equals(text);
```

> 说明：等价于 `new String(decryptGcmJcaToBytes(...), UTF_8)`；二进制明文请改用第 11 条。

### 14. `public static String decryptGcmJca(byte[] key, String encodedData, byte[] aad)`

JCA 解密为 UTF-8 字符串，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
assert "hello 国密".equals(SM4Util.decryptGcmJca(key, sealed, aad));
```

> 说明：AAD 不一致抛 `SecurityException`；同样只适用于文本明文。

### 15. `public static String encryptToHex(byte[] key, byte[] plaintext)`

别名入口：加密为 Hex（随机 IV），等价于 `encrypt(key, plaintext)`。

```java
String ct = SM4Util.encryptToHex(key, pt);                  // 80 个 hex 字符
assert ct.matches("[0-9a-f]{80}");
assert !ct.equals(SM4Util.encryptToHex(key, pt));           // 随机 IV，两次结果不同
```

> 说明：与第 24 条 `encrypt(byte[], byte[])` 完全等价（同一实现），保留它只为可读性；无 aad 重载，需要 AAD 请用第 21 条。

### 16. `public static String encryptToBase64(byte[] key, byte[] plaintext)`

别名入口：加密为 Base64（随机 IV），等价于 `encrypt(key, plaintext, true)`。

```java
String ct = SM4Util.encryptToBase64(key, pt);               // 40 字节 → 56 个 base64 字符
assert ct.length() == 56;
```

> 说明：与第 17 条传 `true` 等价；无 aad 重载，需要 AAD 请用第 23 条。

### 17. `public static String encrypt(byte[] key, byte[] plaintext, boolean toBase64)`

加密（字节密钥 + 字节明文），`toBase64` 决定出口编码，随机 IV。

```java
String hex = SM4Util.encrypt(key, pt, false);   // Hex
String b64 = SM4Util.encrypt(key, pt, true);    // Base64
assert hex.matches("[0-9a-f]{80}") && b64.length() == 56;
```

> 说明：编码开关在**参数末位**——这也是 `aad` 只能排在它前面的原因（`key → data → iv → aad → toBase64`）。无 aad 重载。

### 18. `public static String encryptGcmHex(byte[] key, byte[] plaintext)`

**1.8.0 新增 / 推荐最短路径**：随机 IV、无 AAD、Hex 出口——`decryptGcm(key, 密文)` 一把回。

```java
String ct = SM4Util.encryptGcmHex(key, pt);            // 随机 IV，Hex
String ct2 = SM4Util.encryptGcmHex(key, pt, iv, null); // 显式 IV，无 AAD（等价写法）
byte[] plain = SM4Util.decryptGcm(key, ct);
assert java.util.Arrays.equals(pt, plain);
```

> 说明：随机 IV 来自进程级 `SecureRandom`（`generateGcmIv()`），并挂在密文最前面，所以解密只需要 key。等价于 `encryptGcmHex(key, pt, 随机IV, null)`；**要 AAD 就用第 21 条**。需要固定 IV 复算时用第 20 条。

### 19. `public static String encryptGcmBase64(byte[] key, byte[] plaintext)`

**1.8.0 新增 / 推荐最短路径**：随机 IV、无 AAD、Base64 出口。

```java
String ct = SM4Util.encryptGcmBase64(key, pt);        // 随机 IV，Base64
byte[] plain = SM4Util.decryptGcm(key, ct);           // 解密侧无需关心编码
assert java.util.Arrays.equals(pt, plain);
```

> 说明：第 18 条的 Base64 孪生（同一串字节的另一种编码）；**要 AAD 就用第 23 条**。

### 20. `public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv)`

加密为 Hex，可指定 IV（无 AAD）。

```java
String ct = SM4Util.encryptGcmHex(key, pt, iv);
assert ct.equals("000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d");
assert ct.startsWith("000102030405060708090a0b");           // 前 12 字节就是 IV
```

> 说明：确定性出口，用于跨语言 KAT / 对账复算；`iv` 传 `null` 退回随机。同一 `(key, iv)` 重复使用会毁掉 GCM 安全性。

### 21. `public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv, byte[] aad)`

加密为 Hex，显式 IV + AAD（AAD 只改 Tag，不改线格式与密文段）。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
assert sealed.equals("000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991");
byte[] plain = SM4Util.decryptGcm(key, sealed, aad);          // 必须传同一个 aad
// SM4Util.decryptGcm(key, sealed);                            // 抛 SecurityException（缺 AAD）
// SM4Util.decryptGcm(key, sealed, aadOther);                  // 抛 SecurityException（AAD 错）
```

> 说明：与第 20 条对比可见 CT 段完全相同、只有 Tag 不同——这就是"AAD 不进线格式"的直接证据。`aad` 为 `null`/空数组时与第 20 条逐字节相同。

### 22. `public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv)`

加密为 Base64，可指定 IV（无 AAD）。

```java
String ct = SM4Util.encryptGcmBase64(key, pt, iv);
assert ct.equals("AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==");
assert ct.equals(SM4Util.encryptGcmBase64(key, pt, iv, null));   // 3 参 = 4 参 null aad
```

> 说明：与第 20 条编码同一串 `IV‖CT‖Tag` 字节；要和 Hex 结果比对时用 `Base64Util.decodeBase64Str` / `HexUtil.encodeHexStr`。

### 23. `public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv, byte[] aad)`

加密为 Base64，显式 IV + AAD。

```java
String sealed = SM4Util.encryptGcmBase64(key, pt, iv, aad);
byte[] plain = SM4Util.decryptGcm(key, sealed, aad);
assert java.util.Arrays.equals(pt, plain);
```

> 说明：与第 21 条同语义、只换编码；空 AAD 与无 AAD 输出逐字节一致。

### 24. `public static String encrypt(byte[] key, byte[] plaintext)`

加密为 Hex（默认出口），字节入参的简写形式。

```java
String ct = SM4Util.encrypt(key, pt);                     // Hex，随机 IV
assert "hello 国密".equals(SM4Util.decrypt(key, ct));
```

> 说明：等价于 `encrypt(key, pt, false)`；无 aad 重载（第 4 位已被 `toBase64` 占）。

### 25. `public static String encrypt(String key, String plaintext, boolean toBase64)`

字符串密钥（Hex 或 Base64，自动识别，Hex 优先）+ 明文字符串（UTF-8），编码开关决定出口。

```java
String hex = SM4Util.encrypt("0123456789abcdeffedcba9876543210", "hello 国密", false);
String b64 = SM4Util.encrypt("0123456789abcdeffedcba9876543210", "hello 国密", true);
assert "hello 国密".equals(SM4Util.decrypt("0123456789abcdeffedcba9876543210", hex));
```

> 说明：先解析 key 再取明文，key 非法时立刻抛 `IllegalArgumentException`；省略 key 解析时用 `parseHexKey`。

### 26. `public static String encrypt(String key, String plaintext)`

字符串密钥 + 明文字符串，默认 Hex 出口（最省事的文本场景入口）。

```java
String hexKey = SM4Util.generateKeyAsHex();               // 32 个 hex 字符 = 16 字节
String ct = SM4Util.encrypt(hexKey, "hello 国密");
assert "hello 国密".equals(SM4Util.decrypt(hexKey, ct));
```

> 说明：密钥字符串同时接受 Hex 与 Base64（Hex 优先判定）；密文出参始终可被 `decrypt(key, ct)` 自动识别。

### 27. `public static byte[] decryptToBytes(byte[] key, String ciphertext)`

解密为字节，入参自动识别 Hex / Base64。

```java
byte[] a1 = SM4Util.decryptToBytes(key, SM4Util.encryptToHex(key, pt));
byte[] a2 = SM4Util.decryptToBytes(key, SM4Util.encryptToBase64(key, pt));
assert java.util.Arrays.equals(pt, a1) && java.util.Arrays.equals(pt, a2);
```

> 说明：识别的已知边界——"整串都是 hex 字符且长度为偶数"的 Base64 串会被判成 Hex（文档已明示）；不确定编码时统一用 Hex 出口最稳。

### 28. `public static byte[] decryptToBytes(byte[] key, String ciphertext, byte[] aad)`

解密为字节，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
byte[] plain = SM4Util.decryptToBytes(key, sealed, aad);
assert java.util.Arrays.equals(pt, plain);
```

> 说明：AAD 错误/缺失抛 `SecurityException`；与第 32 条 `decryptGcm(key, data, aad)` 是同一实现的两个名字。

### 29. `public static String decrypt(byte[] key, String ciphertext)`

解密为 UTF-8 字符串（字节密钥），Hex / Base64 入参自动识别。

```java
String text = SM4Util.decrypt(key, SM4Util.encryptToHex(key, pt));
assert "hello 国密".equals(text);
```

> 说明：UTF-8 文本专用出口；二进制明文用第 27/31 条的 `byte[]` 出口，避免"解密成功但内容被破坏"。

### 30. `public static String decrypt(String key, String ciphertext)`

解密为 UTF-8 字符串（字符串密钥，Hex/Base64 自动识别）。

```java
String hexKey = "0123456789abcdeffedcba9876543210";
String ct = SM4Util.encrypt(hexKey, "hello 国密");
assert "hello 国密".equals(SM4Util.decrypt(hexKey, ct));
```

> 说明：与第 26 条成对，是"密钥明文字符串进、明文字符串出"的闭环；无 aad 重载。

### 31. `public static byte[] decryptGcm(byte[] key, String encodedData)`

**规范解密入口**（替代弃用的 Native/JCA 解密族）：Hex/Base64 线格式 → 原始明文字节。

```java
String ct = SM4Util.encryptGcmHex(key, pt);
byte[] plain = SM4Util.decryptGcm(key, ct);
assert java.util.Arrays.equals(pt, plain);
// 任何入口产生的密文都能在这里解（Native/JCA/Hex/Base64 全部互通）
assert java.util.Arrays.equals(pt, SM4Util.decryptGcm(key, SM4Util.encryptGcmNative(key, pt)));
```

> 说明：线格式未变（IV 12 / Tag 16、默认 Hex、Base64 自动识别），1.7.x 的历史密文照旧可解；短于 28 字节抛 `IllegalArgumentException`，认证失败抛 `SecurityException`。

### 32. `public static byte[] decryptGcm(byte[] key, String encodedData, byte[] aad)`

**规范解密入口（带 AAD）**：同上，并校验 AAD。

```java
String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
byte[] plain = SM4Util.decryptGcm(key, sealed, aad);
assert java.util.Arrays.equals(pt, plain);
```

> 说明：AAD 必须与加密侧逐字节相同（包括"加密有 AAD、解密没传"也算不一致）；失败抛 `SecurityException`，`cause` 为 BC `InvalidCipherTextException`，不会返回任何明文。空/`null` AAD 与第 31 条等价。

### 附录 A. 一把梭：最短可用代码（含负向断言）

```java
import cc.iili.tools.crossmool.tool.SM4Util;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Sm4GcmDemo {
    public static void main(String[] args) {
        byte[] key = SM4Util.parseHexKey("0123456789abcdeffedcba9876543210");
        byte[] pt  = "hello 国密".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "orderId=20261228".getBytes(StandardCharsets.UTF_8);

        // 1) 无 AAD：最短路径
        String ct = SM4Util.encryptGcmHex(key, pt);
        assert "hello 国密".equals(SM4Util.decryptGcmNativeToString(key, ct));

        // 2) 带 AAD：4 参重载
        byte[] iv = SM4Util.parseHexKey("000102030405060708090a0b");
        String sealed = SM4Util.encryptGcmHex(key, pt, iv, aad);
        assert Arrays.equals(pt, SM4Util.decryptGcm(key, sealed, aad));

        // 3) 负向：AAD 不一致必须失败
        try {
            SM4Util.decryptGcm(key, sealed, "orderId=20261229".getBytes(StandardCharsets.UTF_8));
            throw new AssertionError("AAD 不一致竟然成功，说明调用方式错了");
        } catch (SecurityException expected) {
            assert expected.getMessage().startsWith("SM4 GCM authentication failed");
        }
    }
}
```

> 说明：`assert` 需要 `-ea`；生产代码里请把第 3 步的 `SecurityException` 捕获后转成业务错误码，**不要**用异常文案做业务判断。

### 附录 B. 常见坑（按踩中概率排序）

| 现象 | 原因 | 处理 |
|---|---|---|
| `SecurityException: SM4 GCM authentication failed ...` | AAD 不一致 / 漏传 / 多传；或 key 不对、密文被改 | 双方把 AAD 当"协议常量"固化，别用可变值 |
| `IllegalArgumentException: SM4 key must be 16 bytes (128 bits)` | key 传成了 32 字符的 Hex **字符串**的字节 | 先 `parseHexKey` 再进 `byte[]` 入口 |
| `IllegalArgumentException: SM4 GCM ciphertext must be at least 28 bytes` | 把密文截断、或把 Base64 当 Hex 传 | 完整保存 `IV‖CT‖Tag`，别裁掉 IV/Tag |
| 解出来乱码但没抛异常 | 用 `String` 出口解二进制明文 | 改用 `decryptGcm` / `decryptToBytes` 拿 `byte[]` |
| 同一明文两次密文相同 | 用了固定 IV 的入口 | 生产用随机 IV 入口（第 18/19 条） |
| `NegativeArraySizeException` 看不到 | 已由库在解密前拦住（长度检查在 try 之外） | 按 `IllegalArgumentException` 处理格式错误即可 |

---

## Go

本语言公开 SM4-GCM 入口：16 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad。

包导入路径 `cc.iili.tools/crossmool`，`nil` 表示"不使用 AAD"（等价于空 AAD，与不带 AAD 的同族函数逐字节一致）。线格式统一为 `Hex|Base64(IV ‖ CT ‖ Tag)`，IV 固定 12 字节、Tag 固定 16 字节；AAD 不进入线格式，只参与 Tag 计算。

> **IV 语义（1.9.0 统一，含一处行为变更）**：所有 `EncryptGcm*` 入口共用 `resolveGCMIV` 一条规则——**`nil` 或空切片 = 库内生成随机 12 字节 IV；非空且恰好 12 字节 = 原样使用；其余长度返回 error**（`GCM IV must be 12 bytes (or nil/empty for a random IV), got N`）。
> **行为变更**：1.8.0 时代 `EncryptGcmWithIV` / `EncryptGcmWithIVAndAAD` 传 `nil` 是**报错**，1.9.0 起改为**随机 IV**（与 `EncryptGcm` / `EncryptGcmWithAAD` 一致）。显式传 12 字节 IV 的调用行为完全不变，旧密文照常可解。

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `EncryptGcm` | 字节入参加密，Hex 或 Base64 出参 | 随机 12 字节 | `(string, error)` | 无 |
| 2 | `EncryptGcmWithIV` | 字节入参加密，指定 IV | 12 字节，`nil`/空=随机 | `(string, error)` | 无 |
| 3 | `EncryptGcmWithIVAndAAD` | 字节入参加密，指定 IV + AAD | 12 字节，`nil`/空=随机 | `(string, error)` | 有 |
| 4 | `EncryptGcmWithAAD` | 字节入参加密，IV 可空（空则随机）+ AAD | 可空 | `(string, error)` | 有 |
| 5 | `EncryptGcmHex` | 字节入参加密，强制 Hex 出参 | 随机 12 字节 | `(string, error)` | 无 |
| 6 | `EncryptGcmHexWithAAD` | 字节入参加密，强制 Hex 出参 + AAD | 随机 12 字节 | `(string, error)` | 有 |
| 7 | `EncryptGcmString` | Hex 字符串 key + UTF-8 明文字符串加密 | 随机 12 字节 | `(string, error)` | 无 |
| 8 | `EncryptGcmStringWithAAD` | Hex 字符串 key + UTF-8 明文加密 + AAD | 随机 12 字节 | `(string, error)` | 有 |
| 9 | `DecryptGcm` | 解密，自动识别 Hex / Base64 入参 | 从线格式读取 | `([]byte, error)` | 无 |
| 10 | `DecryptGcmWithAAD` | 解密 + 校验 AAD，自动识别编码 | 从线格式读取 | `([]byte, error)` | 有 |
| 11 | `DecryptGcmHex` | 解密，强制 Hex 入参 | 从线格式读取 | `([]byte, error)` | 无 |
| 12 | `DecryptGcmHexWithAAD` | 解密 + 校验 AAD，强制 Hex 入参 | 从线格式读取 | `([]byte, error)` | 有 |
| 13 | `DecryptGcmToString` | 解密并返回 UTF-8 字符串，自动识别编码 | 从线格式读取 | `(string, error)` | 无 |
| 14 | `DecryptGcmString` | Hex 字符串 key 解密为 UTF-8 字符串 | 从线格式读取 | `(string, error)` | 无 |
| 15 | `DecryptGcmStringWithAAD` | Hex 字符串 key 解密 + 校验 AAD | 从线格式读取 | `(string, error)` | 有 |
| 16 | `DecryptGcmToStringWithAAD` | 解密为 UTF-8 字符串 + 校验 AAD，自动识别编码（**1.9.0 新增**） | 从线格式读取 | `(string, error)` | 有 |

无 AAD 入口 ↔ WithAAD 入口映射（无 AAD 版本内部即 `aad = nil` 委托给 WithAAD 版本，不存在第二套实现）：

| 无 AAD | 对应 WithAAD | 差异 |
|---|---|---|
| `EncryptGcm` | `EncryptGcmWithAAD`（iv 传 `nil`） | ToBase64 开关相同 |
| `EncryptGcmWithIV` | `EncryptGcmWithIVAndAAD` | 仅多一个 aad 参数 |
| `EncryptGcmHex` | `EncryptGcmHexWithAAD` | 仅多一个 aad 参数 |
| `EncryptGcmString` | `EncryptGcmStringWithAAD` | 仅多一个 aad 参数 |
| `DecryptGcm` | `DecryptGcmWithAAD` | 仅多一个 aad 参数 |
| `DecryptGcmHex` | `DecryptGcmHexWithAAD` | 仅多一个 aad 参数 |
| `DecryptGcmString` | `DecryptGcmStringWithAAD` | 仅多一个 aad 参数 |
| `DecryptGcmToString` | `DecryptGcmToStringWithAAD`（aad 传 `nil`）/ `DecryptGcmWithAAD`（自行 `string()`） | 返回 string 而非 `[]byte` |

以下各条示例共用同一组常量，`key`、`iv`、`aad` 与明文在所有小节里完全一致：

```go
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"

	crossmool "cc.iili.tools/crossmool"
)

func main() {
	// key（16 字节 hex）：0123456789abcdeffedcba9876543210
	key, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	plaintext := []byte("hello 国密")
	aad := []byte("orderId=20261228")
	// 固定 IV（12 字节 hex）：000102030405060708090a0b
	iv, _ := hex.DecodeString("000102030405060708090a0b")
	_ = iv
	_ = aad

	// 各小节示例代码放在这里
	_ = key
	_ = plaintext
}
```

### 1. `func EncryptGcm(key, plain []byte, toBase64 bool) (string, error)`

随机 IV 加密，`toBase64=false` 输出 Hex、`true` 输出 Base64。

```go
ct, err := crossmool.EncryptGcm(key, plaintext, false) // 随机 IV，Hex
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // 4654274590a2eea41026bdaab4735e18...（每次调用都不同）
```

> 说明：随机 IV，默认 Hex；`toBase64=true` 时同长度数据出 Base64（如 `tluedJvTVz9YQuy5ctJ83PHh3hQrw5CSAqaQBAFSNrVRFjSTxAX9jA==`）。不解 AAD，等价于 `EncryptGcmWithAAD(key, plaintext, nil, nil, false)`。

### 2. `func EncryptGcmWithIV(key, plain, iv []byte, toBase64 bool) (string, error)`

用调用方指定的 12 字节 IV 加密，无 AAD。

```go
ct, err := crossmool.EncryptGcmWithIV(key, plaintext, iv, false) // 固定 IV，Hex
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct)
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d

ctRandomIV, err := crossmool.EncryptGcmWithIV(key, plaintext, nil, false) // 1.9.0：nil = 随机 IV（1.8.0 时报错）
if err != nil {
	log.Fatal(err)
}
fmt.Println(ctRandomIV) // 每次不同；与 EncryptGcm(key, plaintext, false) 等价
```

> 说明：固定 IV 密文可复现（上面即 `key`+`iv`+`"hello 国密"` 的确定输出），前 24 个 Hex 字符就是 IV 本身；`toBase64=true` 得到 `AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==`。同一 key+IV 绝不可复用，仅用于复现测试向量或对接由对方指定 IV 的系统。
> **IV 形参语义（1.9.0）**：`nil` / `[]byte{}` = 库内随机 12 字节（**行为变更**：1.8.0 时这里返回错误）；恰好 12 字节 = 原样使用；其它非空长度返回 error。传空切片与传 `nil` 完全等价。

### 3. `func EncryptGcmWithIVAndAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error)`

指定 IV 并认证 AAD 后加密，是 AAD 家族的最底层实现。

```go
ct, err := crossmool.EncryptGcmWithIVAndAAD(key, plaintext, iv, aad, false)
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct)
// 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
```

> 说明：AAD 参与 Tag 计算但不写进密文；解密时 AAD 只要有一个字节不同（含"加密带 AAD、解密不带"）就返回 `errors.Is(err, crossmool.ErrGCMAuth)` 为真的错误。Base64 形式为 `AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ==`。
> IV 形参同为 1.9.0 统一规则：`nil`/空切片 → 随机 12 字节（**行为变更**，1.8.0 时 `nil` 报错），12 字节 → 原样，其它长度 → error。

### 4. `func EncryptGcmWithAAD(key, plain, iv, aad []byte, toBase64 bool) (string, error)`

认证 AAD 加密，`iv` 为 `nil` 或空切片时自动生成随机 IV。

```go
ct, err := crossmool.EncryptGcmWithAAD(key, plaintext, nil, aad, false) // nil IV → 随机
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct)
```

> 说明：这是跨语言约定的规范形态 `(key, plaintext, iv, aad, toBase64)`；`iv=nil` 每次产出不同密文（生产用法），显式传 `iv` 时与 `EncryptGcmWithIVAndAAD` 输出逐字节相同。`aad=nil` 时与 `EncryptGcm` 完全等价。

### 5. `func EncryptGcmHex(key, plain []byte) (string, error)`

随机 IV 加密，无条件返回 Hex，无 AAD。

```go
ct, err := crossmool.EncryptGcmHex(key, plaintext) // 随机 IV，Hex
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // 1c6b1c4f1c26ac6565bd7c50f80a8496...（每次不同）
```

> 说明：`toBase64` 固定的便捷形态，随机 IV，适合"只走 Hex"的调用方；等价于 `EncryptGcmHexWithAAD(key, plaintext, nil)`。

### 6. `func EncryptGcmHexWithAAD(key, plain, aad []byte) (string, error)`

随机 IV 加密，认证 AAD，返回 `Hex(IV ‖ CT ‖ Tag)`。

```go
ct, err := crossmool.EncryptGcmHexWithAAD(key, plaintext, aad)
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // ac95683cbf839d1dc3da6c01ef351e36...（每次不同）
```

> 说明：`EncryptGcmWithAAD(..., toBase64=false)` 的便捷包装；只比 `EncryptGcmHex` 多一个 `aad` 参数，其余行为（随机 IV、Hex 出参）完全一致。
> **注意**：本函数（以及 `EncryptGcmHex` / `EncryptGcmString` / `EncryptGcmStringWithAAD`）**没有 IV 形参**，IV 恒由库内随机生成——想固定 IV 只能用第 3 条 `EncryptGcmWithIVAndAAD`。它的解密配对入口是第 12 条 `DecryptGcmHexWithAAD`，以及 1.9.0 新增的第 16 条 `DecryptGcmToStringWithAAD`（要字符串时）。

### 7. `func EncryptGcmString(keyHex string, plain string) (string, error)`

Hex 字符串 key + UTF-8 明文字符串加密，随机 IV，返回 Hex 密文，无 AAD。

```go
ct, err := crossmool.EncryptGcmString("0123456789abcdeffedcba9876543210", "hello 国密")
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // f7008131c404e51e1b628be31652fdb2...（每次不同）
```

> 说明：key 是 Hex 字符串，非法 Hex 返回 `invalid SM4 hex key` 错误；明文按 UTF-8 取字节，出参为 Hex 字符串。参数序与 Java / C# 一致（key 在前）。

### 8. `func EncryptGcmStringWithAAD(keyHex string, plainText string, aad []byte) (string, error)`

Hex 字符串 key + UTF-8 明文加密，随机 IV，认证 AAD。

```go
ct, err := crossmool.EncryptGcmStringWithAAD("0123456789abcdeffedcba9876543210", "hello 国密", []byte("orderId=20261228"))
if err != nil {
	log.Fatal(err)
}
fmt.Println(ct) // fb1acc851f9a84e948dd4ba139af3d7f...（每次不同）
```

> 说明：`aad` 是原始字节，不是从 Hex/Base64 解出来的；UTF-8 字面量直接写 `[]byte("orderId=20261228")`。`aad=nil` 时与 `EncryptGcmString` 字节级一致。

### 9. `func DecryptGcm(key []byte, encodedData string) ([]byte, error)`

解密，自动识别密文是 Hex 还是 Base64，无 AAD。

```go
ct, err := crossmool.EncryptGcm(key, plaintext, false)
if err != nil {
	log.Fatal(err)
}
pt, err := crossmool.DecryptGcm(key, ct) // 传 Hex 或 Base64 都可
if err != nil {
	log.Fatal(err)
}
fmt.Println(string(pt)) // hello 国密
```

> 说明：入参自动识别编码，Hex 与 Base64 两种密文都能解；解不开（key 错、密文被改、IV/Tag 损坏）返回 `crossmool.ErrGCMAuth`；编码既不是 Hex 也不是 Base64 时返回 `ErrUnsupportedEncoding`。

### 10. `func DecryptGcmWithAAD(key []byte, encodedData string, aad []byte) ([]byte, error)`

解密并校验 AAD，自动识别 Hex / Base64。

```go
ct, err := crossmool.EncryptGcmWithAAD(key, plaintext, nil, aad, false)
if err != nil {
	log.Fatal(err)
}
pt, err := crossmool.DecryptGcmWithAAD(key, ct, aad) // AAD 必须与加密侧一致
if err != nil {
	log.Fatal(err)
}
fmt.Println(string(pt)) // hello 国密
```

> 说明：AAD 必须与加密侧逐字节相同；不一致或漏传（`aad` 传 `nil`）都返回 `errors.Is(err, crossmool.ErrGCMAuth)` 为真的错误，且绝不返回部分明文。`aad=nil` 时行为与 `DecryptGcm` 一致。

### 11. `func DecryptGcmHex(key []byte, hexStr string) ([]byte, error)`

解密，强制按 Hex 解析入参，无 AAD。

```go
ct, err := crossmool.EncryptGcmHex(key, plaintext)
if err != nil {
	log.Fatal(err)
}
pt, err := crossmool.DecryptGcmHex(key, ct) // 只接受 Hex
if err != nil {
	log.Fatal(err)
}
fmt.Println(string(pt)) // hello 国密
```

> 说明：强制 Hex，不做 Base64 兜底，传入 Base64 会得到 Hex 解码错误；AAD 密文用它会认证失败（`ErrGCMAuth`），这正是"带 AAD 密封、不带 AAD 解封"必须被拒绝的保证。

### 12. `func DecryptGcmHexWithAAD(key []byte, hexStr string, aad []byte) ([]byte, error)`

解密 Hex 密文并校验 AAD。

```go
ct, err := crossmool.EncryptGcmHexWithAAD(key, plaintext, aad)
if err != nil {
	log.Fatal(err)
}
pt, err := crossmool.DecryptGcmHexWithAAD(key, ct, aad)
if err != nil {
	if errors.Is(err, crossmool.ErrGCMAuth) {
		log.Fatal("AAD 不匹配或密文被篡改")
	}
	log.Fatal(err)
}
fmt.Println(string(pt)) // hello 国密
```

> 说明：`DecryptGcmWithAAD` 的强制 Hex 版本；AAD 不匹配返回 `ErrGCMAuth`，`aad=nil` 时与 `DecryptGcmHex` 完全一致，因此旧密文仍可读。

### 13. `func DecryptGcmToString(key []byte, encodedData string) (string, error)`

解密并直接返回 UTF-8 字符串，自动识别编码，无 AAD。

```go
ct, err := crossmool.EncryptGcm(key, plaintext, true) // Base64 密文
if err != nil {
	log.Fatal(err)
}
s, err := crossmool.DecryptGcmToString(key, ct)
if err != nil {
	log.Fatal(err)
}
fmt.Println(s) // hello 国密
```

> 说明：省掉调用方的 `string(pt)`，编码自动识别（Hex / Base64 皆可）；它等于 `DecryptGcmToStringWithAAD(key, ct, nil)`，也等于"`DecryptGcmWithAAD` 传 `nil` AAD 后再转 string"。**1.9.0 起它有 AAD 兄弟**——要字符串 + AAD 请用第 16 条 `DecryptGcmToStringWithAAD`，不必再退回 `[]byte` 自己转。

### 14. `func DecryptGcmString(keyHex string, cipherHex string) (string, error)`

Hex 字符串 key 解出 UTF-8 明文字符串，无 AAD。

```go
ct, err := crossmool.EncryptGcmString("0123456789abcdeffedcba9876543210", "hello 国密")
if err != nil {
	log.Fatal(err)
}
s, err := crossmool.DecryptGcmString("0123456789abcdeffedcba9876543210", ct)
if err != nil {
	log.Fatal(err)
}
fmt.Println(s) // hello 国密
```

> 说明：与 `EncryptGcmString` 配对，key 为 Hex 字符串，非法 Hex 直接报错；对 AAD 密封的密文调用它会返回 `ErrGCMAuth`。

### 15. `func DecryptGcmStringWithAAD(keyHex string, cipherHex string, aad []byte) (string, error)`

Hex 字符串 key 解密并校验 AAD，返回 UTF-8 明文字符串。

```go
ct, err := crossmool.EncryptGcmStringWithAAD("0123456789abcdeffedcba9876543210", "hello 国密", []byte("orderId=20261228"))
if err != nil {
	log.Fatal(err)
}
s, err := crossmool.DecryptGcmStringWithAAD("0123456789abcdeffedcba9876543210", ct, []byte("orderId=20261228"))
if err != nil {
	if errors.Is(err, crossmool.ErrGCMAuth) {
		log.Fatal("AAD 不匹配或密文被篡改")
	}
	log.Fatal(err)
}
fmt.Println(s) // hello 国密
```

> 说明：与 `EncryptGcmStringWithAAD` 配对；AAD 不一致或缺失均返回 `ErrGCMAuth` 且不返回部分明文，`aad=nil` 时与 `DecryptGcmString` 行为一致。字符串族的 AAD 一律是原始字节，不做 Hex/Base64 解码。

### 16. `func DecryptGcmToStringWithAAD(key []byte, ciphertextEncoded string, aad []byte) (string, error)`（1.9.0 新增）

解密带 AAD 的密文并直接返回 UTF-8 明文字符串，自动识别 Hex / Base64 入参。

```go
// 加密侧：EncryptGcmHexWithAAD 没有 IV 形参（IV 随机），AAD 必填
ct, err := crossmool.EncryptGcmHexWithAAD(key, plaintext, aad)
if err != nil {
	log.Fatal(err)
}
// 解密侧：1.9.0 新增的字符串出口，AAD 必须与加密侧逐字节一致
s, err := crossmool.DecryptGcmToStringWithAAD(key, ct, aad)
if err != nil {
	if errors.Is(err, crossmool.ErrGCMAuth) {
		log.Fatal("AAD 不匹配或密文被篡改")
	}
	log.Fatal(err)
}
fmt.Println(s) // hello 国密
```

> 说明：**这是 1.9.0 补上的缺口**——在此之前"字符串明文 + AAD"只能走 `DecryptGcmStringWithAAD`，而那个函数收的是 **Hex 字符串 key**；字节 key 家族的解密止步于 `DecryptGcmWithAAD`、只手回 `[]byte`。现在 `DecryptGcmToString` 的形态（字节 key、自动识别编码、返回 string）+ 尾部 `aad` 形参补齐了这一格，参数位置与 `DecryptGcmWithAAD` 的 `aad` 完全一致。
> 它是薄包装：内部委托 `DecryptGcmWithAAD`，与 `DecryptGcmToString` 走同一条 AAD 路径，**不存在第二套密码实现**。`aad` 为 `nil` 或空切片时与 `DecryptGcmToString` 逐字节等价（同样的密文接受度、同样的明文、同样的错误）。
> **配对写法**：加密侧用 `EncryptGcmHexWithAAD(key, plaintext, aad)`（无 IV 形参、随机 IV）或 `EncryptGcmStringWithAAD(keyHex, plainText, aad)`；解密侧就是本条。带 AAD 密封、不带 AAD 解封（`aad=nil`）必然返回满足 `errors.Is(err, crossmool.ErrGCMAuth)` 的错误，且绝不返回部分明文。
> 实测（统一常量、随机 IV）：`EncryptGcmHexWithAAD` → `DecryptGcmToStringWithAAD` 回 `hello 国密`；把 `aad` 改成 `[]byte("orderId=20261229")` 立刻 `ErrGCMAuth`。固定 IV 下的密文对比见 §5。

---

## JavaScript / TypeScript

源码位置：`javascript/crossmool/src/SM4Util.ts`（包 `crossmool` 1.9.0，`main: dist/index.js`）。签名逐条按源码声明抄录，参数顺序沿用现行契约（**key → data → iv → aad → toBase64**，编码开关永远最后一个参数）。线格式不变：`Hex|Base64( IV[12] ‖ 密文 ‖ Tag[16] )`；AAD 从不写进密文，由双方在带外约定，只参与 tag 计算。

计数口径（按 `dist/index.d.ts` 实测）：

- **19 个公开方法名** = 9 个基础 GCM 方法（`encryptGcm` / `encryptGcmWithIv` / `encryptGcmHex` / `encryptGcmBase64` / `encryptGcmString` / `decryptGcm` / `decryptGcmFromHex` / `decryptGcmFromBase64` / `decryptGcmToString`）+ 9 个 `*WithAad` 方法 + `generateGcmIV`；
- **28 条类型声明**（`index.d.ts` 里 `static ...Gcm...` 共 28 行）= 10 条基础方法各 1 条 + 8 条 `decrypt*WithAad`（4 个方法 × 省略/必填 `aad` 两条）+ 10 条 `encrypt*WithAad`（5 个方法 × 两条）+ `generateGcmIV` 1 条；
- 因而**可调用形式共 28 条**，本文按 28 条逐条给出，每条都有可运行代码。

> 易错点先说清楚：本语言的 `aad` 在**所有**加密/解密入口上都是可选参数 `aad?: Uint8Array | null`，所以**省略 `aad`、传 `undefined`、传 `null` 三者完全等价**（都归一化成同一个内部空 AAD 视图，固定 IV 下输出逐字节相同）；空 `Uint8Array(0)` 也等价。**但**：① 传 `new Uint8Array([0])` 是 1 字节 AAD，不会被当成"无 AAD"；② 传字符串/布尔等非 `Uint8Array` 会抛 `TypeError: GCM AAD must be a Uint8Array`（不会被静默转换）；③ **1.9.0 起 `iv` 也是 `Uint8Array | null`**——"省略 `iv` / 传 `undefined` / 传 `null`"三者等价，都得到随机 12 字节 IV，不再有"`null` 走进长度校验抛错"这回事；非空且不是 12 字节仍抛 `TypeError: GCM IV must be 12 bytes`。
>
> 补充：空 AAD 用的那个零长度视图是**库内部现造的**（每次现取新的空 view），1.9.0 不再导出任何 `EMPTY_AAD` 常量——如果你在旧文档里见过 `SM4Util.EMPTY_AAD`，那已经不存在了，请直接不传或传 `null`/`undefined`。

### 统一常量（下文所有片段共用）

```ts
import { SM4Util, hexToBytes } from 'crossmool';

const hexKey = '0123456789abcdeffedcba9876543210';            // 16 字节 key 的 Hex 形式
const plain = 'hello 国密';                                    // UTF-8 12 字节
const plainBytes = new TextEncoder().encode(plain);
const aad = new TextEncoder().encode('orderId=20261228');
const fixedIv = hexToBytes('000102030405060708090a0b');        // 12 字节固定 IV，仅为可复现；生产请随机
```

固定 IV 下已核对的向量（与 OpenSSL `sm4-gcm` 逐字节一致，可作为跨语言比对基准）：

| 场景 | 输出 |
|---|---|
| 无 AAD（Hex） | `000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d` |
| AAD = `orderId=20261228`（Hex） | `000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991` |
| 无 AAD（Base64） | `AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==` |
| AAD = `orderId=20261228`（Base64） | `AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ==` |

AAD 只改 tag 的 16 字节尾部、不动密文段：两个 Hex 向量前 56 个字符相同，从第 57 个字符（tag 起点）起分叉——这正是"认证失败"能被检测到的原因。

### 入口总表

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `generateGcmIV()` | 生成 12 字节随机 IV | 产出 IV | `Uint8Array` | — |
| 2 | `encryptGcm(key, plaintext, iv?, aad?, toBase64=false)` | 通用加密（字节入参，编码可切） | 省略则随机 | `string` Hex / Base64 | 可选 |
| 3 | `encryptGcmWithIv(key, plaintext, iv, aad?, toBase64=false)` | 指定 IV 加密（可复现） | 必填 12 字节 | `string` | 可选 |
| 4 | `encryptGcmHex(key, plaintext, iv?, aad?)` | 加密，固定 Hex 出参 | 省略则随机 | `string` Hex | 可选 |
| 5 | `encryptGcmBase64(key, plaintext, iv?, aad?)` | 加密，固定 Base64 出参 | 省略则随机 | `string` Base64 | 可选 |
| 6 | `encryptGcmString(key, plainText, iv?, aad?, toBase64=false)` | 明文字符串入参加密 | 省略则随机 | `string` | 可选 |
| 7 | `decryptGcm(key, ct, aad?)` | 解密（Hex/Base64 自动识别） | 取自密文前缀 | `Uint8Array` | 可选 |
| 8 | `decryptGcmFromHex(key, ct, aad?)` | 解密，仅收 Hex | 取自密文前缀 | `Uint8Array` | 可选 |
| 9 | `decryptGcmFromBase64(key, ct, aad?)` | 解密，仅收 Base64 | 取自密文前缀 | `Uint8Array` | 可选 |
| 10 | `decryptGcmToString(key, ct, aad?)` | 解密并转 UTF-8 字符串 | 取自密文前缀 | `string` | 可选 |
| 11 | `encryptGcmWithAad(key, plaintext, iv?)` | AAD 族加密（无 AAD 重载） | 省略则随机 | `string` Hex | 省略 |
| 12 | `encryptGcmWithAad(key, plaintext, iv, aad)` | AAD 族加密（带 AAD 重载） | 必填位置 | `string` Hex | 必填 |
| 13 | `encryptGcmWithAadHex(key, plaintext, iv?)` | 同上，显式 Hex 命名（无 AAD 重载） | 省略则随机 | `string` Hex | 省略 |
| 14 | `encryptGcmWithAadHex(key, plaintext, iv, aad)` | 同上（带 AAD 重载） | 必填位置 | `string` Hex | 必填 |
| 15 | `encryptGcmWithAadBase64(key, plaintext, iv?)` | AAD 族 Base64（无 AAD 重载） | 省略则随机 | `string` Base64 | 省略 |
| 16 | `encryptGcmWithAadBase64(key, plaintext, iv, aad)` | AAD 族 Base64（带 AAD 重载） | 必填位置 | `string` Base64 | 必填 |
| 17 | `encryptGcmStringWithAad(key, plainText, iv?)` | 字符串 + AAD（无 AAD 重载） | 省略则随机 | `string` Hex | 省略 |
| 18 | `encryptGcmStringWithAad(key, plainText, iv, aad)` | 字符串 + AAD（带 AAD 重载） | 必填位置 | `string` Hex | 必填 |
| 19 | `encryptGcmStringWithAadBase64(key, plainText, iv?)` | 字符串 + AAD + Base64（无 AAD 重载） | 省略则随机 | `string` Base64 | 省略 |
| 20 | `encryptGcmStringWithAadBase64(key, plainText, iv, aad)` | 字符串 + AAD + Base64（带 AAD 重载） | 必填位置 | `string` Base64 | 必填 |
| 21 | `decryptGcmWithAad(key, ct)` | AAD 族解密（无 AAD 重载，自动识别编码） | 取自密文前缀 | `Uint8Array` | 省略 |
| 22 | `decryptGcmWithAad(key, ct, aad)` | AAD 族解密（带 AAD 重载） | 取自密文前缀 | `Uint8Array` | 必填 |
| 23 | `decryptGcmWithAadFromHex(key, ct)` | 同上，仅收 Hex（无 AAD 重载） | 取自密文前缀 | `Uint8Array` | 省略 |
| 24 | `decryptGcmWithAadFromHex(key, ct, aad)` | 同上（带 AAD 重载） | 取自密文前缀 | `Uint8Array` | 必填 |
| 25 | `decryptGcmWithAadFromBase64(key, ct)` | 同上，仅收 Base64（无 AAD 重载） | 取自密文前缀 | `Uint8Array` | 省略 |
| 26 | `decryptGcmWithAadFromBase64(key, ct, aad)` | 同上（带 AAD 重载） | 取自密文前缀 | `Uint8Array` | 必填 |
| 27 | `decryptGcmToStringWithAad(key, ct)` | 解密为字符串（无 AAD 重载） | 取自密文前缀 | `string` | 省略 |
| 28 | `decryptGcmToStringWithAad(key, ct, aad)` | 解密为字符串（带 AAD 重载） | 取自密文前缀 | `string` | 必填 |

---

### 1. `SM4Util.generateGcmIV(): Uint8Array`

生成 12 字节（96 bit）随机 IV，GCM 推荐的 IV 长度。

```ts
const iv = SM4Util.generateGcmIV();                      // Uint8Array(12)
const ct = SM4Util.encryptGcmHex(hexKey, plainBytes, iv); // 每个报文一个新 IV
```

> 说明：底层是 `globalThis.crypto.getRandomValues`，没有安全随机源时直接抛 `Error('No secure RNG available')`；**同一 key 绝不能复用 IV**，解密不需要额外传 IV（已前置在密文里）。

### 2. `SM4Util.encryptGcm(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64 = false): string`

通用加密入口：字节入参，`toBase64` 切编码，`iv` 省略则随机。

```ts
const ctRandom = SM4Util.encryptGcm(hexKey, plainBytes);                     // 随机 IV，Hex（80 字符）
const ctFixed = SM4Util.encryptGcm(hexKey, plainBytes, fixedIv);             // 固定 IV，可复现
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
const ctB64 = SM4Util.encryptGcm(hexKey, plainBytes, fixedIv, aad, true);    // 编码开关放最后
```

> 说明：默认随机 IV + Hex 出参；`iv` 非空且不是 12 字节时抛 `Error('GCM IV must be 12 bytes')`。**1.9.0 起 `iv` 的类型是 `Uint8Array | null`**，所以"省略 `iv` / 传 `undefined` / 传 `null`"三者完全等价，都得到库内随机 12 字节 IV（1.8.0 时 `null` 会被当成"已给 IV"并在长度校验处抛错，现已修正）。省略 `aad` / `undefined` / `null` 同样三者等价（都不进 tag）。

### 3. `SM4Util.encryptGcmWithIv(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64 = false): string`

强制显式 IV 的加密入口，同一 (key, IV, 明文) 输出恒定。

```ts
const ct = SM4Util.encryptGcmWithIv(hexKey, plainBytes, fixedIv);
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
const ctAad = SM4Util.encryptGcmWithIv(hexKey, plainBytes, fixedIv, aad);
```

> 说明：**1.9.0 起本入口的 `iv` 也是可选 + 可空**（`iv?: Uint8Array | null`），"省略 / `undefined` / `null`"三者等价 → 随机 12 字节 IV，与 `encryptGcm` 走同一条 IV 解析逻辑；要固定 IV 就传 12 字节，非空且不是 12 字节立刻抛 `Error('GCM IV must be 12 bytes')`。1.8.0 时 `null` 会走进长度校验抛错，现已放宽。确定性输出便于跨语言向量比对，但**同一 key 下重复用同一 IV 会彻底破坏 GCM 安全性**。

### 4. `SM4Util.encryptGcmHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string`

加密并固定返回 Hex。

```ts
const ct = SM4Util.encryptGcmHex(hexKey, plainBytes, fixedIv);          // 无 AAD
const ctAad = SM4Util.encryptGcmHex(hexKey, plainBytes, fixedIv, aad);  // 带 AAD
// 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
const ctRandom = SM4Util.encryptGcmHex(hexKey, plainBytes);            // 随机 IV
```

> 说明：等价于 `encryptGcm(..., false)`；这是与老系统互通、写 Hex 报文字段最常用的一个出口。

### 5. `SM4Util.encryptGcmBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null, aad?: Uint8Array | null): string`

加密并固定返回 Base64。

```ts
const ct = SM4Util.encryptGcmBase64(hexKey, plainBytes, fixedIv);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==
const ctAad = SM4Util.encryptGcmBase64(hexKey, plainBytes, fixedIv, aad);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ==
```

> 说明：同一组密文字节的另一种编码（`base64ToBytes(ct)` 与 `encryptGcmHex(...)` 结果逐字节相同），适合放 JSON / HTTP header。

### 6. `SM4Util.encryptGcmString(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64 = false): string`

明文字符串入参的加密入口（内部按 UTF-8 编码）。

```ts
const ct = SM4Util.encryptGcmString(hexKey, plain, fixedIv);
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
const ctAad = SM4Util.encryptGcmString(hexKey, plain, fixedIv, aad);
const ctB64 = SM4Util.encryptGcmString(hexKey, plain, fixedIv, undefined, true);
```

> 说明：等于 `encryptGcm(key, new TextEncoder().encode(plainText), ...)`，中文按 UTF-8 三字节处理（`hello 国密` = 12 字节）；省略 `aad` / `undefined` / `null` 结果一致。

### 7. `SM4Util.decryptGcm(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): Uint8Array`

解密入口：Hex 或 Base64 密文自动识别，返回明文字节。

```ts
const ct = SM4Util.encryptGcmHex(hexKey, plainBytes, fixedIv, aad);
const pt = SM4Util.decryptGcm(hexKey, ct, aad);              // Uint8Array(12)
new TextDecoder().decode(pt);                                 // 'hello 国密'
SM4Util.decryptGcm(hexKey, SM4Util.encryptGcmBase64(hexKey, plainBytes, fixedIv)); // Base64 也认
```

> 说明：AAD 与加密端不一致（或加密时带了 AAD 而这里省略）抛 `Error('SM4 GCM decryption failed (authentication failed)')`，**认证失败绝不返回明文**；密文短于 28 字节抛 `Error('Invalid GCM ciphertext: too short')`。

### 8. `SM4Util.decryptGcmFromHex(key: Uint8Array | string, ciphertextHex: string, aad?: Uint8Array | null): Uint8Array`

只接受 Hex 密文的解密入口。

```ts
const ct = SM4Util.encryptGcmHex(hexKey, plainBytes, fixedIv, aad);
const pt = SM4Util.decryptGcmFromHex(hexKey, ct, aad);
new TextDecoder().decode(pt);                                 // 'hello 国密'
```

> 说明：不做 Hex/Base64 探测，传 Base64 会直接按 Hex 解析失败；省略 `aad` 只对"加密时也没带 AAD"的密文有效。

### 9. `SM4Util.decryptGcmFromBase64(key: Uint8Array | string, ciphertextBase64: string, aad?: Uint8Array | null): Uint8Array`

只接受 Base64 密文的解密入口。

```ts
const ct = SM4Util.encryptGcmBase64(hexKey, plainBytes, fixedIv, aad);
const pt = SM4Util.decryptGcmFromBase64(hexKey, ct, aad);
new TextDecoder().decode(pt);                                 // 'hello 国密'
```

> 说明：与 #8 相对，输入编码明确时用它可避免自动探测带来的歧义；`aad` 省略/`undefined`/`null` 三者等价。

### 10. `SM4Util.decryptGcmToString(key: Uint8Array | string, ciphertextHexOrBase64: string, aad?: Uint8Array | null): string`

解密并转成 UTF-8 字符串。

```ts
const ct = SM4Util.encryptGcmString(hexKey, plain, fixedIv, aad);
const text = SM4Util.decryptGcmToString(hexKey, ct, aad);      // 'hello 国密'
SM4Util.decryptGcmToString(hexKey, SM4Util.encryptGcmString(hexKey, plain, undefined, undefined, true));
```

> 说明：Hex / Base64 都自动识别；认证失败抛 `Error(/authentication failed/)`，不会返回半截或乱码字符串。

### 11. `SM4Util.encryptGcmWithAad(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string`

AAD 族的"无 AAD"重载：不传 `aad`，出参 Hex。

```ts
const ct = SM4Util.encryptGcmWithAad(hexKey, plainBytes, fixedIv);
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
const ctRandom = SM4Util.encryptGcmWithAad(hexKey, plainBytes);   // 随机 IV
```

> 说明：这条重载和 `encryptGcmHex(key, plaintext, iv)` 输出逐字节相同——"无 AAD"不是另一套实现，只是把空 AAD 交给同一个 GCM 核心。

### 12. `SM4Util.encryptGcmWithAad(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string`

AAD 族的"带 AAD"重载：`aad` 必填位（但值可以是 `undefined`/`null`），出参 Hex。

```ts
const ct = SM4Util.encryptGcmWithAad(hexKey, plainBytes, fixedIv, aad);
// 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
const ctRandomIv = SM4Util.encryptGcmWithAad(hexKey, plainBytes, undefined, aad); // IV 随机、AAD 生效
```

> 说明：两条重载共享同一个实现，`aad` 位置的 `undefined` / `null` 等价于"无 AAD"；要"IV 随机 + AAD 生效"必须显式占位传 `undefined`，否则第 4 个参数不存在。

### 13. `SM4Util.encryptGcmWithAadHex(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string`

`WithAadHex` 的"无 AAD"重载（Hex 命名的显式别名）。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv);
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
```

> 说明：与 #11 完全等价，保留独立名字是为了让"只要 Hex"的调用点自我说明；省略 `aad` 即空 AAD。

### 14. `SM4Util.encryptGcmWithAadHex(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string`

`WithAadHex` 的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv, aad);
// 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
const ctNoAad = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv, null); // 与省略等价
```

> 说明：第 4 参传 `null` / `undefined` 与省略该参数输出逐字节相同；传非 `Uint8Array`（如字符串）抛 `TypeError('GCM AAD must be a Uint8Array')`。

### 15. `SM4Util.encryptGcmWithAadBase64(key: Uint8Array | string, plaintext: Uint8Array, iv?: Uint8Array | null): string`

`WithAadBase64` 的"无 AAD"重载，出参 Base64。

```ts
const ct = SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, fixedIv);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==
```

> 说明：覆盖"Base64 + 固定 IV + 无 AAD"这一组合；`base64ToBytes(ct)` 与 #13 的 Hex 结果逐字节相同。

### 16. `SM4Util.encryptGcmWithAadBase64(key: Uint8Array | string, plaintext: Uint8Array, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string`

`WithAadBase64` 的"带 AAD"重载，出参 Base64。

```ts
const ct = SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, fixedIv, aad);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ==
const ctRandomIv = SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, undefined, aad);
```

> 说明：JSON 报文里放密文时最省事的一条；AAD 不同则 tag 不同，与 #12 的 Hex 形式互为同一字节串的两种编码。

### 17. `SM4Util.encryptGcmStringWithAad(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string`

字符串 + AAD 的"无 AAD"重载，出参 Hex。

```ts
const ct = SM4Util.encryptGcmStringWithAad(hexKey, plain, fixedIv);
// 000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d
```

> 说明：明文直接给字符串，内部 UTF-8 编码；省略 `aad` 就是空 AAD，和 #6 的 `encryptGcmString(key, plain, iv)` 完全一致。

### 18. `SM4Util.encryptGcmStringWithAad(key: Uint8Array | string, plainText: string, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string`

字符串 + AAD 的"带 AAD"重载，出参 Hex。

```ts
const ct = SM4Util.encryptGcmStringWithAad(hexKey, plain, fixedIv, aad);
// 000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991
const text = SM4Util.decryptGcmToStringWithAad(hexKey, ct, aad);   // 'hello 国密'
```

> 说明：业务里最常用的形态（明文 + `orderId` 之类 AAD + Hex 报文）；`aad` 位传 `undefined`/`null` 等价于不带 AAD。

### 19. `SM4Util.encryptGcmStringWithAadBase64(key: Uint8Array | string, plainText: string, iv?: Uint8Array | null): string`

字符串 + AAD + Base64 的"无 AAD"重载。

```ts
const ct = SM4Util.encryptGcmStringWithAadBase64(hexKey, plain, fixedIv);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtLCFkHA2htntck20BpEHoHQ==
```

> 说明：出参 Base64，可直接进 JSON 字符串字段；省略 `aad`、传 `undefined`、传 `null` 三者输出相同。

### 20. `SM4Util.encryptGcmStringWithAadBase64(key: Uint8Array | string, plainText: string, iv: Uint8Array | null | undefined, aad: Uint8Array | null | undefined): string`

字符串 + AAD + Base64 的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmStringWithAadBase64(hexKey, plain, fixedIv, aad);
// AAECAwQFBgcICQoLPUR0/d6RTITZZSwtvQZ1FPRXAkOJjcC1LJNpkQ==
SM4Util.decryptGcmToStringWithAad(hexKey, ct, aad);                // 'hello 国密'
```

> 说明：配套解密入口 #28 自动识别 Base64，把这条的输出直接传进去即可，无需再转编码。

### 21. `SM4Util.decryptGcmWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string): Uint8Array`

AAD 族解密的"无 AAD"重载，自动识别 Hex / Base64。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv);
const pt = SM4Util.decryptGcmWithAad(hexKey, ct);                  // Uint8Array(12)
new TextDecoder().decode(pt);                                       // 'hello 国密'
SM4Util.decryptGcmWithAad(hexKey, SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, fixedIv));
```

> 说明：只用于"加密端也没带 AAD"的密文；拿带 AAD 的密文走这条会抛 `Error(/authentication failed/)`，这正是 AAD 起作用的证据。

### 22. `SM4Util.decryptGcmWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string, aad: Uint8Array | null | undefined): Uint8Array`

AAD 族解密的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv, aad);
new TextDecoder().decode(SM4Util.decryptGcmWithAad(hexKey, ct, aad));   // 'hello 国密'
SM4Util.decryptGcmWithAad(hexKey, ct, new TextEncoder().encode('orderId=20261229'));
// throws Error: SM4 GCM decryption failed (authentication failed)
```

> 说明：AAD 不一致（内容不同、长度不同、传错字段）都以同一条 `authentication failed` 抛错；`aad` 位传 `undefined`/`null` 等价于省略，只对无 AAD 密文成功。

### 23. `SM4Util.decryptGcmWithAadFromHex(key: Uint8Array | string, ciphertextHex: string): Uint8Array`

`FromHex` 变体的"无 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv);
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromHex(hexKey, ct));  // 'hello 国密'
```

> 说明：只按 Hex 解析，适合线上报文本身已约定 Hex 的场景；`aad` 省略即空 AAD。

### 24. `SM4Util.decryptGcmWithAadFromHex(key: Uint8Array | string, ciphertextHex: string, aad: Uint8Array | null | undefined): Uint8Array`

`FromHex` 变体的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadHex(hexKey, plainBytes, fixedIv, aad);
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromHex(hexKey, ct, aad));  // 'hello 国密'
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromHex(hexKey, ct, null));  // throws: authentication failed
```

> 说明：第 3 参 `null` 等价于"无 AAD"，因此对带 AAD 的密文会认证失败——`null` 不是"跳过校验"的开关。

### 25. `SM4Util.decryptGcmWithAadFromBase64(key: Uint8Array | string, ciphertextBase64: string): Uint8Array`

`FromBase64` 变体的"无 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, fixedIv);
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromBase64(hexKey, ct));  // 'hello 国密'
```

> 说明：输入必须是 Base64；与 #23 是同一实现的两种入参编码。

### 26. `SM4Util.decryptGcmWithAadFromBase64(key: Uint8Array | string, ciphertextBase64: string, aad: Uint8Array | null | undefined): Uint8Array`

`FromBase64` 变体的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmWithAadBase64(hexKey, plainBytes, fixedIv, aad);
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromBase64(hexKey, ct, aad));       // 'hello 国密'
new TextDecoder().decode(SM4Util.decryptGcmWithAadFromBase64(hexKey, ct, undefined));  // throws: authentication failed
```

> 说明：跨语言互通时最稳的组合（Base64 报文 + 双方约定的 AAD）；`undefined` 与省略等价。

### 27. `SM4Util.decryptGcmToStringWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string): string`

解密为字符串的"无 AAD"重载，自动识别 Hex / Base64。

```ts
const ctHex = SM4Util.encryptGcmStringWithAad(hexKey, plain, fixedIv);
const ctB64 = SM4Util.encryptGcmStringWithAadBase64(hexKey, plain, fixedIv);
SM4Util.decryptGcmToStringWithAad(hexKey, ctHex);   // 'hello 国密'
SM4Util.decryptGcmToStringWithAad(hexKey, ctB64);   // 'hello 国密'
```

> 说明：UTF-8 解码在认证通过之后才发生；`aad` 省略即空 AAD，和 #10 的无 AAD 行为一致。

### 28. `SM4Util.decryptGcmToStringWithAad(key: Uint8Array | string, ciphertextHexOrBase64: string, aad: Uint8Array | null | undefined): string`

解密为字符串的"带 AAD"重载。

```ts
const ct = SM4Util.encryptGcmStringWithAadBase64(hexKey, plain, fixedIv, aad);
SM4Util.decryptGcmToStringWithAad(hexKey, ct, aad);          // 'hello 国密'
SM4Util.decryptGcmToStringWithAad(hexKey, ct, null);         // throws: authentication failed
SM4Util.decryptGcmToStringWithAad(hexKey, ct);               // throws: authentication failed（省略 aad）
```

> 说明：加解密两端 AAD 必须逐字节一致；"省略 aad / `undefined` / `null`"三者等价，而"空 `Uint8Array(0)`"也等价于它们——但**空串 AAD 与 1 字节 `0x00` 的 AAD 是两回事**，后者会让 tag 变化。

---

## Python

本语言公开 SM4-GCM 入口：10 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad。

类型注解按源码原样抄写：源码用 `Optional[bytes]`，语义等同 `bytes | None`；`aad` 默认 `b''`，`None` 与 `b''` 等价（`_normalize_aad` 归一化，线格式不变）。所有入口的 IV 固定为 12 字节（96 bit），输出为 `Hex/Raw(IV[12] || ciphertext || Tag[16])`。

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `SM4Util.encrypt_gcm(key, plaintext, iv=None, aad=b'', to_base64=False)` | 字节明文加密，编码开关自选 | 随机（省略）或传入 12 字节 | `str`（Hex 默认 / Base64） | 可选，默认 `b''` |
| 2 | `SM4Util.encrypt_gcm_hex(key, plaintext, iv=None, aad=b'')` | 字节明文加密，强制 Hex | 随机或传入 12 字节 | `str`（Hex） | 可选，默认 `b''` |
| 3 | `SM4Util.encrypt_gcm_base64(key, plaintext, iv=None, aad=b'')` | 字节明文加密，强制 Base64 | 随机或传入 12 字节 | `str`（Base64） | 可选，默认 `b''` |
| 4 | `SM4Util.decrypt_gcm(key, ciphertext_str, aad=b'')` | 解密，自动识别 Hex/Base64 | 取自密文前 12 字节 | `bytes` | 可选，默认 `b''`，必须与加密端一致 |
| 5 | `SM4Util.decrypt_gcm_from_hex(key, hex_str, aad=b'')` | 解密，仅接受 Hex 输入 | 取自密文前 12 字节 | `bytes` | 可选，默认 `b''` |
| 6 | `SM4Util.decrypt_gcm_from_base64(key, base64_str, aad=b'')` | 解密，仅接受 Base64 输入 | 取自密文前 12 字节 | `bytes` | 可选，默认 `b''` |
| 7 | `SM4Util.encrypt_gcm_string(key, plain_text, aad=b'', to_base64=False, *, iv=None)` | 字符串明文加密（UTF-8），**1.9.0 新增关键字专用 `iv`** | 随机（省略）或 `iv=…` | `str`（Hex 默认 / Base64） | 可选，默认 `b''` |
| 8 | `SM4Util.encrypt_gcm_string_with_iv(key, plain_text, iv=None, aad=b'')` | 字符串明文加密，可指定 IV，Hex | 随机或传入 12 字节 | `str`（Hex） | 可选，默认 `b''` |
| 9 | `SM4Util.encrypt_gcm_string_with_iv_base64(key, plain_text, iv=None, aad=b'')` | 字符串明文加密，可指定 IV，Base64 | 随机或传入 12 字节 | `str`（Base64） | 可选，默认 `b''` |
| 10 | `SM4Util.decrypt_gcm_to_string(key, ciphertext_str, aad=b'')` | 解密并解码为 UTF-8 字符串 | 取自密文前 12 字节 | `str` | 可选，默认 `b''` |

### 公共常量（本节各示例共用）

```python
from crossmool.sm4_util import SM4Util

key = bytes.fromhex('0123456789abcdeffedcba9876543210')  # 16 字节 SM4 密钥
plain = 'hello 国密'.encode('utf-8')                      # 明文（bytes）
text = 'hello 国密'                                      # 明文（str）
aad = b'orderId=20261228'                                # AAD，不上线、只参与认证
iv = bytes.fromhex('000102030405060708090a0b')            # 12 字节固定 IV，仅测试/互通用
```

### 1. `SM4Util.encrypt_gcm(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'', to_base64: bool = False) -> str`

字节明文加密，统一核心入口：`to_base64=False` 出 Hex，`True` 出 Base64；省略 `iv` 即随机 IV。

```python
ct = SM4Util.encrypt_gcm(key, plain)                       # 随机 IV、无 AAD，Hex
ct64 = SM4Util.encrypt_gcm(key, plain, to_base64=True)      # 随机 IV、无 AAD，Base64
ct_fixed = SM4Util.encrypt_gcm(key, plain, iv, aad)         # 固定 IV + AAD，Hex
assert SM4Util.decrypt_gcm(key, ct) == plain
assert SM4Util.decrypt_gcm(key, ct_fixed, aad) == plain
```

> 说明：`iv=None` 走随机 IV（生产默认）；给定固定 IV 供已知答案测试/互通；`aad` 只参与认证不写进密文；认证失败、`key` 非 16 字节、`iv` 非 12 字节抛 `ValueError`。

### 2. `SM4Util.encrypt_gcm_hex(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str`

字节明文加密，固定输出 Hex 的入口（转发到 `encrypt_gcm`，单一核心）。

```python
ct = SM4Util.encrypt_gcm_hex(key, plain)                    # 随机 IV，无 AAD
ct2 = SM4Util.encrypt_gcm_hex(key, plain, aad=b'orderId=20261228')
ct3 = SM4Util.encrypt_gcm_hex(key, plain, iv, aad)          # 位置参数：key, plaintext, iv, aad
assert SM4Util.decrypt_gcm_from_hex(key, ct3, aad) == plain
assert len(bytes.fromhex(ct3)) == 12 + len(plain) + 16      # IV + 密文 + Tag，AAD 不上线
```

> 说明：输出为 96 位 IV 前置于密文和 128 位 Tag；第 3 个位置参数是 `iv` 不是 `aad`，AAD 要么用关键字要么放第 4 位，否则会因 IV 长度不为 12 抛 `ValueError`。

### 3. `SM4Util.encrypt_gcm_base64(key: bytes, plaintext: bytes, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str`

字节明文加密，固定输出 Base64 的入口（转发到 `encrypt_gcm`）。

```python
ct_b64 = SM4Util.encrypt_gcm_base64(key, plain)
ct_b64_fixed = SM4Util.encrypt_gcm_base64(key, plain, iv, aad)
assert SM4Util.decrypt_gcm_from_base64(key, ct_b64_fixed, aad) == plain
```

> 说明：Base64 与 Hex 只是同一二进制串的两种文本编码，线格式逐字节一致，可互相 `decrypt_gcm` 解析。

### 4. `SM4Util.decrypt_gcm(key: bytes, ciphertext_str: str, aad: Optional[bytes] = b'') -> bytes`

解密为字节明文，自动识别输入是 Hex 还是 Base64。

```python
ct = SM4Util.encrypt_gcm_hex(key, plain)
assert SM4Util.decrypt_gcm(key, ct) == plain

ct_aad = SM4Util.encrypt_gcm_hex(key, plain, aad=aad)
assert SM4Util.decrypt_gcm(key, ct_aad, aad) == plain
try:                                                        # AAD 缺失/不一致必须失败
    SM4Util.decrypt_gcm(key, ct_aad, b'orderId=20261229')
except ValueError as e:
    print('认证失败:', e)                                   # SM4 GCM decryption failed
```

> 说明：先用 `hmac.compare_digest` 校验 Tag 再解密，认证不通过绝不返回明文；缺少 AAD、AAD 不一致、Tag 被篡改、密文短于 28 字节均抛 `ValueError`。`aad=None` 等价于 `b''`。

### 5. `SM4Util.decrypt_gcm_from_hex(key: bytes, hex_str: str, aad: Optional[bytes] = b'') -> bytes`

解密为字节明文，仅接受 Hex 输入（非 Hex 直接拒绝，不做猜测）。

```python
ct = SM4Util.encrypt_gcm_hex(key, plain, iv, aad)
assert SM4Util.decrypt_gcm_from_hex(key, ct, aad) == plain
try:
    SM4Util.decrypt_gcm_from_hex(key, 'not-hex!!')
except ValueError as e:
    print('格式错误:', e)                                   # Input must be Hex encoded
```

> 说明：入参必须是 32 个以上十六进制字符组成的串；纯 Base64 串会抛 `ValueError`，不做自动识别。

### 6. `SM4Util.decrypt_gcm_from_base64(key: bytes, base64_str: str, aad: Optional[bytes] = b'') -> bytes`

解密为字节明文，仅接受 Base64 输入。

```python
ct_b64 = SM4Util.encrypt_gcm_base64(key, plain, iv, aad)
assert SM4Util.decrypt_gcm_from_base64(key, ct_b64, aad) == plain
try:
    SM4Util.decrypt_gcm_from_base64(key, '!!!!')
except ValueError as e:
    print('格式错误:', e)                                   # Input must be Base64 encoded
```

> 说明：非 Base64 串抛 `ValueError`；认证失败与 `decrypt_gcm` 一致同样抛 `ValueError`。

### 7. `SM4Util.encrypt_gcm_string(key: bytes, plain_text: str, aad: Optional[bytes] = b'', to_base64: bool = False, *, iv: Optional[bytes] = None) -> str`

字符串明文加密：`plain_text` 按 UTF-8 编码后进入同一 GCM 核心；`iv` 省略即随机（1.9.0 起也可显式传固定 IV）。

```python
ct = SM4Util.encrypt_gcm_string(key, text)                   # 随机 IV，Hex
ct64 = SM4Util.encrypt_gcm_string(key, text, to_base64=True)
ct_aad = SM4Util.encrypt_gcm_string(key, text, aad)           # 位置参数：key, text, aad
assert SM4Util.decrypt_gcm_to_string(key, ct_aad, aad) == text

# 1.9.0 新增：固定 IV 走关键字（iv 是 keyword-only，必须写 iv=IV）
ct_fixed = SM4Util.encrypt_gcm_string(key, text, iv=iv)
assert ct_fixed == '000102030405060708090a0b3d4474fdde914c84d9652c2d2c21641c0da1b67b5c936d01a441e81d'
ct_fixed_aad = SM4Util.encrypt_gcm_string(key, text, aad, iv=iv)
assert ct_fixed_aad == '000102030405060708090a0b3d4474fdde914c84d9652c2dbd067514f4570243898dc0b52c936991'

# 与第 8 条逐字节相同（同一核心、同一 IV）
assert ct_fixed == SM4Util.encrypt_gcm_string_with_iv(key, text, iv)
assert ct_fixed_aad == SM4Util.encrypt_gcm_string_with_iv(key, text, iv, aad)
```

> 说明：1.9.0 之前本入口**没有** `iv` 参数，要固定 IV 只能换用第 8/9 条。现在尾部多了一个 **keyword-only** 形参 `*, iv=None`——星号是刻意的：`iv` 不能按位置传入，必须写 `iv=iv`，这样既不会挤动 `(key, text, aad, to_base64)` 的既有位置顺序，也避免"第 5 个位置参数到底是 iv 还是别的"的歧义。
> **老代码零改动**：`encrypt_gcm_string(key, text)`、`encrypt_gcm_string(key, text, aad)`、`encrypt_gcm_string(key, text, aad, True)` 全部照旧，输出逐字节不变（省略 `iv` 即随机 IV）。
> 新老两条路殊途同归：固定 IV 时 `encrypt_gcm_string(..., iv=iv)` 与 `encrypt_gcm_string_with_iv(key, text, iv)` 结果**逐字节相同**（上面两条 `assert` 就是实测比对）；内部都转发到同一个 `encrypt_gcm(key, plain_text.encode('utf-8'), iv, aad, to_base64)`，不存在第二套实现。

### 8. `SM4Util.encrypt_gcm_string_with_iv(key: bytes, plain_text: str, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str`

字符串明文加密，可指定 IV，输出 Hex。

```python
ct = SM4Util.encrypt_gcm_string_with_iv(key, text, iv)       # 固定 IV，可复现
ct_aad = SM4Util.encrypt_gcm_string_with_iv(key, text, iv, aad)
assert ct == SM4Util.encrypt_gcm_string_with_iv(key, text, iv)  # 同 IV + 同 AAD 密文相同
assert SM4Util.decrypt_gcm_to_string(key, ct_aad, aad) == text
```

> 说明：固定 IV 让输出确定性，仅供已知答案测试/多语言互通；生产必须省略 `iv`（或传 `None`），同密钥重复 IV 会同时摧毁保密性与认证性。

### 9. `SM4Util.encrypt_gcm_string_with_iv_base64(key: bytes, plain_text: str, iv: Optional[bytes] = None, aad: Optional[bytes] = b'') -> str`

字符串明文加密，可指定 IV，输出 Base64。

```python
ct_b64 = SM4Util.encrypt_gcm_string_with_iv_base64(key, text, iv)
ct_b64_aad = SM4Util.encrypt_gcm_string_with_iv_base64(key, text, iv, aad)
assert SM4Util.decrypt_gcm_to_string(key, ct_b64_aad, aad) == text
assert SM4Util.decrypt_gcm_from_base64(key, ct_b64, None).decode('utf-8') == text
```

> 说明：与第 8 条只差文本编码，二进制串完全相同；Base64 串也能被 `decrypt_gcm` 自动识别。

### 10. `SM4Util.decrypt_gcm_to_string(key: bytes, ciphertext_str: str, aad: Optional[bytes] = b'') -> str`

解密并返回 UTF-8 字符串（自动识别 Hex/Base64 输入）。

```python
ct = SM4Util.encrypt_gcm_hex(key, plain)
assert SM4Util.decrypt_gcm_to_string(key, ct) == text

ct_aad = SM4Util.encrypt_gcm_string(key, text, aad)
try:
    SM4Util.decrypt_gcm_to_string(key, ct_aad)              # 漏传 AAD
except ValueError as e:
    print('认证失败:', e)
```

> 说明：等价于 `decrypt_gcm(...).decode('utf-8')`；认证失败抛 `ValueError`（不会返回半截明文），明文非合法 UTF-8 时抛 `UnicodeDecodeError`。

---

## Rust

本语言公开 SM4-GCM 入口：24 个。签名沿用现行契约（1.8.0 确立，1.9.0 沿用）：key → data → iv → aad。

调用前先准备统一常量（`hex` 是 crate 依赖，**1.9.0 起已随库一同再导出**，用 `crossmool::hex::decode` 即可，不必自己 `cargo add hex`——详见下文「依赖提示」）：

```rust
use crossmool::sm4;

let key: Vec<u8> = crossmool::hex::decode("0123456789abcdeffedcba9876543210").unwrap(); // 16 字节
let iv: Vec<u8> = crossmool::hex::decode("000102030405060708090a0b").unwrap();          // 12 字节
let plain: &[u8] = "hello 国密".as_bytes();
let aad: &[u8] = b"orderId=20261228";
```

> 路径提示（1.9.0 简化）：`lib.rs` 在 `pub mod sm2/sm3/sm4/encoding` 之外还做了 **crate 根部再导出**（`pub use encoding::*; pub use sm2::*; pub use sm3::*; pub use sm4::*;`），四个模块之间没有重名项，所以 `crossmool::encrypt_gcm_hex` 与 `crossmool::sm4::encrypt_gcm_hex` **两种写法都有效**（前者是新增的便捷路径，后者继续可用，属于 additive 变化）。同理 `crossmool::hex::decode` / `crossmool::encoding::from_hex` 也都可用。
>
> 依赖提示（1.9.0 修复）：上面的 `crossmool::hex::decode` 用的是本库已经依赖的 **hex crate**（`hex = "0.4"`），1.9.0 起 **`lib.rs` 直接 `pub use hex;`**，因此**不必**自己 `cargo add hex` —— 这正是 1.8.0 的摩擦点，现已消掉。重导出与 `encoding::from_hex` 返回的 `hex::FromHexError` 是同一个类型（同为 0.4 版），调用方无需对齐版本。
> 如果你更愿意完全不碰 hex，用字面量数组也完全可以，效果逐字节相同：
>
> ```rust
> let key: [u8; 16] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
>                      0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
> let iv: [u8; 12] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
> let key: &[u8] = &key;
> let iv: &[u8] = &iv;
> ```
>
> 线格式恒为 `IV(12) ‖ ciphertext ‖ Tag(16)`，AAD 只参与 Tag 计算、不进密文。所有返回 `Result` 的入口在认证失败时返回 `Err("GCM authentication failed")`，绝不返回明文。

| # | 入口 | 用途 | IV | 出参 | AAD |
|---|---|---|---|---|---|
| 1 | `encrypt_gcm` | 加密，编码开关 | 随机 | `Result<String,String>` | 无（= `b""`） |
| 2 | `encrypt_gcm_with_iv` | 加密，编码开关 | 固定 | `Result<String,String>` | 无（= `b""`） |
| 3 | `encrypt_gcm_with_aad` | 加密，编码开关 | 随机 | `Result<String,String>` | 有 |
| 4 | `encrypt_gcm_iv_with_aad` | 加密，编码开关（底层实现） | 固定 | `Result<String,String>` | 有 |
| 5 | `encrypt_gcm_hex` | 加密 → Hex | 随机 | `Result<String,String>` | 无（= `b""`） |
| 6 | `encrypt_gcm_hex_with_iv` | 加密 → Hex | 固定 | `Result<String,String>` | 无（= `b""`） |
| 7 | `encrypt_gcm_hex_with_aad` | 加密 → Hex | 随机 | `Result<String,String>` | 有 |
| 8 | `encrypt_gcm_hex_iv_with_aad` | 加密 → Hex | 固定 | `Result<String,String>` | 有 |
| 9 | `encrypt_gcm_base64` | 加密 → Base64 | 随机 | `Result<String,String>` | 无（= `b""`） |
| 10 | `encrypt_gcm_base64_with_iv` | 加密 → Base64 | 固定 | `Result<String,String>` | 无（= `b""`） |
| 11 | `encrypt_gcm_base64_with_aad` | 加密 → Base64 | 随机 | `Result<String,String>` | 有 |
| 12 | `encrypt_gcm_base64_iv_with_aad` | 加密 → Base64 | 固定 | `Result<String,String>` | 有 |
| 13 | `encrypt_gcm_string` | `&str` 明文加密，编码开关 | 随机 | `Result<String,String>` | 无（= `b""`） |
| 14 | `encrypt_gcm_string_with_aad` | `&str` 明文加密，编码开关 | 随机 | `Result<String,String>` | 有 |
| 15 | `decrypt_gcm` | 解密，Hex/Base64 自动识别 → bytes | 从密文取 | `Result<Vec<u8>,String>` | 无（= `b""`） |
| 16 | `decrypt_gcm_with_aad` | 解密，自动识别 → bytes | 从密文取 | `Result<Vec<u8>,String>` | 有 |
| 17 | `decrypt_gcm_from_hex` | 解密，只接受 Hex → bytes | 从密文取 | `Result<Vec<u8>,String>` | 无（= `b""`） |
| 18 | `decrypt_gcm_from_hex_with_aad` | 解密，只接受 Hex → bytes | 从密文取 | `Result<Vec<u8>,String>` | 有 |
| 19 | `decrypt_gcm_base64` | 解密，只接受 Base64 → bytes | 从密文取 | `Result<Vec<u8>,String>` | 无（= `b""`） |
| 20 | `decrypt_gcm_base64_with_aad` | 解密，只接受 Base64 → bytes | 从密文取 | `Result<Vec<u8>,String>` | 有 |
| 21 | `decrypt_gcm_to_string` | 解密，自动识别 → UTF-8 字符串 | 从密文取 | `Result<String,String>` | 无（= `b""`） |
| 22 | `decrypt_gcm_to_string_with_aad` | 解密，自动识别 → UTF-8 字符串 | 从密文取 | `Result<String,String>` | 有 |
| 23 | `decrypt_gcm_base64_to_string` | 解密，只接受 Base64 → UTF-8 字符串 | 从密文取 | `Result<String,String>` | 无（= `b""`） |
| 24 | `decrypt_gcm_base64_to_string_with_aad` | 解密，只接受 Base64 → UTF-8 字符串 | 从密文取 | `Result<String,String>` | 有 |

> 另有一个非 GCM 专属的辅助函数 `pub fn generate_key() -> Vec<u8>`（16 字节随机密钥，CBC/ECB 也用），不计入上表 24 个入口。

### 1. `pub fn encrypt_gcm(key: &[u8], plain: &[u8], to_base64: bool) -> Result<String, String>`

随机 IV 加密字节明文，`to_base64` 选择编码（`false`=Hex，`true`=Base64）。

```rust
let ct = sm4::encrypt_gcm(&key, plain, false).unwrap(); // 随机 IV，Hex
let ct_b64 = sm4::encrypt_gcm(&key, plain, true).unwrap(); // 随机 IV，Base64
let back = sm4::decrypt_gcm(&key, &ct).unwrap();
assert_eq!(back, plain);
```

> 说明：随机 IV 由 OS CSPRNG 生成（失败返回 `Err("CSPRNG unavailable: …")`，绝不退回可预测字节）；AAD 恒为空，等价于 `encrypt_gcm_with_aad(&key, plain, b"", to_base64)`。

### 2. `pub fn encrypt_gcm_with_iv(key: &[u8], plain: &[u8], iv: &[u8], to_base64: bool) -> Result<String, String>`

固定 12 字节 IV 加密，`to_base64` 选择编码。

```rust
let ct = sm4::encrypt_gcm_with_iv(&key, plain, &iv, false).unwrap(); // 固定 IV，Hex（确定性）
let ct_b64 = sm4::encrypt_gcm_with_iv(&key, plain, &iv, true).unwrap();
assert_eq!(sm4::decrypt_gcm(&key, &ct).unwrap(), plain);
```

> 说明：同一 key/plain/iv 必得同一密文，适合做跨语言向量；IV 长度不是 12 返回 `Err("GCM IV must be 12 bytes")`。

### 3. `pub fn encrypt_gcm_with_aad(key: &[u8], plain: &[u8], aad: &[u8], to_base64: bool) -> Result<String, String>`

随机 IV 加密并带 AAD，`to_base64` 选择编码。

```rust
let ct = sm4::encrypt_gcm_with_aad(&key, plain, aad, false).unwrap(); // 随机 IV + AAD，Hex
let pt = sm4::decrypt_gcm_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, plain);
```

> 说明：无 `iv` 槽位的 AAD 变体，`aad` 占据 `iv` 应在的位置、编码开关仍在最后（符合 1.8.0 契约）；解密端 AAD 必须逐字节一致。

### 4. `pub fn encrypt_gcm_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8], to_base64: bool) -> Result<String, String>`

固定 IV + AAD 加密并可选 Base64；其余 12 个加密入口最终都委托到本函数。

```rust
let ct = sm4::encrypt_gcm_iv_with_aad(&key, plain, &iv, aad, false).unwrap(); // 固定 IV + AAD，Hex
let ct_b64 = sm4::encrypt_gcm_iv_with_aad(&key, plain, &iv, aad, true).unwrap();
assert_eq!(sm4::decrypt_gcm_with_aad(&key, &ct, aad).unwrap(), plain);
```

> 说明：这是唯一同时带 `iv` 与 `aad` 的“开关型”入口；换 AAD 时 IV/密文体不变，只有末 16 字节 Tag 改变。

### 5. `pub fn encrypt_gcm_hex(key: &[u8], plain: &[u8]) -> Result<String, String>`

随机 IV、输出 Hex 的常用便捷入口。

```rust
let ct = sm4::encrypt_gcm_hex(&key, plain).unwrap(); // 随机 IV，Hex
let pt = sm4::decrypt_gcm_from_hex(&key, &ct).unwrap();
assert_eq!(pt, plain);
```

> 说明：「无 aad 入口」= `encrypt_gcm_hex_with_aad(&key, plain, b"")` 的方便版，两者只差传入空 AAD，密文逐字节等价。

### 6. `pub fn encrypt_gcm_hex_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>`

固定 IV、输出 Hex。

```rust
let ct = sm4::encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap(); // 固定 IV，Hex
assert_eq!(ct, sm4::encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap()); // 确定性
assert_eq!(sm4::decrypt_gcm_from_hex(&key, &ct).unwrap(), plain);
```

> 说明：「无 aad 入口」= `encrypt_gcm_hex_iv_with_aad(&key, plain, iv, b"")` 的方便版；测试向量场景首选本入口。

### 7. `pub fn encrypt_gcm_hex_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String>`

随机 IV、输出 Hex、带 AAD。

```rust
let ct = sm4::encrypt_gcm_hex_with_aad(&key, plain, aad).unwrap(); // 随机 IV + AAD，Hex
let pt = sm4::decrypt_gcm_from_hex_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, plain);
```

> 说明：AAD 不进线格式，密文长度仍是 `12 + len(plain) + 16` 字节；解密端漏传 AAD 会认证失败。

### 8. `pub fn encrypt_gcm_hex_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8]) -> Result<String, String>`

固定 IV、输出 Hex、带 AAD。

```rust
let ct = sm4::encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, aad).unwrap(); // 固定 IV + AAD，Hex
let pt = sm4::decrypt_gcm_from_hex_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, plain);
```

> 说明：可复现的 AAD 向量入口；`aad = b""` 时与第 6 条输出逐字节相同。

### 9. `pub fn encrypt_gcm_base64(key: &[u8], plain: &[u8]) -> Result<String, String>`

随机 IV、输出 Base64。

```rust
let ct = sm4::encrypt_gcm_base64(&key, plain).unwrap(); // 随机 IV，Base64
let pt = sm4::decrypt_gcm_base64(&key, &ct).unwrap();
assert_eq!(pt, plain);
```

> 说明：「无 aad 入口」= `encrypt_gcm_base64_with_aad(&key, plain, b"")` 的方便版。

### 10. `pub fn encrypt_gcm_base64_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String>`

固定 IV、输出 Base64。

```rust
let ct = sm4::encrypt_gcm_base64_with_iv(&key, plain, &iv).unwrap(); // 固定 IV，Base64
let pt = sm4::decrypt_gcm_base64_to_string(&key, &ct).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：「无 aad 入口」= `encrypt_gcm_base64_iv_with_aad(&key, plain, iv, b"")` 的方便版；Java 侧 Base64 互通常用。

### 11. `pub fn encrypt_gcm_base64_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String>`

随机 IV、输出 Base64、带 AAD。

```rust
let ct = sm4::encrypt_gcm_base64_with_aad(&key, plain, aad).unwrap(); // 随机 IV + AAD，Base64
let pt = sm4::decrypt_gcm_base64_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, plain);
```

> 说明：注意 Base64 解码入口不会自动识别 Hex，混用编码请改用 `decrypt_gcm`。

### 12. `pub fn encrypt_gcm_base64_iv_with_aad(key: &[u8], plain: &[u8], iv: &[u8], aad: &[u8]) -> Result<String, String>`

固定 IV、输出 Base64、带 AAD。

```rust
let ct = sm4::encrypt_gcm_base64_iv_with_aad(&key, plain, &iv, aad).unwrap(); // 固定 IV + AAD，Base64
let pt = sm4::decrypt_gcm_base64_to_string_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：四要素齐全的最底层便捷入口；`aad = b""` 时与第 10 条逐字节相同。

### 13. `pub fn encrypt_gcm_string(key: &[u8], plain: &str, to_base64: bool) -> Result<String, String>`

直接接收 `&str` 明文（内部 `plain.as_bytes()`），随机 IV，`to_base64` 选择编码。

```rust
let ct = sm4::encrypt_gcm_string(&key, "hello 国密", false).unwrap(); // &str，随机 IV，Hex
let pt = sm4::decrypt_gcm_to_string(&key, &ct).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：省掉 `.as_bytes()`；注意它与 `encrypt_gcm(&key, s.as_bytes(), enc)` 完全等价，只是明文类型不同。

### 14. `pub fn encrypt_gcm_string_with_aad(key: &[u8], plain: &str, aad: &[u8], to_base64: bool) -> Result<String, String>`

`&str` 明文 + AAD + 编码开关，随机 IV。

```rust
let ct = sm4::encrypt_gcm_string_with_aad(&key, "hello 国密", aad, false).unwrap(); // &str + AAD，Hex
let pt = sm4::decrypt_gcm_to_string_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：参数顺序是 `key → plain → aad → to_base64`，AAD 在编码开关之前（与 `encrypt_gcm_iv_with_aad` 的 `iv → aad → to_base64` 一致）。

### 15. `pub fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<Vec<u8>, String>`

解密并自动识别 Hex / Base64，返回原始字节。

```rust
let hex_ct = sm4::encrypt_gcm_hex(&key, plain).unwrap();
let b64_ct = sm4::encrypt_gcm_base64(&key, plain).unwrap();
assert_eq!(sm4::decrypt_gcm(&key, &hex_ct).unwrap(), plain);
assert_eq!(sm4::decrypt_gcm(&key, &b64_ct).unwrap(), plain);
```

> 说明：「无 aad 入口」= `decrypt_gcm_with_aad(&key, encoded, b"")` 的方便版；自动识别靠 `encoding::is_hex`，非 Hex 才按 Base64 解。

### 16. `pub fn decrypt_gcm_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<Vec<u8>, String>`

自动识别编码、校验 Tag（含 AAD），返回原始字节。

```rust
let ct = sm4::encrypt_gcm_with_aad(&key, plain, aad, false).unwrap();
assert_eq!(sm4::decrypt_gcm_with_aad(&key, &ct, aad).unwrap(), plain);
let err = sm4::decrypt_gcm_with_aad(&key, &ct, b"orderId=20261229").unwrap_err();
assert_eq!(err, "GCM authentication failed"); // AAD 不一致：绝不返回明文
```

> 说明：认证失败统一返回 `Err("GCM authentication failed")`，不区分 Tag 错与位置错，避免充当解密 oracle。

### 17. `pub fn decrypt_gcm_from_hex(key: &[u8], hex_str: &str) -> Result<Vec<u8>, String>`

只接受 Hex 输入（不做 Base64 兜底），返回原始字节。

```rust
let ct = sm4::encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap();
assert_eq!(sm4::decrypt_gcm_from_hex(&key, &ct).unwrap(), plain);
let err = sm4::decrypt_gcm_from_hex(&key, "not-a-hex-string").unwrap_err();
assert!(err.starts_with("hex decode error"));
```

> 说明：「无 aad 入口」= `decrypt_gcm_from_hex_with_aad(&key, hex_str, b"")` 的方便版；非法 Hex 返回 `Err("hex decode error: …")`。

### 18. `pub fn decrypt_gcm_from_hex_with_aad(key: &[u8], hex_str: &str, aad: &[u8]) -> Result<Vec<u8>, String>`

只接受 Hex 输入 + AAD 校验，返回原始字节。

```rust
let ct = sm4::encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, aad).unwrap();
assert_eq!(sm4::decrypt_gcm_from_hex_with_aad(&key, &ct, aad).unwrap(), plain);
assert!(sm4::decrypt_gcm_from_hex_with_aad(&key, &ct, b"").is_err()); // 漏传 AAD 必须失败
```

> 说明：用无 AAD 的 `decrypt_gcm_from_hex` 解带 AAD 的密文同样返回 `Err`，空 AAD ≠ 任意 AAD。

### 19. `pub fn decrypt_gcm_base64(key: &[u8], encoded: &str) -> Result<Vec<u8>, String>`

只接受 Base64 输入，返回原始字节。

```rust
let ct = sm4::encrypt_gcm_base64_with_iv(&key, plain, &iv).unwrap();
assert_eq!(sm4::decrypt_gcm_base64(&key, &ct).unwrap(), plain);
```

> 说明：「无 aad 入口」= `decrypt_gcm_base64_with_aad(&key, encoded, b"")` 的方便版；非法 Base64 返回 `Err("base64 decode error: …")`。

### 20. `pub fn decrypt_gcm_base64_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<Vec<u8>, String>`

只接受 Base64 输入 + AAD 校验，返回原始字节。

```rust
let ct = sm4::encrypt_gcm_base64_iv_with_aad(&key, plain, &iv, aad).unwrap();
assert_eq!(sm4::decrypt_gcm_base64_with_aad(&key, &ct, aad).unwrap(), plain);
```

> 说明：与第 18 条只差外层解码路径；密文过短（< 12+16 字节）返回 `Err("invalid GCM data: too short")`。

### 21. `pub fn decrypt_gcm_to_string(key: &[u8], encoded: &str) -> Result<String, String>`

自动识别 Hex / Base64，明文按 UTF-8 返回。

```rust
let ct = sm4::encrypt_gcm_string(&key, "hello 国密", false).unwrap();
let pt = sm4::decrypt_gcm_to_string(&key, &ct).unwrap(); // 自动识别编码
assert_eq!(pt, "hello 国密");
```

> 说明：「无 aad 入口」= `decrypt_gcm_to_string_with_aad(&key, encoded, b"")` 的方便版；非 UTF-8 明文返回 `Err("utf8 error: …")`，需要原始字节请用第 15 条。

### 22. `pub fn decrypt_gcm_to_string_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<String, String>`

自动识别编码 + AAD 校验，明文按 UTF-8 返回。

```rust
let ct = sm4::encrypt_gcm_string_with_aad(&key, "hello 国密", aad, false).unwrap();
let pt = sm4::decrypt_gcm_to_string_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：字符串层带 AAD 的收尾入口，AAD 必须与加密端逐字节一致。

### 23. `pub fn decrypt_gcm_base64_to_string(key: &[u8], encoded: &str) -> Result<String, String>`

只接受 Base64 输入，明文按 UTF-8 返回。

```rust
let ct = sm4::encrypt_gcm_base64_with_iv(&key, plain, &iv).unwrap();
let pt = sm4::decrypt_gcm_base64_to_string(&key, &ct).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：「无 aad 入口」= `decrypt_gcm_base64_to_string_with_aad(&key, encoded, b"")` 的方便版；传入 Hex 会因 Base64 解码失败而报错。

### 24. `pub fn decrypt_gcm_base64_to_string_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<String, String>`

只接受 Base64 输入 + AAD 校验，明文按 UTF-8 返回。

```rust
let ct = sm4::encrypt_gcm_base64_iv_with_aad(&key, plain, &iv, aad).unwrap();
let pt = sm4::decrypt_gcm_base64_to_string_with_aad(&key, &ct, aad).unwrap();
assert_eq!(pt, "hello 国密");
```

> 说明：24 个入口中最“窄”的一条（固定编码 + 强制 AAD + 字符串出参）；AAD 不一致时 `Err("GCM authentication failed")`。

---

## 5. 跨语言实测证据

同一组常量（§2）在 8 种语言里用**固定 IV** 入口算出的密文，逐字节相同：

| 语言 | 无 AAD / 空 AAD | 带 `orderId=20261228` | 章节内的验证方式 |
|---|---|---|---|
| C | `…2c21641c0da1b67b5c936d01a441e81d` | `…2dbd067514f4570243898dc0b52c936991` | 22 段示例从 md 抽出独立编译运行，22/22 |
| C++ | 同上 | 同上 | 14 入口 + 4 负向 + 3 条 `C2280` 负向，40/40 |
| C# | 同上 | 同上 | 20 入口，36 条断言 |
| Java | 同上 | 同上 | 32 入口 + 7 负向，33/33 |
| Go | 同上 | 同上 | 16 入口，44 条断言 + 文档片段 18 条 |
| JavaScript / TypeScript | 同上 | 同上 | 28 条可调用形式 + 6 交叉断言，34/34；另用 OpenSSL `sm4-gcm` 独立复核 |
| Python | 同上 | 同上（实测值见 §2） | 10 入口 + 11 断言组 |
| Rust | 同上 | 同上 | 24 入口，29 个调用点 + 文档片段 24/24 |

"同上"不是偷懒——8 条独立实现的实测输出确实都是这两串 hex（前 12 字节 IV、中间 12 字节 CT 完全相同，只有末尾 16 字节 Tag 随 AAD 变化）。这也是本库"8 语言互通"的最小可验证证据：任一语言的密文，任另一语言的对应入口都能解。

## 6. 编写本文件时发现的问题（1.9.0 已修 / 仍开放）

按严重度排列，都是"文档与实现不一致"或"易用性缺口"，没有密码学缺陷。每条末尾标注 1.9.0 的处理结果。

1. **【已修·1.9.0】C：头文件 `@note` 曾指向 `free()`，正确做法是 `crossmool_free()`**（`crossmool_error.h`）。跨 CRT / 不同 VS 版本下直接 `free` 会破坏堆。另外库里**没有 `CROSSMOOL_OK`**，成功判据是 `CROSSMOOL_SUCCESS`——照别的语言习惯写会编译失败。1.9.0 已把 59 处输出参数的归属注释统一改成"调用方用 `crossmool_free()` 释放"，并在 `crossmool_error.h` 明确写出"本库没有 `CROSSMOOL_OK`"；`free()` 只作为反例出现在注释里。
2. **【已修】Python：`encrypt_gcm_string` 没有 `iv` 参数**，要固定 IV 只能走 `encrypt_gcm_string_with_iv`。1.9.0 起尾部加了 keyword-only 的 `*, iv=None`，`encrypt_gcm_string(key, text, iv=iv)` 与 `encrypt_gcm_string_with_iv(key, text, iv)` 逐字节相同，旧的位置调用不受影响。仍未统一的是同族参数名（`plaintext` vs `plain_text`；`ciphertext_str` / `hex_str` / `base64_str`）。
3. **【已修】Go：字符串 + AAD + 返回 string 的组合没有专用入口**（曾不存在 `DecryptGcmToStringWithAAD`）。1.9.0 已补齐该函数（§Go 第 16 条）。IV 空值语义也已统一：`EncryptGcmWithIV` / `EncryptGcmWithIVAndAAD` 传 `nil` 从"报错"改为"随机 12 字节"，与 `EncryptGcmWithAAD` 一致（见 §Go 的 IV 说明）。
4. **【已修】Rust：crate 根部没有再导出**。1.9.0 起 `lib.rs` 做了 `pub use encoding::* / sm2::* / sm3::* / sm4::*`，`crossmool::encrypt_gcm_hex` 与 `crossmool::sm4::encrypt_gcm_hex` 都有效（additive，老路径不变）。
5. **【已修·1.9.0】Java：`public_function_specification.md` §6.3 的 Java 表曾缺 7 条重载**（`encryptToHex`/`encryptToBase64`、`encryptGcmHex`/`encryptGcmBase64` 的 2 参与 3 参、`decryptToBytes` 2 参、`decryptGcm` 2 参、`decryptGcmJcaToBytes` 2 参）；表已补到 54 个 `public static` 方法全覆盖。仍开放：`Base64Util` 没有 `hexToBytes`，Hex→`byte[]` 要用 `SM4Util.parseHexKey`。
6. **【已修·1.9.0】JS/TS**：`1.8.0-signature-audit.md` 第 78/79/82/84 行原来只写旧序 `(key, data, iv?, enc=false, aad?)`，现已标注"1.7.0 当时"并并列"1.9.0 现状 `(key, plaintext, iv?: Uint8Array | null, aad?: Uint8Array | null, toBase64?)`"。至于 `iv` 只接受 `Uint8Array | undefined`、传 `null` 会走长度校验抛错——**1.9.0 已修**，现在 `iv: Uint8Array | null`，"省略 / `undefined` / `null`"三者等价于随机 IV；`aad` 一直接受 `null`。
7. **【已修·1.9.0】C++**：`1.9.0-canonical-api.md` §6.1 已注明"形参名以头文件为准：`key`/`input`/`plainText`/`ciphertextEncoded`/`iv`/`aad`/`toBase64`（表格里的 `data`/`cipher`/`enc` 是语义记号）"，并明确 `encryptGcmWithIv` 是完整公开的固定 IV 入口、未标 deprecated。`{}` 作为 AAD 的坑已修：1.9.0 新增 `std::initializer_list<unsigned char>` 转发重载（含 `toBase64` 默认值），`encryptGcmWithAad(k,d,iv,{})` 语义正确、`(…, {0x61,0x62}, true)` 就是"花括号 AAD + Base64"；三条"花括号落 `bool`"的重载已 `= delete`，编译期即拦下（§C++ 第 14 条）。
8. **【部分已修】C#**：20 个入口的 `key` 全是 `byte[]`（**仍开放**，没有 `string key` 重载，要 `SM4Util.ParseHexKey`）；`EncryptGcmRaw` 仍是 private，字节出口只存在于解密侧（**仍开放**）。两处易用性缺口已修：AAD 重载的 `toBase64` 现在有默认值 `false`（`EncryptGcm(k, p, aad)` 可编），`string? aad` 重载加了 `in` 修饰使裸 `null` 不再 CS0121。`EncryptGcm(k, p, false, null)` 依旧 CS1503——AAD 永远在编码开关之前，这是契约而非缺陷。
9. **【已修】Rust：`hex` 曾不重导出**，最自然的写法 `hex::decode("0123…")` 需要调用方自己加依赖。1.9.0 起 `lib.rs` 直接 `pub use hex;`，`crossmool::hex::decode(...)` 开箱可用，且与 `encoding::from_hex` 返回的 `hex::FromHexError` 同版本同类型。

## 7. 复算与排错

- **复算**：把 §2 的四个常量代入任意语言的"固定 IV"入口，应得到 §2 那两串 hex。不一致时先查三件事：参数顺序（`iv` 是否放到了 `aad` 位置）、key 是 hex 字符串还是 `byte[]`/`[]byte`、输出是 Hex 还是 Base64。
- **解密失败**：先确认 AAD 是否双方一致（含"一方传空、另一方传了值"这种），再确认 IV 是否从密文前 12 字节正确取出，最后才是密钥。8 语言对这三种情形的报错文案不同（见 §4），**不要用文案做业务判断**。
- **随机 IV 的入口不能靠密文比对来验证等价性**：`encryptGcm*`（不带 IV 的）每次输出都不同，这是正确行为。要验证"无 aad 与空 aad 等价"，必须用固定 IV 入口，或先解出 IV 再复算。
