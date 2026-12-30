# crossmool (C++)

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

A GM (国密) toolkit for C++: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM), built on GmSSL. Canonical wire formats are
shared with the C, C#, Go, Java, JavaScript, Python and Rust bindings, so data
produced by one language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes) or X.509 SPKI,
  private key a 32-byte scalar or PKCS#8; signatures are DER `(r,s)` over the
  default user ID `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest.

> **1.9.3 (current)**: no public type, function name, argument order, exception type or wire format changes; nothing about how data is laid out on the wire moved. Three things change: (1) version drift is now caught at **configure** time — both `CMakeLists.txt` read the repository-root `VERSION` file, feed it to `project(... VERSION ...)` and `FATAL_ERROR` when a header macro disagrees; this caught a real drift, `CROSSMOOL_CPP_VERSION_PATCH` had been left at `2` and is now `3` (`test_all.cpp` assertion synced). (2) A build **without** GmSSL no longer produces fake implementations — the "all-zero IV + XOR" encrypt/decrypt stubs in `SM4Util.cpp` were deleted and replaced with compile-time `#error` (MSVC `C1189`), so a missing `USE_GMSSL` fails the build instead of emitting something that merely looks like ciphertext. (3) Dependency: GmSSL is a **pinned prebuilt GmSSL 3.1.1** (`gmssl_install/`, tracked in git); the 1.9.2 statement "vendored source, no version coordinate, audit did not cover it" was wrong — re-verified as **0 CVE hits across NVD / OSV / GitHub Advisory**, with the caveat that "no hit" is not "no vulnerability".

## 1.9.3 changes (version gate at configure time + `#error` instead of fake crypto + perf smoke)

1.9.3 keeps the 1.8.0/1.9.0/1.9.2 surface exactly: same public types, same member names, same argument order, same exception types, same wire format `Hex|Base64(IV[12]||CT||Tag[16])`. Nothing has to be rewritten in calling code. What changes is what the *build* and the *release process* refuse to accept.

### 1. Version drift is a configure-time `FATAL_ERROR`

| | 1.9.2 and earlier | 1.9.3 |
|---|---|---|
| Where the version lives | hand-written `project(crossmool-cpp VERSION ...)` in `CMakeLists.txt`, plus the macros in `include/crossmool_config.h` — two independent copies | both `CMakeLists.txt` (C and C++) read the repository-root `VERSION` file: `project(... VERSION ${CROSSMOOL_ROOT_VERSION})`, so there is one source of truth |
| When drift is detected | only when `node testcase/check-version.mjs` is run | at `cmake` configure time: the header's version string **and** the three-part `MAJOR`/`MINOR`/`PATCH` spelling are compared against `VERSION`; any mismatch is a `FATAL_ERROR` with a fix hint |

Checking only one of the two forms is exactly how "the string was bumped, `PATCH` was left behind" survives a release, so all four macros are compared. The gate immediately caught a real one: `CROSSMOOL_CPP_VERSION_PATCH` was still `2` while the release was `1.9.3`; it is now `3`, and the assertion in `test_all.cpp` was synced.

### 2. No-GmSSL builds are a compile error, not a fake implementation

`SM4Util.cpp` used to have `#else` branches that, without `USE_GMSSL`, "encrypted" with an all-zero IV and XOR and "decrypted" by XOR-ing back. Both are deleted:

| | 1.9.2 and earlier | 1.9.3 |
|---|---|---|
| `SM4Util::encryptGcm*` without `USE_GMSSL` | returned a value that looked like ciphertext but had no SM4 and no authentication | `#error` at preprocessing (MSVC `C1189`), the translation unit does not compile |
| `SM4Util::decryptGcm*` without `USE_GMSSL` | returned ciphertext as if it were plaintext, silently bypassing GCM tag verification | `#error`; the second stub carries its own message |
| A real build (`USE_GMSSL` defined) | unchanged | unchanged — byte-identical output |

This is a compile-time-only change: if you build with GmSSL (which `CMakeLists.txt` already requires), nothing differs at run time. It only removes a way to produce non-cryptographic output and mistake it for crypto.

### 3. Perf / soak smoke gate (not part of `ctest`)

`cpp/crossmool/tests/perf_smoke.cpp` adds four cases — `sm4_gcm_1k`, `sm3_digest_4k`, `sm2_sign_verify`, `sm4_gcm_soak` — with thresholds set to 1/20 of the measured baseline, so it only catches order-of-magnitude collapse, not a few percent of regression. Extra resource assertions: RSS growth ≤ 8 MiB, soak sample spread ≤ 16 MiB, handle growth ≤ 16. It is deliberately **not registered in `ctest`** (it would slow the normal suite); run it separately:

```bash
cmake --build build --config Release --target perf_smoke
node testcase/perf-smoke/run-perf-smoke.mjs    # drives both C and C++ sides
```

### 4. Dependency: pinned prebuilt GmSSL 3.1.1

GmSSL here is a **pinned prebuilt install tree** (`gmssl_install/`, tracked in git), not "vendored source with no version coordinate" — that 1.9.2 wording was wrong. The coordinate is **GmSSL 3.1.1** (`GMSSL_VERSION_NUM 30101`), with `include/gmssl` byte-identical to upstream tag `v3.1.1` (commit `d655c06b`). Re-checked per that coordinate: **0 CVE hits across NVD / OSV / GitHub Advisory** and an empty upstream security-advisories list — with the honest caveat that **"no hit" ≠ "no vulnerability"** (OSV has no C-library ecosystem, NVD has no GmSSL CPE). GmSSL 3.2.0 is the only later release and carries no security fixes, so this release does **not** upgrade; the upgrade path and triggers live in [`userdoc/1.9.3-gmssl-provenance.md`](../../userdoc/1.9.3-gmssl-provenance.md).

Measured test count for 1.9.3: **229** (`ctest -C Release`).

---

## 1.9.2 changes (IV empty-value unification + brace traps outside SM4Util)

> **Historical.** The 1.9.2 dependency paragraph (§4 below) has been corrected in place — GmSSL is a pinned prebuilt 3.1.1 with 0 CVE hits, see the 1.9.3 section above. Everything else in this section still holds on 1.9.3.

1.9.2 keeps the 1.8.0/1.9.0 surface: same names, same argument order, same exception types, same wire format `Hex|Base64(IV[12]||CT||Tag[16])`.

### 1. Empty `iv` = random IV (behaviour change)

The entries that take an `iv` — `encryptGcmWithIv(key, input, iv[, toBase64])` and `encryptGcmWithAad(key, input, iv[, aad][, toBase64])` — now treat an **empty** `std::vector<unsigned char>` IV as "let the library generate a random 12-byte IV"; a non-empty IV that is not exactly 12 bytes throws `std::invalid_argument("SM4 GCM IV must be 12 bytes (96 bits)")`. 1.9.1 and earlier threw on the empty vector instead. The IV is always emitted with the ciphertext, so the wire format `Hex|Base64(IV[12]||CT||Tag[16])` is unchanged; only callers that were *relying on the exception* for an empty IV are affected. Fixed 12-byte IVs (vector reproduction, legacy interop) and the entries without an `iv` parameter (`encryptGcm`, `encryptGcmString`, …) behave exactly as before.

### 2. Brace traps closed outside `SM4Util` (compile-time, new in 1.9.2)

`f({})` used to bind silently to an `int`/`bool` parameter. 1.9.2 adds five `= delete`d `std::initializer_list<int>` overloads, so the call is now a compile error (MSVC: `error C2280: 尝试引用已删除的函数`) instead of a silently wrong overload:

| Member | What `{}` used to bind to |
|---|---|
| `SM3Util::generateHmacKey({})` | `int keyLengthInBytes` |
| `SM3Util::generateHmacKeyToStr({})` | `int keyLengthInBytes` |
| `SM3Util::digestToStr("abc", {})` | `bool toBase64` (the parameters were effectively swapped in meaning) |
| `SM2Util::sign(key, content, {})` | `bool toBase64` — the call used to compile and **change return type** from `std::vector<unsigned char>` to `std::string` |
| `SM2Util::encryptSign(..., {})` | `bool toBase64` |

This is compile-time protection, not runtime validation: there is no behaviour change at run time, and normal usage (explicit `int`/`bool` arguments, or omitting them) is unaffected. The same mechanism was already applied to `SM4Util` in 1.9.0.

### 3. HMAC key length

`SM3Util::generateHmacKey` / `generateHmacKeyToStr` already rejected `keyLengthInBytes < 32`; 1.9.2 only adds documentation and regression tests. No behaviour change.

### 4. Dependency

GmSSL is a **pinned prebuilt GmSSL 3.1.1** here (`gmssl_install/`, tracked in git, `GMSSL_VERSION_NUM 30101`); the 1.9.2 CVE audit re-verified it as **0 CVE hits across NVD / OSV / GitHub Advisory** once the version coordinate was established, so the earlier "no version coordinate / not covered" statement is corrected here (see [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md) for the annotated history and [userdoc/1.9.3-gmssl-provenance.md](../../userdoc/1.9.3-gmssl-provenance.md) for the evidence). Nothing was upgraded or patched in 1.9.2.

## 1.9.0 changes（header-only: brace disambiguation + version macro）

1.9.0 keeps every public type, function name, argument order, exception type and wire
format from 1.8.0: `SM4Util.cpp` is untouched, nothing existing was removed, and every new
declaration lives in the headers.

1. **Braces in the `aad` position are now legal.** `SM4Util.h` includes
   `<initializer_list>` and adds an inline forwarding overload
   `encryptGcmWithAad(key, input, iv, std::initializer_list<unsigned char> aad)`:
   `encryptGcmWithAad(k, d, iv, {})` is an empty AAD, and
   `encryptGcmWithAad(k, d, iv, {0x61, 0x62})` is exactly those two AAD bytes, and the
   overload takes the same trailing `bool toBase64 = false` as the `std::vector` version, so
   `encryptGcmWithAad(k, d, iv, {0x61}, true)` gives Base64 too.
2. **Braces in the `bool toBase64` position still fail — now with a clear error.**
   `encryptGcm(k, d, {})`, `encryptGcmWithIv(k, d, iv, {})` and
   `encryptGcmWithAad(k, d, iv, aad, {})` now bind to a `= delete` overload, so MSVC reports
   **C2280** (attempting to reference a deleted function) instead of silently treating `{}`
   as `false`. For Hex output just omit the argument; for Base64 write `true` / `false`
   explicitly.
3. **`include/crossmool_config.h` gained `CROSSMOOL_CPP_VERSION`**: the string `"1.9.0"`
   plus `CROSSMOOL_CPP_VERSION_MAJOR` / `_MINOR` / `_PATCH`, so a consumer can print the
   version without linking a symbol.
4. **Ship header, `.lib` and DLL from the same 1.9.0 build.** `SM4Util` is
   `__declspec(dllexport)`, so the new forwarding overload also appears in the export /
   import library: a mismatched 1.8.0 `.lib` can surface **LNK2019** for
   `encryptGcmWithAad(..., std::initializer_list<unsigned char>, bool)`. Code that never
   writes the brace form keeps linking against the old DLL unchanged.
5. SM4-GCM keeps **AAD off by default** — see the AAD section below; per-entry call samples
   for all eight languages: `userdoc/sm4-gcm-call-samples.md`.
6. Measured test count (current suite, 1.9.3): **229** (`ctest -C Release`). 1.9.0 shipped 225.

## 1.8.0 参数顺序变更

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。函数名、返回类型、异常类型与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `SM2Util::encryptToHex(content, publicKey)` | `SM2Util::encryptToHex(publicKey, content)` |
| `SM2Util::decryptToCharset(cipher, privateKey)` | `SM2Util::decryptToCharset(privateKey, cipher)` |
| `SM2Util::signToHex(content, privateKey)` | `SM2Util::signToHex(privateKey, content)` |
| `SM2Util::verify(content, publicKey, signature)` | `SM2Util::verify(publicKey, content, signature)` |
| `SM2Util::encryptSign(content, encPublicKey, signPrivateKey)` | `SM2Util::encryptSign(encPublicKey, signPrivateKey, content)` |
| `SM2Util::verifyDecrypt(cipher, signature, signPublicKey, decPrivateKey)` | `SM2Util::verifyDecrypt(signPublicKey, decPrivateKey, cipher, signature)` |
| `SM3Util::hmacToStr(data, key)` | `SM3Util::hmacToStr(key, data)` |
| `SM3Util::hmacVerify(data, key, received)` | `SM3Util::hmacVerify(key, data, received)` |
| `SM4Util::encryptGcmWithIv(key, iv, input)` | `SM4Util::encryptGcmWithIv(key, input, iv)` |
| `SM4Util::encryptGcmWithAad(key, iv, input, aad)` | `SM4Util::encryptGcmWithAad(key, input, iv, aad)` |
| `SM4Util::encryptCbcHex(plaintext, keyHex[, ivHex])` | `SM4Util::encryptCbcHex(keyHex, plaintext[, ivHex])` |
| `SM4Util::decryptEcbHex(cipherHex, keyHex)` | `SM4Util::decryptEcbHex(keyHex, cipherHex)` |

> ⚠️ **同类型相邻参数换序，编译器不会报错**：`const std::string&, const std::string&` 这类重载换序后照样编译通过（甚至挑到另一个重载），必须逐个核对调用点，不要依赖编译报错。
>
> 跨语言完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## Install and consume (downstream project)

```bash
# build & install once
cmake -S cpp/crossmool -B build -G "Visual Studio 17 2022" -A x64 -DGMSSL_ROOT=<gmssl-install>
cmake --build build --config Release
cmake --install build --config Release --prefix D:/sdk/crossmool-cpp
```

`D:/sdk/crossmool-cpp` then contains `include/`, `lib/crossmool.lib`,
`bin/crossmool.dll`, `bin/gmssl.dll`, `gmssl_install/` (the GmSSL tree this build
linked against) and `lib/cmake/crossmool-cpp/crossmool-cpp-config.cmake`.
In your own project:

```cmake
cmake_minimum_required(VERSION 3.20)
project(myapp CXX)

find_package(crossmool-cpp CONFIG REQUIRED)

add_executable(myapp main.cpp)
target_link_libraries(myapp PRIVATE crossmoolcpp::crossmool)

# Deploy crossmool.dll **and** gmssl.dll next to the exe in one call.
crossmoolcpp_copy_runtime(myapp)
```

```bash
# no -DGMSSL_ROOT needed: <prefix>/gmssl_install is found automatically
cmake -S . -B build -DCMAKE_PREFIX_PATH=D:/sdk/crossmool-cpp
cmake --build build --config Release
```

> ⚠️ `crossmool.dll` **and** `gmssl.dll` must be next to the executable. A
> missing one fails at process start with `0xC0000135` and no message — that is
> exactly what `crossmoolcpp_copy_runtime()` prevents. Use
> `-DCROSSMOOL_INSTALL_GMSSL=OFF` if you do not want the GmSSL tree shipped in
> the install prefix (then pass `-DGMSSL_ROOT` yourself).

## Quick start

```cpp
#include <iostream>
#include "SM2Util.h"
#include "SM3Util.h"
#include "SM4Util.h"

int main() {
    const std::string msg = "hello 国密";

    // 1. Key pair (HEX: public 130 chars 04||X||Y, private 64 chars)
    auto kp = crossmool::SM2Util::generateKeyPairHex();

    // 2. Encrypt / decrypt - key first
    const std::string ct = crossmool::SM2Util::encryptToHex(kp.publicKey, msg);
    const std::string pt = crossmool::SM2Util::decryptToCharset(kp.privateKey, ct);

    // 3. Sign / verify - (key, content, signature): key first, signature after data
    const std::string sig = crossmool::SM2Util::signToHex(kp.privateKey, msg);
    bool ok = crossmool::SM2Util::verify(kp.publicKey, msg, sig);

    // 4. Encrypt+sign in one call (signature covers the emitted ciphertext)
    auto pair = crossmool::SM2Util::encryptSign(kp.publicKey, kp.privateKey, msg);
    std::string back = crossmool::SM2Util::verifyDecrypt(
        kp.publicKey, kp.privateKey, pair.ciphertext, pair.signature);

    // 5. SM3 digest and HMAC-SM3 (HMAC is key-first too)
    std::string digest = crossmool::SM3Util::digestToStr(msg);
    std::string hkey   = crossmool::SM3Util::generateHmacKeyToStr();
    std::string mac    = crossmool::SM3Util::hmacToStr(hkey, msg);
    bool macOk         = crossmool::SM3Util::hmacVerify(hkey, msg, mac);

    // 6. SM4-GCM (key first)
    std::string keyHex = crossmool::SM4Util::generateKeyAsHex();
    auto key = crossmool::SM4Util::parseHexKey(keyHex);
    std::string sm4Ct = crossmool::SM4Util::encryptGcmString(key, msg);
    std::string sm4Pt = crossmool::SM4Util::decryptGcmToString(key, sm4Ct);

    std::cout << pt << " " << ok << " " << back << " " << digest << " "
              << macOk << " " << sm4Pt << "\n";
}
```

All headers declare the classes **both** in the global namespace (source
compatible with 1.4.x) and inside `namespace crossmool` (`using ::SM2Util;`), so
`SM2Util::…` and `crossmool::SM2Util::…` are the same type. Prefer the
`crossmool::` form.

### SM4-GCM 可选 AAD（1.8.0 起 `aad` 位于 `iv` 之后、编码开关之前）

`aad`（附加认证数据）在 8 种语言里都是**可选参数**：不传 / 空 `std::vector` = 无 AAD，输出
与不带 AAD 的旧接口**逐字节相同**；线格式不变，仍是 `Hex(IV[12] || 密文 || Tag[16])`，AAD 只进
Tag、不进密文，所以**不能随密文传给对端，必须由业务协议另行约定**（例如报文头里的 `orderId`）。
AAD 不一致时抛 `std::runtime_error`，不会静默当成空 AAD，也不会解出错误明文。CBC / ECB
**不支持** AAD。

| 方法 | 用途 |
|------|------|
| `encryptGcmWithAad(key, input, iv, aad, toBase64 = false)` | 固定 IV 加密；`toBase64=false` 出 Hex |
| `encryptGcmStringWithAad(key, plainText, aad)` | 随机 IV、字符串明文，出 Hex |
| `decryptGcmWithAad(key, ciphertextEncoded, aad)` | 解密，自动识别 Hex / Base64 |
| `decryptGcmToStringWithAad(key, ciphertextEncoded, aad)` | 解密并转 UTF-8 字符串 |

```cpp
std::vector<unsigned char> aad{'o','r','d','e','r','I','d','=','2','0','2','6','1','2','2','8'};
std::string sealed_ = crossmool::SM4Util::encryptGcmStringWithAad(key, msg, aad);
std::string opened  = crossmool::SM4Util::decryptGcmToStringWithAad(key, sealed_, aad);
```

> 未启用 GmSSL 的构建（`USE_GMSSL` 未定义）下，带 AAD 的入口同样抛 `std::runtime_error`，
> 不会退化成假实现。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止
重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）；拿不准就直接
用不带 `aad` 的重载，空 AAD 与不带 AAD 的输出逐字节相同。1.9.0 起花括号写法也可用：
`encryptGcmWithAad(key, msg, iv, {})` 是空 AAD、`{0x61, 0x62}` 是两字节 AAD，要 Base64 再加
一个 `true`（`encryptGcmWithAad(key, msg, iv, {0x61, 0x62}, true)`）；但花括号**不能**
落在 `bool toBase64` 位上（`encryptGcm(k, input, {})` 会编译报 C2280），要 Base64 请显式写
`true`。决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见
`userdoc/sm4-gcm-call-samples.md`。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**新项目禁止使用这两个模式，一律用上面的 SM4-GCM。** 它们存在的唯一理由：对接十年前把
`SM4/CBC/PKCS5Padding` 或 `SM4/ECB/PKCS5Padding` 固化进报文的老系统，跨系统改造的代价
不在调用方这边。

为什么标死弃用：

- 两者都**没有完整性保护**（无 MAC、无认证标签），密文被篡改无法发现。
- ECB 泄漏明文结构：相同明文块 → 相同密文块，可做块级统计与拼贴重放。
- CBC 存在填充预言（padding oracle）与块重排风险。
- 本库的 PKCS#7 校验（末字节与末尾 p 字节按整块全量比较、不提前返回）只是把伤害降到
  最低，**不构成认证加密**。

C++ 里弃用是**编译期**可见的，不只是文档：CBC/ECB 的 9 个加解密入口全部带 `[[deprecated(...)]]`，
调用点会收到 MSVC `C4996`、GCC/Clang `-Wdeprecated-declarations`。局部消警（只为让
老代码编过）：

```cpp
/* 只包住"包含 + 调用"这一段，不要全局关掉告警 */
#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable : 4996)      /* C4996: 调用了 [[deprecated]] 接口 */
#elif defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
```

单次调用也可以直接写 `#pragma warning(suppress:4996)`。**消警不等于安全，只是让老代码
能编过。**

#### 线格式契约（与另外 7 种语言逐字节一致）

- `key`：32 个 hex 字符（16 字节），解析规则与 GCM 相同，非法 key 抛
  `std::invalid_argument("invalid SM4 hex key")`。
- 填充：固定 PKCS#7，块长 16，**无选项**；明文已对齐时追加整块 `0x10 * 16`；空明文合法，
  产生恰好一个填充块。
- CBC 输出 `Hex(IV[16] ‖ 密文)`：IV 前置，解密只吃一个字符串参数（前 32 个 hex 字符即 IV）。
- ECB 输出 `Hex(密文)`：无 IV，同一 key + 明文 → 同一密文。
- 解密必须校验填充：末字节 `p` 须满足 `1 ≤ p ≤ 16` 且末尾 `p` 字节全为 `p`，否则抛
  `std::runtime_error` 且**不返回部分数据**；密文长度/IV 非法同样抛错，不做猜测。

#### 弃用接口（与头文件逐字一致）

| 方法 | 说明 |
| --- | --- |
| `encryptCbcHex(keyHex, plaintext)` | 字符串明文，库内随机 IV，返回 `Hex(IV‖C)` |
| `encryptCbcHex(keyHex, plaintext, ivHex)` | 指定 16 字节 IV（32 hex 字符），用于复现向量 |
| `encryptCbcHex(keyHex, plaintext, ivHex)` | 同上，`std::vector<unsigned char>` 字节明文重载 |
| `decryptCbcHex(keyHex, cipherHex)` | 输入 `Hex(IV‖C)`，去填充后返回 UTF-8 字符串 |
| `decryptCbcBytes(keyHex, cipherHex)` | 输入 `Hex(IV‖C)`，去填充后返回原始字节 |
| `generateCbcIvHex()` | 生成 16 字节随机 IV，返回 32 个 hex 字符（**不弃用**：生成随机数本身是中性的，与 C/Go/Rust/JS/Python/C# 一致） |
| `encryptEcbHex(keyHex, plaintext)` | 字符串明文，返回 `Hex(C)`，无 IV |
| `encryptEcbHex(keyHex, plaintext)` | 同上，`std::vector<unsigned char>` 字节明文重载 |
| `decryptEcbHex(keyHex, cipherHex)` | 输入 `Hex(C)`，返回 UTF-8 字符串 |
| `decryptEcbBytes(keyHex, cipherHex)` | 输入 `Hex(C)`，返回原始字节 |

> 1.8.0 起 CBC/ECB 的参数顺序也统一为 **keyHex 在前、明文/密文在后**，与 GCM 完全一致；1.7.x 及更早是反过来的（明文在前），从旧版本升级时这里是高发的静默错误点。

#### 可编译示例

```cpp
#include <iostream>
#include <string>
#include <vector>
#include "SM4Util.h"

/* 仅为让本示例在这个弃用接口上编过；业务代码不要这么做 */
#if defined(_MSC_VER)
#  pragma warning(push)
#  pragma warning(disable : 4996)
#elif defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

static std::vector<unsigned char> hexToBytes(const std::string& hex) {
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<unsigned char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}

int main() {
    const std::string keyHex = "0123456789abcdeffedcba9876543210";
    const std::string ivHex  = "000102030405060708090a0b0c0d0e0f";
    const std::string msg    = "legacy payload";

    /* 1. CBC 随机 IV：输出自带 IV 前缀，解密侧无需额外传参（1.8.0：keyHex 在前） */
    const std::string cbcCt = crossmool::SM4Util::encryptCbcHex(keyHex, msg);
    const std::string cbcPt = crossmool::SM4Util::decryptCbcHex(keyHex, cbcCt);

    /* 2. CBC 固定 IV：复现 testcase/sm4-modes/vectors.json 的 cbc_16b（16 字节明文） */
    const std::vector<unsigned char> plain16 = hexToBytes("0123456789abcdeffedcba9876543210");
    const std::string cbcVector =
        "000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae";
    const bool sameVector =
        crossmool::SM4Util::encryptCbcHex(keyHex, plain16, ivHex) == cbcVector;
    const bool bytesBack =
        crossmool::SM4Util::decryptCbcBytes(keyHex, cbcVector) == plain16;

    /* 3. ECB：无 IV，确定性输出（同一 key + 明文 → 同一密文） */
    const std::string ecbCt = crossmool::SM4Util::encryptEcbHex(keyHex, msg);
    const std::string ecbPt = crossmool::SM4Util::decryptEcbHex(keyHex, ecbCt);

    std::cout << (cbcPt == msg) << " " << sameVector << " " << bytesBack << " "
              << (ecbPt == msg) << "\n";   /* 期望 1 1 1 1 */
    return 0;
}

#if defined(_MSC_VER)
#  pragma warning(pop)
#elif defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic pop
#endif
```

编译（GmSSL 由该 target 带入，`gmssl.dll` 需与 exe 同目录）：

```cmake
target_link_libraries(myapp PRIVATE crossmoolcpp::crossmool)
crossmoolcpp_copy_runtime(myapp)
```

> 示例里的固定 IV 只为复现测试向量，**不要用固定 IV 上生产**；真实报文请让
> `encryptCbcHex(keyHex, plaintext)` 走库内随机 IV（或 `generateCbcIvHex()`）。

完整线格式、填充规则与各语言函数名见 `userdoc/sm4-cbc-ecb-spec.md`；跨语言固定向量见
`testcase/sm4-modes/vectors.json`。

## 1.8.0 changes (breaking: argument order only)

1. **Key-first everywhere**: `SM2Util` encrypt/decrypt/sign/verify/encryptSign/verifyDecrypt,
   `SM3Util::hmac*`, and `SM4Util` GCM/CBC/ECB entries now all take the key first and the
   data second; a caller-supplied `iv` follows the data, `aad` follows `iv`, and the
   `toBase64` flag stays last (`encryptGcmWithIv(key, plaintext, iv, toBase64)`,
   `encryptGcmWithAad(key, input, iv, aad, toBase64)`).
2. **Function names, return types, exception types, `[[deprecated]]` status and wire formats
   are unchanged.** The CBC/ECB deprecation added in 1.6.0 still applies; 1.8.0 only aligns
   their argument order.
3. Full migration table: [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md);
   canonical spec: [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md).

## 1.6.0 changes

1. **SM4-CBC / SM4-ECB 兼容模式已加入，并标死为弃用**：新增
   `encryptCbcHex` / `decryptCbcHex` / `decryptCbcBytes` /
   `encryptEcbHex` / `decryptEcbHex` / `decryptEcbBytes`（含字节重载），全部带
   `[[deprecated]]`，调用点会收到 `C4996` 或 `-Wdeprecated-declarations`。它们只为互通
   老系统报文而存在：无完整性保护，ECB 泄漏明文结构，CBC 有填充预言与块重排风险。
   **新项目继续用 SM4-GCM**；线格式与向量见上文与
   `userdoc/sm4-cbc-ecb-spec.md`。
   同版定稿时把 `generateCbcIvHex()` 从弃用名单里**移出**（生成随机 IV 是中性操作，且 C#/Java 同版各补了一个对等入口，8 种语言口径一致），它现在是唯一不带 `[[deprecated]]` 的 CBC 相关成员。

## 1.5.1 changes

1. **`find_package(crossmool-cpp CONFIG REQUIRED)` now works** for downstream
   projects. `crossmool-cpp-config.cmake` used to reference an absolute path from
   the build machine, so any consumer outside this repository failed to configure.
   It now resolves GmSSL by: existing `gmssl::gmssl` target → `-DGMSSL_ROOT` →
   `$ENV{GMSSL_ROOT}` → `<prefix>/gmssl_install` → `../gmssl_install` → `..`, and
   reports an actionable `crossmool-cpp_NOT_FOUND_MESSAGE` when none exists.
2. **The exported target no longer leaks the build machine's include path**
   (`target_include_directories(crossmool PUBLIC <abs GmSSL include>)` →
   `PRIVATE`; consumers get GmSSL through the `gmssl::gmssl` dependency).
3. **Install is self-contained**: `cmake --install` now copies the GmSSL tree this
   build linked against into `<prefix>/gmssl_install` and drops `gmssl.dll` into
   `<prefix>/bin`, so a downstream `find_package` needs no `-DGMSSL_ROOT`
   (`-DCROSSMOOL_INSTALL_GMSSL=OFF` disables it).
4. **`crossmoolcpp_copy_runtime(<target>)` added** to `crossmool-cpp-config.cmake`:
   one call deploys `crossmool.dll` + `gmssl.dll` next to the executable, which
   removes the `0xC0000135` startup failure users kept hitting when they copied
   only the first DLL.
5. **`SM3Util::digestToStr("...")` compiles again.** A one-argument overload
   coexisted with the three-argument overload that has default arguments, so
   `digestToStr("Hello, SM3!")` was ambiguous (C2668). The redundant overload was
   removed; both one- and three-argument calls now work.
6. **`namespace crossmool` aliases restored**: the documentation always said
   `crossmool::SM2Util`, but the classes were only global, so the documented
   snippet did not compile.

## 1.5.0 changes

1. **Empty SM2 plaintext is rejected** with
   `std::invalid_argument("plaintext must not be empty")`. The message is fixed
   on purpose: the interop probe asserts on it across all eight languages. Empty
   messages can still be signed (GB/T 32918.2).
2. **Zeroization**: `crossmool::secureZero()` and the RAII helper
   `crossmool::ScopedZero` were added; every owned private key, signature
   context, KDF buffer and SM4 expanded key is wiped before the function
   returns. `ScopedZero` wipes on scope exit including exception unwinding.
3. **New explicit-IV entry**: `SM4Util::encryptGcmWithIv(key, plaintext, iv,
   toBase64)`, needed for reproducible cross-language vectors.
4. Fixed dead code `std::mt::19937` in a code path that never compiled.

## Interop probe (1.5.0 schema)

`testcase/interop-150/probe_cpp.cpp` is the C++ side of the cross-language check:

```powershell
node testcase/interop-150/run-matrix.mjs --only cpp
```

The probe exits 0 only when all seven checkpoints pass and `problems` is empty;
missing fields are reported, never skipped.

## Security boundary (1.5.0)

What this library guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations (64 interop combinations).
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. Tampering throws, never returns partial plaintext.
- Constant-time tag/digest comparison.
- Explicit zeroization of library-owned key material (see above).
- No fail-open: a missing GmSSL, an unsupported curve or a failed authentication
  is an exception/error, never a silent fallback (the CMake build fails outright
  when GmSSL is absent).

What it does **not** guarantee:

- Residue left by GmSSL internals or by the compiler on the stack. Only
  crossmool's own buffers are wiped; there is no memory page locking.
- Smart-card level side-channel resistance. Comparisons are constant time; SM2
  scalar multiplication and SM4 table lookups are not promised constant time.
- Verified memory safety under dynamic analysis. This release was built with MSVC
  only and has not run under ASan/UBSan (see `report-20261224-150.md` §8).
- Transport security, replay protection or key management.

## Build

Requires GmSSL 3.x and CMake. See `c/crossmool/BUILD_GUIDE.md` for the GmSSL
build; the C++ library uses the same dependency.

## License

GPLv3.