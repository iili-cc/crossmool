# crossmool-c

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

C 语言实现的国密算法（SM2、SM3、SM4）工具库，基于 GmSSL 开发。

## 特性

- **SM2**: 椭圆曲线公钥密码算法（加密/解密/签名/验签）
- **SM3**: 密码杂凑算法
- **SM4**: 分组密码算法（对称加密）
- **完全互通**: 与 Java、C++、Python、JavaScript、Go、Rust 等版本保持完全互通
- **多种编码格式**: 支持 byte[]、HEX、Base64 三种编码格式
- **字符集支持**: 默认 UTF-8，支持其他常用字符集
- **跨平台**: 代码为 C99/C20 兼容写法；**已验证工具链为 MSVC（VS 2019+/VS 2022/VS 2026）**，GCC/Clang 需自行编译 GmSSL 后使用，尚未在发布流程中验证

> **1.9.3（当前）**：这是一次**破坏性**发布——`crossmool_sm2_verify()` 与 `crossmool_sm2_verify_bytes()` 已被**删除**（1.9.2 只给它们加了弃用告警，没解决 fail-open），唯一正解是 `crossmool_sm2_verify_ex()`（返回 0 = 已执行，结论在 `int* signature_valid`；判通过写 `rc == CROSSMOOL_SUCCESS && signature_valid == 1`）与 `crossmool_sm2_verify_decrypt()`（0 = 验签通过且解密成功，`CROSSMOOL_ERR_SIGN_VERIFY` = 签名无效）。其余三件事：出参所有权统一到 `crossmool_free()`（库返回值只能用 `crossmool_free()` 释放，`test_all.c` 里 119 处裸 `free()` 已全部改掉）；C / C++ 的版本漂移从「靠人记」变成 **configure 期 `FATAL_ERROR`**；GmSSL 的依赖口径更正为**外部预编译安装树、版本坐标 3.1.1**（1.9.2 文档里「随仓库带的源码、无版本坐标、审计未覆盖」是错的）。详见下方「1.9.3 变更」。

## 1.9.3 变更（删除 fail-open 验签入口 / 所有权统一 / 版本门禁 / GmSSL 口径更正）

1.9.3 的公开 API **少两个函数**；其余函数名、参数顺序、错误码、线格式与 ABI 不变。少掉的两个是刻意删的：它们的返回值约定与库内 `CROSSMOOL_SUCCESS == 0` 相撞，任何「看起来对」的写法都会 fail-open（无效签名被读成通过）。

### 1. `crossmool_sm2_verify()` / `crossmool_sm2_verify_bytes()` 已删除（breaking）

| 项目 | 1.9.2 及更早 | 1.9.3 |
|---|---|---|
| `crossmool_sm2_verify(public_key, content, charset, signature)` | 存在；1 = 有效 / 0 = 不成立 / 负 = 错误；1.9.2 起带弃用告警 | **符号已删除**（编译 / 链接报错） |
| `crossmool_sm2_verify_bytes(public_key, content, content_len, signature)` | 存在；同上返回值语义 | **符号已删除** |
| `crossmool_sm2_verify_ex(public_key, content, charset, signature, &signature_valid)` | 存在 | 保留，唯一字符串验签入口 |
| `crossmool_sm2_verify_decrypt(...)` | 存在 | 保留，签名无效折叠进返回码 |

**为什么 1.9.2 的告警不够**：1.9.2 只加了编译期弃用属性，符号还在、ABI 还在、返回值还是 1/0/负。而「0 = 签名不成立」与 `CROSSMOOL_SUCCESS == 0` 撞车这件事，恰恰**在编译期完全合法**——`if (rc == CROSSMOOL_SUCCESS)` 不报错，运行时把无效签名读成通过。告警可以被 `/wd4996`、`CROSSMOOL_ALLOW_DEPRECATED`、`#pragma warning(disable)` 关掉，也可以被「反正能编过」忽略；只有让错误写法**编不过 / 链不上**，才不会在线上静默放过一个无效签名。原计划 2.0.0 移除，提前到 1.9.3。

迁移对照：

```c
/* 1.9.2 及更早（1.9.3 起编译 / 链接不过） */
int rc = crossmool_sm2_verify(public_key_hex, message, NULL, signature_hex);
if (rc == 1) { /* valid */ }            /* 注意：rc == 0 是「签名不成立」，不是成功 */

/* 1.9.3 正解：判通过必须是两个条件同时成立 */
int signature_valid = 0;
int rc2 = crossmool_sm2_verify_ex(public_key_hex, message, NULL, signature_hex, &signature_valid);
if (rc2 == CROSSMOOL_SUCCESS && signature_valid == 1) {
    /* 验签通过 */
} else if (rc2 == CROSSMOOL_SUCCESS && signature_valid == 0) {
    /* 签名不成立：这是业务结论，不是调用错误 */
} else {
    /* rc2 < 0：参数 / 编码 / 密钥有问题，验签根本没跑起来 */
}
```

要点：

- `crossmool_sm2_verify_ex()` 的返回是**执行状态**，不是结论。`0` 只说明「验签跑了」，结论在出参；只写 `rc == CROSSMOOL_SUCCESS` 会把无效签名判成通过。
- `signature_valid` **不能传 `NULL`**（返回 `CROSSMOOL_ERR_INVALID_PARAM`）；函数入口会先把它置 `0`，不会留未初始化值。
- `crossmool_sm2_verify_decrypt()` 已经把「签名无效」折叠进返回码：`0` = 验签通过且解密成功，`CROSSMOOL_ERR_SIGN_VERIFY` = 签名无效（不再尝试解密），其它负值 = 真错误。这个入口上 `rc == CROSSMOOL_SUCCESS` 是安全判据。
- 原来用 `_verify_bytes` 的调用点：字节数据二选一——转成 HEX 后走 `_verify_ex`，或改用 `crossmool_sm2_verify_decrypt` 所在的「验签 + 解密」链路。
- 仓库自身（`test_all.c`、`samples/sm2_sample.c`、`samples/interop_sample.c`）已全部改用 `_verify_ex`，本版构建零告警。

### 2. 出参所有权：一律 `crossmool_free()`

**规则**：库内分配的返回值**只能**用 `crossmool_free()` 释放，不能用 `free()` / `delete` / `LocalFree` 等任何其它释放器。`crossmool_free(NULL)` 是安全的（空操作）。

为什么这条要写成硬规定：库与 EXE 可能链接不同 CRT 或不同 VS 运行时版本，两侧堆不同源。用 `free()` 释放库的返回值，崩溃点会落在后续某个**无关**的分配上，现象和密文/验签毫无关系，排查成本极高。

本版把这条从「注释里写了」变成「测试里锁住了」：

| 项目 | 1.9.2 及更早 | 1.9.3 |
|---|---|---|
| `test_all.c` 里的释放方式 | 大量裸 `free()` | **119 处改为 `crossmool_free()`**，仅保留 4 处针对**本地 `malloc` 缓冲**的 `free()`（本地分配本地释放，与库堆无关） |
| `crossmool_free(NULL)` | 未专门覆盖 | 新增用例：传 `NULL` 是空操作，不崩 |
| 反复分配 / 释放 | 未覆盖 | 新增用例：1000 轮 allocate/free 后进程存活（抓「释放器用错」型隐性破坏） |

影响面：**只影响「拿库的返回值去 `free()`」的调用点**——这类代码本来就是未定义行为，本版只是把它在测试里暴露出来。自己 `malloc` 的缓冲仍用自己的 `free()` 释放，`crossmool_free()` 不要求也不应该用在非库分配的指针上。

### 3. 版本漂移变成 configure 期错误

| 项目 | 1.9.2 及更早 | 1.9.3 |
|---|---|---|
| 版本来源 | `CMakeLists.txt` 里手写一份 `project(... VERSION ...)`，与头文件宏是**两份** | 两个 `CMakeLists.txt` 都从仓库根 `VERSION` 读（`project(... VERSION ${CROSSMOOL_ROOT_VERSION})`），**单一来源** |
| 漂移检测 | 只有 `node testcase/check-version.mjs` 事后查 | 额外在 **configure 期**校验：头文件版本字符串 + 三段宏拼串，任一与 `VERSION` 不一致即 `FATAL_ERROR`，并打印修法提示 |
| 检出时机 | 门禁跑的时候 | `cmake` 配置的时候（比门禁更早、更靠近写代码的人） |

这条门禁在落地时**立刻抓到一处真实漂移**：`CROSSMOOL_CPP_VERSION_PATCH` 停在 `2` 而版本是 `1.9.3`（C++ 侧的宏），本版已一并修正为 `3`。

### 4. GmSSL 依赖口径更正（C / C++ 同一事实）

1.9.2 文档里写的「随仓库带的源码、没有版本坐标、CVE 审计未覆盖」**是错的**，本版在 C / C++ 两份 ReadMe 与 `userdoc/1.9.2-cve-audit.md` 里一并更正。真实情况：

- `c/crossmool/gmssl_install/` 是**外部预编译安装树**，且已被 git 跟踪（66 个文件），不是"源码随手放在仓库里"；
- 版本坐标明确：**GmSSL 3.1.1**（`GMSSL_VERSION_NUM 30101`、`GMSSL_VERSION_STR "GmSSL 3.1.1"`）；其 `include/gmssl` 下 62 个头文件与上游 tag `v3.1.1`（commit `d655c06b`）**逐字节一致**；
- CVE 查证：NVD `keywordSearch=0`、NVD CPE `=0`、OSV `list=0`、GitHub Advisory `=0`、上游 security-advisories 为空 → **0 命中**。但**未命中 ≠ 无漏洞**：OSV 没有 C 库生态、NVD 也没有 GmSSL 的 CPE 条目，检索通道本身不完整。
- GmSSL 3.2.0 是 3.1.1 之后唯一的新版本，release body 全是性能与新算法模式（LMS/XMSS/SPHINCS+/Kyber 等），**没有安全修复**，故本版**不升级**；升级触发条件与真实升级路径写在 [`userdoc/1.9.3-gmssl-provenance.md`](../../userdoc/1.9.3-gmssl-provenance.md)。

### 5. 依赖下限：`GmSSL >= 3.1.1`

| 项目 | 1.9.2 及更早 | 1.9.3 |
|---|---|---|
| 文档写的最低版本 | `GmSSL >= 2.3.0` | **`GmSSL >= 3.1.1`**（本仓库验证基线 = 3.1.1） |
| 运行时版本断言 | 无 | `test_all.exe` 会打印 header / runtime 的 GmSSL 版本，并断言 `gmssl_version_num() >= 30101` |

注意：`test_all.exe` 打印的 header 版本来自编译期头文件、runtime 版本来自 `gmssl_version_num()`，两者不一致通常说明 DLL 与头文件不是同一次安装。**换 GmSSL 版本时必须同步把该阈值（`30101`）与审计文档一起改**，否则测试会在版本更高的环境上误报。

### 6. 性能 / 压力冒烟（不进 `ctest`）

新增 `c/crossmool/tests/perf_smoke.c`（4 个用例：`sm4_gcm_1k` / `sm3_digest_4k` / `sm2_sign_verify` / `sm4_gcm_soak`），阈值取实测基线的 1/20，只抓「量级塌方」而不是做性能回归；另有 RSS 增量 ≤ 8 MiB、soak 采样极差 ≤ 16 MiB、句柄增量 ≤ 16 三条资源判据。它**不注册进 `ctest`**（避免拖慢常规回归），需要单独构建运行：

```bat
cmake --build build --config Release --target perf_smoke
:: 或从仓库根统一跑 C + C++ 两侧
node testcase/perf-smoke/run-perf-smoke.mjs
```

### 7. 测试数

本轮实测 **405** 项全部通过（`ctest -C Release`；1.9.2 是 399）。

---

## 1.9.2 变更（IV 空值统一 / 验签弃用 / HMAC 密钥长度）

> **本节是历史记录。** 其中 §2「验签只是弃用」的处理已被 1.9.3 取代——那两个函数在 1.9.3 已**直接删除**，见上节。§1（IV 空值 = 随机 IV）与 §3（HMAC 密钥长度下限 32）在 1.9.3 上仍然有效。

1.9.2 的 C 公开函数名、参数顺序、错误码、线格式与 ABI **全部不变**；改动集中在三处「同一件事在不同语言里有不同答案」的地方。

### 1. IV 传 `NULL` = 随机 IV（行为变更）

四个入口：`crossmool_sm4_encrypt_gcm_hex_iv`、`_hex_iv_aad`、`_base64_iv`、`_base64_iv_aad`。

| `iv` 实参 | 1.9.2 行为 | 1.9.1 及更早 |
|---|---|---|
| `NULL`（含长度 0） | 由库生成随机 12 字节 IV | 返回 `CROSSMOOL_ERR_INVALID_PARAM` |
| 12 字节 | 原样使用 | 原样使用 |
| 非 12 字节 | 返回 `CROSSMOOL_ERR_INVALID_PARAM` | 返回 `CROSSMOOL_ERR_INVALID_PARAM` |

IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` **不变**。影响面：只有"本来就传 `NULL` 并准备接错误码"的调用点；固定 IV 复现向量与随机 IV 入口（不带 `_iv` 的那批）行为完全不变。

### 2. 验签结论怎么读（`crossmool_sm2_verify()` 弃用；1.9.3 已改为删除）

`crossmool_sm2_verify()` 与 `crossmool_sm2_verify_bytes()` 沿用 OpenSSL 风格：**1 = 签名有效 / 0 = 签名不成立 / 负数 = 出错**。问题在于 `CROSSMOOL_SUCCESS == 0`，于是 `if (rc == CROSSMOOL_SUCCESS)` 会把「签名不成立」读成成功（fail-open）。1.9.2 给这两个函数加了编译期弃用属性（MSVC `__declspec(deprecated)`、GCC/Clang `__attribute__((deprecated))`，可用 `CROSSMOOL_ALLOW_DEPRECATED` 关闭告警），**返回值与 ABI 不变**，当时计划在 2.0.0 移除。**1.9.3 已直接把两个符号删掉**（见上方「1.9.3 变更」§1）——弃用告警能被关掉、而 fail-open 写法编译期合法，只有让错误写法编不过才算收口。

| 函数 | 返回/判据 | 状态 |
|---|---|---|
| `crossmool_sm2_verify()` | 1 = 有效，0 = 不成立，负 = 错误 | **1.9.2 弃用 → 1.9.3 已删除** |
| `crossmool_sm2_verify_bytes()` | 同上 | **1.9.2 弃用 → 1.9.3 已删除** |
| `crossmool_sm2_verify_ex()` ✅ 唯一字符串验签入口 | 返回 0 = 已执行完毕，结论在出参 `int* signature_valid`（1 = 有效 / 0 = 不成立） | 未弃用 |
| `crossmool_sm2_verify_decrypt()` | 返回 0 = 成功；签名不成立返回 `CROSSMOOL_ERR_SIGN_VERIFY` | 未弃用 |

**不要把 `0` 当成功**：1.9.3 起 `crossmool_sm2_verify*` 这两个名字已经不存在，一律按 `rc == CROSSMOOL_SUCCESS && signature_valid == 1` 判断 `_verify_ex` 的结果。

### 3. HMAC 密钥长度下限 32 字节（对齐 8 语言）

`crossmool_sm3_generate_hmac_key(key_length, &key)` 与 `crossmool_sm3_generate_hmac_key_hex(key_length, &key_hex)`：`key_length < CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH`（32）时返回 `CROSSMOOL_ERR_INVALID_PARAM`。1.9.1 及更早这两个函数只拦 `0`，`1..31` 会返回一把**短于头文件注释所述**的密钥，与另外 7 种语言「`< 32` 直接报错」的口径矛盾；1.9.2 统一为报错，不再静默发短密钥。`key_length >= 32` 的行为不变。

### 4. 依赖

C 侧的 GmSSL 是**外部预编译安装树**（`c/crossmool/gmssl_install/`，已被 git 跟踪），版本坐标明确为 **GmSSL 3.1.1**（`GMSSL_VERSION_NUM 30101`）。整棵 `include/gmssl` 与上游 tag `v3.1.1`（commit `d655c06b`）逐字节一致，按该坐标经 NVD / OSV / GitHub Advisory / 上游公告四通道查证**均 0 命中**——但**未命中 ≠ 无漏洞**（OSV 没有 C 库生态、NVD 也没有 GmSSL 的 CPE，检索通道不完整）。本版未升级、未打补丁；升级路径与触发条件见 [`userdoc/1.9.3-gmssl-provenance.md`](../../userdoc/1.9.3-gmssl-provenance.md)。1.9.2 原文写的「随仓库带的源码、没有可对齐的版本坐标、审计未覆盖」是**错的**，已在此更正（历史记录保留在 [`userdoc/1.9.2-cve-audit.md`](../../userdoc/1.9.2-cve-audit.md) 的更正标注里）。

## 1.9.0 变更（只固化所有权与成功判据，公开 API 不变）

1.9.0 的 C 公开 API（函数名、参数顺序、错误码、线格式）与 1.8.0 **逐字一致**，改动只在头文件注释与两处容易被误用的约定上：

1. **所有权统一到 `crossmool_free()`**：`crossmool_sm2.h` / `crossmool_sm3.h` / `crossmool_sm4.h` 里每个库内分配出参的 `@note` 都写明「必须用 `crossmool_free()` 释放；直接用 `free()` 在跨 CRT / 不同 VS 运行时版本下会破坏堆」。库与 EXE 链接不同 CRT / 不同 VS 运行时版本时两侧堆不同源，`free()` 会在后续某个无关分配点崩，症状看着与密文无关。
2. **成功判据只认 `CROSSMOOL_SUCCESS`（0）**：本库**没有** `CROSSMOOL_OK` 宏（`crossmool_error.h` 已注明）。写 `CROSSMOOL_OK` 会编译不过（未定义标识符）；若自己补一个同义宏，则可能把失败当成功。判成功一律写 `rc == CROSSMOOL_SUCCESS`。
3. **SM4-GCM 的 AAD 默认不用**：只有「上下文不随密文一起传输、但可确定性重算、且需要防止重放/把上下文绑定到密文」时才带 AAD；决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。
4. 本轮实测用例数：**356 项**（`ctest -C Release`）。

## 1.8.0 参数顺序变更

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码与出参垫底**；C 额外遵守「显式 `len` 紧跟其数据、`out` / `out_len` 永远最后」。函数名、返回值、错误码与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `crossmool_sm2_encrypt(content, charset, public_key, &out)` | `crossmool_sm2_encrypt(public_key, content, charset, &out)` |
| `crossmool_sm2_decrypt(ciphertext, private_key, charset, &out)` | `crossmool_sm2_decrypt(private_key, ciphertext, charset, &out)` |
| `crossmool_sm2_sign(content, charset, private_key, &out)` | `crossmool_sm2_sign(private_key, content, charset, &out)` |
| `crossmool_sm2_verify(content, charset, signature, public_key)` | `crossmool_sm2_verify(public_key, content, charset, signature)` |
| `crossmool_sm2_verify_ex(content, charset, signature, public_key, &valid)` | `crossmool_sm2_verify_ex(public_key, content, charset, signature, &valid)` |
| `crossmool_sm3_hmac(data, data_len, key, key_len, mac)` | `crossmool_sm3_hmac(key, key_len, data, data_len, mac)` |
| `crossmool_sm3_hmac_str(data, data_charset, key, key_charset, &out)` | `crossmool_sm3_hmac_str(key, key_charset, data, data_charset, &out)` |
| `crossmool_sm4_encrypt_gcm_hex_iv(key, iv, plaintext, len, &out)` | `crossmool_sm4_encrypt_gcm_hex_iv(key, plaintext, len, iv, &out)` |
| `crossmool_sm2_encrypt_sign(content, charset, enc_pub, sign_priv, &pair)` | `crossmool_sm2_encrypt_sign(enc_pub, sign_priv, content, charset, &pair)` |
| `crossmool_sm2_verify_decrypt(cipher, sig, sign_pub, dec_priv, charset, &out)` | `crossmool_sm2_verify_decrypt(sign_pub, dec_priv, cipher, sig, charset, &out)` |

> ⚠️ **同类型相邻参数换序，编译器不会报错**（`const char*` / `const unsigned char*` 互相替换只会得到更深的警告或干脆静默通过），必须逐个核对调用点，不要依赖编译报错。
>
> 跨语言完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## 构建要求

- CMake >= 3.20
- vcpkg (用于依赖管理)
- GmSSL >= 3.1.1（本仓库验证基线 3.1.1；`test_all.exe` 会断言 `gmssl_version_num() >= 30101`，换版需同步该阈值与审计文档）
- C20 兼容编译器（GCC 10+、Clang 14+、MSVC 2019+）

## 快速开始

### 1. 安装依赖

```bash
# 使用 vcpkg 安装 GmSSL
vcpkg install gmssl

# 或者手动安装 GmSSL
# 参考：https://github.com/guanzhi/GmSSL
```

### 2. 构建项目

```bash
# 创建构建目录
mkdir build && cd build

# 配置项目（使用 vcpkg）
cmake -G "Visual Studio 17 2022" -A x64 .. -DCMAKE_TOOLCHAIN_FILE=[vcpkg 路径]/scripts/buildsystems/vcpkg.cmake

# 或者使用 Ninja
cmake -G Ninja .. -DCMAKE_TOOLCHAIN_FILE=[vcpkg 路径]/scripts/buildsystems/vcpkg.cmake

# 构建
cmake --build . --config Release

# 运行测试
ctest -C Release
```

### 3. 安装

```bash
# 安装到指定前缀（推荐，避免污染系统目录）
cmake --install . --config Release --prefix D:/sdk/crossmool-c
```

安装后的目录结构：

```
D:/sdk/crossmool-c/
├── include/            crossmool.h 等 6 个头文件
├── lib/crossmool.lib
├── bin/crossmool.dll   ← 与 gmssl.dll 放在同一目录
├── bin/gmssl.dll
├── lib/cmake/crossmool/crossmool-config.cmake
└── gmssl_install/      随包安装的 GmSSL（头文件 + lib + dll）
```

`gmssl_install/` 与 `bin/gmssl.dll` 由安装规则自动带上（`-DCROSSMOOL_INSTALL_GMSSL=OFF` 可关闭，用于 GmSSL 已经系统级安装、不希望重复分发的场景）。

### 4. 在自己的项目里使用（下游消费者）

```cmake
cmake_minimum_required(VERSION 3.20)
project(myapp C)

find_package(crossmool CONFIG REQUIRED)

add_executable(myapp main.c)
target_link_libraries(myapp PRIVATE crossmool::crossmool)

# Windows：把 crossmool.dll 和 gmssl.dll 一起复制到 exe 旁边，一键完成
crossmool_copy_runtime(myapp)
```

`crossmool_copy_runtime()` 由 `crossmool-config.cmake` 提供，非 Windows 上是空操作，不会有任何额外输出。

配置并构建（**不需要**再传 `GMSSL_ROOT`，安装前缀里的 `gmssl_install/` 已能被自动找到）：

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=D:/sdk/crossmool-c
cmake --build build --config Release
```

GmSSL 解析顺序：已存在的 `gmssl::gmssl` 目标 → `-DGMSSL_ROOT=...` → 环境变量 `GMSSL_ROOT` → `<prefix>/gmssl_install` → `<prefix>/../gmssl_install` → `<prefix>`。全都失败时 `find_package` 直接给出可操作的报错，而不是一堆未定义符号。

> ⚠️ **只把 release 目录里的 dll 复制到 exe 旁边是不够的**：`crossmool.dll` 依赖 `gmssl.dll`。缺失时程序启动即 `0xC0000135`（STATUS_DLL_NOT_FOUND），不会打印任何错误——这就是为什么上面用 `crossmool_copy_runtime()` 而不是手写一条 `copy_if_different`。

### 5. 内存规则（必读）

库返回的所有 `char*`（密钥、密文、签名、摘要、明文）都由**库内部分配**，必须用 **`crossmool_free()`** 释放，**不要用 `free()`**。在 Windows 上 DLL 与 EXE 可能使用不同的 CRT 堆，跨堆 `free()` 会直接崩（`0xC0000374` / 堆破坏）。

```c
char* ciphertext_hex = NULL;
crossmool_sm2_encrypt(pub_hex, "hello", NULL, &ciphertext_hex);   /* 1.8.0: 公钥在前 */
crossmool_free(ciphertext_hex);      /* 不要写 free(ciphertext_hex) */
```

## 使用示例

### SM2 加密解密

```c
#include <stdio.h>
#include "crossmool.h"

int main(void) {
    /* 生成密钥对：调用一次就同时填好 private_key / public_key 与 _hex 视图 */
    crossmool_sm2_keypair_t keypair;
    memset(&keypair, 0, sizeof(keypair));
    if (crossmool_sm2_generate_keypair_hex(&keypair) != CROSSMOOL_SUCCESS) {
        return 1;
    }
    printf("Private Key: %s\n", keypair.private_key_hex);   /* 64 hex */
    printf("Public Key : %s\n", keypair.public_key_hex);    /* 130 hex */

    const char* message = "Hello, SM2!";

    /* 加密（密文顺序 C1C3C2）：1.8.0 起参数顺序为 (公钥, 明文, 字符集, 输出) */
    char* ciphertext_hex = NULL;
    if (crossmool_sm2_encrypt(keypair.public_key_hex, message, NULL, &ciphertext_hex) != CROSSMOOL_SUCCESS) {
        return 1;
    }
    printf("Ciphertext: %s\n", ciphertext_hex);

    /* 解密：(私钥, 密文, 字符集, 输出) */
    char* decrypted = NULL;
    if (crossmool_sm2_decrypt(keypair.private_key_hex, ciphertext_hex, NULL, &decrypted) != CROSSMOOL_SUCCESS) {
        return 1;
    }
    printf("Decrypted: %s\n", decrypted);

    /* 释放：一律用 crossmool_free()，不要用 free() */
    crossmool_free(ciphertext_hex);
    crossmool_free(decrypted);
    crossmool_sm2_keypair_cleanup(&keypair);   /* 可重复调用 */
    return 0;
}
```

### SM2 签名验签

```c
/* 签名（签名是 DER 编码的 HEX）：(私钥, 原文, 字符集, 输出) */
char* signature_hex = NULL;
crossmool_sm2_sign(keypair.private_key_hex, message, NULL, &signature_hex);

/* 验签：1.8.0 参数顺序是 (公钥, 原文, 字符集, 签名) —— 密钥永远在前，签名在数据之后！
 * 推荐用 verify_ex，它把"执行失败"和"签名不成立"分开：
 *   返回值 0 = 执行成功，结论在 valid 里（1 有效 / 0 无效）
 *   返回值 < 0 = 参数或密钥非法，此时 valid 一定被置 0 */
int valid = 0;
int rc = crossmool_sm2_verify_ex(keypair.public_key_hex, message, NULL, signature_hex, &valid);
if (rc != CROSSMOOL_SUCCESS) {
    printf("verify failed to run: %d\n", rc);
} else if (valid) {
    printf("Signature valid!\n");
}

/* 1.9.3：crossmool_sm2_verify() / _verify_bytes() 已删除，不要再找它们。
 * 它们返回的 0 既表示「签名不成立」又等于 CROSSMOOL_SUCCESS，
 * 写成 if (rc == CROSSMOOL_SUCCESS) 会把"签名不成立"当成成功（fail-open）。
 * 上面这段 verify_ex 是唯一正解；出参只用 crossmool_free() 释放。 */
crossmool_free(signature_hex);
```

### SM3 杂凑

```c
const char* data = "Hello, SM3!";
char* digest_hex = NULL;
crossmool_sm3_digest_str(data, NULL, &digest_hex);
printf("SM3 Digest: %s\n", digest_hex);   /* 64 hex */
crossmool_free(digest_hex);
```

### SM3 HMAC

```c
/* 一次性生成可用作 HMAC 密钥的随机字符串（32 字节 → 64 hex） */
char* key_hex = NULL;
crossmool_sm3_generate_hmac_key_hex(32, &key_hex);

/* 计算 HMAC-SM3：1.8.0 参数顺序是 (密钥, 密钥字符集, 数据, 数据字符集, 输出) */
char* hmac_hex = NULL;
crossmool_sm3_hmac_str(key_hex, NULL, "Hello, HMAC-SM3!", NULL, &hmac_hex);
printf("HMAC: %s\n", hmac_hex);

/* 验证：返回 1 一致 / 0 不一致；参数顺序同上（密钥在前） */
int same = crossmool_sm3_hmac_verify(key_hex, NULL, "Hello, HMAC-SM3!", NULL, hmac_hex);

crossmool_free(hmac_hex);
crossmool_free(key_hex);
```

### SM4 加密解密（GCM）

```c
/* 生成密钥：HEX 字符串形式，可直接传给需要字符串的地方 */
char* key_hex = NULL;
crossmool_sm4_generate_key_hex(&key_hex);

/* 字节形式密钥（GCM 接口要的是 16 字节） */
unsigned char key[16];
crossmool_sm4_parse_hex_key(key_hex, key);

/* 加密：Hex(IV[12] || Ciphertext || Tag[16]) */
const char* plaintext = "Hello, SM4!";
char* ciphertext_hex = NULL;
crossmool_sm4_encrypt_gcm_str_hex(key, plaintext, &ciphertext_hex);

/* 解密：认证失败返回负错误码（不会返回部分明文） */
char* decrypted = NULL;
int rc = crossmool_sm4_decrypt_gcm_hex_str(key, ciphertext_hex, &decrypted);
if (rc == CROSSMOOL_SUCCESS) {
    printf("Decrypted: %s\n", decrypted);   /* 输出是 NUL 结尾字符串 */
}

crossmool_free(key_hex);
crossmool_free(ciphertext_hex);
crossmool_free(decrypted);
```

#### SM4-GCM 可选 AAD（`aad` 末位，空 = 无 AAD）

`aad`（附加认证数据）在 8 种语言里都是**末位可选参数**：不传 / `NULL` / 长度 0 = 无 AAD，
输出与不带 AAD 的旧接口**逐字节相同**；线格式不变，仍是 `Hex(IV[12] || 密文 || Tag[16])`，
AAD 只进 Tag、不进密文，所以**不能随密文传给对端，必须由业务协议另行约定**（例如报文头里的
`orderId`）。AAD 不一致时**必须认证失败**（返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`），不会静默
当成空 AAD，也不会解出错误明文。CBC / ECB **不支持** AAD。

| 函数 | 用途 |
|------|------|
| `crossmool_sm4_encrypt_gcm_hex_aad` | 随机 IV + Hex 输出；**只在确实需要 AAD 时用**，普通业务报文默认走不带 `_aad` 的 `crossmool_sm4_encrypt_gcm_hex` |
| `crossmool_sm4_encrypt_gcm_hex_iv_aad` | 固定 IV + Hex 输出，只用于复现向量；**1.9.2 起 `iv = NULL` = 随机 IV**（不再报错） |
| `crossmool_sm4_encrypt_gcm_base64_aad` | 随机 IV + Base64 输出 |
| `crossmool_sm4_encrypt_gcm_base64_iv_aad` | 固定 IV + Base64 输出；**1.9.2 起 `iv = NULL` = 随机 IV**（不再报错） |
| `crossmool_sm4_decrypt_gcm_hex_aad` | 解 Hex 记录；AAD 不一致返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT` |
| `crossmool_sm4_decrypt_gcm_base64_aad` | 解 Base64 记录；语义同上 |
| `crossmool_sm4_encrypt_gcm_str_hex_aad` | UTF-8 字符串明文 → Hex 记录（长度由 `strlen` 决定） |
| `crossmool_sm4_encrypt_gcm_str_base64_aad` | UTF-8 字符串明文 → Base64 记录 |
| `crossmool_sm4_decrypt_gcm_hex_str_aad` | 解 Hex 记录 → NUL 结尾 UTF-8 明文字符串 |
| `crossmool_sm4_decrypt_gcm_base64_str_aad` | 解 Base64 记录 → NUL 结尾 UTF-8 明文字符串 |

字符串便捷层遵守同一套「一对函数」约定：**每个 `_aad` 版本是真正实现，不带 `_aad` 的同名
函数只是委托它并传 `aad = NULL, aad_len = 0`**，因此不关心 AAD 的业务代码照旧用短名字即可，
两条路径在任何语言里都能互相解（空 AAD ≡ 无 AAD）。

```c
const unsigned char aad[] = "orderId=20261228";
char* sealed = NULL;
crossmool_sm4_encrypt_gcm_hex_aad(key, (const unsigned char*)plaintext, strlen(plaintext),
                                  aad, sizeof(aad) - 1, &sealed);

unsigned char* opened = NULL;
size_t opened_len = 0;
int rc2 = crossmool_sm4_decrypt_gcm_hex_aad(key, sealed, aad, sizeof(aad) - 1,
                                           &opened, &opened_len);
if (rc2 == CROSSMOOL_ERR_ENCRYPT_DECRYPT) { /* AAD 或密文被改过，未产出明文 */ }

crossmool_free(sealed);
crossmool_free(opened);
```

`aad` 传 `NULL` 时 `aad_len` 必须为 `0`，否则返回 `CROSSMOOL_ERR_INVALID_PARAM`。

> **IV 与 AAD 是两套规则。** 带 IV 形参的四个入口（`crossmool_sm4_encrypt_gcm_hex_iv`、`_hex_iv_aad`、`_base64_iv`、`_base64_iv_aad`）自 **1.9.2** 起：`iv = NULL`（或长度 0）= 由库生成随机 12 字节 IV（1.9.1 及更早返回 `CROSSMOOL_ERR_INVALID_PARAM`），`iv` 非 12 字节仍返回 `CROSSMOOL_ERR_INVALID_PARAM`。IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变；固定 IV 只用于复现向量。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）；拿不准就传 `NULL`，空 AAD 与不带 AAD 逐字节相同。完整决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`，背景与门禁见 `userdoc/1.7.0-release-notes.md` §4.1。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**新项目禁止使用这两个模式，一律用上面的 GCM。** 它们存在的唯一理由：对接十年前把
`SM4/CBC/PKCS5Padding` 或 `SM4/ECB/PKCS5Padding` 固化进报文的老系统，改造代价不在你这边。

为什么标死弃用：两者都**没有完整性保护**（密文可被篡改且无法发现）；ECB 还会泄漏明文结构
（相同明文块 → 相同密文块）；CBC 存在填充预言与块重排风险。本库做了 PKCS#7 填充校验，
那只是把伤害降到最低，**不构成认证加密**。

C 语言里弃用不只是文档：调用点会直接收到编译器告警（`C4996` / `-Wdeprecated-declarations`）。

```c
/* 契约（与另外 7 种语言逐字节一致）：key 为 32 个 hex 字符，PKCS#7 填充，
 * CBC 输出 Hex(IV[16] || 密文)，ECB 输出 Hex(密文)；只有 Hex 一条编码路径 */
const char* key_hex = "0123456789abcdeffedcba9876543210";

/* CBC：随机 IV（推荐用法），输出自带 IV 前缀，解密侧无需额外传参 */
char* cbc_hex = NULL;
crossmool_sm4_encrypt_cbc_hex(key_hex, (const unsigned char*)"legacy payload", 14, &cbc_hex);

/* 需要自己拿 IV（例如日志对账、与别的系统对齐）时用 CBC 专用助手；
 * 不能用 crossmool_sm4_generate_iv()——那是 GCM 的 12 字节 IV，CBC 会拒绝 */
unsigned char cbc_iv[CROSSMOOL_SM4_CBC_IV_SIZE];
crossmool_sm4_generate_cbc_iv(cbc_iv);   /* 16 byte CSPRNG */

unsigned char* plain = NULL;
size_t plain_len = 0;
if (crossmool_sm4_decrypt_cbc_hex(key_hex, cbc_hex, &plain, &plain_len) == CROSSMOOL_SUCCESS) {
    /* plain_len 是去填充后的真实长度；填充非法时返回错误且不产出数据 */
}

/* 需要复现固定向量时才能指定 IV；业务代码不要用固定 IV
 * 1.8.0 起 IV 跟在数据（含长度）之后：(key_hex, 明文, 明文长度, 加密 IV, 输出) */
char* cbc_fixed = NULL;
crossmool_sm4_encrypt_cbc_hex_iv(key_hex, (const unsigned char*)"legacy payload", 14,
                                 "000102030405060708090a0b0c0d0e0f", &cbc_fixed);

/* ECB：无 IV，确定性输出 */
char* ecb_hex = NULL;
crossmool_sm4_encrypt_ecb_hex(key_hex, (const unsigned char*)"legacy payload", 14, &ecb_hex);

crossmool_free(cbc_hex);
crossmool_free(cbc_fixed);
crossmool_free(ecb_hex);
crossmool_free(plain);
```

完整线格式、填充规则与各语言函数名见 `userdoc/sm4-cbc-ecb-spec.md`；固定向量见
`testcase/sm4-modes/vectors.json`。

### 加密并签名（一次调用，跨语言标准姿势）

```c
/* 签名对象是"输出的密文文本"，不是明文 —— 与其它 7 种语言完全一致
 * 1.8.0 参数顺序：(加密公钥, 签名私钥, 明文, 字符集, 输出对) */
crossmool_sm2_cipher_sig_pair_t* pair = NULL;
crossmool_sm2_encrypt_sign(enc_pub_hex, sign_priv_hex, "order=42", NULL, &pair);
/* pair->ciphertext / pair->signature 都是库分配的，_hex 视图与之相同 */

/* 六参数顺序：(签名公钥, 解密私钥, 密文, 签名, 字符集, 输出) */
char* plain = NULL;
crossmool_sm2_verify_decrypt(sign_pub_hex, dec_priv_hex,
                             pair->ciphertext, pair->signature, NULL, &plain);

crossmool_free(plain);
crossmool_sm2_cipher_sig_pair_free(pair);   /* 这是指针版，可以安全调用 */
```

## API 文档

### SM2 API

- `crossmool_sm2_generate_keypair()`: 生成密钥对（指针版，`*_keypair_free()` 释放结构体本身）
- `crossmool_sm2_generate_keypair_hex()` / `_base64()`: 生成密钥对到**调用方持有**的结构体，`*_keypair_cleanup()` 释放字段
- `crossmool_sm2_keypair_to_hex()` / `_to_base64()`: 生成/转换 `_hex` / `_base64` 视图
- `crossmool_sm2_encrypt()`: 加密
- `crossmool_sm2_decrypt()`: 解密
- `crossmool_sm2_sign()`: 签名
- `crossmool_sm2_verify_ex()`: 验签，返回 **0 = 已执行**（结论在 `int* signature_valid`，1 有效 / 0 不成立）/ 负数 = 出错；判通过写 `rc == CROSSMOOL_SUCCESS && signature_valid == 1`。**1.9.3 删除了 `crossmool_sm2_verify()` / `_verify_bytes()`**，它们返回的 0 既表示「签名不成立」又等于 `CROSSMOOL_SUCCESS`（fail-open）
- `crossmool_sm2_verify_ex()`: 验签，`0=执行成功（结论在 valid）` / `<0=执行失败`（**推荐**）
- `crossmool_sm2_encrypt_sign()`: 加密并签名（返回 `cipher_sig_pair_t*`）
- `crossmool_sm2_verify_decrypt()`: 验签并解密
- `crossmool_sm2_cipher_sig_pair_free()`: 释放指针版 pair（**不可**用于栈上 pair）

### SM3 API

- `crossmool_sm3_digest()`: 杂凑计算
- `crossmool_sm3_hmac()`: HMAC 计算
- `crossmool_sm3_hmac_verify()`: HMAC 验证（1 一致 / 0 不一致）
- `crossmool_sm3_generate_hmac_key()`: 生成原始字节密钥（`key_length >= 32`，否则 `CROSSMOOL_ERR_INVALID_PARAM`）
- `crossmool_sm3_generate_hmac_key_hex()`: 生成可直接使用的 HEX 密钥串（1.5.1 新增；`key_length >= 32`，同上）

### SM4 API

- `crossmool_sm4_generate_key()` / `crossmool_sm4_generate_key_hex()` / `crossmool_sm4_generate_key_base64()`: 生成密钥
- `crossmool_sm4_encrypt_gcm_hex()` / `crossmool_sm4_encrypt_gcm_str_hex()`: GCM 模式加密（Hex）
- `crossmool_sm4_encrypt_gcm_base64()` / `crossmool_sm4_encrypt_gcm_str_base64()`: GCM 模式加密（Base64）
- `crossmool_sm4_decrypt_gcm_hex()` / `crossmool_sm4_decrypt_gcm_hex_str()`: GCM 模式解密（Hex）
- `crossmool_sm4_decrypt_gcm_base64()` / `crossmool_sm4_decrypt_gcm_base64_str()`: GCM 模式解密（Base64）
- `crossmool_sm4_encrypt_gcm_hex_aad()` / `crossmool_sm4_encrypt_gcm_hex_iv_aad()` / `crossmool_sm4_encrypt_gcm_base64_aad()` / `crossmool_sm4_encrypt_gcm_base64_iv_aad()`: GCM 模式加密（带 AAD，`aad` 末位、`NULL`+`aad_len=0` 即无 AAD）
- `crossmool_sm4_decrypt_gcm_hex_aad()` / `crossmool_sm4_decrypt_gcm_base64_aad()`: GCM 模式解密（带 AAD，AAD 不一致返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`）
- `crossmool_sm4_encrypt_gcm_str_hex_aad()` / `crossmool_sm4_encrypt_gcm_str_base64_aad()`: 字符串便捷层的 AAD 版（无 `_aad` 的同名函数委托它们并传 `NULL`/`0`）
- `crossmool_sm4_decrypt_gcm_hex_str_aad()` / `crossmool_sm4_decrypt_gcm_base64_str_aad()`: 字符串便捷层的 AAD 版解密（同一约定）

### 工具 API

- `crossmool_free()`: **释放库分配的所有内存**（等价于库内部 allocator，替代 `free()`）
- `crossmool_hex_encode/decode()`: HEX 编解码
- `crossmool_base64_encode/decode()`: Base64 编解码
- `crossmool_strdup()`: 可移植的 `strdup`（`_strdup` 只在 MSVC 存在）
- `crossmool_string_to_bytes()`: 字符串转字节
- `crossmool_bytes_to_string()`: 字节转字符串
- `crossmool_secure_zero()`: 恒定不被优化掉的缓冲区擦除

## 项目结构

```
c/crossmool/
├── include/          # 头文件
│   ├── crossmool.h       # 主头文件
│   ├── crossmool_error.h # 错误码定义
│   ├── crossmool_util.h  # 工具函数
│   ├── crossmool_sm2.h   # SM2 API
│   ├── crossmool_sm3.h   # SM3 API
│   └── crossmool_sm4.h   # SM4 API
├── src/              # 源代码
│   ├── error.c
│   ├── util_hex.c
│   ├── util_base64.c
│   ├── util_string.c
│   ├── sm2.c
│   ├── sm3.c
│   └── sm4.c
├── tests/            # 测试代码
├── samples/          # 用户快速上手示例
├── cmake/            # CMake 配置文件
├── CMakeLists.txt    # CMake 构建脚本
├── vcpkg.json        # vcpkg 依赖配置
└── README.md         # 本文件
```

## 互通性

本库与以下语言的 crossmool 实现完全互通：

- Java: `java/crossmool/`
- C++: `cpp/crossmool/`
- C#: `csharp/crossmool/`
- Python: `python/crossmool/`
- JavaScript/TypeScript: `javascript/crossmool/`
- Go: `golang/crossmool/`
- Rust: `rust/crossmool/`

所有实现使用相同的：
- SM2 C1C3C2 密文格式
- SM2 签名格式
- SM3 杂凑算法
- 编码格式（HEX/Base64）

## 1.8.0 变更（破坏性：仅参数顺序）

1. **参数顺序统一为「密钥 → 数据 → IV / 签名 / AAD → 编码 / 出参」**：`crossmool_sm2_encrypt*` / `decrypt*` / `sign*` / `verify*` / `encrypt_sign*` / `verify_decrypt`、`crossmool_sm3_hmac*`、`crossmool_sm4_encrypt_gcm_*_iv*` / `encrypt_cbc_hex_iv` 全部改为密钥在前、IV 在数据之后；C 的显式 `len` 紧跟其数据，`out` / `out_len` 永远最后。逐条对照见上文「1.8.0 参数顺序变更」。
2. **函数名、错误码、线格式、内存规则一律不变**：仍然只用 `crossmool_free()` 释放库分配的指针，`CROSSMOOL_ERR_*` 错误码语义不变。
3. **CBC / ECB 仍是 deprecated**：本版只对齐参数顺序，不改变弃用状态。

## 1.5.1 变更（易用性与正确性修正）

1. **`crossmool_free()` 新增**：库返回的所有指针改用库内 allocator 释放。此前 ReadMe 教用户 `free()`，在 DLL 与 EXE 使用不同 CRT 堆时会导致堆破坏。
2. **`crossmool_sm2_verify_ex()` 新增**：把"验签执行失败（参数/密钥非法）"与"签名不成立"分开，消除旧接口 `0` 的歧义（旧接口保留，返回值不变）。
3. **`crossmool_sm2_keypair_cleanup()` 新增**：调用方持有的 `crossmool_sm2_keypair_t` 有了官方清理入口，可重复调用；此前只能用 `*_keypair_free()`，误用在栈结构体上会破坏堆。
4. **`crossmool_sm3_generate_hmac_key_hex()` 新增**：一次调用得到可直接使用的 HEX HMAC 密钥（此前必须自己再 `crossmool_hex_encode`）。
5. **`*_generate_keypair_hex()` / `*_generate_keypair()` 现在真的填充 `_hex` 字段**：此前函数名写着 hex，但 `keypair->public_key_hex` 仍是 `NULL`，用户被迫猜"数据其实在 `public_key` 里"。两个字段都会填（各自独立分配），旧代码不受影响。
6. **`crossmool_strdup()` 新增**：`_strdup()` 只在 MSVC 存在，库内已替换，MinGW/GCC/Clang 不再编译失败。
7. **`crossmool-config.cmake` 重写**：安装包可以被下游 `find_package(crossmool CONFIG REQUIRED)` 直接使用；GmSSL 依赖按"已有目标 → `GMSSL_ROOT` → 环境变量 → 安装前缀内 `gmssl_install` → 同级 `../gmssl_install`"顺序解析，全部失败时给出可操作的错误信息；新增 `crossmool_copy_runtime(<target>)` 一键部署两个运行期 DLL。
8. **安装即自洽**：安装规则把构建时用的 GmSSL 整棵树复制到 `<prefix>/gmssl_install`，并把 `gmssl.dll` 放到 `<prefix>/bin`，下游不再需要传任何 `GMSSL_ROOT`。可用 `-DCROSSMOOL_INSTALL_GMSSL=OFF` 关闭。
9. **ReadMe 重写**：所有示例由 `free()` 改为 `crossmool_free()`；修正 SM4 示例中不存在的 `decrypted_len`；补齐消费者视角的 `find_package` 与 DLL 部署说明。
9. **测试从 177 增至 193**：新增 `verify_ex`、`generate_hmac_key_hex`、`keypair_cleanup`、`_hex` 视图填充的用例。

## 1.5.0 变更

1. **空明文加密被拒绝**：`crossmool_sm2_encrypt*` / `crossmool_sm2_encrypt_sign*` 对空明文返回 `CROSSMOOL_ERR_INVALID_PARAM`，且**不产生任何输出缓冲**（1.4.2 会返回空/畸形密文）。解密与 `sign("")`（空消息签名）语义不变，GB/T 32918.2 允许空消息签名。
2. **敏感缓冲零化**：新增 `crossmool_secure_zero()`（Win32 用 `SecureZeroMemory`，其他平台 `volatile` 逐字节写，避免被优化器消除），库内 SM2 私钥/随机数/KDF 缓冲、SM3 HMAC 上下文与解码后的 key、SM4 扩展密钥与解密明文全部擦除。
3. **新增固定 IV 加密入口**：`crossmool_sm4_encrypt_gcm_hex_iv(key, plaintext, len, iv, &out)`（1.8.0 起 IV 在数据之后），用于产生可复现向量（跨语言对拍）。随机 IV 仍是默认路径。

### ⚠️ 已知陷阱：`crossmool_sm2_cipher_sig_pair_free()`

该函数会 **`free()` 结构体本身**，而 `crossmool_sm2_encrypt_sign_ex()` 允许传入**栈上**结构体。对栈上结构体调用 `*_pair_free()` 会造成堆破坏（`STATUS_HEAP_CORRUPTION`）。

- 用 `crossmool_sm2_encrypt_sign_ex()`（指针版）时，可以配合 `*_pair_free()`；
- 传入栈上结构体时，**只能手工 `free` 各字段，不要调用 `*_pair_free()`**。

2.0 会拆出 `crossmool_sm2_cipher_sig_pair_free_fields()` 消除这个陷阱；1.5.0 不改语义是为了不破坏既有调用者（会变成双重释放）。

## 安全边界（1.5.0）

本库保证：

- GB/T 32905（SM3）、GB/T 32907（SM4-GCM）、GB/T 32918（SM2）的正确性，对照标准测试向量与 `testcase/interop-150/` 中另外 7 个语言实现验证（8 生产者 × 8 消费者 = 64 组合全通过）。
- 密文完整性：SM2 的 C3 摘要、GCM 的 tag 在返回明文前一律校验；篡改密文返回错误码，不会返回部分明文。
- tag/摘要比较为常量时间（`crossmool` 内部 `constant_time_compare`）。
- 失败不降级：曲线不支持、认证失败、参数非法都返回错误码，不回退到其他算法或默认值。
- 库自有敏感缓冲在函数返回前显式擦除。

本库**不保证**：

- 栈上与 GmSSL 内部临时量的残留。我们只能擦除 crossmool 自己分配的缓冲，第三方库内部的临时量不可控，也没有做内存页锁定（`mlock`/`VirtualLock`）。
- 智能卡级侧信道防护。比较是常量时间；SM2 标量乘与 SM4 查表**不承诺**时间/功耗恒定。
- 动态内存安全的形式化证明。本轮未在 ASan/UBSan 下运行（构建机只有 MSVC），内存安全结论来自代码审计与测试，见 `report-20261224-150.md` §8。
- 传输安全、重放防护与密钥管理，这些属于上层协议。

## 许可证

GPLv3 License

## 标准发布包结构

crossmool-1.9.3-x64/
├── include/
│   ├── crossmool.h
│   ├── crossmool_error.h
│   ├── crossmool_sm2.h
│   ├── crossmool_sm3.h
│   ├── crossmool_sm4.h
│   └── crossmool_util.h
├── lib/
│   └── crossmool.lib
├── bin/
│   ├── crossmool.dll
│   └── gmssl.dll
└── README.txt

## 贡献



## 联系方式

- 项目地址：https://gitee.com/iilic/crossmool