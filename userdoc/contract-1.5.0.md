# crossmool 跨语言契约（1.5.0）

本文件是 8 个语言实现的**唯一契约来源**。任何语言实现与本文件冲突，以本文件为准；改动本文件必须同时改 8 个语言与 `testcase/interop-150/` 的探针，否则视为契约违约。

版本策略：契约版本 = 库版本。契约内的 breaking 变更只能出现在主/次版本号变更时（1.5.0 允许，1.5.x 不允许）。

---

## 1. 线格式（Wire Format）

| 对象 | 规范形式 | 允许的输入形式 | 输出形式 |
|---|---|---|---|
| SM2 公钥 | SEC1 未压缩 `04‖X‖Y`，65 字节 / 130 hex | 同上；X.509 SPKI DER（PEM 或裸 DER）；压缩点 `02/03‖X`（仅解析） | `04‖X‖Y`（hex 或 base64） |
| SM2 私钥 | raw 32 字节 / 64 hex | 同上；PKCS#8 DER（PEM 或裸 DER） | raw 32 字节 |
| SM2 密文 | `C1‖C3‖C2`，C1 为 65 字节未压缩点 | 同上；GM/T 0009 DER `SEQUENCE{ INTEGER x, INTEGER y, OCTET STRING C3, OCTET STRING C2 }`（仅解析） | `C1C3C2`（hex 或 base64） |
| SM2 签名 | DER `SEQUENCE{r,s}` | 同上；`r‖s` 定长 64 字节（仅解析） | DER（hex 或 base64） |
| SM3 摘要 | 32 字节 / 64 hex | — | hex 或 base64 |
| SM3-HMAC | 32 字节 / 64 hex，块长 64 字节（RFC 2104） | key 任意长度（>64 字节先做 SM3 压缩） | hex 或 base64 |
| SM4-GCM 密文 | `IV(12)‖CT‖Tag(16)` | 同上 | hex 或 base64 |
| 文本 | UTF-8 | 显式 charset 参数时按参数 | UTF-8 |

约束：

1. **禁止**输出 C1C2C3 顺序；**禁止**输出不带 `04` 前缀的公钥；**禁止**输出 12 字节以外的 GCM IV。
2. 解密入口**接受** `C1C3C2` 与 GM/T 0009 DER 密文（兼容历史数据）。DER 靠结构自识别；`C1C2C3` **不做自动判别**——它与 `C1C3C2` 在长度上完全同形，只能靠"解一次失败再换顺序重试"，这正是本节第 1 条禁止的回退试错，且会把格式错误伪装成认证失败。需要 `C1C2C3` 的调用方走独立入口（`decryptC1C2C3` / `decryptFromHexC1C2C3`）显式声明。
3. base64 一律允许无补位输入；hex 一律大小写不敏感输入、小写输出；奇数长度 hex 必须拒绝。

---

## 2. 调用约定（Argument Convention）

统一原则：**密钥在前，数据在后**；`bytes` 与 `string` 变体成对存在，`string` 变体内部按 UTF-8 转 bytes，不做隐式编码猜测。

| 操作 | 规范参数顺序 | 例外 |
|---|---|---|
| SM2 加密 | `(plaintext, publicKey)` | — |
| SM2 解密 | `(ciphertext, privateKey)` | — |
| SM2 签名 | `(message, privateKey)` | — |
| SM2 验签 | `(message, publicKey, signature)` | — |
| SM2 encryptSign | `(plaintext, encPublicKey, signPrivateKey)` | — |
| SM2 verifyDecrypt | `(ciphertext, signature, signPublicKey, decPrivateKey)` | — |
| SM3 | `(data)` | — |
| SM3-HMAC | `(key, data)` | C 侧为 `(key, key_len, data, data_len)` |
| SM4 加密 | `(key, plaintext[, iv][, aad])` | **1.5.0 起 JavaScript 已改为 key 在前** |
| SM4 解密 | `(key, ciphertext[, aad])` | Java 历史 API 为 `(ciphertext, key)`，1.5.0 保留并新增 key 在前重载 |

> 1.5.0 之前 JavaScript 的 `SM4Util.encryptGcm*(plaintext, key)` 与其余 7 个语言相反，已在 1.5.0 改为 `(key, plaintext)`（breaking，见 release notes）。

---

## 3. 空输入策略（1.5.0 统一）

| 场景 | 策略 | 理由 |
|---|---|---|
| SM2 加密空明文 | **拒绝** | 空明文加密无业务意义，且各语言历史行为不一致（Rust 往返 / Go 与 Python 与 Java 拒绝 / JS 与 C 与 C++ 与 C# 允许） |
| SM2 encryptSign 空明文 | **拒绝** | 同上 |
| SM2 签名空消息 | 允许 | GB/T 32918 与 ECDSA 一致，空消息可签 |
| SM3 摘要空数据 | 允许 | GB/T 32905 定义空串摘要 |
| SM3-HMAC 空 key 或空数据 | 拒绝 | RFC 2104 无意义输入，易被误用 |
| SM4-GCM 空明文 | 允许 | GCM 支持认证空消息，是合法用法 |

各语言的拒绝方式（消息统一包含 `plaintext must not be empty`）：

| 语言 | 表达 |
|---|---|
| C | 返回 `CROSSMOOL_ERR_INVALID_PARAM` |
| C++ | `throw std::invalid_argument("plaintext must not be empty")` |
| C# | `throw new ArgumentException("plaintext must not be empty", paramName)` |
| Go | `ErrEmptyPlaintext`（`errors.Is` 可判别） |
| Java | `IllegalArgumentException("plaintext must not be empty")` |
| JavaScript | `throw new Error("SM2 plaintext must not be empty")` |
| Python | `ValueError("SM2 plaintext must not be empty")` |
| Rust | `Err("plaintext must not be empty".to_string())` |

> 注意：`encryptSign` 的签名域是**密文的编码字符串**，不是原始密文字节。字符串域让"签名覆盖了传输的实际文本"，避免 hex/base64 两种编码下签名不能复用，也避免字节域与文本域混用。

---

## 4. 错误契约

原则：**失败必须显式、可判别、不泄露内部状态**；禁止把失败吞成默认值（fail-open）、禁止打印密钥/明文到 stdout/stderr。

| 语言 | 机制 | 必有的可判别错误 |
|---|---|---|
| C | 返回负错误码（`crossmool_error.h`） | `INVALID_PARAM` / `ENCRYPT_DECRYPT` / `SIGN_VERIFY` / `KEY_INVALID` / `FORMAT_CONVERSION` |
| C++ | 异常（`std::invalid_argument` / `std::runtime_error`） | 参数错误、解密失败、验签失败 |
| C# | 异常（`ArgumentException` / `CryptographicException` / `SM2AuthenticationException`） | 参数、格式、认证失败 |
| Go | `error` + sentinel（`ErrDecrypt` / `ErrEmptyPlaintext`） | `errors.Is` 判别 |
| Java | 异常（`IllegalArgumentException` / `SM2DecryptException`） | 参数、认证失败 |
| JavaScript | `Error` 子类/`Error` | 参数、解密失败、GCM 认证失败 |
| Python | `ValueError` | 参数、解密失败、认证失败 |
| Rust | `Result<_, String>` / `Result<_, Error>` | 参数、解密失败、认证失败 |

解密失败的三种原因（tag 错、C3 错、格式错）**不得**用同一条消息混淆到无法定位；但对外错误消息**不得**包含明文、密钥、临时标量。

---

## 5. 随机数与密钥生命周期

| 语言 | CSPRNG | 私钥擦除 | 说明 |
|---|---|---|---|
| C | 平台 CSPRNG（`BCryptGenRandom` / `getrandom` / `/dev/urandom`） | 1.5.0 新增 `crossmool_secure_zero` | 失败即返回错误，禁止回退到 LCG |
| C++ | 同上（`fillSecureRandom`） | 1.5.0 新增 `secure_zero` | — |
| C# | `RandomNumberGenerator.Fill` | 托管堆，无保证 | 见 §6 |
| Go | `crypto/rand` | 托管堆，无保证 | 见 §6 |
| Java | `SecureRandom` | 托管堆，无保证 | 见 §6 |
| JavaScript | `crypto.getRandomValues` | 无保证 | 见 §6 |
| Python | `secrets` / `os.urandom` | 无保证 | 见 §6 |
| Rust | `rand::rngs::OsRng` | `zeroize` + `Drop` | 全语言唯一有实质擦除保证的实现 |

GCM IV：12 字节，必须随机生成；**同一 key 下 IV 复用会直接导致明文恢复与 tag 伪造**。库提供显式 IV 入口仅用于 KAT 与互通夹具，文档与 API 命名必须警示。

---

## 6. 威胁模型与安全边界

**库保证**：算法正确性（国标向量）、密文完整性（C3 / GCM tag 校验）、签名不可伪造（在 SM2 假设下）、解密/验签失败不返回明文、不做静默降级（缺依赖即构建失败）。

**库不保证**：

1. 托管运行时（C#/Go/Java/JS/Python）的密钥不被内存转储、GC 副本、core dump 或同进程代码读取。强合规场景必须把密钥放在 HSM/KMS/独立进程，或使用具备 `mlock`/`zeroize` 能力的原生实现（Rust/C/C++）。
2. 侧信道抗性达到智能卡级别。库使用常量时间比较（tag/HMAC/摘要），但 SM2 标量乘、SM4 查表不承诺恒定时间/恒定功耗。
3. 传输层安全。库只管密码学原语与线格式，不管信道加密、重放防护、密钥协商。
4. 密钥管理策略（生成、分发、轮换、吊销）。

---

## 7. 契约的可执行验证（闭环）

| 契约条目 | 验证手段 | 位置 |
|---|---|---|
| 线格式与互通 | 8 语言全矩阵互验（56 组合 × 7 检查点） | `testcase/interop-150/run-matrix.ps1` |
| 空明文拒绝 | 每语言单元测试 + 探针 `empty_reject_ok` | 各语言 tests + 探针 verify |
| 错误契约 | 每语言负向用例（错 key / 篡改 tag / 篡改 C3 / 畸形 DER） | 各语言 tests |
| 版本一致性 | 脚本校验 8 处版本号与契约版本一致 | `testcase/check-version.ps1` |
| 算法正确性 | 国标 KAT 向量 | 各语言 tests |
| 回归 | CI 8 语言矩阵 + 互通 job | `.github/workflows/ci.yml` |

**契约违约即构建失败**：CI 中互通矩阵、版本一致性脚本、空明文自检任一失败，PR 不允许合并。

---

## 8. 已知的、有意保留的差异

| 差异 | 原因 | 处理 |
|---|---|---|
| C/C++ 提供 `charset` 参数，其余语言固定 UTF-8 | C 无标准 UTF-8 运行时支持，需兼容 GBK 等历史调用方 | 保留；文档标注"仅影响 string 接口" |
| Java 解密参数序 `(ciphertext, key)` | 历史 API，已有大量调用方 | 1.5.0 新增 key 在前重载，旧序标 `@Deprecated` |
| Rust SM2 主 API 以 PEM 为入口 | `sm2` crate 的类型约束 | 1.5.0 补充 raw hex 直通 API（`encrypt_with_raw_keys` 等），探针基于 raw API |
| 各语言异常类型不同 | 语言惯例 | 只统一"消息关键词 + 可判别性"，不强行统一类型层次 |

除上述四条，**不允许**存在其他跨语言行为差异。发现即视为缺陷（P1）。