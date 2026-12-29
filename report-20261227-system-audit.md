# crossmool 全体系审计报告（正确性 / 严谨性 / 安全性 / 互通性 / 易用性）

- 审计日期：2026-12-27
- 版本基线：1.6.0（未发布，工作树 head `e5afb98`）
- 审计范围：8 语言实现 + 门禁脚本 + 互通矩阵 + 文档（**不含** SM4-CBC/ECB 的密码学属性——二者已定性为"仅兼容老系统"，不再重复讨论）
- 方法：4 组只读并行审计（C/C++、C#/Java、Go/Rust、Python/JS），逐条回到源码核对；关键结论在本机实测复现
- 证据口径：凡标注【实测】的，均有本机运行输出；标注【核对】的为源码逐行确认；标注【待核实】的不计入结论

---

## 0. 结论

| 等级 | 数量 | 说明 |
|---|---|---|
| 严重（P0） | 2 | 1 个已修复并加回归；1 个是互通契约硬断裂，需改实现 |
| 中等（P1） | 14 | 跨语言语义分叉 / 静默错误 / 安全实现隐患 |
| 轻微（P2） | 13 | 边角一致性、错误面、注释文档 |

一句话：**审计当时"8 语言互通"只在"≤255 字节明文 + 无 AAD + Hex 输入 + 非空消息"这个子集上成立**。超出子集的行为各语言各说各话，且门禁矩阵刚好只覆盖了这个子集。

> **1.7.0 收尾后的状态**：AAD 已补齐到 8/8（末位可选、缺省为空、只进 Tag 不进线格式，见 §6.2），矩阵检查点从 9 个扩到 14 个（新增 3 个 AAD 检查点、`hmac_empty_ok`、`sm4_b64_dec_ok`）。当前互通前提应表述为：**报文 + 双方约定的同一个 AAD（都不传 = 双方都空）**。

---

## 1. 严重（P0）

### P0-1 C `sm2_raw_c1c3c2_to_der` 长度头少算 1 字节 → 堆越界写（已修复）

- 位置：`c/crossmool/src/sm2.c:489-493`（旧代码）、`:527-537`
- 成因：`der_put_len()` 在 `len >= 0x10000` 时写 5 字节（`04 83 H H L`），但调用方手写阶梯最多只算到 4 字节（`04 82 HH LL`）→ `total` 少 1 字节 → `memcpy(p, c2, c2_len)` 越界写 1 字节，同时 DER 内层长度比实际短 1（非法编码）。
- 可达性：**认证之前**。任何人提交一段 `04||X||Y||C3||C2` 且 C2 ≥ 65536 字节的 HEX，都会在 `crossmool_sm2_decrypt*` 的解码阶段触发，无需私钥、无需合法密文。
- 修复：`size_t oct_c2_hdr = 1 + der_len_size(c2_len);`（与写入端同源），并新增"写指针必须正好落在缓冲区末尾"自检，不同源时返回 `FORMAT_CONVERSION` 而不越界写。
- 回归：`c/crossmool/tests/test_all.c` 新增两条——255 字节往返（C 侧上限边界）、伪造 70 000 字节 C2 的 RAW 密文必须返回 `-3`（`ENCRYPT_DECRYPT`）而不是 `-5`（长度自检失败）。
- 验证：`test_all.exe` → **233 / 233 PASS**。

### P0-2 C / C++ 的 SM2 硬上限 255 字节，其余 6 语言无限制 → 互通契约断裂

- 位置：`c/crossmool/src/sm2.c:375`（`sm2_encrypt`）、`:669`（`sm2_decrypt`）；`cpp/crossmool/src/SM2Util.cpp:575`、`:650`
- 根因：GmSSL 的 `SM2_CIPHERTEXT` 用 `uint8_t ciphertext_size` 与 `SM2_MAX_PLAINTEXT_SIZE 255`（`c/crossmool/gmssl_install/include/gmssl/sm2.h:346-353`），加解密两侧都做 `asn1_length_le(len, 255)` 检查。
- 【实测】Python 加密 400 字节明文（HEX 密文 497 字节），C 侧 `crossmool_sm2_decrypt_bytes` 返回 **-3**，GmSSL 内部打印 `asn1_length_le: 400 <= 255 failed`；C 侧加密 70 000 字节同样返回 -3；255 字节往返正常。
- 影响：只要 C/C++ 参与，任何 >255 字节的 SM2 报文都失败——不是"功能缺失"，而是"语言 1 加密、语言 2 解密"在跨过 255 字节时直接断掉，且错误码只有 `-3 加密/解密失败`，用户无从判断是长度问题。这条直接违背"用户不用思考"的目标。
- 建议修法（推荐）：在 C 层用 GmSSL 已有原语自研 SM2 加解密，绕开 `SM2_CIPHERTEXT` 的 255 上限，并顺带删掉 DER↔RAW 双转换（P0-1 那类 bug 的温床）：
  - 加密：`sm2_fn_rand()` 取 k → `sm2_point_mul_generator(&C1, k)` → `sm2_point_mul(&S, k, Pb)` → `sm3_kdf_init/update/finish` 派生 t → `C2 = M xor t` → `C3 = SM3(x2 || M || y2)`；输出直接就是跨语言契约格式 `04||X||Y||C3||C2`。
  - 解密：解析 RAW → `sm2_point_mul(&S, d, C1)` → KDF → 异或 → 常量时间比较 C3。
  - 所需原语在 `gmssl/sm2.h:181-182,375`、`gmssl/sm3.h:79-83` 全部可用（`sm2_point_mul_generator`、`sm2_point_mul`、`sm3_kdf_*`）。
  - C++ 侧不再自己调 `sm2_encrypt`，改为复用 C 核心（或同法实现），保持单一实现源。
- 备选（若暂不改实现）：把 255 字节写成**全 8 语言统一的契约上限**并在 7 个语言里同样拒绝——但那会让现有 Java/C#/Go/… 用户能力倒退，不推荐。

---

## 2. 中等（P1）——语义分叉与静默错误

> 这一级的共同点：**不报错、但结果不同**。矩阵 64 项全绿也发现不了，因为它们不在矩阵的输入域里。

| # | 维度 | 位置 | 问题 | 影响 |
|---|---|---|---|---|
| 1 | 互通/正确性 | `c/crossmool/src/sm3.c:210-226`；`csharp/.../SM3Util.cs:62-85`；`java/.../SM3Util.java:243-263`；`python/.../sm3_util.py:61-81`；`javascript/.../SM3Util.ts:65-68` | SM3-HMAC 的**字符串 `data` 解释分三派**：C/C++/Java/JS 视 UTF-8；C#/Python 自动 hex→base64→UTF-8 嗅探；Go/Rust 视 UTF-8 | `hmac("test", key)` 在 C# / Python 里把 `"test"` 按 Base64 解成 3 字节，其余按 4 字节 UTF-8 → MAC 完全不同，且无任何提示 |
| 2 | 互通 | 同上 + `golang/crossmool/sm3.go:52-54`；`rust/crossmool/src/sm3.rs:108,121` | 空 / 纯空白 `data`：C/Java/JS 允许，C#/Go/Python/Rust 拒绝（C#/Python 用 `IsNullOrWhiteSpace`/`.strip()`） | 空消息 HMAC 是 RFC 2104 的合法用例；4 个语言却做不出来，且与另 4 个语言结果无法互验 |
| 3 | 严谨性 | `cpp/crossmool/src/SM3Util.cpp:128-140` vs `c/crossmool/src/sm3.c:210-226` | HMAC 的 **key** 策略相反：C++ 要求 key 必须是 Hex/Base64（否则 `throw std::invalid_argument`），C 接受任意 UTF-8 key，C#/Python/Rust 要求 key 为 Hex/Base64，Java/JS/Go 按 UTF-8 | 同一 `("data","mykey")` 调用：C 成功、C++ 抛异常、C# 报错 → "错误语义一致"不成立 |
| 4 | 严谨性/易用性 | `rust/crossmool/src/sm2.rs:340-365`、`:992-996`；`golang/crossmool/sm2.go`（Verify/VerifyBytes） | SM2 `verify` 失败语义：Rust 返回 `Err(...)`、**永不** `Ok(false)`；Go 返回 `(false, nil)`；Java/C#/Python/JS 返回 bool | Rust 调用方若 `unwrap()` 会把"验签不通过"当程序错误 panic；跨语言封装层无法统一成"任一语言都能直接调" |
| 5 | 安全性/严谨性 | `java/.../tool/SM2Util.java:652-657` | `verifyDecrypt` 用**调用方传入的原始字符串**验签（未做 hex 大小写归一化），且失败时 `throw new RuntimeException("SM2 verify failed: " + content)` 把**整段密文**拼进异常消息 | 大写 HEX 密文在 Java 验签失败（其他语言正常）；密文进日志属敏感数据外泄，超长消息还可能被日志系统截断/放大 |
| 6 | 互通 | `csharp/.../SM2Util.cs:74-84`；`rust/.../sm2.rs`(解析公钥)；`javascript/.../sm2KeyFormats.ts:153-162`；`python/.../sm2_util.py:166-185` | 公钥输入宽容度不一致：64 字节裸 `X‖Y` 在 Java/Go/JS/Python 接受，**C#/Rust 拒绝**；33 字节压缩点只有 Python 支持；JS 用"首字节==0x30"判定 DER，64 字节裸公钥首字节恰为 0x30 时被误判（1/256） | 同一把公钥换个编码就"这个语言能用、那个语言报密钥无效"；JS 还有 1/256 概率的随机性失败（最难排查的一类） |
| 7 | 严谨性 | `csharp/.../SM2Util.cs:151`（`1 <= d <= n-2`）、`java/.../SM2KeyUtil.java:166-170`（`1 <= d <= n-1`）、JS 无校验、Python 有校验 | 私钥标量范围不统一：C# 拒绝 `d = n-1`（合法值）；JS 完全不校验，`d = n+1` 与 `d = 1` 等价而被静默接受 | 同一私钥在 C# 报错、在 JS 被"正常"使用并签出可验证签名；掩盖密钥管理错误 |
| 8 | 易用性/互通 | `java/.../SM4Util.java`（全部 `(plaintext, key)`）vs 其余 7 语言 `(key, plaintext)`；`python/.../sm4_util.py:399-415` vs `javascript/.../SM4Util.ts:248,273,320`（GCM 第 3 位：Python `aad` / JS `iv`）；`c/crossmool/include/crossmool_sm2.h:110-112` vs `cpp/crossmool/include/SM2Util.h:54`；`golang/crossmool/sm2.go`（`Verify(content,pub,sigHex)` vs `VerifyBytes(content,sig,pubDer)`） | 同名 API 参数位序四处相反 | 位置传参即静默错配：Java 与其它语言互换 key/plaintext → 密文全错；Python 把 IV 当 AAD 传进 GCM 仍"加密成功"；把 C 的 `verify_ex` 迁到 C++ 编译期完全无感（都是 `const char*`），验签恒失败 |
| 9 | 互通 | ~~AAD 命中数：`sm4.go` 20 处、`sm4_util.py` 13、`sm4.rs` 12、`SM4Util.ts` 39 vs `crossmool_sm4.h` / `SM4Util.h` / `SM4Util.cs` / `SM4Util.java` **0 处**~~ | SM4-GCM 的 AAD 只有 4 个语言支持 | **已闭合（1.7.0 内）**：AAD 补齐到 8/8（末位可选、缺省为空、只进 Tag 不进线格式），旧函数与旧参数位置零改动；矩阵新增 `gcm_aad_kv_ok` / `gcm_aad_empty_eq_ok` / `gcm_aad_mismatch_fail_ok` 三个检查点，覆盖"互解 + 空 AAD 逐字节等价 + AAD 不一致必失败" |
| 10 | 安全性 | ~~`rust/crossmool/src/sm4.rs:187-354`（`gf128_mul`/`ghash`/`inc32`/`gcm_encrypt`/`gcm_decrypt` 手写）~~ | GCM 是自研实现而非审计过的 crate；而 GCM 正是"新系统唯一推荐模式" | **已闭合（1.7.0 内）**：`sm4.rs` 的 GHASH/CTR/长度块全部删除，改为 `aes-gcm` 的 `AesGcm<Sm4, U12>`（RustCrypto 的 AEAD 对 16 字节分组密码泛型；1.7.0 收尾时栈已升到 `aes-gcm 0.11`）。自研代码从 ~180 行降为 ~45 行纯胶水（拼 `IV‖CT‖Tag`、空 AAD、统一错误文案）；KAT、Java 交叉向量、8 语言矩阵（含 Rust 探针 64/64）全绿 |
| 11 | 严谨性/安全性 | `java/.../tool/SM4Util.java:156,204,250,293`（`encryptGcmNative/decryptGcmNative/encryptGcmJca/decryptGcmJca`） | 两套历史 GCM 栈仍公开，**只返回 Base64**（与 Hex 契约不符），并把一切异常包成 `RuntimeException("SM4 GCM … failed")` 丢失 `AEADBadTagException`；`decryptGcmJca` 返回 `String`（UTF-8） | 二进制明文被"解密成功但内容损坏"；调用方无法区分"密文被篡改"与"代码 bug"，安全事件不可观测 |
| 12 | 严谨性 | `cpp/crossmool/src/SM2Util.cpp:744-755` | 私钥既非 hex 也非 base64 时，C++ 把私钥**当 UTF-8 文本**使用；C 侧同场景返回 `KEY_INVALID` | 截断/带连字符的私钥在 C++ 被当作合法标量 → 静默生成另一把密钥，签出无人能验的签名 |
| 13 | 严谨性 | `javascript/crossmool/src/encoding.ts:43-49`（`base64ToBytes` 用 `Buffer.from(s,'base64')` 宽松解码）vs `python/.../encoding.py:69`（`validate=True`） | 非法 Base64 在 JS 被静默丢弃字符并"解码成功" | `digestFromBase64ToHex` 对错误数据出摘要；GCM 侧表现为认证失败，排查成本极高 |
| 14 | 覆盖/门禁 | `testcase/interop-150/run-matrix.mjs:260-270` | 审计当时 9 个检查点里 **0 个** 涉及 Base64、AAD、>255 字节报文、空消息 HMAC、压缩/裸公钥、`d=n-1` 私钥 | 上面第 1-9 条之所以"一直没被发现"，根因就是矩阵的输入域太窄。**1.7.0 内已扩到 14 个检查点**：+`sm4_b64_dec_ok`、+`hmac_empty_ok`、+3 个 AAD 检查点；仍缺 >255 字节报文、裸公钥、`d=n-1` 三类 |

---

## 3. 轻微（P2）

| # | 位置 | 问题 |
|---|---|---|
| 1 | `java/.../SM4Util.java:153,169,59,123,824`、`SM3Util.java:170` | 每次调用 `new java.security.SecureRandom()`，未复用实例；其余语言为全局 CSPRNG |
| 2 | `c/crossmool/src/util_string.c:69-74` | 空串 `malloc(0)`，返回 NULL 时直接报 `MEMORY_ALLOC` → 空输入（SM3 空摘要、SM2 空消息签名）在部分实现上失败 |
| 3 | `c/crossmool/src/util_base64.c:43` | 只认"带填充 + 标准字母表"，不接受无填充 / URL-safe / 含 `\t`（Go 契约要求接受无填充） |
| 4 | `java/.../SM4Util.java` `decodeGcmData` | 只校验 `length >= 12`，`length - 12` 为负时抛 `NegativeArraySizeException`，非"格式错误" |
| 5 | `c/crossmool/src/sm2.c:655,670-671` | 失败路径未 `crossmool_secure_zero(priv_bytes)`，与同文件其它路径的清理标准不一致 |
| 6 | `cpp/crossmool/src/SM2Util.cpp:730-862`（`#ifndef USE_GMSSL` 分支） | 静默伪实现仍在源码（XOR "签名"/"加密"），CMake 已 `FATAL_ERROR` 阻断；建议改成 `#error` 双保险 |
| 7 | `cpp/crossmool/src/SM2Util.cpp:355-366` | 手工解析 ECPrivateKey 未先校验 `remaining >= 2 + ver_len`，`ver_len=0xFF` 时无符号下溢 → 越界读 |
| 8 | `python/.../sm2_util.py:217-228` | SPKI 不校验曲线 OID（JS 校验 `1.2.156.10197.1.301`） |
| 9 | `python/crossmool/pyproject.toml:28` | `gmssl>=3.2.2` 无上界，且依赖私有 API（`_kg`/`one_round`/`sk`），上游改名即运行时崩 |
| 10 | `javascript/crossmool/dist/*` | 8 个产物被 git 跟踪，而 `.gitignore` 含 `dist/` |
| 11 | `c/crossmool/src/sm3.c:210-226` 注释、`cpp/crossmool/include/SM4Util.h:41-48` | 注释/参数名与实现不符（`encryptGcmString` 注释称 Base64、实为 Hex；`decryptGcmToString(..., ciphertextBase64)` 实为自动识别） |
| 12 | `python/.../sm2_util.py:524-537` vs `javascript/.../SM2Util.ts:35-36` | 解密失败信息粒度不同（Python 可区分 C1 不可用 / KDF 全零 / C3 不匹配），回显给前端即为状态泄露 |
| 13 | `cpp/crossmool/src/SM2Util.cpp:944-946` | `fromPem` 未校验 END ≥ BEGIN（`substr` 抛 `out_of_range`），`::isspace(char)` 传负值 UB |

---

## 4. 建议修复顺序

1. **P0-2 SM2 长度上限**（C/C++ 自研加解密）——直接决定"互通"是否成立，且能一并消灭 DER 双转换。
2. **P1-1/2/3 SM3-HMAC 三件套**（data 解释、空消息、key 策略）——统一成"字符串即 UTF-8、空消息合法、key 支持 UTF-8/Hex/Base64 显式前缀"，并在 8 语言加同一组 KAT 向量。
3. **P1-14 矩阵扩容**——先把门禁修好，否则修完还会重新分叉：新增 Base64 往返、AAD（**已在 1.7.0 收尾时全量落地，8/8 语言 + 3 个检查点，见 §6.1**）、1 KB / 64 KB 大报文、空消息 HMAC、裸 64 字节公钥、`d=n-1` 私钥、错误语义（验签失败必须是"false/错误码"而非异常/`Err`）。
4. **P1-8 参数位序**——用一张"唯一签名表"钉死（`key, data` 顺序、GCM `(key, iv, aad, data)`），Java/C++/Go/Python 反向兼容重载标 `@Deprecated` 逐步收敛。
5. **P1-5/6/7/11/12/13 + P2**——按语言逐个收敛。
6. ~~**P1-10 Rust GCM**——联网后替换为审计实现~~：**已在 1.7.0 内闭合**，改为 `aes-gcm` 的泛型 AEAD（`AesGcm<Sm4, U12>`，现为 0.11），自研 GHASH/CTR 全部删除。

---

## 5. 待核实（未计入上表）

> **结论已闭（2026-12-27，同批验证）**，逐条见 §6.4.5。

- `sm-crypto-v2` 的 `doVerifySignature` 是否缺 `1 <= r,s < n` 校验（若缺，`(r, s+n)` 可通过验签 → 签名可延展）。需要在 `javascript/crossmool` 下写一个最小复现用例实测。
- GmSSL `sm2_point_mul` 对 `P` 为无穷远点（`C1` 非法）的返回语义，决定 P0-2 自研解密需要补多少前置校验。
- C `sm2.c:1292-1320` PEM `type` 为 NULL 时是否解引用；C `export_private_key_pem` 与 `import_private_key_pem` 的编码路径是否对称。
- Python/JS 在无 `globalThis.crypto` 运行时（Node 18- 或某些嵌入式）的 RNG 就绪性问题。

---

## 6. 处置记录（1.7.0，2026-12-27）

### 6.1 已修并已验证

| 项 | 处置 | 证据 |
| --- | --- | --- |
| P0-2 SM2 自研（C/C++ 依赖 GmSSL 的签名/解密路径） | C 与 C++ 共用自研 GM/T 0003.4 实现，移除该路径对 GmSSL 的依赖 | C 249、C++ 135 全绿；矩阵 64/64 |
| 私钥标量上界 | 8 语言统一 `1 ≤ d ≤ n-2`（含 PKCS#8/PEM 路径） | 各语言单测 + 矩阵 |
| `verify*` 语义 | 非法/截断/全零签名 = 验证失败（`false` / `Ok(false)`），不抛异常 | Rust/其余 7 语言单测 |
| 字符串密钥 UTF-8 兜底 | C++ 6 处 `stringToBytes` 兜底改为抛参数错误；SM2 密钥/签名只接受 Hex/Base64 | C++ 135 全绿 |
| SM4-GCM 参数顺序 | 8 语言统一 `(key, data, iv, toBase64, aad)`；JS `aad` 占第 5 位、非 `Uint8Array` 抛 `TypeError` | 各语言单测 + 矩阵 |
| JS Base64 解码宽松 | 改为严格校验（非法字符/错位填充报错，无填充仍接受），新增 2 个负向用例 | JS 104 全绿 |
| **C# 参考文档转义** | System.Text.Json 默认把 `+` 转义成 `\u002B`，C/C++ 探针按字节读取时拿到错误串 → 关闭该转义（`UnsafeRelaxedJsonEscaping`） | 修复前矩阵 3 组合失败，修复后 64/64 |
| 矩阵检查点 9 → 11 | 新增 `hmac_empty_ok`（空报文 HMAC-SM3 逐字节比对）、`sm4_b64_dec_ok`（解对端 Base64 GCM 记录） | `testcase/interop-150/matrix.md` |
| **SM4-GCM AAD 全量落地（P1-9 闭合）** | 8/8 语言新增末位可选 `aad`（C 6 个入口、C++ 4、C# 11 个重载、Go 5、Java 10 个重载、JS 9、Python 4+4、Rust 12）；旧函数零删除、参数位置零移动；`aad` 只进 Tag 不进线格式；空 AAD 输出与旧接口逐字节相同；AAD 不一致 8 门一致地认证失败、绝不返回明文 | 各语言单测（C +19、C++ +10、C# +13、Go +8、Java +6、JS +23、Python +11、Rust +6）；矩阵新增 `gcm_aad_kv_ok` / `gcm_aad_empty_eq_ok` / `gcm_aad_mismatch_fail_ok` |
| 矩阵检查点 11 → 14 | 上述 3 个 AAD 检查点接入 8 个探针 | `testcase/interop-150/matrix.md` |

### 6.2 明确不做 / 已反转的结论（有结论，不是遗漏）

- ~~**AAD 不进跨语言线格式契约**~~ → **已在 1.7.0 内反转并全量落地**（原结论是"只给 Go/JS/Python 补不对称的 aad 更糟"，用户裁决为"要么 8 门都有，要么都没有"，故选全量）：
  - **8 种语言全部**支持可选 AAD，`aad` 一律是**末位可选参数**，缺省/NULL/空数组 = "无 AAD"；函数名 `*_aad` / `*WithAad` / `*AAD`，旧函数与旧重载**一个不删、参数位置不动**，只是把 `aad` 为空的情形委托给 AAD 实现。
  - **线格式不变**：AAD 只进 Tag，不进记录。SM4-GCM 仍是 `Hex|Base64(IV[12] ‖ 密文 ‖ Tag[16])`，CBC 仍是 `Hex(IV ‖ 密文)`，ECB 仍是 `Hex(密文)`；CBC/ECB 不开 AAD。
  - **互通前提从"无条件"变成一条可陈述条件**：双方 AAD 相同（都不传 = 双方都空）。满足条件时 8 语言互解；不满足时**必须认证失败**，8 门一致（不许静默当空 AAD 解出明文，也不许解出错误明文）。
  - **向后兼容是硬断言**：`aad` 为空时输出与 1.7.0 旧接口**逐字节相同**，老密文可被新接口解、新空 AAD 密文可被老接口解，8 门均有 `empty aad equals no aad` 类单测（字符串相等断言，不是"语义等价"）。
  - 因此"同一份报文处处可解"仍然成立，只是前提要写明：**报文 + 双方约定的 AAD**。不需要 AAD 的场景零改动。
- **CBC/ECB 不做任何增强**（不加 HMAC 包装、不做模式自动识别）：它们只为兼容老系统存在，已在 API 层废弃；增强等于鼓励继续使用。
- **大整数私钥无法擦除**：`BigInteger`/`BigUint` 语义决定，文档写明，不假装做了零化。

### 6.3 已知不对称（记录在案，后续版本处理）

- ~~C 只有 `crossmool_sm4_encrypt_gcm_base64`（随机 IV），没有固定 IV 版本~~ → **已闭合**：新增 `crossmool_sm4_encrypt_gcm_base64_iv`，与 `..._hex_iv` 对称，并有"Hex 与 Base64 编码同一记录"的对称性断言。
- **C# 托管堆上的密钥材料不做 `ZeroMemory` 清零**：`byte[]` 生命周期不受库控制，托管 GC 可能复制对象，宣称"已擦除"是假承诺。文档写明；这与"大整数私钥无法擦除"的处理口径一致。<br>（C# `SecureRandom` 实为 `static readonly` 单例，审计表 P2-1 的"C# 每次新建"一说不成立，属误判，已在此更正。）

### 6.4 追加批次：残余 P1 / P2 收敛（同 1.7.0，2026-12-27 第二波）

第二波不再改线格式，只收敛"静默不一致 / 错误语义 / 未定义行为"三类。

#### 6.4.1 语义分叉（P1 剩余）

| # | 位置 | 处置 |
|---|---|---|
| P1-6 | JS `sm2KeyFormats.ts` | 公钥形态按长度 + 结构分类，弃用"首字节 == 0x30"启发式；DER 解析补 `eof()` 收尾；消除 1/256 随机失败。Rust 裸 64 字节公钥复核为已支持（`sm2.rs:1089` 用例）。 |
| P1-10 | Rust `sm4.rs` | 删除自研 `gf128_mul`/`ghash`/`inc32`/`gcm_encrypt`/`gcm_decrypt`（~180 行），改为 `aes-gcm` 0.11 的 `AesGcm<Sm4, U12>`：GCM 语义（CTR、GHASH、`len(A)‖len(C)` 长度块、Tag 比较）全部由 RustCrypto 提供，只留 `IV‖CT‖Tag` 拼装与空 AAD 的胶水。依赖从 `Cargo.toml` 显式声明，`cargo test`（42+3+2）与 8 语言矩阵（Rust 探针 64/64）复验通过。 |
| P1-7 | JS `sm2KeyFormats.ts:285` | 私钥标量统一 `1 ≤ d ≤ n-2`，越界抛参数错误（此前 `d=n-1` 可建钥但永远无法签名）。 |
| §5-① | JS `SM2Util.ts:175-199,379` | 实测确认 `sm-crypto-v2` 无 `1 ≤ r,s < n` 校验，且越界输入行为不统一（`(r,s+n)` 抛异常、`(r+n,s)` 返回 false）。crossmool 入口自行拆 DER 校验范围，越界返回 `false` 不抛。 |
| P1-11 | Java `SM4Util` | 两套历史 GCM 栈 `@Deprecated`；认证失败保留 `AEADBadTagException` 作为 cause；新增 `decryptGcm(byte[],String)`、`decryptGcmJcaToBytes(byte[],String)`；UTF-8 String 出口在 Javadoc 声明适用范围。 |
| P1-5 | Java `SM2Util` | `verifyDecrypt` 验签前 Hex 大小写归一化（Base64 原样），失败消息固定且不含密文。 |
| P2-12 | JS + Python | 解密失败文案统一为 `SM2 decrypt failed: invalid ciphertext or wrong key`，关闭解密阶段 oracle；原因保留在 `cause`/`__cause__`。 |

#### 6.4.2 未定义行为与越界（P2）

- C `util_string.c` 空串不再依赖 `malloc(0)`；C `util_base64.c` 解码按 RFC 4648 支持免填充 / URL-safe / 首尾空白，内部非法字符一律报错（`is_base64_string` 仍严格，防止明文密钥被误判为 Base64）。
- C `sm2.c` 私钥缓冲区失败路径补 `crossmool_secure_zero`；PEM 辅助函数补 NULL 入参防御。
- C++ `SM2Util.cpp` 删除无 GmSSL 的 XOR 伪实现，改编译期 `#error`（8 处）；ECPrivateKey 解析补 `ver_len` 边界（原 `0xFF` 下溢越界读）；`fromPem` 校验 END ≥ BEGIN，`::isspace(char)` 改 `unsigned char`。
- Java `decodeGcmData` 最短长度按 `IV+Tag = 28` 校验，抛语义化 `IllegalArgumentException`。

#### 6.4.3 随机源（P2 + §5-④）

- Java 4 处调用点 `new SecureRandom()` 收口为进程内单一 CSPRNG 常量。
- JS 新增 `assertCsprngAvailable()`：无 CSPRNG 时拒绝生成密钥/nonce，不再静默借用依赖内部路径。
- Python 复核：私钥与 `k` 走 `secrets.randbelow`，未使用 gmssl 的 Mersenne Twister 公开入口（固定 `randbelow` 后私钥/密文/签名可预测，反证来源正确）。

#### 6.4.4 依赖与打包（P2）

- Python `gmssl>=3.2.2,<4` 封顶 + `_gmssl_compat.py` 导入期闸门，私有 API 缺失时点名报错。
- Python SPKI 校验算法 OID + 曲线 OID，并拒绝尾随字节。
- `.gitignore` 增加 `!javascript/crossmool/dist/` 与说明：dist 是随包发布的产物，故意入库；不是"该清理的构建垃圾"。
- 删除仓库根 0 字节残留文件 `interop_java.java`。
- Rust 依赖栈整体升级到 `cipher 0.5` 谱系（第三批，仍属 1.7.0）：`sm2 0.14`（自带 `pke`）/ `sm3 0.5` / `sm4 0.6` / `cbc 0.2` / `ecb 0.2` / `aes-gcm 0.11`，只保留一份 `cipher`，不再两代 trait 并存。`Cargo.toml` 打开 `cbc`/`ecb` 的 `block-padding` 与 `zeroize`（密钥与中间态用完即清），并声明 `rust-version = "1.87"`。
- 随之删除 Rust 侧最后两处自研密码学：SM2 PKE（KDF + C1C3C2 组装 + C3 校验 + 点乘，改走 `pke::EncryptingKey`/`DecryptingKey`，`Mode::C1C3C2`）与 CBC/ECB 的 XOR 链 + PKCS#7 填充校验（改走 `cbc`/`ecb` + `cipher::block_padding::Pkcs7`）。随机源从 `rand 0.8` 的 `OsRng` 改为 `getrandom 0.4` 的 `SysRng`（`rand_core::UnwrapErr` 转不可失败 RNG）。
- 只拉必要实现：`aes-gcm` 关默认特性只留 `alloc`+`zeroize`，不引入它自带的 AES 与随机源；`cbc`/`ecb` 关默认特性按需开 `alloc`/`block-padding`/`zeroize`。
- 等价性证据：`cargo test` 42+3+2 全绿（Java 交叉向量、GCM 固定 IV 向量、CBC/ECB 固定 key+IV KAT、PKCS#7 边界、97 字节旧密文），`clippy --all-targets` 零告警，互通矩阵 64/64 且"固定 key+IV 下 8 实现 CBC/ECB 密文逐字节相等"仍通过。Rust 侧的依赖分工现在是"基础算法全部来自 crate，本 crate 只做线格式与易用层"，并且**已无任何自研原语**。

#### 6.4.5 §5 待核实四项：全部闭项

| 问题 | 结论 | 依据 |
|---|---|---|
| `sm-crypto-v2` 缺 `1 ≤ r,s < n` | **确为缺陷**（且行为不统一） | 手工构造 DER 喂依赖：`(r,s+n)` 抛 `invalid scalar`、`(r+n,s)` 返回 false、`(0,s)` 抛异常；已在 crossmool 入口兜住 |
| GmSSL `sm2_point_mul` 无穷远点语义 | 已在 P0-2 自研路径内消化：解密前校验 C1 为曲线点且非无穷远，非法即失败 | C/C++ 自研 SM2 路径 + 8 语言 `sm2_dec_ok` 检查点 |
| C PEM `type == NULL` / 导入导出对称性 | **公共 API 不可达**（静态辅助函数，调用点全为字面量）；导入导出**对称**（PKCS#8 PrivateKeyInfo ↔ 同标记 `"PRIVATE KEY"`，SPKI ↔ `"PUBLIC KEY"`）。已补防御性 NULL 校验 | `sm2.c:1332-1335,1378-1380,1491-1512,1540-1567` |
| Python/JS 无 CSPRNG 时的 RNG 就绪性 | Python 无风险（`secrets`）；JS 依赖本身安全但旧代码会静默降级 → 已改为**缺失即明确报错** | `SM2Util.ts:201-234`；Python `TestCsprngSource` 5 例 |

#### 6.4.6 门禁漏检（本轮新发现）

`check-version.mjs` 只扫版本声明，导致 Go 测试里硬编码的 `"1.6.0"` 断言在版本升到 1.7.0 后静默腐烂（`go test` 失败直到手工跑才暴露）。现已追加**发布字面量扫描**：8 语言测试目录 + `testcase/interop-150` 的非注释行中任何 `"x.y.z"` 必须等于 `VERSION`；并用"改回 1.6.0 → 门禁报错 → 改回"证明其有效。

## 7. 附注

- §5 四项待核实已全部闭项（见 6.4.5），无遗留。
- 矩阵脚本自身的两个假阴性源已修（`testcase/interop-150/run-matrix.mjs`）：Rust 探针原先每组合都走 `cargo run`，冷构建可能超出 300 s spawn 超时，表现为 "exit null" 的假失败（本轮实测出现过 2 次，重跑即 64/64）；现状是先在 `prepare()` 里 `cargo build` 一次预热并直接调用 `target/debug/probe`，Rust 探针超时放宽到 900 s，且失败行会打印 spawn 错误信息，不再只剩一个 `null`。
- 台账已清空：C 的 Base64+固定 IV API 已补齐（6.3）；C# `SecureRandom` 本已是单例（审计误判，已更正）；Rust GCM 已改为 `aes-gcm`（P1-10 闭合）；仅剩 C# 托管内存不做清零（明确不做，理由见 6.3）。
- 最终计数：C 302、C++ 142、C# 129、Java 85、JS 112、Python 103、Rust 42+3+2、Go ok；矩阵 64/64（11 检查点）；版本门禁 15 声明 + 发布字面量扫描；API 漂移 8 语言 + 2 文档。
