# Crossmool Java SM2 raw hex 密钥自洽性缺陷修复报告

- 仓库：`G:\workspaces\git\corssmool\crossmool`（Java 模块 `java\crossmool`）
- 分支：`fix/sm2-hex-key-normalize`（基于 `main` @ `58b949b`）
- 提交：`135d9c6`（Java 缺陷修复）、`f24d0c0`（Go/Python 同类缺陷修复 + 全部发布清单版本对齐 1.4.1）；两次均未 push、未 deploy、未发布
- 结论：**已修复**。修复后 `generateKeyPairHex()` 产出的密钥可被同库 `signToHex` / `verify` / `encrypt` / `decrypt` 全链路自洽使用，3000 组随机密钥 0 失败；已发布的跨语言格式契约（公钥 X.509 DER、私钥 PKCS#8 DER、密文 C1C3C2、默认曲线 sm2p256v1）零变更。

---

## 1. 结论摘要

| 项目 | 结果 |
|---|---|
| 缺陷是否可复现 | ✅ 可复现，且**确定性**（非偶发环境问题） |
| 缺陷命中概率 | 约 **1/256** 个新生成密钥对（实测 3000 组中 10 组失败，0.33%） |
| 根因类别 | 密钥格式判别用「首个字节 == 0x30」区分 raw 与 DER，**与数据取值冲突** |
| 修复位置 | `SM2KeyUtil`（判别 + 归一化）、`SM2Util`（解析入口统一切换为归一化入口） |
| 公共 API 破坏性变更 | 无（仅放宽接受的输入；生成/导出格式不变） |
| 全量测试 | Tests run: **32**, Failures: **0**, Errors: **0**, Skipped: **0** |
| 同类缺陷跨语言复核 | Java/Go/Python **已修**（32 / ok / 23 例全绿）；Rust/C#/JS **已定位未修**；C/C++/C **静态审阅未见**（未编译未执行）。详见 §8 |

> 需要澄清一个前提：`main` @ `58b949b` 已修复 1.3.1 的「Java 生成 DER 密钥、其余 7 语言用 raw 密钥」主干问题（见 `userdoc/1.4.0-release-notes.md`）。本次修复的是该提交后**仍然残留**的确定性判别缺陷——它使 raw 私钥以约 1/256 的概率被当 PKCS#8 DER 解析，因此“同库自产密钥 → 同库签名”在最坏情况下表现为随机失败，属于典型的概率型库内 bug。

---

## 2. 缺陷现象与复现

### 2.1 现象

| 输入 | 表现 |
|---|---|
| `generateKeyPairHex()` 私钥 hex（64 字符，首字节恰为 `0x30`） | `signToHex(...)` 抛 `RuntimeException: Convert the privateKeyBytes to java.security.PrivateKey failed.` |
| 同上私钥 | `encrypt(...)` 正常，`decrypt(cipher, priv)` 抛同一异常 |
| 同库公钥 hex 去掉 `04` 前缀（128 字符 X‖Y） | `verify(...)` 抛 `IllegalArgumentException: Unrecognized SM2 public key format (expected X.509 DER 0x30 or raw SEC1 0x04)` |

### 2.2 复现方式

原始复现用临时 JUnit 用例（修复验证后已删除，等价断言已固化进新增的 `SM2HexKeySelfConsistencyTest`）：

```powershell
cd G:\workspaces\git\corssmool\crossmool\java\crossmool
$env:JAVA_HOME='H:\Programs\Java\jdk-21.0.1+12'
& 'G:\workspaces\maven\apache-maven-3.9.9\bin\mvn.cmd' -B -Dtest=SM2HexKeySelfConsistencyTest test
```

修复前（把源码 `git stash push` 掉修复、保留用例）的真实 Surefire 输出原文：

```
[ERROR] Tests run: 3, Failures: 0, Errors: 3, Skipped: 0, Time elapsed: 1.379 s <<< FAILURE! -- in cc.iili.tools.crossmool.tool.ZRedReproTest
[ERROR] cc.iili.tools.crossmool.tool.ZRedReproTest.rawScalarStartingWith0x30 -- Time elapsed: 0.456 s <<< ERROR!
java.lang.RuntimeException: Convert the privateKeyBytes to java.security.PrivateKey failed.
Caused by: java.security.spec.InvalidKeySpecException: encoded key spec not recognized: failed to construct sequence from byte[]: long form definite-length more than 31 bits
[ERROR] cc.iili.tools.crossmool.tool.ZRedReproTest.generatedKeyPairsAreSelfConsistent -- Time elapsed: 0.892 s <<< ERROR!
java.lang.RuntimeException: Convert the privateKeyBytes to java.security.PrivateKey failed.
Caused by: java.security.spec.InvalidKeySpecException: encoded key spec not recognized: failed to construct sequence from byte[]: long form definite-length more than 31 bits
[ERROR] cc.iili.tools.crossmool.tool.ZRedReproTest.unprefixedPublicKey -- Time elapsed: 0.005 s <<< ERROR!
java.lang.IllegalArgumentException: Unrecognized SM2 public key format (expected X.509 DER 0x30 or raw SEC1 0x04)
[ERROR] Tests run: 3, Failures: 0, Errors: 3
```

### 2.3 定量测量（同一构建，修复前 vs 修复后）

| 场景 | 修复前 | 修复后 |
|---|---|---|
| 连续生成 3000 组 `generateKeyPairHex()` 并做 sign/verify/encrypt/decrypt | **10 组失败**（全部为首字节 `0x30` 的私钥；样例 `30671743…a1d19a716d`、`30da2b70…f2c08618`） | **0 组失败** |
| 构造首字节 `0x30` 的合法 raw 标量（等价于 keygen 输出形态） | 每次必抛上述 `RuntimeException` | 签名/验签/加解密全部通过 |
| 128 hex 无前缀公钥（X‖Y） | 抛 `IllegalArgumentException` | 验签通过 |

> API 更正：本库 Java 侧**不存在** `verifyFromHex(...)` 方法；验签入口是同签名族 `verify(String content, String publicKey, String signature[, ...])`（`SM2Util.java:508`）。本报告按实际 API 记录，未虚构方法名。

---

## 3. 根因（文件:行号 + 代码片段）

缺陷代码来自 `main` @ `58b949b`。

### 3.1 主因：raw 标量与 DER 的判别条件与数据取值冲突

`java/crossmool/src/main/java/cc/iili/tools/crossmool/util/SM2KeyUtil.java:101-103`：

```java
/** True if the bytes are a raw 32-byte SM2 private scalar (ASN.1 SEQUENCE starts with 0x30). */
public static boolean isRawPrivateKey(byte[] bytes) {
    return bytes != null && bytes.length == RAW_PRIVATE_KEY_LENGTH && bytes[0] != 0x30;
}
```

判定把「DER SEQUENCE tag = 0x30」当成了区分条件，于是任何首字节为 `0x30` 的 32 字节 raw 标量（`d ∈ [0x30…, 0x30…]`，约 1/256 的密钥）被判为“不是 raw”。

### 3.2 传导：被误判后落入 PKCS#8 分支

`SM2KeyUtil.java:243-247`（修复前）：

```java
if (isRawPrivateKey(privateKeyBytes)) {
    return convertRawBytesToECPrivateKeyParameters(privateKeyBytes);
}
if (privateKeyBytes[0] != 0x30) {
    throw new IllegalArgumentException("Unrecognized SM2 private key format ...");
}
PrivateKey privateKey = convertPKCS8BytesToPrivateKey(privateKeyBytes); // ← 32 字节标量送进 PKCS#8 解析
```

首字节恰为 `0x30` 时 `isRawPrivateKey` 返回 false，而 `privateKeyBytes[0] != 0x30` 也为 false，于是控制流直接进入 PKCS#8 解析；`KeyFactory.generatePrivate` 在 `SM2KeyUtil.java:254-255` 抛：

```java
throw new RuntimeException("Convert the privateKeyBytes to java.security.PrivateKey failed.", e);
```

对应底层 `InvalidKeySpecException: … failed to construct sequence from byte[]: long form definite-length more than 31 bits`——**证明 32 字节标量的第 2 个字节被当成 DER 长度字段解析**，与根因描述完全吻合。

### 3.3 调用链（修复前）

| 步骤 | 位置 | 行为 |
|---|---|---|
| 1 | `SM2Util.java:421` `signToHex` → `sign(...)` | 私钥字符串 |
| 2 | `SM2Util.java:421` `signToHex` → `:408` `sign(String, String, String, Charset)` → `SM2KeyUtil.convertStringToBytes(privateKey)`（hex/Base64/PEM 自动识别） | 得到 32 字节 raw |
| 3 | `SM2Util.java:355` `SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(signKeyBytes)` | **无格式归一化**，直接进判别 |
| 4 | `SM2KeyUtil.java:102-103` → `:247` → `:254` | 误判 + 抛 `RuntimeException` |

加密/解密同构：`SM2Util.java:164/168` 分别直达 `convertX509BytesToECPublicKeyParameters` / `convertPKCS8BytesToECPrivateKeyParameters`，同样绕过了任何归一化层。

### 3.4 次因：无前缀 raw 公钥被一刀切拒绝

`SM2KeyUtil.java:93-98`（修复前）只认 65B `04‖X‖Y` 与 33B 压缩点；`SM2KeyUtil.java:196-197` 对剩余输入：

```java
if (publicKeyBytes[0] != 0x30) {
    throw new IllegalArgumentException("Unrecognized SM2 public key format (expected X.509 DER 0x30 or raw SEC1 0x04)");
}
```

64 字节 `X‖Y`（128 hex，8 语言实现里常见的省略 `04` 写法）既非 65/33 字节、首字节也不是 `0x30`，因此被拒绝——这是“公钥带不带 04 前缀”跨语言互换时的实际断点。

---

## 4. 修复方案与影响面

### 4.1 设计原则

1. **长度定分支，标签定细节**：格式判别只用长度（32B=标量、33/64/65B=点、其它且首字节 0x30=DER），不再用首字节取值做互斥判断。
2. **单一归一化入口**：所有 SM2 运算在解析入口统一归一到 canonical raw（公钥 65B `04‖X‖Y`，私钥 32B 大端标量），DER 仅在入口处被解析一次。
3. **不放宽校验**：归一化后仍做曲线校验（点在曲线上、非无穷远）与标量范围校验（`1 ≤ d ≤ n-1`），非法密钥照旧拒绝。

### 4.2 归一化矩阵（修复后实际行为）

| 输入形态 | 公钥 | 私钥 |
|---|---|---|
| raw hex / Base64（65B `04‖X‖Y` / 32B 标量） | ✅ → 65B canonical | ✅ → 32B canonical |
| 无前缀 raw hex（64B `X‖Y`，128 hex） | ✅ 补 `04` 后解码 | n/a（32B 即标量） |
| 压缩点（33B `02/03‖X`） | ✅ 解压为 65B | n/a |
| X.509 SubjectPublicKeyInfo DER（hex/Base64/PEM） | ✅ 解析为 65B | n/a |
| PKCS#8 PrivateKeyInfo DER（hex/Base64/PEM） | n/a | ✅ 解析为 32B |
| 非法/越界密钥 | ❌ `IllegalArgumentException`（保留） | ❌ `IllegalArgumentException` / `RuntimeException`（保留） |

### 4.3 代码改动（修复后行号）

| 文件 | 位置 | 改动 |
|---|---|---|
| `util/SM2KeyUtil.java` | `:39` | 新增 `RAW_PUBLIC_KEY_COORDINATE_LENGTH = 64` |
| `util/SM2KeyUtil.java` | `:102-109` | `isRawPublicKey` 增补 64B `X‖Y`；注释明确「长度决定分支，坐标可任意取值」 |
| `util/SM2KeyUtil.java` | `:118-120` | `isRawPrivateKey` 改为**仅按长度**判定，移除 `bytes[0] != 0x30` |
| `util/SM2KeyUtil.java` | `:127-149` | `convertRawBytesToECPublicKeyParameters` 支持 64B → 补 `04` 前缀；仍校验 on-curve/非无穷远 |
| `util/SM2KeyUtil.java` | `:214-241` | 新增 `normalizePublicKeyBytes` / `parsePublicKeyParameters(byte[]|String)` 归一化入口 |
| `util/SM2KeyUtil.java` | `:246-273` | 新增 `normalizePrivateKeyBytes` / `parsePrivateKeyParameters(byte[]|String)` 归一化入口 |
| `tool/SM2Util.java` | `:166,170` | `getSM2Engine` 改用 `parsePublicKeyParameters` / `parsePrivateKeyParameters` |
| `tool/SM2Util.java` | `:358,363` | `getSM2Signer` 同上 |
| `test/.../SM2HexKeySelfConsistencyTest.java` | 新增 | 8 个用例（见 §5.2） |

原 `convertX509BytesTo…` / `convertPKCS8BytesTo…` 方法保留（`SM2KeyUtil.java:278`、`:328`），签名与语义不变，向后兼容；归一化函数在其之上组合。

### 4.4 影响面与兼容性

| 维度 | 结论 |
|---|---|
| 公共 API 签名 | 无删除、无改签名；新增 6 个 `public static` 归一化方法（纯增量） |
| 行为变化 | ① 首字节 `0x30` 的 raw 私钥由「抛异常」变为「正常使用」（bug fix）；② 64B 无前缀公钥由「拒绝」变为「接受」；③ 其余输入行为与异常类型不变 |
| 密钥生成格式 | 不变：`generateKeyPairHex()` 130 hex 公钥 + 64 hex 私钥（与其余 7 语言一致） |
| DER 导出 | 不变：`generateKeyPairDerHex()` / `generateKeyPairDerBase64()` 未改 |
| 密文语义 | 不变：`SM2Engine.Mode.C1C3C2`，`SM2Util.java:163` |
| 曲线参数 | 不变：`sm2p256v1`（`SM2Constant.java:4`） |
| 异常契约 | 不吞异常；越界/非法密钥仍抛 `IllegalArgumentException`（`RuntimeException` 子类），与修复前一致 |
| Maven 依赖 / `pom.xml` | 零改动（未新增依赖、未改版本号 1.4.0） |

---

## 5. 测试结果（真实执行）

### 5.1 Surefire 汇总（`mvn -B test`，修复后，原文）

```
[INFO] Running cc.iili.tools.crossmool.tool.SM2HexKeySelfConsistencyTest
[INFO] Tests run: 8, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1.858 s -- in cc.iili.tools.crossmool.tool.SM2HexKeySelfConsistencyTest
[INFO] Running cc.iili.tools.crossmool.tool.SM2KeyFormatInteropTest
[INFO] Tests run: 9, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 0.079 s -- in cc.iili.tools.crossmool.tool.SM2KeyFormatInteropTest
[INFO] Running cc.iili.tools.crossmool.tool.SM3UtilTest
[INFO] Tests run: 2, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 0.003 s -- in cc.iili.tools.crossmool.tool.SM3UtilTest
[INFO] Running cc.iili.tools.crossmool.tool.SM4UtilTest
[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 0.007 s -- in cc.iili.tools.crossmool.tool.SM4UtilTest
[INFO] Running cc.iili.tools.crossmool.util.SM2UtilTest
[INFO] Tests run: 6, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 0.017 s -- in cc.iili.tools.crossmool.util.SM2UtilTest
[INFO] Tests run: 32, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

同时执行了题目要求的静默命令 `mvn -B -q test`，退出码 0（`-q` 模式仅打印被测系统自身的预期负向日志 `SM2 decrypt error: invalid cipher text`，来自篡改密文用例）。

### 5.2 新增用例清单（`SM2HexKeySelfConsistencyTest`，8 个）

| # | 用例 | 断言要点 |
|---|---|---|
| 1 | `generatedHexKeyPairSignsAndVerifies` | 自产 hex 密钥 → `signToHex` → `verify` 通过 |
| 2 | `repeatedGeneratedKeyPairsStaySelfConsistent` | 300 轮生成 + 签名/验签 + 加解密，覆盖 1/256 概率分支 |
| 3 | `rawPrivateScalarStartingWithSequenceTagByteIsAccepted` | **确定性**复现原缺陷：首字节 `0x30` 的合法标量必须可签/验/解 |
| 4 | `tamperedSignatureOrContentFailsVerification` | 签名翻转 1 字节 → 验签 false；内容篡改 → 验签 false |
| 5 | `encryptionRoundTripsAndTamperedCiphertextFails` | 加密→解密回原文；密文末字节篡改 → 抛异常（C3 完整性） |
| 6 | `derAndRawFormsOfTheSameKeyAreInterchangeable` | 同一密钥的 DER 与 raw 互转后归一化一致；raw 私钥配 DER 公钥、DER 私钥配 raw 公钥均可签验/加解密；异对密钥验签 false |
| 7 | `unprefixedAndBase64FormsAreAccepted` | 128 hex 无前缀公钥、raw Base64 公私钥、raw 私钥以 Base64 传入、PEM 公私钥均可用 |
| 8 | `invalidRawKeysAreStillRejected` | 全零标量、全零公钥点、长度 2 字节、非法密文仍抛异常（未吞异常） |

### 5.3 保留并跑通的既有用例

| 用例类 | 结果 |
|---|---|
| `SM2UtilTest` | 6/6 通过（未修改） |
| `SM2KeyFormatInteropTest` | 9/9 通过（未修改，含权威 8 语言 raw 互通向量、DER 闭环、压缩公钥、PEM、非法密钥拒绝） |
| `SM3UtilTest` / `SM4UtilTest` | 2/2、7/7 通过（未修改） |

---

## 6. 分支与提交

| 项目 | 值 |
|---|---|
| 分支 | `fix/sm2-hex-key-normalize`（从 `main` @ `58b949b` 切出） |
| 提交 1 | `135d9c6` — `fix(java/sm2): normalize key formats so raw hex key pairs are self-consistent`（3 files changed, 285 insertions(+), 13 deletions(-)） |
| 提交 2 | `f24d0c0` — `fix(go,python): dispatch sm2 key and signature formats by length, not by 0x30`（12 files changed, 434 insertions(+), 34 deletions(-)） |
| 提交后工作区 | 仅剩未跟踪的本报告文件 `java/crossmool/fix-report-sm2-hex-key.md` |
| 未执行 | 未 `git push`、未 `mvn deploy`、未 `npm publish`、未 `twine upload`、未 `cargo publish` |

---

## 7. 未做项与残留风险

| # | 项 | 状态 | 说明 |
|---|---|---|---|
| 1 | 其余 7 语言是否存在同类缺陷 | **部分闭环**：Go/Python/Rust/C#/JS 已定位；C/C++/C 仅静态审阅 | 详见 §8。Go、Python 本轮**已修**；Rust/C#/JS 已定位同类判别但按任务边界**只记录不改**；C/C++/C 未编译未执行，仅静态阅读 |
| 2 | 跨语言实机联动复测（Java 新密钥 → 其他语言验签/解密） | **未验证** | 本轮分别执行 Java / Go / Python 各自全量测试套件，未做三语言之间的进程级联调（无跨语言 fixture 重新生成） |
| 3 | `mvn deploy` / Maven Central 发版 | **未执行** | 按任务要求由用户决定；本轮仅把清单版本对齐到 1.4.1，未发布 |
| 4 | hex / Base64 自动识别歧义 | **残留（已知、未改）** | `HexUtil.isHexString` 优先 hex；若某个 Base64 串恰好全为 `[0-9a-fA-F]` 且长度为偶数，会被误判为 hex。概率极低，属自动识别固有歧义，改动会破坏既有契约，故不动 |
| 5 | 无前缀 raw 公钥的**误接受**风险 | **残留（低）** | 任意 64 字节串现在会先补 `04` 再解码；非法点仍会被曲线校验拒绝，但错误信息从“格式不识别”变为“点不合法”，属可接受的诊断信息变化（Go/Python 本轮同构处理，语义一致） |
| 6 | PEM 内的 raw（非 DER）密钥 | **未支持** | PEM 按 DER body 解析；`-----BEGIN ...-----` 包裹 raw 标量不在本次契约内 |
| 7 | 64 字节与 DER 签名的长度歧义（Python） | **残留（可忽略）** | Python `verify` 现按长度优先：64 字节一律视为 raw `r‖s`。理论上存在“总长恰为 64 字节的 DER 签名”被当作 raw 的可能，但要求 `r`、`s` 都小于 2^232（各约 2^-46 量级概率），实测 4000 次签名未出现，且 Java/Go 不接受 raw 签名，故按长度优先更安全（若改用 tag 优先则首字节 `0x30` 的 raw 签名会被误解析，正是本次要修的缺陷） |
| 8 | 报告文件本身未纳入提交 | 说明 | 为满足“一次提交 + commit hash 自洽”，报告在两次提交后生成/更新并留在工作区（`java/crossmool/fix-report-sm2-hex-key.md`），未 `git add` |

### 7.1 跨语言同类风险（一览）

上一版报告只做了静态审阅并给出“Go/Rust/Python 同构、C/C++/C#/JS 未见”的初步判断。本轮把 Go、Python 拉进实测闭环（红→修→绿），并逐行复核了 Rust/C#/JS 的判别点，结论有修正：详见 §8。

---

## 8. 跨语言同类缺陷（第 2 轮：实测 + 逐行复核）

缺陷类别定义：用 ASN.1 SEQUENCE 首字节 `0x30` 作为「raw vs DER」判别器，而 `0x30` 同时是合法数据值（raw 私钥标量高位、raw 公钥坐标高位、raw 签名 `r` 高位），导致约 **1/256** 的自产密钥/签名被打到 DER 解析分支而失败。修复原则统一为**长度/结构优先判别**，异常类型与错误语义保持不变，不触碰 C1C3C2、曲线、跨语言契约。

### 8.1 总表

| 语言 | 位置 | 状态 | 说明 |
|---|---|---|---|
| Java | `SM2KeyUtil.java`（`isRawPrivateKey` / `isRawPublicKey`） | ✅ **已修**（`135d9c6`） | 上轮已完成，32 字节标量不再看首字节 |
| Go | `golang/crossmool/sm2.go:94`（私钥）、`:78`（公钥） | ✅ **已修**（`f24d0c0`） | 私钥改长度优先；公钥新增 64B `X‖Y`、33B 压缩点支持 |
| Python | `python/crossmool/src/crossmool/sm2_util.py:42,77,88,398` | ✅ **已修**（`f24d0c0`） | 私钥/公钥长度优先；签名 64B 视为 raw `r‖s`；补压缩点解压 |
| Rust | `rust/crossmool/src/sm2.rs:146` | ⚠️ **已核：存在同类缺陷，未修** | `if key_bytes.len() == 32 && key_bytes[0] != 0x30 {` 与 Go 原缺陷逐字同构；`extract_private_key_from_pkcs8_der`（`:102-126`）本身是正常 DER 结构解析，**不是**缺陷点——上轮据此判定“Rust 无缺陷”不准确，已更正 |
| C# | `csharp/crossmool/src/Crossmool.Crypto/SM2Util.cs:46` | ⚠️ **已核：存在同类缺陷（公钥侧），未修** | 私钥 `:73` 先按长度 32 分派（安全）、签名 `:217` 为 `Length != 64 && bytes[0] == 0x30`（安全）；但公钥 `:46` 在长度非 65 时直接 `bytes[0] == 0x30` 走 SPKI，64B `X‖Y` 且首字节为 `0x30` 会被送去 DER 解析 |
| JavaScript | `javascript/crossmool/src/utils/sm2KeyFormats.ts:151,179,200` | ⚠️ **已核：存在同类缺陷，未修** | `looksLikeDer(bytes)` = `bytes.length > 2 && bytes[0] === 0x30`，无长度护栏；32B raw 私钥或 64B `X‖Y` 公钥首字节为 `0x30` 时被当 DER |
| C++ | `cpp/crossmool/src/SM2Util.cpp:80,266` | ✅ **静态未见缺陷（未编译未执行）** | 公钥按长度分派（65/64/>65）；私钥 DER 分支有 `keyLen > 35` 护栏，32 字节不命中 |
| C | `c/crossmool/src/sm2.c` | ❓ **未验证** | `0x30` 判别仅出现在密文/签名 DER 路径与 DER 编码处，私钥入口未见同类判别；本轮未编译、未运行，只能算未验证 |

一句话：**同类缺陷实际存在于 Go / Python / Rust / C# / JS 五个实现**，本轮按任务边界修复了 Go、Python；Rust / C# / JS 记录在案待单独排期。

### 8.2 Go：缺陷、修复与证据

**缺陷代码（修复前，`golang/crossmool/sm2.go`）**

```go
// parsePrivateKeyFromBytes
if len(b) == 32 && b[0] != 0x30 {
    d := new(big.Int).SetBytes(b)
    ...
    return &sm2.PrivateKey{...}, nil
}
// 否则落到 PKCS#8 / SEC1 DER 解析
```

```go
// parsePublicKeyFromBytes（修复前只认 65B 0x04 前缀 + PKIX DER）
if len(b) == 65 && b[0] == 0x04 {
    return sm2.ParseUncompressedPublicKey(b)
}
pk, err := smx509.ParsePKIXPublicKey(b)
```

**修复后（`f24d0c0`）**

```go
func parsePrivateKeyFromBytes(b []byte) (*sm2.PrivateKey, error) {
    // Length is the only discriminator ... the scalar's most significant byte
    // may legitimately be 0x30 (the ASN.1 SEQUENCE tag).
    if len(b) == 32 {
        return parseRawPrivateKeyScalar(b)   // 抽出独立函数，保留 [1, n-1] 范围校验
    }
    ...
}
```

```go
func parsePublicKeyFromBytes(b []byte) (*ecdsa.PublicKey, error) {
    switch {
    case len(b) == 65 && b[0] == 0x04:              // 04||X||Y
    case len(b) == 64:                              // X||Y，补齐 0x04 后解析
    case len(b) == 33 && (b[0] == 0x02 || b[0] == 0x03):  // 压缩点
        x, y := elliptic.UnmarshalCompressed(sm2.P256(), b)
    }
    // 其余长度走 PKIX DER
}
```

**红测证据（修复前，`go test` 真实输出）**

```
SignBytes(raw priv with 0x30 high byte): failed to parse sm2 private key
SignBytes(generated priv 30073b4f727bcd2d05c2495fe121a5edeb94fa854aa53d607d999fa6d5a153a0 with 0x30 high byte): failed to parse sm2 private key
64B X||Y: VerifyBytes: ok=false err=failed to parse sm2 public key
VerifyBytes(raw X||Y with 0x30 high byte): ok=false err=failed to parse sm2 public key
--- FAIL (4 个用例失败)
```

第二条尤其关键：失败的是 `generateKeyPairHex()` **真实产出**的密钥，说明生产路径（非人工构造）会以约 1/256 概率打出不可用密钥。

**绿测证据（修复后）**

```
--- PASS: TestRawPrivateKeyHighByte0x30Repro (0.00s)
--- PASS: TestGenerateKeyPairHexHighByte0x30 (0.00s)
    matched 0x30-leading generated private key after 261 attempts: 3035707f5731fc01839666190b47acf26c877b8ff5e67a0a9df901f3e44d7be2
--- PASS: TestRawPublicKeyFormsNormalized (0.00s)
--- PASS: TestRawCoordinatesPrefix0x30 (0.00s)
    matched 0x30-leading coordinate after 12 generated pairs
ok  cc.iili.tools/crossmool  0.787s
```

**新增用例清单（`golang/crossmool/sm2_dual_format_test.go`，4 个用例 + 2 个辅助函数）**

| # | 用例 / 辅助 | 断言要点 |
|---|---|---|
| 1 | `TestRawPrivateKeyHighByte0x30Repro` | 首字节 `0x30` 的合法 raw 标量 → `SignBytes` 成功且 `VerifyBytes` 通过（确定性复现原缺陷） |
| 2 | `TestGenerateKeyPairHexHighByte0x30` | 循环最多 4000 次调用真实 `GenerateKeyPairHex()`，命中 `30` 前缀私钥后走完整签验/加解密（证明生产路径已修复） |
| 3 | `TestRawPublicKeyFormsNormalized` | 同一公钥的 65B `04‖X‖Y`、64B `X‖Y`、33B 压缩点三种形态验签结果一致 |
| 4 | `TestRawCoordinatesPrefix0x30` | 生成真实密钥对直到某个公钥坐标首字节为 `0x30`，验证该公钥三种形态仍可用（实测第 12 对命中） |
| — | `rawPrivWithHighByte0x30()` / `pubFromRawPriv()` | 构造确定性标量与由私钥推公钥的辅助函数 |

### 8.3 Python：缺陷、修复与证据

Python 有**三处**同类判别，比 Java/Go 多一处签名侧。

**缺陷代码（修复前，`sm2_util.py`）**

```python
# :42 公钥：先判 0x30 再判 DER
if len(b) > 2 and b[0] == 0x30:
    spki = DerReader(b).read_sequence()
# :77-78 私钥：64 位 hex 串以 '30' 开头直接进 DER 分支
if s.startswith('30'):
    b = hex_to_bytes(s)
# :88 私钥：再以首字节判 PKCS#8
if len(b) > 2 and b[0] == 0x30:
# :398 签名：raw r||s（64B）若首字节为 0x30 被当 DER
if len(sig_bytes) > 0 and sig_bytes[0] == 0x30:
    r_hex, s_hex = der_to_raw_rs(sig_bytes)
```

**修复后（`f24d0c0`）**

```python
RAW_PUBLIC_KEY_LENGTHS = (64, 65, 33)
RAW_PRIVATE_KEY_LENGTH = 32
RAW_SIGNATURE_LENGTH = 64

# 私钥：64 hex 直接返回；字节输入 32B 直接返回；否则才走 PKCS#8 DER
if len(s) == 64:
    return s.lower()
...
if len(b) == RAW_PRIVATE_KEY_LENGTH:
    return bytes_to_hex(b)

# 公钥：128/66 hex 直接归一化；字节输入按 64/65/33 分派；其余才走 SPKI DER
if len(s) in (128, 66):
    return _ensure_uncompressed_pubhex(s)
...
if len(b) in RAW_PUBLIC_KEY_LENGTHS:
    return _ensure_uncompressed_pubhex(bytes_to_hex(b))

# 签名：长度优先，64B 一律 raw r||s
if len(sig_bytes) == RAW_SIGNATURE_LENGTH:
    sig_raw = sig_bytes.hex()
elif len(sig_bytes) > 0 and sig_bytes[0] == 0x30:
    r_hex, s_hex = der_to_raw_rs(sig_bytes)
    sig_raw = (r_hex + s_hex)
else:
    sig_raw = sig_bytes.hex()
```

同时补齐压缩公钥支持（33B `02/03‖X`）：新增 `_decompress_pub_hex()`，用 `gmssl.sm2.default_ecc_table` 的 p/a/b 做 `y = sqrt(x³+ax+b)`（SM2 素数满足 `p % 4 == 3`，有闭式解），并按前缀奇偶性定 y；解压失败抛 `ValueError`，保持原有异常类型。`_ensure_uncompressed_pubhex` 现在接受 128 hex（`X‖Y`）、130 hex（`04‖X‖Y`）、66 hex（压缩点）。

**红测证据（修复前，pytest 真实输出）**

```
ValueError: Failed to parse PKCS#8 private key: Truncated DER        # sm2_util.py:104（经 :88 进入）
ValueError: Truncated DER                                            # der.py:26
ValueError: Unsupported public key hex length                        # sm2_util.py:23（33B 压缩点）
ValueError: Failed to parse X.509 public key: Truncated DER          # 64B X||Y 且首字节 0x30
src\crossmool\sm2_util.py:399: in verify
    r_hex, s_hex = der_to_raw_rs(sig_bytes)
ValueError: Expected INTEGER                                          # der.py:42（raw 签名被当 DER）
7 failed in 3.20s
```

**绿测证据（修复后）**

```
tests/test_sm2_hex_key_consistency.py .......      [100%]
7 passed in 3.11s
```

**新增用例清单（`python/crossmool/tests/test_sm2_hex_key_consistency.py`，7 个）**

| # | 用例 | 断言要点 |
|---|---|---|
| 1 | `test_private_key_msb_0x30_normalizes_to_raw_hex` | 确定性构造 `0x30` 高位标量（`(0x30<<248)|0x0102…1F`），归一化结果等于其 64 位 hex |
| 2 | `test_sign_verify_with_private_key_msb_0x30` | 该标量可签名并被对应公钥验签（同库自洽） |
| 3 | `test_generated_private_key_msb_0x30_roundtrip` | 循环真实 `generateKeyPairHex()` 直到命中 `30` 前缀私钥（≤4000 次），完整签验通过 |
| 4 | `test_public_key_raw_coordinates_accepted` | 同一公钥 65B/64B/33B 三种形态验签一致 |
| 5 | `test_public_key_coordinates_msb_0x30_accepted` | 命中 `0430…` 前缀公钥（X 坐标高位 `0x30`），三种形态仍可验签 |
| 6 | `test_raw_signature_msb_0x30_verified` | 循环签名直到 `r‖s` 首字节为 `0x30`（≤4000 次），断言长度 128 且验签通过（原缺陷点） |
| 7 | `test_der_signature_still_verified` | DER 签名回归验证，证明长度优先未破坏 DER 路径 |

### 8.4 三语言回归数字（本轮真实执行）

| 语言 | 命令 | 结果 |
|---|---|---|
| Go | `go test ./...`（`H:\Programs\go-1.26.2\bin\go.exe`，go1.26.2） | `ok cc.iili.tools/crossmool 0.053s`，其余 7 个包 `[no test files]`，**exit 0** |
| Python | `python -m pytest -q`（`H:\Programs\Python3\python.exe` 3.12.10） | **23 passed in 3.23s**（既有 16 + 新增 7） |
| Java | `mvn -B test`（JDK 21.0.1，`pom.xml` 已为 1.4.1） | `Tests run: **32**, Failures: **0**, Errors: **0**, Skipped: **0**` / `BUILD SUCCESS` |

> 说明：Java 侧先前 `target/surefire-reports` 里残留过 `ZRedReproTest`/`ZDiagnosticTest` 两个已删除复现类的旧报告（会让人误读成 38 例含 3 错）。本轮用 `mvn -B clean test` 重新采集，确认源码树只有 5 个测试类、32 例全绿。

### 8.5 版本清单对齐到 1.4.1（仅元数据，未发布）

| 清单文件 | 原值 → 新值 |
|---|---|
| `java/crossmool/pom.xml` | `1.4.0` → `1.4.1` |
| `python/crossmool/pyproject.toml` | `1.4.0` → `1.4.1` |
| `rust/crossmool/Cargo.toml` | `1.4.0` → `1.4.1` |
| `javascript/crossmool/package.json` + `package-lock.json`（根 `version` 与 `packages[""].version`） | `1.4.0` → `1.4.1` |
| `c/crossmool/CMakeLists.txt`（`project(... VERSION)`） | `1.4.0` → `1.4.1` |
| `cpp/crossmool/CMakeLists.txt`（`project(... VERSION)`） | `1.4.0` → `1.4.1` |
| `csharp/crossmool/src/Crossmool.Crypto/Crossmool.Crypto.csproj`（`<Version>`） | `1.4.0` → `1.4.1` |
| `golang/crossmool/go.mod` | 无版本字段（Go 模块版本由 git tag 决定），无需改动 |

校验：`git diff` 中该 7 个清单文件的差异均为 1 行版本号（`package-lock.json` 2 行），未引入其它改动；Java 在 1.4.1 下重跑仍是 32 例全绿。

### 8.6 本轮复核对上一版结论的更正

| 上一版结论 | 本轮实测/逐行复核后 |
|---|---|
| “Rust 无缺陷”（依据 `sm2.rs:102-109`） | ❌ 不准确。`:102-126` 确为正常 DER 结构解析，但 `:146` 的 `len == 32 && key_bytes[0] != 0x30` 与 Go 原缺陷同构——判定依据看错了行 |
| “C# 长度优先，未见同构” | ⚠️ 部分不成立。私钥与签名确实长度优先，公钥 `:46` 仍是 `bytes[0] == 0x30` 优先 |
| “JS 长度优先，未见同构” | ⚠️ 不成立。`looksLikeDer()` 只看首字节与最小长度，私钥/公钥入口都先过它 |
| “C/C++ 未见同构” | ✅ 结论保持，但性质是**静态审阅未验证**（本轮未编译执行） |