# crossmool (Java)

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

A GM (国密) toolkit for Java: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM), built on BouncyCastle. Canonical wire formats
are shared with the C, C++, C#, Go, JavaScript, Python and Rust bindings, so data
produced by one language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes) or X.509 SPKI,
  private key a 32-byte scalar or PKCS#8; signatures are DER `(r,s)` over the
  default user ID `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest.

```java
String cipher = SM2Util.encrypt(publicKeyHex, "hello 国密");
String plain  = SM2Util.decrypt(privateKeyHex, cipher);
```

> **1.9.2（历史，规则仍然有效）**：无新增公开成员、无参数顺序变化，但有一处**行为变更**——`SM4Util` 带 `iv` 形参的 GCM 入口（`encryptGcmHex` / `encryptGcmBase64` / `encryptGcmNative` / `encryptGcmJca` 及其 AAD 变体）在 `iv == null` 或 `new byte[0]` 时改为**生成随机 12 字节 IV**（1.9.1 及更早：空数组抛 `IllegalArgumentException`）；`iv` 非空且不是 12 字节仍抛 `IllegalArgumentException("GCM IV must be 12 bytes")`。IV 始终随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变。依赖：`bcprov-jdk18on` 1.82 → 1.87。

> **1.9.3（当前）**：**Java 侧本版没有任何代码变更**——`pom.xml` 只有 `<version>` 从 1.9.2 推进到 1.9.3，字节码、公开方法签名、参数顺序、返回类型、异常类型与线格式与 1.9.2 **完全一致**，已编译的调用方一行都不用改，也不需要重新适配。1.9.3 的实质变更集中在 C（删除 fail-open 的两个验签函数）、C++（无 GmSSL 时改为编译期 `#error`）与 C#（新增字符串密钥入口）；逐条见 `userdoc/1.9.0-canonical-api.md`（契约与 1.9.3 变化摘要）、`userdoc/1.9.3-gmssl-provenance.md`（GmSSL 依赖口径）以及 `c/crossmool/ReadMe.md` 的 1.9.3 一节。测试套件仍是 **97 项**，1.9.3 已重跑：`mvn test` → `Tests run: 97, Failures: 0, Errors: 0`。

## 1.9.3 变更（Java：无）

本版对 Java 是**版本号推进**：`pom.xml` 的 `<version>` 1.9.2 → 1.9.3，其余零改动。`SM4Util` / `SM2Util` / `SM3Util` / `SM2KeyUtil` 的公开成员逐一比对与 1.9.2 相同（含 1.9.2 的 IV 空值语义与 1.9.0 的 `allowExplicitParams` 重载），依赖 `bcprov-jdk18on` 保持 1.87 不变。所以：

- 依赖 1.9.2 的项目升级到 1.9.3 不需要改代码，也不需要重跑互通矩阵（密文/签名逐字节不变）；
- 1.9.2 记录的 IV 空值语义（`iv == null` 或 `new byte[0]` = 随机 12 字节 IV）继续有效；
- 用例数保持 **97 项**（`mvn test`）：1.9.3 已重跑，97 passed / 0 failures / 0 errors。

## 1.9.2 变更（IV 空值统一 + 依赖升级）

1.9.2 对 Java 的公开方法签名、参数顺序、返回类型、异常类型与线格式与 1.9.1 **完全一致**，只有下面两件事。

### 1. IV 传 `null` / 空数组 = 随机 IV（行为变更）

带 `iv` 形参的 GCM 入口（`encryptGcmHex`、`encryptGcmBase64`、`encryptGcmNative`、`encryptGcmJca`，含 `_aad` 变体）统一走内部 `resolveGcmIv(iv)`：

| `iv` 实参 | 1.9.2 行为 | 1.9.1 及更早 |
|---|---|---|
| `null` | 生成随机 12 字节 IV | 生成随机 12 字节 IV（不变） |
| `new byte[0]`（长度 0） | 生成随机 12 字节 IV | 抛 `IllegalArgumentException("GCM IV must be 12 bytes")` |
| 长度恰为 12 | 原样使用（内部 `clone()`） | 原样使用 |
| 非空且 ≠12 | 抛 `IllegalArgumentException`（`"GCM IV must be 12 bytes"`） | 同上 |

IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变。影响面：只有"本来就传空数组并准备接异常"的调用点；固定 12 字节 IV（复现向量）与不带 `iv` 形参的入口行为完全不变。

### 2. 依赖

`bcprov-jdk18on` 1.82 → 1.87（1.82 在 OSV 中无 CVE 记录，属例行跟进；审计口径见 [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)）。用例数 95 → 97（新增 IV 空值语义回归）。

## 1.9.0 变更（公开 API 一字不变，只收敛内部实现）

1.9.0 对 Java 是**纯内部重构**：`SM4Util` / `SM2Util` / `SM3Util` 共 55 个 public 成员的签名、参数顺序、返回类型、异常类型与线格式与 1.8.0 完全一致（本版 diff 里没有任何 `public` 签名行变化），已编译的调用方**一行都不用改**。

1. **四条重复的 native GCM 路径收敛成一对内部方法**：`gcmSeal(...)` / `gcmOpen(...)`。线格式拼装（`Hex/Base64(IV[12]‖CT‖Tag[16])`、Hex/Base64 自动识别、字符串转码）统一走一处；此前 hex / base64 / string 等入口各有一份等价实现，改一处容易漏三处。
2. **行为逐字节不变**：同一 key / IV / 明文 / AAD 产出的密文、同一密文的解密结果与 1.8.0 完全一致；空 AAD ≡ 不带 AAD；AAD 不一致仍抛 `SecurityException("SM4 GCM authentication failed: …")`。
3. **SM4-GCM 的 AAD 默认不用**：见下文 AAD 一节。决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。
4. 本轮实测用例数：**95 项**（`mvn test`；1.8.0 是 94 项，新增 1 项覆盖收敛后的统一路径）。

## 1.8.0 参数顺序变更

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。Java 此前那批 `(数据, 密钥)` 的旧顺序全部改成密钥在前——其它 7 种语言本来就是这样，本版是把 Java 拉齐。函数名、返回类型、异常类型与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `SM2Util.encryptToHex(content, publicKey)` | `SM2Util.encryptToHex(publicKey, content)` |
| `SM2Util.decrypt(cipher, privateKey)` | `SM2Util.decrypt(privateKey, cipher)` |
| `SM2Util.signToHex(content, privateKey)` | `SM2Util.signToHex(privateKey, content)` |
| `SM2Util.verify(content, publicKey, signature)` | `SM2Util.verify(publicKey, content, signature)` |
| `SM2Util.encryptSign(content, encPublicKey, signPrivateKey)` | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content)` |
| `SM2Util.verifyDecrypt(cipher, signature, signPublicKey, decPrivateKey)` | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, cipher, signature)` |
| `SM3Util.hmacToStr(data, key)` | `SM3Util.hmacToStr(key, data)` |
| `SM3Util.hmacVerify(data, key, received)` | `SM3Util.hmacVerify(key, data, received)` |
| `SM4Util.encrypt(data, key)` / `decrypt(ciphertext, key)` | `SM4Util.encrypt(key, data)` / `decrypt(key, ciphertext)` |
| `SM4Util.encryptCbc(plain, key)` / `encryptCbcHex(plain, keyHex)` | `SM4Util.encryptCbc(key, plain)` / `encryptCbcHex(keyHex, plain)` |
| `SM4Util.decryptEcbHex(cipherHex, keyHex)` | `SM4Util.decryptEcbHex(keyHex, cipherHex)` |

> ⚠️ **同类型相邻参数换序，编译器不会报错**：`String,String` / `byte[],byte[]` 换来换去完全能编译（只是结果错），Java 编译器给不出任何提示，必须逐个核对调用点。
>
> 跨语言完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## Install

```xml
<dependency>
  <groupId>cc.iili.tools</groupId>
  <artifactId>crossmool</artifactId>
  <version>1.9.3</version>
</dependency>
```

BouncyCastle is a transitive dependency, declared by this artifact's POM — you do
not add it yourself.

The artifact is not on Maven Central yet, so install it into your local (or
company) repository first:

```bash
mvn -f java/crossmool/pom.xml -DskipTests install
```

Publishing (`mvn deploy`) needs a GPG key; the default build has `gpg.skip=true`
so `install` works on a machine without GPG. The `release` profile turns signing
back on and no longer hardcodes a key ID (`-Dgpg.keyname=...` or `~/.gnupg`):

```bash
mvn -f java/crossmool/pom.xml -DskipTests -Prelease deploy
```

## Quick start

```java
import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.tool.SM2Util;
import cc.iili.tools.crossmool.tool.SM3Util;
import cc.iili.tools.crossmool.tool.SM4Util;

public class Demo {
    public static void main(String[] args) {
        final String msg = "hello 国密";

        // 1. Key pair (HEX: public 130 chars 04||X||Y, private 64 chars)
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        String pub = kp.getPublicKey();
        String priv = kp.getPrivateKey();

        // 2. Encrypt / decrypt - key first
        String ct = SM2Util.encryptToHex(pub, msg);
        String pt = SM2Util.decrypt(priv, ct);

        // 3. Sign / verify - (key, content, signature): key first, signature after data
        String sig = SM2Util.signToHex(priv, msg);
        boolean ok = SM2Util.verify(pub, msg, sig);

        // 4. Encrypt+sign in one call (signature covers the emitted ciphertext)
        var pair = SM2Util.encryptSign(pub, priv, msg);
        String back = SM2Util.verifyDecrypt(
                pub, priv, pair.getCiphertext(), pair.getSignature());

        // 5. SM3 digest and HMAC-SM3 (HMAC is key-first too)
        String digest = SM3Util.digestToStr(msg);
        String hkey   = SM3Util.generateHmacKeyToStr();
        String mac    = SM3Util.hmacToStr(hkey, msg);
        boolean macOk = SM3Util.hmacVerify(hkey, msg, mac);

        // 6. SM4-GCM: encrypt(key, data) / decrypt(key, ciphertext)
        String sm4Key = SM4Util.generateKeyAsHex();
        String sm4Ct  = SM4Util.encrypt(sm4Key, msg);
        String sm4Pt  = SM4Util.decrypt(sm4Key, sm4Ct);

        System.out.println(pt + " " + ok + " " + back + " " + digest + " "
                + macOk + " " + sm4Pt);
    }
}
```

### Argument order

As of 1.8.0 Java is **argument-order-identical** to the other seven bindings:

| Call | Order in every language |
| --- | --- |
| `SM2Util.verify` | `(publicKey, data, signature)` |
| `SM2Util.encrypt` / `decrypt` | `(key, data)` |
| `SM2Util.encryptSign` / `verifyDecrypt` | `(encPublicKey, signPrivateKey, data)` / `(signPublicKey, decPrivateKey, ciphertext, signature)` |
| `SM3Util.hmac*` | `(key, data[, received])` |
| `SM4Util.encrypt` / `decrypt` (GCM) | `(key, data)` / `(key, ciphertext)` |

The pre-1.8.0 `(data, key)` order of `SM4Util.encrypt/decrypt` and the
`(data, publicKey, signature)` order of `SM2Util.verify` are gone — see the
migration table at the top. Snippets written for 1.7.x must be re-checked by hand;
the Java compiler cannot tell `(String, String)` from `(String, String)`.

### SM4-GCM 可选 AAD（`aad` 在 `iv` 之后、编码开关之前）

`aad`（附加认证数据）在 8 种语言里都是**末位可选参数**：不传 / `null` / 空数组 = 无 AAD，输出与
不带 AAD 的旧接口**逐字节相同**；线格式不变，仍是 `Base64(IV[12]‖密文‖Tag[16])`，AAD 只进
Tag、不进密文，所以**不能随密文传给对端，必须由业务协议另行约定**（例如报文头里的 `orderId`）。
AAD 不一致抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been
tampered with", cause)`，不会静默当成空 AAD，也不会解出错误明文。CBC / ECB **不支持** AAD。

| 重载 | 用途 |
|------|------|
| `SM4Util.encryptGcmHex(key, plaintext, iv, aad)` | 固定 IV、Hex 输出 |
| `SM4Util.encryptGcmBase64(key, plaintext, iv, aad)` | 固定 IV、Base64 输出 |
| `SM4Util.encryptGcmNative(key, input, iv, aad)` | BC（native）路径 |
| `SM4Util.encryptGcmJca(key, plainText, iv, aad)` | JCA 路径（`Cipher.updateAAD`） |
| `SM4Util.decryptGcm(key, encodedData, aad)` | 自动识别 Hex/Base64 |
| `SM4Util.decryptToBytes(key, ciphertext, aad)` | 同上，别名 |
| `SM4Util.decryptGcmNative(key, encodedData, aad)` / `decryptGcmNativeToString(...)` | BC 路径解密 |
| `SM4Util.decryptGcmJca(key, encodedData, aad)` / `decryptGcmJcaToBytes(...)` | JCA 路径解密 |

```java
byte[] key = SM4Util.generateKey();
byte[] iv  = SM4Util.generateGcmIv();                       // 12 字节；KAT 时自己给固定 IV
byte[] aad = "orderId=20261228".getBytes(StandardCharsets.UTF_8);
String sealed_ = SM4Util.encryptGcmHex(key, "hello 国密".getBytes(StandardCharsets.UTF_8), iv, aad);
byte[] opened  = SM4Util.decryptGcm(key, sealed_, aad);
```

> `aad` 传 `null` 等同空 AAD；AAD 在 BC 路径进 `AEADParameters`，在 JCA 路径进
> `Cipher.updateAAD`（`GCMParameterSpec(…, aad)` 要到 JDK 22 才有）。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止
重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）；拿不准就少传
`aad`，空 AAD 与不带 AAD 的输出逐字节相同。决策规则见
[userdoc/public_function_specification.md](../../userdoc/public_function_specification.md) §2.5，
8 语言逐入口调用样例见 [userdoc/sm4-gcm-call-samples.md](../../userdoc/sm4-gcm-call-samples.md)。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**结论：新项目禁止使用这两个模式，一律用 SM4-GCM。** 它们存在的唯一理由是兼容十年前
把 `SM4/CBC/PKCS5Padding` 或 `SM4/ECB/PKCS5Padding` 固化进报文的老系统——库不提供，
调用方就会自己去拼 JCE/手写填充和 IV 拼接，那才是真正的风险来源。

为什么弃用：

- **没有完整性保护。** 两个模式都没有 MAC 或认证标签，密文被翻转一个 bit 依然"解密成功"，
  调用方拿到的是一段看起来正常的垃圾明文。GCM 的 tag 会在返回任何明文之前校验。
- **ECB 泄漏明文结构。** 相同明文块 → 相同密文块，同 key + 同明文永远得到同一密文；
  结构化报文（重复字段、连续空白）在密文里肉眼可见。
- **CBC 有填充预言（padding oracle）与块重排风险。** 攻击者通过"填充错/其他错"的差异
  逐字节还原明文，或调换密文块改变解密结果。
- **PKCS#7 校验只降低伤害，不构成认证加密。** 本库解密时对填充做全量比较、失败即抛异常
  （不提前返回、不返回未去填充的数据），但这只是把可乘之机压到最小；主动攻击者依旧能
  区分"填充错误"和"其他错误"。要认证就上 GCM。

Java 侧的弃用是 `@Deprecated` 注解：编译期与 IDE 默认都会提示调用方，但不会让代码编译
失败。对接老系统时可以在**尽可能小的范围**内局部消警：

```java
// 只在这一个方法上屏蔽告警；消警不等于安全，只是承认这段代码在跟老系统互通
@SuppressWarnings("deprecation")
private static String legacyCbcEncrypt(byte[] key, byte[] plain) {
    return SM4Util.encryptCbc(key, plain);
}
```

不要把 `@SuppressWarnings("deprecation")` 加到整个类或整个模块上——那等于关掉了唯一的
提醒。消警只影响编译器输出，不改变任何安全属性。

契约（唯一权威文件：`userdoc/sm4-cbc-ecb-spec.md`）：

| 项 | 约定 |
| --- | --- |
| key | 32 个十六进制字符（16 字节，128 bit）。非 hex、长度不符直接 `IllegalArgumentException`，**不静默截断、不补零** |
| 填充 | 固定 PKCS#7，块长 16。明文长度为 16 的整数倍时追加整块 `0x10`；空明文也产生一个 16 字节填充块 |
| 算法名 | 内部用 `SM4/CBC/NoPadding` / `SM4/ECB/NoPadding`，**填充由本库自己做**，不交给 JCE |
| CBC 输出 | `Hex(IV[16] ‖ 密文)`，IV 前置；随机 IV 时 IV 随密文一起返回 |
| ECB 输出 | `Hex(密文)`，无 IV |
| 解密失败 | 填充非法、密文长度/格式非法 → 抛 `IllegalArgumentException`，**不返回部分数据、不返回空串** |

关于 `PKCS5Padding`：在 16 字节块上 JDK/BouncyCastle 实际执行的就是 PKCS#7，所以
`SM4/CBC/PKCS5Padding` 与 `SM4/CBC/PKCS7Padding` 的字节结果等价。本库仍然坚持
`NoPadding` + 自己填充，原因是填充和去填充必须和另外 7 种语言逐字节一致，且填充校验
必须落在本库可控的代码里（不能由 provider 决定错误信息与时序）。看老系统报文的
`PKCS5Padding` 不要照抄进新代码。

1.6.0 新增的公开方法（无 checked exception，失败都是
`IllegalArgumentException` / `RuntimeException`；**除 `generateCbcIv()` 外全部标了 `@Deprecated`**）：

| 方法 | 说明 |
| --- | --- |
| `byte[] generateCbcIv()` | 16 字节随机 IV（**不 deprecated**：与另外 7 种语言对等，随机数生成本身中性） |
| `String encryptCbc(byte[] key, byte[] plaintext)` | 随机 IV，返回 `Hex(IV‖密文)` |
| `String encryptCbc(byte[] key, byte[] plaintext, byte[] iv)` | 指定 IV（`null` 仍是随机 IV） |
| `String encryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)` | 与上一个等价 |
| `String encryptCbcHex(String keyHex, String plaintext)` | 明文按 UTF-8、key 为 hex 的最短路径，随机 IV |
| `byte[] decryptCbcToBytes(byte[] key, String ciphertextHex)` | 输入 `Hex(IV‖密文)` |
| `String decryptCbc(byte[] key, String ciphertextHex)` | 同上，返回 UTF-8 字符串 |
| `String decryptCbcHex(String keyHex, String ciphertextHex)` | 与 `encryptCbcHex(String,String)` 成对的最短路径，返回 UTF-8 字符串 |
| `String encryptEcb(byte[] key, byte[] plaintext)` | 返回 `Hex(密文)` |
| `String encryptEcbHex(byte[] key, byte[] plaintext)` | 与 `encryptEcb` 等价 |
| `String encryptEcbHex(String keyHex, String plaintext)` | 明文按 UTF-8、key 为 hex 的最短路径 |
| `byte[] decryptEcbToBytes(byte[] key, String ciphertextHex)` | 输入 `Hex(密文)` |
| `String decryptEcb(byte[] key, String ciphertextHex)` | 同上，返回 UTF-8 字符串 |
| `String decryptEcbHex(String keyHex, String ciphertextHex)` | 与 `encryptEcbHex(String,String)` 成对的最短路径，返回 UTF-8 字符串 |

（1.8.0 起上表参数顺序统一为 **key 在前、明文/密文在后**，与 GCM 一致；1.6.0–1.7.x 是反的。）

注意加密/解密两侧都各有一条"明文/密文与 key 都是 hex 字符串"的最短路径
（`encryptCbcHex(String,String)` ↔ `decryptCbcHex(String,String)`），
1.6.0 之前解密侧缺这一半，调用方得自己把 hex key 解成 `byte[]`，属于不对称缺口，已补齐。
另外 1.6.0 只提供 Hex 线格式，没有 Base64 变体，也不做模式
自动识别（CBC/ECB 密文没有魔数，猜模式只会把错误藏起来）。

可直接编译运行（Java 17，断言中的期望值取自 `testcase/sm4-modes/vectors.json`）：

```java
import cc.iili.tools.crossmool.tool.SM4Util;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

public class LegacySm4Demo {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) {
        byte[] key = HEX.parseHex("0123456789abcdeffedcba9876543210");

        // 1) CBC 加密：随机 IV，输出 Hex(IV ‖ 密文)，IV 随密文一起返回（1.8.0：key 在前）
        String cbc = SM4Util.encryptCbc(
                key, "hello 国密 CBC".getBytes(StandardCharsets.UTF_8));
        // 2) CBC 解密：key 形参是 byte[]，不是 hex 字符串
        byte[] plainBytes = SM4Util.decryptCbcToBytes(key, cbc);
        String plainText = SM4Util.decryptCbc(key, cbc);

        // 3) 固定 IV 复现测试向量（vectors.json → cbc_16b）。仅测试向量场景才这么用
        byte[] iv = HEX.parseHex("000102030405060708090a0b0c0d0e0f");
        String katCbc = SM4Util.encryptCbc(
                key, HEX.parseHex("0123456789abcdeffedcba9876543210"), iv);
        require(katCbc.equals("000102030405060708090a0b0c0d0e0f"
                + "a9a268883a336315bac0c9c9ff350ab1"
                + "e004a8baddb756f693cbc3f96c4baeae"));

        // 4) ECB 加解密（vectors.json → ecb_16b）：同一 key + 明文永远得到同一密文
        String ecb = SM4Util.encryptEcb(
                key, HEX.parseHex("0123456789abcdeffedcba9876543210"));
        require(ecb.equals("681edf34d206965e86b3e94f536e4246"
                + "002a8a4efa863ccad024ac0300bb40d2"));
        // 注意：明文是 0x01 0x23 … 这样的字节，不是 ASCII "0123…"，所以按字节比、别按字符串比
        require("0123456789abcdeffedcba9876543210"
                .equals(HEX.formatHex(SM4Util.decryptEcbToBytes(key, ecb))));

        // 文本往返（最短路径）：明文按 UTF-8 编码，key 为 hex 字符串
        String text = "hello 国密 ECB";
        String ecbText = SM4Util.encryptEcbHex("0123456789abcdeffedcba9876543210", text);
        require(text.equals(SM4Util.decryptEcb(key, ecbText)));

        // 5) 密文长度非法必须抛异常，不能拿到部分明文（vectors.json → negativeCases/cbc_short）
        try {
            SM4Util.decryptCbcToBytes(key, "00112233");
            throw new IllegalStateException("short ciphertext must not decrypt");
        } catch (IllegalArgumentException expected) {
            // ok：长度不足一个 IV 块 + 一个密文块，直接拒绝
        }

        System.out.println(plainText + " " + plainBytes.length + " " + katCbc + " " + ecb);
    }

    private static void require(boolean ok) {
        if (!ok) {
            throw new IllegalStateException("known-answer test failed");
        }
    }
}
```

**固定 IV 只用于复现跨语言测试向量**：生产环境用随机 IV（`encryptCbc(key, plain)` 两参
重载），同 key 复用同一 IV 会直接破坏 CBC 的语义安全性，并让相同明文前缀在密文里相等。

细节与验收以这两处为准：`userdoc/sm4-cbc-ecb-spec.md`（契约、错误语义、拒绝提供的模式）
与 `testcase/sm4-modes/vectors.json`（KAT 向量与负向用例，8 种语言必须逐字节复现）。

## 1.8.0 changes (breaking: argument order only)

1. **Key-first everywhere.** `SM2Util` encrypt/decrypt/sign/verify/encryptSign/verifyDecrypt,
   `SM3Util.hmac*`, and every `SM4Util` entry (GCM, CBC, ECB) now take the key as the first
   argument; a caller-supplied `iv` follows the data, `aad` follows `iv`, and the
   `toBase64` flag stays last. The long-standing Java exception — `SM4Util.encrypt(data, key)`
   and `SM2Util.verify(data, publicKey, signature)` — is gone.
2. **Unchanged:** method names and overload sets, return types, exception types, the
   `@Deprecated` status of SM4-CBC/ECB, and every wire format (`C1C3C2`,
   `Hex/Base64(IV‖CT‖Tag)`, `Hex(IV‖CT)`, `Hex(CT)`).
3. Migration table for all eight languages: [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md);
   canonical spec: [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md).

## 1.6.0 changes

1. **新增 SM4-CBC / SM4-ECB 兼容模式，且已废弃（`@Deprecated`）。** 只为与把
   `SM4/CBC/PKCS5Padding` / `SM4/ECB/PKCS5Padding` 固化进报文的老系统互通：key 为 32 个
   hex 字符，填充固定 PKCS#7（内部 `SM4/CBC/NoPadding` + 本库填充），CBC 输出
   `Hex(IV‖密文)`、ECB 输出 `Hex(密文)`，填充非法抛 `IllegalArgumentException` 且不返回
   部分数据。新项目一律用 SM4-GCM。
2. **ReadMe**：新增 "SM4-CBC / SM4-ECB（DEPRECATED）" 一节，含契约表、公开方法清单、
   消警方式说明和一个可直接编译的运行示例（含 `testcase/sm4-modes/vectors.json` 的
   KAT 断言）。

## 1.5.1 changes

1. **`mvn install` works out of the box.** The POM used to require GPG for every
   build (`gpg.skip` unset) and hardcoded a developer key ID
   (`E8B98391F2BA959F`), so a fresh clone failed with
   `Could not determine gpg version`. Signing is now off by default and enabled by
   the `release` profile.
2. **ReadMe**: added install instructions, a compilable quick start and the
   argument-order table above.

## 1.5.0 changes (breaking)

1. **SM2 curve OID is enforced.** A DER key whose curve OID is not
   `1.2.156.10197.1.301` is rejected with an `IllegalArgumentException` that
   names the actual OID. Keys on P-256/prime256v1 used to slip through by name
   comparison.
2. **Explicit EC parameters are rejected by default.** Keys encoded with an
   explicit domain (as produced by BouncyCastle's `SubjectPublicKeyInfoFactory`)
   now require the opt-in overload
   `SM2KeyUtil.parsePublicKey(byte[], boolean allowExplicitParams)`. The overload
   re-checks every parameter against the SM2 domain.
3. **Exception contract unified.** Empty plaintext is
   `IllegalArgumentException("plaintext must not be empty")`; `null` input is
   `IllegalArgumentException`; signature failures are `IllegalStateException`
   (previously `RuntimeException`). SM4 input validation errors are
   `IllegalArgumentException`, no longer wrapped.
4. **Empty messages can be signed and verified** (GB/T 32918.2 allows it; 1.4.2
   rejected them).
5. `SM4Util.encryptGcmHex` / `encryptGcmBase64` accept a caller-supplied IV for
   known-answer tests.

## Interop probe (1.5.0 schema)

`testcase/interop-150/interop_java.java` is the Java side of the cross-language
check. It must be compiled against the library classes and BouncyCastle; the
matrix runner does that for you:

```powershell
node testcase/interop-150/run-matrix.mjs --only java
```

## Security boundary (1.5.0)

What this library guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. A tampered ciphertext throws, never returns a
  partial plaintext.
- Constant-time tag/digest comparison (`MessageDigest.isEqual`).
- No fail-open: an unknown curve, a missing BouncyCastle provider or a failed
  authentication is an exception, not a silent downgrade.

What it does **not** guarantee:

- Erasure of key material. `byte[]`/`String` contents stay in the heap until the
  GC decides otherwise, and a heap dump captures them. There is no `mlock` and no
  reliable zeroization. High-assurance deployments must use a KMS/HSM or a
  native implementation with explicit zeroization.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection or key management.

## License

LGPL-v3.