# crossmool（Rust）

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

![crossmool](crossmool-logo.png)

crossmool 是一个 SM2 / SM3 / SM4 工具箱，命名取自 cross **sm** **tool**，作用有两个：

1. 让应用开发人员**拿来即用**，不必基于基础密码库自己封装；
2. **跨编程语言互通**：A 语言加密的数据，B 语言能解开。这在生产里极其费时——mode、编码、默认参数、格式只要有一处不一致就互不通。

一句话：傻瓜式使用，不用自己去做封装和选择。目前覆盖 Java、Python、JavaScript、Go、Rust、C++、C、C# 八种语言。

> **1.9.2（历史，规则仍然有效）**：无新增公开函数、无参数顺序变化，但有**一处行为变更**——6 个带 `iv` 形参的 GCM 入口（`encrypt_gcm_with_iv`、`encrypt_gcm_hex_with_iv`、`encrypt_gcm_base64_with_iv`、`encrypt_gcm_iv_with_aad`、`encrypt_gcm_hex_iv_with_aad`、`encrypt_gcm_base64_iv_with_aad`）传 `&[]` 时改为**生成随机 12 字节 IV**（1.9.1 及更早返回 `Err`）；其它非 12 字节长度仍返回 `Err("GCM IV must be 12 bytes")`。IV 始终随密文输出，线格式不变。依赖 crates 不变。

> **1.9.3（当前）**：**Rust 侧本版没有任何代码变更**——`Cargo.toml` 的 `version` 从 1.9.2 推进到 1.9.3，公开函数名、参数顺序、`Result<T, String>` 返回、错误文案与线格式与 1.9.2 完全一致，调用代码一行都不用改。1.9.3 的实质变更集中在 C（删除两个 fail-open 验签函数）、C++（无 GmSSL 时改为编译期 `#error`）与 C#（新增字符串密钥入口）。用例数保持 **61 项**，1.9.3 已重跑：`cargo test --offline` → 56 + 3 + 2，0 failed。

## 1.9.3 变更（Rust：无）

本版对 Rust 是**版本号推进**：`Cargo.toml` 的 `version` 1.9.2 → 1.9.3，其余零改动；依赖栈（`gmssl`-free 的纯 Rust 实现与 `base64` / `hex` / `getrandom` / `subtle` / `zeroize`）保持 1.9.2 状态。所以升级不需要改代码，也不需要重跑互通矩阵——密文/签名与 1.9.2 逐字节相同。用例数保持 61 项，1.9.3 已重跑（56 + 3 + 2，0 failed）。

## 1.9.2 变更（空 IV 切片 = 随机 IV）

1.9.2 不改任何函数名、参数顺序、`Result<T, String>` 返回与线格式，只统一了一处空值口径。

1. **`&[]` 现在等同"不给 IV"（行为变更）**：`encrypt_gcm_with_iv` / `encrypt_gcm_hex_with_iv` / `encrypt_gcm_base64_with_iv` 与三个 `*_iv_with_aad` 入口在 IV 切片为空时生成随机 12 字节 IV；1.9.1 及更早对空切片返回 `Err`，同一个"没有 IV"的意图在 Rust 侧直接失败，而另外 7 种语言是按随机 IV 处理。
2. **非 12 字节仍报错**：IV 非空且长度 ≠ 12 时照旧返回 `Err("GCM IV must be 12 bytes")`，错误文案不变。IV 一律随密文输出，线格式 `Hex/Base64(IV[12]‖CT‖Tag[16])` 不变。
3. **依赖与用例**：crate 依赖栈保持 1.9.1 状态未变（审计口径见 [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)）；实测用例数 58 → **61**（`cargo test`）。

## 1.9.0 变更（re-export 补齐，旧路径一个不删）

1.9.0 不改任何函数签名、错误文案与线格式，只把「本来要用户自己加依赖、自己拼路径」的东西搬到 crate 根：

1. **`pub use hex;`**：`crossmool::hex::decode("0123…")` 与 `crossmool::hex::encode(bytes)` 直接可用，**不需要在 `Cargo.toml` 里再加一个 `hex` 依赖**。此前要么自己加依赖，要么绕 `crossmool::encoding::from_hex`。
2. **`sm2` / `sm3` / `sm4` / `encoding` 四个模块在 crate 根全部 re-export**：`crossmool::encrypt_gcm_hex(...)` 与 `crossmool::sm4::encrypt_gcm_hex(...)` 两种写法都成立，`crossmool::generate_keypair_hex` 与 `crossmool::sm2::generate_keypair_hex` 同理。写长路径、写短路径都是稳定 API。
3. **旧路径一个都没删**：`crossmool::sm4::…`、`crossmool::encoding::from_hex`、`crossmool::sm3::digest_hex` 等在 1.9.0 继续编译，既有代码一行都不用改。
4. SM4-GCM 的 AAD 默认不用（见下文 AAD 一节）；决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。
5. 本轮实测用例数：**58 项**（`cargo test`；1.8.0 是 53 项，新增用例覆盖 re-export 的两条路径与 `hex` 直用）。

## 1.8.0 参数顺序变更（破坏性：只改顺序）

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。函数名、返回类型（`Result<T, String>`）、错误文案与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `sm2::encrypt_with_raw_public_key(plain, pub)` | `sm2::encrypt_with_raw_public_key(pub, plain)` |
| `sm2::decrypt_with_raw_private_key(ct, priv)` | `sm2::decrypt_with_raw_private_key(priv, ct)` |
| `sm2::sign_bytes_der(msg, &priv)` | `sm2::sign_bytes_der(&priv, msg)` |
| `sm2::verify_bytes_der(msg, &sig, &pub)` | `sm2::verify_bytes_der(&pub, msg, &sig)` |
| `sm2::encrypt_sign_with_raw_keys(msg, pub, priv)` | `sm2::encrypt_sign_with_raw_keys(pub, priv, msg)` |
| `sm2::verify_decrypt_with_raw_keys(&ct, &sig, pub, priv)` | `sm2::verify_decrypt_with_raw_keys(pub, priv, &ct, &sig)` |
| `sm3::hmac_hex(msg, &key)` / `hmac_verify(msg, &key, &mac)` | `sm3::hmac_hex(&key, msg)` / `hmac_verify(&key, msg, &mac)` |
| `sm4::encrypt_gcm_with_aad(key, plain, to_base64, aad)` | `sm4::encrypt_gcm_with_aad(key, plain, aad, to_base64)` |
| `sm4::encrypt_gcm_iv_with_aad(key, plain, iv, to_base64, aad)` | `sm4::encrypt_gcm_iv_with_aad(key, plain, iv, aad, to_base64)` |
| `sm4::encrypt_gcm_string_with_aad(key, plain, to_base64, aad)` | `sm4::encrypt_gcm_string_with_aad(key, plain, aad, to_base64)` |

> ⚠️ **同类型相邻参数换序，编译器不会报错**：`&[u8]` 与 `&[u8]`、`&str` 与 `&str` 互换后
> Rust 照样编译通过，`cargo build`、`cargo clippy` 都给不出提示，只会静默产出错误密文或
> `Err`。必须逐个核对调用点；`#[allow(deprecated)]` 之类消警对这类错误毫无帮助。
>
> 跨语言完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## 安装

本 crate **尚未发布到 crates.io**，当前通过本地路径或 Git 引入：

```toml
[dependencies]
crossmool = { version = "1.9.3", path = "../crossmool" }          # 同仓库内使用
```

（`git = ...` 形式的引用要等正式发布并打 tag 后才可用，现在请用 path 或 `.crate`。）

也可以先用 `cargo package` 打出 `.crate` 再引用：

```bash
cd rust/crossmool && cargo package --allow-dirty
# target/package/crossmool-1.9.3.crate
```

环境要求：Rust 1.95.0 或以上。

## 60 秒快速开始

```rust
use crossmool::{sm2, sm3, sm4};

fn main() {
    let msg = "hello 国密";

    // 1. 生成密钥对（HEX：公钥 130 字符 04||X||Y，私钥 64 字符）
    let (pub_hex, priv_hex) = sm2::generate_keypair_hex().unwrap();

    // 2. 加密 / 解密（密文顺序 C1C3C2，key 在前）
    let ct = sm2::encrypt_with_raw_public_key_hex(&pub_hex, msg.as_bytes()).unwrap();
    let pt = sm2::decrypt_with_raw_private_key_hex(&priv_hex, &ct).unwrap();
    assert_eq!(pt, msg.as_bytes());

    // 3. 签名 / 验签（签名是 DER 编码的字节；key 在前、原文居中、签名/公钥位置见下）
    let priv_bytes = crossmool::encoding::from_hex(&priv_hex).unwrap();
    let pub_bytes  = crossmool::encoding::from_hex(&pub_hex).unwrap();
    let sig = sm2::sign_bytes_der(&priv_bytes, msg.as_bytes()).unwrap();
    assert_eq!(sm2::verify_bytes_der(&pub_bytes, msg.as_bytes(), &sig).unwrap(), true);

    // 4. SM3 摘要与 HMAC-SM3（HMAC 也是 key 在前）
    let digest = sm3::digest_hex(msg.as_bytes());          // 64 字符 HEX
    let hmac_key = sm3::generate_hmac_key(32).unwrap();
    let mac = sm3::hmac_hex(&hmac_key, msg.as_bytes());

    // 5. SM4-GCM（key 在前；12 字节 IV + 128 位 tag，Hex(IV||CT||Tag)）
    let sm4_key = sm4::generate_key();
    let sm4_ct  = sm4::encrypt_gcm_string(&sm4_key, msg, false).unwrap();
    let sm4_pt  = sm4::decrypt_gcm_to_string(&sm4_key, &sm4_ct).unwrap();
    assert_eq!(sm4_pt, msg);
}
```

> Rust 的 `verify_bytes_der` 是 **`(公钥, 原文, 签名)`**——与 C、C++、C#、Java、Go、Python、JavaScript 完全一致（1.8.0 起）。1.7.x 的 `(原文, 签名, 公钥)` 已作废，跨语言复制旧代码前必须先核对顺序。

## 加密并签名（一次调用）

```rust
let (ct, sig) = sm2::encrypt_sign_with_raw_keys(&pub_hex, &priv_hex, msg.as_bytes())?;
let back = sm2::verify_decrypt_with_raw_keys(&pub_hex, &priv_hex, &ct, &sig)?;
assert_eq!(back, msg);
```

签名对象是**输出的密文文本**（不是明文）；四参数顺序 `(签名方公钥, 解密方私钥, 密文, 签名)` 在 8 种语言里完全一致（1.8.0 起）。

## 格式约定（8 种语言一致，不需要自己决定）

| 项目 | 约定 |
| --- | --- |
| SM2 公钥 | 非压缩点 `04‖X‖Y`，HEX 130 字符（裸 65 字节亦可） |
| SM2 私钥 | 裸标量 32 字节 / HEX 64 字符 |
| 密文顺序 | **C1C3C2**（`C1‖C3‖C2`） |
| 签名 | DER 编码（`sign_bytes_der` / `verify_bytes_der`） |
| USER_ID | `1234567812345678`（固定） |
| SM4 | 默认仅 GCM，12 字节 IV，128 位 tag，`Hex(IV‖CT‖Tag)`；CBC/ECB 为弃用兼容模式，线格式见下节 |
| 字符集 | 默认 UTF-8；输出默认 HEX。Base64 仅 SM4-GCM 可选，CBC/ECB 恒为 Hex |

若必须与存量系统对接 `X.509 / PKCS#8 / PEM`，可用 `encrypt_with_public_pem*`、`decrypt_with_private_pem*` 系列；**它们不是默认路径**，跨语言默认一律走裸 HEX。

## SM4-GCM 可选 AAD（1.7.0 新增；`aad` 在 `iv` 之后、`to_base64` 之前）

`aad`（附加认证数据）在 8 种语言里都是**居中可选参数**：位置在 `iv` 之后、`to_base64` 之前（不传 IV 的变体就是明文之后）；不传 / 空切片 `&[]` = 无 AAD，输出与不加 AAD 的旧接口**逐字节相同**；线格式不变，仍是 `Hex(IV[12]‖密文‖Tag[16])`，AAD 只进 Tag、不进密文，所以**不能随密文传给对端，必须由业务协议另行约定**（例如报文头里的 `orderId`）。AAD 不一致时返回 `Err(String)`（`gcm` 校验失败），不会静默当成空 AAD，也不会解出错误明文。CBC / ECB **不支持** AAD。

| 函数 | 用途 |
|------|------|
| `encrypt_gcm_with_aad(key, plain, aad, to_base64)` | 随机 IV 加密 |
| `encrypt_gcm_iv_with_aad(key, plain, iv, aad, to_base64)` | 固定 IV 加密 |
| `encrypt_gcm_hex_with_aad` / `encrypt_gcm_hex_iv_with_aad` | 恒 Hex 输出（随机 / 固定 IV） |
| `encrypt_gcm_base64_with_aad` / `encrypt_gcm_base64_iv_with_aad` | 恒 Base64 输出（随机 / 固定 IV） |
| `encrypt_gcm_string_with_aad(key, plain, aad, to_base64)` | 字符串明文 |
| `decrypt_gcm_with_aad(key, encoded, aad)` | 自动识别 Hex / Base64 |
| `decrypt_gcm_from_hex_with_aad` / `decrypt_gcm_base64_with_aad` | 指定编码解密 |
| `decrypt_gcm_to_string_with_aad` / `decrypt_gcm_base64_to_string_with_aad` | 解密为 UTF-8 字符串 |

```rust
let key = sm4::generate_key();
let aad = b"orderId=20261228";
let sealed_ = sm4::encrypt_gcm_string_with_aad(&key, "hello 国密", aad, false)?;
let opened  = sm4::decrypt_gcm_to_string_with_aad(&key, &sealed_, aad)?;
```

> 全部返回 `Result<_, String>`；`iv` 长度不是 12 字节时直接 `Err`。

**AAD 默认不用。** 只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防止重放或把该上下文绑到密文」时才带 AAD（典型：报文头里的 `orderId`、协议版本号）；拿不准就用同族不带 `_with_aad` 的函数，空 AAD 与不加 AAD 逐字节相同。决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**结论先说：新项目禁止使用这两个模式，一律用 SM4-GCM（`encrypt_gcm` / `decrypt_gcm`）。**
它们存在的唯一理由是对接十年前就把 `SM4/CBC/PKCS5Padding`（16 字节块下等价 PKCS#7）或 `SM4/ECB/PKCS5Padding` 固化进报文、且不由本库团队改造的老系统。库不提供它们，调用方只会自己拿 `sm4` crate 拼轮函数、IV 拼接和填充——那才是更大的风险源。

为什么弃用：

- **无完整性保护**：没有 MAC、没有认证标签，密文被改动解密侧也察觉不到（GCM 会直接失败）。
- **ECB 泄漏明文结构**：相同明文块 → 相同密文块，重复字段与对齐的报文结构一眼可辨。
- **CBC 可被填充预言（padding oracle）与块重排利用**：主动攻击者能借"填充错误 / 其它错误"的差异逐块还原明文。
- **PKCS#7 校验只降低伤害**：它能避免把未去填充的数据交出去，但不构成认证加密，不能当安全边界。

Rust 侧这两个模式用 `#[deprecated(note = "...")]` 标注，**调用点会产生 `deprecated` 警告**（故意的，用来提示后来者）。确实要对接老系统时，在自己代码里最小范围消警：

```rust
#[allow(deprecated)]                       // 只包住真正需要调用的那一小块
fn call_legacy_sm4(key: &[u8], ct: &str) -> Result<String, String> {
    crossmool::sm4::decrypt_cbc_to_string(key, ct)
}
```

别把 `#![allow(deprecated)]` 写在模块或 crate 级——那样全项目的告警一起消失。**消警只关掉编译器的提醒，不等于安全**：上面的弃用理由一条都没变，风险由调用方承担。

契约（8 种语言一致，权威版本见 `userdoc/sm4-cbc-ecb-spec.md`）：

| 项目 | 约定 |
| --- | --- |
| key | 16 字节，字符串形态为 **32 个 hex 字符**；Rust 这几个 API 收 `&[u8]`（16 字节原始密钥），hex 串用 `encoding::from_hex` 转一次 |
| 填充 | 固定 PKCS#7、块长 16、无选项；长度已对齐时追加整块 `0x10`，空明文也产生一个填充块 |
| CBC 输出 | `Hex(IV[16] ‖ 密文)`，IV 默认随机，解密时取前 32 个 hex 字符作 IV |
| ECB 输出 | `Hex(密文)`，无 IV，确定性输出（同一 key + 明文 → 同一密文） |
| 解密输入 | **只接受 Hex**（严格 hex 解析）。CBC/ECB 只有 Hex 一条编码路径，与另外 7 种语言一致；Base64 只存在于 SM4-GCM。非法 hex 直接 `Err`，不做 Base64 兜底、不做自动识别 |
| 填充非法 | 返回 `Err(...)`，**不返回部分数据、不返回空串**；长度/格式/IV 非法同样 `Err` |

实现细节（审查用）：链接模式与填充**全部来自 RustCrypto**——CBC 走 `cbc` crate、ECB 走 `ecb` crate，填充用 `cipher` 的 `block_padding::Pkcs7`（`encrypt_padded_vec` / `decrypt_padded_vec`）；本库只负责 key/IV 校验、Hex 线格式与错误文案。去填充由 `cbc`/`ecb` 做整块恒定时间校验，非法填充返回 `Err`；本库不再自己实现轮函数链接、XOR 链或填充校验。

API（模式词在前、编码在后）：

没有 `to_base64` 参数：CBC/ECB 的输出恒为 Hex，解密恒只吃 Hex。

- CBC：`encrypt_cbc(key, plain) -> String`（随机 IV）、`encrypt_cbc_with_iv(key, plain, iv) -> String`、`encrypt_cbc_hex(key, plain, iv) -> String`（与 `encrypt_cbc_with_iv` 等价的兼容别名）、`encrypt_cbc_string(key, plain) -> String`；`decrypt_cbc(key, cipher_hex) -> Vec<u8>`、`decrypt_cbc_to_string(key, cipher_hex) -> String`。
- ECB：`encrypt_ecb(key, plain) -> String`、`encrypt_ecb_hex(key, plain) -> String`（与 `encrypt_ecb` 等价的兼容别名）、`encrypt_ecb_string(key, plain) -> String`；`decrypt_ecb(key, cipher_hex) -> Vec<u8>`、`decrypt_ecb_to_string(key, cipher_hex) -> String`。
- `encrypt_cbc_with_iv` 的 `iv` 必须是 16 字节，否则 `Err`（文案同时含 `IV` 与 `16`）。
- 随机 IV 可用 `generate_cbc_iv() -> [u8; 16]`（它本身不弃用，只对上面两个模式有意义）。

示例：

```rust
use crossmool::{encoding, sm4};

// 弃用警告只在本函数体内放行；换到别的文件照样会警告——这是有意保留的提醒
#[allow(deprecated)]
fn legacy_cbc_ecb() -> Result<(), String> {
    // key 走 32 个 hex 字符；Rust 这几个 API 收 16 字节原始密钥
    let key = encoding::from_hex("0123456789abcdeffedcba9876543210")
        .map_err(|e| format!("invalid key: {e}"))?;

    // 1) CBC + 随机 IV：输出 Hex(IV[16] ‖ 密文)
    let ct = sm4::encrypt_cbc(&key, "hello 国密".as_bytes())?;
    let pt = sm4::decrypt_cbc_to_string(&key, &ct)?;   // 填充非法在这里 Err
    assert_eq!(pt, "hello 国密");

    // 2) 自己掌控 IV：encrypt_cbc_with_iv 收字节 IV（必须 16 字节）
    let iv = sm4::generate_cbc_iv();                   // [u8; 16]，随机
    let ct2 = sm4::encrypt_cbc_with_iv(&key, "hello 国密".as_bytes(), &iv)?;
    assert!(ct2.starts_with(&encoding::to_hex(&iv)));
    let _ = sm4::encrypt_cbc_hex(&key, "hello 国密".as_bytes(), &iv)?;   // 等价别名

    // 2.5) 解密只吃 Hex：同一份字节串的 Base64 文本会被拒绝（不再自动识别编码）
    assert!(
        sm4::decrypt_cbc(
            &key,
            "AAECAwQFBgcICQoLDA0OD6miaIg6M2MVusDJyf81CrHgBKi63bdW9pPLw/lsS66u"
        )
        .is_err()
    );

    // 3) 固定 IV 复现 testcase 向量（仅测试/回放用，生产禁止固定 IV）
    let fixed_iv = encoding::from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
    let plain = encoding::from_hex("0123456789abcdeffedcba9876543210").unwrap();
    let kat = sm4::encrypt_cbc_hex(&key, &plain, &fixed_iv)?;
    assert_eq!(
        kat,
        "000102030405060708090a0b0c0d0e0f\
         a9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae"
    );

    // 4) ECB：无 IV，输出 Hex(密文)；同一 key + 明文 → 同一密文
    let ecb_ct = sm4::encrypt_ecb_hex(&key, &plain)?;
    assert_eq!(
        ecb_ct,
        "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2"
    );
    assert_eq!(sm4::decrypt_ecb(&key, &ecb_ct)?, plain);

    Ok(())
}
```

> 固定 IV 只用于**复现测试向量 / 回放历史报文**。生产环境若必须用 CBC，请每次都取新的随机 IV（默认的 `encrypt_cbc` 就是）。ECB 连 IV 都没有，这是它最致命的地方——它的密文可以按块重排、按块替换。

跨语言向量与验收：`testcase/sm4-modes/vectors.json`（含 GB/T 32907 附录 A 单块向量、CBC/ECB 完整用例与负向用例），只要有一个语言的线格式或填充不符，互通矩阵对应行立刻变红。规范全文见 `userdoc/sm4-cbc-ecb-spec.md`。

## 构建与测试

```bash
cd rust/crossmool
cargo test                       # 61 个 lib 用例（另含集成用例；无文档测试）
cargo package --allow-dirty      # 产出 target/package/crossmool-1.9.2.crate
```

## 1.9.1 变更（Rust）

- 版本号对齐 1.9.1，与其它 7 种语言同一发布批次；公开函数、参数顺序、`Result` 返回、错误文案与线格式一律不变（当时的 banner 原文即「无 API、无行为变化，只推进 `Cargo.toml`」）。

## 1.8.0 变更（Rust）

- 版本号对齐 1.8.0，与其它 7 种语言同一发布批次。
- **全语言统一参数顺序**：密钥在前、数据在后、IV / 签名 / AAD 居中、编码开关垫底。
  Rust 侧受影响的是 `sm2` 的 sign / verify / encrypt_sign / verify_decrypt 系列与
  `sm3::hmac*`、`sm4` 的 AAD 变体（`aad` 移到 `to_base64` 之前）。逐个对照见开头那张表。
- **不变**：所有公开函数名与个数、`Result<T, String>` 返回、错误文案、`#[deprecated]` 标注、
  以及全部线格式；`cargo test` 与 8 语言互通矩阵的期望值逐字节不变。
- 迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见
  [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## 1.5.0 变更（Rust）

1. `sm2::encrypt_with_public_pem*` 系列与 `sm2::encrypt_sign*` 系列拒绝空明文，统一返回 `Err("plaintext must not be empty".to_string())`；空消息签名保持原有行为。
2. `sm2::encrypt_sign` / `sm2::verify_decrypt` 的签名改为 **DER 编码的十六进制串**，与其他实现一致；同时修正签名对象为"密文的小写十六进制文本"（此前错误地对明文签名，导致无法互通）。
3. 新增原始密钥入口：`encrypt_with_raw_public_key(Ing)`、`decrypt_with_raw_private_key(Ing)`、`sign_bytes_der`、`verify_bytes_der`、`encrypt_sign_with_raw_keys`、`verify_decrypt_with_raw_keys`。
4. 新增 DER 签名编解码：`raw_signature_to_der`、`der_signature_to_raw`（畸形输入返回 `Err`，不 panic）。
5. 移除未使用的 `hmac = "0.12"` 直接依赖（HMAC-SM3 由库内实现）。
6. 库内无 `println!` / `dbg!` 输出；`SerialKeyPair` 的 `Debug` 只输出 `<redacted>`。

## 1.5.1 变更（Rust）

- 版本号对齐 1.5.1，与其它 7 种语言同一发布批次。
- 文档重写：补齐可编译的快速开始、格式约定表、参数顺序提示（此前 ReadMe 无示例，且把 X.509/PKCS#8 写成默认格式，与实际默认的裸 HEX 不符）。

## 1.6.0 变更（Rust）

- 版本号对齐 1.6.0，与其它 7 种语言同一发布批次。
- 新增 **SM4-CBC / SM4-ECB 兼容模式**，全部带 `#[deprecated(note = "...")]`：`encrypt_cbc`、`encrypt_cbc_with_iv`、`encrypt_cbc_hex`、`encrypt_cbc_string`、`decrypt_cbc`、`decrypt_cbc_to_string`、`encrypt_ecb`、`encrypt_ecb_hex`、`encrypt_ecb_string`、`decrypt_ecb`、`decrypt_ecb_to_string`，以及 `generate_cbc_iv`。**仅为对接已固化 `SM4/CBC/PKCS7` 报文的老系统，新项目一律用 SM4-GCM。**
- 线格式：CBC `Hex(IV[16] ‖ 密文)`（IV 默认随机，解密取前 16 字节），ECB `Hex(密文)`；填充固定 PKCS#7，长度对齐时追加整块 `0x10`，空明文产生一个填充块。
- **CBC/ECB 严格 Hex**：去掉 `to_base64` 参数与解密端的 Hex/Base64 自动识别，`decrypt_cbc` / `decrypt_ecb` 只接受 Hex，非法 hex 直接 `Err`。跨语言线格式因此与另外 7 种语言完全一致；Base64 只保留在 SM4-GCM。
- 填充校验失败返回 `Err`，不返回部分明文；末块全量比较、不提前返回，中间缓冲 `zeroize` 清零。未引入新依赖，块运算复用 `sm4` crate 的块 trait。
- 快速开始与格式约定里的版本号同步改为 1.6.0；1.5.1 及更早的变更记录保留不动。

## 1.7.0 变更（Rust）

- 版本号对齐 1.7.0，与其它 7 种语言同一发布批次。
- **SM4-GCM 新增可选 AAD**（`aad` 末位可选、空切片即无 AAD）：`encrypt_gcm_with_aad`、`encrypt_gcm_iv_with_aad`、`encrypt_gcm_hex_with_aad`、`encrypt_gcm_hex_iv_with_aad`、`encrypt_gcm_base64_with_aad`、`encrypt_gcm_base64_iv_with_aad`、`encrypt_gcm_string_with_aad`、`decrypt_gcm_with_aad`、`decrypt_gcm_from_hex_with_aad`、`decrypt_gcm_base64_with_aad`、`decrypt_gcm_to_string_with_aad`、`decrypt_gcm_base64_to_string_with_aad`。AAD 只进 Tag（`aes-gcm` 的 `encrypt_inout_detached(nonce, aad, buf)` 原生支持，不加自研 GHASH），线格式仍是 `Hex/Base64(IV‖CT‖Tag)`，空 AAD 输出与旧接口逐字节相同，AAD 不一致返回 `Err`。旧函数一个不删。
- **`verify_*` 失败语义统一**：验签不通过返回 `Ok(false)`，不再返回 `Err(...)`；只有参数非法（hex 解不开、公钥/签名格式错）才 `Err`。这样调用方 `?` 之后拿到的就是布尔值，与另外 7 种语言一致。
- **SM2 私钥标量范围**：解析裸私钥时要求 `1 ≤ d ≤ n-2`，`d = n-1` 或越界直接报错（`d = n-1` 能建钥但永远签不出可验证签名）。
- **SM2 加密不再自研**：`sm2` 升到 0.14（自带 `pke`，GB/T 32918.4，`Mode::C1C3C2`），删除手写的 KDF、`C1‖C3‖C2` 组装、C3 校验与曲线点乘。加密走 `pke::EncryptingKey::new_with_mode(pk, C1C3C2).encrypt(rng, msg)`，解密走 `pke::DecryptingKey::decrypt`；本库只保留线格式体检（`0x04` 前缀、`1+2*32+32` 长度下界）与统一的失败文案。
- **SM4-GCM 不再自研**：删除手写的 `gf128_mul` / `ghash` / `inc32` / `gcm_encrypt` / `gcm_decrypt`，改用 RustCrypto `aes-gcm` 的 `AesGcm<Sm4, U12>`（该 AEAD 对 16 字节分组密码泛型，SM4 直接作为分组密码接入）。线格式 `Hex/Base64(IV‖CT‖Tag)`、12 字节 IV、16 字节 Tag、空 AAD 全部不变。
- **CBC/ECB 不再手写链接与填充**：改用 `cbc 0.2` / `ecb 0.2` 配合 `cipher` 的 `block_padding::Pkcs7`，删除自研的 XOR 链、`pkcs7_pad` / `pkcs7_unpad` 与 `sm4_encrypt_block` / `sm4_decrypt_block` 包装。
- 依赖栈统一到 `cipher 0.5` 谱系：`sm2 0.14`、`sm3 0.5`、`sm4 0.6`、`cbc 0.2`、`ecb 0.2`、`aes-gcm 0.11`（只留一份 `cipher`，不再同时存在两代 trait）。随机源统一 `getrandom 0.4`（`SysRng`，签名侧经 `rand_core::UnwrapErr` 转成不可失败 RNG）。
- **随机源收口为 `getrandom`**：`generate_key` / `generate_cbc_iv` / `generate_hmac_key` / `encrypt_gcm` 的随机 IV 全部走 `getrandom::fill`；熵源不可用时 `Result` 入口返回 `Err("CSPRNG unavailable: ...")`，结构上无法返回错误的入口（`generate_key`、`generate_cbc_iv`）直接 panic——与 `rand::rngs::OsRng` 的既有行为一致，绝不退回可预测字节。`rand` 从 runtime 依赖降为 dev-dependency。
- **MSRV 提到 1.87**（`cipher 0.5` 谱系与 `is_multiple_of` 的要求），`Cargo.toml` 已声明 `rust-version = "1.87"`。
- **线格式与 API 全部不变**：所有公开函数签名、Hex/Base64 编码、SM2 密文 `04‖X‖Y‖C3‖C2`、签名 DER、CBC/ECB 固定 key+IV 密文逐字节一致。验收证据：`cargo test` 42+3+2 全绿（含 Java 交叉向量、GCM KAT、PKCS#7 边界、空 C2 旧密文容忍）、`cargo clippy --all-targets` 零告警、8 语言互通矩阵 64/64 通过。

依赖分工（本 crate 只做易用层，基础算法一律来自 RustCrypto）：
SM2 签名/曲线/PKE → `sm2`；SM3/HMAC-SM3 → `sm3`；SM4 分组密码 → `sm4`；GCM（CTR + GHASH + 长度块）→ `aes-gcm`；CBC/ECB 链接与 PKCS#7 → `cbc` / `ecb` / `cipher`；
其余 `base64` / `hex` / `getrandom` / `subtle` / `zeroize` 负责编码、随机数与内存清理。随机数只有一个来源：`getrandom`（OS CSPRNG），`rand` 已降为 dev-dependency（只在测试里生成随机明文）。
本 crate 内**没有任何自实现的密码学原语**：没有 KDF、没有 GHASH、没有块链接、没有填充校验，全部是 RustCrypto 的公开 API + 线格式转换。

## 互操作探针

```bash
cd testcase/interop-150/probe_rust
cargo run --bin probe -- ref_rust.json            # 生成 Rust 参考向量
cargo run --bin probe -- verify ref_rust.json     # 自校验，退出码 0 表示通过
```

## 参与贡献

只接受 issue 与建议（暂不接受代码 PR：未来会更换 LICENSE，届时再开放）。

## License

LGPL-v3（初期阶段为减少碎片化采用 LGPL-v3，目标将来切换为 Apache）。
