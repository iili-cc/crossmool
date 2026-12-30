# crossmool

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

Cross-language SM2/SM3/SM4 cryptographic utilities. The Python implementation is fully interoperable with the Java/Go/Rust/C/C++/C#/JavaScript implementations in the [crossmool](https://gitee.com/iilic/crossmool) project.

## Features

- **SM2** — asymmetric encryption/decryption and signature (C1C3C2 ciphertext, X.509 / PKCS#8 DER keys, DER signatures).
- **SM3** — hash and HMAC-SM3.
- **SM4** — symmetric GCM encryption/decryption.
- Hex and Base64 encodings supported throughout.
- Guaranteed cross-language interop (simplified Chinese, traditional Chinese and English Unicode input).

> **1.9.3（当前）**：**Python 侧本版没有任何代码变更**——`pyproject.toml` 与 `__version__` 从 1.9.2 推进到 1.9.3，公开函数名、参数顺序、异常类型与线格式与 1.9.2 完全一致，调用代码一行都不用改。1.9.3 的实质变更集中在 C（删除两个 fail-open 验签函数）、C++（无 GmSSL 时改为编译期 `#error`）与 C#（新增字符串密钥入口）。用例数保持 **163 项**，1.9.3 已重跑：`pytest -q` → 163 passed。

> **1.9.2（历史，规则仍然有效）**：无新增公开函数、无参数顺序变化，但有**一处行为变更**——6 个带 `iv` 形参的 GCM 入口（`encrypt_gcm`、`encrypt_gcm_hex`、`encrypt_gcm_base64`、`encrypt_gcm_string`、`encrypt_gcm_string_with_iv`、`encrypt_gcm_string_with_iv_base64`）在 `iv=None` **或 `iv=b''`** 时都生成随机 12 字节 IV（1.9.1 及更早：`b''` 抛 `ValueError`）；`iv` 非空且不是 12 字节仍抛 `ValueError('SM4 GCM IV must be 12 bytes')`。IV 始终随密文输出，线格式不变。依赖 `gmssl` 保持 3.2.2。

## 1.9.2 变更（`iv=b''` 等同随机 IV）

1.9.2 不改任何函数名、参数顺序、异常类型与线格式，只统一了一处空值口径。

1. **`iv=b''` 现在等同 `iv=None`（行为变更）**：所有带 `iv` 形参的 GCM 入口在 IV 为空（`None` 或长度 0 的 `bytes`）时生成随机 12 字节 IV；1.9.1 及更早，`None` 是随机、`b''` 却抛 `ValueError`——同一个"没给 IV"的意图得到两个结果，也和另外 7 种语言不一致。
2. **非 12 字节仍报错**：`iv` 非空且长度 ≠ 12 时照旧抛 `ValueError('SM4 GCM IV must be 12 bytes')`，不静默补齐、不截断。IV 一律随密文输出，线格式 `Hex|Base64(IV[12]‖CT‖Tag[16])` 不变。
3. **依赖与用例**：`gmssl` 保持 3.2.2 未变（审计口径见 [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)）；用例数 155 → 163（`pytest -q`），新增用例覆盖 `iv=b''` 语义与负向长度。

## 1.9.0 变更（`encrypt_gcm_string` 增加关键字专用 `iv`）

1.9.0 不改任何既有函数名、参数顺序与线格式，只给字符串入口补了一个**关键字专用**参数，并把 AAD 的取用口径写死：

1. **`encrypt_gcm_string(key, plain_text, aad=b'', to_base64=False, *, iv=None)`**：`iv` 在 `*` 之后，只能按关键字传，默认 `None` = 随机 12 字节 IV。以前"字符串明文 + 固定 IV"必须先自己 `encode()` 再调 `encrypt_gcm`，现在一行写完，跨语言复现向量不用再绕。既有的按位置调用 `encrypt_gcm_string(key, text, aad, to_base64)` **语义与输出不变**，不需要改一行。
2. **`aad` 省略即无 AAD**：默认值仍是 `b''`，`aad=None` 等价；只有「上下文不随密文一起传输、但接收方能用同样规则确定性重算、且需要防重放/绑定」时才带 AAD。决策规则见 `userdoc/public_function_specification.md` §2.5，8 语言逐入口调用样例见 `userdoc/sm4-gcm-call-samples.md`。
3. 本轮实测用例数：**155 项**（`pytest -q`）。

## 1.8.0 参数顺序变更（Breaking）

1.8.0 把 8 种语言的全部公开函数统一成同一套参数顺序：**密钥最前，数据其次，IV / 签名 / AAD 居中，编码开关垫底**。函数名、返回类型、异常类型与线格式一律不变。

| 旧调用（1.7.x） | 新调用（1.8.0） |
|---|---|
| `SM2Util.encrypt(content, public_key)` | `SM2Util.encrypt(public_key, content)` |
| `SM2Util.decrypt(cipher, private_key)` | `SM2Util.decrypt(private_key, cipher)` |
| `SM2Util.sign(content, private_key)` | `SM2Util.sign(private_key, content)` |
| `SM2Util.verify(content, public_key, signature)` | `SM2Util.verify(public_key, content, signature)` |
| `SM2Util.verify_str(content, public_key, signature)` | `SM2Util.verify_str(public_key, content, signature)` |
| `SM2Util.encrypt_sign(content, enc_public_key, sign_private_key)` | `SM2Util.encrypt_sign(enc_public_key, sign_private_key, content)` |
| `SM2Util.verify_decrypt(cipher, signature, sign_pub, dec_priv)` | `SM2Util.verify_decrypt(sign_pub, dec_priv, cipher, signature)` |
| `SM3Util.hmac_str(data, key)` / `hmac_verify(data, key, mac)` | `SM3Util.hmac_str(key, data)` / `hmac_verify(key, data, mac)` |
| `SM4Util.encrypt_gcm_string(key, plain, to_base64, aad)` | `SM4Util.encrypt_gcm_string(key, plain, aad, to_base64)` |
| `encrypt_cbc_hex(plaintext, key_hex)` / `encrypt_cbc_hex_iv(plaintext, key_hex, iv_hex)` | `encrypt_cbc_hex(key_hex, plaintext)` / `encrypt_cbc_hex_iv(key_hex, plaintext, iv_hex)` |
| `decrypt_cbc_hex(ciphertext_hex, key_hex)` / `encrypt_ecb_hex(plaintext, key_hex)` | `decrypt_cbc_hex(key_hex, ciphertext_hex)` / `encrypt_ecb_hex(key_hex, plaintext)` |

> ⚠️ **同类型相邻参数换序，解释器不会报错**：`(str, str)` / `(bytes, bytes)` 调换后
> Python 完全能跑，只会静默产出错误结果（或者把 key 当明文解）。必须逐个核对调用点，
> 关键字参数（`aad=`、`iv=`、`to_base64=`）形式的调用不受影响。
>
> 跨语言完整迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

## Installation

```bash
pip install crossmool==1.9.3
```

Requires Python 3.8+.

## Quick start

### SM2 — encrypt / decrypt / sign / verify

```python
from crossmool import SM2Util

priv, pub = SM2Util.generate_keypair_raw()

# encrypt then decrypt (Hex) - key first
cipher = SM2Util.encrypt(pub, 'hello')
assert SM2Util.decrypt(priv, cipher) == 'hello'

# sign then verify - (key, content, signature)
sig = SM2Util.sign(priv, cipher)
assert SM2Util.verify_str(pub, cipher, sig)
```

### SM3 — hash / HMAC

```python
from crossmool import SM3Util

digest = SM3Util.digest_str('hello 国密')
key = SM3Util.generate_hmac_key_to_str()
mac = SM3Util.hmac_str(key, 'hello 国密')
assert SM3Util.hmac_verify(key, 'hello 国密', mac)
```

### SM4 — GCM encrypt / decrypt

```python
from crossmool import SM4Util

key = SM4Util.generate_key()
cipher = SM4Util.encrypt_gcm_string(key, 'hello 国密')
plain = SM4Util.decrypt_gcm_to_string(key, cipher)
assert plain == 'hello 国密'
```

Key first, data second — the argument order shared by all eight crossmool
languages. The wire format is `Hex(IV[12] ‖ ciphertext ‖ Tag[16])`.

`encrypt_gcm(..., iv=...)` accepts a caller-supplied 12-byte IV. It exists for
known-answer tests and cross-language fixtures only: reusing an IV under one key
destroys GCM confidentiality and lets an attacker forge tags.

#### Optional AAD (1.7.0; `aad` sits after `iv`, before `to_base64`)

`aad` (additional authenticated data) is a **trailing optional parameter** in all
eight languages: omitted / `None` / empty `bytes` means no AAD, and the output is
**byte-identical** to the equivalent call without AAD. The wire format is unchanged
— `Hex|Base64(IV[12]‖ciphertext‖Tag[16])` — AAD only enters the tag and never the
ciphertext, so it **cannot travel with the ciphertext**; the business protocol has to
agree on it separately (e.g. an `orderId` header field). A mismatched AAD raises
`ValueError` instead of returning a wrong plaintext, with no silent fallback to empty
AAD. CBC/ECB do **not** support AAD.

```python
key = SM4Util.generate_key()
aad = b'orderId=20261228'
cipher = SM4Util.encrypt_gcm_string(key, 'hello 国密', aad=aad)   # Hex by default
plain = SM4Util.decrypt_gcm_to_string(key, cipher, aad=aad)      # raises ValueError if aad differs
```

Canonical order: `encrypt_gcm(key, plaintext, iv=None, aad=b'', to_base64=False)`; the string
entry is `encrypt_gcm_string(key, plain_text, aad=b'', to_base64=False, *, iv=None)` — since
1.9.0 its `iv` is keyword-only, so the positional calls of 1.8.0 keep their meaning. `aad=None`
equals empty AAD; passing a `str` raises `TypeError` (encode it yourself).

**AAD off by default.** Reach for AAD only when the context does *not* travel with the
ciphertext, can be recomputed deterministically by the receiver, and needs replay protection
or binding to the ciphertext (a header `orderId`, a protocol version). When in doubt, omit
`aad` — an empty AAD is byte-identical to no AAD. Full contract:
`userdoc/public_function_specification.md` §2.5; per-entry call samples for all eight
languages: `userdoc/sm4-gcm-call-samples.md`.

**不关心 AAD 就不传**：10 个 GCM 入口的 `aad` 默认值都是 `b''`，直接省略即可，
`aad=None` 也一样。省略 / `None` / `b''` 三种写法在固定 IV 下**输出逐字节相同**，
因为它们都只在核心处走一次 `_normalize_aad`，没有第二套无 AAD 实现。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

> **新项目禁止使用，一律用 SM4-GCM。** 这两个模式存在的唯一理由是兼容十年前就把
> `SM4/CBC/PKCS7` / `SM4/ECB/PKCS7` 固化进报文的老系统；它不是一个"多一种选择"的选项。

为什么弃用：

- 都没有完整性保护：没有 MAC、没有认证标签，密文被改动不会被发现（对比 GCM 的 Tag 校验）。
- ECB 是确定性分组加密：相同明文块产生相同密文块，直接泄漏明文结构与重复模式。
- CBC 必须依赖 PKCS#7 填充，存在填充预言（padding oracle）与块重排/拼接攻击面。
- 本库在解密侧严格校验 PKCS#7，只能降低伤害，不能把 CBC/ECB 变成认证加密。

接口（模块级函数与 `SM4Util` 静态方法**同名、同参数顺序、同返回类型**）：
`generate_cbc_iv() -> bytes`、`encrypt_cbc_hex(key_hex, plaintext) -> str`、
`encrypt_cbc_hex_iv(key_hex, plaintext, iv_hex) -> str`、
`decrypt_cbc_hex(key_hex, ciphertext_hex) -> bytes`、
`decrypt_cbc_to_str(key_hex, ciphertext_hex) -> str`、
`encrypt_ecb_hex(key_hex, plaintext) -> str`、
`decrypt_ecb_hex(key_hex, ciphertext_hex) -> bytes`、
`decrypt_ecb_to_str(key_hex, ciphertext_hex) -> str`。

#### 弃用标注方式（Python）

Python 的弃用只体现在 docstring：每个 CBC/ECB 函数首行都写明"仅兼容旧系统、无完整性保护、
新项目必须使用 SM4-GCM"，并带 `Deprecated since 1.6.0:` 说明（源码里是纯文本标记，
未使用 Sphinx `.. deprecated::` 指令）。本库**刻意不抛 `DeprecationWarning`**：

1. 老系统批处理调用量大，每次调用都发一条警告会刷爆日志，真正的错误反而看不见；
2. 另外 7 种语言用的是编译期/静态弃用标注（`__declspec(deprecated)`、`[[deprecated]]`、
   `@Deprecated`、`[Obsolete]`、`// Deprecated:`、`@deprecated`、`#[deprecated]`），
   运行时不会发警告；Python 单独发警告会让 8 种语言行为不一致。

所以：**没有运行时警告 ≠ 可以使用**。请以 `help()` / IDE 提示里的
`Deprecated since 1.6.0` 为准。

#### 契约

- key：32 个十六进制字符（16 字节），大小写不敏感；非 hex 或长度不符直接 `ValueError`，
  不截断、不补零。
- 明文：`str` 按 UTF-8 编码，`bytes` 原样使用。
- 填充固定 PKCS#7（块长 16，无选项）：明文长度对齐时补整块 `0x10 * 16`；空明文合法，
  产生一个填充块。
- CBC 输出 `Hex(IV[16] ‖ 密文)`，IV 前置；默认随机 IV，解密取前 32 个 hex 字符作为 IV。
- ECB 输出 `Hex(密文)`，无 IV；同一 key + 明文得到同一密文。
- 填充非法、密文长度/格式非法 → 抛 `ValueError`，**不返回部分数据**。
- 参数顺序与 GCM 一致：**key 在最前**，明文/密文紧随其后（1.8.0 起；1.6.0–1.7.x 是
  「数据在前、key 在后」）。

#### 为什么填充逻辑自己实现

底层 `gmssl` 的去填充就是 `data[:-data[-1]]`：既不校验末字节范围，也不校验填充字节内容，
空输入还会 `IndexError`。把它直接套在解密结果上，等于让任意密文都"解密成功"。因此本库用
`_pkcs7_pad` / `_pkcs7_unpad` 自己实现 PKCS#7，解密时按整块逐字节比较填充；分组变换走
`one_round`，避开 `gmssl` 的自动加/去填充。

#### 示例

```python
from crossmool import SM4Util, sm4_util

key = '0123456789abcdeffedcba9876543210'

# CBC：默认随机 IV，输出 Hex(IV ‖ 密文)
cipher = sm4_util.encrypt_cbc_hex(key, 'hello 国密 CBC')
assert sm4_util.decrypt_cbc_to_str(key, cipher) == 'hello 国密 CBC'

# CBC：固定 IV，复现 testcase/sm4-modes/vectors.json 的 cbc_16b
iv = '000102030405060708090a0b0c0d0e0f'
block = bytes.fromhex('0123456789abcdeffedcba9876543210')
cbc_hex = sm4_util.encrypt_cbc_hex_iv(key, block, iv)
assert cbc_hex == (
    '000102030405060708090a0b0c0d0e0f'
    'a9a268883a336315bac0c9c9ff350ab1'
    'e004a8baddb756f693cbc3f96c4baeae')
# decrypt_*_hex 返回 bytes；*_to_str 才返回 str
assert sm4_util.decrypt_cbc_hex(key, cbc_hex) == block

# ECB：确定性输出，无 IV
ecb_hex = sm4_util.encrypt_ecb_hex(key, 'hello 国密 ECB')
assert sm4_util.decrypt_ecb_to_str(key, ecb_hex) == 'hello 国密 ECB'

# 两种调用形态等价（模块级函数 / SM4Util 静态方法）
assert SM4Util.encrypt_ecb_hex(key, 'same') == sm4_util.encrypt_ecb_hex(key, 'same')
assert SM4Util.decrypt_cbc_to_str(key, cipher) == sm4_util.decrypt_cbc_to_str(key, cipher)
```

固定 IV 只用于复现测试向量和与老报文互通；**生产环境不要指定 IV**——同一 key 下复用 IV
会泄漏明文块之间的关系。无论如何，新项目都应直接用 GCM。

完整线格式与错误语义见 [sm4-cbc-ecb-spec.md](../../userdoc/sm4-cbc-ecb-spec.md)，
冻结向量见 [vectors.json](../../testcase/sm4-modes/vectors.json)。

## Security boundary (1.5.0)

What this package guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness, checked
  against the published test vectors and against the seven other crossmool
  implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are always verified
  before any plaintext is returned. A tampered ciphertext raises `ValueError`.
- Constant-time comparison for tags and digests (`hmac.compare_digest`).
- No fail-open: a missing or broken dependency fails loudly instead of silently
  downgrading the algorithm.

What it does **not** guarantee:

- Key material in Python objects can be copied by the garbage collector, a core
  dump, or any code running in the same interpreter. There is no `mlock` and no
  reliable zeroization. High-assurance deployments must keep private keys in a
  KMS/HSM or in a native implementation with explicit zeroization.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection, or key management. Those belong to the
  protocol built on top of these primitives.

Empty-plaintext policy: SM2 encryption raises `ValueError("SM2 plaintext must
not be empty")`; SM3 of empty data, SM4-GCM of empty plaintext, and SM2 signing
of an empty message remain valid.

## Development

Editable install for development:

```bash
cd <repo-root>
pip install -e python/crossmool
```

Run the test suite:

```bash
cd python/crossmool
pytest -q
```

## 变更记录

### 1.9.3

- **无代码变更**：`pyproject.toml` 的 `version` 与 `crossmool/__init__.py` 的 `__version__` 推进到 `1.9.3`；公开函数名、参数顺序、异常类型与线格式与 1.9.2 完全一致。
- 依赖 `gmssl` 保持 3.2.2；用例数保持 163 项，1.9.3 已重跑：163 passed。

### 1.9.2

- **行为变更**：`iv=b''`（空 `bytes`）现在与 `iv=None` 一样生成随机 12 字节 IV（1.9.1 及更早抛 `ValueError`）；非空非 12 字节仍抛 `ValueError('SM4 GCM IV must be 12 bytes')`。
- 公开函数名、参数顺序、异常类型与线格式不变；`gmssl` 保持 3.2.2。本轮实测 163 项用例全绿（1.9.1 为 155 项）。

### 1.9.1

- 打包/门禁补丁：`__version__` 与 `pyproject.toml` 推进到 `1.9.1`；公开函数、参数顺序、异常类型与线格式一律不变。
- `testcase/` 改为「只收能重跑门禁的最小集」，版本/漂移/互通矩阵三道门禁首次进入源码管理。
- 1.9.0 的 `iv` 语义当时为：`iv=None` → 随机 12 字节；显式 `b''` 抛 `ValueError`（该点在 1.9.2 已改为随机 IV）。

### 1.9.0

- `encrypt_gcm_string()` 新增**关键字专用** `iv`（`*, iv=None`，默认随机 12 字节 IV）；既有按位置调用语义与输出不变。
- 其余公开函数名、参数顺序、异常类型与线格式不变；本轮实测 155 项用例全绿。

### 1.8.0（破坏性：仅参数顺序）

- 全语言统一参数顺序：密钥在前、数据在后、IV / 签名 / AAD 居中、编码开关垫底。
  `SM2Util` 的 encrypt / decrypt / sign / verify / encrypt_sign / verify_decrypt、
  `SM3Util.hmac*`、`SM4Util` 的 GCM 与 CBC/ECB 入口全部改为 key 在前；
  `aad` 落在 `iv` 之后、`to_base64` 之前。
- 不变：函数名、参数个数、返回类型、异常类型（`ValueError` / `TypeError` / `TypeError`）、
  docstring 里的 `Deprecated since 1.6.0` 标注、以及全部线格式；1.7.x 与 1.8.0 的密文与
  签名逐字节一致。
- 迁移表见 [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md)，
  规范原文见 [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md)。

### 1.6.0

- 新增 SM4-CBC / SM4-ECB 两种**已废弃**兼容模式（PKCS#7；CBC 输出 `Hex(IV[16] ‖ 密文)`，
  ECB 输出 `Hex(密文)`），仅用于互通已固化 `SM4/CBC/PKCS7` 报文的老系统；新项目一律使用
  SM4-GCM。契约见 [sm4-cbc-ecb-spec.md](../../userdoc/sm4-cbc-ecb-spec.md)，向量见
  [vectors.json](../../testcase/sm4-modes/vectors.json)。
- 弃用只在 docstring 标注（`Deprecated since 1.6.0`），刻意不抛 `DeprecationWarning`，
  与另外 7 种语言的静态弃用标注保持一致。

## License

LGPL-v3. See the [LICENSE](https://gitee.com/iilic/crossmool) file for details.
