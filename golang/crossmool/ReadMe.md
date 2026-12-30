# crossmool (Go)

> **1.10.0 新增：傻瓜式 7 入口门面（Seal）** —— `keygen` / `encrypt` / `decrypt` / `digest` / `hmac` / `sign` / `verify`，8 种语言名字与参数顺序完全一致；默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex，跨语言直接互通，不用选模式、不用管编码。
>
> 用法（8 语言并排）：[quickstart](../../userdoc/1.10.0-quickstart.md) · 行为契约：[contract](../../userdoc/1.10.0-seal-facade-contract.md) · 本版变化：[release notes](../../userdoc/1.10.0-release-notes.md)
>
> 本文以下章节描述的**细粒度 API 全部保留**（1.10.0 无破坏性变更、无线格式变化）；新项目建议直接用上面 7 个入口。

A GM (国密) toolkit for Go: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM). Canonical wire formats are shared with the
Java, Python, JavaScript, C#, Rust, C, C++ and C# bindings, so data produced by
one language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes), private key a
  32-byte scalar; signatures are DER `(r,s)` over the default user ID
  `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest, HEX by default.

> **1.9.2 changes (superseded banner)**: the HMAC-key-length change described below is still
> in force on 1.9.3; only the version numbers moved. See the 1.9.3 note above.
>
> **1.9.2 (historical)**: one breaking signature change and one dependency bump.
> `GenerateHmacKey` / `GenerateHmacKeyToStr` now **return an `error`** as their last value
> (`([]byte, error)` / `(string, error)`): a requested HMAC key length below 32 bytes is an
> explicit error instead of being silently raised to 32. Callers that pass `>= 32` only need
> to handle the extra return value. `go.mod`'s `go` directive moves to `1.26.0` and the
> indirect `golang.org/x/crypto` moves to `v0.62.0`. The 1.9.0 IV rule (nil/empty IV →
> random) is unchanged.

> ⚠️ **行为变更（Go HMAC 密钥长度）**：`GenerateHmacKey(length)` 与
> `GenerateHmacKeyToStr(length, toBase64)` 的签名在 1.9.2 变为
> `func GenerateHmacKey(length int) ([]byte, error)` /
> `func GenerateHmacKeyToStr(length int, toBase64 bool) (string, error)`。
> 1.9.1 及更早：`length < 32` 会被**静默抬到 32** 并返回密钥；1.9.2 起返回
> `error`（`"HMAC-SM3 key length must be at least 32 bytes, got N"`）。
> 影响面：只有"故意传 `< 32` 并依赖静默补齐"的调用点；`length >= 32` 的产物逐字节不变。
> 这是本版唯一需要改调用代码的改动——`go build` 会直接报错，不会静默错下去。

> **1.9.3 (current)**: **no code change on the Go side.** `version.go`'s `Version` string moves `1.9.2` → `1.9.3`; every exported name, signature, argument order, error sentinel and wire format is identical to 1.9.2, so nothing in calling code has to change. The substance of 1.9.3 lands in C (two fail-open verify functions deleted), C++ (a build without GmSSL is now a compile-time `#error`) and C# (string-key entry points). The 1.9.2 HMAC-key-length rule (`length < 32` → `error`) stays as documented. Test suite is still **101** (`go test -count=1 ./...`); it was re-run for 1.9.3: 101 PASS, 0 FAIL.

## 1.9.3 changes (Go: none)

Version bump only: `Version` in `version.go` is `1.9.3`. Nothing else moved, and the module dependency set is untouched. Upgrade requires no code change and no re-run of the cross-language interop matrix (ciphertexts and signatures are byte-identical to 1.9.2).

## 1.9.2 changes (HMAC key length returns an error + dependency bump)

1.9.2 keeps every SM4/SM2 name, argument order, wire format and the 1.9.0 IV rule. Two things move:

1. **`GenerateHmacKey` / `GenerateHmacKeyToStr` return an `error`.** Requested length `< 32` bytes is now an explicit error; 1.9.1 and earlier clamped it up to 32 silently, which is why a caller could end up with a key weaker than the documentation promised, and why Go disagreed with the other seven languages (which always rejected `< 32`). `length >= 32` produces exactly the same key bytes as before.

   ```go
   key, err := cm.GenerateHmacKey(32)          // ok
   if err != nil { /* length < 32, or CSPRNG failure */ }
   keyHex, err := cm.GenerateHmacKeyToStr(32, false)   // 64 hex chars
   ```

2. **Dependencies.** `go.mod`'s `go` directive moves `1.24.0` → `1.26.0`, and the indirect `golang.org/x/crypto` moves `v0.48.0` → `v0.62.0` (audit trail in [userdoc/1.9.2-cve-audit.md](../../userdoc/1.9.2-cve-audit.md)). Test count stays **101** (`go test ./...`).

## 1.9.0 changes (new string decrypt entry + one unified IV rule)

Go's 1.9.0 keeps every function name, argument order, return type and wire format from
1.8.0. Two things change, one of them observable:

1. **New `DecryptGcmToStringWithAAD(key []byte, ciphertextEncoded string, aad []byte)`**.
   Before it, a caller that needed AAD *and* a UTF-8 string had to either take
   `DecryptGcmStringWithAAD` (Hex only) or decode the bytes by hand. It sits next to
   `DecryptGcmStringWithAAD` and accepts Hex **or** Base64 records like `DecryptGcmWithAAD`.
2. **One IV rule across the whole `EncryptGcm*` family**: `nil` or an empty `[]byte` means
   “pick a random 12-byte IV”, and a non-empty IV of any length other than 12 bytes is an
   error. **This is a behavior change for `EncryptGcmWithIV` and `EncryptGcmWithIVAndAAD`**:
   in 1.8.0 (and earlier) passing `nil` there raised an error, now it produces a random IV
   exactly like omitting the IV. Code that relied on `nil` failing as a validation gate must
   check the length itself.
3. SM4-GCM keeps **AAD off by default** — see the AAD section below; decision rules live in
   `userdoc/public_function_specification.md` §2.5, and per-entry call samples for all eight
   languages in `userdoc/sm4-gcm-call-samples.md`.
4. Measured test count for this release: **101** (`go test ./...`).

## 1.8.0 argument order (breaking change)

1.8.0 makes all eight languages use one argument order: **key first, data second, then
IV / signature / AAD, then encoding switches**. Go was already key-first almost everywhere;
this section lists what moved and what to re-check.

| Old call (1.7.x) | New call (1.8.0) |
|---|---|
| `cm.EncryptDefault(content, publicKey)` | `cm.EncryptDefault(publicKey, content)` |
| `cm.Decrypt(ciphertext, privateKey)` | `cm.Decrypt(privateKey, ciphertext)` |
| `cm.SignDefault(content, privateKey)` | `cm.SignDefault(privateKey, content)` |
| `cm.Verify(content, publicKey, signature)` | `cm.Verify(publicKey, content, signature)` |
| `cm.EncryptSignDefault(content, encPub, signPriv)` | `cm.EncryptSignDefault(encPub, signPriv, content)` |
| `cm.VerifyDecrypt(ciphertext, signature, signPub, decPriv)` | `cm.VerifyDecrypt(signPub, decPriv, ciphertext, signature)` |
| `cm.HMAC(key, data)` — variable names | `cm.HMAC(key, data)` (unchanged; check your locals, they used to be swapped) |
| `cm.HMACToStr(data, key, toBase64)` | `cm.HMACToStr(key, data, toBase64)` |
| `cm.HMACVerify(data, key, received)` | `cm.HMACVerify(key, data, received)` |
| `cm.EncryptCbcStringWithIV(keyHex, ivHex, plain)` | `cm.EncryptCbcStringWithIV(keyHex, plain, ivHex)` |

> ⚠️ **Adjacent parameters of the same type can be swapped and still compile** — every
> Go signature above is `(string, string)` or `([]byte, []byte)`, so `go build` and `go vet`
> stay silent while the call silently produces garbage. Check every call site by hand.
>
> Full cross-language migration table: [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md);
> canonical spec: [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md).

## Install

The module path is `cc.iili.tools/crossmool`, which is **not resolvable by
`go get` today** (there is no module proxy entry and no vanity URL server). Use
one of these instead:

```go
// go.mod - same repository
require cc.iili.tools/crossmool v1.9.3
replace cc.iili.tools/crossmool => ../crossmool/golang/crossmool
```

```sh
# or vendor the package into your own repository
cp -r crossmool/golang/crossmool ./internal/crossmool
```

`replace` is the recommended form: it keeps the import path stable, so when the
module is later published the `replace` line is simply deleted.

## Quick start

```go
package main

import (
	"fmt"

	cm "cc.iili.tools/crossmool"
)

func main() {
	const msg = "hello 国密"

	// 1. Key pair (HEX: public 130 chars 04||X||Y, private 64 chars)
	pub, priv, err := cm.GenerateKeyPairHex()
	if err != nil {
		panic(err)
	}

	// 2. Encrypt / decrypt (ciphertext order C1C3C2, key first)
	ct, err := cm.EncryptDefault(pub, msg)
	if err != nil {
		panic(err)
	}
	pt, err := cm.Decrypt(priv, ct)
	if err != nil {
		panic(err)
	}
	fmt.Println(pt)

	// 3. Sign / verify - (key, content, signature): key first, signature after data
	sig, err := cm.SignDefault(priv, msg)
	if err != nil {
		panic(err)
	}
	ok, err := cm.Verify(pub, msg, sig)
	fmt.Println(ok, err)

	// 4. Encrypt+sign in one call (signature covers the emitted ciphertext)
	pair, err := cm.EncryptSignDefault(pub, priv, msg)
	if err != nil {
		panic(err)
	}
	back, err := cm.VerifyDecrypt(pub, priv, pair.Ciphertext, pair.Signature)
	fmt.Println(back, err)

	// 5. SM3 digest and HMAC-SM3 (HMAC is key-first too)
	digest := cm.DigestHex([]byte(msg))                        // 64 hex chars
	hmacKey, err := cm.GenerateHmacKeyToStr(32, false)         // 64 hex chars; 1.9.2 起返回 error
	if err != nil {
		panic(err)   // 只有 length < 32 才会走到这里
	}
	mac, err := cm.HMACToStr(hmacKey, msg, false)
	if err != nil {
		panic(err)
	}
	ok, err = cm.HMACVerify(hmacKey, msg, mac)
	fmt.Println(digest, ok, err)

	// 6. SM4-GCM, string in / string out (added in 1.5.1)
	sm4Key, err := cm.GenerateKeyHex()          // 32 hex chars
	if err != nil {
		panic(err)
	}
	sm4CT, err := cm.EncryptGcmString(sm4Key, msg)
	if err != nil {
		panic(err)
	}
	sm4PT, err := cm.DecryptGcmString(sm4Key, sm4CT)
	fmt.Println(sm4PT, err)
}
```

> Go's `Verify` takes **`(publicKey, content, signature)`** — key first, signature after the
> data — and since 1.8.0 that is the same order as C, C++, C#, Java, JavaScript, Python and
> Rust. Check the order before copying a snippet from a 1.7.x project.

## Format contract (identical in all eight languages)

| Item | Contract |
| --- | --- |
| SM2 public key | uncompressed point `04‖X‖Y`, 130 hex chars (65 raw bytes also accepted) |
| SM2 private key | raw 32-byte scalar, 64 hex chars |
| Ciphertext order | **C1C3C2** (`C1‖C3‖C2`) |
| Signature | DER `(r,s)`, hex encoded |
| USER_ID | `1234567812345678` (fixed) |
| SM4 | GCM by default, 12-byte IV, 128-bit tag, `Hex(IV‖CT‖Tag)`; CBC/ECB are deprecated compatibility-only modes |
| Charset | UTF-8 by default; output HEX by default, Base64 optional |

## SM4-GCM optional AAD (1.7.0; `aad` sits after `iv`, before `toBase64`)

`aad` (additional authenticated data) is a **trailing optional parameter** in all eight
languages: omitted / `nil` / empty `[]byte` means no AAD, and the output is **byte-identical**
to the equivalent call without AAD. The wire format is unchanged — `Hex(IV[12]‖CT‖Tag[16])` —
AAD only enters the tag and never the ciphertext, so it **cannot travel with the ciphertext**;
the business protocol has to agree on it separately (e.g. an `orderId` header field). A
mismatched AAD must fail authentication (`errors.Is(err, ErrGCMAuth)`), never silently fall
back to empty AAD and never return a wrong plaintext. CBC/ECB do **not** support AAD.

**Don’t need AAD?** Use the same-family function without the `WithAAD` suffix — it is a one-line
delegation to the AAD version with `nil`, so the output is byte-identical to “AAD = empty”:
`EncryptGcm`, `EncryptGcmWithIV`, `EncryptGcmHex`, `EncryptGcmString`, `DecryptGcm`,
`DecryptGcmHex`, `DecryptGcmToString`, `DecryptGcmString`. Do not pass `nil` by hand.

| Function | Use for |
| --- | --- |
| `EncryptGcmWithAAD(key, plain, iv, aad, toBase64)` | `iv = nil` → random 12-byte IV; `toBase64=false` → Hex |
| `EncryptGcmHexWithAAD(key, plain, aad)` | random IV, Hex output |
| `EncryptGcmStringWithAAD(keyHex, plainText, aad)` | string plaintext, Hex output |
| `DecryptGcmHexWithAAD(key, hexStr, aad)` | decrypt a Hex record |
| `DecryptGcmStringWithAAD(keyHex, cipherHex, aad)` | decrypt a Hex record to string |
| `DecryptGcmWithAAD(key, encodedData, aad)` | auto-detect Hex/Base64 (available since 1.6.0) |
| `DecryptGcmToStringWithAAD(key, encodedData, aad)` | decrypt to a UTF-8 string, auto-detect Hex/Base64 (**new in 1.9.0**) |

```go
key, err := cm.GenerateKey()                                                    // 16 bytes
aad := []byte("orderId=20261228")
sealed, err := cm.EncryptGcmWithAAD(key, []byte("hello 国密"), nil, aad, false) // nil IV → random
if err != nil {
	panic(err) // 同一个 AAD 才能解开；AAD 不一致时下面返回 ErrGCMAuth
}
opened, err := cm.DecryptGcmHexWithAAD(key, sealed, aad)
if errors.Is(err, cm.ErrGCMAuth) {
	panic("AAD or ciphertext was tampered with")
}
fmt.Println(string(opened))
```

> **AAD off by default.** Reach for AAD only when the context does *not* travel with the
> ciphertext, can be recomputed deterministically by the receiver, and needs replay
> protection or binding to the ciphertext (a header `orderId`, a protocol version). When in
> doubt, call the function without the `WithAAD` suffix — an empty AAD is byte-identical to
> no AAD.
>
> Full contract: `userdoc/public_function_specification.md` §2.5. Per-entry call samples for
> all eight languages: `userdoc/sm4-gcm-call-samples.md`.

## Errors

Encryption entry points reject an empty plaintext with `ErrEmptyPlaintext`
(check with `errors.Is`). SM2 decryption failures wrap `ErrDecrypt`; SM4-GCM
authentication failures wrap `ErrGCMAuth`. SM4 key material is length-checked
(16 bytes) and never silently truncated.

## Deprecated SM4 modes (compatibility only)

下面两个模式没有完整性保护，只为对接**已经固化报文格式**的老系统而存在。新项目一律用
SM4-GCM（见 Quick start 第 6 步）。

### SM4-CBC / SM4-ECB（⚠️ DEPRECATED，仅用于兼容老系统）

**结论：新项目禁止使用，一律用 SM4-GCM。** 保留这两个模式的唯一理由是兼容老系统——
对方十年前把 `SM4/CBC/PKCS5Padding`、`SM4/ECB/PKCS5Padding` 写进了报文，改造成本不由
本库承担；库不提供它们，调用方只能自己拼 OpenSSL / JDK 实现或手写轮函数，填充、IV 拼接、
字节序各写各的，风险比"提供一个标死弃用的函数"更大。**提供 ≠ 推荐。**

为什么弃用：

- **无完整性保护**。CBC/ECB 既没有 MAC 也没有认证标签，密文被改掉几个比特照样能解出
  "看起来正常"的明文，只能靠业务逻辑或运气发现。
- **ECB 泄漏明文结构**。相同明文块 → 相同密文块，密文的重复模式就是明文的重复模式
  （经典的分块重排/块字典问题）。
- **CBC 有填充预言与块重排**。解密侧能不能区分"填充错误"和"其他错误"本身就是一个可用信号；
  密文块也可以被重排、拼接、截断。
- **PKCS#7 严格校验只降低伤害，不构成认证加密**。本库按整块逐字节比较校验填充（不做提前
  返回，避免把填充检查做成可计时的预言），但这是缓解措施，不是安全边界。要认证就上 GCM。

Go 里的弃用是这样表达的：

- Go 没有 `@Deprecated` 注解，官方机制就是 `// Deprecated:` 文档注释。9 个 CBC/ECB 函数
  都带了这段注释，godoc / pkg.go.dev 会把它们显示成删除线，`staticcheck` 的 SA1019
  （`use of deprecated ...`）会对调用点告警。
- `//nolint` 或局部抑制只是让老代码能编过、让 CI 不红，**不改变任何安全属性**；不要当成
  "官方认可继续用"。

契约（与另外 7 种语言一致，权威文件 `userdoc/sm4-cbc-ecb-spec.md`）：

| 项 | 契约 |
| --- | --- |
| key | 16 字节 = 32 个十六进制字符；解析路径与 GCM 相同，非法 hex / 长度不符直接报错，绝不静默截断 |
| 填充 | 固定 PKCS#7，块长 16；明文长度为 16 的整数倍时也追加整块 `0x10`，空明文同样得到一个填充块 |
| CBC 输出 | `Hex(IV[16] ‖ 密文)`，IV 前置，解密一个字符串就能搞定，不用单独传 IV |
| ECB 输出 | `Hex(密文)`，无 IV，确定性输出（同 key + 同明文 → 同密文） |
| 填充非法 | 返回 `ErrSM4Padding`，不返回部分明文、不返回空串 |

导出函数（字符串形态是最短路，字节形态给需要自己管 IV 的调用方）：

| 函数 | 形态 | 说明 |
| --- | --- | --- |
| `GenerateCbcIv() ([]byte, error)` | 帮手 | 生成 16 字节随机 IV；**未标 Deprecated**，见下 |
| `EncryptCbcString(keyHex, plain string) (string, error)` | 字符串 | 内部生成随机 IV，返回 `Hex(IV‖C)` |
| `EncryptCbcStringWithIV(keyHex, plain, ivHex string) (string, error)` | 字符串 | 调用方指定 IV（32 hex 字符），IV 在明文之后（1.8.0） |
| `EncryptCbc(key, plain, iv []byte) (string, error)` | 字节 | 显式 IV，输出仍为 `Hex(IV‖C)` |
| `DecryptCbcString(keyHex, cipherHex string) (string, error)` | 字符串 | 解 `Hex(IV‖C)`，返回 UTF-8 明文 |
| `DecryptCbc(key []byte, cipherHex string) ([]byte, error)` | 字节 | 解 `Hex(IV‖C)`，填充非法返回错误 |
| `EncryptEcbString(keyHex, plain string) (string, error)` | 字符串 | 返回 `Hex(C)` |
| `EncryptEcb(key, plain []byte) (string, error)` | 字节 | 返回 `Hex(C)` |
| `DecryptEcbString(keyHex, cipherHex string) (string, error)` | 字符串 | 解 `Hex(C)` |
| `DecryptEcb(key []byte, cipherHex string) ([]byte, error)` | 字节 | 解 `Hex(C)`，填充非法返回错误 |

关于 `GenerateCbcIv`：它**故意没有**标 Deprecated。它只是生成 16 字节随机数的中性帮手，
本身不是加密模式、也不含任何加密行为（`EncryptCbcString` 内部就调它）。**别把 IV 相关 API
一并当成被禁用的**——真正被弃用的是 CBC/ECB 这两种模式。

固定 IV 只用于复现测试向量，或对接由对方指定 IV 的老系统；生产环境用 `EncryptCbcString`
（随机 IV）。同一 key + IV 复用会泄漏明文之间的异或关系。

示例（`package main` 片段，函数名与 `sm4.go` 逐字一致）：

```go
package main

import (
	"errors"
	"fmt"

	crossmool "cc.iili.tools/crossmool"
)

func main() {
	const (
		keyHex = "0123456789abcdeffedcba9876543210" // 32 hex chars = 16 bytes
		msg    = "hello 国密 CBC"
	)

	// 1. CBC with a random IV: string in, string out.
	ct, err := crossmool.EncryptCbcString(keyHex, msg)
	if err != nil {
		panic(err)
	}
	pt, err := crossmool.DecryptCbcString(keyHex, ct) // first 32 hex chars are the IV
	if err != nil {
		panic(err)
	}
	fmt.Println(pt == msg) // true

	// 2. Fixed IV: ONLY to reproduce a test vector, never in production.
	ivHex := "000102030405060708090a0b0c0d0e0f"
	vec, err := crossmool.EncryptCbcStringWithIV(keyHex, "0123456789abcdeffedcba9876543210", ivHex)
	if err != nil {
		panic(err)
	}
	// testcase/sm4-modes/vectors.json, id "cbc_16b"
	fmt.Println(vec == ivHex+"a9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae") // true

	// 3. ECB: no IV, deterministic output.
	ecbCT, err := crossmool.EncryptEcbString(keyHex, msg)
	if err != nil {
		panic(err)
	}
	ecbPT, err := crossmool.DecryptEcbString(keyHex, ecbCT)
	if err != nil {
		panic(err)
	}
	fmt.Println(ecbPT == msg) // true

	// 4. Bad padding -> ErrSM4Padding, never a partial plaintext.
	//    vectors.json, id "ecb_bad_padding" (last byte tampered).
	badHex := "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3"
	if _, err := crossmool.DecryptEcbString(keyHex, badHex); errors.Is(err, crossmool.ErrSM4Padding) {
		fmt.Println("rejected:", err)
	}

	// 5. Byte-shaped API; GenerateCbcIv is a neutral RNG helper (NOT deprecated).
	key, err := crossmool.DecodeHexString(keyHex)
	if err != nil {
		panic(err)
	}
	iv, err := crossmool.GenerateCbcIv() // 16 random bytes
	if err != nil {
		panic(err)
	}
	cbcHex, err := crossmool.EncryptCbc(key, []byte(msg), iv)
	if err != nil {
		panic(err)
	}
	raw, err := crossmool.DecryptCbc(key, cbcHex)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(iv), string(raw) == msg) // 16 true
}
```

错误判定的一个细节：`errors.Is(err, crossmool.ErrSM4Padding)` 只覆盖"填充非法"这一种；
key 非法、密文长度/格式非法、显式 IV 长度非法是另外的错误，不会被包成 `ErrSM4Padding`
（`DecryptCbc` / `DecryptEcb` 先做长度检查，只有去填充阶段返回 `ErrSM4Padding`）。所以
**务必先判 error，再使用明文**，不要只判 `ErrSM4Padding` 一种。

向量与规范：

- `userdoc/sm4-cbc-ecb-spec.md`：8 语言唯一事实来源（线格式、填充、错误语义、互通检查点）。
- `testcase/sm4-modes/vectors.json`：CBC/ECB 正例与反例，含 GB/T 32907 附录 A 单块向量
  `E(key, 0123456789abcdeffedcba9876543210) = 681edf34d206965e86b3e94f536e4246`。

## Interop probe (1.5.0 schema)

`cmd/interop150` is the Go side of the cross-language interop check.

```sh
# emit the Go vectors (schema: meta, sm3, sm3_hmac, sm2_encrypt, sm2_sign,
# sm2_encrypt_sign, sm4)
go run ./cmd/interop150 ../../testcase/interop-150/ref_go.json

# verify a vector file produced by another language
go run ./cmd/interop150 verify ../../testcase/interop-150/ref_csharp.json
```

The probe exits 0 only when every checkpoint (`sm3_ref_ok`, `sm3_hmac_ref_ok`,
`sm2_dec_ok`, `sm2_ver_ok`, `sm2_esvd_ok`, `sm4_dec_ok`, `empty_reject_ok`)
passes and `problems` is empty; missing fields are always reported, never
skipped.

## Security boundary (1.5.0)

What this package guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. A tampered ciphertext yields an error, never a
  partial plaintext.
- Constant-time comparison for tags and digests (`subtle.ConstantTimeCompare`).
- No fail-open: an unsupported curve or a failed authentication is an error, not
  a silent fallback to another algorithm.

What it does **not** guarantee:

- Erasure of key material. Go gives no control over stack copies or GC-mediated
  moves; there is no `mlock`. A `[]byte` private key may survive in memory after
  it goes out of scope. High-assurance deployments must keep keys in a KMS/HSM.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection or key management. Those belong to the
  protocol built on top of these primitives.

## 1.8.0 changes (breaking: argument order only)

- **Key-first everywhere.** `EncryptDefault` / `Encrypt` / `Decrypt` / `SignDefault` /
  `Sign` / `Verify` / `EncryptSign*` / `VerifyDecrypt`, `HMAC*`, and every SM4 entry now
  take the key first, the data second; `iv` follows the data, `aad` follows `iv`, and the
  `toBase64` flag stays last. See the table at the top.
- **Unchanged:** exported names (no aliases, no forwarding layer), return types, sentinel
  errors (`ErrEmptyPlaintext`, `ErrDecrypt`, `ErrGCMAuth`, `ErrSM4Padding`), the
  `// Deprecated:` status of SM4-CBC/ECB, and every wire format.
- Full migration table: [userdoc/1.8.0-release-notes.md](../../userdoc/1.8.0-release-notes.md);
  canonical spec: [userdoc/1.9.0-canonical-api.md](../../userdoc/1.9.0-canonical-api.md).

## 1.6.0 changes

- **Deprecated compatibility modes**: SM4-CBC and SM4-ECB (PKCS#7) for old systems
  that froze `SM4/CBC/PKCS5Padding` / `SM4/ECB/PKCS5Padding` in their wire format.
  Every CBC/ECB function carries a `// Deprecated:` doc comment (struck through in
  godoc, flagged by `staticcheck` SA1019). New projects must use SM4-GCM; see
  "Deprecated SM4 modes" above.
- New API (deprecated except the last one): `EncryptCbcString`,
  `EncryptCbcStringWithIV`, `EncryptCbc`, `DecryptCbcString`, `DecryptCbc`,
  `EncryptEcbString`, `EncryptEcb`, `DecryptEcbString`, `DecryptEcb`.
  `GenerateCbcIv` returns a 16-byte random IV, is a neutral helper rather than a
  mode, and is **not** deprecated.
- New error `ErrSM4Padding` (check with `errors.Is`) for invalid PKCS#7 padding;
  decryption never returns un-padded or partial data.
- Wire formats: CBC `Hex(IV[16]‖C)`, ECB `Hex(C)`; key 32 hex chars; padding fixed
  at PKCS#7 with a 16-byte block, always at least one block.
- Contract in `userdoc/sm4-cbc-ecb-spec.md`; cross-language vectors in
  `testcase/sm4-modes/vectors.json`. The interop probe gained `sm4_cbc_dec_ok` and
  `sm4_ecb_dec_ok` (seven to nine checkpoints).

## 1.5.1 changes

- New string-shaped SM4 helpers: `GenerateKeyHex`, `EncryptGcmString`,
  `DecryptGcmString`. Previously Go was the only language where SM4 required
  manual hex handling of both the key and the ciphertext.
- `EncryptGcmString` / `DecryptGcmString` keep the **key-first** argument order
  used by Java, C#, Python, Rust and JavaScript.
- Documentation: added a runnable quick start and the module-path `replace`
  recipe (`go get` cannot resolve `cc.iili.tools/crossmool`).