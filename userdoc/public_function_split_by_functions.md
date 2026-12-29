# Crossmool 函数索引（按功能聚合）

> **版本**: v1.0 | **文档日期**: 2026-07-07
>
> 本文档以 **功能** 为索引维度，将 8 种编程语言（C / C++ / C# / Java / Python / JavaScript / Go / Rust）中相同功能的公有方法聚合在一起。
>
> **阅读方式**: 一级目录 = 功能类别（如 SM2 加密）；二级目录 = 具体函数（如 `SM2_encrypt_utf8_to_hex`）；三级目录 = 各语言对应的调用方式。
>
> 函数命名的含义：`算法_操作_输入格式_to_输出格式`
> - `utf8` = 字符串输入/输出（UTF-8 编码）
> - `bytes` = 字节数组/二进制原始输入输出
> - `hex` = HEX 编码字符串
> - `base64` = Base64 编码字符串

> ⚠️ **参数顺序口径（1.8.0 统一）**: 本文档**所有语言**的调用示例均按 **1.8.0 统一参数顺序**书写——「密钥组 → 数据组 → iv → sig → aad → flags/出参」，即**密钥永远在前、被处理的数据紧随其后**；可选参数按该顺序排列，`toBase64` 这类输出格式开关永远最后；C 的 `out` / `out_len` 永远最后，长度 `len` 紧跟它自己的数据。
>
> - 从 **1.7.x 升级**的用户请注意：**相邻的同类型参数互换位置不会产生编译错误**（例如 `encrypt(content, publicKey)` → `encrypt(publicKey, content)`，两个参数都是 `string`），照着 1.7.x 文档或老代码抄过来的调用可能**编译通过但运行结果错误**，请逐处人工核对。逐条迁移对照见 [`1.8.0-release-notes.md`](1.8.0-release-notes.md) 第 3 节。
> - 唯一保留的语言差异见 [`1.9.0-canonical-api.md` §3](1.9.0-canonical-api.md)（命名风格、无重载语言拆成独立函数、C 的 `out`/`out_len` 在后、C 的 `len`/`charset` 就地跟随、可选 `iv`/`aad` 可省略但位置不变等）。

---

## 目录

- [1. SM2 密钥生成](#1-sm2-密钥生成)
- [2. SM2 加密](#2-sm2-加密)
- [3. SM2 解密](#3-sm2-解密)
- [4. SM2 签名](#4-sm2-签名)
- [5. SM2 验签](#5-sm2-验签)
- [6. SM2 加密并签名](#6-sm2-加密并签名)
- [7. SM2 验签并解密](#7-sm2-验签并解密)
- [8. SM3 杂凑](#8-sm3-杂凑)
- [9. SM3 HMAC 密钥生成](#9-sm3-hmac-密钥生成)
- [10. SM3 HMAC 计算](#10-sm3-hmac-计算)
- [11. SM3 HMAC 验证](#11-sm3-hmac-验证)
- [12. SM4 密钥管理](#12-sm4-密钥管理)
- [13. SM4 GCM 加密](#13-sm4-gcm-加密)
- [14. SM4 GCM 解密](#14-sm4-gcm-解密)
- [15. SM4 CBC 兼容加密（DEPRECATED）](#15-sm4-cbc-兼容加密deprecated)
- [16. SM4 ECB 兼容加密（DEPRECATED）](#16-sm4-ecb-兼容加密deprecated)
- [17. 工具函数](#17-工具函数)
- [附录: 快速查询表](#附录-快速查询表)

---

## 1. SM2 密钥生成

### SM2_generate_keypair

> 生成 SM2 密钥对（公钥 + 私钥）。返回格式取决于具体语言和调用方法。

#### SM2_generate_keypair_raw

生成原始密钥对（PEM / DER / 原始 HEX 格式）。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_generate_keypair(&keypair)` → 填充 `keypair->public_key` / `keypair->private_key`（DER 编码） |
| **C++** | `SM2Util::generateKeyPairRaw()` → `KeyPair{ publicKey, privateKey }`（HEX of X.509 / PKCS#8 DER） |
| **C#** | `SM2Util.generateKeyPair()` → JSON 字符串 `{"publicKeyHex":"...", "privateKeyHex":"..."}` |
| **Java** | `SM2Util.generateKeyPair()` → `java.security.KeyPair` 对象 |
| **Python** | `SM2Util.generate_keypair_raw()` → `(private_hex, public_hex)` 元组 |
| **Go** | `GenerateKeyPair()` → `(pubDer []byte, privDer []byte, error)` |
| **Rust** | `sm2::generate_keypair()` → `Result<SerialKeyPair, String>`（PEM 格式） |
| **JavaScript** | `SM2Util.generateKeyPairRaw()` → `KeyPair{ publicKey, privateKey }`（HEX of X.509 / PKCS#8 DER） |

> **说明**: C++ 和 JavaScript 的 `generateKeyPairRaw()` 返回格式一致：公钥为 **X.509 SubjectPublicKeyInfo DER** 的 HEX 编码，私钥为 **PKCS#8 PrivateKeyInfo DER** 的 HEX 编码，与 Go 的 `GenerateKeyPair()` 输出格式兼容。

#### SM2_generate_keypair_hex

生成 HEX 编码的密钥对（公钥和私钥均为 HEX 字符串）。

| 语言 | 调用方式 | 返回值 |
|------|----------|--------|
| **C** | `crossmool_sm2_generate_keypair_hex(&keypair)` | `keypair.public_key_hex` / `keypair.private_key_hex` |
| **C++** | `SM2Util::generateKeyPairHex()` | `KeyPair{ publicKey, privateKey }` |
| **C#** | `SM2Util.generateKeyPairHex()` | `(string publicKey, string privateKey)` 元组 |
| **Java** | `SM2Util.generateKeyPairHex()` | `SerialKeyPair` 对象（`.getPublicKey()` / `.getPrivateKey()`） |
| **Python** | `SM2Util.generate_keypair_hex()` | `{'publicKey': ..., 'privateKey': ...}` |
| **JavaScript** | `SM2Util.generateKeyPairHex()` | `KeyPair{ publicKey, privateKey }`（公钥 130 字符，私钥 64 字符） |
| **Go** | `GenerateKeyPairHex()` | `(pubHex string, privHex string, error)` |
| **Rust** | `sm2::generate_keypair_hex()` | `Result<(String, String), String>` → (pub_hex, priv_hex) |

#### SM2_generate_keypair_base64

生成 Base64 编码的密钥对。

| 语言 | 调用方式 | 返回值 |
|------|----------|--------|
| **C** | `crossmool_sm2_generate_keypair_base64(&keypair)` | `keypair.public_key_base64` / `keypair.private_key_base64` |
| **C++** | `SM2Util::generateKeyPairBase64()` | `KeyPair{ publicKey, privateKey }` |
| **C#** | `SM2Util.generateKeyPairBase64()` | `(string publicKey, string privateKey)` 元组 |
| **Java** | `SM2Util.generateKeyPairBase64()` | `SerialKeyPair` 对象 |
| **Python** | `SM2Util.generate_keypair_base64()` | `{'publicKey': ..., 'privateKey': ...}` |
| **JavaScript** | `SM2Util.generateKeyPairBase64()` | `KeyPair{ publicKey, privateKey }` |
| **Go** | `GenerateKeyPairBase64()` | `(pubB64 string, privB64 string, error)` |
| **Rust** | `sm2::generate_keypair_base64()` | `Result<(String, String), String>` → (pub_b64, priv_b64) |

#### SM2_export_public_key_pem

将公钥（HEX 或 DER 格式）导出为 PEM 字符串 (`-----BEGIN PUBLIC KEY-----`)。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_export_public_key_pem(pub_hex, &pem)` → PEM 字符串 |
| **C++** | `SM2Util::exportKeyPem(pub_der_hex, "PUBLIC KEY")` → PEM 字符串 |
| **C#** | `SM2Util.exportPublicKeyPem(pubKeyBytes)` → PEM 字符串 |
| **Java** | `SM2Util.exportPublicKeyPem(pubKeyDer)` → PEM 字符串 |
| **Python** | `SM2Util.export_public_key_pem(pub_hex)` → PEM 字符串 |
| **JavaScript** | `SM2Util.exportPublicKeyPEM(pub_der_hex)` → PEM 字符串 |
| **Go** | `ExportPublicKeyPEM(pubDer)` → PEM ([]byte) |
| **Rust** | 通过 `generate_keypair()` 直接获取 PEM → `SerialKeyPair.public_key_pem` |

#### SM2_export_private_key_pem

将私钥（HEX 或 DER 格式）导出为 PEM 字符串 (`-----BEGIN PRIVATE KEY-----`)。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_export_private_key_pem(priv_hex, pub_hex, &pem)` → PEM 字符串 |
| **C++** | `SM2Util::exportKeyPem(priv_der_hex, "PRIVATE KEY")` → PEM 字符串 |
| **C#** | `SM2Util.exportPrivateKeyPem(privKeyBytes)` → PEM 字符串 |
| **Java** | `SM2Util.exportPrivateKeyPem(privKeyDer)` → PEM 字符串 |
| **Python** | `SM2Util.export_private_key_pem(priv_hex, pub_hex)` → PEM 字符串 |
| **JavaScript** | `SM2Util.exportPrivateKeyPEM(priv_der_hex)` → PEM 字符串 |
| **Go** | `ExportPrivateKeyPEM(privDer)` → PEM ([]byte) |
| **Rust** | 通过 `generate_keypair()` 直接获取 PEM → `SerialKeyPair.private_key_pem` |

#### SM2_import_public_key_pem

从 PEM 字符串导入公钥。

| 语言 | 调用方式 | 返回格式 |
|------|----------|----------|
| **C** | `crossmool_sm2_import_public_key_pem(pem, &hex_out)` | 130 字符 HEX 公钥 |
| **C++** | `SM2Util::importKeyPem(pem, "PUBLIC KEY")` | DER HEX 字符串 |
| **C#** | `SM2Util.importPublicKeyPem(pem)` | 原始公钥字节数组 |
| **Java** | `SM2Util.importPublicKeyPem(pem)` | 公钥 DER 字节数组 |
| **Python** | `SM2Util.import_public_key_pem(pem)` | 130 字符 HEX 公钥 |
| **JavaScript** | `SM2Util.importPublicKeyPEM(pem)` | DER HEX 字符串 |
| **Go** | `ImportPublicKeyPEM(pemBytes)` | 公钥 DER ([]byte, error) |
| **Rust** | PEM 为原生支持，加密/验签函数直接接受 PEM | — |

#### SM2_import_private_key_pem

从 PEM 字符串导入私钥。

| 语言 | 调用方式 | 返回格式 |
|------|----------|----------|
| **C** | `crossmool_sm2_import_private_key_pem(pem, &hex_out)` | 64 字符 HEX 私钥 |
| **C++** | `SM2Util::importKeyPem(pem, "PRIVATE KEY")` | DER HEX 字符串 |
| **C#** | `SM2Util.importPrivateKeyPem(pem)` | 原始私钥字节数组 |
| **Java** | `SM2Util.importPrivateKeyPem(pem)` | 私钥 DER 字节数组 |
| **Python** | `SM2Util.import_private_key_pem(pem)` | 64 字符 HEX 私钥 |
| **JavaScript** | `SM2Util.importPrivateKeyPEM(pem)` | DER HEX 字符串 |
| **Go** | `ImportPrivateKeyPEM(pemBytes)` | 私钥 DER ([]byte, error) |
| **Rust** | 所有签名/解密函数直接接受 PEM | — |

---

## 2. SM2 加密

### SM2_encrypt_utf8_to_hex

> 明文为 UTF-8 字符串，公钥为 HEX/Base64 字符串（自动检测），输出 HEX 密文。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm2_encrypt(public_key, content, NULL, &ciphertext_hex)` | `public_key`: HEX/Base64 公钥, `content`: 明文字符串, `NULL`: UTF-8 字符集 |
| **C++** | `SM2Util::encrypt(public_key, content)` 或 `SM2Util::encryptToHex(public_key, content)` | `public_key`: string, `content`: string |
| **C#** | `SM2Util.encryptToHex(publicKeyString, originalText)` | `publicKeyString`: string, `originalText`: string |
| **Java** | `SM2Util.encrypt(publicKey, content)` 或 `SM2Util.encryptToHex(publicKey, content)` | `publicKey`: String, `content`: String |
| **Python** | `SM2Util.encrypt(public_key, content)` | `public_key`: str (HEX/Base64/bytes), `content`: str |
| **JavaScript** | `SM2Util.encrypt(publicKey, content)` 或 `SM2Util.encryptToHex(publicKey, content)` | `publicKey`: KeyInput, `content`: string |
| **Go** | `Encrypt(encPublicKey, content, false)` 或 `EncryptDefault(encPublicKey, content)` | `encPublicKey`: string, `content`: string, `false`: HEX 输出 |
| **Rust** | `sm2::encrypt_with_public_pem_hex(public_pem, plaintext)` | `public_pem`: &str, `plaintext`: &[u8]（需手动 utf8 编码） |

**调用示例**:

```c
// C
char* ct = NULL;
crossmool_sm2_encrypt(public_key_hex, "Hello, SM2!", NULL, &ct);
crossmool_free(ct);   /* 不要用 free()：跨 CRT / 不同 VS 运行时会破坏堆 */
```

```cpp
// C++
std::string ct = SM2Util::encrypt(publicKey, "Hello, SM2!");
```

```csharp
// C#
string ct = SM2Util.encryptToHex(publicKeyHex, "Hello, SM2!");
```

```java
// Java
String ct = SM2Util.encrypt(publicKey, "Hello, SM2!");
```

```python
# Python
ct = SM2Util.encrypt(pub_hex, "Hello, SM2!")
```

```typescript
// JavaScript / TypeScript
const ct = SM2Util.encrypt(publicKeyHex, 'Hello, SM2!');
```

```go
// Go
ct, _ := crossmool.EncryptDefault(pubHex, "Hello, SM2!")
```

```rust
// Rust
let ct = sm2::encrypt_with_public_pem_hex(&keypair.public_key_pem, b"Hello, SM2!").unwrap();
```

---

### SM2_encrypt_utf8_to_base64

> 明文为 UTF-8 字符串，公钥为 HEX/Base64 字符串（自动检测），输出 Base64 密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_encrypt_to_base64(public_key, content, content_len, charset, &ciphertext_b64)` |
| **C++** | `SM2Util::encrypt(public_key, content, true)` 或 `SM2Util::encryptToBase64(public_key, content)` |
| **C#** | `SM2Util.encryptToBase64(publicKeyString, originalText)` |
| **Java** | `SM2Util.encrypt(publicKey, content, true)` 或 `SM2Util.encryptToBase64(publicKey, content)` |
| **Python** | `SM2Util.encrypt(public_key, content, to_base64=True)` |
| **JavaScript** | `SM2Util.encrypt(publicKey, content, true)` 或 `SM2Util.encryptToBase64(publicKey, content)` |
| **Go** | `Encrypt(encPublicKey, content, true)` |
| **Rust** | `sm2::encrypt_with_public_pem_base64(public_pem, plaintext)` |

---

### SM2_encrypt_bytes_to_hex

> 明文为字节数组，公钥为 HEX/Base64 字符串（自动检测），输出 HEX 密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_encrypt_to_hex(public_key, content, content_len, charset, &ciphertext_hex)` |
| **C++** | `SM2Util::encryptToHex(publicKey, content)` (string 重载) 或先转 HexUtil |
| **Java** | `SM2Util.encryptToHex(publicKey, content)` (String 重载) |
| **Python** | `SM2Util.encrypt_to_hex(public_key, content)` → content: bytes |
| **JavaScript** | `SM2Util.encryptToHex(publicKey, content)` → content: Uint8Array |
| **Go** | `Encrypt(encPublicKey, string(content), false)` (需先 string 转换) |
| **Rust** | `sm2::encrypt_with_public_pem_hex(public_pem, plaintext)` |
| **C#** | `SM2Util.encrypt(publicKeyBytes, contentBytes)` → byte[]; 再 `EncodingUtils.ToHex()` |

---

### SM2_encrypt_bytes_to_base64

> 明文为字节数组，公钥为 HEX/Base64 字符串（自动检测），输出 Base64 密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_encrypt_to_base64(public_key, content, content_len, charset, &ciphertext_b64)` |
| **C++** | `SM2Util::encryptToBase64(publicKey, content)` |
| **Java** | `SM2Util.encryptToBase64(publicKey, content)` |
| **Python** | `SM2Util.encrypt_to_base64(public_key, content)` |
| **JavaScript** | `SM2Util.encryptToBase64(publicKey, content)` |
| **Go** | `Encrypt(encPublicKey, string(content), true)` |
| **Rust** | `sm2::encrypt_with_public_pem_base64(public_pem, plaintext)` |
| **C#** | `SM2Util.encrypt(publicKeyBytes, contentBytes)` → byte[]; 再 `EncodingUtils.ToBase64()` |

---

### SM2_encrypt_bytes_to_bytes

> 明文为字节数组，公钥为字节数组（DER），输出密文字节数组（C1C3C2）。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_encrypt_bytes(public_key, content, content_len, &ciphertext, &ciphertext_len)` |
| **C++** | `SM2Util::encryptToBytes(publicKey_bytes, content_bytes)` |
| **C#** | `SM2Util.encrypt(publicKeyBytes, originalTextBytes)` → byte[] |
| **Java** | `SM2Util.encryptToBytes(publicKey, content)` → byte[] |
| **JavaScript** | `SM2Util.encryptToBytes(publicKey, content)` → Uint8Array |
| **Go** | `EncryptBytes(pubDer, content)` → []byte |
| **Rust** | `sm2::encrypt_with_public_pem(public_pem, plaintext)` 或 `sm2::encrypt_with_publickey(pk, plaintext)` |

---

## 3. SM2 解密

### SM2_decrypt_hex_to_utf8

> 输入 HEX 编码密文，私钥为 HEX/Base64 字符串（自动检测），输出 UTF-8 明文。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm2_decrypt(private_key, ciphertext_hex, NULL, &plaintext)`, `crossmool_sm2_decrypt_to_string(private_key, ciphertext_hex, NULL, &plaintext)` | `private_key`: HEX/Base64 私钥, `ciphertext_hex`: HEX 密文字符串, `NULL`: UTF-8 |
| **C++** | `SM2Util::decrypt(privateKey, ciphertext)` | 自动检测 HEX/Base64 |
| **C#** | `SM2Util.decryptFromHex(privateKeyString, encryptedTextHex)` | 明确指定 HEX 输入 |
| **Java** | `SM2Util.decrypt(privateKey, ciphertext)` | 自动检测 HEX/Base64 |
| **Python** | `SM2Util.decrypt(private_key, cipher_text)` | 自动检测 HEX/Base64 |
| **JavaScript** | `SM2Util.decrypt(privateKey, cipherHex)` | 自动检测 HEX/Base64 |
| **Go** | `Decrypt(privKey, ciphertext)` | 自动检测 HEX/Base64 |
| **Rust** | `sm2::decrypt_with_private_pem_hex(private_pem, ciphertext_hex)` → Vec\<u8\>（需手动 utf8 解码） |

**调用示例**:

```c
// C
char* pt = NULL;
crossmool_sm2_decrypt(private_key, ciphertext_hex, NULL, &pt);
printf("%s\n", pt);
crossmool_free(pt);   /* 库内分配的出参必须用 crossmool_free() 释放 */
```

```cpp
// C++
std::string pt = SM2Util::decrypt(privateKey, ciphertext);
```

```csharp
// C#
string pt = SM2Util.decryptFromHex(privateKeyHex, ctHex);
```

```java
// Java
String pt = SM2Util.decrypt(privateKey, ciphertext);
```

```python
# Python
pt = SM2Util.decrypt(priv_hex, ct_hex)
```

```typescript
// JavaScript / TypeScript
const pt = SM2Util.decrypt(privateKeyHex, ctHex);
```

```go
// Go
pt, _ := crossmool.Decrypt(privHex, ctHex)
```

```rust
// Rust
let pt = sm2::decrypt_with_private_pem_hex(&keypair.private_key_pem, &ct_hex).unwrap();
println!("{}", String::from_utf8_lossy(&pt));
```

---

### SM2_decrypt_base64_to_utf8

> 输入 Base64 编码密文，私钥为 HEX/Base64 字符串（自动检测），输出 UTF-8 明文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_decrypt_to_string(private_key, ciphertext_b64, NULL, &plaintext)` |
| **C++** | `SM2Util::decrypt(privateKey, ciphertext)` (自动检测) |
| **C#** | `SM2Util.decrypt(privateKeyString, encryptedText)` (自动检测) |
| **Java** | `SM2Util.decrypt(privateKey, ciphertext)` (自动检测) |
| **Python** | `SM2Util.decrypt(private_key, cipher_text)` (自动检测) |
| **JavaScript** | `SM2Util.decrypt(privateKey, cipherBase64)` (自动检测) |
| **Go** | `Decrypt(privKey, ciphertext)` (自动检测) |
| **Rust** | `sm2::decrypt_with_private_pem_base64(private_pem, ciphertext_b64)` |

---

### SM2_decrypt_hex_to_bytes

> 输入 HEX 编码密文，私钥为 HEX/Base64 字符串，输出明文字节数组。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_decrypt_bytes(private_key, ciphertext_hex, &plaintext, &plaintext_len)` |
| **C++** | `SM2Util::decryptToBytes(privateKey, ciphertext)` |
| **C#** | `SM2Util.decrypt(privateKeyBytes, encryptedTextHexBytes)` → byte[] (需先 hex→byte) |
| **Java** | `SM2Util.decryptToBytes(privateKey, ciphertext)` |
| **Python** | `SM2Util.decrypt_from_hex(private_key, cipher_hex)` |
| **JavaScript** | `SM2Util.decryptToBytesFromString(privateKey, cipherHex)` |
| **Go** | `Decrypt(privKey, string(ciphertext))` 结合 `ConvertStringToBytes` |
| **Rust** | `sm2::decrypt_with_private_pem_hex(private_pem, ciphertext_hex)` |

---

### SM2_decrypt_base64_to_bytes

> 输入 Base64 编码密文，私钥为 HEX/Base64 字符串，输出明文字节数组。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_decrypt_bytes(private_key, ciphertext_b64, &plaintext, &plaintext_len)` |
| **C++** | `SM2Util::decryptToBytes(privateKey, ciphertext)` |
| **Java** | `SM2Util.decryptToBytes(privateKey, ciphertext)` |
| **Python** | `SM2Util.decrypt_from_base64(private_key, cipher_b64)` |
| **JavaScript** | `SM2Util.decryptToBytesFromString(privateKey, cipherBase64)` |
| **Rust** | `sm2::decrypt_with_private_pem_base64(private_pem, ciphertext_b64)` |

---

### SM2_decrypt_bytes_to_bytes

> 输入密文字节数组，私钥为字节数组（DER），输出明文字节数组。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_decrypt_bytes(private_key, ciphertext_hex, &plaintext, &plaintext_len)` (传入 HEX 字符串，内部解码) |
| **C++** | `SM2Util::decryptToBytes(privateKey_bytes, ciphertext_bytes)` |
| **C#** | `SM2Util.decrypt(privateKeyBytes, encryptedTextBytes)` |
| **Java** | `SM2Util.decryptToBytes(privateKeyBytes, encryptedTextBytes)` |
| **JavaScript** | `SM2Util.decryptToBytes(privateKey, cipherBytes)` |
| **Go** | `DecryptBytes(privDer, ciphertext)` |
| **Rust** | `sm2::decrypt_with_private_pem(private_pem, ciphertext)` |

---

## 4. SM2 签名

### SM2_sign_utf8_to_hex

> 输入 UTF-8 字符串，私钥为 HEX/Base64 字符串（自动检测），输出 HEX 编码的 DER 签名。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm2_sign(private_key, content, NULL, &signature_hex)` | `private_key`: HEX/Base64 私钥, `content`: 待签名字符串, `NULL`: UTF-8 |
| **C++** | `SM2Util::sign(privateKey, content)` 或 `SM2Util::signToHex(privateKey, content)` | 默认 HEX 输出 |
| **C#** | `SM2Util.signToHex(privateKeyString, message)` | |
| **Java** | `SM2Util.sign(privateKey, content)` 或 `SM2Util.signToHex(privateKey, content)` | 默认 HEX 输出 |
| **Python** | `SM2Util.sign(private_key, content)` | 默认 HEX 输出 |
| **JavaScript** | `SM2Util.sign(privateKey, content)` 或 `SM2Util.signToHex(privateKey, content)` | 默认 HEX 输出 |
| **Go** | `Sign(signPrivateKey, content, false)` 或 `SignDefault(signPrivateKey, content)` | `false`: HEX |
| **Rust** | `sm2::sign_with_private_pem(private_pkcs8_pem, msg)` → Vec\<u8\>（需手动 hex 编码） |

**调用示例**:

```c
// C
char* sig = NULL;
crossmool_sm2_sign(private_key, "Hello", NULL, &sig);
crossmool_free(sig);
```

```cpp
// C++
std::string sig = SM2Util::sign(privateKey, "Hello");
```

```csharp
// C#
string sig = SM2Util.signToHex(privateKeyHex, "Hello");
```

```java
// Java
String sig = SM2Util.sign(privateKey, "Hello");
```

```python
# Python
sig = SM2Util.sign(priv_hex, "Hello")
```

```typescript
// JavaScript / TypeScript
const sig = SM2Util.sign(privateKeyHex, 'Hello');
```

```go
// Go
sig, _ := crossmool.SignDefault(privHex, "Hello")
```

```rust
// Rust
let sig = sm2::sign_with_private_pem(&keypair.private_key_pem, b"Hello").unwrap();
let sig_hex = hex::encode(&sig);
```

---

### SM2_sign_utf8_to_base64

> 输入 UTF-8 字符串，私钥为 HEX/Base64 字符串（自动检测），输出 Base64 编码的 DER 签名。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_sign_to_base64(private_key, content, content_len, charset, &signature_b64)` |
| **C++** | `SM2Util::sign(privateKey, content, true)` 或 `SM2Util::signToBase64(privateKey, content)` |
| **C#** | `SM2Util.signToBase64(privateKeyString, message)` |
| **Java** | `SM2Util.sign(privateKey, content, true)` 或 `SM2Util.signToBase64(privateKey, content)` |
| **Python** | `SM2Util.sign(private_key, content, to_base64=True)` 或 `SM2Util.sign_to_base64(private_key, content.encode('utf-8'))` |
| **JavaScript** | `SM2Util.sign(privateKey, content, true)` 或 `SM2Util.signToBase64(privateKey, content)` |
| **Go** | `Sign(signPrivateKey, content, true)` |
| **Rust** | (需手动 base64 编码) |

---

### SM2_sign_bytes_to_hex

> 输入字节数组，私钥为 HEX/Base64 字符串，输出 HEX 编码的 DER 签名。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_sign_to_hex(private_key, content, content_len, charset, &signature_hex)` |
| **C++** | `SM2Util::signToHex(privateKey, content)` |
| **Java** | `SM2Util.signToHex(privateKey, content)` |
| **Python** | `SM2Util.sign_to_hex(private_key, content)` → content: bytes |
| **JavaScript** | `SM2Util.signToHex(privateKey, content)` → content: string \| Uint8Array |
| **Go** | `SignDefault(signPrivateKey, string(content))` |
| **Rust** | `sm2::sign_with_private_pem(private_pkcs8_pem, msg)` + `hex::encode()` |

---

### SM2_sign_bytes_to_base64

> 输入字节数组，私钥为 HEX/Base64 字符串，输出 Base64 编码的 DER 签名。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_sign_to_base64(private_key, content, content_len, charset, &signature_b64)` |
| **C++** | `SM2Util::signToBase64(privateKey, content)` |
| **Java** | `SM2Util.signToBase64(privateKey, content)` |
| **Python** | `SM2Util.sign_to_base64(private_key, content)` |
| **JavaScript** | `SM2Util.signToBase64(privateKey, content)` |
| **Go** | `Sign(signPrivateKey, string(content), true)` |

---

### SM2_sign_bytes_to_bytes

> 输入字节数组，私钥为字节数组（DER），输出原始签名字节数组。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_sign_bytes(private_key, content, content_len, &signature, &signature_len)` |
| **C++** | `SM2Util::sign(privateKey_bytes, content_bytes)` |
| **C#** | `SM2Util.sign(privateKeyBytes, messageBytes)` |
| **Java** | `SM2Util.sign(privateKeyBytes, contentBytes)` |
| **Python** | `SM2Util.sign_to_der(private_key, content)` |
| **JavaScript** | `SM2Util.signToBytes(privateKey, content)` → Uint8Array |
| **Go** | `SignBytes(privDer, content)` |
| **Rust** | `sm2::sign_bytes(private_pkcs8_der, msg)` |

---

## 5. SM2 验签

### SM2_verify

> 验证签名。输入为待验证数据（UTF-8 字符串或字节数组）、签名（HEX 或 Base64，自动检测）、公钥（HEX 或 Base64，自动检测）。

#### SM2_verify（字符串输入）

| 语言 | 调用方式 | 签名格式 |
|------|----------|----------|
| **C** | `crossmool_sm2_verify(public_key, content, NULL, signature)` → int (1=通过, 0=失败, 负=错误) | 自动检测 HEX/Base64 |
| **C++** | `SM2Util::verify(publicKey, content, signature, "UTF-8")` → bool | 自动检测 HEX/Base64 |
| **C#** | `SM2Util.verify(publicKeyString, message, signatureString)` → bool | 自动检测 HEX/Base64 |
| **Java** | `SM2Util.verify(publicKey, content, signature)` → boolean | 自动检测 HEX/Base64 |
| **Python** | `SM2Util.verify_str(public_key, content, signature)` → bool | 自动检测 |
| **JavaScript** | `SM2Util.verify(publicKey, content, signatureHexOrBase64)` → boolean | 自动检测 HEX/Base64 |
| **Go** | `Verify(publicKey, content, signature)` → (bool, error) | 自动检测 HEX/Base64 |
| **Rust** | `sm2::verify_with_public_pem(public_pem, msg, signature)` → Result\<bool, String\> | 需字节数组输入 |

#### SM2_verify_bytes（字节输入）

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_verify_bytes(public_key, content, content_len, signature)` |
| **C++** | `SM2Util::verify(publicKey_bytes, content_bytes, signature_bytes)` |
| **C#** | `SM2Util.verify(publicKeyBytes, messageBytes, signatureBytes)` |
| **Java** | `SM2Util.verify(publicKeyBytes, contentBytes, signatureBytes)` |
| **Python** | `SM2Util.verify(public_key, content_bytes, signature_bytes)` |
| **JavaScript** | `SM2Util.verify(publicKey, content, signatureHexOrBase64)` → content: Uint8Array |
| **Go** | `VerifyBytes(pubDer, content, signature)` |
| **Rust** | `sm2::verify_bytes(public_x509_der, msg, signature)` |

**调用示例**:

```c
// C
int ok = crossmool_sm2_verify(public_key, "Hello", NULL, signature_hex);
printf("Verify: %s\n", ok == 1 ? "OK" : "FAIL");
```

```cpp
// C++
bool ok = SM2Util::verify(publicKey, "Hello", signature);
```

```csharp
// C#
bool ok = SM2Util.verify(publicKeyHex, "Hello", signature);
```

```java
// Java
boolean ok = SM2Util.verify(publicKey, "Hello", signature);
```

```python
# Python
ok = SM2Util.verify_str(pub_hex, "Hello", sig_hex)
```

```typescript
// JavaScript / TypeScript
const ok = SM2Util.verify(publicKeyHex, 'Hello', sigHex);
```

```go
// Go
ok, _ := crossmool.Verify(pubHex, "Hello", sigHex)
```

```rust
// Rust
let ok = sm2::verify_with_public_pem(&keypair.public_key_pem, b"Hello", &sig_bytes).unwrap();
```

---

## 6. SM2 加密并签名

### SM2_encrypt_sign_utf8_to_hex

> 对 UTF-8 明文同时加密和签名，输出 HEX 格式的密文和签名。使用不同的密钥对：加密用对方的公钥，签名用自己的私钥。

| 语言 | 调用方式 | 返回值 |
|------|----------|--------|
| **C** | `crossmool_sm2_encrypt_sign(enc_public_key, sign_private_key, content, charset, &result)` | `result->ciphertext_hex` / `result->signature_hex` |
| **C++** | `SM2Util::encryptSign(encPublicKey, signPrivateKey, content)` | `CiphertextSignaturePair{ ciphertext, signature }`（默认 HEX） |
| **C#** | `SM2Util.encryptSign(publicKeyString, privateKeyString, message, false)` | `(string ciphertext, string signature)` 元组 |
| **Java** | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content)` | `CiphertextSignaturePair`（`.getCiphertext()` / `.getSignature()`） |
| **JavaScript** | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content)` | `CiphertextSignaturePair{ ciphertext, signature }`（默认 HEX） |
| **Go** | `EncryptSignDefault(encPublicKey, signPrivateKey, content)` | `*CiphertextSignaturePair` |
| **Python** | `SM2Util.encrypt_sign(enc_pub, sign_priv, content)` | `{'ciphertext': ..., 'signature': ...}` |
| **Rust** | `sm2::encrypt_sign(enc_pub_pem, sign_priv_pem, plaintext)` | `Result<(String, String), String>` → (ct_hex, sig_hex) |

---

### SM2_encrypt_sign_utf8_to_base64

> 同上的操作，但输出 Base64 格式的密文和签名。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm2_encrypt_sign_ex(enc_public_key, sign_private_key, content, content_len, charset, 1, &result)` |
| **C++** | `SM2Util::encryptSign(encPublicKey, signPrivateKey, content, true)` |
| **C#** | `SM2Util.encryptSign(publicKeyString, privateKeyString, message, true)` |
| **Java** | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content, true)` |
| **JavaScript** | `SM2Util.encryptSign(encPublicKey, signPrivateKey, content, true)` |
| **Go** | `EncryptSign(encPublicKey, signPrivateKey, content, true)` |
| **Python** | `SM2Util.encrypt_sign(enc_pub, sign_priv, content, to_base64=True)` |
| **Rust** | (可手动 base64 encode) |

---

### SM2_encrypt_sign_utf8_to_hex (HEX 密钥显式调用)

> 明确使用 HEX 格式密钥调用的加密签名变体。

| 语言 | 调用方式 |
|------|----------|
| **Java** | `SM2Util.encryptSignWithHexKeys(encPublicKey, signPrivateKey, content)` |
| **Go** | `EncryptSignWithHexKeys(encPublicKey, signPrivateKey, content)` |

---

### SM2_encrypt_sign_utf8_to_hex (Base64 密钥显式调用)

> 明确使用 Base64 格式密钥调用的加密签名变体。

| 语言 | 调用方式 |
|------|----------|
| **Java** | `SM2Util.encryptSignWithBase64Keys(encPublicKey, signPrivateKey, content)` |
| **Go** | `EncryptSignWithBase64Keys(encPublicKey, signPrivateKey, content)` |

---

### SM2_encrypt_sign_utf8_to_hex (同格式密钥)

> 使用相同格式密钥自动匹配调用的加密签名变体。

| 语言 | 调用方式 |
|------|----------|
| **Java** | `SM2Util.encryptSignWithSameFormatKeys(encPublicKey, signPrivateKey, content)` |
| **JavaScript** | `SM2Util.encryptSignWithSameFormatKeys(encPublicKey, signPrivateKey, content)` |
| **Go** | `EncryptSignWithSameFormatKeys(encPublicKey, signPrivateKey, content)` |

**调用示例**:

```java
// Java
CiphertextSignaturePair pair = SM2Util.encryptSign(encPubKey, signPrivKey, "Hello");
```

```typescript
// JavaScript
const pair = SM2Util.encryptSign(encPubKey, signPrivKey, 'Hello');
```

```go
// Go
pair, _ := crossmool.EncryptSignDefault(encPubHex, signPrivHex, "Hello")
```

---

## 7. SM2 验签并解密

### SM2_verify_decrypt_hex_to_utf8

> 首先验签，验证通过后再解密，输出 UTF-8 明文。输入密文和签名均为 HEX 格式。

| 语言 | 调用方式 | 返回值 |
|------|----------|--------|
| **C** | `crossmool_sm2_verify_decrypt(sign_public_key, dec_private_key, ciphertext_hex, signature_hex, NULL, &plaintext)` | `plaintext`: 明文（验签失败返回错误码） |
| **C++** | `SM2Util::verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` | string（验签失败抛异常） |
| **C#** | `SM2Util.verifyDecrypt(signPublicKeyString, decPrivateKeyString, ciphertextString, signatureString)` | string |
| **Java** | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` | String |
| **JavaScript** | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` | string |
| **Go** | `VerifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` | (string, error) |
| **Python** | `SM2Util.verify_decrypt(sign_pub, dec_priv, ciphertext, signature)` | str（验签失败抛 ValueError） |
| **Rust** | `sm2::verify_decrypt(sign_pub_pem, dec_priv_pem, ct_hex, sig_hex)` | `Result<String, String>` |

---

### SM2_verify_decrypt_base64_to_utf8

> 同上，但密文和签名为 Base64 格式。

| 语言 | 调用方式 |
|------|----------|
| **C++** | `SM2Util::verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` (自动检测) |
| **C#** | `SM2Util.verifyDecrypt(signPublicKeyString, decPrivateKeyString, ciphertextString, signatureString)` (自动检测) |
| **Java** | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` (自动检测) |
| **JavaScript** | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` (自动检测) |
| **Go** | `VerifyDecrypt(signPublicKey, decPrivateKey, ciphertext, signature)` (自动检测) |
| **Python** | `SM2Util.verify_decrypt(sign_pub, dec_priv, ciphertext, signature)` (自动检测) |
| **Rust** | `sm2::verify_decrypt(sign_pub_pem, dec_priv_pem, ct_hex, sig_hex)` |

---

### SM2_verify_decrypt_pair

> 使用 `CiphertextSignaturePair` 结构体进行验签解密。

| 语言 | 调用方式 |
|------|----------|
| **Java** | `SM2Util.verifyDecrypt(signPublicKey, decPrivateKey, cipherSigPair)` |
| **JavaScript** | `SM2Util.verifyDecryptPair(signPublicKey, decPrivateKey, pair)` |
| **Go** | `VerifyDecryptPair(signPublicKey, decPrivateKey, pair)` |

**调用示例**:

```java
// Java
String plain = SM2Util.verifyDecrypt(signPubKey, decPrivKey, ctHex, sigHex);
```

```typescript
// JavaScript
const plain = SM2Util.verifyDecrypt(signPubKey, decPrivKey, ctHex, sigHex);
```

```go
// Go
plain, _ := crossmool.VerifyDecrypt(signPubHex, decPrivHex, ctHex, sigHex)
```

## 8. SM3 杂凑

### SM3_digest_utf8_to_hex

> 对 UTF-8 字符串做 SM3 杂凑，输出 HEX 格式（64 字符）。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm3_digest_str(str, NULL, &digest_hex)` | `str`: 输入字符串, `NULL`: UTF-8 |
| **C++** | `SM3Util::digestToStr(input)` | 默认 HEX 输出 |
| **C#** | `SM3Util.digest(input)` 或 `SM3Util.digestToStr(Encoding.UTF8.GetBytes(input))` | 默认 HEX 输出 |
| **Java** | `SM3Util.digestToStr(input)` | 默认 HEX 输出 |
| **Python** | `SM3Util.digest_str(input_str)` | 默认 HEX 输出 |
| **JavaScript** | `SM3Util.digest(input)` 或 `SM3Util.digestToHex(input)` | `input`: string \| Uint8Array |
| **Go** | `DigestToStr(input, false)` | `false`: HEX 输出 |
| **Rust** | `sm3::digest_str_default(input)` | 默认 HEX 输出 |

**调用示例**:

```c
// C
char* hash = NULL;
crossmool_sm3_digest_str("Hello, SM3!", NULL, &hash);
crossmool_free(hash);
```

```cpp
// C++
std::string hash = SM3Util::digestToStr("Hello, SM3!");
```

```csharp
// C#
string hash = SM3Util.digest("Hello, SM3!");
```

```java
// Java
String hash = SM3Util.digestToStr("Hello, SM3!");
```

```python
# Python
hash = SM3Util.digest_str("Hello, SM3!")
```

```typescript
// JavaScript / TypeScript
const hash = SM3Util.digest('Hello, SM3!');
```

```go
// Go
hash := crossmool.DigestToStr("Hello, SM3!", false)
```

```rust
// Rust
let hash = sm3::digest_str_default("Hello, SM3!");
```

---

### SM3_digest_utf8_to_base64

> 对 UTF-8 字符串做 SM3 杂凑，输出 Base64 格式。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm3_digest_str_to_base64(str, NULL, &digest_b64)` |
| **C++** | `SM3Util::digestToStr(input, true)` |
| **C#** | `SM3Util.digest(input, true)` 或 `SM3Util.digestBase64(input)` |
| **Java** | `SM3Util.digestToStr(input, true)` |
| **Python** | `SM3Util.digest_str(input_str, to_base64=True)` |
| **JavaScript** | `SM3Util.digest(input, true)` 或 `SM3Util.digestToBase64(input)` |
| **Go** | `DigestToStr(input, true)` |
| **Rust** | `sm3::digest_str(input, true)` |

---

### SM3_digest_bytes_to_hex

> 对字节数组做 SM3 杂凑，输出 HEX 格式。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm3_digest_to_hex(data, data_len, &digest_hex)` |
| **C++** | `SM3Util::digestToHex(data)` |
| **C#** | `SM3Util.digestToStr(data, false)` |
| **Java** | `SM3Util.digestToHex(data)` 或 `SM3Util.digestToStr(data)` |
| **Python** | `SM3Util.digest_to_hex(data)` |
| **JavaScript** | `SM3Util.digestToHex(data)` |
| **Go** | `DigestHex(data)` |
| **Rust** | `sm3::digest_hex(data)` |

---

### SM3_digest_bytes_to_base64

> 对字节数组做 SM3 杂凑，输出 Base64 格式。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm3_digest_to_base64(data, data_len, &digest_b64)` |
| **C++** | `SM3Util::digestToStr(data, true)` |
| **C#** | `SM3Util.digestToStr(data, true)` |
| **Python** | `SM3Util.digest_to_base64(data)` |
| **JavaScript** | `SM3Util.digestToBase64(data)` |
| **Go** | `DigestBase64(data)` |
| **Rust** | `sm3::digest_base64(data)` |

---

### SM3_digest_bytes_to_bytes

> 对字节数组做 SM3 杂凑，输出 32 字节原始杂凑值。

| 语言 | 调用方式 | 输出类型 |
|------|----------|----------|
| **C** | `crossmool_sm3_digest(data, data_len, digest)` | `unsigned char[32]` |
| **C++** | `SM3Util::digest(data)` | `vector<unsigned char>` |
| **C#** | `SM3Util.digest(data)` | `byte[]` |
| **Java** | `SM3Util.digest(data)` | `byte[]` |
| **Python** | `SM3Util.digest(data)` | `bytes` |
| **JavaScript** | `SM3Util.digestToBytes(data)` | `Uint8Array` |
| **Go** | `Digest(data)` | `[]byte` |
| **Rust** | `sm3::digest_bytes(data)` | `Vec<u8>` |

---

## 9. SM3 HMAC 密钥生成

### SM3_generate_hmac_key_bytes

> 生成随机 HMAC 密钥（推荐长度 32 字节）。

| 语言 | 调用方式 | 默认长度 |
|------|----------|----------|
| **C** | `crossmool_sm3_generate_hmac_key(key_length, &key)` | 需显式指定 |
| **C++** | `SM3Util::generateHmacKey(keyLengthInBytes)` | 32 |
| **C#** | `SM3Util.generateHmacKey(keyLengthInBytes)` | 32 |
| **Java** | `SM3Util.generateHmacKey(keyLengthInBytes)` 或 `SM3Util.generateHmacKey()` | 32 |
| **Python** | `SM3Util.generate_hmac_key(key_length)` | 32 |
| **JavaScript** | `SM3Util.generateHmacKeyBytes(keyLength)` | 32 |
| **Go** | `GenerateHmacKey(length)` | 需显式指定 |
| **Rust** | `sm3::generate_hmac_key(length)` | 需显式指定 |

---

### SM3_generate_hmac_key_hex

> 生成随机 HMAC 密钥，输出 HEX 字符串。

| 语言 | 调用方式 |
|------|----------|
| **C++** | `SM3Util::generateHmacKeyToStr(keyLengthInBytes, false)` |
| **C#** | `SM3Util.generateHmacKeyToStr(keyLengthInBytes, false)` |
| **Java** | `SM3Util.generateHmacKeyToStr(keyLengthInBytes, false)` 或 `SM3Util.generateHmacKeyToStr(keyLengthInBytes)` |
| **Python** | `SM3Util.generate_hmac_key_to_str(key_length, False)` |
| **JavaScript** | `SM3Util.generateHmacKeyToStr(keyLength, false)` 或 `SM3Util.generateHmacKeyHex(keyLength)` |
| **Go** | `GenerateHmacKeyToStr(length, false)` |
| **Rust** | `sm3::generate_hmac_key_to_str(length, false)` 或 `sm3::generate_hmac_key_str(false)` |

---

### SM3_generate_hmac_key_base64

> 生成随机 HMAC 密钥，输出 Base64 字符串。

| 语言 | 调用方式 |
|------|----------|
| **C++** | `SM3Util::generateHmacKeyToStr(keyLengthInBytes, true)` |
| **C#** | `SM3Util.generateHmacKeyToStr(keyLengthInBytes, true)` |
| **Java** | `SM3Util.generateHmacKeyToStr(keyLengthInBytes, true)` |
| **Python** | `SM3Util.generate_hmac_key_to_str(key_length, True)` |
| **JavaScript** | `SM3Util.generateHmacKeyToStr(keyLength, true)` 或 `SM3Util.generateHmacKeyBase64(keyLength)` |
| **Go** | `GenerateHmacKeyToStr(length, true)` |
| **Rust** | `sm3::generate_hmac_key_to_str(length, true)` 或 `sm3::generate_hmac_key_str(true)` |

---

## 10. SM3 HMAC 计算

### SM3_hmac_bytes_to_bytes

> 使用字节数组密钥和字节数组数据计算 HMAC-SM3，输出原始 32 字节。

| 语言 | 调用方式 | 输出类型 |
|------|----------|----------|
| **C** | `crossmool_sm3_hmac(key, key_len, data, data_len, mac)` | `unsigned char[32]` |
| **C++** | `SM3Util::hmac(key_bytes, data_bytes)` | `vector<unsigned char>` |
| **C#** | `SM3Util.hmac(keyBytes, dataBytes)` | `byte[]` |
| **Java** | `SM3Util.hmac(keyBytes, dataBytes)` | `byte[]` |
| **Python** | `SM3Util.hmac(key, data)` → bytes | `bytes` |
| **JavaScript** | `SM3Util.hmacBytes(key, data)` | `Uint8Array` |
| **Go** | `HMAC(key, data)` | `[]byte` |
| **Rust** | `sm3::hmac_bytes(key, data)` | `Vec<u8>` |

---

### SM3_hmac_utf8_to_hex

> 使用 HEX/Base64 格式的密钥字符串和 UTF-8 数据字符串计算 HMAC-SM3，输出 HEX 格式。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm3_hmac_hex(key_hex, data, data_len, &hmac_hex)` | `key_hex`: HEX 字符串, `data`: 字节数组 |
| **C++** | `SM3Util::hmacToStr(key_str, data_str, false)` | 默认 HEX 输出 |
| **C#** | `SM3Util.hmacToStr(key, data, false)` | 默认 HEX 输出 |
| **Java** | `SM3Util.hmacToStr(key, data)` 或 `SM3Util.hmacToStr(key, data, false)` | 默认 HEX 输出 |
| **Python** | `SM3Util.hmac_str(key_str, data_str)` | 默认 HEX 输出 |
| **JavaScript** | `SM3Util.hmac(key, data)` 或 `SM3Util.hmacToHex(key, data)` | 默认 HEX 输出 |
| **Go** | `HMACToStr(key, data, false)` | `false`: HEX |
| **Rust** | `sm3::hmac_str_default(key, data)` | 默认 HEX 输出 |

**调用示例**:

```cpp
// C++
std::string mac = SM3Util::hmacToStr("my-hmac-key", "Hello, HMAC-SM3!");
```

```java
// Java
String mac = SM3Util.hmacToStr("my-hmac-key", "Hello, HMAC-SM3!");
```

```python
# Python
mac = SM3Util.hmac_str("my-hmac-key", "Hello, HMAC-SM3!")
```

```typescript
// JavaScript / TypeScript
const mac = SM3Util.hmac('my-hmac-key', 'Hello, HMAC-SM3!');
```

```go
// Go
mac, _ := crossmool.HMACToStr("my-hmac-key", "Hello, HMAC-SM3!", false)
```

```rust
// Rust
let mac = sm3::hmac_str_default("my-hmac-key", "Hello, HMAC-SM3!").unwrap();
```

---

### SM3_hmac_utf8_to_base64

> 使用字符串密钥和 UTF-8 数据计算 HMAC-SM3，输出 Base64 格式。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm3_hmac_to_base64(key, data, &mac_b64)` |
| **C++** | `SM3Util::hmacToStr(key_str, data_str, true)` |
| **C#** | `SM3Util.hmacToStr(key, data, true)` |
| **Java** | `SM3Util.hmacToStr(key, data, true)` |
| **Python** | `SM3Util.hmac_str(key_str, data_str, to_base64=True)` |
| **JavaScript** | `SM3Util.hmac(key, data, true)` 或 `SM3Util.hmacToBase64(key, data)` |
| **Go** | `HMACToStr(key, data, true)` |
| **Rust** | `sm3::hmac_str(key, data, true)` |

---

### SM3_hmac_bytes_to_hex

> 使用字节数组密钥和字节数组数据计算 HMAC-SM3，输出 HEX 格式。

| 语言 | 调用方式 |
|------|----------|
| **C++** | `SM3Util::hmacToStr(key_bytes, data_bytes, false)` |
| **C#** | `SM3Util.hmacToStr(keyBytes, dataBytes, false)` |
| **Java** | `SM3Util.hmacToStr(keyBytes, dataBytes)` 或 `SM3Util.hmacToStr(keyBytes, dataBytes, false)` |
| **Python** | `SM3Util.hmac_to_hex(key, data)` 或 `SM3Util.hmac_to_str(key, data, False)` |
| **JavaScript** | `SM3Util.hmacToHex(key, data)` |
| **Go** | `HMACToStr(EncodeHex(key), EncodeHex(data), false)` (需先转 hex) |
| **Rust** | `sm3::hmac_hex(key, data)` |

---

### SM3_hmac_bytes_to_base64

> 使用字节数组密钥和字节数组数据计算 HMAC-SM3，输出 Base64 格式。

| 语言 | 调用方式 |
|------|----------|
| **C++** | `SM3Util::hmacToStr(key_bytes, data_bytes, true)` |
| **C#** | `SM3Util.hmacToStr(keyBytes, dataBytes, true)` |
| **Python** | `SM3Util.hmac_to_base64(key, data)` 或 `SM3Util.hmac_to_str(key, data, True)` |
| **JavaScript** | `SM3Util.hmacToBase64(key, data)` |
| **Go** | `HMACToStr(EncodeHex(key), EncodeHex(data), true)` (需先转 hex) |
| **Rust** | `sm3::hmac_base64(key, data)` |

---

## 11. SM3 HMAC 验证

### SM3_hmac_verify

> 验证 HMAC-SM3 值。输入密钥、数据与接收到的 HMAC 值，返回是否匹配。

| 语言 | 调用方式 | 返回值 |
|------|----------|--------|
| **C** | `crossmool_sm3_hmac_verify(key, charset, data, data_charset, received_mac)` | int (1=匹配, 0=不匹配, 负=错误) |
| **C++** | `SM3Util::hmacVerify(key, data, receivedHmac)` | bool |
| **JavaScript** | `SM3Util.hmacVerify(key, data, receivedHmac)` | boolean |
| **Java** | `SM3Util.hmacVerify(key, data, receivedHmac)` | boolean |
| **C#** | `SM3Util.hmacVerify(key, data, receivedHmac)` | bool |
| **Python** | `SM3Util.hmac_verify(key_str, data_str, received_hmac)` | bool |
| **Go** | `HMACVerify(key, data, receivedHmac)` | (bool, error) |
| **Rust** | `sm3::hmac_verify(key, data, received_hmac)` | `Result<bool, String>` |

---

## 12. SM4 密钥管理

### SM4_generate_key_bytes

> 生成 16 字节（128 bits）SM4 随机密钥。

| 语言 | 调用方式 | 输出类型 |
|------|----------|----------|
| **C** | `crossmool_sm4_generate_key(key)` | `unsigned char[16]` |
| **C++** | `SM4Util::generateKey()` | `vector<unsigned char>` |
| **C#** | `SM4Util.GenerateKey()` | `byte[]` |
| **Java** | `SM4Util.generateKey()` | `byte[]` |
| **Python** | `SM4Util.generate_key()` | `bytes` |
| **JavaScript** | `SM4Util.generateKeyBytes()` | `Uint8Array` |
| **Go** | `GenerateKey()` | `([]byte, error)` |
| **Rust** | `sm4::generate_key()` | `Vec<u8>` |

---

### SM4_generate_key_hex

> 生成 SM4 随机密钥，输出 HEX 字符串（32 字符）。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_generate_key_hex(&key_hex)` |
| **C++** | `SM4Util::generateKeyAsHex()` |
| **C#** | `SM4Util.GenerateKeyAsHex()` |
| **Java** | `SM4Util.generateKeyAsHex()` |
| **Python** | `SM4Util.generate_key_hex()` |
| **JavaScript** | `SM4Util.generateKeyHex()` |
| **Go** | `GenerateKey()` + `EncodeHex(key)` |
| **Rust** | `sm4::generate_key()` + `encoding::to_hex(&key)` |

**调用示例**:

```java
// Java
String hexKey = SM4Util.generateKeyAsHex();
```

```python
# Python
hex_key = SM4Util.generate_key_hex()
```

```typescript
// JavaScript
const hexKey = SM4Util.generateKeyHex();
```

---

### SM4_generate_key_base64

> 生成 SM4 随机密钥，输出 Base64 字符串。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_generate_key_base64(&key_base64)` |
| **C++** | `SM4Util::generateKeyAsBase64()` |
| **C#** | `SM4Util.GenerateKeyAsBase64()` |
| **Java** | `SM4Util.generateKeyAsBase64()` |
| **Python** | `SM4Util.generate_key_base64()` |
| **JavaScript** | `SM4Util.generateKeyBase64()` |
| **Go** | `GenerateKey()` + `EncodeBase64(key)` |
| **Rust** | `sm4::generate_key()` + `encoding::to_base64(&key)` |

---

### SM4_parse_hex_key

> 将 HEX 格式的 SM4 密钥字符串解析为字节数组。

| 语言 | 调用方式 | 输出类型 |
|------|----------|----------|
| **C** | `crossmool_sm4_parse_hex_key(hex_key, key)` | `unsigned char[16]` |
| **C++** | `SM4Util::parseHexKey(hexKey)` | `vector<unsigned char>` |
| **C#** | `SM4Util.ParseHexKey(hexKey)` | `byte[]` |
| **Java** | `SM4Util.parseHexKey(hexKey)` | `byte[]` |
| **Python** | `SM4Util.parse_hex_key(hex_key)` | `bytes` |
| **JavaScript** | `SM4Util.parseHexKey(hexKey)` | `Uint8Array` |
| **Go** | `DecodeHexString(s)` | `([]byte, error)` |
| **Rust** | `encoding::from_hex(hexstr)` | `Result<Vec<u8>, ...>` |

---

## 13. SM4 GCM 加密

> 带 AAD 的加密入口集中在本节末尾 [SM4_gcm_encrypt_with_aad](#sm4_gcm_encrypt_with_aad可选-aad末位参数)；AAD 契约只写一次：[2.5 SM4-GCM 可选 AAD 契约](public_function_specification.md#25-sm4-gcm-可选-aad-契约8-语言一致)。

### SM4_gcm_encrypt_bytes_to_hex

> 对字节数组明文做 SM4 GCM 加密，输出 HEX 格式密文。输出格式为 `HEX(IV[12] + 密文 + Tag[16])`。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm4_encrypt_gcm_hex(key, plaintext, plaintext_len, &ciphertext_hex)` | `key`: 16 字节 |
| **C++** | `SM4Util::encryptGcm(key, plaintext, false)` | `false`: HEX 输出 |
| **C#** | `SM4Util.EncryptGcm(key, plaintext, false)` 或 `SM4Util.EncryptGcmHex(key, plaintext)` | `false`: HEX 输出 |
| **Java** | `SM4Util.encrypt(key, plaintext, false)` 或 `SM4Util.encryptToHex(key, plaintext)` | `false`: HEX |
| **Python** | `SM4Util.encrypt_gcm(key, plaintext, to_base64=False)` 或 `SM4Util.encrypt_gcm_hex(key, plaintext)` | |
| **JavaScript** | `SM4Util.encryptGcm(key, plaintext, iv, undefined, false)` 或 `SM4Util.encryptGcmHex(key, plaintext, iv)` | `false`: HEX |
| **Go** | `EncryptGcm(key, plain, false)` 或 `EncryptGcmHex(key, plain)` | `false`: HEX |
| **Rust** | `sm4::encrypt_gcm(key, plain, false)` 或 `sm4::encrypt_gcm_hex(key, plain)` | `false`: HEX |

**调用示例**:

```c
// C
unsigned char key[16];
crossmool_sm4_generate_key(key);
char* ct = NULL;
crossmool_sm4_encrypt_gcm_hex(key, (unsigned char*)"Hello", 5, &ct);
crossmool_free(ct);
```

```cpp
// C++
auto key = SM4Util::generateKey();
std::string ct = SM4Util::encryptGcm(key, plaintext_vec, false);
```

```csharp
// C#
byte[] key = SM4Util.GenerateKey();
string ct = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello"), false);
```

```java
// Java
byte[] key = SM4Util.generateKey();
String ct = SM4Util.encrypt(key, "Hello".getBytes(StandardCharsets.UTF_8), false);
```

```python
# Python
key = SM4Util.generate_key()
ct = SM4Util.encrypt_gcm(key, b"Hello", to_base64=False)
```

```typescript
// JavaScript / TypeScript
const key = SM4Util.generateKeyBytes();
const ct = SM4Util.encryptGcm(key, new TextEncoder().encode('Hello'), undefined, undefined, false);
```

```go
// Go
key, _ := crossmool.GenerateKey()
ct, _ := crossmool.EncryptGcm(key, []byte("Hello"), false)
```

```rust
// Rust
let key = sm4::generate_key();
let ct = sm4::encrypt_gcm(&key, b"Hello", false).unwrap();
```

---

### SM4_gcm_encrypt_bytes_to_base64

> 对字节数组明文做 SM4 GCM 加密，输出 Base64 格式密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_gcm_base64(key, plaintext, plaintext_len, &ciphertext_b64)` |
| **C++** | `SM4Util::encryptGcm(key, plaintext, true)` |
| **C#** | `SM4Util.EncryptGcm(key, plaintext, true)` |
| **Java** | `SM4Util.encrypt(key, plaintext, true)` 或 `SM4Util.encryptToBase64(key, plaintext)` |
| **Python** | `SM4Util.encrypt_gcm(key, plaintext, to_base64=True)` |
| **JavaScript** | `SM4Util.encryptGcm(key, plaintext, iv, undefined, true)` 或 `SM4Util.encryptGcmBase64(key, plaintext, iv)` |
| **Go** | `EncryptGcm(key, plain, true)` |
| **Rust** | `sm4::encrypt_gcm(key, plain, true)` 或 `sm4::encrypt_gcm_base64(key, plain)` |

---

### SM4_gcm_encrypt_utf8_to_hex

> 对 UTF-8 字符串明文做 SM4 GCM 加密，输出 HEX 密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_gcm_str_hex(key, plaintext_str, &ct_hex)` |
| **C++** | `SM4Util::encryptGcmString(key, plainText)` → Base64 输出 (需手动调用 HEX 版) |
| **C#** | `SM4Util.EncryptGcmString(key, plainText, false)` |
| **Java** | `SM4Util.encrypt(key, plaintext, false)` (重载 String, String) |
| **Python** | `SM4Util.encrypt_gcm_string(key, plain_text, to_base64=False)` |
| **JavaScript** | `SM4Util.encryptGcmString(key, plainText, undefined, undefined, false)` |
| **Go** | `EncryptGcm(key, []byte(plainText), false)` (需手动转换) |
| **Rust** | `sm4::encrypt_gcm_string(key, plain, false)` |

---

### SM4_gcm_encrypt_utf8_to_base64

> 对 UTF-8 字符串明文做 SM4 GCM 加密，输出 Base64 密文。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_gcm_str_base64(key, plaintext_str, &ct_base64)` |
| **C++** | `SM4Util::encryptGcmString(key, plainText)` |
| **C#** | `SM4Util.EncryptGcmString(key, plainText, true)` |
| **Java** | `SM4Util.encrypt(key, plaintext, true)` (重载 String, String) |
| **Python** | `SM4Util.encrypt_gcm_string(key, plain_text, to_base64=True)` |
| **JavaScript** | `SM4Util.encryptGcmString(key, plainText, undefined, undefined, true)` |
| **Go** | `EncryptGcm(key, []byte(plainText), true)` (需手动转换) |
| **Rust** | `sm4::encrypt_gcm_string(key, plain, true)` |

---

### SM4_gcm_encrypt_with_aad（可选 AAD，末位参数）

> 与上面 4 个入口一一对应的"带 AAD"版本。契约只写一次：见 [2.5 SM4-GCM 可选 AAD 契约](public_function_specification.md#25-sm4-gcm-可选-aad-契约8-语言一致)——**`aad` 末位可选、空 = 无 AAD、只进 Tag 不进线格式、AAD 不一致必须失败**。输出仍是 `HEX|Base64(IV[12] + 密文 + Tag[16])`，不传 AAD 时与上面各入口逐字节相同。

| 语言 | 调用方式 |
|------|----------|
| **C** | 字节层：`crossmool_sm4_encrypt_gcm_hex_aad(key, plaintext, plaintext_len, aad, aad_len, &ct_hex)`（随机 IV）、`crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plaintext, plaintext_len, iv, aad, aad_len, &ct_hex)`（固定 IV）、`crossmool_sm4_encrypt_gcm_base64_aad(...)`、`crossmool_sm4_encrypt_gcm_base64_iv_aad(...)`；字符串层：`crossmool_sm4_encrypt_gcm_str_hex_aad(key, plaintext_str, aad, aad_len, &ct_hex)`、`crossmool_sm4_encrypt_gcm_str_base64_aad(...)`；`aad=NULL` 时 `aad_len` 必须为 0，否则 `CROSSMOOL_ERR_INVALID_PARAM` |
| **C++** | `SM4Util::encryptGcmWithAad(key, input, iv, aad, toBase64=false)`（固定 IV）、`SM4Util::encryptGcmWithAad(key, input, iv[, toBase64])`（不传 aad 的重载，等价于空 AAD）、`SM4Util::encryptGcmStringWithAad(key, plainText, aad)`、`SM4Util::encryptGcmStringWithAad(key, plainText)`；**1.9.0 起 `encryptGcmWithAad(key, input, iv, {})` 里的 `{}` 会被正确转发到 `aad` 位**（等价空 AAD，1.8.0 那种「被 `bool toBase64` 静默吃掉」的坑已修好）；但 `{}` 落到 `bool toBase64` 位（例如 `encryptGcm(key, input, {}, false)`）仍是 `= delete` 触发的编译错误 C2280，想要空 AAD 请显式写 `std::vector<unsigned char>()` 或 `std::initializer_list<unsigned char>{}` 放在 aad 位；无 GmSSL 构建下抛 `std::runtime_error` |
| **C#** | `SM4Util.EncryptGcm(key, plaintext, aad, toBase64)`、`SM4Util.EncryptGcmWithIV(key, plaintext, iv, aad, toBase64)`、`SM4Util.EncryptGcmHex(key, plaintext, aad)`、`SM4Util.EncryptGcmString(key, plainText, aad, toBase64)`；`byte[] aad` 是原始字节，`string aad` 是 UTF-8 字面量 |
| **Java** | `SM4Util.encryptGcmHex(key, plaintext, iv, aad)`、`SM4Util.encryptGcmBase64(key, plaintext, iv, aad)`、`SM4Util.encryptGcmNative(key, input, iv, aad)`、`SM4Util.encryptGcmJca(key, plainText, iv, aad)`；1.8.0 新增「随机 IV + 无 aad」重载 `SM4Util.encryptGcmHex(key, plaintext)`、`SM4Util.encryptGcmBase64(key, plaintext)`；`null` = 无 AAD |
| **Python** | `SM4Util.encrypt_gcm(key, plaintext, iv=None, aad=b'', to_base64=False)`、`SM4Util.encrypt_gcm_hex(key, plaintext, iv=None, aad=b'')`、`SM4Util.encrypt_gcm_base64(key, plaintext, iv=None, aad=b'')`、`SM4Util.encrypt_gcm_string(key, plain_text, aad=b'', to_base64=False, *, iv=None)`（**1.9.0：`iv` 是关键字专用**，`encrypt_gcm_string(k, p, None)` 会抛 `TypeError`，必须写 `iv=None`）、`SM4Util.decrypt_gcm_to_string(key, ciphertext_str, aad=b'')`；`aad=None` 等同空 AAD，传 `str` 抛 `TypeError` |
| **JavaScript** | `SM4Util.encryptGcm(key, plaintext, iv?, aad?, toBase64?)`、`SM4Util.encryptGcmWithAad(key, plaintext, iv?, aad?)`、`SM4Util.encryptGcmWithAadBase64(key, plaintext, iv?, aad?)`、`SM4Util.encryptGcmStringWithAad(key, plainText, iv?, aad?)`；1.9.0 起 `iv` / `aad` 的声明是 `Uint8Array \| null`，**省略 / `undefined` / `null` 三者等价**（`iv` 三者都生成随机 12 字节 IV）；`aad` 非 `Uint8Array` 抛 `TypeError('GCM AAD must be a Uint8Array')` |
| **Go** | `EncryptGcmWithAAD(key, plain, iv, aad, toBase64)`、`EncryptGcmWithIVAndAAD(key, plain, iv, aad, toBase64)`、`EncryptGcmHexWithAAD(key, plain, aad)`、`EncryptGcmStringWithAAD(keyHex, plainText, aad)`、`DecryptGcmWithAAD(key, encoded, aad)`、`DecryptGcmToStringWithAAD(key, ciphertextEncoded, aad)`；**1.9.0 起所有带 `iv` 形参的入口统一规则：`nil` / 空切片 = 随机 12 字节 IV**（1.8.0 时 `EncryptGcmWithIV`、`EncryptGcmWithIVAndAAD` 传 `nil` 直接报错），非空且 ≠12 字节才报错 |
| **Rust** | `sm4::encrypt_gcm_with_aad(key, plain, aad, to_base64)`、`sm4::encrypt_gcm_iv_with_aad(key, plain, iv, aad, to_base64)`、`sm4::encrypt_gcm_hex_with_aad(key, plain, aad)`、`sm4::encrypt_gcm_hex_iv_with_aad(key, plain, iv, aad)`、`sm4::encrypt_gcm_base64_with_aad(key, plain, aad)`、`sm4::encrypt_gcm_base64_iv_with_aad(key, plain, iv, aad)`、`sm4::encrypt_gcm_string_with_aad(key, plain, aad, to_base64)`；`aad` 在 `iv` 之后、`to_base64` **之前**，空切片 `&[]` = 无 AAD；带 `iv` 形参的入口要求恰好 12 字节 |

**调用示例**（固定 IV，便于照抄成向量）:

```c
// C
const unsigned char aad[] = "orderId=20261228";
char* ct = NULL;
crossmool_sm4_encrypt_gcm_hex_iv_aad(key, (unsigned char*)"Hello", 5, iv, aad, sizeof(aad) - 1, &ct);
crossmool_free(ct);
```

```typescript
// JavaScript / TypeScript
const aad = new TextEncoder().encode('orderId=20261228');
const ctHex = SM4Util.encryptGcmWithAad(keyBytes, plainBytes, iv12, aad);
```

```python
# Python
ct_hex = SM4Util.encrypt_gcm_hex(key, b"Hello", iv=iv12, aad=b"orderId=20261228")
```

---

## 14. SM4 GCM 解密

> 带 AAD 的解密入口集中在本节末尾 [SM4_gcm_decrypt_with_aad](#sm4_gcm_decrypt_with_aad可选-aad末位参数)；AAD 契约只写一次：[2.5 SM4-GCM 可选 AAD 契约](public_function_specification.md#25-sm4-gcm-可选-aad-契约8-语言一致)。

### SM4_gcm_decrypt_hex_to_bytes

> 从 HEX 格式密文解密，输出明文字节数组。密文格式为 `HEX(IV[12] + 密文 + Tag[16])`。

| 语言 | 调用方式 | 参数说明 |
|------|----------|----------|
| **C** | `crossmool_sm4_decrypt_gcm_hex(key, ciphertext_hex, &plaintext, &plaintext_len)` | `key`: 16 字节, `ciphertext_hex`: HEX 密文 |
| **C++** | `SM4Util::decryptGcm(key, ciphertextEncoded)` | 自动检测 HEX/Base64 |
| **C#** | `SM4Util.DecryptGcmFromHex(key, ciphertextHex)` | 明确指定 HEX |
| **Java** | `SM4Util.decryptToBytes(key, ciphertext)` | 自动检测 HEX/Base64 |
| **Python** | `SM4Util.decrypt_gcm_from_hex(key, hex_str)` 或 `SM4Util.decrypt_gcm(key, ciphertext_str)` | 自动检测 |
| **JavaScript** | `SM4Util.decryptGcmFromHex(key, ciphertextHex)` 或 `SM4Util.decryptGcm(key, ciphertextHexOrBase64)` | 自动检测 |
| **Go** | `DecryptGcm(key, encodedData)` 或 `DecryptGcmHex(key, hexStr)` | 自动检测 |
| **Rust** | `sm4::decrypt_gcm(key, encoded)` 或 `sm4::decrypt_gcm_from_hex(key, hex_str)` | 自动检测 |

**调用示例**:

```c
// C
unsigned char* pt = NULL;
size_t pt_len = 0;
crossmool_sm4_decrypt_gcm_hex(key, ciphertext_hex, &pt, &pt_len);
printf("%.*s\n", (int)pt_len, pt);
crossmool_free(pt);
```

```cpp
// C++
auto pt = SM4Util::decryptGcm(key, ciphertext);
```

```csharp
// C#
byte[] pt = SM4Util.DecryptGcmFromHex(key, ctHex);
Console.WriteLine(Encoding.UTF8.GetString(pt));
```

```java
// Java
byte[] pt = SM4Util.decryptToBytes(key, ctHex);
```

```python
# Python
pt = SM4Util.decrypt_gcm(key, ct_hex)
```

```typescript
// JavaScript / TypeScript
const pt = SM4Util.decryptGcm(key, ctHex);
```

```go
// Go
pt, _ := crossmool.DecryptGcm(key, ctHex)
```

```rust
// Rust
let pt = sm4::decrypt_gcm(&key, &ct_hex).unwrap();
```

---

### SM4_gcm_decrypt_base64_to_bytes

> 从 Base64 格式密文解密，输出明文字节数组。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_decrypt_gcm_base64(key, ciphertext_b64, &plaintext, &plaintext_len)` |
| **C++** | `SM4Util::decryptGcm(key, ciphertextEncoded)` (自动检测) |
| **C#** | `SM4Util.DecryptGcm(key, ciphertextEncoded)` (自动检测) |
| **Java** | `SM4Util.decryptToBytes(key, ciphertext)` (自动检测) |
| **Python** | `SM4Util.decrypt_gcm(key, ciphertext_str)` (自动检测) |
| **JavaScript** | `SM4Util.decryptGcm(key, ciphertextHexOrBase64)` (自动检测) |
| **Go** | `DecryptGcm(key, encodedData)` (自动检测) |
| **Rust** | `sm4::decrypt_gcm_base64(key, encoded)` |

---

### SM4_gcm_decrypt_hex_to_utf8

> 从 HEX 格式密文解密，输出 UTF-8 明文字符串。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_decrypt_gcm_hex_str(key, ciphertext_hex, &plaintext_str)` |
| **C++** | `SM4Util::decryptGcmToString(key, ciphertextHex)` |
| **C#** | `SM4Util.DecryptGcmToString(key, ciphertextHex)` |
| **Java** | `SM4Util.decrypt(key, ciphertextHex)` (重载 String, byte[]) |
| **Python** | `SM4Util.decrypt_gcm_to_string(key, ciphertext_str)` |
| **JavaScript** | `SM4Util.decryptGcmToString(key, ciphertextHexOrBase64)` |
| **Go** | `DecryptGcmToString(key, encodedData)` |
| **Rust** | `sm4::decrypt_gcm_to_string(key, encoded)` |

---

### SM4_gcm_decrypt_base64_to_utf8

> 从 Base64 格式密文解密，输出 UTF-8 明文字符串。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_decrypt_gcm_base64_str(key, ciphertext_base64, &plaintext_str)` |
| **C++** | `SM4Util::decryptGcmToString(key, ciphertextBase64)` (自动检测) |
| **C#** | `SM4Util.DecryptGcmToString(key, ciphertextEncoded)` (自动检测) |
| **Java** | `SM4Util.decrypt(key, ciphertextBase64)` (自动检测) |
| **Python** | `SM4Util.decrypt_gcm_to_string(key, ciphertext_str)` (自动检测) |
| **JavaScript** | `SM4Util.decryptGcmToString(key, ciphertextHexOrBase64)` (自动检测) |
| **Go** | `DecryptGcmToString(key, encodedData)` (自动检测) |
| **Rust** | `sm4::decrypt_gcm_base64_to_string(key, encoded)` |

---

### SM4_gcm_decrypt_with_aad（可选 AAD，末位参数）

> 与上面 4 个解密入口一一对应的"带 AAD"版本。契约只写一次：见 [2.5 SM4-GCM 可选 AAD 契约](public_function_specification.md#25-sm4-gcm-可选-aad-契约8-语言一致)——**`aad` 末位可选、空 = 无 AAD、只进 Tag 不进线格式、AAD 不一致必须失败**（不许静默当空 AAD、不许解出错误明文）。
>
> **不关心 AAD 时**：每门语言都有一条「不传 aad」的等价入口（C/Go/Rust 是同族不带 `_aad`/`WithAAD`/`_with_aad` 的函数，C++/C#/Java 是少传 aad 的同名重载，JS 直接省略参数，Python 用默认 `b''`），它们是带 aad 版本的薄包装（传空值），输出与旧的无 AAD 调用逐字节相同。8 语言完整对照表见 [1.9.0-canonical-api.md §6](1.9.0-canonical-api.md)；逐函数的可运行调用示例（8 语言 164 条入口）见 [sm4-gcm-call-samples.md](sm4-gcm-call-samples.md)。

| 语言 | 调用方式 | AAD 不一致时 |
|------|----------|----------|
| **C** | 字节层：`crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex, aad, aad_len, &pt, &pt_len)`、`crossmool_sm4_decrypt_gcm_base64_aad(key, ct_b64, aad, aad_len, &pt, &pt_len)`；字符串层：`crossmool_sm4_decrypt_gcm_hex_str_aad(key, ct_hex, aad, aad_len, &pt_str)`、`crossmool_sm4_decrypt_gcm_base64_str_aad(key, ct_b64, aad, aad_len, &pt_str)`（出参 NUL 结尾，调用方用 `crossmool_free()` 释放） | 返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT` |
| **C++** | `SM4Util::decryptGcmWithAad(key, ciphertextEncoded, aad)`、`SM4Util::decryptGcmToStringWithAad(key, ciphertextEncoded, aad)`；1.8.0 新增不传 aad 的重载 `decryptGcmWithAad(key, ciphertextEncoded)`、`decryptGcmToStringWithAad(key, ciphertextEncoded)`（等价空 AAD） | 抛 `std::runtime_error` |
| **C#** | `SM4Util.DecryptGcm(key, ciphertextEncoded, aad)`（亦可 `(key, ct, TextFormat, aad)`）、`SM4Util.DecryptGcmFromHex(key, ciphertextHex, aad)`、`SM4Util.DecryptGcmToString(key, ct, aad)`（亦可 `string? aad` / `(…, TextFormat, aad)`） | 抛 `CryptographicException` |
| **Java** | `SM4Util.decryptGcm(key, encodedData, aad)`、`SM4Util.decryptToBytes(key, ciphertext, aad)`、`SM4Util.decryptGcmNative(key, encodedData, aad)`、`SM4Util.decryptGcmNativeToString(key, encodedData, aad)`、`SM4Util.decryptGcmJcaToBytes(key, encodedData, aad)`、`SM4Util.decryptGcmJca(key, encodedData, aad)` | 抛 `SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", cause)` |
| **Python** | `SM4Util.decrypt_gcm(key, ciphertext_str, aad=b'')`、`SM4Util.decrypt_gcm_from_hex(key, hex_str, aad=b'')`、`SM4Util.decrypt_gcm_from_base64(key, base64_str, aad=b'')`、`SM4Util.decrypt_gcm_to_string(key, ciphertext_str, aad=b'')` | 抛 `ValueError` |
| **JavaScript** | `SM4Util.decryptGcm(key, ciphertextHexOrBase64, aad?)`、`SM4Util.decryptGcmWithAad(key, ciphertextHexOrBase64, aad?)`、`SM4Util.decryptGcmWithAadFromHex(key, ciphertextHex, aad?)`、`SM4Util.decryptGcmWithAadFromBase64(key, ciphertextBase64, aad?)`、`SM4Util.decryptGcmToStringWithAad(key, ciphertextHexOrBase64, aad?)` | 抛异常（Tag 校验失败） |
| **Go** | `DecryptGcmHexWithAAD(key, hexStr, aad)`、`DecryptGcmStringWithAAD(keyHex, cipherHex, aad)`、`DecryptGcmToStringWithAAD(key, ciphertextEncoded, aad)`（1.9.0 新增）；自动检测入口 `DecryptGcmWithAAD(key, encodedData, aad)`（1.6.0 起就在） | `errors.Is(err, ErrGCMAuth)` |
| **Rust** | `sm4::decrypt_gcm_with_aad(key, encoded, aad)`、`sm4::decrypt_gcm_from_hex_with_aad(key, hex_str, aad)`、`sm4::decrypt_gcm_base64_with_aad(key, encoded, aad)`、`sm4::decrypt_gcm_to_string_with_aad(key, encoded, aad)`、`sm4::decrypt_gcm_base64_to_string_with_aad(key, encoded, aad)` | `Err(String)` |

**调用示例**:

```c
// C：AAD 与加密端不一致 → 返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT，不产生明文
const unsigned char aad[] = "orderId=20261228";
unsigned char* pt = NULL;
size_t pt_len = 0;
int rc = crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex, aad, sizeof(aad) - 1, &pt, &pt_len);
```

```go
// Go：AAD 不一致要按哨兵错误判断，不要只看 err != nil
pt, err := crossmool.DecryptGcmHexWithAAD(key, ctHex, []byte("orderId=20261228"))
if errors.Is(err, crossmool.ErrGCMAuth) { /* AAD 或密文被改过 */ }
```

---

## 15. SM4 CBC 兼容加密（DEPRECATED）

> ⚠️ **DEPRECATED**：SM4-CBC 只为对接**十年前把加密模式固化进报文**的老系统而存在——跨系统改造的代价不在调用方这边，所以本库提供它，同时把它标死为弃用。**新项目禁止使用这两个模式，新项目一律用 SM4-GCM**（见第 13、14 节）。
>
> 风险（本库无法消除，只能降低伤害）：
> - **无完整性保护**：没有 MAC、没有认证标签，密文被篡改、密文块被替换都不会被发现；
> - **ECB 泄漏明文结构**：相同明文块 → 相同密文块，同一 key + 明文永远得到同一密文；
> - **CBC 填充预言（padding oracle）与块重排**：攻击者能区分"填充错误"与其他错误，也能重排、拼接、截断密文块；
> - **本库的 PKCS#7 校验只降低伤害，不构成认证加密**：末块 16 字节全量比较、不提前返回，仅避免把填充检查本身变成可计时的预言。
>
> 契约（与 `userdoc/sm4-cbc-ecb-spec.md` 逐字节一致，其余 7 个语言同样如此）：
> - **key**：16 字节；字符串形态为 **32 个 hex 字符**（大小写不敏感；非 hex 或长度不符直接报错，不静默截断、不补零）。
> - **填充**：固定 **PKCS#7**，块长 **16**，**无任何选项**（不支持 `NoPadding` / `ZeroPadding`）；明文长度已是 16 的整数倍时，仍追加**整块 `0x10 × 16`**；**空明文合法**，产生恰好一个填充块。
> - **线格式**：CBC 输出 `Hex(IV[16] ‖ 密文)`，IV **前置**；解密只吃一个密文字符串，IV 从其中前 16 字节取，**不要另传 IV**。ECB 输出 `Hex(密文)`，无 IV。
> - **解密必须校验填充**：末字节 `p` 必须在 `1..16` 且末尾 `p` 字节全等于 `p`，否则报错，**不产生部分明文**。
> - **不提供**：`CFB/OFB/CTR`、自动模式识别（CBC/ECB 密文没有可判别模式的魔数，必须由调用方指定函数）、"探测对方用什么模式"。
> - **只认 Hex，没有 Base64**：CBC/ECB 的输入输出在 **8 种语言里统一是 Hex**（CBC 含 IV 前缀，字节布局不变）。1.6.0 起 C# 的 `toBase64` / `TextFormat` 与 Rust 的 `to_base64`、解密端 Hex/Base64 自动识别**已移除**——同一份报文的编码方式不再依赖调用方选对参数。Base64 只保留在 SM4-GCM（`encryptToBase64` / `encrypt_gcm(to_base64=True)` 等）。
>
> 说明：下面的 `###` 标题是**功能聚合名**（与全文其它章节一致），不是任何语言的真实函数名；真实函数名、参数顺序、返回类型以每个小节表格为准。

### SM4_cbc_generate_iv

> 生成 16 字节随机 CBC IV。IV 不必保密，但同一 key 下**不可复用**。

| 语言 | 调用方式 | 返回 |
|------|----------|------|
| **C** | `crossmool_sm4_generate_cbc_iv(unsigned char* iv)` → `int`（写入 16 字节；`CROSSMOOL_SM4_CBC_IV_SIZE` = 16）。注意与 GCM 的 `crossmool_sm4_generate_iv()`（12 字节）区分 |
| **C++** | `SM4Util::generateCbcIvHex()` | `std::string`（32 hex 字符） |
| **C#** | `SM4Util.GenerateCbcIv()` | `byte[]`（16 字节） |
| **Java** | `SM4Util.generateCbcIv()` | `byte[]`（16 字节）。`generateGcmIv()` 产出的是 12 字节 GCM IV，**不能**用于 CBC |
| **Python** | `generate_cbc_iv()`；类入口 `SM4Util.generate_cbc_iv()` | `bytes`（16 字节） |
| **JavaScript** | `generateCbcIv()`（模块级具名导出）；`SM4Util.generateCbcIv()` | `Uint8Array`（16 字节） |
| **Go** | `GenerateCbcIv()` | `([]byte, error)` |
| **Rust** | `sm4::generate_cbc_iv()` | `[u8; 16]` |

> **注意**: 这 8 个 IV 生成入口**故意都没有加 Deprecated 标记**——它们只是随机数发生器，本身不含 CBC 的完整性缺陷（C++ 的 `generateCbcIvHex()` 在 1.6.0 已取消弃用，C 的 `crossmool_sm4_generate_cbc_iv()` 与 Java 的 `generateCbcIv()` 是 1.6.0 新增）；但它们产出的 IV 只服务于已废弃的 CBC 模式。GCM 的 12 字节 IV 生成入口是另一组函数，长度不匹配会被 CBC 直接拒绝。

### SM4_cbc_encrypt_hex（随机 IV）

> CBC 加密，库内生成随机 IV，输出 `Hex(IV[16] ‖ 密文)`。对接老系统报文通常用这个。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_cbc_hex(key_hex, plaintext, plaintext_len, &ciphertext_hex)` → `int`（0 成功；`ciphertext_hex` 由库分配，用 `crossmool_free()` 释放） |
| **C++** | `SM4Util::encryptCbcHex(keyHex, plaintext)` → `std::string`（**只有字符串明文版**；随机 IV 没有 `std::vector` 重载）。注：CBC/ECB 实现受 `USE_GMSSL` 保护，未启用 GmSSL 的构建里这些入口直接抛错 |
| **C#** | `SM4Util.EncryptCbc(byte[] key, byte[] plaintext)`（没有 IV 参数即随机 IV）；字符串明文：`SM4Util.EncryptCbcString(byte[] key, string plainText)`。**没有 `toBase64` 参数**，输出恒为 Hex |
| **Java** | `SM4Util.encryptCbc(byte[] key, byte[] plaintext)` → `String`；字符串最短路径：`SM4Util.encryptCbcHex(String keyHex, String plaintext)`（**2 参版**，随机 IV） |
| **Python** | `encrypt_cbc_hex(key_hex, plaintext)` → `str`；类入口 `SM4Util.encrypt_cbc_hex(key_hex, plaintext)` |
| **JavaScript** | `encryptCbc(key, plain)`（省略 `iv` 即随机生成）；`SM4Util.encryptCbc(key, plain)` 等价 |
| **Go** | `EncryptCbcString(keyHex, plain string) (string, error)` |
| **Rust** | `sm4::encrypt_cbc(key, plain)` → `Result<String, String>`；字符串明文：`sm4::encrypt_cbc_string(key, plain)`。**没有 `to_base64` 参数**，输出恒为 Hex |

### SM4_cbc_encrypt_hex_iv（指定 IV）

> CBC 加密，IV 由调用方指定，输出 `Hex(IV[16] ‖ 密文)`。**固定 IV 仅用于复现测试向量，生产不要用固定 IV。**

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plaintext, plaintext_len, iv_hex, &ciphertext_hex)` → `int`（IV 是 32 hex 字符，需 `crossmool_free()` 释放输出） |
| **C++** | `SM4Util::encryptCbcHex(keyHex, plaintext, ivHex)`（字符串明文）/ `SM4Util::encryptCbcHex(keyHex, const std::vector<unsigned char>& plaintext, ivHex)`（字节明文）；`ivHex` 为 32 hex 字符 |
| **C#** | `SM4Util.EncryptCbc(byte[] key, byte[] plaintext, byte[] iv)`（`iv` 必须是 16 字节，传 `null` 抛 `ArgumentException`）/ `SM4Util.EncryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)`（等价） |
| **Java** | `SM4Util.encryptCbc(byte[] key, byte[] plaintext, byte[] iv)` / `SM4Util.encryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)`（`iv` 传 `null` 回退随机 IV） |
| **Python** | `encrypt_cbc_hex_iv(key_hex, plaintext, iv_hex)`；**第三个参数是 IV 的 hex 字符串，不是 IV 字节** |
| **JavaScript** | `encryptCbc(key, plain, iv)` / `encryptCbcHex(key, plain, iv)`；`iv` 可为 16 字节 `Uint8Array` 或 hex 字符串 |
| **Go** | `EncryptCbcStringWithIV(keyHex, plain string, ivHex string) (string, error)`；字节接口 `EncryptCbc(key []byte, plain []byte, iv []byte) (string, error)` |
| **Rust** | `sm4::encrypt_cbc_with_iv(key, plain, iv)`（`iv: &[u8]`，长度非 16 → `Err`）/ `sm4::encrypt_cbc_hex(key, plain, iv)`（等价别名） |

> **1.8.0 参数顺序已统一为密钥在前**：C 是 `(key_hex, plain, len, iv_hex, &out)`；C++ 是 `(keyHex, plaintext, ivHex)`；C# / Java 是 `(key, plaintext, iv)`；Python 是 `(key_hex, plaintext, iv_hex)`；JavaScript 是 `(key, plain, iv)`；Go 字符串版是 `(keyHex, plain, ivHex)`；Rust 是 `(key, plain, iv)`。相邻的 `key`／`iv` 同为 hex 字符串时互换不会报编译错误，只会算出错误密文——升级 1.8.0 后务必逐个核对调用点。

### SM4_cbc_decrypt_hex

> 解密 `Hex(IV[16] ‖ 密文)`，IV 从密文前 16 字节取，**不需要另传 IV**。填充非法一律报错。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_decrypt_cbc_hex(key_hex, ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)` → `int`（填充/长度非法返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT` 且不产生输出；明文用 `crossmool_free()` 释放）。**没有 hex→utf8 变体**，转字符串由调用方自己做 |
| **C++** | `SM4Util::decryptCbcHex(keyHex, cipherHex)` → `std::string`（按 UTF-8 转字符串）/ `SM4Util::decryptCbcBytes(keyHex, cipherHex)` → `std::vector<unsigned char>`；填充非法抛 `std::runtime_error`，key/IV/hex 非法抛 `std::invalid_argument` |
| **C#** | `SM4Util.DecryptCbc(byte[] key, string ciphertextHex)` → `byte[]` / `SM4Util.DecryptCbcToString(byte[] key, string ciphertextHex)` → `string`；**只接受 Hex**（非 Hex / 奇数长度抛 `ArgumentException`），填充或长度非法抛 `System.Security.Cryptography.CryptographicException`（inner 是 BouncyCastle 的 `InvalidCipherTextException`，调用方不需要引用 BouncyCastle） |
| **Java** | `SM4Util.decryptCbc(byte[] key, String ciphertextHex)` → `String` / `SM4Util.decryptCbcToBytes(byte[] key, String ciphertextHex)` → `byte[]`；非法抛 `IllegalArgumentException` |
| **Python** | `decrypt_cbc_hex(key_hex, ciphertext_hex)` → `bytes` / `decrypt_cbc_to_str(key_hex, ciphertext_hex)` → `str`；非法抛 `ValueError` |
| **JavaScript** | `decryptCbc(key, cipherHex)` → `string` / `decryptCbcToBytes(key, cipherHex)` → `Uint8Array`；`SM4Util.decryptCbc` / `SM4Util.decryptCbcToBytes` 等价；非法抛 `Error` |
| **Go** | `DecryptCbcString(keyHex, cipherHex string) (string, error)` / `DecryptCbc(key []byte, cipherHex string) ([]byte, error)`；填充或长度错误可用 `errors.Is(err, crossmool.ErrSM4Padding)` 判定，不必匹配文案 |
| **Rust** | `sm4::decrypt_cbc(key, cipher_hex)` → `Result<Vec<u8>, String>` / `sm4::decrypt_cbc_to_string(key, cipher_hex)` → `Result<String, String>`；`cipher_hex` **只接受 Hex**，Base64 或非法 Hex 返回 `Err` |

**调用示例**（加密→解密；固定 IV 只为复现 `testcase/sm4-modes/vectors.json` 里的向量，**生产不要用固定 IV**）：

```c
// C
const char* key_hex = "0123456789abcdeffedcba9876543210";
const char* iv_hex  = "000102030405060708090a0b0c0d0e0f"; // 仅用于复现测试向量，生产不要用固定 IV
char* ct = NULL;
if (crossmool_sm4_encrypt_cbc_hex_iv(key_hex,
        (const unsigned char*)"hello", 5, iv_hex, &ct) != 0) { /* 处理错误 */ }

unsigned char* pt = NULL;
size_t pt_len = 0;
if (crossmool_sm4_decrypt_cbc_hex(key_hex, ct, &pt, &pt_len) != 0) { /* 填充/格式错误，pt 未产生 */ }
crossmool_free(ct);
crossmool_free(pt);
```

```cpp
// C++
const std::string keyHex = "0123456789abcdeffedcba9876543210";
const std::string ivHex  = "000102030405060708090a0b0c0d0e0f"; // 仅用于复现测试向量，生产不要用固定 IV
const std::string ct = SM4Util::encryptCbcHex(keyHex, std::string("hello"), ivHex);
const std::string pt = SM4Util::decryptCbcHex(keyHex, ct);
```

```csharp
// C#
byte[] key = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
byte[] iv  = EncodingUtils.FromHex("000102030405060708090a0b0c0d0e0f"); // 仅用于复现测试向量，生产不要用固定 IV
string ct = SM4Util.EncryptCbcHex(key, Encoding.UTF8.GetBytes("hello"), iv);
string pt = SM4Util.DecryptCbcToString(key, ct);   // 填充非法时抛 System.Security.Cryptography.CryptographicException
```

```java
// Java
byte[] key = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
byte[] iv  = HexUtil.decodeHexStr("000102030405060708090a0b0c0d0e0f"); // 仅用于复现测试向量，生产不要用固定 IV
String ct = SM4Util.encryptCbcHex(key, "hello".getBytes(StandardCharsets.UTF_8), iv);
String pt = SM4Util.decryptCbc(key, ct);
```

```python
# Python
key_hex = '0123456789abcdeffedcba9876543210'
iv_hex  = '000102030405060708090a0b0c0d0e0f'   # 仅用于复现测试向量，生产不要用固定 IV
ct = encrypt_cbc_hex_iv(key_hex, 'hello', iv_hex)     # 或 SM4Util.encrypt_cbc_hex_iv(...)
pt = decrypt_cbc_to_str(key_hex, ct)                  # 填充非法抛 ValueError
```

```typescript
// JavaScript / TypeScript（模块级具名函数）
const key = '0123456789abcdeffedcba9876543210';
const iv  = '000102030405060708090a0b0c0d0e0f'; // 仅用于复现测试向量，生产不要用固定 IV
const ct = encryptCbcHex(key, 'hello', iv);
const pt = decryptCbc(key, ct);
// 类静态方法等价：SM4Util.encryptCbcHex(key, 'hello', iv) / SM4Util.decryptCbc(key, ct)
```

```go
// Go
keyHex := "0123456789abcdeffedcba9876543210"
ivHex := "000102030405060708090a0b0c0d0e0f" // 仅用于复现测试向量，生产不要用固定 IV
ct, err := crossmool.EncryptCbcStringWithIV(keyHex, "hello", ivHex)
if err != nil { /* 处理错误 */ }
pt, err := crossmool.DecryptCbcString(keyHex, ct)
if errors.Is(err, crossmool.ErrSM4Padding) { /* 填充/长度错误 */ }
```

```rust
// Rust
let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
let iv  = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap(); // 仅用于复现测试向量，生产不要用固定 IV
let ct = sm4::encrypt_cbc_hex(&key, b"hello", &iv).unwrap();
let pt = sm4::decrypt_cbc_to_string(&key, &ct).unwrap();  // 填充非法返回 Err
// 随机 IV 版：let ct = sm4::encrypt_cbc(&key, b"hello").unwrap();
```

---

## 16. SM4 ECB 兼容加密（DEPRECATED）

> ⚠️ **DEPRECATED**：SM4-ECB 同样只为老系统互通而保留。**新项目禁止使用这两个模式，新项目一律用 SM4-GCM**（见第 13、14 节）。
>
> 风险（ECB 比 CBC 更直接）：
> - **ECB 泄漏明文结构**：相同明文块 → 相同密文块；同一 key + 明文永远得到同一密文，可直接对比、可重放块拼接；
> - **无完整性保护**：没有 MAC、没有认证标签，密文任意篡改都不会被发现；
> - **本库的 PKCS#7 校验只降低伤害，不构成认证加密**：仅能发现末块填充非法，不能发现中间块被替换。
>
> 契约（与 `userdoc/sm4-cbc-ecb-spec.md` 一致）：
> - **key**：16 字节；字符串形态为 **32 个 hex 字符**。
> - **填充**：固定 **PKCS#7**，块长 **16**，**无选项**；明文对齐时仍追加整块 `0x10 × 16`；**空明文合法**，产生恰好一个填充块（16 字节密文）。
> - **线格式**：`Hex(密文)`，**无 IV**，确定性输出。
> - 密文长度必须 `> 0` 且 `% 16 == 0`，否则报错；解密必须校验填充，非法即报错，**不产生部分明文**。
> - **不提供**：`NoPadding` / `ZeroPadding`、`CFB/OFB/CTR`、自动模式识别；ECB 也没有独立的 Base64 函数名（同第 15 节说明的显式参数方式）。

### SM4_ecb_encrypt_hex

> ECB 加密，输出 `Hex(密文)`。同一 key + 明文 → 同一密文（这正是它的缺陷，也只能靠调用方接受它来换取互通）。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_encrypt_ecb_hex(key_hex, plaintext, plaintext_len, &ciphertext_hex)` → `int`（输出用 `crossmool_free()` 释放） |
| **C++** | `SM4Util::encryptEcbHex(keyHex, plaintext)`（字符串明文）/ `SM4Util::encryptEcbHex(keyHex, const std::vector<unsigned char>& plaintext)`（字节明文）；受 `USE_GMSSL` 构建开关保护 |
| **C#** | `SM4Util.EncryptEcb(byte[] key, byte[] plaintext)` / `SM4Util.EncryptEcbHex(byte[] key, byte[] plaintext)` / 字符串明文 `SM4Util.EncryptEcbString(byte[] key, string plainText)`。**没有 `toBase64` 参数**，输出恒为 Hex |
| **Java** | `SM4Util.encryptEcb(byte[] key, byte[] plaintext)` / `SM4Util.encryptEcbHex(byte[] key, byte[] plaintext)` / 字符串最短路径 `SM4Util.encryptEcbHex(String keyHex, String plaintext)` |
| **Python** | `encrypt_ecb_hex(key_hex, plaintext)` → `str`；类入口 `SM4Util.encrypt_ecb_hex(key_hex, plaintext)` |
| **JavaScript** | `encryptEcb(key, plain)` / `encryptEcbHex(key, plain)` → `string`；`SM4Util.encryptEcb` / `SM4Util.encryptEcbHex` 等价 |
| **Go** | `EncryptEcbString(keyHex, plain string) (string, error)`；字节接口 `EncryptEcb(key []byte, plain []byte) (string, error)` |
| **Rust** | `sm4::encrypt_ecb(key, plain)` → `Result<String, String>` / `sm4::encrypt_ecb_hex(key, plain)`（等价别名）/ `sm4::encrypt_ecb_string(key, plain)`（`plain: &str`）。**没有 `to_base64` 参数** |

### SM4_ecb_decrypt_hex

> 解密 `Hex(密文)`，长度必须为正的 16 整数倍；填充非法一律报错。

| 语言 | 调用方式 |
|------|----------|
| **C** | `crossmool_sm4_decrypt_ecb_hex(key_hex, ciphertext_hex, unsigned char** plaintext, size_t* plaintext_len)` → `int`（非法返回 `CROSSMOOL_ERR_ENCRYPT_DECRYPT`；明文用 `crossmool_free()` 释放）。**没有 hex→utf8 变体** |
| **C++** | `SM4Util::decryptEcbHex(keyHex, cipherHex)` → `std::string`（UTF-8）/ `SM4Util::decryptEcbBytes(keyHex, cipherHex)` → `std::vector<unsigned char>`；填充非法抛 `std::runtime_error` |
| **C#** | `SM4Util.DecryptEcb(byte[] key, string ciphertextHex)` → `byte[]` / `SM4Util.DecryptEcbToString(byte[] key, string ciphertextHex)` → `string`；**只接受 Hex**（非 Hex / 奇数长度抛 `ArgumentException`）；填充或长度非法抛 `System.Security.Cryptography.CryptographicException` |
| **Java** | `SM4Util.decryptEcb(byte[] key, String ciphertextHex)` → `String` / `SM4Util.decryptEcbToBytes(byte[] key, String ciphertextHex)` → `byte[]`；非法抛 `IllegalArgumentException` |
| **Python** | `decrypt_ecb_hex(key_hex, ciphertext_hex)` → `bytes` / `decrypt_ecb_to_str(key_hex, ciphertext_hex)` → `str`；非法抛 `ValueError` |
| **JavaScript** | `decryptEcb(key, cipherHex)` → `string` / `decryptEcbToBytes(key, cipherHex)` → `Uint8Array`；非法抛 `Error` |
| **Go** | `DecryptEcbString(keyHex, cipherHex string) (string, error)` / `DecryptEcb(key []byte, cipherHex string) ([]byte, error)`；填充或长度错误用 `errors.Is(err, crossmool.ErrSM4Padding)` 判定 |
| **Rust** | `sm4::decrypt_ecb(key, cipher_hex)` → `Result<Vec<u8>, String>` / `sm4::decrypt_ecb_to_string(key, cipher_hex)` → `Result<String, String>`；`cipher_hex` **只接受 Hex**，Base64 或非法 Hex 返回 `Err` |

**调用示例**（加密→解密）：

```c
// C
const char* key_hex = "0123456789abcdeffedcba9876543210";
char* ct = NULL;
if (crossmool_sm4_encrypt_ecb_hex(key_hex, (const unsigned char*)"hello", 5, &ct) != 0) { /* 处理错误 */ }

unsigned char* pt = NULL;
size_t pt_len = 0;
if (crossmool_sm4_decrypt_ecb_hex(key_hex, ct, &pt, &pt_len) != 0) { /* 填充/格式错误 */ }
crossmool_free(ct);
crossmool_free(pt);
```

```cpp
// C++
const std::string keyHex = "0123456789abcdeffedcba9876543210";
const std::string ct = SM4Util::encryptEcbHex(keyHex, std::string("hello"));
const std::string pt = SM4Util::decryptEcbHex(keyHex, ct);
```

```csharp
// C#
byte[] key = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
string ct = SM4Util.EncryptEcbHex(key, Encoding.UTF8.GetBytes("hello"));
string pt = SM4Util.DecryptEcbToString(key, ct);
```

```java
// Java
byte[] key = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
String ct = SM4Util.encryptEcbHex(key, "hello".getBytes(StandardCharsets.UTF_8));
String pt = SM4Util.decryptEcb(key, ct);
```

```python
# Python
key_hex = '0123456789abcdeffedcba9876543210'
ct = encrypt_ecb_hex(key_hex, 'hello')      # 或 SM4Util.encrypt_ecb_hex(key_hex, 'hello')
pt = decrypt_ecb_to_str(key_hex, ct)
```

```typescript
// JavaScript / TypeScript（模块级具名函数）
const key = '0123456789abcdeffedcba9876543210';
const ct = encryptEcb(key, 'hello');
const pt = decryptEcb(key, ct);
// 类静态方法等价：SM4Util.encryptEcb(key, 'hello') / SM4Util.decryptEcb(key, ct)
```

```go
// Go
keyHex := "0123456789abcdeffedcba9876543210"
ct, err := crossmool.EncryptEcbString(keyHex, "hello")
if err != nil { /* 处理错误 */ }
pt, err := crossmool.DecryptEcbString(keyHex, ct)
```

```rust
// Rust
let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
let ct = sm4::encrypt_ecb_hex(&key, b"hello").unwrap();
let pt = sm4::decrypt_ecb_to_string(&key, &ct).unwrap();  // 填充非法返回 Err
```

---

## 17. 工具函数

### 17.1 HEX 编解码

| 函数 | C | C++ | C# | Java | Python | JavaScript | Go | Rust |
|------|---|-----|-----|------|--------|------------|-----|------|
| hex → bytes | `crossmool_hex_decode()` | `HexUtil::decodeHexStr()` | `EncodingUtils.FromHex()` | `HexUtil.decodeHexStr()` | `hex_to_bytes()` | `hexToBytes()` | `DecodeHexString()` | `from_hex()` |
| bytes → hex | `crossmool_hex_encode()` | `HexUtil::encodeHexStr()` | `EncodingUtils.ToHex()` | `HexUtil.encodeHexStr()` | `bytes_to_hex()` | `bytesToHex()` | `EncodeHex()` | `to_hex()` |
| 判断 hex 格式 | `crossmool_is_hex_string()` | `HexUtil::isHexString()` | `EncodingUtils.LooksLikeHex()` | `HexUtil.isHexString()` | `is_hex_string()` | `isHexString()` | `IsHexString()` | `is_hex()` |

### 17.2 Base64 编解码

| 函数 | C | C++ | C# | Java | Python | JavaScript | Go | Rust |
|------|---|-----|-----|------|--------|------------|-----|------|
| base64 → bytes | `crossmool_base64_decode()` | `Base64Util::decodeBase64Str()` | `EncodingUtils.FromBase64()` | `Base64Util.decodeBase64Str()` | `base64_to_bytes()` | `base64ToBytes()` | `DecodeBase64String()` | `from_base64()` |
| bytes → base64 | `crossmool_base64_encode()` | `Base64Util::encodeBase64Str()` | `EncodingUtils.ToBase64()` | `Base64Util.encodeBase64Str()` | `bytes_to_base64()` | `bytesToBase64()` | `EncodeBase64()` | `to_base64()` |
| 判断 base64 格式 | `crossmool_is_base64_string()` | `Base64Util::isBase64String()` | — | `Base64Util.isBase64String()` | `is_base64_string()` | `isBase64String()` | `IsBase64String()` | `is_base64()` |

### 17.3 UTF-8 编解码

| 函数 | C | C++ | C# | Python | JavaScript | Go | Rust |
|------|---|-----|-----|--------|------------|-----|------|
| utf8 → bytes | `crossmool_string_to_bytes()` | `StringUtil::stringToBytes()` | `EncodingUtils.Utf8GetBytes()` | `utf8_to_bytes()` | `utf8ToBytes()` | `[]byte(s)` (Go 原生) | `s.as_bytes()` (Rust 原生) |
| bytes → utf8 | `crossmool_bytes_to_string()` | `StringUtil::bytesToString()` | `EncodingUtils.Utf8GetString()` | `bytes_to_utf8()` | `bytesToUtf8()` | `string(b)` (Go 原生) | `String::from_utf8_lossy()` (Rust 原生) |

### 17.4 SM2 密钥格式转换

| 函数 | 说明 |
|------|------|
| `sm2PublicKeyToRawHex()` (JS) / `sm2_public_key_to_raw_hex()` (Python) | 将公钥（PEM/DER/HEX）转为 uncompressed HEX (`04+X+Y`) |
| `sm2PrivateKeyToRawHex()` (JS) / `sm2_private_key_to_raw_hex()` (Python) | 将私钥（PEM/DER/HEX）转为 32 字节 raw HEX |

---

## 附录: 快速查询表

以下表格汇总所有功能在各语言中的覆盖情况。✅ = 支持，⬜ = 不支持或需手动组合。

| 功能 | C | C++ | C# | Java | Python | JS | Go | Rust |
|------|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| **SM2 密钥生成** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 加密 (utf8→hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 加密 (utf8→base64)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 加密 (bytes→bytes)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 解密 (hex→utf8)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 解密 (base64→utf8)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 签名 (utf8→hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 签名 (utf8→base64)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 验签** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 加密并签名** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM2 验签并解密** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM3 杂凑 (utf8→hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM3 杂凑 (utf8→base64)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM3 HMAC 密钥生成** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM3 HMAC 计算** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM3 HMAC 验证** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 密钥生成** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 加密 (bytes→hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 加密 (bytes→base64)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 解密 (hex→bytes)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 解密 (base64→bytes)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 加密 (utf8→hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 加密 (utf8→base64)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 解密 (hex→utf8)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 解密 (base64→utf8)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 GCM 可选 AAD（加密/解密，`aad` 末位；见 13/14 节带 AAD 小节）** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 CBC 兼容加密/解密 (⚠️ DEPRECATED, hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **SM4 ECB 兼容加密/解密 (⚠️ DEPRECATED, hex)** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

---

> **文档结束** — 各语言版本的详细 README 和示例代码请参见相应语言目录。
