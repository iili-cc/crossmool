//! Seal 傻瓜门面（1.10.0 契约）。
//!
//! 唯一目标：调用方不需要知道「模式 / 编码 / IV / AAD / 填充」这些词，
//! 也能在 5 分钟内写对 7 行代码；且换一门语言时函数名、参数顺序、默认值、
//! 返回物、错误行为完全一致。
//!
//! 默认行为（不变量 I-2）：SM4-GCM + 随机 12 字节 IV + Hex 输出，
//! 线格式 `Hex(IV(12) ‖ CT ‖ Tag(16))`。
//!
//! 本模块**只做门面**，不实现任何密码学：加解密复用 [`crate::sm4`]，
//! 摘要/HMAC 复用 [`crate::sm3`]，签名/验签复用 [`crate::sm2`]。
//! 纯增量：1.9.3 及以前的公开入口一个都不删、不改语义。
//!
//! 错误风格沿用本 crate 现有约定：`Result<_, String>`（无自定义错误类型）。
//!
//! ```no_run
//! use crossmool::seal;
//!
//! let key = seal::keygen();
//! let sealed = seal::encrypt("hello", &key, None).unwrap();
//! assert_eq!(seal::decrypt(&sealed, &key, None).unwrap(), "hello");
//! ```

use crate::{encoding, sm2, sm3, sm4};

/// `encrypt` / `decrypt` 的可选参数。
///
/// 字段名、顺序、默认值与其它 7 种语言逐字一致：
///
/// | 字段 | 默认 | 语义 |
/// |---|---|---|
/// | `aad` | 空（不参与） | 附加认证数据，按 UTF-8 取字节，只进 Tag 不进密文 |
/// | `iv` | 空（→ 随机） | **24 位 Hex**（12 字节）；只允许在 `encrypt` 上给 |
/// | `encoding` | `"hex"` | 输出编码，只允许 `"hex"` 或 `"base64"`；`decrypt` 忽略它 |
///
/// 字段为空字符串与 `None` 同义（都取默认值）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealOpts {
    pub aad: Option<String>,
    pub iv: Option<String>,
    pub encoding: Option<String>,
}

/// SM4 密钥的 Hex 长度（16 字节）。
const KEY_HEX_LEN: usize = 32;
/// SM4-GCM IV 的 Hex 长度（12 字节）。
const IV_HEX_LEN: usize = 24;
/// SM2 私钥的 Hex 长度（32 字节原始标量）。
const SM2_PRIVATE_HEX_LEN: usize = 64;
/// SM2 公钥的 Hex 长度（65 字节 `04‖X‖Y`）。
const SM2_PUBLIC_HEX_LEN: usize = 130;
/// SM2 DER 签名的 Hex 长度范围（70~72 字节）。
const SM2_SIGNATURE_HEX_LEN: std::ops::RangeInclusive<usize> = 140..=144;

/// 解析「定长 Hex 字符串」入参，长度或字符集不符即为入参错误（B-1 / B-2 / B-6）。
fn parse_fixed_hex(value: &str, hex_len: usize, name: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() {
        return Err(format!(
            "{name} is required: {hex_len} hex chars ({} bytes)",
            hex_len / 2
        ));
    }
    if value.len() != hex_len {
        return Err(format!(
            "{name} must be {hex_len} hex chars ({} bytes), got {} chars",
            hex_len / 2,
            value.len()
        ));
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{name} must be a hex string"));
    }
    hex::decode(value).map_err(|e| format!("{name} is not valid hex: {e}"))
}

/// 取 `opts.aad` 的 UTF-8 字节；省略/空串都表示「不参与」。
fn aad_bytes(opts: Option<&SealOpts>) -> &[u8] {
    match opts.and_then(|o| o.aad.as_deref()) {
        None | Some("") => b"",
        Some(aad) => aad.as_bytes(),
    }
}

/// 取 `opts.iv`；省略/空串返回空切片（底层据此生成随机 12 字节 IV）。
fn iv_bytes(opts: Option<&SealOpts>) -> Result<Vec<u8>, String> {
    match opts.and_then(|o| o.iv.as_deref()) {
        None | Some("") => Ok(Vec::new()),
        Some(iv) => parse_fixed_hex(iv, IV_HEX_LEN, "iv"),
    }
}

/// 解析 `opts.encoding`，默认 `"hex"`；只接受 `"hex"` / `"base64"`。
fn want_base64(opts: Option<&SealOpts>) -> Result<bool, String> {
    match opts.and_then(|o| o.encoding.as_deref()) {
        None | Some("") | Some("hex") => Ok(false),
        Some("base64") => Ok(true),
        Some(other) => Err(format!(
            "encoding must be \"hex\" or \"base64\", got \"{other}\""
        )),
    }
}

/// 生成 SM4 随机密钥，返回 **32 位 Hex 字符串**（16 字节）。
pub fn keygen() -> String {
    encoding::to_hex(&sm4::generate_key())
}

/// 加密 UTF-8 明文，返回密文（默认 Hex，线格式 `IV(12)‖CT‖Tag(16)`）。
///
/// 只给 `iv` 时会得到确定结果（8 语言逐字节相等，见契约 §5 向量）；
/// 不给 `iv` 时每次随机，密文不同但都能解回原文。
/// `opts.encoding = Some("base64")` 时输出 Base64。
///
/// 错误：`key` 非 32 位 Hex（B-1）、`iv` 非 24 位 Hex（B-2）、
/// `encoding` 取值非法，或底层加密失败。
pub fn encrypt(plain: &str, key_hex: &str, opts: Option<&SealOpts>) -> Result<String, String> {
    let key = parse_fixed_hex(key_hex, KEY_HEX_LEN, "key")?;
    let iv = iv_bytes(opts)?;
    let to_base64 = want_base64(opts)?;

    sm4::encrypt_gcm_iv_with_aad(&key, plain.as_bytes(), &iv, aad_bytes(opts), to_base64)
}

/// 解密，返回 UTF-8 明文字符串。
///
/// 输入**自动识别 Hex 与 Base64**，不需要调用方声明；`opts.encoding` 被忽略。
/// AAD 必须与加密时一致，否则认证失败返回 `Err`（B-8，绝不返回乱码）；
/// 明文不是合法 UTF-8 同样返回 `Err`（B-9，不静默替换字符）。
pub fn decrypt(sealed: &str, key_hex: &str, opts: Option<&SealOpts>) -> Result<String, String> {
    let key = parse_fixed_hex(key_hex, KEY_HEX_LEN, "key")?;
    sm4::decrypt_gcm_to_string_with_aad(&key, sealed, aad_bytes(opts))
}

/// SM3 摘要，返回 **64 位 Hex 字符串**；`data` 按 UTF-8 取字节，空串合法（B-4）。
pub fn digest(data: &str) -> String {
    sm3::digest_hex(data.as_bytes())
}

/// HMAC-SM3，返回 **64 位 Hex 字符串**。
///
/// `key_hex` 必须是 **32 位 Hex**（可直接喂 `keygen()` 的输出）；
/// 非 Hex 或长度不符为入参错误（B-5）。
pub fn hmac(data: &str, key_hex: &str) -> Result<String, String> {
    let key = parse_fixed_hex(key_hex, KEY_HEX_LEN, "key")?;
    Ok(sm3::hmac_hex(&key, data.as_bytes()))
}

/// SM2 签名，返回 **DER 编码的 Hex 字符串**（长度 140~144）。
///
/// `private_key_hex` 是 64 位 Hex 原始私钥（B-6）；`data` 按 UTF-8 取字节，空串合法。
/// 签名是随机化的，同一输入两次调用结果不同，但都能被 [`verify`] 验过。
pub fn sign(data: &str, private_key_hex: &str) -> Result<String, String> {
    let private_key = parse_fixed_hex(private_key_hex, SM2_PRIVATE_HEX_LEN, "privateKey")?;
    let der = sm2::sign_bytes_der(&private_key, data.as_bytes())?;
    Ok(encoding::to_hex(&der))
}

/// 验签，返回布尔。
///
/// `signature_hex` 是 [`sign`] 产出的 DER Hex；`public_key_hex` 是 130 位 Hex
/// 公钥（`04‖X‖Y`，B-6）。
///
/// 语义遵循契约 B-7：**签名无效返回 `Ok(false)`**（不报错、不 panic）；
/// 只有入参格式非法（非 Hex、长度不符）才返回 `Err`。
pub fn verify(data: &str, signature_hex: &str, public_key_hex: &str) -> Result<bool, String> {
    let public_key = parse_fixed_hex(public_key_hex, SM2_PUBLIC_HEX_LEN, "publicKey")?;
    if public_key[0] != 0x04 {
        return Err("publicKey must be an uncompressed point: 04‖X‖Y".to_string());
    }

    if signature_hex.is_empty() {
        return Err("signature is required: DER hex".to_string());
    }
    if !SM2_SIGNATURE_HEX_LEN.contains(&signature_hex.len()) {
        return Err(format!(
            "signature must be {}~{} hex chars (DER), got {} chars",
            SM2_SIGNATURE_HEX_LEN.start(),
            SM2_SIGNATURE_HEX_LEN.end(),
            signature_hex.len()
        ));
    }
    if !signature_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("signature must be a hex string".to_string());
    }
    let signature =
        hex::decode(signature_hex).map_err(|e| format!("signature is not valid hex: {e}"))?;

    // DER 解析失败、公钥点非法、签名不匹配，对调用方都是同一件事：「没通过」。
    Ok(sm2::verify_bytes_der(&public_key, data.as_bytes(), &signature).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 契约 §5 固定向量，逐字断言，不得改写。
    const KEY: &str = "00112233445566778899aabbccddeeff";
    const IV: &str = "000102030405060708090a0b";
    const PLAIN: &str = "crossmool facade 1.10";
    const AAD: &str = "orderId=123";
    const SM4KEY_HMAC: &str = "00112233445566778899aabbccddeeff";

    fn opts(iv: Option<&str>, aad: Option<&str>, encoding: Option<&str>) -> SealOpts {
        SealOpts {
            aad: aad.map(str::to_string),
            iv: iv.map(str::to_string),
            encoding: encoding.map(str::to_string),
        }
    }

    /// 1. 固定向量 1：无 AAD 的 encrypt 逐字节相等。
    #[test]
    fn seal_vector_encrypt_without_aad() {
        let o = opts(Some(IV), None, None);
        let sealed = encrypt(PLAIN, KEY, Some(&o)).unwrap();
        assert_eq!(
            sealed,
            "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d"
        );
    }

    /// 2. 固定向量 2：带 AAD 的 encrypt 逐字节相等（AAD 只进 Tag）。
    #[test]
    fn seal_vector_encrypt_with_aad() {
        let o = opts(Some(IV), Some(AAD), None);
        let sealed = encrypt(PLAIN, KEY, Some(&o)).unwrap();
        assert_eq!(
            sealed,
            "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd"
        );
    }

    /// 3. 固定向量 3：digest 相等。
    #[test]
    fn seal_vector_digest() {
        assert_eq!(
            digest(PLAIN),
            "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb"
        );
    }

    /// 4. 固定向量 4：hmac 相等。
    #[test]
    fn seal_vector_hmac() {
        assert_eq!(
            hmac(PLAIN, SM4KEY_HMAC).unwrap(),
            "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360"
        );
    }

    /// 5. encrypt 省略 iv → 两次结果不同（随机），且都能解回原文。
    #[test]
    fn seal_random_iv_roundtrip() {
        let a = encrypt(PLAIN, KEY, None).unwrap();
        let b = encrypt(PLAIN, KEY, None).unwrap();
        assert_ne!(a, b, "random IV must produce different ciphertexts");
        assert_eq!(decrypt(&a, KEY, None).unwrap(), PLAIN);
        assert_eq!(decrypt(&b, KEY, None).unwrap(), PLAIN);
        // 空 iv 字符串与省略同义（随机），且同样可解。
        let empty = opts(Some(""), None, None);
        let c = encrypt(PLAIN, KEY, Some(&empty)).unwrap();
        assert_eq!(c.len(), IV_HEX_LEN + PLAIN.len() * 2 + 32);
        assert_eq!(decrypt(&c, KEY, None).unwrap(), PLAIN);
    }

    /// 6. decrypt 自动识别 Base64 输入（固定向量密文转 Base64 后仍能解开）。
    #[test]
    fn seal_decrypt_auto_detects_base64() {
        let o = opts(Some(IV), None, None);
        let hex_ct = encrypt(PLAIN, KEY, Some(&o)).unwrap();
        let raw = encoding::from_hex(&hex_ct).unwrap();
        let b64_ct = encoding::to_base64(&raw);

        assert_eq!(decrypt(&b64_ct, KEY, None).unwrap(), PLAIN);
        // 输出侧 encoding=base64 的密文同样可被自动识别。
        let o64 = opts(Some(IV), None, Some("base64"));
        let b64_out = encrypt(PLAIN, KEY, Some(&o64)).unwrap();
        assert_eq!(b64_out, b64_ct);
        assert_eq!(decrypt(&b64_out, KEY, None).unwrap(), PLAIN);
    }

    /// 7. AAD 不匹配 → 认证失败报错（B-8），绝不返回乱码。
    #[test]
    fn seal_aad_mismatch_is_error() {
        let enc = opts(Some(IV), Some(AAD), None);
        let sealed = encrypt(PLAIN, KEY, Some(&enc)).unwrap();

        let wrong = opts(None, Some("orderId=999"), None);
        assert!(decrypt(&sealed, KEY, Some(&wrong)).is_err());
        // 漏传 AAD 也算不匹配。
        assert!(decrypt(&sealed, KEY, None).is_err());
    }

    /// 8. key 非法（空 / 非 Hex / 长度错）→ 入参错误（B-1）。
    #[test]
    fn seal_invalid_key_is_error() {
        assert!(encrypt(PLAIN, "", None).is_err());
        assert!(encrypt(PLAIN, "zz112233445566778899aabbccddeeff", None).is_err());
        assert!(encrypt(PLAIN, "00112233", None).is_err());
        assert!(decrypt("00", "", None).is_err());
        assert!(decrypt("00", "00112233445566778899aabbccddeeffff", None).is_err());
    }

    /// 9. iv 长度错 → 入参错误（B-2）。
    #[test]
    fn seal_invalid_iv_length_is_error() {
        for bad in ["000102", "000102030405060708090a0b0c0d", "zz0102030405060708090a0b"] {
            let o = opts(Some(bad), None, None);
            let err = encrypt(PLAIN, KEY, Some(&o)).unwrap_err();
            assert!(err.contains("iv"), "unexpected error: {err}");
        }
    }

    /// 10. 空明文往返（B-3）。
    #[test]
    fn seal_empty_plaintext_roundtrip() {
        let o = opts(Some(IV), Some(AAD), None);
        let sealed = encrypt("", KEY, Some(&o)).unwrap();
        assert_eq!(sealed.len(), IV_HEX_LEN + 32);
        assert_eq!(decrypt(&sealed, KEY, Some(&o)).unwrap(), "");
        // 不带 iv 的空明文同样可往返。
        let sealed = encrypt("", KEY, None).unwrap();
        assert_eq!(decrypt(&sealed, KEY, None).unwrap(), "");
    }

    /// 11. verify 篡改签名 → false（B-7，不是报错）。
    #[test]
    fn seal_verify_tampered_signature_is_false() {
        let (public_hex, private_hex) = sm2::generate_keypair_hex().unwrap();
        let data = "crossmool facade verify";
        let sig = sign(data, &private_hex).unwrap();

        assert!(
            SM2_SIGNATURE_HEX_LEN.contains(&sig.len()),
            "DER SM2 signature must be 140~144 hex chars, got {}",
            sig.len()
        );
        assert!(verify(data, &sig, &public_hex).unwrap());

        // 逐位翻转最后一字节：仍合法 Hex、长度不变，但必须验签不通过。
        let mut chars: Vec<char> = sig.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        assert!(!verify(data, &tampered, &public_hex).unwrap());

        // 原文被改同样不通过。
        assert!(!verify("crossmool facade verifY", &sig, &public_hex).unwrap());
    }

    /// 12. keygen 输出 32 位小写 Hex，且两次连续调用不相同。
    #[test]
    fn seal_keygen_format_and_uniqueness() {
        let a = keygen();
        let b = keygen();
        assert_eq!(a.len(), KEY_HEX_LEN);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(b.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(a, b);
        // 生成的密钥可直接喂 encrypt/decrypt/hmac。
        let sealed = encrypt(PLAIN, &a, None).unwrap();
        assert_eq!(decrypt(&sealed, &a, None).unwrap(), PLAIN);
        assert_eq!(hmac(PLAIN, &b).unwrap().len(), 64);
    }

    /// 补充：sign/verify 闭环、错误公钥 → false、空 data 合法。
    #[test]
    fn seal_sign_verify_roundtrip_and_wrong_key() {
        let (public_hex, private_hex) = sm2::generate_keypair_hex().unwrap();
        let (other_public_hex, _) = sm2::generate_keypair_hex().unwrap();

        assert!(verify("", &sign("", &private_hex).unwrap(), &public_hex).unwrap());
        let sig = sign(PLAIN, &private_hex).unwrap();
        assert!(verify(PLAIN, &sig, &public_hex).unwrap());
        assert!(!verify(PLAIN, &sig, &other_public_hex).unwrap());
    }

    /// 补充：verify 入参格式非法才报错（B-7 的另一半）。
    #[test]
    fn seal_verify_rejects_malformed_input() {
        let (public_hex, private_hex) = sm2::generate_keypair_hex().unwrap();
        let sig = sign(PLAIN, &private_hex).unwrap();

        assert!(verify(PLAIN, &sig, "").is_err());
        assert!(verify(PLAIN, &sig, "04").is_err()); // 公钥长度不符
        assert!(verify(PLAIN, &"zz".repeat(70), &public_hex).is_err()); // 非 Hex
        assert!(verify(PLAIN, "0011", &public_hex).is_err()); // 签名长度不符
        assert!(verify(PLAIN, "", &public_hex).is_err()); // 空签名
    }

    /// 补充：hmac 密钥必须是 32 位 Hex（B-5），空 data 合法（B-4），digest 空串合法。
    #[test]
    fn seal_hmac_key_rules_and_empty_data() {
        assert!(hmac(PLAIN, "").is_err());
        assert!(hmac(PLAIN, "zz112233445566778899aabbccddeeff").is_err());
        assert!(hmac(PLAIN, "00112233445566778899aabbccddee").is_err());
        assert_eq!(hmac("", KEY).unwrap().len(), 64);
        assert_eq!(digest("").len(), 64);
        assert_eq!(digest(PLAIN), digest(PLAIN));
    }

    /// 补充：encoding 只接受 hex/base64，非法值报错；decrypt 忽略 encoding。
    #[test]
    fn seal_encoding_rules() {
        let bad = opts(Some(IV), None, Some("HEX32"));
        assert!(encrypt(PLAIN, KEY, Some(&bad)).is_err());

        let hex_out = encrypt(PLAIN, KEY, Some(&opts(Some(IV), None, Some("hex")))).unwrap();
        assert_eq!(hex_out.len(), IV_HEX_LEN + PLAIN.len() * 2 + 32);
        assert!(hex_out.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));

        // decrypt 忽略 encoding：即使写着 base64，也能解 Hex 密文。
        let ignore = opts(None, None, Some("base64"));
        assert_eq!(decrypt(&hex_out, KEY, Some(&ignore)).unwrap(), PLAIN);
    }

    /// 补充：明文不是合法 UTF-8 → decrypt 报错（B-9），不静默替换字符。
    #[test]
    fn seal_decrypt_rejects_invalid_utf8() {
        let o = opts(Some(IV), None, None);
        let key = encoding::from_hex(KEY).unwrap();
        let iv = encoding::from_hex(IV).unwrap();
        let sealed = sm4::encrypt_gcm_hex_with_iv(&key, &[0xff, 0xfe, 0xfd], &iv).unwrap();
        assert!(decrypt(&sealed, KEY, Some(&o)).is_err());
    }

    /// 补充：密文被篡改 → 认证失败报错（与 AAD 不匹配同一语义）。
    #[test]
    fn seal_tampered_ciphertext_is_error() {
        let o = opts(Some(IV), None, None);
        let sealed = encrypt(PLAIN, KEY, Some(&o)).unwrap();
        let mut chars: Vec<char> = sealed.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        assert!(decrypt(&tampered, KEY, Some(&o)).is_err());
    }

    /// 补充：crate 根也导出了 `seal`，两种调用风格都可用。
    #[test]
    fn seal_is_reachable_from_crate_root() {
        let k = crate::seal::keygen();
        assert_eq!(k.len(), 32);
        assert_eq!(crate::seal::digest("abc").len(), 64);
    }
}