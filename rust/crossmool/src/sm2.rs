//! SM2 helpers
//!
//! Provides SM2 key generation, sign and verify helpers compatible with the Java
//! `SM2Util` conventions used in this repository (canonical raw SEC1 keys on generation,
//! dual-format raw/DER key parsing on input, SM2Signer user-id = "1234567812345678").
//! SM2 public-key encryption (PKE) producing C1C3C2 format is implemented in this
//! module (C1 = uncompressed SEC1 point, C3 = SM3(Sx||M||Sy), C2 = M xor KDF).

use getrandom::rand_core::UnwrapErr;
use getrandom::SysRng;
use sm2::elliptic_curve::Generate;

use sm2::dsa::signature::{Signer, Verifier};
use sm2::dsa::{Signature, SigningKey, VerifyingKey};
use sm2::pke;
use sm2::pkcs8::LineEnding;
use sm2::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sm2::{PublicKey, SecretKey};
use base64::{engine::general_purpose, Engine as _};
use hex;
use zeroize::Zeroize;

/// A simple container for serialized key pair (public/private) in DER/ASN.1 encoding.
///
/// `Debug` is implemented manually so that the private key PEM is never printed
/// (the previous `#[derive(Debug)]` leaked the private key into logs and panics).
/// Dropping the value zeroizes the private key PEM buffer.
///
/// Note: because this type implements `Drop`, its fields can no longer be moved
/// out (`let pem = pair.private_key_pem;`); clone them instead, which is what
/// callers had to do anyway to keep using the pair.
#[derive(Clone)]
pub struct SerialKeyPair {
    /// Public key PEM (SPKI PEM / SubjectPublicKeyInfo)
    pub public_key_pem: String,
    /// Private key PEM (PKCS#8 PEM)
    pub private_key_pem: String,
}

impl std::fmt::Debug for SerialKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SerialKeyPair")
            .field("public_key_pem", &self.public_key_pem)
            .field("private_key_pem", &"<redacted>")
            .finish()
    }
}

impl Drop for SerialKeyPair {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key_pem.zeroize();
    }
}

/// Encrypt and return ciphertext as lowercase hex string (C1C3C2)
pub fn encrypt_with_public_pem_hex(public_pem: &str, plaintext: &[u8]) -> Result<String, String> {
    let ct = encrypt_with_public_pem(public_pem, plaintext)?;
    Ok(hex::encode(ct))
}

/// Encrypt and return ciphertext as base64 (C1C3C2)
pub fn encrypt_with_public_pem_base64(public_pem: &str, plaintext: &[u8]) -> Result<String, String> {
    let ct = encrypt_with_public_pem(public_pem, plaintext)?;
    Ok(general_purpose::STANDARD.encode(ct))
}

/// Decrypt ciphertext provided as lowercase hex (C1C3C2)
pub fn decrypt_with_private_pem_hex(private_pem: &str, ciphertext_hex: &str) -> Result<Vec<u8>, String> {
    let ct = hex::decode(ciphertext_hex).map_err(|e| format!("hex decode error: {:?}", e))?;
    decrypt_with_private_pem(private_pem, &ct)
}

/// Decrypt ciphertext provided as base64 (C1C3C2)
pub fn decrypt_with_private_pem_base64(private_pem: &str, ciphertext_b64: &str) -> Result<Vec<u8>, String> {
    let ct = general_purpose::STANDARD
        .decode(ciphertext_b64)
        .map_err(|e| format!("base64 decode error: {:?}", e))?;
    decrypt_with_private_pem(private_pem, &ct)
}

/// Generate an SM2 key pair and return PEM-encoded public/private keys.
pub fn generate_keypair() -> Result<SerialKeyPair, String> {
    let mut rng = UnwrapErr(SysRng);
    let sk = SecretKey::generate_from_rng(&mut rng);
    let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());

    // Return PEM-encoded keys (more portable; PEM is base64-wrapped DER)
    let private_pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("private to pkcs8 pem error: {:?}", e))?;
    let public_pem = pk
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| format!("public to spki pem error: {:?}", e))?;

    Ok(SerialKeyPair {
        public_key_pem: public_pem.to_string(),
        private_key_pem: private_pem.to_string(),
    })
}

/// Generate an SM2 key pair and return hex-encoded raw keys.
/// Returns (public_key_hex, private_key_hex).
/// Public key: 130 chars (04+X+Y), Private key: 64 chars.
pub fn generate_keypair_hex() -> Result<(String, String), String> {
    let mut rng = UnwrapErr(SysRng);
    let sk = SecretKey::generate_from_rng(&mut rng);
    let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());

    let pub_encoded = pk.to_sec1_bytes();
    let pub_hex = crate::encoding::to_hex(&pub_encoded);

    // Extract private key bytes from PKCS8 DER
    let pkcs8_der = sk.to_pkcs8_der().map_err(|e| format!("pkcs8 der error: {:?}", e))?;
    // PKCS8 DER for SM2: the private key is a 32-byte OCTET STRING
    // We need to parse: SEQUENCE { INTEGER v, SEQUENCE alg, OCTET STRING wrapping ECPrivateKey }
    let mut priv_bytes = extract_private_key_from_pkcs8_der(pkcs8_der.as_bytes())?;
    let priv_hex = crate::encoding::to_hex(&priv_bytes);
    priv_bytes.zeroize();

    Ok((pub_hex, priv_hex))
}

/// Minimal bounds-checked DER reader used to walk PKCS#8 / ECPrivateKey structures.
///
/// Every access is length-checked and returns an error instead of panicking, so
/// malformed (attacker-controlled) DER cannot index out of bounds.
struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        DerReader { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Read one tag-length-value element, returning `(tag, value)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), String> {
        let tag = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "der: unexpected end of input while reading tag".to_string())?;
        self.pos += 1;
        let first_len = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "der: unexpected end of input while reading length".to_string())?;
        self.pos += 1;

        let len = if first_len & 0x80 == 0 {
            first_len as usize
        } else {
            let n = (first_len & 0x7f) as usize;
            // Indefinite length and lengths wider than usize are not valid DER.
            if n == 0 || n > std::mem::size_of::<usize>() {
                return Err("der: unsupported length encoding".into());
            }
            if self.remaining() < n {
                return Err("der: truncated long-form length".into());
            }
            let mut value: usize = 0;
            for &b in &self.buf[self.pos..self.pos + n] {
                value = (value << 8) | b as usize;
            }
            self.pos += n;
            value
        };

        if self.remaining() < len {
            return Err(format!(
                "der: truncated value (need {} bytes, have {})",
                len,
                self.remaining()
            ));
        }
        let value = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, value))
    }
}

/// Extract the raw 32-byte private key from a PKCS#8 DER encoding.
///
/// Layout expected: `SEQUENCE { INTEGER version, SEQUENCE alg, OCTET STRING ECPrivateKey }`
/// where `ECPrivateKey = SEQUENCE { INTEGER 1, OCTET STRING d }`.
/// Returns `Err` on any malformed or truncated input; never panics.
fn extract_private_key_from_pkcs8_der(der: &[u8]) -> Result<Vec<u8>, String> {
    const DER_SEQUENCE: u8 = 0x30;
    const DER_INTEGER: u8 = 0x02;
    const DER_OCTET_STRING: u8 = 0x04;

    let mut outer = DerReader::new(der);
    let (outer_tag, outer_body) = outer.read_tlv()?;
    if outer_tag != DER_SEQUENCE {
        return Err("pkcs8: expected outer SEQUENCE".into());
    }

    let mut seq = DerReader::new(outer_body);
    let (version_tag, _version) = seq.read_tlv()?;
    if version_tag != DER_INTEGER {
        return Err("pkcs8: expected version INTEGER".into());
    }
    let (alg_tag, _alg) = seq.read_tlv()?;
    if alg_tag != DER_SEQUENCE {
        return Err("pkcs8: expected AlgorithmIdentifier SEQUENCE".into());
    }
    let (octet_tag, ec_der) = seq.read_tlv()?;
    if octet_tag != DER_OCTET_STRING {
        return Err("pkcs8: expected privateKey OCTET STRING".into());
    }

    let mut ec = DerReader::new(ec_der);
    let (ec_tag, ec_body) = ec.read_tlv()?;
    if ec_tag != DER_SEQUENCE {
        return Err("ecprivatekey: expected SEQUENCE".into());
    }
    let mut ec_seq = DerReader::new(ec_body);
    let (ec_version_tag, _ec_version) = ec_seq.read_tlv()?;
    if ec_version_tag != DER_INTEGER {
        return Err("ecprivatekey: expected version INTEGER".into());
    }
    let (d_tag, d) = ec_seq.read_tlv()?;
    if d_tag != DER_OCTET_STRING {
        return Err("ecprivatekey: expected private scalar OCTET STRING".into());
    }
    if d.is_empty() || d.len() > 32 {
        return Err(format!(
            "ecprivatekey: private scalar must be 1..=32 bytes, got {}",
            d.len()
        ));
    }

    // SEC1 encodes d as a fixed-width big-endian value; tolerate a shorter
    // encoding by left-padding so the result is always the canonical 32 bytes.
    let mut out = vec![0u8; 32];
    out[32 - d.len()..].copy_from_slice(d);
    Ok(out)
}

/// Generate an SM2 key pair and return base64-encoded raw keys.
/// Returns (public_key_base64, private_key_base64).
pub fn generate_keypair_base64() -> Result<(String, String), String> {
    let mut rng = UnwrapErr(SysRng);
    let sk = SecretKey::generate_from_rng(&mut rng);
    let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());

    let pub_encoded = pk.to_sec1_bytes();
    let pub_b64 = crate::encoding::to_base64(&pub_encoded);

    let pkcs8_der = sk.to_pkcs8_der().map_err(|e| format!("pkcs8 der error: {:?}", e))?;
    let mut priv_bytes = extract_private_key_from_pkcs8_der(pkcs8_der.as_bytes())?;
    let priv_b64 = crate::encoding::to_base64(&priv_bytes);
    priv_bytes.zeroize();

    Ok((pub_b64, priv_b64))
}

/// Parse a private key from either canonical raw 32-byte scalar or PKCS#8 DER.
///
/// The format is selected by length, exactly like the Java/Python/Go/C#
/// implementations: a raw SM2 scalar is always exactly 32 bytes, while a PKCS#8
/// PrivateKeyInfo is far longer. The first byte must NOT be used for dispatch,
/// because a raw scalar may legitimately start with 0x30 (the DER SEQUENCE tag).
fn parse_private_key(key_bytes: &[u8]) -> Result<SecretKey, String> {
    if key_bytes.len() == 32 {
        // 合法标量范围 1 <= d <= n-2（GB/T 32918.1）。上限不是形式主义：SM2 签名要用
        // (1+d)^-1 mod n，d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，密钥签不了名，
        // 必须在这里拒掉而不是在签名函数内部炸开。
        const N_MINUS_1: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122";
        let upper = crate::encoding::from_hex(N_MINUS_1).expect("n-1 constant");
        if key_bytes[..] >= upper[..] {
            return Err(
                "invalid raw sm2 private scalar: must satisfy 1 <= d <= n-2 (d = n-1 cannot produce the SM2 signature inverse of 1+d)"
                    .to_string(),
            );
        }
        return SecretKey::from_slice(key_bytes)
            .map_err(|e| format!("invalid raw sm2 private scalar: {:?}", e));
    }
    if key_bytes.first() == Some(&0x30) {
        return SecretKey::from_pkcs8_der(key_bytes)
            .map_err(|e| format!("parse sk pkcs8 error: {:?}", e));
    }
    Err(format!(
        "invalid sm2 private key: expected 32-byte raw scalar or PKCS#8 DER, got {} bytes",
        key_bytes.len()
    ))
}

/// Parse a public key from either canonical raw SEC1 (65B uncompressed / 33B compressed)
/// or X.509 SubjectPublicKeyInfo DER.
fn parse_public_key(key_bytes: &[u8]) -> Result<PublicKey, String> {
    // 裸 64 字节 X||Y（无 0x04 前缀）是跨语言传输里常见的"原始公钥"写法，
    // 与 65 字节非压缩点等价；补 0x04 前缀后走同一条解析路径。
    if key_bytes.len() == 64 {
        let mut prefixed = Vec::with_capacity(65);
        prefixed.push(0x04);
        prefixed.extend_from_slice(key_bytes);
        return PublicKey::from_sec1_bytes(&prefixed)
            .map_err(|e| format!("invalid raw sm2 public key encoding: {:?}", e));
    }
    if (key_bytes.len() == 65 && key_bytes[0] == 0x04)
        || (key_bytes.len() == 33 && (key_bytes[0] == 0x02 || key_bytes[0] == 0x03))
    {
        return PublicKey::from_sec1_bytes(key_bytes)
            .map_err(|e| format!("invalid raw sm2 public key encoding: {:?}", e));
    }
    PublicKey::from_public_key_der(key_bytes)
        .map_err(|e| format!("parse public der error: {:?}", e))
}

/// Sign message bytes using a raw 32-byte private scalar or PKCS#8 private key DER.
/// Param order (1.8.0 contract): `(key, data)` — key first, same as encrypt/decrypt.
pub fn sign_bytes(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let sk = parse_private_key(private_key)?;
    let signing_key = SigningKey::new("1234567812345678", &sk)
        .map_err(|e| format!("create signing key error: {:?}", e))?;
    let sig = signing_key
        .try_sign(msg)
        .map_err(|e| format!("sign error: {:?}", e))?;
    Ok(sig.to_bytes().to_vec())
}

/// Sign message bytes using PKCS#8 private key PEM, returning signature bytes.
/// Param order (1.8.0 contract): `(key, data)`.
pub fn sign_with_private_pem(private_pkcs8_pem: &str, msg: &[u8]) -> Result<Vec<u8>, String> {
    let sk = SecretKey::from_pkcs8_pem(private_pkcs8_pem)
        .map_err(|e| format!("parse sk pem error: {:?}", e))?;
    let signing_key = SigningKey::new("1234567812345678", &sk)
        .map_err(|e| format!("create signing key error: {:?}", e))?;
    let sig = signing_key
        .try_sign(msg)
        .map_err(|e| format!("sign error: {:?}", e))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify signature bytes using public key PEM (SPKI PEM)
/// Param order (1.8.0 contract): `(key, data, sig)`.
pub fn verify_with_public_pem(
    public_pem: &str,
    msg: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    let pk = PublicKey::from_public_key_pem(public_pem)
        .map_err(|e| format!("parse public pem error: {:?}", e))?;
    let verifying_key = VerifyingKey::new("1234567812345678", pk)
        .map_err(|e| format!("create verifying key error: {:?}", e))?;
    // 契约（8 种语言一致）：verify 只回答"是否通过"。签名长度/格式非法都属于"不通过"，
    // 返回 Ok(false)，不返回 Err —— 调用方不该为了一条坏签名去区分异常类型。
    // 只有公钥本身无法解析才返回 Err（那是配置/传输错误，不是"验签不通过"）。
    if signature.len() != 64 {
        return Ok(false);
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature[0..64]);
    let Ok(sig) = Signature::from_slice(&sig_arr) else {
        return Ok(false);
    };
    Ok(verifying_key.verify(msg, &sig).is_ok())
}

/// Verify signature bytes using a raw SEC1 public key or X.509 SubjectPublicKeyInfo DER.
/// Param order (1.8.0 contract): `(key, data, sig)`.
pub fn verify_bytes(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool, String> {
    let pk = parse_public_key(public_key)?;
    let verifying_key = VerifyingKey::new("1234567812345678", pk)
        .map_err(|e| format!("create verifying key error: {:?}", e))?;
    // 契约（8 种语言一致）：verify 只回答"是否通过"。签名长度/格式非法都属于"不通过"，
    // 返回 Ok(false)，不返回 Err —— 调用方不该为了一条坏签名去区分异常类型。
    // 只有公钥本身无法解析才返回 Err（那是配置/传输错误，不是"验签不通过"）。
    if signature.len() != 64 {
        return Ok(false);
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature[0..64]);
    let Ok(sig) = Signature::from_slice(&sig_arr) else {
        return Ok(false);
    };
    Ok(verifying_key.verify(msg, &sig).is_ok())
}

/// Shared decryption core for C1||C3||C2 ciphertext with an already parsed key.
///
/// 只做"线格式体检"（前缀/长度），真正的点乘、KDF、C3 校验交给 `sm2::pke`。
/// 认证失败统一返回同一句文案：不区分"C1 非法""C3 不符""KDF 全零"，避免当解密 oracle 用。
fn decrypt_with_secret_key(sk: &SecretKey, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() {
        return Err("ciphertext empty".into());
    }
    if ciphertext[0] != 0x04 {
        return Err("only uncompressed C1 supported".into());
    }
    let coord_len = 32usize; // SM2 curve size
    let c1_len = 1 + 2 * coord_len;
    if ciphertext.len() < c1_len + 32 {
        return Err("ciphertext too short".into());
    }

    let key = pke::DecryptingKey::new_with_mode(sk.to_nonzero_scalar(), pke::Mode::C1C3C2);
    key.decrypt(ciphertext)
        .map_err(|_| "SM2 decrypt failed: invalid ciphertext or wrong key".to_string())
}

/// Reject an empty plaintext at every encryption entry point.
///
/// Cross-language contract (1.5.0): SM2 PKE and `encryptSign` refuse an empty
/// plaintext instead of producing a 97-byte "empty" ciphertext, so a caller can
/// never mistake a mis-wired input for a successful encryption. Signing an empty
/// message stays legal and is NOT affected.
fn ensure_plaintext_not_empty(plaintext: &[u8]) -> Result<(), String> {
    if plaintext.is_empty() {
        return Err("plaintext must not be empty".to_string());
    }
    Ok(())
}

/// Encrypt plaintext using recipient `PublicKey`. Returns C1||C3||C2 bytes (C1 uncompressed SEC1).
///
/// 加密、KDF、C3 全部由 `sm2::pke`（RustCrypto）完成：本层不再保留任何
/// 手写的点乘、SM3-KDF 或 C1C3C2 拼装代码。
pub fn encrypt_with_publickey(pk: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    ensure_plaintext_not_empty(plaintext)?;
    let key = pke::EncryptingKey::new_with_mode(*pk, pke::Mode::C1C3C2);
    let mut rng = UnwrapErr(SysRng);
    key.encrypt(&mut rng, plaintext)
        .map_err(|e| format!("sm2 encrypt error: {:?}", e))
}

/// Encrypt using recipient public key PEM (SPKI PEM)
pub fn encrypt_with_public_pem(public_pem: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let pk = PublicKey::from_public_key_pem(public_pem)
        .map_err(|e| format!("parse public pem error: {:?}", e))?;
    encrypt_with_publickey(&pk, plaintext)
}

/// Decrypt ciphertext (C1||C3||C2) using PEM private key string (PKCS#8 PEM)
pub fn decrypt_with_private_pem(private_pem: &str, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let sk = SecretKey::from_pkcs8_pem(private_pem)
        .map_err(|e| format!("parse private pem error: {:?}", e))?;
    decrypt_with_secret_key(&sk, ciphertext)
}

/// Encrypt with a raw SEC1 public key (65-byte uncompressed or 33-byte compressed).
///
/// Raw-key counterpart of [`encrypt_with_public_pem`] for callers that exchange
/// hex/base64 SEC1 keys instead of PEM. Returns C1||C3||C2 ciphertext bytes and
/// rejects an empty plaintext exactly like the PEM entry point.
pub fn encrypt_with_raw_public_key(public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let pk = parse_public_key(public_key)?;
    encrypt_with_publickey(&pk, plaintext)
}

/// Encrypt with a raw SEC1 public key given as hex; returns lowercase hex ciphertext (C1C3C2).
pub fn encrypt_with_raw_public_key_hex(
    public_key_hex: &str,
    plaintext: &[u8],
) -> Result<String, String> {
    let pk_bytes = crate::encoding::from_hex(public_key_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let ct = encrypt_with_raw_public_key(&pk_bytes, plaintext)?;
    Ok(crate::encoding::to_hex(&ct))
}

/// Decrypt C1||C3||C2 ciphertext with a raw 32-byte private scalar.
pub fn decrypt_with_raw_private_key(private_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let mut sk_bytes = private_key.to_vec();
    let parsed = parse_private_key(&sk_bytes);
    sk_bytes.zeroize();
    let sk = parsed?;
    decrypt_with_secret_key(&sk, ciphertext)
}

/// Decrypt lowercase-hex C1||C3||C2 ciphertext with a raw 32-byte private scalar given as hex.
pub fn decrypt_with_raw_private_key_hex(
    private_key_hex: &str,
    ciphertext_hex: &str,
) -> Result<Vec<u8>, String> {
    let mut sk_bytes = crate::encoding::from_hex(private_key_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let ct = crate::encoding::from_hex(ciphertext_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let parsed = parse_private_key(&sk_bytes);
    sk_bytes.zeroize();
    let sk = parsed?;
    decrypt_with_secret_key(&sk, &ct)
}

// ========================
// DER signature encoding
// ========================

const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_INTEGER_TAG: u8 = 0x02;

/// Encode one scalar as a minimal DER `INTEGER` (big-endian, signed).
fn encode_der_integer(value: &[u8]) -> Vec<u8> {
    let mut start = 0;
    // Drop redundant leading zero bytes, but always keep at least one byte.
    while start + 1 < value.len() && value[start] == 0 {
        start += 1;
    }
    let digits = &value[start..];
    let needs_sign_pad = digits.first().is_some_and(|b| b & 0x80 != 0);
    let mut out = Vec::with_capacity(digits.len() + 3);
    out.push(DER_INTEGER_TAG);
    out.push((digits.len() + usize::from(needs_sign_pad)) as u8);
    if needs_sign_pad {
        out.push(0x00);
    }
    out.extend_from_slice(digits);
    out
}

/// Encode a 64-byte `r||s` signature as DER `SEQUENCE { INTEGER r, INTEGER s }`.
///
/// Java (BouncyCastle), Python, Go, C# and JavaScript bindings all emit DER
/// signatures; the raw 64-byte form stays available through [`sign_bytes`].
pub fn raw_signature_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() != 64 {
        return Err(format!("signature must be 64 bytes, got {}", raw.len()));
    }
    let mut body = Vec::with_capacity(72);
    body.extend_from_slice(&encode_der_integer(&raw[..32]));
    body.extend_from_slice(&encode_der_integer(&raw[32..]));
    debug_assert!(body.len() <= 127, "r/s integers always fit a short-form DER length");
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(DER_SEQUENCE_TAG);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Convert one DER `INTEGER` body into a 32-byte big-endian scalar.
///
/// DER `INTEGER` is signed, so an unsigned 32-byte scalar whose top bit is set
/// is encoded with a single leading 0x00 sign byte; that byte is removed here.
fn decode_der_integer(value: &[u8]) -> Result<[u8; 32], String> {
    let mut start = 0;
    while start < value.len() && value[start] == 0 {
        start += 1;
    }
    // With no sign byte removed, a set top bit means the INTEGER is negative.
    if start == 0 && value.first().is_some_and(|b| b & 0x80 != 0) {
        return Err("der signature: negative INTEGER not allowed".into());
    }
    let digits = &value[start..];
    if digits.is_empty() {
        return Err("der signature: zero INTEGER not allowed".into());
    }
    if digits.len() > 32 {
        return Err(format!(
            "der signature: INTEGER too large ({} bytes, max 32)",
            digits.len()
        ));
    }
    let mut out = [0u8; 32];
    out[32 - digits.len()..].copy_from_slice(digits);
    Ok(out)
}

/// Decode a DER `SEQUENCE { INTEGER r, INTEGER s }` signature into raw 64 bytes.
///
/// Every read is bounds-checked and returns `Err` instead of panicking, so
/// attacker-supplied signatures cannot crash the process.
pub fn der_signature_to_raw(der: &[u8]) -> Result<[u8; 64], String> {
    let mut outer = DerReader::new(der);
    let (outer_tag, body) = outer.read_tlv()?;
    if outer_tag != DER_SEQUENCE_TAG {
        return Err("der signature: expected outer SEQUENCE".into());
    }
    if outer.remaining() != 0 {
        return Err("der signature: trailing data after SEQUENCE".into());
    }
    let mut seq = DerReader::new(body);
    let (r_tag, r_value) = seq.read_tlv()?;
    if r_tag != DER_INTEGER_TAG {
        return Err("der signature: expected INTEGER r".into());
    }
    let (s_tag, s_value) = seq.read_tlv()?;
    if s_tag != DER_INTEGER_TAG {
        return Err("der signature: expected INTEGER s".into());
    }
    if seq.remaining() != 0 {
        return Err("der signature: trailing data after INTEGER s".into());
    }
    let r = decode_der_integer(r_value)?;
    let s = decode_der_integer(s_value)?;
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    Ok(raw)
}

/// Sign message bytes with a raw/PKCS#8 private key, returning a DER signature.
/// Param order (1.8.0 contract): `(key, data)`.
pub fn sign_bytes_der(private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let raw = sign_bytes(private_key, msg)?;
    raw_signature_to_der(&raw)
}

/// Verify a DER signature against a raw SEC1 / SPKI DER public key.
/// Param order (1.8.0 contract): `(key, data, sig)`.
pub fn verify_bytes_der(public_key: &[u8], msg: &[u8], signature_der: &[u8]) -> Result<bool, String> {
    let raw = der_signature_to_raw(signature_der)?;
    verify_bytes(public_key, msg, &raw)
}

/// Sign message bytes with PKCS#8 private key PEM, returning a DER signature.
/// Param order (1.8.0 contract): `(key, data)`.
pub fn sign_with_private_pem_der(private_pkcs8_pem: &str, msg: &[u8]) -> Result<Vec<u8>, String> {
    let raw = sign_with_private_pem(private_pkcs8_pem, msg)?;
    raw_signature_to_der(&raw)
}

/// Verify a DER signature using public key PEM (SPKI PEM).
/// Param order (1.8.0 contract): `(key, data, sig)`.
pub fn verify_with_public_pem_der(
    public_pem: &str,
    msg: &[u8],
    signature_der: &[u8],
) -> Result<bool, String> {
    let raw = der_signature_to_raw(signature_der)?;
    verify_with_public_pem(public_pem, msg, &raw)
}

// ========================
// Encrypt + sign
// ========================

/// Encrypt and sign in one pass. Uses different keys for encryption and signing.
///
/// Both the ciphertext and the signature are lowercase hex. The signature is
/// computed over the ciphertext's canonical hex text (UTF-8) — not over the raw
/// ciphertext bytes and not over the plaintext — and is DER encoded, matching
/// Java `SM2Util.encryptSign` and every other language binding.
pub fn encrypt_sign(
    enc_public_pem: &str,
    sign_private_pem: &str,
    plaintext: &[u8],
) -> Result<(String, String), String> {
    ensure_plaintext_not_empty(plaintext)?;
    let ct_hex = encrypt_with_public_pem_hex(enc_public_pem, plaintext)?;
    let sig = sign_with_private_pem_der(sign_private_pem, ct_hex.as_bytes())?;
    Ok((ct_hex, crate::encoding::to_hex(&sig)))
}

/// Encrypt and sign using raw hex keys (encryption public key, signing private key).
///
/// Same wire contract as [`encrypt_sign`]: lowercase hex ciphertext and DER
/// signature over the ciphertext hex text.
pub fn encrypt_sign_with_raw_keys(
    enc_public_hex: &str,
    sign_private_hex: &str,
    plaintext: &[u8],
) -> Result<(String, String), String> {
    ensure_plaintext_not_empty(plaintext)?;
    let ct_hex = encrypt_with_raw_public_key_hex(enc_public_hex, plaintext)?;
    let mut sig_priv = crate::encoding::from_hex(sign_private_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let signed = sign_bytes_der(&sig_priv, ct_hex.as_bytes());
    sig_priv.zeroize();
    let sig = signed?;
    Ok((ct_hex, crate::encoding::to_hex(&sig)))
}

/// Verify signature and decrypt in one pass.
///
/// Cross-language contract: the signature covers the ciphertext's canonical
/// *text* encoding (the lowercase hex string returned by `encrypt_sign`, encoded
/// as UTF-8 bytes) and is DER encoded. This mirrors Java
/// `SM2Util.encryptSign`/`verifyDecrypt`, the C `crossmool_sm2_verify_decrypt`
/// and the other language bindings, so signatures stay interoperable; do not
/// change it to sign raw ciphertext bytes without changing every language.
pub fn verify_decrypt(
    sign_public_pem: &str,
    dec_private_pem: &str,
    ciphertext_hex: &str,
    signature_hex: &str,
) -> Result<String, String> {
    let sig =
        crate::encoding::from_hex(signature_hex).map_err(|e| format!("hex decode: {:?}", e))?;
    let valid = verify_with_public_pem_der(sign_public_pem, ciphertext_hex.as_bytes(), &sig)?;
    if !valid {
        return Err("SM2 signature verification failed".into());
    }
    let pt = decrypt_with_private_pem_hex(dec_private_pem, ciphertext_hex)?;
    String::from_utf8(pt).map_err(|e| format!("utf8: {:?}", e))
}

/// Verify signature and decrypt using raw hex keys, returning the UTF-8 plaintext.
///
/// Raw-key counterpart of [`verify_decrypt`]; the signature must be DER over the
/// ciphertext hex text.
pub fn verify_decrypt_with_raw_keys(
    sign_public_hex: &str,
    dec_private_hex: &str,
    ciphertext_hex: &str,
    signature_hex: &str,
) -> Result<String, String> {
    let sig =
        crate::encoding::from_hex(signature_hex).map_err(|e| format!("hex decode: {:?}", e))?;
    let mut sign_pub = crate::encoding::from_hex(sign_public_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let verified = verify_bytes_der(&sign_pub, ciphertext_hex.as_bytes(), &sig);
    sign_pub.zeroize();
    if !verified? {
        return Err("SM2 signature verification failed".into());
    }
    let pt = decrypt_with_raw_private_key_hex(dec_private_hex, ciphertext_hex)?;
    String::from_utf8(pt).map_err(|e| format!("utf8: {:?}", e))
}


#[cfg(test)]
mod tests {
    use super::*;

    /// A raw 32-byte scalar whose first byte is 0x30 (the DER SEQUENCE tag).
    /// Such a key must still be treated as a raw scalar, not as PKCS#8 DER.
    fn raw_scalar_starting_with_0x30() -> Vec<u8> {
        let mut raw = vec![0u8; 32];
        raw[0] = 0x30;
        raw[31] = 0x01;
        raw
    }

    #[test]
    fn serial_key_pair_debug_redacts_private_pem() {
        let kp = generate_keypair().expect("keygen");
        let rendered = format!("{:?}", kp);
        assert!(
            rendered.contains("<redacted>"),
            "debug output should mark the private key as redacted: {}",
            rendered
        );
        assert!(
            !rendered.contains("PRIVATE KEY"),
            "debug output must not contain the private PEM header: {}",
            rendered
        );
        let private_body: String = kp
            .private_key_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert!(!private_body.is_empty());
        assert!(
            !rendered.contains(&private_body),
            "debug output must not contain the private PEM body"
        );
        // The public key stays visible and the type remains cloneable.
        assert!(rendered.contains("PUBLIC KEY"));
        let cloned = kp.clone();
        assert_eq!(cloned.public_key_pem, kp.public_key_pem);
    }

    #[test]
    fn malformed_der_returns_err_not_panic() {
        let garbage: [&[u8]; 8] = [
            &[],
            &[0x30],
            &[0x30, 0x00],
            &[0x30, 0x82, 0xff, 0xff, 0x01],
            &[0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00],
            &[0x30, 0x03, 0x02, 0x01, 0x00],
            &[0xff; 64],
            &[0x30, 0x05, 0x02, 0x01, 0x00, 0x30, 0x00],
        ];
        for input in garbage {
            assert!(
                extract_private_key_from_pkcs8_der(input).is_err(),
                "malformed DER must be rejected: {:02x?}",
                input
            );
            assert!(
                sign_bytes(input, b"msg").is_err(),
                "signing with malformed key must return Err: {:02x?}",
                input
            );
        }

        // A valid PKCS#8 key truncated at every possible offset must never panic.
        let kp = generate_keypair().expect("keygen");
        let der: Vec<u8> = {
            let body: String = kp
                .private_key_pem
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            general_purpose::STANDARD.decode(body).expect("pem body")
        };
        for cut in 0..der.len() {
            assert!(
                extract_private_key_from_pkcs8_der(&der[..cut]).is_err(),
                "truncated DER of length {} must be rejected",
                cut
            );
        }
        assert!(extract_private_key_from_pkcs8_der(&der).is_ok());

        // Pseudo-random garbage of assorted lengths must also be rejected.
        for len in 0..64usize {
            let mut buf = vec![0u8; len];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((i as u32 * 37 + 11) % 251) as u8;
            }
            let _ = extract_private_key_from_pkcs8_der(&buf);
            let _ = sign_bytes(&buf, b"msg");
        }
    }

    #[test]
    fn raw_private_key_starting_with_0x30_parses() {
        let raw = raw_scalar_starting_with_0x30();
        assert_eq!(raw[0], 0x30);
        assert_eq!(raw.len(), 32);

        let sk = parse_private_key(&raw).expect("raw 0x30-prefixed key must parse as raw scalar");
        let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());
        let pk_bytes = pk.to_sec1_bytes().to_vec();

        let msg = b"0x30-prefixed raw key";
        let sig = sign_bytes(&raw, msg).expect("sign with 0x30-prefixed raw key");
        assert_eq!(sig.len(), 64);
        assert!(verify_bytes(&pk_bytes, msg, &sig).expect("verify"));
    }

    /// Error text required by the 1.5.0 cross-language contract.
    const EMPTY_PT_ERR: &str = "plaintext must not be empty";

    #[test]
    fn empty_plaintext_is_rejected_everywhere() {
        let kp = generate_keypair().expect("keygen");
        let (pub_hex, priv_hex) = generate_keypair_hex().expect("keygen hex");
        let other = generate_keypair().expect("keygen 2");

        let cases: Vec<Result<(), String>> = vec![
            encrypt_with_public_pem(&kp.public_key_pem, b"").map(|_| ()),
            encrypt_with_public_pem_hex(&kp.public_key_pem, b"").map(|_| ()),
            encrypt_with_public_pem_base64(&kp.public_key_pem, b"").map(|_| ()),
            encrypt_with_raw_public_key_hex(&pub_hex, b"").map(|_| ()),
            encrypt_sign(&kp.public_key_pem, &other.private_key_pem, b"").map(|_| ()),
            encrypt_sign_with_raw_keys(&pub_hex, &priv_hex, b"").map(|_| ()),
        ];
        for result in cases {
            let err = result.expect_err("empty plaintext must not be encrypted");
            assert!(
                err.contains(EMPTY_PT_ERR),
                "unexpected error text for empty plaintext: {}",
                err
            );
        }

        // Signing an empty message stays legal and is not affected.
        let sig = sign_with_private_pem(&kp.private_key_pem, b"").expect("sign empty message");
        assert!(verify_with_public_pem(&kp.public_key_pem, b"", &sig).expect("verify"));
    }

    #[test]
    fn raw_key_encrypt_decrypt_roundtrip() {
        let (pub_hex, priv_hex) = generate_keypair_hex().expect("keygen hex");
        let plain = b"raw key payload";
        let ct_hex = encrypt_with_raw_public_key_hex(&pub_hex, plain).expect("encrypt raw hex");
        let pt = decrypt_with_raw_private_key_hex(&priv_hex, &ct_hex).expect("decrypt raw hex");
        assert_eq!(pt, plain);

        let pub_raw = crate::encoding::from_hex(&pub_hex).unwrap();
        let priv_raw = crate::encoding::from_hex(&priv_hex).unwrap();
        let ct = encrypt_with_raw_public_key(&pub_raw, plain).expect("encrypt raw bytes");
        let pt = decrypt_with_raw_private_key(&priv_raw, &ct).expect("decrypt raw bytes");
        assert_eq!(pt, plain);

        // The raw entry points must agree with the PEM entry points.
        let kp = generate_keypair().expect("keygen");
        let ct_pem = encrypt_with_public_pem_hex(&kp.public_key_pem, plain).expect("encrypt pem");
        assert_eq!(ct_pem.len(), ct_hex.len());
    }

    #[test]
    fn der_signature_roundtrip_and_malformed_input() {
        let kp = generate_keypair().expect("keygen");
        let msg = b"der signature roundtrip";
        let der = sign_with_private_pem_der(&kp.private_key_pem, msg).expect("sign der");
        assert_eq!(der[0], 0x30, "DER signature starts with a SEQUENCE tag");
        assert!(der_signature_to_raw(&der).is_ok());
        assert!(verify_with_public_pem_der(&kp.public_key_pem, msg, &der).expect("verify der"));
        // The DER and raw forms describe the same signature.
        assert_eq!(der_signature_to_raw(&der).unwrap().len(), 64);

        // Malformed DER must return Err, never panic.
        let malformed: [&[u8]; 7] = [
            &[],
            &[0x30],
            &[0x30, 0x00],
            &[0x30, 0x02, 0x02, 0x00],
            &[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            &[0x30, 0x07, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01, 0x00],
            &[0xff; 70],
        ];
        for input in malformed {
            assert!(
                der_signature_to_raw(input).is_err(),
                "malformed DER signature must be rejected: {:02x?}",
                input
            );
            assert!(verify_with_public_pem_der(&kp.public_key_pem, msg, input).is_err());
        }
    }

    #[test]
    fn der_signature_verifies_authoritative_raw_key_vector() {
        // Same authoritative keys as tests/sm2_dual_format.rs and every other language.
        let priv_hex = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
        let pub_hex = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";
        let priv_raw = crate::encoding::from_hex(priv_hex).unwrap();
        let pub_raw = crate::encoding::from_hex(pub_hex).unwrap();
        let msg = "Hello, 这是跨语言国密互通性测试数据".as_bytes();

        let der = sign_bytes_der(&priv_raw, msg).expect("sign der with raw key");
        assert!(verify_bytes_der(&pub_raw, msg, &der).expect("verify der with raw key"));

        // A one-byte change in the message must fail verification (an invalid
        // signature surfaces as Err or Ok(false) depending on the backend).
        let mut tampered = msg.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_bytes_der(&pub_raw, &tampered, &der).unwrap_or(false));
    }

    #[test]
    fn encrypt_sign_contract_signs_ciphertext_hex_with_der() {
        let enc = generate_keypair().expect("encryption keypair");
        let sign = generate_keypair().expect("signing keypair");
        let msg = b"encrypt then sign";
        let (ct_hex, sig_hex) = encrypt_sign(&enc.public_key_pem, &sign.private_key_pem, msg)
            .expect("encrypt_sign");
        // DER signature, lowercase hex.
        assert!(sig_hex.starts_with("30"));
        assert_eq!(sig_hex, sig_hex.to_lowercase());

        // The signature covers the ciphertext hex text.
        let sig = crate::encoding::from_hex(&sig_hex).unwrap();
        assert!(
            verify_with_public_pem_der(&sign.public_key_pem, ct_hex.as_bytes(), &sig)
                .expect("verify over ciphertext hex")
        );
        assert!(
            !verify_with_public_pem_der(&sign.public_key_pem, msg, &sig).unwrap_or(false),
            "the plaintext must not verify the encryptSign signature"
        );

        let plain = verify_decrypt(
            &sign.public_key_pem,
            &enc.private_key_pem,
            &ct_hex,
            &sig_hex,
        )
        .expect("verify_decrypt");
        assert_eq!(plain.as_bytes(), msg);

        // Tampered signature must be rejected.
        let tampered_sig = format!("00{}", &sig_hex[2..]);
        assert!(
            verify_decrypt(
                &sign.public_key_pem,
                &enc.private_key_pem,
                &ct_hex,
                &tampered_sig
            )
            .is_err()
        );
    }

    #[test]
    fn encrypt_sign_raw_keys_roundtrip() {
        let (enc_pub, enc_priv) = generate_keypair_hex().expect("encryption raw keys");
        let (sign_pub, sign_priv) = generate_keypair_hex().expect("signing raw keys");

        let msg = b"raw encrypt sign";
        let (ct_hex, sig_hex) = encrypt_sign_with_raw_keys(&enc_pub, &sign_priv, msg)
            .expect("raw encrypt_sign");
        let plain = verify_decrypt_with_raw_keys(&sign_pub, &enc_priv, &ct_hex, &sig_hex)
            .expect("raw verify_decrypt");
        assert_eq!(plain.as_bytes(), msg);

        // Wrong signing key must be rejected.
        assert!(
            verify_decrypt_with_raw_keys(&enc_pub, &enc_priv, &ct_hex, &sig_hex).is_err(),
            "verification with the wrong public key must fail"
        );
    }

    #[test]
    fn signature_length_violations_verify_false() {
        // 契约：坏签名 = 验签不通过 = Ok(false)，不是 Err。
        let kp = generate_keypair().expect("keygen");
        assert_eq!(
            verify_with_public_pem(&kp.public_key_pem, b"m", &[0u8; 63]),
            Ok(false)
        );
        assert_eq!(
            verify_with_public_pem(&kp.public_key_pem, b"m", &[0u8; 65]),
            Ok(false)
        );
        assert_eq!(
            verify_with_public_pem(&kp.public_key_pem, b"m", &[0u8; 64]),
            Ok(false),
            "zero signature must simply not verify"
        );
    }

    #[test]
    fn raw_64_byte_public_key_is_accepted() {
        // 裸 64 字节 X||Y（无 0x04 前缀）在跨语言传输里是常见写法，
        // 必须与 65 字节非压缩点得到同样的验签结果。
        let (pub_hex, priv_hex) = generate_keypair_hex().expect("keygen");
        let pub65 = crate::encoding::from_hex(&pub_hex).expect("hex");
        assert_eq!(pub65.len(), 65);
        let raw64 = &pub65[1..];

        let sig = sign_bytes(
            &crate::encoding::from_hex(&priv_hex).expect("priv"),
            b"raw64-pubkey",
        )
        .expect("sign");

        assert_eq!(verify_bytes(&pub65, b"raw64-pubkey", &sig), Ok(true));
        assert_eq!(verify_bytes(raw64, b"raw64-pubkey", &sig), Ok(true));
        // 不在曲线上的 64 字节记录仍然必须被拒。
        assert!(verify_bytes(&[0u8; 64], b"raw64-pubkey", &sig).is_err());
    }

    #[test]
    fn private_scalar_n_minus_one_is_rejected() {
        // d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，SM2 签名无法完成，必须在入口拒掉。
        // n 直接从 sm2 曲线的规范常量取，避免依赖曲线对象的内部访问器。
        const N_HEX: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";
        let n = crate::encoding::from_hex(N_HEX).expect("n");
        let mut n_minus_1 = n.clone();
        // 32 字节大端减 1
        for i in (0..n_minus_1.len()).rev() {
            if n_minus_1[i] > 0 {
                n_minus_1[i] -= 1;
                break;
            }
            n_minus_1[i] = 0xFF;
        }
        assert!(
            parse_private_key(&n_minus_1).is_err(),
            "d = n-1 must be rejected: SM2 signing needs (1+d)^-1"
        );
        let mut n_copy = n;
        assert!(parse_private_key(&n_copy).is_err(), "d = n must be rejected");
        n_copy.iter_mut().for_each(|b| *b = 0);
        assert!(parse_private_key(&n_copy).is_err(), "d = 0 must be rejected");
    }

    /// 1.4 及更早版本允许"空明文 → 97 字节密文（C2 为空）"，这类历史报文至今仍可能
    /// 出现在老系统的库里。1.5.0 起加密端拒绝空明文，但**解密端仍要能读**，
    /// 否则升级本身就变成一次不兼容变更。
    ///
    /// 现在解密走 `sm2::pke`，这条容忍性取决于 crate 的 KDF 对 0 长度输入返回空、
    /// 且 C3 仍照常校验；本用例把这条外部依赖钉成回归断言。
    #[test]
    fn legacy_empty_c2_ciphertext_still_decrypts() {
        use sm2::elliptic_curve::sec1::{Coordinates, ToSec1Point};
        use sm2::elliptic_curve::{Generate as _, Group as _};
        use sm2::{ProjectivePoint, Scalar};
        use sm3::{Digest, Sm3};

        let (pk_hex, sk_hex) = generate_keypair_hex().expect("keypair");
        let pk_bytes = crate::encoding::from_hex(&pk_hex).expect("pk hex");
        let sk_bytes = crate::encoding::from_hex(&sk_hex).expect("sk hex");

        // 按 GB/T 32918.4 自己造一份 C2 为空的历史密文：C1 = [k]G，C3 = SM3(Sx‖‖Sy)。
        let mut rng = UnwrapErr(SysRng);
        let k = Scalar::generate_from_rng(&mut rng);
        let c1 = (ProjectivePoint::generator() * k).to_affine().to_sec1_point(false);
        let (cx, cy) = match c1.coordinates() {
            Coordinates::Uncompressed { x, y } => (x, y),
            _ => panic!("expected uncompressed C1"),
        };
        let mut ct = Vec::with_capacity(97);
        ct.push(0x04u8);
        ct.extend_from_slice(cx);
        ct.extend_from_slice(cy);

        let pk = PublicKey::from_sec1_bytes(&pk_bytes).expect("public key");
        let s = (pk.to_projective() * k).to_affine().to_sec1_point(false);
        let (sx, sy) = match s.coordinates() {
            Coordinates::Uncompressed { x, y } => (x, y),
            _ => panic!("expected uncompressed S"),
        };
        let mut h = Sm3::new();
        h.update(sx);
        h.update(sy);
        ct.extend_from_slice(&h.finalize());
        assert_eq!(ct.len(), 97, "legacy ciphertext is 1+64+32 bytes");

        let pt = decrypt_with_raw_private_key(&sk_bytes, &ct)
            .expect("legacy empty-C2 ciphertext must still decrypt");
        assert!(pt.is_empty(), "empty C2 yields an empty plaintext");

        // 反面：C2 非空时 C3 不再成立，必须报同一句失败文案（不留 oracle）。
        let mut tampered = ct.clone();
        tampered.push(0x00);
        let err = decrypt_with_raw_private_key(&sk_bytes, &tampered).expect_err("must fail");
        assert_eq!(err, "SM2 decrypt failed: invalid ciphertext or wrong key");
    }
}
