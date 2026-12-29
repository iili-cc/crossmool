//! SM4 encryption utilities (GCM + deprecated legacy CBC/ECB)
//!
//! GCM mode: IV=12 bytes, Tag=16 bytes, AAD 可选（默认空）
//!
//! AAD（附加认证数据）参与 Tag 计算，但**不进线格式**：线格式始终是 IV ‖ ciphertext ‖ Tag。
//! 空 AAD 与不带 AAD 的旧接口逐字节等价；解密端必须提供与加密端一致的 AAD，否则认证失败返回 `Err`。
//! 带 AAD 的入口以新增函数提供（如 `encrypt_gcm_hex_iv_with_aad` / `decrypt_gcm_from_hex_with_aad`），
//! 旧函数内部一律以空 AAD 委托给新实现。
//!
//! Output format: Hex(IV + ciphertext + Tag) by default, or Base64(IV + ciphertext + Tag)
//!
//! Legacy CBC / ECB: PKCS#7 填充，CBC 输出 Hex(IV ‖ ciphertext)、ECB 输出 Hex(ciphertext)。
//! 两者均无完整性保护，仅供老系统互通，已标注 `#[deprecated]`；新项目请使用 SM4-GCM。
//! 这两个模式**只有 Hex 一条编码路径**（解密只接受 Hex，不做 Base64 自动识别），与另外 7 种语言一致；
//! Base64 只存在于 SM4-GCM。

use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{AesGcm, Nonce, Tag};
use base64::{engine::general_purpose, Engine as _};
use sm4::cipher::block_padding::Pkcs7;
use sm4::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use sm4::Sm4;

use crate::encoding;

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const SM4_KEY_LEN: usize = 16;

// ========================
// Key generation
// ========================

/// 用操作系统 CSPRNG（`getrandom`）填满 `buf`。
///
/// 熵源不可用属于不可恢复的环境故障，此时**必须**失败而不是退回可预测的字节：
/// 返回 `Result` 的入口（`encrypt_gcm`）把故障报上去，签名与结构上无法返回错误的
/// 入口（`generate_key` / `generate_cbc_iv`）直接 panic——这与 `rand` 的 `OsRng` 行为一致。
fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS CSPRNG unavailable: refusing to use predictable key/IV");
}

/// Generate a random 16-byte SM4 key
pub fn generate_key() -> Vec<u8> {
    let mut key = vec![0u8; SM4_KEY_LEN];
    fill_random(&mut key);
    key
}

// ========================
// GCM mode
// ========================

// ---------------------------------------------------------------
// GCM 公开 API：旧入口（AAD 恒为空）与新增 `_with_aad` 入口
//
// 语义（8 语言统一契约）：
//   - 线格式不变，始终是 IV ‖ ciphertext ‖ Tag，AAD 不进线格式；
//   - AAD 参与 Tag 计算：两端 AAD 不一致 ⇒ 解密返回 Err，绝不返回明文；
//   - 空 AAD 与"不带 AAD"逐字节等价（向后兼容硬要求）；
//   - 旧函数不删除、不改签名，内部以空 AAD 委托给 `_with_aad` 实现。
// ---------------------------------------------------------------

/// 生成随机 12 字节 GCM IV，失败时报错而不是退回可预测字节。
fn random_gcm_iv() -> Result<Vec<u8>, String> {
    let mut iv = vec![0u8; GCM_IV_LEN];
    getrandom::fill(&mut iv).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    Ok(iv)
}

/// Encrypt using SM4-GCM with a random IV and optional AAD.
/// Returns Hex(IV + ciphertext + Tag) by default, or Base64 if to_base64=true.
/// AAD 参与 Tag 计算，但不出现在输出里；`aad = b""` 与旧接口结果完全一致。
/// 参数顺序遵循 1.8.0 契约：`key → data → iv → aad → enc`（编码开关永远最后）。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_with_aad(
    key: &[u8],
    plain: &[u8],
    aad: &[u8],
    to_base64: bool,
) -> Result<String, String> {
    let iv = random_gcm_iv()?;
    encrypt_gcm_iv_with_aad(key, plain, &iv, aad, to_base64)
}

/// Encrypt using SM4-GCM with a specific IV and optional AAD.
/// Returns Hex(IV + ciphertext + Tag) by default, or Base64 if to_base64=true.
/// 参数顺序 `(key, plain, iv, aad, to_base64)`。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
/// 1.9.2 统一规则 R1：`iv` 为空切片（`&[]`，长度为 0）时视作"未提供 IV"，
/// 内部随机生成 12 字节 IV 继续；其它非 12 字节长度返回 Err。
/// 无论哪种情况 IV 都随密文输出，线格式不变。
pub fn encrypt_gcm_iv_with_aad(
    key: &[u8],
    plain: &[u8],
    iv: &[u8],
    aad: &[u8],
    to_base64: bool,
) -> Result<String, String> {
    validate_key(key)?;
    // 空切片 → 随机 12 字节 IV；其它非 12 字节长度仍是错误（错误消息形态不变）。
    // 随机 IV 必须落到局部 Vec 再借用，避免临时值生命周期问题。
    let random_iv;
    let iv: &[u8] = if iv.is_empty() {
        random_iv = random_gcm_iv()?;
        &random_iv
    } else {
        if iv.len() != GCM_IV_LEN {
            return Err(format!("GCM IV must be {} bytes", GCM_IV_LEN));
        }
        iv
    };

    let (ciphertext, tag) = gcm_encrypt(key, iv, plain, aad)?;

    let mut result = Vec::with_capacity(iv.len() + ciphertext.len() + tag.len());
    result.extend_from_slice(iv);
    result.extend_from_slice(&ciphertext);
    result.extend_from_slice(&tag);

    if to_base64 {
        Ok(general_purpose::STANDARD.encode(&result))
    } else {
        Ok(hex::encode(&result))
    }
}

/// Encrypt using SM4-GCM with a random IV, always output Hex
pub fn encrypt_gcm(key: &[u8], plain: &[u8], to_base64: bool) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain, b"", to_base64)
}

/// Encrypt using SM4-GCM with a specific IV.
/// Returns Hex(IV + ciphertext + Tag) by default, or Base64 if to_base64=true.
/// 1.9.2 统一规则 R1：`iv` 为空切片时随机生成 12 字节 IV；其它非 12 字节长度返回 Err。
pub fn encrypt_gcm_with_iv(
    key: &[u8],
    plain: &[u8],
    iv: &[u8],
    to_base64: bool,
) -> Result<String, String> {
    encrypt_gcm_iv_with_aad(key, plain, iv, b"", to_base64)
}

/// Encrypt using SM4-GCM with a random IV, always output Hex
pub fn encrypt_gcm_hex(key: &[u8], plain: &[u8]) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain, b"", false)
}

/// Encrypt using SM4-GCM with a specific IV, always output Hex
/// 1.9.2 统一规则 R1：`iv` 为空切片时随机生成 12 字节 IV；其它非 12 字节长度返回 Err。
pub fn encrypt_gcm_hex_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String> {
    encrypt_gcm_iv_with_aad(key, plain, iv, b"", false)
}

/// Encrypt using SM4-GCM with a random IV, always output Base64 (compatibility alias)
pub fn encrypt_gcm_base64(key: &[u8], plain: &[u8]) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain, b"", true)
}

/// Encrypt using SM4-GCM with a specific IV, always output Base64 (compatibility alias)
/// 1.9.2 统一规则 R1：`iv` 为空切片时随机生成 12 字节 IV；其它非 12 字节长度返回 Err。
pub fn encrypt_gcm_base64_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String> {
    encrypt_gcm_iv_with_aad(key, plain, iv, b"", true)
}

/// Encrypt using SM4-GCM with a random IV, always output Hex, with optional AAD
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_hex_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain, aad, false)
}

/// Encrypt using SM4-GCM with a specific IV, always output Hex, with optional AAD
/// 1.9.2 统一规则 R1：`iv` 为空切片时随机生成 12 字节 IV；其它非 12 字节长度返回 Err。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_hex_iv_with_aad(
    key: &[u8],
    plain: &[u8],
    iv: &[u8],
    aad: &[u8],
) -> Result<String, String> {
    encrypt_gcm_iv_with_aad(key, plain, iv, aad, false)
}

/// Encrypt using SM4-GCM with a random IV, always output Base64, with optional AAD
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_base64_with_aad(key: &[u8], plain: &[u8], aad: &[u8]) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain, aad, true)
}

/// Encrypt using SM4-GCM with a specific IV, always output Base64, with optional AAD
/// 1.9.2 统一规则 R1：`iv` 为空切片时随机生成 12 字节 IV；其它非 12 字节长度返回 Err。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_base64_iv_with_aad(
    key: &[u8],
    plain: &[u8],
    iv: &[u8],
    aad: &[u8],
) -> Result<String, String> {
    encrypt_gcm_iv_with_aad(key, plain, iv, aad, true)
}

/// 解出 IV / ciphertext / Tag 三段并校验 Tag（AAD 由调用方提供）。
fn gcm_decrypt_wire(key: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < GCM_IV_LEN + GCM_TAG_LEN {
        return Err("invalid GCM data: too short".into());
    }

    let iv = &data[..GCM_IV_LEN];
    let ciphertext = &data[GCM_IV_LEN..data.len() - GCM_TAG_LEN];
    let tag = &data[data.len() - GCM_TAG_LEN..];

    gcm_decrypt(key, iv, ciphertext, tag, aad)
}

/// Decrypt SM4-GCM ciphertext (auto-detect Hex or Base64 input)
pub fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<Vec<u8>, String> {
    decrypt_gcm_with_aad(key, encoded, b"")
}

/// Decrypt SM4-GCM ciphertext (auto-detect Hex or Base64 input) with optional AAD.
/// AAD 必须与加密端一致，否则认证失败返回 Err（绝不返回明文）。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn decrypt_gcm_with_aad(key: &[u8], encoded: &str, aad: &[u8]) -> Result<Vec<u8>, String> {
    validate_key(key)?;
    let data = decode_hex_or_base64(encoded)?;
    gcm_decrypt_wire(key, &data, aad)
}

/// Decrypt SM4-GCM Hex ciphertext
pub fn decrypt_gcm_from_hex(key: &[u8], hex_str: &str) -> Result<Vec<u8>, String> {
    decrypt_gcm_from_hex_with_aad(key, hex_str, b"")
}

/// Decrypt SM4-GCM Hex ciphertext with optional AAD.
/// AAD 必须与加密端一致，否则认证失败返回 Err。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn decrypt_gcm_from_hex_with_aad(
    key: &[u8],
    hex_str: &str,
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    validate_key(key)?;
    let data = hex::decode(hex_str).map_err(|e| format!("hex decode error: {}", e))?;
    gcm_decrypt_wire(key, &data, aad)
}

/// Decrypt SM4-GCM Base64 ciphertext (compatibility alias)
pub fn decrypt_gcm_base64(key: &[u8], encoded: &str) -> Result<Vec<u8>, String> {
    decrypt_gcm_base64_with_aad(key, encoded, b"")
}

/// Decrypt SM4-GCM Base64 ciphertext (compatibility alias) with optional AAD.
/// AAD 必须与加密端一致，否则认证失败返回 Err。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn decrypt_gcm_base64_with_aad(
    key: &[u8],
    encoded: &str,
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    validate_key(key)?;
    let data = general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("base64 decode error: {}", e))?;
    gcm_decrypt_wire(key, &data, aad)
}

/// Decrypt SM4-GCM ciphertext and return UTF-8 string (auto-detect Hex/Base64 input)
pub fn decrypt_gcm_to_string(key: &[u8], encoded: &str) -> Result<String, String> {
    decrypt_gcm_to_string_with_aad(key, encoded, b"")
}

/// Decrypt SM4-GCM ciphertext with optional AAD and return UTF-8 string (auto-detect Hex/Base64)
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn decrypt_gcm_to_string_with_aad(
    key: &[u8],
    encoded: &str,
    aad: &[u8],
) -> Result<String, String> {
    let plain = decrypt_gcm_with_aad(key, encoded, aad)?;
    String::from_utf8(plain).map_err(|e| format!("utf8 error: {}", e))
}

/// Decrypt SM4-GCM Base64 ciphertext and return UTF-8 string (compatibility alias)
pub fn decrypt_gcm_base64_to_string(key: &[u8], encoded: &str) -> Result<String, String> {
    decrypt_gcm_base64_to_string_with_aad(key, encoded, b"")
}

/// Decrypt SM4-GCM Base64 ciphertext with optional AAD and return UTF-8 string
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn decrypt_gcm_base64_to_string_with_aad(
    key: &[u8],
    encoded: &str,
    aad: &[u8],
) -> Result<String, String> {
    let plain = decrypt_gcm_base64_with_aad(key, encoded, aad)?;
    String::from_utf8(plain).map_err(|e| format!("utf8 error: {}", e))
}

/// Encrypt UTF-8 string using SM4-GCM with to_base64 flag (default Hex)
pub fn encrypt_gcm_string(key: &[u8], plain: &str, to_base64: bool) -> Result<String, String> {
    encrypt_gcm_string_with_aad(key, plain, b"", to_base64)
}

/// Encrypt UTF-8 string using SM4-GCM with to_base64 flag (default Hex), with optional AAD.
/// 参数顺序 `(key, plain, aad, to_base64)`：AAD 在编码开关之前。
/// 不需要 AAD 时调用不带 `_with_aad` 的同族函数，内部即 `aad = b""`。
pub fn encrypt_gcm_string_with_aad(
    key: &[u8],
    plain: &str,
    aad: &[u8],
    to_base64: bool,
) -> Result<String, String> {
    encrypt_gcm_with_aad(key, plain.as_bytes(), aad, to_base64)
}

// ========================
// Encoding helpers
// ========================

/// Decode a string that is either Hex or Base64
fn decode_hex_or_base64(s: &str) -> Result<Vec<u8>, String> {
    if encoding::is_hex(s) {
        hex::decode(s).map_err(|e| format!("hex decode error: {}", e))
    } else {
        general_purpose::STANDARD
            .decode(s)
            .map_err(|e| format!("base64 decode error: {}", e))
    }
}

// ========================
// GCM internals
// ========================
//
// GCM 不自己实现：RustCrypto 的 `aes-gcm` 中的 `AesGcm<C, NonceSize>` 对分组密码
// 泛型，把 SM4 当作 16 字节分组密码接入即可得到标准 GCM（CTR + GHASH + 长度块）。
// 自研 GF(2^128) 乘法与计数器递增曾经存在，但在"位序/进位/长度块"上都极易写错，
// 且一旦写错只会表现为"自家能互通、对外全错"，属于不该由 util 层承担的维护负担。
type Sm4Gcm = AesGcm<Sm4, U12>;

fn gcm_cipher_from_key(key: &[u8]) -> Result<Sm4Gcm, String> {
    validate_key(key)?;
    Sm4Gcm::new_from_slice(key).map_err(|e| format!("invalid key: {}", e))
}

/// GCM encrypt: returns (ciphertext, tag). AAD 可选，默认空（`&[]`）。
///
/// `aes-gcm` 原生支持 AAD（`encrypt_inout_detached(nonce, aad, buffer)`），不需要自研 GHASH；
/// 空 AAD 与 GCM 规范中"无 AAD"等价，因此空 AAD 密文与旧实现逐字节一致。
fn gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    plain: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let cipher = gcm_cipher_from_key(key)?;
    let mut buf = plain.to_vec();
    let nonce = Nonce::<U12>::try_from(iv)
        .map_err(|_| format!("GCM IV must be {} bytes", GCM_IV_LEN))?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, buf.as_mut_slice().into())
        .map_err(|_| "GCM encryption failed".to_string())?;
    Ok((buf, tag.to_vec()))
}

/// GCM decrypt: verifies tag (including AAD) and returns plaintext.
/// 认证失败时返回固定文案，不区分"Tag 错"与"位置错"，避免充当解密 oracle。
fn gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if tag.len() != GCM_TAG_LEN {
        return Err(format!("GCM tag must be {} bytes", GCM_TAG_LEN));
    }

    let cipher = gcm_cipher_from_key(key)?;
    let mut buf = ciphertext.to_vec();
    let nonce = Nonce::<U12>::try_from(iv)
        .map_err(|_| format!("GCM IV must be {} bytes", GCM_IV_LEN))?;
    let tag = Tag::<U16>::try_from(tag)
        .map_err(|_| format!("GCM tag must be {} bytes", GCM_TAG_LEN))?;
    cipher
        .decrypt_inout_detached(&nonce, aad, buf.as_mut_slice().into(), &tag)
        .map_err(|_| "GCM authentication failed".to_string())?;
    Ok(buf)
}

// ========================
// Legacy CBC / ECB mode（DEPRECATED，仅用于与既有老系统互通）
// ========================
//
// 规范来源：userdoc/sm4-cbc-ecb-spec.md；跨语言向量：testcase/sm4-modes/vectors.json
// 线格式：
//   - CBC：Hex(IV[16] || ciphertext)，IV 默认随机，解密时取前 16 字节作为 IV
//   - ECB：Hex(ciphertext)，无 IV，确定性输出
// 填充：PKCS#7，块长 16；明文长度为 16 的整数倍时追加整块 0x10；空明文产生一个填充块。

/// SM4 分组长度（字节）
const SM4_BLOCK_LEN: usize = 16;

/// 生成随机 16 字节 CBC 初始向量
pub fn generate_cbc_iv() -> [u8; SM4_BLOCK_LEN] {
    let mut iv = [0u8; SM4_BLOCK_LEN];
    fill_random(&mut iv);
    iv
}

/// SM4-CBC 加密，随机 IV，输出 Hex(IV ‖ ciphertext)
///
/// CBC / ECB 只有 Hex 一条外层编码路径（与另外 7 种语言一致）；Base64 只存在于 SM4-GCM。
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
// 兼容包装函数内部要调用同为弃用状态的函数；在弃用项内部放行 lint，避免库自身产生告警噪音
#[allow(deprecated)]
pub fn encrypt_cbc(key: &[u8], plain: &[u8]) -> Result<String, String> {
    let iv = generate_cbc_iv();
    encrypt_cbc_with_iv(key, plain, &iv)
}

/// SM4-CBC 加密，使用指定 IV（必须 16 字节），输出 Hex(IV ‖ ciphertext)
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
pub fn encrypt_cbc_with_iv(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String> {
    validate_key(key)?;
    if iv.len() != SM4_BLOCK_LEN {
        return Err(format!(
            "SM4-CBC IV must be {} bytes (128 bits), got {}",
            SM4_BLOCK_LEN,
            iv.len()
        ));
    }

    let ciphertext = cbc::Encryptor::<Sm4>::new_from_slices(key, iv)
        .map_err(|e| format!("invalid key or iv: {}", e))?
        .encrypt_padded_vec::<Pkcs7>(plain);

    let mut result = Vec::with_capacity(SM4_BLOCK_LEN + ciphertext.len());
    result.extend_from_slice(iv);
    result.extend_from_slice(&ciphertext);
    Ok(hex::encode(&result))
}

/// SM4-CBC 加密，使用指定 IV（必须 16 字节），输出 Hex(IV ‖ ciphertext)
///
/// 与 `encrypt_cbc_with_iv` 等价，保留该名称只为兼容既有调用方。
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn encrypt_cbc_hex(key: &[u8], plain: &[u8], iv: &[u8]) -> Result<String, String> {
    encrypt_cbc_with_iv(key, plain, iv)
}

/// SM4-CBC 加密 UTF-8 字符串，随机 IV，输出 Hex(IV ‖ ciphertext)
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn encrypt_cbc_string(key: &[u8], plain: &str) -> Result<String, String> {
    encrypt_cbc(key, plain.as_bytes())
}

/// 解密 SM4-CBC 密文，**只接受 Hex** 输入 `Hex(IV[16] ‖ 密文)`；非法 hex、长度不符、填充非法分别返回 Err
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
pub fn decrypt_cbc(key: &[u8], cipher_hex: &str) -> Result<Vec<u8>, String> {
    validate_key(key)?;

    // 严格 Hex：不做 Base64 兜底、不做自动识别，与另外 7 种语言保持单一解码路径
    let data =
        hex::decode(cipher_hex).map_err(|e| format!("invalid SM4-CBC hex input: {}", e))?;
    // 至少一个 IV 块 + 一个密文块，且密文部分是完整的块序列
    if data.len() < 2 * SM4_BLOCK_LEN || !(data.len() - SM4_BLOCK_LEN).is_multiple_of(SM4_BLOCK_LEN) {
        return Err(
            "invalid SM4-CBC data: length must be >= 32 bytes and (len - 16) % 16 == 0".into(),
        );
    }

    let (iv, ciphertext) = data.split_at(SM4_BLOCK_LEN);
    cbc::Decryptor::<Sm4>::new_from_slices(key, iv)
        .map_err(|e| format!("invalid key or iv: {}", e))?
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map_err(|_| "invalid PKCS#7 padding".to_string())
}

/// 解密 SM4-CBC 密文（只接受 Hex）并返回 UTF-8 字符串
#[deprecated(note = "SM4-CBC 无完整性保护（无 MAC/认证标签），易受填充预言与块重排攻击，仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn decrypt_cbc_to_string(key: &[u8], cipher_hex: &str) -> Result<String, String> {
    let plain = decrypt_cbc(key, cipher_hex)?;
    String::from_utf8(plain).map_err(|e| format!("utf8 error: {}", e))
}

/// SM4-ECB 加密，输出 Hex(ciphertext)
///
/// CBC / ECB 只有 Hex 一条外层编码路径（与另外 7 种语言一致）；Base64 只存在于 SM4-GCM。
#[deprecated(note = "SM4-ECB 无完整性保护且会暴露明文结构（相同明文块产生相同密文块），仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
pub fn encrypt_ecb(key: &[u8], plain: &[u8]) -> Result<String, String> {
    validate_key(key)?;

    let ciphertext = ecb::Encryptor::<Sm4>::new_from_slice(key)
        .map_err(|e| format!("invalid key: {}", e))?
        .encrypt_padded_vec::<Pkcs7>(plain);

    Ok(hex::encode(&ciphertext))
}

/// SM4-ECB 加密，输出 Hex(ciphertext)
///
/// 与 `encrypt_ecb` 等价，保留该名称只为兼容既有调用方。
#[deprecated(note = "SM4-ECB 无完整性保护且会暴露明文结构（相同明文块产生相同密文块），仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn encrypt_ecb_hex(key: &[u8], plain: &[u8]) -> Result<String, String> {
    encrypt_ecb(key, plain)
}

/// SM4-ECB 加密 UTF-8 字符串，输出 Hex(ciphertext)
#[deprecated(note = "SM4-ECB 无完整性保护且会暴露明文结构（相同明文块产生相同密文块），仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn encrypt_ecb_string(key: &[u8], plain: &str) -> Result<String, String> {
    encrypt_ecb(key, plain.as_bytes())
}

/// 解密 SM4-ECB 密文，**只接受 Hex** 输入；非法 hex、长度不符、填充非法分别返回 Err
#[deprecated(note = "SM4-ECB 无完整性保护且会暴露明文结构（相同明文块产生相同密文块），仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
pub fn decrypt_ecb(key: &[u8], cipher_hex: &str) -> Result<Vec<u8>, String> {
    validate_key(key)?;

    // 严格 Hex：不做 Base64 兜底、不做自动识别
    let data =
        hex::decode(cipher_hex).map_err(|e| format!("invalid SM4-ECB hex input: {}", e))?;
    if data.is_empty() || !data.len().is_multiple_of(SM4_BLOCK_LEN) {
        return Err("invalid SM4-ECB data: length must be > 0 and a multiple of 16".into());
    }

    ecb::Decryptor::<Sm4>::new_from_slice(key)
        .map_err(|e| format!("invalid key: {}", e))?
        .decrypt_padded_vec::<Pkcs7>(&data)
        .map_err(|_| "invalid PKCS#7 padding".to_string())
}

/// 解密 SM4-ECB 密文（只接受 Hex）并返回 UTF-8 字符串
#[deprecated(note = "SM4-ECB 无完整性保护且会暴露明文结构（相同明文块产生相同密文块），仅供与既有老系统互通；新项目必须使用 SM4-GCM（encrypt_gcm）")]
#[allow(deprecated)]
pub fn decrypt_ecb_to_string(key: &[u8], cipher_hex: &str) -> Result<String, String> {
    let plain = decrypt_ecb(key, cipher_hex)?;
    String::from_utf8(plain).map_err(|e| format!("utf8 error: {}", e))
}

// ========================
// helpers
// ========================

fn validate_key(key: &[u8]) -> Result<(), String> {
    if key.len() != SM4_KEY_LEN {
        return Err(format!("SM4 key must be {} bytes (128 bits)", SM4_KEY_LEN));
    }
    Ok(())
}

// ========================
// Tests
// ========================

#[cfg(test)]
mod tests {
    // 被测 CBC/ECB API 是刻意弃用的兼容接口，测试内必须显式放行，否则噪音会淹没真正的告警
    #![allow(deprecated)]

    use super::*;

    #[test]
    fn test_gcm_roundtrip_hex() {
        let key = generate_key();
        let plain = b"Hello, GCM!";
        let encrypted = encrypt_gcm(&key, plain, false).unwrap();
        let decrypted = decrypt_gcm(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn test_gcm_roundtrip_base64() {
        let key = generate_key();
        let plain = b"Hello, GCM!";
        let encrypted = encrypt_gcm(&key, plain, true).unwrap();
        let decrypted = decrypt_gcm(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn test_gcm_deterministic_with_iv() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据";

        let enc1 = encrypt_gcm_hex_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        let enc2 = encrypt_gcm_hex_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        assert_eq!(enc1, enc2);

        let dec = decrypt_gcm_from_hex(&key, &enc1).unwrap();
        assert_eq!(dec, plain.as_bytes());
    }

    #[test]
    fn test_gcm_tamper_detection() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let plain = "Hello, 这是国密 SM4 测试数据";
        let encrypted = encrypt_gcm_base64(&key, plain.as_bytes()).unwrap();

        let tampered = &encrypted[..encrypted.len() - 2].to_string();
        let tampered = format!("{}XX", tampered);
        assert!(decrypt_gcm_base64(&key, &tampered).is_err());
    }

    #[test]
    fn test_gcm_tag_tamper_rejected_hex() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = b"tag tamper detection";

        let ciphertext_hex = encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap();
        let mut bytes = hex::decode(&ciphertext_hex).unwrap();
        // Flip one bit in the final tag byte (last byte of IV||CT||Tag).
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered_hex = hex::encode(&bytes);
        let result = decrypt_gcm_from_hex(&key, &tampered_hex);
        assert!(result.is_err(), "tampered GCM tag must be rejected");

        // Flipping a ciphertext bit (not the tag) must also be rejected.
        let mut bytes = hex::decode(&ciphertext_hex).unwrap();
        bytes[GCM_IV_LEN] ^= 0x80;
        let tampered_ct = hex::encode(&bytes);
        assert!(decrypt_gcm_from_hex(&key, &tampered_ct).is_err());

        // Untampered ciphertext still decrypts.
        assert_eq!(decrypt_gcm_from_hex(&key, &ciphertext_hex).unwrap(), plain);
    }

    #[test]
    fn test_gcm_java_interop() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据";

        // Encrypt with specific IV
        let encrypted = encrypt_gcm_base64_with_iv(&key, plain.as_bytes(), &iv).unwrap();

        // Decrypt and verify
        let decrypted = decrypt_gcm_base64_to_string(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plain, "Decrypted text does not match original");
    }

    #[test]
    fn test_gcm_auto_detect_decrypt() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据";

        // Encrypt as Hex
        let hex_enc = encrypt_gcm_hex_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        // Encrypt as Base64
        let b64_enc = encrypt_gcm_base64_with_iv(&key, plain.as_bytes(), &iv).unwrap();

        // Both should decrypt correctly with auto-detect
        let dec_from_hex = decrypt_gcm(&key, &hex_enc).unwrap();
        let dec_from_b64 = decrypt_gcm(&key, &b64_enc).unwrap();
        assert_eq!(dec_from_hex, plain.as_bytes());
        assert_eq!(dec_from_b64, plain.as_bytes());
    }

    #[test]
    fn test_gcm_hex_convenience() {
        let key = generate_key();
        let plain = b"Hello, GCM Hex!";
        let encrypted = encrypt_gcm_hex(&key, plain).unwrap();
        // Verify it's hex
        assert!(encoding::is_hex(&encrypted));
        let decrypted = decrypt_gcm_from_hex(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plain);
    }

    // ========================
    // SM4-GCM 区 1.9.2 统一规则 R1：空 IV（空切片 / 长度 0）→ 随机 12 字节 IV
    // ========================

    /// 固定 IV 入口传空切片：必须走随机 12 字节 IV，加密成功且可解回原文；
    /// 输出线格式仍是 IV(12)‖CT‖Tag(16)；两次调用取到的 IV 不同。
    #[test]
    fn test_gcm_empty_iv_uses_random_iv() {
        let key = aad_test_key();
        let plain = b"Hello, empty-IV GCM!";

        let enc1 = encrypt_gcm_with_iv(&key, plain, &[], false).unwrap();
        let enc2 = encrypt_gcm_with_iv(&key, plain, &[], false).unwrap();

        assert_eq!(hex::decode(&enc1).unwrap().len(), 12 + plain.len() + 16);
        assert_eq!(decrypt_gcm_from_hex(&key, &enc1).unwrap(), plain);
        assert_eq!(decrypt_gcm_from_hex(&key, &enc2).unwrap(), plain);
        // 前 24 个 hex 字符即 IV：两次调用必须不同（随机 IV 生效）
        assert_ne!(enc1[..24], enc2[..24]);

        // Base64 入口同样接受空切片
        let enc_b64 = encrypt_gcm_base64_with_iv(&key, plain, &[]).unwrap();
        assert_eq!(decrypt_gcm_base64(&key, &enc_b64).unwrap(), plain);
    }

    /// 带 AAD 的固定 IV 入口传空切片：随机 12 字节 IV + AAD 参与 Tag；
    /// 解密需要同一 AAD，空 AAD 解密必须失败。
    #[test]
    fn test_gcm_empty_iv_with_aad_uses_random_iv() {
        let key = aad_test_key();
        let plain = b"payload with aad and empty iv";
        let aad = b"header:tenant=42";

        let enc1 = encrypt_gcm_hex_iv_with_aad(&key, plain, &[], aad).unwrap();
        let enc2 = encrypt_gcm_hex_iv_with_aad(&key, plain, &[], aad).unwrap();

        assert_eq!(hex::decode(&enc1).unwrap().len(), 12 + plain.len() + 16);
        assert_eq!(decrypt_gcm_from_hex_with_aad(&key, &enc1, aad).unwrap(), plain);
        assert_eq!(decrypt_gcm_from_hex_with_aad(&key, &enc2, aad).unwrap(), plain);
        assert_ne!(enc1[..24], enc2[..24]);
        // AAD 不一致 ⇒ Err，绝不返回明文
        assert!(decrypt_gcm_from_hex_with_aad(&key, &enc1, b"").is_err());

        // Base64 + AAD 入口同样接受空切片
        let enc_b64 = encrypt_gcm_base64_iv_with_aad(&key, plain, &[], aad).unwrap();
        assert_eq!(decrypt_gcm_base64_with_aad(&key, &enc_b64, aad).unwrap(), plain);
    }

    /// 空切片之外的非 12 字节长度仍必须是错误（15 / 17 等），且错误消息形态保持
    /// "GCM IV must be 12 bytes"。
    #[test]
    fn test_gcm_invalid_iv_length_still_rejected() {
        let key = aad_test_key();
        let plain = b"invalid iv length";

        for bad_len in [15usize, 17] {
            let bad_iv = vec![0u8; bad_len];

            let err = encrypt_gcm_with_iv(&key, plain, &bad_iv, false).unwrap_err();
            assert_eq!(err, format!("GCM IV must be {} bytes", GCM_IV_LEN));

            assert!(encrypt_gcm_hex_with_iv(&key, plain, &bad_iv).is_err());
            assert!(encrypt_gcm_base64_with_iv(&key, plain, &bad_iv).is_err());
            assert!(encrypt_gcm_hex_iv_with_aad(&key, plain, &bad_iv, b"aad").is_err());
            assert!(encrypt_gcm_base64_iv_with_aad(&key, plain, &bad_iv, b"aad").is_err());
        }
    }

    // ========================
    // SM4-GCM AAD 测试
    // ========================

    fn aad_test_key() -> Vec<u8> {
        hex::decode("0123456789abcdeffedcba9876543210").unwrap()
    }

    /// 1) 带 AAD 往返：Hex 固定 IV + Base64 随机 IV
    #[test]
    fn test_gcm_aad_roundtrip_hex_fixed_iv() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = b"payload with aad";
        let aad = b"header:tenant=42";

        let enc = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, aad).unwrap();
        // AAD 不进线格式：长度仍是 IV(12) + CT + Tag(16)
        assert_eq!(hex::decode(&enc).unwrap().len(), 12 + plain.len() + 16);
        assert!(!enc.contains("686561646572")); // "header" 的 hex 不应出现在密文里

        let dec = decrypt_gcm_from_hex_with_aad(&key, &enc, aad).unwrap();
        assert_eq!(dec, plain);

        // auto-detect 入口同样支持 AAD
        assert_eq!(decrypt_gcm_with_aad(&key, &enc, aad).unwrap(), plain);
    }

    #[test]
    fn test_gcm_aad_roundtrip_base64_random_iv() {
        let key = generate_key();
        let plain = "带 AAD 的中文明文";
        let aad = b"v1|order|2026";

        let enc = encrypt_gcm_base64_with_aad(&key, plain.as_bytes(), aad).unwrap();
        assert_eq!(
            decrypt_gcm_base64_with_aad(&key, &enc, aad).unwrap(),
            plain.as_bytes()
        );
        assert_eq!(
            decrypt_gcm_base64_to_string_with_aad(&key, &enc, aad).unwrap(),
            plain
        );

        // 随机 IV 版本 + string 版本
        let enc2 = encrypt_gcm_string_with_aad(&key, plain, aad, true).unwrap();
        assert_eq!(
            decrypt_gcm_to_string_with_aad(&key, &enc2, aad).unwrap(),
            plain
        );
    }

    /// 2) AAD 不一致 / 解密端漏传 AAD 必须失败，绝不返回明文
    #[test]
    fn test_gcm_aad_mismatch_rejected() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = b"authenticated only with the right aad";
        let aad = b"expected-aad";

        let enc = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, aad).unwrap();

        // 1. AAD 内容不同
        assert!(
            decrypt_gcm_from_hex_with_aad(&key, &enc, b"other-aad").is_err(),
            "different AAD must fail authentication"
        );
        // 2. AAD 前缀相同但更长
        assert!(decrypt_gcm_from_hex_with_aad(&key, &enc, b"expected-aad-extra").is_err());
        // 3. 解密端传空 AAD 去解带 AAD 的密文
        assert!(
            decrypt_gcm_from_hex_with_aad(&key, &enc, b"").is_err(),
            "empty AAD must not silently decrypt an AAD-protected ciphertext"
        );
        // 4. 旧接口（AAD 恒为空）同样必须失败，不能把非空 AAD 静默当空
        assert!(
            decrypt_gcm_from_hex(&key, &enc).is_err(),
            "legacy no-AAD API must reject AAD-protected ciphertext"
        );
        assert!(decrypt_gcm(&key, &enc).is_err());

        // 反向：加密端空 AAD、解密端带 AAD 也必须失败
        let enc_no_aad = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"").unwrap();
        assert!(decrypt_gcm_from_hex_with_aad(&key, &enc_no_aad, aad).is_err());

        // 正确的 AAD 仍可解开，证明失败来自 AAD 而非数据损坏
        assert_eq!(decrypt_gcm_from_hex_with_aad(&key, &enc, aad).unwrap(), plain);
    }

    /// 3) 空 AAD 等价性：新增 `_with_aad` 入口传空 AAD 与旧接口逐字节相同
    #[test]
    fn test_gcm_empty_aad_equals_legacy() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据".as_bytes();

        // Hex 固定 IV
        let legacy_hex = encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap();
        let aad_hex = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"").unwrap();
        assert_eq!(
            legacy_hex, aad_hex,
            "empty AAD must produce byte-identical hex ciphertext"
        );

        // Hex 随机 IV 与 Base64 固定 / 随机 IV
        assert_eq!(
            encrypt_gcm_with_iv(&key, plain, &iv, true).unwrap(),
            encrypt_gcm_iv_with_aad(&key, plain, &iv, b"", true).unwrap()
        );
        assert_eq!(
            encrypt_gcm_base64_with_iv(&key, plain, &iv).unwrap(),
            encrypt_gcm_base64_iv_with_aad(&key, plain, &iv, b"").unwrap()
        );
        assert_eq!(
            encrypt_gcm_hex(&key, plain).unwrap().len(),
            encrypt_gcm_hex_with_aad(&key, plain, b"").unwrap().len()
        );

        // 空 AAD 密文可被旧接口解开（双向互操作）
        assert_eq!(decrypt_gcm_from_hex(&key, &aad_hex).unwrap(), plain);
        assert_eq!(decrypt_gcm_from_hex_with_aad(&key, &legacy_hex, b"").unwrap(), plain);
    }

    /// 4) 旧函数回归：无 AAD 路径行为不变（含已知确定性向量关系与往返）
    #[test]
    fn test_gcm_legacy_regression_no_aad() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据";

        // 旧接口：固定 IV 确定性输出，且可被旧接口还原
        let enc1 = encrypt_gcm_hex_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        let enc2 = encrypt_gcm_hex_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        assert_eq!(enc1, enc2);
        assert_eq!(decrypt_gcm_from_hex(&key, &enc1).unwrap(), plain.as_bytes());
        assert_eq!(decrypt_gcm_to_string(&key, &enc1).unwrap(), plain);

        // 旧接口：Base64 与 auto-detect 两条路径
        let b64 = encrypt_gcm_base64_with_iv(&key, plain.as_bytes(), &iv).unwrap();
        assert_eq!(decrypt_gcm_base64_to_string(&key, &b64).unwrap(), plain);
        assert_eq!(decrypt_gcm(&key, &b64).unwrap(), plain.as_bytes());

        // 旧接口：随机 IV 往返 + 密文含 IV
        let rand_hex = encrypt_gcm_string(&key, plain, false).unwrap();
        assert!(encoding::is_hex(&rand_hex));
        assert_eq!(rand_hex.len(), (12 + plain.len() + 16).saturating_mul(2));
        assert_eq!(decrypt_gcm_to_string(&key, &rand_hex).unwrap(), plain);
    }

    /// 5) AAD 只影响 Tag：同一 key/iv/plain 下，不同 AAD 的密文体只差最后 16 字节（Tag）
    #[test]
    fn test_gcm_aad_only_changes_tag() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = b"same plaintext, different aad";

        let with = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"aad-A").unwrap();
        let without = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"").unwrap();

        let body = |s: &str| -> String { s[..s.len() - 32].to_string() };
        assert_eq!(body(&with), body(&without), "AAD must not change IV/ciphertext");
        assert_ne!(with, without, "AAD must change the tag");
    }

    // ========================
    // 「不传 AAD」路径测试：无 aad 兄弟函数 = 对应 `_with_aad` + `b""` 的纯委托
    // ========================

    /// a) 固定 key + 固定 12 字节 IV：无 aad 入口与 `_with_aad(.., b"")` 逐字节相同
    #[test]
    fn test_gcm_no_aad_hex_with_iv_equals_with_aad_empty() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "Hello, 这是国密 SM4 测试数据".as_bytes();

        let legacy = encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap();
        let delegated = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"").unwrap();
        assert_eq!(
            hex::decode(&legacy).unwrap(),
            hex::decode(&delegated).unwrap(),
            "no-AAD entry must be byte-identical to _with_aad(.., b\"\")"
        );
        assert_eq!(legacy, delegated);

        // Base64 固定 IV 一对同理
        assert_eq!(
            encrypt_gcm_base64_with_iv(&key, plain, &iv).unwrap(),
            encrypt_gcm_base64_iv_with_aad(&key, plain, &iv, b"").unwrap()
        );

        // 空明文与空 AAD 的边界
        let empty_ct = encrypt_gcm_hex_with_iv(&key, b"", &iv).unwrap();
        assert_eq!(
            empty_ct,
            encrypt_gcm_hex_iv_with_aad(&key, b"", &iv, b"").unwrap()
        );
        assert_eq!(hex::decode(&empty_ct).unwrap().len(), 12 + 16);
    }

    /// b) 随机 IV 入口：IV 由 CSPRNG 生成，逐字节比较不成立，
    ///    故以「同一路径产物结构一致 + 与 `_with_aad(.., b"")` 双向互解」验证委托等价。
    #[test]
    fn test_gcm_no_aad_equals_with_aad_empty_random_iv() {
        let key = aad_test_key();
        let plain = "Hello, 这是国密 SM4 测试数据".as_bytes();
        let expected_len = (12 + plain.len() + 16) * 2;

        let legacy = encrypt_gcm(&key, plain, false).unwrap();
        let delegated = encrypt_gcm_with_aad(&key, plain, b"", false).unwrap();
        assert!(encoding::is_hex(&legacy) && encoding::is_hex(&delegated));
        assert_eq!(legacy.len(), expected_len);
        assert_eq!(delegated.len(), expected_len);

        // 双向互解：两条路径的产物在两侧入口都等价
        assert_eq!(decrypt_gcm_with_aad(&key, &legacy, b"").unwrap(), plain);
        assert_eq!(decrypt_gcm(&key, &delegated).unwrap(), plain);

        // Base64 开关同样只看 aad 是否为空
        assert_eq!(
            encrypt_gcm(&key, plain, true).unwrap().len(),
            encrypt_gcm_with_aad(&key, plain, b"", true).unwrap().len()
        );
    }

    /// c) 非空 AAD 加密的密文，用无 aad 的 `decrypt_gcm` 必须返回 Err（绝不返回明文）
    #[test]
    fn test_gcm_no_aad_decrypt_rejects_aad_ciphertext() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = b"only decryptable with aad";
        let aad = b"tenant=42|v1";

        let enc = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, aad).unwrap();
        assert!(
            decrypt_gcm(&key, &enc).is_err(),
            "no-AAD decrypt must reject AAD-protected ciphertext"
        );
        // 字符串入口与 Base64 入口同样必须失败
        assert!(decrypt_gcm_to_string(&key, &enc).is_err());
        let enc_b64 = encrypt_gcm_base64_with_aad(&key, plain, aad).unwrap();
        assert!(decrypt_gcm_base64(&key, &enc_b64).is_err());
    }

    /// d) 无 aad 加密的密文，用 `decrypt_gcm_with_aad(.., b"")` 可解开且明文一致
    #[test]
    fn test_gcm_with_aad_empty_decrypts_no_aad_ciphertext() {
        let key = aad_test_key();
        let iv: Vec<u8> = (0u8..12).collect();
        let plain = "无 aad 加密，空 aad 解密".as_bytes();

        let enc = encrypt_gcm_hex_with_iv(&key, plain, &iv).unwrap();
        assert_eq!(decrypt_gcm_with_aad(&key, &enc, b"").unwrap(), plain);
        assert_eq!(
            decrypt_gcm_from_hex_with_aad(&key, &enc, b"").unwrap(),
            plain
        );
        assert_eq!(
            decrypt_gcm_to_string_with_aad(&key, &enc, b"").unwrap(),
            "无 aad 加密，空 aad 解密"
        );

        // 反向：带空 aad 加密的密文，无 aad 入口也解得开
        let enc2 = encrypt_gcm_hex_iv_with_aad(&key, plain, &iv, b"").unwrap();
        assert_eq!(decrypt_gcm_from_hex(&key, &enc2).unwrap(), plain);
    }

    /// e) 字符串入口：`encrypt_gcm_string` / `decrypt_gcm_to_string` 在空 aad 下与 `_with_aad(.., b"")` 等价
    #[test]
    fn test_gcm_string_entries_equivalent_on_empty_aad() {
        let key = aad_test_key();
        let plain = "字符串入口 hello SM4-GCM";

        for to_base64 in [false, true] {
            let enc = encrypt_gcm_string(&key, plain, to_base64).unwrap();
            let enc_aad = encrypt_gcm_string_with_aad(&key, plain, b"", to_base64).unwrap();
            assert_eq!(enc.len(), enc_aad.len());
            if to_base64 {
                assert!(general_purpose::STANDARD.decode(&enc).is_ok());
            } else {
                assert!(encoding::is_hex(&enc));
            }

            // 四条交叉路径（无 aad / 空 aad × 加密 / 解密）明文都必须一致
            assert_eq!(decrypt_gcm_to_string(&key, &enc).unwrap(), plain);
            assert_eq!(
                decrypt_gcm_to_string_with_aad(&key, &enc, b"").unwrap(),
                plain
            );
            assert_eq!(decrypt_gcm_to_string(&key, &enc_aad).unwrap(), plain);
            assert_eq!(
                decrypt_gcm_to_string_with_aad(&key, &enc_aad, b"").unwrap(),
                plain
            );
        }

        // 非空 aad 时字符串入口仍按 aad 认证，跨空 aad 解密必须失败
        let enc_aad = encrypt_gcm_string_with_aad(&key, plain, b"aad-x", false).unwrap();
        assert!(decrypt_gcm_to_string(&key, &enc_aad).is_err());
        assert_eq!(
            decrypt_gcm_to_string_with_aad(&key, &enc_aad, b"aad-x").unwrap(),
            plain
        );
    }

    // Legacy ECB round-trip test removed. SM4-GCM is the only supported mode.

    // ========================
    // Legacy CBC / ECB（弃用接口）测试
    // 向量逐字取自 testcase/sm4-modes/vectors.json，8 语言必须一致
    // ========================

    const LEGACY_KEY_HEX: &str = "0123456789abcdeffedcba9876543210";
    const LEGACY_IV_HEX: &str = "000102030405060708090a0b0c0d0e0f";

    fn legacy_key() -> Vec<u8> {
        hex::decode(LEGACY_KEY_HEX).unwrap()
    }

    #[test]
    fn test_legacy_kat_vectors() {
        let key = legacy_key();
        let iv = hex::decode(LEGACY_IV_HEX).unwrap();
        let plain_block = hex::decode("0123456789abcdeffedcba9876543210").unwrap();

        // 1) ecb_16b：16 字节明文，PKCS#7 追加整块 0x10，首块即 GB/T 32907 附录 A 标准向量
        let ecb_16b = encrypt_ecb_hex(&key, &plain_block).unwrap();
        assert_eq!(
            ecb_16b,
            "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2"
        );
        assert!(ecb_16b.starts_with("681edf34d206965e86b3e94f536e4246"));

        // 2) cbc_16b：输出以 IV 开头，其后两个密文块
        let cbc_16b = encrypt_cbc_hex(&key, &plain_block, &iv).unwrap();
        assert_eq!(
            cbc_16b,
            "000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae"
        );
        assert!(cbc_16b.starts_with(LEGACY_IV_HEX));

        // 3) cbc_utf8：17 字节 UTF-8 明文 → 一个整块 + 一个 15 字节填充块
        let cbc_utf8_plain = "hello 国密 CBC";
        assert_eq!(
            hex::encode(cbc_utf8_plain.as_bytes()),
            "68656c6c6f20e59bbde5af8620434243"
        );
        let cbc_utf8 = encrypt_cbc_hex(&key, cbc_utf8_plain.as_bytes(), &iv).unwrap();
        assert_eq!(
            cbc_utf8,
            "000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299"
        );

        // 4) ecb_empty：空明文合法，恰好一个填充块
        let ecb_empty = encrypt_ecb_hex(&key, b"").unwrap();
        assert_eq!(ecb_empty, "002a8a4efa863ccad024ac0300bb40d2");

        // 向量同样可通过 decrypt 还原
        assert_eq!(decrypt_ecb(&key, &ecb_16b).unwrap(), plain_block);
        assert_eq!(decrypt_cbc(&key, &cbc_16b).unwrap(), plain_block);
        assert_eq!(
            decrypt_cbc_to_string(&key, &cbc_utf8).unwrap(),
            cbc_utf8_plain
        );
        assert_eq!(decrypt_ecb(&key, &ecb_empty).unwrap(), b"");
    }

    #[test]
    fn test_legacy_pkcs7_padding_boundaries() {
        let key = legacy_key();

        // 空明文、15、16、17 字节：密文块数必须是 floor(L/16)+1（16 的整数倍也补整块）
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33] {
            let plain = vec![0x5au8; len];
            let ecb_hex = encrypt_ecb_hex(&key, &plain).unwrap();
            assert_eq!(
                ecb_hex.len(),
                (len / 16 + 1) * 32,
                "ECB ciphertext block count wrong for len {}",
                len
            );
            assert_eq!(decrypt_ecb(&key, &ecb_hex).unwrap(), plain);

            let iv = hex::decode(LEGACY_IV_HEX).unwrap();
            let cbc_hex = encrypt_cbc_hex(&key, &plain, &iv).unwrap();
            assert_eq!(
                cbc_hex.len(),
                (32 + (len / 16) * 16) * 2,
                "CBC ciphertext block count wrong for len {}",
                len
            );
            assert_eq!(decrypt_cbc(&key, &cbc_hex).unwrap(), plain);
        }
    }

    #[test]
    fn test_legacy_roundtrip_bytes_and_text() {
        let key = legacy_key();
        let plain = "Hello, 这是国密 SM4 CBC/ECB 测试数据";

        // 字符串进、字符串出（CBC / ECB 只有 Hex 一条编码路径）
        let cbc = encrypt_cbc_string(&key, plain).unwrap();
        assert!(encoding::is_hex(&cbc));
        assert_eq!(decrypt_cbc_to_string(&key, &cbc).unwrap(), plain);

        let ecb = encrypt_ecb_string(&key, plain).unwrap();
        assert!(encoding::is_hex(&ecb));
        assert_eq!(decrypt_ecb_to_string(&key, &ecb).unwrap(), plain);

        // 字节接口
        let cbc_bytes = encrypt_cbc(&key, plain.as_bytes()).unwrap();
        assert_eq!(decrypt_cbc(&key, &cbc_bytes).unwrap(), plain.as_bytes());
        let ecb_bytes = encrypt_ecb(&key, plain.as_bytes()).unwrap();
        assert_eq!(decrypt_ecb(&key, &ecb_bytes).unwrap(), plain.as_bytes());

        // ECB 是确定性输出：同一 key + 明文 → 同一密文
        let a = encrypt_ecb(&key, plain.as_bytes()).unwrap();
        let b = encrypt_ecb(&key, plain.as_bytes()).unwrap();
        assert_eq!(a, b);
    }

    /// 解密端不再自动识别 Base64 / 也不再对非法 hex 兜底：CBC / ECB 只有 Hex 一条解码路径。
    #[test]
    fn test_legacy_decrypt_is_hex_only() {
        let key = legacy_key();
        let iv = hex::decode(LEGACY_IV_HEX).unwrap();
        let plain = b"hex only, no base64 fallback";

        // CBC：同一份字节串的 Base64 编码必须被拒绝（旧实现会自动识别并解出明文）
        let cbc_hex = encrypt_cbc_with_iv(&key, plain, &iv).unwrap();
        let cbc_bytes = hex::decode(&cbc_hex).unwrap();
        let cbc_b64 = general_purpose::STANDARD.encode(&cbc_bytes);
        assert!(!encoding::is_hex(&cbc_b64));
        assert!(
            decrypt_cbc(&key, &cbc_b64).is_err(),
            "decrypt_cbc must reject Base64 input: no auto-detection any more"
        );
        assert!(decrypt_cbc_to_string(&key, &cbc_b64).is_err());
        // 同一份字节串用 Hex 表达仍可正常解出，证明拒绝的原因是编码而非数据
        assert_eq!(decrypt_cbc(&key, &cbc_hex).unwrap(), plain.to_vec());

        // CBC：非法 hex 字符必须被拒绝
        assert!(decrypt_cbc(&key, &format!("{}zz", LEGACY_IV_HEX)).is_err());
        assert!(decrypt_cbc(&key, "not-a-hex-string").is_err());
        assert!(decrypt_cbc(&key, "0g0102030405060708090a0b0c0d0e0f").is_err());
        // 奇数长度 hex 也不是合法 hex
        assert!(decrypt_cbc(&key, "000102030405060708090a0b0c0d0e0f0").is_err());

        // ECB：Base64 与非法 hex 同样必须被拒绝
        let ecb_hex = encrypt_ecb(&key, plain).unwrap();
        let ecb_bytes = hex::decode(&ecb_hex).unwrap();
        let ecb_b64 = general_purpose::STANDARD.encode(&ecb_bytes);
        assert!(!encoding::is_hex(&ecb_b64));
        assert!(
            decrypt_ecb(&key, &ecb_b64).is_err(),
            "decrypt_ecb must reject Base64 input: no auto-detection any more"
        );
        assert!(decrypt_ecb_to_string(&key, &ecb_b64).is_err());
        assert_eq!(decrypt_ecb(&key, &ecb_hex).unwrap(), plain.to_vec());
        assert!(decrypt_ecb(&key, "zz00112233445566778899aabbccddeeff").is_err());
        assert!(decrypt_ecb(&key, "!!").is_err());
    }

    #[test]
    fn test_legacy_negative_cases() {
        let key = legacy_key();

        // 1) ecb_bad_padding：末字节 0xd3 不是合法填充，必须报错且不返回数据
        let bad_padding = "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3";
        assert!(
            decrypt_ecb(&key, bad_padding).is_err(),
            "invalid PKCS#7 padding must be rejected"
        );

        // 2) cbc_short：密文短于 IV + 一个块
        assert!(decrypt_cbc(&key, "00112233").is_err());
        // 长度不是 (16 + 16k) 的其它非法形态
        assert!(decrypt_cbc(&key, "00112233445566778899aabbccddeeff").is_err());
        assert!(decrypt_cbc(&key, "00112233445566778899aabbccddeeff0011223344556677").is_err());

        // ECB 长度非法（0 字节 / 非块整数倍）
        assert!(decrypt_ecb(&key, "").is_err());
        assert!(decrypt_ecb(&key, "00112233445566778899aabbccddee").is_err());

        // 3) key_bad_hex："zz" 连 hex 都不是，密钥解析阶段即失败
        assert!(hex::decode("zz").is_err());

        // key 长度非法：不足 16 字节 / 超过 16 字节都必须报错，绝不填充或截断
        let short_key = hex::decode("00112233").unwrap();
        assert!(encrypt_ecb(&short_key, b"0123456789abcdeffedcba9876543210").is_err());
        assert!(decrypt_ecb(&short_key, bad_padding).is_err());
        assert!(encrypt_cbc(&short_key, b"data").is_err());
        assert!(decrypt_cbc(&short_key, "00112233").is_err());

        let long_key = vec![0u8; 32];
        assert!(encrypt_ecb(&long_key, b"data").is_err());
        assert!(encrypt_cbc(&long_key, b"data").is_err());

        // IV 长度非法（CBC 显式传入时）：文案必须指明 IV 与 16 字节
        for bad_len in [0usize, 15, 17, 32] {
            let bad_iv = vec![0u8; bad_len];
            let err = encrypt_cbc_with_iv(&key, b"data", &bad_iv).unwrap_err();
            assert!(err.contains("IV"), "IV error message must mention IV: {}", err);
            assert!(
                err.contains("16"),
                "IV error message must mention 16 bytes: {}",
                err
            );
            assert!(encrypt_cbc_hex(&key, b"data", &bad_iv).is_err());
        }
    }

    #[test]
    fn test_legacy_random_iv_differs_but_both_decrypt() {
        let key = legacy_key();
        let plain = "随机 IV：两次密文必须不同，但都能还原明文";

        let first = encrypt_cbc_string(&key, plain).unwrap();
        let second = encrypt_cbc_string(&key, plain).unwrap();
        assert_ne!(first, second, "random IV should make ciphertexts differ");

        // 前 32 个 hex 字符是 IV，也应不同（概率上必然不同）
        assert_ne!(&first[..32], &second[..32]);

        assert_eq!(decrypt_cbc_to_string(&key, &first).unwrap(), plain);
        assert_eq!(decrypt_cbc_to_string(&key, &second).unwrap(), plain);

        // 生成的 IV 是 16 字节，且可显式复用
        let iv = generate_cbc_iv();
        assert_eq!(iv.len(), 16);
        let a = encrypt_cbc_hex(&key, plain.as_bytes(), &iv).unwrap();
        let b = encrypt_cbc_hex(&key, plain.as_bytes(), &iv).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn test_legacy_random_lengths_roundtrip() {
        use rand::Rng;
        let key = legacy_key();
        let iv = hex::decode(LEGACY_IV_HEX).unwrap();
        let mut rng = rand::thread_rng();

        for _ in 0..100 {
            let len = rng.gen_range(0..99); // 0..=98 覆盖空明文与各填充余数
            let plain: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();

            let ecb_hex = encrypt_ecb_hex(&key, &plain).unwrap();
            assert_eq!(decrypt_ecb(&key, &ecb_hex).unwrap(), plain);

            let cbc_hex = encrypt_cbc_hex(&key, &plain, &iv).unwrap();
            assert_eq!(decrypt_cbc(&key, &cbc_hex).unwrap(), plain);
        }
    }
}
