//! crossmool 1.5.0 cross-language interop probe (Rust side).
//!
//! Usage:
//!   probe <out.json>          # produce a reference vector file
//!   probe verify <ref.json>   # verify a reference file, print a JSON report
//!   probe                     # print the produced vector to stdout
//!
//! JSON is hand-rolled: the schema is tiny and the probe must not drag serde
//! (or any other third-party crate) into the interop harness.
//! Exit code 0 means success.

use std::process::ExitCode;

use crossmool::{encoding, sm2, sm3, sm4};

const MSG: &str = "Hello, 这是跨语言国密互通性测试数据";

const SM2_ENC_PRIV: &str = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03";
const SM2_ENC_PUB: &str = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356";
const SM2_SIG_PRIV: &str = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
const SM2_SIG_PUB: &str = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";
const SM4_KEY_HEX: &str = "0123456789abcdeffedcba9876543210";
const SM4_IV_HEX: &str = "000102030405060708090a0b";
/// 16-byte IV for the 1.6.0 deprecated SM4-CBC compatibility vectors.
const SM4_CBC_IV_HEX: &str = "000102030405060708090a0b0c0d0e0f";
const HMAC_KEY_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
/// 1.8.0 SM4-GCM AAD fixtures: ASCII `order-id:1001`, plus the same AAD with its
/// last hex digit bumped (`order-id:1002`) for the mismatch checkpoints.
const SM4_AAD_HEX: &str = "6f726465722d69643a31303031";
const SM4_AAD_WRONG_HEX: &str = "6f726465722d69643a31303032";

/// 1.8.0 residual fixtures (NEW-CHECKPOINTS.md §1/§2): the long payload is the
/// rising range 0x00..0xFF (256 bytes) plus a 44-byte ASCII run, so exactly 300
/// bytes / 600 hex chars under a fixed SM4-GCM key and IV.
const PAYLOAD_300_ASCII: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
/// Raw private scalars for the upper-bound contract: n-1 can never sign (1+d is
/// not invertible mod n), n-2 is the positive control.
const PRIV_SCALAR_NM1: &str = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
const PRIV_SCALAR_NM2: &str = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121";

/// The 300-byte payload: the rising 0x00..0xFF range plus the ASCII run.
fn payload_300() -> Vec<u8> {
    let mut out: Vec<u8> = (0..=255u8).collect();
    out.extend_from_slice(PAYLOAD_300_ASCII.as_bytes());
    assert_eq!(out.len(), 300, "payload_300 must be exactly 300 bytes");
    out
}

/// Empty plaintext must be rejected by the encryption entry points.
const EMPTY_PT_ERR: &str = "plaintext must not be empty";

// ==========================================================================
// Minimal JSON value / parser / writer
// ==========================================================================

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// Read a nested string field, e.g. `get_str(&root, &["sm3", "digest_hex"])`.
    fn get_str(&self, path: &[&str]) -> Option<&str> {
        let mut node = self;
        for key in path {
            node = node.get(key)?;
        }
        match node {
            Json::Str(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Read a nested boolean field, e.g. `get_bool(&root, &["sm4_aad", "flag"])`.
    fn get_bool(&self, path: &[&str]) -> Option<bool> {
        let mut node = self;
        for key in path {
            node = node.get(key)?;
        }
        match node {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn to_pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        let pad = "  ".repeat(indent);
        let inner_pad = "  ".repeat(indent + 1);
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Json::Num(value) => out.push_str(&format!("{value}")),
            Json::Str(text) => write_json_string(out, text),
            Json::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    out.push_str(&inner_pad);
                    item.write_pretty(out, indent + 1);
                    if index + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push(']');
            }
            Json::Obj(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (index, (key, value)) in fields.iter().enumerate() {
                    out.push_str(&inner_pad);
                    write_json_string(out, key);
                    out.push_str(": ");
                    value.write_pretty(out, indent + 1);
                    if index + 1 < fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push('}');
            }
        }
    }
}

fn write_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        // Tolerate a UTF-8 BOM: hand-edited reference files sometimes carry one.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut parser = JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("json: trailing data at offset {}", parser.pos));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.bytes.get(self.pos),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!(
                "json: expected '{}' at offset {}",
                byte as char, self.pos
            ))
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!(
                "json: unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
            None => Err("json: unexpected end of input".into()),
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), String> {
        let end = self.pos + literal.len();
        if self.bytes.get(self.pos..end) == Some(literal.as_bytes()) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!(
                "json: expected '{}' at offset {}",
                literal, self.pos
            ))
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'-') | Some(b'+') | Some(b'.') | Some(b'e') | Some(b'E') | Some(b'0'..=b'9')
        ) {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("json: invalid number utf8: {e}"))?;
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|e| format!("json: invalid number '{}': {}", text, e))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err("json: unterminated string".into()),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let escape = self
                        .peek()
                        .ok_or_else(|| "json: truncated escape".to_string())?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            // Surrogate pairs: combine when a low surrogate follows.
                            if (0xd800..0xdc00).contains(&code) {
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if (0xdc00..0xe000).contains(&low) {
                                        let combined =
                                            0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                        out.push(char::from_u32(combined).unwrap_or('\u{fffd}'));
                                        continue;
                                    }
                                    out.push('\u{fffd}');
                                    out.push(char::from_u32(low).unwrap_or('\u{fffd}'));
                                    continue;
                                }
                                out.push('\u{fffd}');
                            } else {
                                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                            }
                        }
                        other => {
                            return Err(format!("json: unsupported escape '\\{}'", other as char))
                        }
                    }
                }
                Some(_) => {
                    // Copy one UTF-8 scalar verbatim.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|e| format!("json: invalid utf8 in string: {e}"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "json: unexpected end of string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("json: truncated \\u escape".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|e| format!("json: invalid \\u escape: {e}"))?;
        let value =
            u32::from_str_radix(text, 16).map_err(|e| format!("json: invalid \\u escape: {e}"))?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("json: expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(fields));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                _ => return Err(format!("json: expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

fn json_str(value: impl Into<String>) -> Json {
    Json::Str(value.into())
}

fn json_bool(value: bool) -> Json {
    Json::Bool(value)
}

/// Small helper to build an object literal in field order.
fn json_obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

// ==========================================================================
// Vector production
// ==========================================================================

struct Vectors {
    sm3_digest_hex: String,
    sm3_hmac_hex: String,
    sm2_cipher_hex: String,
    sm2_signature_hex: String,
    sm2_es_cipher_hex: String,
    sm2_es_signature_hex: String,
    sm4_cipher_hex: String,
    // 1.7.0: Base64 transport form of the same record, plus the HMAC-SM3 of the
    // empty message (RFC 2104 allows it; all eight languages must agree).
    sm4_cipher_b64: String,
    sm3_hmac_empty_hex: String,
    // 1.6.0 deprecated compat modes.
    sm4_cbc_hex: String,
    sm4_ecb_hex: String,
    // 1.8.0 SM4-GCM with optional AAD: the AAD is authenticated by the tag and
    // never carried on the wire, so it is echoed as a shared parameter.
    sm4_aad_cipher_hex: String,
    sm4_aad_cipher_no_aad_hex: String,
    sm4_aad_cipher_empty_aad_hex: String,
    sm4_aad_mismatch_rejected: bool,
    // 1.8.0 residual sections: the long deterministic payload, the bare 64-byte
    // SM2 public key and the raw private-scalar upper bound.
    payload_300_hex: String,
    payload_300_cipher_hex: String,
    payload_300_cipher_b64: String,
    payload_300_decrypt_hex: String,
    raw_pub_64_hex: String,
    raw_pub64_cipher_hex: String,
    raw_pub64_sig_hex: String,
    raw_pub64_self_ok: bool,
    scalar_nm1_rejected: bool,
    scalar_nm1_error: String,
    scalar_nm1_nm2_accepted: bool,
}

fn produce() -> Result<Vectors, String> {
    let msg = MSG.as_bytes();
    let hmac_key = encoding::from_hex(HMAC_KEY_HEX).map_err(|e| format!("hmac key hex: {e:?}"))?;
    let sm4_key = encoding::from_hex(SM4_KEY_HEX).map_err(|e| format!("sm4 key hex: {e:?}"))?;
    let sm4_iv = encoding::from_hex(SM4_IV_HEX).map_err(|e| format!("sm4 iv hex: {e:?}"))?;

    let sm3_digest_hex = sm3::digest_hex(msg);
    let sm3_hmac_hex = sm3::hmac_hex(&hmac_key, msg);

    let sm2_cipher_hex = sm2::encrypt_with_raw_public_key_hex(SM2_ENC_PUB, msg)?;

    let sm2_signature_hex = {
        let sig_priv =
            encoding::from_hex(SM2_SIG_PRIV).map_err(|e| format!("sig priv hex: {e:?}"))?;
        let der = sm2::sign_bytes_der(&sig_priv, msg)?;
        encoding::to_hex(&der)
    };

    let (sm2_es_cipher_hex, sm2_es_signature_hex) =
        sm2::encrypt_sign_with_raw_keys(SM2_ENC_PUB, SM2_SIG_PRIV, msg)?;

    let sm4_cipher_hex = sm4::encrypt_gcm_hex_with_iv(&sm4_key, msg, &sm4_iv)?;
    // 1.7.0: identical bytes, Base64 transport encoding.
    let sm4_cipher_b64 = sm4::encrypt_gcm_base64_with_iv(&sm4_key, msg, &sm4_iv)?;
    // 1.7.0: HMAC-SM3 over the empty message must match every peer.
    let sm3_hmac_empty_hex = sm3::hmac_hex(&hmac_key, b"");

    // 1.6.0 deprecated compat modes (legacy interop only). Fixed 16-byte IV so the
    // emitted record reproduces, and a local round-trip so a broken build fails
    // here instead of poisoning the whole interop matrix.
    let sm4_cbc_key = sm4_key.clone();
    let sm4_cbc_iv = encoding::from_hex(SM4_CBC_IV_HEX)
        .map_err(|e| format!("sm4 cbc iv hex: {e:?}"))?;
    #[allow(deprecated)]
    let sm4_cbc_hex = {
        let hex = sm4::encrypt_cbc_hex(&sm4_key, msg, &sm4_cbc_iv)?;
        let back = sm4::decrypt_cbc(&sm4_cbc_key, &hex)?;
        if back != msg {
            return Err("SM4-CBC round-trip mismatch".to_string());
        }
        hex
    };
    #[allow(deprecated)]
    let sm4_ecb_hex = {
        let hex = sm4::encrypt_ecb_hex(&sm4_key, msg)?;
        let back = sm4::decrypt_ecb(&sm4_key, &hex)?;
        if back != msg {
            return Err("SM4-ECB round-trip mismatch".to_string());
        }
        hex
    };

    // 1.8.0 SM4-GCM with optional AAD. Same message, key and IV as `sm4`, so
    // cipher_hex must agree with every other implementation. An AAD-bound record
    // must reject a wrong and an empty AAD, and an explicit empty AAD must
    // reproduce the pre-AAD ciphertext byte for byte.
    let aad = encoding::from_hex(SM4_AAD_HEX).map_err(|e| format!("sm4 aad hex: {e:?}"))?;
    let aad_wrong =
        encoding::from_hex(SM4_AAD_WRONG_HEX).map_err(|e| format!("sm4 wrong aad hex: {e:?}"))?;
    let sm4_aad_cipher_hex = sm4::encrypt_gcm_hex_iv_with_aad(&sm4_key, msg, &sm4_iv, &aad)?;
    let sm4_aad_cipher_no_aad_hex = sm4::encrypt_gcm_hex_with_iv(&sm4_key, msg, &sm4_iv)?;
    let sm4_aad_cipher_empty_aad_hex =
        sm4::encrypt_gcm_hex_iv_with_aad(&sm4_key, msg, &sm4_iv, &[])?;
    if sm4_aad_cipher_empty_aad_hex != sm4_aad_cipher_no_aad_hex {
        return Err("SM4-GCM: an empty AAD changed the ciphertext".to_string());
    }
    if sm4::decrypt_gcm_from_hex_with_aad(&sm4_key, &sm4_aad_cipher_hex, &aad)? != msg {
        return Err("SM4-GCM AAD round-trip mismatch".to_string());
    }
    for bad_aad in [aad_wrong.as_slice(), &[]] {
        if sm4::decrypt_gcm_from_hex_with_aad(&sm4_key, &sm4_aad_cipher_hex, bad_aad).is_ok() {
            return Err("SM4-GCM: an AAD mismatch was accepted".to_string());
        }
    }
    let sm4_aad_mismatch_rejected = true;

    // 1.8.0 residual sections (NEW-CHECKPOINTS.md §1/§2). Every value is a real
    // call: the long payload is encrypted and decrypted back, the bare 64-byte
    // public key is imported for both encryption and signature verification, and
    // the scalar bounds are exercised by actually trying to sign with n-1 / n-2.
    let payload = payload_300();
    let payload_300_hex = encoding::to_hex(&payload);
    let payload_300_cipher_hex = sm4::encrypt_gcm_hex_with_iv(&sm4_key, &payload, &sm4_iv)?;
    let payload_300_cipher_b64 = sm4::encrypt_gcm_base64_with_iv(&sm4_key, &payload, &sm4_iv)?;
    let payload_300_decrypt_hex = encoding::to_hex(&sm4::decrypt_gcm_from_hex(
        &sm4_key,
        &payload_300_cipher_hex,
    )?);
    if payload_300_decrypt_hex != payload_300_hex {
        return Err("payload_300 self-check: decrypted plaintext mismatch".to_string());
    }

    let raw_pub_64_hex = SM2_ENC_PUB[2..].to_string();
    let raw_pub64_cipher_hex = sm2::encrypt_with_raw_public_key_hex(&raw_pub_64_hex, msg)?;
    let raw_pub64_sig_hex = {
        let enc_priv =
            encoding::from_hex(SM2_ENC_PRIV).map_err(|e| format!("enc priv hex: {e:?}"))?;
        encoding::to_hex(&sm2::sign_bytes_der(&enc_priv, msg)?)
    };
    let raw_pub64_self_ok = {
        let pub_bytes =
            encoding::from_hex(&raw_pub_64_hex).map_err(|e| format!("raw pub hex: {e:?}"))?;
        let sig_bytes =
            encoding::from_hex(&raw_pub64_sig_hex).map_err(|e| format!("raw sig hex: {e:?}"))?;
        let decrypted = sm2::decrypt_with_raw_private_key_hex(SM2_ENC_PRIV, &raw_pub64_cipher_hex)?;
        decrypted == msg && sm2::verify_bytes_der(&pub_bytes, msg, &sig_bytes)? == true
    };

    let priv_nm1 =
        encoding::from_hex(PRIV_SCALAR_NM1).map_err(|e| format!("nm1 scalar hex: {e:?}"))?;
    let priv_nm2 =
        encoding::from_hex(PRIV_SCALAR_NM2).map_err(|e| format!("nm2 scalar hex: {e:?}"))?;
    let (scalar_nm1_rejected, scalar_nm1_error) = match sm2::sign_bytes_der(&priv_nm1, msg) {
        Ok(_) => (false, String::new()),
        Err(err) => (true, err),
    };
    let scalar_nm1_nm2_accepted = sm2::sign_bytes_der(&priv_nm2, msg).is_ok();

    Ok(Vectors {
        sm3_digest_hex,
        sm3_hmac_hex,
        sm2_cipher_hex,
        sm2_signature_hex,
        sm2_es_cipher_hex,
        sm2_es_signature_hex,
        sm4_cipher_hex,
        sm4_cipher_b64,
        sm3_hmac_empty_hex,
        sm4_cbc_hex,
        sm4_ecb_hex,
        sm4_aad_cipher_hex,
        sm4_aad_cipher_no_aad_hex,
        sm4_aad_cipher_empty_aad_hex,
        sm4_aad_mismatch_rejected,
        payload_300_hex,
        payload_300_cipher_hex,
        payload_300_cipher_b64,
        payload_300_decrypt_hex,
        raw_pub_64_hex,
        raw_pub64_cipher_hex,
        raw_pub64_sig_hex,
        raw_pub64_self_ok,
        scalar_nm1_rejected,
        scalar_nm1_error,
        scalar_nm1_nm2_accepted,
    })
}

fn vectors_json(vectors: &Vectors) -> Json {
    json_obj(vec![
        (
            "meta",
            json_obj(vec![
                ("lang", json_str("rust")),
                ("version", json_str("1.10.0")),
            ]),
        ),
        (
            "sm3",
            json_obj(vec![("digest_hex", json_str(&vectors.sm3_digest_hex))]),
        ),
        (
            "sm3_hmac",
            json_obj(vec![("hmac_hex", json_str(&vectors.sm3_hmac_hex))]),
        ),
        (
            "sm2_encrypt",
            json_obj(vec![("cipher_hex", json_str(&vectors.sm2_cipher_hex))]),
        ),
        (
            "sm2_sign",
            json_obj(vec![(
                "signature_hex",
                json_str(&vectors.sm2_signature_hex),
            )]),
        ),
        (
            "sm2_encrypt_sign",
            json_obj(vec![
                ("cipher_hex", json_str(&vectors.sm2_es_cipher_hex)),
                ("signature_hex", json_str(&vectors.sm2_es_signature_hex)),
            ]),
        ),
        (
            "sm4",
            json_obj(vec![
                ("key_hex", json_str(SM4_KEY_HEX)),
                ("cipher_hex", json_str(&vectors.sm4_cipher_hex)),
            ]),
        ),
        (
            "sm4_base64",
            json_obj(vec![
                ("key_hex", json_str(SM4_KEY_HEX)),
                ("cipher_b64", json_str(&vectors.sm4_cipher_b64)),
            ]),
        ),
        (
            "sm3_hmac_empty",
            json_obj(vec![(
                "hmac_hex",
                json_str(&vectors.sm3_hmac_empty_hex),
            )]),
        ),
        // 1.6.0 deprecated compat modes.
        (
            "sm4_cbc",
            json_obj(vec![
                ("key_hex", json_str(SM4_KEY_HEX)),
                ("iv_hex", json_str(SM4_CBC_IV_HEX)),
                ("cipher_hex", json_str(&vectors.sm4_cbc_hex)),
            ]),
        ),
        (
            "sm4_ecb",
            json_obj(vec![
                ("key_hex", json_str(SM4_KEY_HEX)),
                ("cipher_hex", json_str(&vectors.sm4_ecb_hex)),
            ]),
        ),
        (
            "sm4_aad",
            json_obj(vec![
                ("key_hex", json_str(SM4_KEY_HEX)),
                ("iv_hex", json_str(SM4_IV_HEX)),
                ("aad_hex", json_str(SM4_AAD_HEX)),
                ("cipher_hex", json_str(&vectors.sm4_aad_cipher_hex)),
                (
                    "cipher_hex_no_aad",
                    json_str(&vectors.sm4_aad_cipher_no_aad_hex),
                ),
                (
                    "cipher_hex_empty_aad",
                    json_str(&vectors.sm4_aad_cipher_empty_aad_hex),
                ),
                (
                    "aad_mismatch_rejected",
                    json_bool(vectors.sm4_aad_mismatch_rejected),
                ),
            ]),
        ),
        // 1.8.0 residual sections.
        (
            "payload_300",
            json_obj(vec![
                ("payload_hex", json_str(&vectors.payload_300_hex)),
                ("cipher_hex", json_str(&vectors.payload_300_cipher_hex)),
                ("cipher_b64", json_str(&vectors.payload_300_cipher_b64)),
                ("decrypt_hex", json_str(&vectors.payload_300_decrypt_hex)),
            ]),
        ),
        (
            "raw_pub_64",
            json_obj(vec![
                ("pub_hex", json_str(&vectors.raw_pub_64_hex)),
                ("cipher_hex", json_str(&vectors.raw_pub64_cipher_hex)),
                ("sig_hex", json_str(&vectors.raw_pub64_sig_hex)),
                ("self_ok", json_bool(vectors.raw_pub64_self_ok)),
            ]),
        ),
        (
            "scalar_nm1",
            json_obj(vec![
                ("priv_hex", json_str(PRIV_SCALAR_NM1)),
                ("rejected", json_bool(vectors.scalar_nm1_rejected)),
                ("error", json_str(&vectors.scalar_nm1_error)),
                ("nm2_accepted", json_bool(vectors.scalar_nm1_nm2_accepted)),
            ]),
        ),
    ])
}

// ==========================================================================
// Verification
// ==========================================================================

fn verify(path: &str) -> (Json, bool) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            let report = json_obj(vec![
                (
                    "problems",
                    Json::Arr(vec![json_str(format!("cannot read {path}: {err}"))]),
                ),
                ("ok", json_bool(false)),
            ]);
            return (report, false);
        }
    };
    let root = match JsonParser::parse(&text) {
        Ok(root) => root,
        Err(err) => {
            let report = json_obj(vec![
                ("problems", Json::Arr(vec![json_str(err)])),
                ("ok", json_bool(false)),
            ]);
            return (report, false);
        }
    };

    let mut problems: Vec<Json> = Vec::new();
    let msg = MSG.as_bytes();

    // Fetch a required reference field, recording a problem when it is absent.
    let mut field = |object: &str, key: &str| -> Option<String> {
        match root.get_str(&[object, key]) {
            Some(value) if !value.is_empty() => Some(value.to_string()),
            _ => {
                problems.push(json_str(format!(
                    "reference field {object}.{key} is missing or empty"
                )));
                None
            }
        }
    };

    let sm3_want = field("sm3", "digest_hex");
    let hmac_want = field("sm3_hmac", "hmac_hex");
    let enc_want = field("sm2_encrypt", "cipher_hex");
    let sig_want = field("sm2_sign", "signature_hex");
    let es_cipher_want = field("sm2_encrypt_sign", "cipher_hex");
    let es_sig_want = field("sm2_encrypt_sign", "signature_hex");
    let sm4_want = field("sm4", "cipher_hex");
    // `sm4.key_hex` is part of the schema; a mismatch would silently pass otherwise.
    let sm4_key_want = field("sm4", "key_hex");
    // 1.6.0 legacy-mode fields must be read here: the ield closure borrows
    // problems mutably, so no lookup may happen after the first push.
    let cbc_want = field("sm4_cbc", "cipher_hex");
    let ecb_want = field("sm4_ecb", "cipher_hex");
    // 1.7.0 fields, read here for the same borrow reason.
    let hmac_empty_want = field("sm3_hmac_empty", "hmac_hex");
    let sm4_b64_want = field("sm4_base64", "cipher_b64");
    let sm4_b64_key_want = field("sm4_base64", "key_hex");
    // 1.8.0 SM4-GCM AAD fields.
    let aad_cipher_want = field("sm4_aad", "cipher_hex");
    let aad_hex_want = field("sm4_aad", "aad_hex");
    let aad_no_aad_want = field("sm4_aad", "cipher_hex_no_aad");
    let aad_empty_aad_want = field("sm4_aad", "cipher_hex_empty_aad");
    let aad_mismatch_rejected_want = root.get_bool(&["sm4_aad", "aad_mismatch_rejected"]);
    // 1.8.0 residual fields (read with root.get_str so the `field` closure's
    // problems borrow stays untouched; absence is reported per checkpoint).
    let payload_hex_want = root
        .get_str(&["payload_300", "payload_hex"])
        .map(str::to_string);
    let payload_cipher_hex_want = root
        .get_str(&["payload_300", "cipher_hex"])
        .map(str::to_string);
    let payload_cipher_b64_want = root
        .get_str(&["payload_300", "cipher_b64"])
        .map(str::to_string);
    let raw_pub_hex_want = root
        .get_str(&["raw_pub_64", "pub_hex"])
        .map(str::to_string);
    let raw_pub_cipher_hex_want = root
        .get_str(&["raw_pub_64", "cipher_hex"])
        .map(str::to_string);
    let raw_pub_sig_hex_want = root
        .get_str(&["raw_pub_64", "sig_hex"])
        .map(str::to_string);
    let scalar_rejected_want = root.get_bool(&["scalar_nm1", "rejected"]);
    let scalar_nm2_want = root.get_bool(&["scalar_nm1", "nm2_accepted"]);

    if let Some(key) = &sm4_key_want {
        if key.to_lowercase() != SM4_KEY_HEX {
            problems.push(json_str(format!(
                "reference sm4.key_hex is {key} but the fixed vector key is {SM4_KEY_HEX}"
            )));
        }
    }

    let sm3_ref_ok = match &sm3_want {
        Some(want) => {
            let ok = *want == sm3::digest_hex(msg);
            if !ok {
                problems.push(json_str("sm3 digest mismatch against reference"));
            }
            ok
        }
        None => false,
    };

    let sm3_hmac_ref_ok = match &hmac_want {
        Some(want) => {
            let key = encoding::from_hex(HMAC_KEY_HEX).unwrap_or_default();
            let ok = *want == sm3::hmac_hex(&key, msg);
            if !ok {
                problems.push(json_str("hmac-sm3 mismatch against reference"));
            }
            ok
        }
        None => false,
    };

    let sm2_dec_ok = match &enc_want {
        Some(cipher_hex) => match sm2::decrypt_with_raw_private_key_hex(SM2_ENC_PRIV, cipher_hex) {
            Ok(plain) => {
                let ok = plain == msg;
                if !ok {
                    problems.push(json_str("decrypted reference sm2 ciphertext mismatch"));
                }
                ok
            }
            Err(err) => {
                problems.push(json_str(format!(
                    "decrypt reference sm2_encrypt ciphertext failed: {err}"
                )));
                false
            }
        },
        None => false,
    };

    let sm2_ver_ok = match &sig_want {
        Some(signature_hex) => verify_hex_signature(msg, signature_hex, &mut problems),
        None => false,
    };

    let sm2_esvd_ok = match (&es_cipher_want, &es_sig_want) {
        (Some(cipher_hex), Some(signature_hex)) => {
            // The signature covers the ciphertext's lowercase hex TEXT, not bytes.
            let sig_ok = verify_hex_signature(cipher_hex.as_bytes(), signature_hex, &mut problems);
            let dec_ok = match sm2::verify_decrypt_with_raw_keys(
                SM2_SIG_PUB,
                SM2_ENC_PRIV,
                cipher_hex,
                signature_hex,
            ) {
                Ok(plain) => {
                    if plain.as_bytes() != msg {
                        problems.push(json_str(
                            "verify_decrypt on reference sm2_encrypt_sign returned wrong plaintext",
                        ));
                        false
                    } else {
                        true
                    }
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "verify_decrypt on reference sm2_encrypt_sign failed: {err}"
                    )));
                    false
                }
            };
            sig_ok && dec_ok
        }
        _ => false,
    };

    let sm4_dec_ok = match &sm4_want {
        Some(cipher_hex) => {
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match sm4::decrypt_gcm_from_hex(&key, cipher_hex) {
                Ok(plain) => {
                    let ok = plain == msg;
                    if !ok {
                        problems.push(json_str("decrypted reference sm4 ciphertext mismatch"));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference sm4 ciphertext failed: {err}"
                    )));
                    false
                }
            }
        }
        None => false,
    };

    // 1.6.0 deprecated compat modes: a peer's legacy record is the only thing that
    // matters, since callers would otherwise ship unreadable data to the old system.
    #[allow(deprecated)]
    let sm4_cbc_dec_ok = match &cbc_want {
        Some(cipher_hex) => {
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match sm4::decrypt_cbc(&key, cipher_hex) {
                Ok(plain) => {
                    let ok = plain == msg;
                    if !ok {
                        problems.push(json_str("decrypted reference sm4_cbc ciphertext mismatch"));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference sm4_cbc ciphertext failed: {err}"
                    )));
                    false
                }
            }
        }
        None => false,
    };

    #[allow(deprecated)]
    let sm4_ecb_dec_ok = match &ecb_want {
        Some(cipher_hex) => {
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match sm4::decrypt_ecb(&key, cipher_hex) {
                Ok(plain) => {
                    let ok = plain == msg;
                    if !ok {
                        problems.push(json_str("decrypted reference sm4_ecb ciphertext mismatch"));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference sm4_ecb ciphertext failed: {err}"
                    )));
                    false
                }
            }
        }
        None => false,
    };

    // 1.7.0 checkpoints.
    let hmac_empty_ok = match &hmac_empty_want {
        Some(want) => {
            let key = encoding::from_hex(HMAC_KEY_HEX).unwrap_or_default();
            let ok = want.to_lowercase() == sm3::hmac_hex(&key, b"").to_lowercase();
            if !ok {
                problems.push(json_str("empty-message hmac-sm3 mismatch against reference"));
            }
            ok
        }
        None => false,
    };

    if let Some(key) = &sm4_b64_key_want {
        if key.to_lowercase() != SM4_KEY_HEX {
            problems.push(json_str(format!(
                "reference sm4_base64.key_hex is {key} but the fixed vector key is {SM4_KEY_HEX}"
            )));
        }
    }

    let sm4_b64_dec_ok = match &sm4_b64_want {
        Some(cipher_b64) => {
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match sm4::decrypt_gcm_base64(&key, cipher_b64) {
                Ok(plain) => {
                    let ok = plain == msg;
                    if !ok {
                        problems.push(json_str(
                            "decrypted reference sm4_base64 ciphertext mismatch",
                        ));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference sm4_base64 ciphertext failed: {err}"
                    )));
                    false
                }
            }
        }
        None => false,
    };

    // 1.8.0 SM4-GCM AAD checkpoints: decrypt the producer's AAD-bound record with
    // the producer's own AAD, require an explicit empty AAD to be wire-identical to
    // no AAD, and require both a wrong AAD and an empty AAD to fail on that record.
    let mut gcm_aad_kv_ok = match (&aad_cipher_want, &aad_hex_want) {
        (Some(cipher_hex), Some(aad_hex)) => {
            if aad_hex.to_lowercase() != SM4_AAD_HEX {
                problems.push(json_str(
                    "reference sm4_aad.aad_hex is not the agreed fixed AAD",
                ));
            }
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match encoding::from_hex(aad_hex) {
                Err(err) => {
                    problems.push(json_str(format!(
                        "reference sm4_aad.aad_hex is not hex: {err}"
                    )));
                    false
                }
                Ok(aad) => match sm4::decrypt_gcm_from_hex_with_aad(&key, cipher_hex, &aad) {
                    Ok(plain) => {
                        let ok = plain == msg;
                        if !ok {
                            problems.push(json_str(
                                "decrypted reference sm4_aad ciphertext mismatch",
                            ));
                        }
                        ok
                    }
                    Err(err) => {
                        problems.push(json_str(format!(
                            "decrypt reference sm4_aad ciphertext failed: {err}"
                        )));
                        false
                    }
                },
            }
        }
        _ => false,
    };

    let mut gcm_aad_mismatch_fail_ok = match &aad_cipher_want {
        Some(cipher_hex) => {
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            let wrong_aad = encoding::from_hex(SM4_AAD_WRONG_HEX).unwrap_or_default();
            let mut rejected = true;
            for bad_aad in [wrong_aad.as_slice(), &[]] {
                if sm4::decrypt_gcm_from_hex_with_aad(&key, cipher_hex, bad_aad).is_ok() {
                    rejected = false;
                }
            }
            if !rejected {
                problems.push(json_str(
                    "reference sm4_aad ciphertext was accepted under a wrong or empty AAD",
                ));
            }
            rejected
        }
        None => false,
    };

    match aad_mismatch_rejected_want {
        Some(true) => {}
        Some(false) => {
            problems.push(json_str(
                "reference sm4_aad.aad_mismatch_rejected is false",
            ));
            gcm_aad_kv_ok = false;
        }
        None => {
            problems.push(json_str(
                "reference field sm4_aad.aad_mismatch_rejected is missing or not a boolean",
            ));
            gcm_aad_kv_ok = false;
        }
    }
    if !gcm_aad_kv_ok {
        gcm_aad_mismatch_fail_ok = false;
    }

    let gcm_aad_empty_eq_ok = match (&aad_no_aad_want, &aad_empty_aad_want) {
        (Some(no_aad_hex), Some(empty_aad_hex)) => {
            let same = no_aad_hex.to_lowercase() == empty_aad_hex.to_lowercase();
            if !same {
                problems.push(json_str(
                    "reference sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad",
                ));
            }
            let key = encoding::from_hex(SM4_KEY_HEX).unwrap_or_default();
            match sm4::decrypt_gcm_from_hex_with_aad(&key, no_aad_hex, &[]) {
                Ok(plain) => {
                    let ok = plain == msg;
                    if !ok {
                        problems.push(json_str(
                            "empty-AAD decrypt of reference sm4_aad ciphertext mismatch",
                        ));
                    }
                    same && ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "empty-AAD decrypt of reference sm4_aad ciphertext failed: {err}"
                    )));
                    false
                }
            }
        }
        _ => false,
    };

    // Self-check: this language must reject an empty plaintext.
    let empty_reject_ok = match sm2::encrypt_with_raw_public_key_hex(SM2_ENC_PUB, b"") {
        Ok(_) => {
            problems.push(json_str(
                "empty plaintext was encrypted instead of rejected",
            ));
            false
        }
        Err(err) => {
            let ok = err.contains(EMPTY_PT_ERR);
            if !ok {
                problems.push(json_str(format!(
                    "empty plaintext rejected with unexpected error: {err}"
                )));
            }
            ok
        }
    };

    // 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3). Each one is computed
    // here, reported as its own boolean and accompanied by a problem on failure.
    let long_payload_det_ok = match (&payload_hex_want, &payload_cipher_hex_want) {
        (Some(payload_hex), Some(cipher_hex)) => match encoding::from_hex(payload_hex) {
            Ok(payload) => match (encoding::from_hex(SM4_KEY_HEX), encoding::from_hex(SM4_IV_HEX)) {
                (Ok(key), Ok(iv)) => match sm4::encrypt_gcm_hex_with_iv(&key, &payload, &iv) {
                    Ok(mine) => {
                        let ok = mine.eq_ignore_ascii_case(cipher_hex);
                        if !ok {
                            problems.push(json_str(
                                "reference payload_300.cipher_hex is not the deterministic SM4-GCM output of payload_hex",
                            ));
                        }
                        ok
                    }
                    Err(err) => {
                        problems.push(json_str(format!(
                            "re-encrypting reference payload_300.payload_hex failed: {err}"
                        )));
                        false
                    }
                },
                _ => {
                    problems.push(json_str("fixed SM4 key/IV is not valid hex"));
                    false
                }
            },
            Err(err) => {
                problems.push(json_str(format!(
                    "reference payload_300.payload_hex is not valid hex: {err:?}"
                )));
                false
            }
        },
        _ => {
            problems.push(json_str(
                "reference field payload_300.payload_hex / cipher_hex is missing or empty",
            ));
            false
        }
    };

    let long_payload_dec_ok = match (&payload_hex_want, &payload_cipher_hex_want) {
        (Some(payload_hex), Some(cipher_hex)) => match encoding::from_hex(SM4_KEY_HEX) {
            Ok(key) => match sm4::decrypt_gcm_from_hex(&key, cipher_hex) {
                Ok(plain) => {
                    let ok = encoding::to_hex(&plain).eq_ignore_ascii_case(payload_hex);
                    if !ok {
                        problems.push(json_str(
                            "decrypted reference payload_300.cipher_hex does not match payload_hex",
                        ));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference payload_300.cipher_hex failed: {err}"
                    )));
                    false
                }
            },
            _ => {
                problems.push(json_str("fixed SM4 key is not valid hex"));
                false
            }
        },
        _ => {
            problems.push(json_str(
                "reference field payload_300.payload_hex / cipher_hex is missing or empty",
            ));
            false
        }
    };

    let long_payload_b64_ok = match (&payload_hex_want, &payload_cipher_b64_want) {
        (Some(payload_hex), Some(cipher_b64)) => match encoding::from_hex(SM4_KEY_HEX) {
            Ok(key) => match sm4::decrypt_gcm_base64(&key, cipher_b64) {
                Ok(plain) => {
                    let ok = encoding::to_hex(&plain).eq_ignore_ascii_case(payload_hex);
                    if !ok {
                        problems.push(json_str(
                            "decrypted reference payload_300.cipher_b64 does not match payload_hex",
                        ));
                    }
                    ok
                }
                Err(err) => {
                    problems.push(json_str(format!(
                        "decrypt reference payload_300.cipher_b64 failed: {err}"
                    )));
                    false
                }
            },
            _ => {
                problems.push(json_str("fixed SM4 key is not valid hex"));
                false
            }
        },
        _ => {
            problems.push(json_str(
                "reference field payload_300.payload_hex / cipher_b64 is missing or empty",
            ));
            false
        }
    };

    let raw_pub64_dec_ok = match (&raw_pub_hex_want, &raw_pub_cipher_hex_want) {
        (Some(pub_hex), Some(cipher_hex)) => {
            if pub_hex.len() != 128 {
                problems.push(json_str(
                    "reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key",
                ));
                false
            } else {
                match sm2::decrypt_with_raw_private_key_hex(SM2_ENC_PRIV, cipher_hex) {
                    Ok(plain) => {
                        let ok = plain == msg;
                        if !ok {
                            problems.push(json_str(
                                "decrypted reference raw_pub_64.cipher_hex does not match the fixed message",
                            ));
                        }
                        ok
                    }
                    Err(err) => {
                        problems.push(json_str(format!(
                            "decrypt reference raw_pub_64.cipher_hex failed: {err}"
                        )));
                        false
                    }
                }
            }
        }
        _ => {
            problems.push(json_str(
                "reference field raw_pub_64.pub_hex / cipher_hex is missing or empty",
            ));
            false
        }
    };

    let raw_pub64_ver_ok = match (&raw_pub_hex_want, &raw_pub_sig_hex_want) {
        (Some(pub_hex), Some(sig_hex)) => {
            if pub_hex.len() != 128 {
                problems.push(json_str(
                    "reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key",
                ));
                false
            } else {
                match (encoding::from_hex(pub_hex), encoding::from_hex(sig_hex)) {
                    (Ok(pub_bytes), Ok(sig_bytes)) => match sm2::verify_bytes_der(&pub_bytes, msg, &sig_bytes) {
                        Ok(valid) => {
                            if !valid {
                                problems.push(json_str(
                                    "reference raw_pub_64.sig_hex did not verify against the bare 64-byte public key",
                                ));
                            }
                            valid
                        }
                        Err(err) => {
                            problems.push(json_str(format!(
                                "verify reference raw_pub_64.sig_hex failed: {err}"
                            )));
                            false
                        }
                    },
                    _ => {
                        problems.push(json_str(
                            "reference raw_pub_64.pub_hex / sig_hex is not valid hex",
                        ));
                        false
                    }
                }
            }
        }
        _ => {
            problems.push(json_str(
                "reference field raw_pub_64.pub_hex / sig_hex is missing or empty",
            ));
            false
        }
    };

    let scalar_bounds_ok = match (scalar_rejected_want, scalar_nm2_want) {
        (Some(rejected), Some(nm2)) => {
            if !rejected {
                problems.push(json_str(
                    "reference scalar_nm1.rejected is not true: d = n-1 was not rejected",
                ));
            }
            if !nm2 {
                problems.push(json_str(
                    "reference scalar_nm1.nm2_accepted is not true: d = n-2 was rejected",
                ));
            }
            rejected && nm2
        }
        _ => {
            problems.push(json_str(
                "reference section scalar_nm1 is missing rejected / nm2_accepted",
            ));
            false
        }
    };

    let all_checks_ok = sm3_ref_ok
        && sm3_hmac_ref_ok
        && sm2_dec_ok
        && sm2_ver_ok
        && sm2_esvd_ok
        && sm4_dec_ok
        && sm4_b64_dec_ok
        && hmac_empty_ok
        && sm4_cbc_dec_ok
        && sm4_ecb_dec_ok
        && gcm_aad_kv_ok
        && gcm_aad_empty_eq_ok
        && gcm_aad_mismatch_fail_ok
        && empty_reject_ok
        && long_payload_det_ok
        && long_payload_dec_ok
        && long_payload_b64_ok
        && raw_pub64_dec_ok
        && raw_pub64_ver_ok
        && scalar_bounds_ok;
    let ok = all_checks_ok && problems.is_empty();

    let report = json_obj(vec![
        ("sm3_ref_ok", json_bool(sm3_ref_ok)),
        ("sm3_hmac_ref_ok", json_bool(sm3_hmac_ref_ok)),
        ("sm2_dec_ok", json_bool(sm2_dec_ok)),
        ("sm2_ver_ok", json_bool(sm2_ver_ok)),
        ("sm2_esvd_ok", json_bool(sm2_esvd_ok)),
        ("sm4_dec_ok", json_bool(sm4_dec_ok)),
        ("sm4_b64_dec_ok", json_bool(sm4_b64_dec_ok)),
        ("hmac_empty_ok", json_bool(hmac_empty_ok)),
        ("sm4_cbc_dec_ok", json_bool(sm4_cbc_dec_ok)),
        ("sm4_ecb_dec_ok", json_bool(sm4_ecb_dec_ok)),
        ("gcm_aad_kv_ok", json_bool(gcm_aad_kv_ok)),
        ("gcm_aad_empty_eq_ok", json_bool(gcm_aad_empty_eq_ok)),
        (
            "gcm_aad_mismatch_fail_ok",
            json_bool(gcm_aad_mismatch_fail_ok),
        ),
        ("empty_reject_ok", json_bool(empty_reject_ok)),
        ("long_payload_det_ok", json_bool(long_payload_det_ok)),
        ("long_payload_dec_ok", json_bool(long_payload_dec_ok)),
        ("long_payload_b64_ok", json_bool(long_payload_b64_ok)),
        ("raw_pub64_dec_ok", json_bool(raw_pub64_dec_ok)),
        ("raw_pub64_ver_ok", json_bool(raw_pub64_ver_ok)),
        ("scalar_bounds_ok", json_bool(scalar_bounds_ok)),
        ("problems", Json::Arr(problems)),
        ("ok", json_bool(ok)),
    ]);
    (report, ok)
}

/// Verify a DER signature (hex) over `message` with the fixed signing public key.
fn verify_hex_signature(message: &[u8], signature_hex: &str, problems: &mut Vec<Json>) -> bool {
    let signature = match encoding::from_hex(signature_hex) {
        Ok(bytes) => bytes,
        Err(err) => {
            problems.push(json_str(format!("reference signature is not hex: {err}")));
            return false;
        }
    };
    let public_key = match encoding::from_hex(SM2_SIG_PUB) {
        Ok(bytes) => bytes,
        Err(err) => {
            problems.push(json_str(format!(
                "fixed signing public key is not hex: {err}"
            )));
            return false;
        }
    };
    match sm2::verify_bytes_der(&public_key, message, &signature) {
        Ok(true) => true,
        Ok(false) => {
            problems.push(json_str("reference signature did not verify"));
            false
        }
        Err(err) => {
            problems.push(json_str(format!(
                "reference signature verification failed: {err}"
            )));
            false
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => match produce() {
            Ok(vectors) => {
                println!("{}", vectors_json(&vectors).to_pretty());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("probe failed: {err}");
                ExitCode::FAILURE
            }
        },
        [path] => match produce() {
            Ok(vectors) => {
                let payload = format!("{}\n", vectors_json(&vectors).to_pretty());
                match std::fs::write(path, payload) {
                    Ok(()) => {
                        println!("wrote {path}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("cannot write {path}: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(err) => {
                eprintln!("probe failed: {err}");
                ExitCode::FAILURE
            }
        },
        [command, path] if command == "verify" => {
            let (report, ok) = verify(path);
            println!("{}", report.to_pretty());
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!("usage: probe [<out.json> | verify <ref.json>]");
            ExitCode::FAILURE
        }
    }
}
