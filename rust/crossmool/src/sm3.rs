use base64::engine::general_purpose;
use base64::Engine;
use sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::encoding;

/// SM3 helpers
/// Uses the `sm3` crate (RustCrypto-style). The API below returns bytes and
/// convenience hex/base64 encodings.
pub fn digest_bytes(data: &[u8]) -> Vec<u8> {
    Sm3::digest(data).to_vec()
}

pub fn digest_hex(data: &[u8]) -> String {
    hex::encode(digest_bytes(data))
}

pub fn digest_base64(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(digest_bytes(data))
}

/// Compute SM3 digest with to_base64 flag (default Hex)
pub fn digest_to_str(data: &[u8], to_base64: bool) -> String {
    let hash = digest_bytes(data);
    if to_base64 {
        encoding::to_base64(&hash)
    } else {
        encoding::to_hex(&hash)
    }
}

/// Compute SM3 digest from UTF-8 string input, with to_base64 flag (default Hex)
pub fn digest_str(input: &str, to_base64: bool) -> String {
    let data = input.as_bytes();
    digest_to_str(data, to_base64)
}

/// Compute SM3 digest from UTF-8 string input, default Hex output
pub fn digest_str_default(input: &str) -> String {
    digest_str(input, false)
}

/// HMAC-SM3 using the RFC 2104 construction over SM3's 64-byte block size
/// Param order (1.8.0 contract): key first, data second — same as SM2/SM4.
///
/// Implemented directly (instead of a fallible `new_from_slice` that used to be
/// `expect`-ed) so no key length can panic: HMAC accepts keys of any length,
/// including the empty key.
pub fn hmac_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 64;

    let mut block_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        block_key[..32].copy_from_slice(&Sm3::digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; BLOCK_SIZE];
    for (i, b) in block_key.iter().enumerate() {
        inner_pad[i] ^= b;
        outer_pad[i] ^= b;
    }

    let mut inner = Sm3::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sm3::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let mac = outer.finalize().to_vec();

    block_key.zeroize();
    inner_pad.zeroize();
    outer_pad.zeroize();
    mac
}

pub fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_bytes(key, data))
}

pub fn hmac_base64(key: &[u8], data: &[u8]) -> String {
    general_purpose::STANDARD.encode(hmac_bytes(key, data))
}

/// HMAC-SM3 with to_base64 flag (default Hex)
pub fn hmac_to_str(key: &[u8], data: &[u8], to_base64: bool) -> String {
    let mac = hmac_bytes(key, data);
    if to_base64 {
        encoding::to_base64(&mac)
    } else {
        encoding::to_hex(&mac)
    }
}

/// Parse string key: Hex first, then strict Base64, never UTF-8.
fn parse_key_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Err("key cannot be empty".into());
    }
    if encoding::is_hex(s) {
        encoding::from_hex(s).map_err(|e| format!("hex decode error: {}", e))
    } else if encoding::is_base64(s) {
        encoding::from_base64(s).map_err(|e| format!("base64 decode error: {}", e))
    } else {
        Err("key must be Hex string or Base64 string".into())
    }
}

/// Data for the string overloads is always UTF-8 verbatim: no Hex/Base64
/// sniffing (so "deadbeef" is 8 characters) and the empty string is legal.
fn parse_data_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// HMAC-SM3 from string data/key.
///
/// 1.7.0 cross-language contract: `data` is taken as UTF-8 verbatim
/// (no Hex/Base64 sniffing, empty allowed); `key` is Hex, else strict
/// Base64, never UTF-8. Param order (1.8.0): `(key, data)`.
pub fn hmac_from_str(key: &str, data: &str) -> Result<Vec<u8>, String> {
    let key_bytes = parse_key_bytes(key)?;
    let data_bytes = parse_data_bytes(data);
    Ok(hmac_bytes(&key_bytes, &data_bytes))
}

/// HMAC-SM3 from string data/key with to_base64 flag, auto-detect encoding
pub fn hmac_str(key: &str, data: &str, to_base64: bool) -> Result<String, String> {
    let mac = hmac_from_str(key, data)?;
    if to_base64 {
        Ok(encoding::to_base64(&mac))
    } else {
        Ok(encoding::to_hex(&mac))
    }
}

/// HMAC-SM3 from string data/key, default Hex output
pub fn hmac_str_default(key: &str, data: &str) -> Result<String, String> {
    hmac_str(key, data, false)
}

/// Generate a random HMAC key of `length` bytes.
///
/// Returns an error for keys shorter than 32 bytes; it never panics.
pub fn generate_hmac_key(length: usize) -> Result<Vec<u8>, String> {
    if length < 32 {
        return Err(format!(
            "HMAC key length must be at least 32 bytes, got {}",
            length
        ));
    }
    let mut key = vec![0u8; length];
    getrandom::fill(&mut key).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    Ok(key)
}

/// Generate random HMAC key with to_base64 flag (default Hex)
pub fn generate_hmac_key_to_str(length: usize, to_base64: bool) -> Result<String, String> {
    let key = generate_hmac_key(length)?;
    if to_base64 {
        Ok(encoding::to_base64(&key))
    } else {
        Ok(encoding::to_hex(&key))
    }
}

/// Generate random 32-byte HMAC key with to_base64 flag (default Hex)
pub fn generate_hmac_key_str(to_base64: bool) -> Result<String, String> {
    generate_hmac_key_to_str(32, to_base64)
}

/// Generate random 32-byte HMAC key, default Hex output
pub fn generate_hmac_key_str_default() -> Result<String, String> {
    generate_hmac_key_to_str(32, false)
}

/// Verify HMAC-SM3 by computing the expected value and comparing in constant time.
///
/// `received_hmac` may be Hex (default) or Base64. The comparison uses
/// `subtle::ConstantTimeEq` over the decoded bytes so that no timing information
/// leaks through the MAC comparison. Param order (1.8.0): `(key, data, mac)`.
pub fn hmac_verify(key: &str, data: &str, received_hmac: &str) -> Result<bool, String> {
    let expected = hmac_from_str(key, data)?;
    let received = if encoding::is_hex(received_hmac) {
        encoding::from_hex(received_hmac).map_err(|e| format!("hex decode error: {}", e))?
    } else if encoding::is_base64(received_hmac) {
        encoding::from_base64(received_hmac).map_err(|e| format!("base64 decode error: {}", e))?
    } else {
        return Err("received hmac must be a Hex or Base64 string".into());
    };
    // ct_eq returns 0 for differing lengths, so no length check is needed.
    Ok(expected.as_slice().ct_eq(received.as_slice()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_digest_to_str() {
        let data = b"hello";
        let hex_result = digest_to_str(data, false);
        let b64_result = digest_to_str(data, true);
        assert_eq!(hex_result, digest_hex(data));
        assert_eq!(b64_result, digest_base64(data));
    }

    #[test]
    fn test_digest_str() {
        let input = "hello";
        let hex_result = digest_str(input, false);
        let b64_result = digest_str(input, true);
        assert_eq!(hex_result, digest_hex(input.as_bytes()));
        assert_eq!(b64_result, digest_base64(input.as_bytes()));
    }

    #[test]
    fn test_hmac_to_str() {
        let key = b"test-key-1234567890123456789012";
        let data = b"hello";
        let hex_result = hmac_to_str(key, data, false);
        let b64_result = hmac_to_str(key, data, true);
        assert_eq!(hex_result, hmac_hex(key, data));
        assert_eq!(b64_result, hmac_base64(key, data));
    }

    #[test]
    fn test_hmac_str_auto_detect() {
        let key_hex = hex::encode(b"test-key-1234567890123456789012");
        let data = "hello";
        let result = hmac_str(&key_hex, data, false).unwrap();
        let expected = hmac_hex(b"test-key-1234567890123456789012", data.as_bytes());
        assert_eq!(result, expected);
    }

    #[test]
    fn test_generate_hmac_key_to_str() {
        let hex_key = generate_hmac_key_to_str(32, false).unwrap();
        let b64_key = generate_hmac_key_to_str(32, true).unwrap();
        assert_eq!(hex_key.len(), 64); // 32 bytes = 64 hex chars
        assert!(encoding::is_hex(&hex_key));
        assert!(encoding::is_base64(&b64_key));
    }

    #[test]
    fn test_hmac_roundtrip_with_generated_key() {
        let key_hex = generate_hmac_key_to_str(32, false).unwrap();
        let data = "test data for hmac";
        let mac_hex = hmac_str(&key_hex, data, false).unwrap();
        // Verify the mac can be reproduced
        let mac_hex2 = hmac_str(&key_hex, data, false).unwrap();
        assert_eq!(mac_hex, mac_hex2);
    }

    #[test]
    fn test_hmac_cross_language_vector() {
        // Fixed cross-language interoperability vector shared by all 8 languages
        let msg = "Hello, 这是跨语言国密互通性测试数据";
        let hmac_key_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let expected = "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6";
        let result = hmac_str(hmac_key_hex, msg, false).unwrap();
        assert_eq!(result, expected);
        assert!(hmac_verify(hmac_key_hex, msg, expected).unwrap());
    }
}
#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn sm3_abc_known_answer() {
        assert_eq!(
            digest_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn hmac_verify_accepts_correct_mac_and_rejects_flipped_bit() {
        let key_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let data = "integrity-protected message";
        let mac = hmac_str(key_hex, data, false).unwrap();
        assert!(hmac_verify(key_hex, data, &mac).unwrap());

        // Flip one bit in every nibble position of the MAC: each must be rejected
        // (and must not panic).
        let chars: Vec<char> = mac.chars().collect();
        for idx in [0usize, 1, 31, 62, 63] {
            let mut tampered: Vec<char> = chars.clone();
            let flipped = match tampered[idx] {
                '0' => '1',
                _ => '0',
            };
            tampered[idx] = flipped;
            let tampered: String = tampered.into_iter().collect();
            assert!(
                !hmac_verify(key_hex, data, &tampered).unwrap(),
                "tampered MAC must be rejected (index {})",
                idx
            );
        }

        // Base64-encoded MACs are also accepted.
        let mac_b64 = hmac_str(key_hex, data, true).unwrap();
        assert!(hmac_verify(key_hex, data, &mac_b64).unwrap());

        // Wrong key and wrong length must be rejected without panicking.
        assert!(!hmac_verify("00ff00ff", data, &mac).unwrap());
        assert!(!hmac_verify(key_hex, data, &mac[2..]).unwrap());
    }

    #[test]
    fn short_or_empty_hmac_key_returns_err_not_panic() {
        for length in [0usize, 1, 16, 31] {
            let err = generate_hmac_key(length).unwrap_err();
            assert!(err.contains("at least 32"), "unexpected error: {}", err);
            assert!(generate_hmac_key_to_str(length, false).is_err());
        }
        assert!(generate_hmac_key(32).is_ok());
        assert!(generate_hmac_key_str_default().is_ok());

        // Empty key strings are rejected by the string API.
        assert!(hmac_from_str("", "data").is_err());
        assert!(hmac_str("", "data", false).is_err());
    }

    #[test]
    fn hmac_any_key_length_does_not_panic() {
        // HMAC is defined for any key length; the raw byte API must not panic.
        assert_eq!(hmac_bytes(b"", b"data").len(), 32);
        assert_eq!(hmac_bytes(b"", b"").len(), 32);
        assert_eq!(hmac_bytes(&[0x41u8; 200], b"data").len(), 32);
    }
}


#[cfg(test)]
mod hmac_contract_tests {
    use super::*;

    const KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    // 1.7.0 跨语言契约向量：8 种语言共用同一组期望值。
    #[test]
    fn shared_known_answer_vectors() {
        let cases: [(&str, &str); 3] = [
            ("跨语言 HMAC-SM3 一致性向量 v1.7.0", "fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b"),
            ("", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52"),
            ("deadbeef", "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30"),
        ];
        for (data, expected) in cases {
            assert_eq!(hmac_str_default(KEY, data).unwrap(), expected, "data={data}");
        }
    }

    #[test]
    fn data_is_utf8_verbatim_and_empty_allowed() {
        let hex_lookalike = hex::decode("deadbeef").unwrap();
        assert_ne!(
            hmac_str_default(KEY, "deadbeef").unwrap(),
            hmac_to_str(&hex::decode(KEY).unwrap(), &hex_lookalike, false)
        );
    }

    #[test]
    fn key_never_falls_back_to_utf8() {
        assert!(hmac_from_str("not-a-key", "data").is_err());
    }
}
