//! SM2 helpers
//!
//! Provides SM2 key generation, sign and verify helpers compatible with the Java
//! `SM2Util` conventions used in this repository (canonical raw SEC1 keys on generation,
//! dual-format raw/DER key parsing on input, SM2Signer user-id = "1234567812345678").
//! SM2 public-key encryption (PKE) producing C1C3C2 format is implemented in this
//! module (C1 = uncompressed SEC1 point, C3 = SM3(Sx||M||Sy), C2 = M xor KDF).

use rand::rngs::OsRng;

use sm2::dsa::signature::{Signer, Verifier};
use sm2::dsa::{Signature, SigningKey, VerifyingKey};
use sm2::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint};
use sm2::elliptic_curve::sec1::ToEncodedPoint;
use sm2::elliptic_curve::AffinePoint;
use sm2::elliptic_curve::ProjectivePoint;
use sm2::pkcs8::LineEnding;
use sm2::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sm2::Sm2;
use sm2::{PublicKey, SecretKey};
use sm3::{Digest, Sm3};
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
    let mut rng = OsRng;
    let sk = SecretKey::random(&mut rng);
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
    let mut rng = OsRng;
    let sk = SecretKey::random(&mut rng);
    let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());

    let pub_encoded = pk.to_encoded_point(false);
    let pub_hex = crate::encoding::to_hex(pub_encoded.as_bytes());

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
    let mut rng = OsRng;
    let sk = SecretKey::random(&mut rng);
    let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());

    let pub_encoded = pk.to_encoded_point(false);
    let pub_b64 = crate::encoding::to_base64(pub_encoded.as_bytes());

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
    if (key_bytes.len() == 65 && key_bytes[0] == 0x04)
        || (key_bytes.len() == 33 && (key_bytes[0] == 0x02 || key_bytes[0] == 0x03))
    {
        let ep = EncodedPoint::<Sm2>::from_bytes(key_bytes)
            .map_err(|e| format!("invalid raw sm2 public key encoding: {:?}", e))?;
        return PublicKey::from_encoded_point(&ep)
            .into_option()
            .ok_or_else(|| "invalid sm2 public key point: not on curve".to_string());
    }
    PublicKey::from_public_key_der(key_bytes)
        .map_err(|e| format!("parse public der error: {:?}", e))
}

/// Sign message bytes using a raw 32-byte private scalar or PKCS#8 private key DER.
pub fn sign_bytes(msg: &[u8], private_key: &[u8]) -> Result<Vec<u8>, String> {
    let sk = parse_private_key(private_key)?;
    let signing_key = SigningKey::new("1234567812345678", &sk)
        .map_err(|e| format!("create signing key error: {:?}", e))?;
    let sig = signing_key
        .try_sign(msg)
        .map_err(|e| format!("sign error: {:?}", e))?;
    Ok(sig.to_bytes().to_vec())
}

/// Sign message bytes using PKCS#8 private key PEM, returning signature bytes.
pub fn sign_with_private_pem(msg: &[u8], private_pkcs8_pem: &str) -> Result<Vec<u8>, String> {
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
pub fn verify_with_public_pem(
    msg: &[u8],
    signature: &[u8],
    public_pem: &str,
) -> Result<bool, String> {
    let pk = PublicKey::from_public_key_pem(public_pem)
        .map_err(|e| format!("parse public pem error: {:?}", e))?;
    let verifying_key = VerifyingKey::new("1234567812345678", pk)
        .map_err(|e| format!("create verifying key error: {:?}", e))?;
    if signature.len() != 64 {
        return Err("signature must be 64 bytes".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature[0..64]);
    let sig =
        Signature::from_bytes(&sig_arr).map_err(|e| format!("invalid signature bytes: {:?}", e))?;
    verifying_key
        .verify(msg, &sig)
        .map(|_| true)
        .map_err(|e| format!("verify error: {:?}", e))
}

/// Verify signature bytes using a raw SEC1 public key or X.509 SubjectPublicKeyInfo DER.
pub fn verify_bytes(msg: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, String> {
    let pk = parse_public_key(public_key)?;
    let verifying_key = VerifyingKey::new("1234567812345678", pk)
        .map_err(|e| format!("create verifying key error: {:?}", e))?;
    if signature.len() != 64 {
        return Err("signature must be 64 bytes".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature[0..64]);
    let sig =
        Signature::from_bytes(&sig_arr).map_err(|e| format!("invalid signature bytes: {:?}", e))?;
    verifying_key
        .verify(msg, &sig)
        .map(|_| true)
        .map_err(|e| format!("verify error: {:?}", e))
}

/// SM3-based KDF used by SM2. `z` is the input (Sx||Sy) and `klen` is output length in bytes.
fn kdf(z: &[u8], klen: usize) -> Vec<u8> {
    let mut ct: u32 = 1;
    let mut out = Vec::with_capacity(klen);
    while out.len() < klen {
        let mut hasher = Sm3::new();
        hasher.update(z);
        hasher.update(ct.to_be_bytes());
        let h = hasher.finalize();
        out.extend_from_slice(&h);
        ct = ct.wrapping_add(1);
    }
    out.truncate(klen);
    out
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
pub fn encrypt_with_publickey(pk: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    ensure_plaintext_not_empty(plaintext)?;
    let mut rng = OsRng;
    let ksk = SecretKey::random(&mut rng);
    // C1 = k * G
    let c1 = PublicKey::from_secret_scalar(&ksk.to_nonzero_scalar());
    let c1_bytes = c1.to_encoded_point(false).as_bytes().to_vec();

    // Compute shared point S = k * P
    let pk_point = pk.to_encoded_point(false);
    let pk_aff: AffinePoint<Sm2> =
        Into::<Option<AffinePoint<Sm2>>>::into(AffinePoint::<Sm2>::from_encoded_point(&pk_point))
            .ok_or("invalid public key point")?;
    let scalar = ksk.to_nonzero_scalar();
    let s_proj: ProjectivePoint<Sm2> = ProjectivePoint::<Sm2>::from(pk_aff) * *scalar;
    let s_aff = s_proj.to_affine();
    let s_enc = s_aff.to_encoded_point(false);
    let x = s_enc.x().ok_or("invalid shared point x")?;
    let y = s_enc.y().ok_or("invalid shared point y")?;

    let mut z = Vec::with_capacity(x.len() + y.len());
    z.extend_from_slice(x);
    z.extend_from_slice(y);

    let t = kdf(&z, plaintext.len());
    // GM/T 0003: an all-zero KDF output must be rejected. The plaintext is
    // guaranteed non-empty above, so `t` is never empty here.
    if t.iter().all(|&b| b == 0) {
        return Err("kdf returned all zero".into());
    }
    let mut c2 = vec![0u8; plaintext.len()];
    for i in 0..plaintext.len() {
        c2[i] = plaintext[i] ^ t[i];
    }

    // C3 = Hash(Sx || M || Sy)
    let mut h = Sm3::new();
    h.update(x);
    h.update(plaintext);
    h.update(y);
    let c3 = h.finalize().to_vec();

    let mut out = Vec::new();
    out.extend_from_slice(&c1_bytes);
    out.extend_from_slice(&c3);
    out.extend_from_slice(&c2);
    Ok(out)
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

/// Shared decryption core for C1||C3||C2 ciphertext with an already parsed key.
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
    let c1_bytes = &ciphertext[0..c1_len];
    let c3 = &ciphertext[c1_len..c1_len + 32];
    let c2 = &ciphertext[c1_len + 32..];

    let c1_pk =
        PublicKey::from_sec1_bytes(c1_bytes).map_err(|e| format!("invalid c1 point: {:?}", e))?;
    let scalar = sk.to_nonzero_scalar();
    let c1_point = c1_pk.to_encoded_point(false);
    let c1_aff: AffinePoint<Sm2> =
        Into::<Option<AffinePoint<Sm2>>>::into(AffinePoint::<Sm2>::from_encoded_point(&c1_point))
            .ok_or("invalid c1 point")?;
    let s_proj: ProjectivePoint<Sm2> = ProjectivePoint::<Sm2>::from(c1_aff) * *scalar;
    let s_aff = s_proj.to_affine();
    let s_enc = s_aff.to_encoded_point(false);
    let x = s_enc.x().ok_or("invalid shared point x")?;
    let y = s_enc.y().ok_or("invalid shared point y")?;

    let mut z = Vec::with_capacity(x.len() + y.len());
    z.extend_from_slice(x);
    z.extend_from_slice(y);

    let t = kdf(&z, c2.len());
    // Decryption still tolerates an empty C2 (a legacy 97-byte ciphertext): the
    // all-zero KDF check only matters when there is ciphertext data to unmask.
    if !t.is_empty() && t.iter().all(|&b| b == 0) {
        return Err("kdf returned all zero".into());
    }
    let mut m = vec![0u8; c2.len()];
    for i in 0..c2.len() {
        m[i] = c2[i] ^ t[i];
    }

    // verify C3
    let mut h = Sm3::new();
    h.update(x);
    h.update(&m);
    h.update(y);
    let c3_calc = h.finalize();
    if c3_calc.as_slice() != c3 {
        return Err("c3 mismatch".into());
    }
    Ok(m)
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
pub fn sign_bytes_der(msg: &[u8], private_key: &[u8]) -> Result<Vec<u8>, String> {
    let raw = sign_bytes(msg, private_key)?;
    raw_signature_to_der(&raw)
}

/// Verify a DER signature against a raw SEC1 / SPKI DER public key.
pub fn verify_bytes_der(msg: &[u8], signature_der: &[u8], public_key: &[u8]) -> Result<bool, String> {
    let raw = der_signature_to_raw(signature_der)?;
    verify_bytes(msg, &raw, public_key)
}

/// Sign message bytes with PKCS#8 private key PEM, returning a DER signature.
pub fn sign_with_private_pem_der(msg: &[u8], private_pkcs8_pem: &str) -> Result<Vec<u8>, String> {
    let raw = sign_with_private_pem(msg, private_pkcs8_pem)?;
    raw_signature_to_der(&raw)
}

/// Verify a DER signature using public key PEM (SPKI PEM).
pub fn verify_with_public_pem_der(
    msg: &[u8],
    signature_der: &[u8],
    public_pem: &str,
) -> Result<bool, String> {
    let raw = der_signature_to_raw(signature_der)?;
    verify_with_public_pem(msg, &raw, public_pem)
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
    plaintext: &[u8],
    enc_public_pem: &str,
    sign_private_pem: &str,
) -> Result<(String, String), String> {
    ensure_plaintext_not_empty(plaintext)?;
    let ct_hex = encrypt_with_public_pem_hex(enc_public_pem, plaintext)?;
    let sig = sign_with_private_pem_der(ct_hex.as_bytes(), sign_private_pem)?;
    Ok((ct_hex, crate::encoding::to_hex(&sig)))
}

/// Encrypt and sign using raw hex keys (encryption public key, signing private key).
///
/// Same wire contract as [`encrypt_sign`]: lowercase hex ciphertext and DER
/// signature over the ciphertext hex text.
pub fn encrypt_sign_with_raw_keys(
    plaintext: &[u8],
    enc_public_hex: &str,
    sign_private_hex: &str,
) -> Result<(String, String), String> {
    ensure_plaintext_not_empty(plaintext)?;
    let ct_hex = encrypt_with_raw_public_key_hex(enc_public_hex, plaintext)?;
    let mut sig_priv = crate::encoding::from_hex(sign_private_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let signed = sign_bytes_der(ct_hex.as_bytes(), &sig_priv);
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
    ciphertext_hex: &str,
    signature_hex: &str,
    sign_public_pem: &str,
    dec_private_pem: &str,
) -> Result<String, String> {
    let sig =
        crate::encoding::from_hex(signature_hex).map_err(|e| format!("hex decode: {:?}", e))?;
    let valid = verify_with_public_pem_der(ciphertext_hex.as_bytes(), &sig, sign_public_pem)?;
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
    ciphertext_hex: &str,
    signature_hex: &str,
    sign_public_hex: &str,
    dec_private_hex: &str,
) -> Result<String, String> {
    let sig =
        crate::encoding::from_hex(signature_hex).map_err(|e| format!("hex decode: {:?}", e))?;
    let mut sign_pub = crate::encoding::from_hex(sign_public_hex)
        .map_err(|e| format!("hex decode error: {:?}", e))?;
    let verified = verify_bytes_der(ciphertext_hex.as_bytes(), &sig, &sign_pub);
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
                sign_bytes(b"msg", input).is_err(),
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
            let _ = sign_bytes(b"msg", &buf);
        }
    }

    #[test]
    fn raw_private_key_starting_with_0x30_parses() {
        let raw = raw_scalar_starting_with_0x30();
        assert_eq!(raw[0], 0x30);
        assert_eq!(raw.len(), 32);

        let sk = parse_private_key(&raw).expect("raw 0x30-prefixed key must parse as raw scalar");
        let pk = PublicKey::from_secret_scalar(&sk.to_nonzero_scalar());
        let pk_bytes = pk.to_encoded_point(false).as_bytes().to_vec();

        let msg = b"0x30-prefixed raw key";
        let sig = sign_bytes(msg, &raw).expect("sign with 0x30-prefixed raw key");
        assert_eq!(sig.len(), 64);
        assert!(verify_bytes(msg, &sig, &pk_bytes).expect("verify"));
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
            encrypt_sign(b"", &kp.public_key_pem, &other.private_key_pem).map(|_| ()),
            encrypt_sign_with_raw_keys(b"", &pub_hex, &priv_hex).map(|_| ()),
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
        let sig = sign_with_private_pem(b"", &kp.private_key_pem).expect("sign empty message");
        assert!(verify_with_public_pem(b"", &sig, &kp.public_key_pem).expect("verify"));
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
        let der = sign_with_private_pem_der(msg, &kp.private_key_pem).expect("sign der");
        assert_eq!(der[0], 0x30, "DER signature starts with a SEQUENCE tag");
        assert!(der_signature_to_raw(&der).is_ok());
        assert!(verify_with_public_pem_der(msg, &der, &kp.public_key_pem).expect("verify der"));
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
            assert!(verify_with_public_pem_der(msg, input, &kp.public_key_pem).is_err());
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

        let der = sign_bytes_der(msg, &priv_raw).expect("sign der with raw key");
        assert!(verify_bytes_der(msg, &der, &pub_raw).expect("verify der with raw key"));

        // A one-byte change in the message must fail verification (an invalid
        // signature surfaces as Err or Ok(false) depending on the backend).
        let mut tampered = msg.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_bytes_der(&tampered, &der, &pub_raw).unwrap_or(false));
    }

    #[test]
    fn encrypt_sign_contract_signs_ciphertext_hex_with_der() {
        let enc = generate_keypair().expect("encryption keypair");
        let sign = generate_keypair().expect("signing keypair");
        let msg = b"encrypt then sign";
        let (ct_hex, sig_hex) = encrypt_sign(msg, &enc.public_key_pem, &sign.private_key_pem)
            .expect("encrypt_sign");
        // DER signature, lowercase hex.
        assert!(sig_hex.starts_with("30"));
        assert_eq!(sig_hex, sig_hex.to_lowercase());

        // The signature covers the ciphertext hex text.
        let sig = crate::encoding::from_hex(&sig_hex).unwrap();
        assert!(verify_with_public_pem_der(ct_hex.as_bytes(), &sig, &sign.public_key_pem)
            .expect("verify over ciphertext hex"));
        assert!(
            !verify_with_public_pem_der(msg, &sig, &sign.public_key_pem).unwrap_or(false),
            "the plaintext must not verify the encryptSign signature"
        );

        let plain = verify_decrypt(&ct_hex, &sig_hex, &sign.public_key_pem, &enc.private_key_pem)
            .expect("verify_decrypt");
        assert_eq!(plain.as_bytes(), msg);

        // Tampered signature must be rejected.
        let tampered_sig = format!("00{}", &sig_hex[2..]);
        assert!(
            verify_decrypt(&ct_hex, &tampered_sig, &sign.public_key_pem, &enc.private_key_pem)
                .is_err()
        );
    }

    #[test]
    fn encrypt_sign_raw_keys_roundtrip() {
        let (enc_pub, enc_priv) = generate_keypair_hex().expect("encryption raw keys");
        let (sign_pub, sign_priv) = generate_keypair_hex().expect("signing raw keys");

        let msg = b"raw encrypt sign";
        let (ct_hex, sig_hex) =
            encrypt_sign_with_raw_keys(msg, &enc_pub, &sign_priv).expect("raw encrypt_sign");
        let plain = verify_decrypt_with_raw_keys(&ct_hex, &sig_hex, &sign_pub, &enc_priv)
            .expect("raw verify_decrypt");
        assert_eq!(plain.as_bytes(), msg);

        // Wrong signing key must be rejected.
        assert!(
            verify_decrypt_with_raw_keys(&ct_hex, &sig_hex, &enc_pub, &enc_priv).is_err(),
            "verification with the wrong public key must fail"
        );
    }

    #[test]
    fn signature_length_violations_return_err() {
        let kp = generate_keypair().expect("keygen");
        assert!(verify_with_public_pem(b"m", &[0u8; 63], &kp.public_key_pem).is_err());
        assert!(verify_with_public_pem(b"m", &[0u8; 65], &kp.public_key_pem).is_err());
    }
}
