use base64::engine::general_purpose;
use base64::Engine as _;
use crossmool::encoding::from_hex;
use crossmool::sm2::{generate_keypair_hex, sign_bytes, verify_bytes, SerialKeyPair};

fn pem_to_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    general_purpose::STANDARD.decode(body).unwrap()
}

const MSG: &str = "Hello, 这是跨语言国密互通性测试数据";
const SIGN_PRIV: &str = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
const SIGN_PUB: &str = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";

#[test]
fn generate_keypair_hex_is_canonical_raw_and_closed_loop() {
    let (pub_hex, priv_hex) = generate_keypair_hex().expect("keygen");
    assert_eq!(pub_hex.len(), 130);
    assert!(pub_hex.starts_with("04"));
    assert_eq!(priv_hex.len(), 64);

    let pub_raw = from_hex(&pub_hex).unwrap();
    let priv_raw = from_hex(&priv_hex).unwrap();
    let msg = MSG.as_bytes();
    let sig = sign_bytes(msg, &priv_raw).expect("sign with raw private key");
    assert!(verify_bytes(msg, &sig, &pub_raw).expect("verify with raw public key"));
}

#[test]
fn dual_format_raw_and_der_sign_verify() {
    let msg = MSG.as_bytes();
    // DER keygen preserved for backward compatibility
    let der: SerialKeyPair = crossmool::sm2::generate_keypair().expect("DER keygen");
    let der_pub_der = pem_to_der(&der.public_key_pem);
    let der_priv_der = pem_to_der(&der.private_key_pem);

    let sig_der = sign_bytes(msg, &der_priv_der).expect("sign with DER private key");
    assert!(verify_bytes(msg, &sig_der, &der_pub_der).expect("verify with DER public key"));

    // DER private -> DER public via PEM-derived raw must fail (different pair)
    let (raw_pub_hex, _) = generate_keypair_hex().unwrap();
    let raw_pub = from_hex(&raw_pub_hex).unwrap();
    assert!(!verify_bytes(msg, &sig_der, &raw_pub).unwrap_or(false));
}

#[test]
fn authoritative_raw_interop_vector_sign_verify() {
    let priv_raw = from_hex(SIGN_PRIV).unwrap();
    let pub_raw = from_hex(SIGN_PUB).unwrap();
    let msg = MSG.as_bytes();
    let sig = sign_bytes(msg, &priv_raw).expect("sign with authoritative raw private key");
    assert!(verify_bytes(msg, &sig, &pub_raw).expect("verify with authoritative raw public key"));
}
