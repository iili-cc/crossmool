"""Regression tests for SM2 raw-hex key/signature format detection.

A raw 32-byte SM2 private scalar, a raw public key coordinate and a raw r||s
signature may all start with the byte 0x30, which is also the ASN.1 SEQUENCE
tag. Format detection must therefore be driven by length/shape, never by the
0x30 tag byte.

These tests cover the same defect class fixed in the Java implementation
(SM2KeyUtil.isRawPrivateKey) for the Python implementation.
"""

import os
import sys

# ensure src is on path for local test runs
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))

from crossmool import SM2Util
from crossmool.sm2_util import (
    sm2_private_key_to_raw_hex,
    sm2_public_key_to_raw_hex,
)

# SM2 recommended curve parameters (GB/T 32918.5-2017)
SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0

MESSAGE = b"crossmool SM2 hex key consistency test"


def _scalar_base_mult(k):
    """Compute k*G on the SM2 curve with plain Python integers."""
    table = {'g': '%064x%064x' % (SM2_GX, SM2_GY)}
    from gmssl import sm2 as gmssl_sm2
    crypt = gmssl_sm2.CryptSM2(private_key='%064x' % k, public_key='04' + '00' * 64)
    return crypt._kg(k, table['g'])


def _priv_starting_with_0x30():
    """Return a valid raw private scalar whose MSB is 0x30 (always < n)."""
    priv = (0x30 << 248) | 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F
    assert 0 < priv < SM2_N
    return '%064x' % priv


def _pub_from_priv(priv_hex):
    pub = _scalar_base_mult(int(priv_hex, 16))
    if not pub.startswith('04'):
        pub = '04' + pub
    return pub


def _decompress_pub(compressed_hex):
    """Decompress a 33-byte 0x02/0x03||X point to the canonical 65-byte form."""
    prefix = compressed_hex[:2]
    x = int(compressed_hex[2:], 16)
    rhs = (pow(x, 3, SM2_P) + SM2_A * x + SM2_B) % SM2_P
    y = pow(rhs, (SM2_P + 1) // 4, SM2_P)
    if (y & 1) != int(prefix, 16) - 2:
        y = SM2_P - y
    return '04%064x%064x' % (x, y)


def _find_kp(match, max_attempts=4000):
    """Generate key pairs until ``match(kp)`` is true."""
    for _ in range(max_attempts):
        kp = SM2Util.generate_keypair_hex()
        if match(kp):
            return kp
    raise AssertionError('key pair not found in %d generated pairs' % max_attempts)


def test_private_key_msb_0x30_normalizes_to_raw_hex():
    priv_hex = _priv_starting_with_0x30()
    assert priv_hex.startswith('30') and len(priv_hex) == 64
    assert sm2_private_key_to_raw_hex(priv_hex) == priv_hex


def test_sign_verify_with_private_key_msb_0x30():
    priv_hex = _priv_starting_with_0x30()
    pub_hex = _pub_from_priv(priv_hex)
    assert len(pub_hex) == 130 and pub_hex.startswith('04')

    signature = SM2Util.sign_to_hex(MESSAGE, priv_hex)
    assert SM2Util.verify(MESSAGE, pub_hex, signature) is True

    cipher_hex = SM2Util.encrypt_to_hex(MESSAGE, pub_hex)
    assert SM2Util.decrypt_from_hex(cipher_hex, priv_hex) == MESSAGE


def test_generated_private_key_msb_0x30_roundtrip():
    kp = _find_kp(lambda pair: pair['privateKey'].startswith('30'))
    priv_hex = kp['privateKey']
    pub_hex = kp['publicKey']
    signature = SM2Util.sign_to_hex(MESSAGE, priv_hex)
    assert SM2Util.verify(MESSAGE, pub_hex, signature) is True
    cipher_hex = SM2Util.encrypt_to_hex(MESSAGE, pub_hex)
    assert SM2Util.decrypt_from_hex(cipher_hex, priv_hex) == MESSAGE


def test_public_key_raw_coordinates_accepted():
    kp = SM2Util.generate_keypair_hex()
    pub_hex = kp['publicKey']
    assert sm2_public_key_to_raw_hex(pub_hex) == pub_hex          # 65B 0x04||X||Y
    assert sm2_public_key_to_raw_hex(pub_hex[2:]) == pub_hex      # 64B X||Y
    compressed = _compress_pub(pub_hex)
    assert _decompress_pub(compressed) == pub_hex
    assert sm2_public_key_to_raw_hex(compressed) == pub_hex       # 33B compressed


def test_public_key_coordinates_msb_0x30_accepted():
    kp = _find_kp(lambda pair: pair['publicKey'].startswith('0430'))
    pub_hex = kp['publicKey']
    assert pub_hex[2:4] == '30'
    # X||Y without the 0x04 marker: the first byte is 0x30 (DER SEQUENCE tag)
    assert sm2_public_key_to_raw_hex(pub_hex[2:]) == pub_hex
    signature = SM2Util.sign_to_hex(MESSAGE, kp['privateKey'])
    assert SM2Util.verify(MESSAGE, pub_hex[2:], signature) is True


def test_raw_signature_msb_0x30_verified():
    kp = SM2Util.generate_keypair_hex()
    priv_hex = kp['privateKey']
    pub_hex = kp['publicKey']
    # find a raw r||s signature whose r starts with 0x30
    for _ in range(4000):
        der_sig = SM2Util.sign_to_der(MESSAGE, priv_hex)
        from crossmool.sm2_util import der_to_raw_rs
        r_hex, s_hex = der_to_raw_rs(der_sig)
        raw_sig = r_hex + s_hex
        if not raw_sig.startswith('30'):
            continue
        assert len(raw_sig) == 128
        assert SM2Util.verify(MESSAGE, pub_hex, raw_sig) is True
        return
    raise AssertionError('no raw signature starting with 0x30 within 4000 attempts')


def test_der_signature_still_verified():
    priv_hex = _priv_starting_with_0x30()
    pub_hex = _pub_from_priv(priv_hex)
    der_sig = SM2Util.sign_to_hex(MESSAGE, priv_hex)
    assert SM2Util.verify(MESSAGE, pub_hex, der_sig) is True


def _compress_pub(pub_hex):
    """Compress 04||X||Y hex into 0x02/0x03||X hex."""
    x = int(pub_hex[2:66], 16)
    y = int(pub_hex[66:], 16)
    return ('03' if (y & 1) else '02') + ('%064x' % x)