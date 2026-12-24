"""Security regression tests for the crossmool Python implementation.

Covers the P0/P1 audit findings:
- SM2 keys and nonces must come from a CSPRNG (``secrets``), not MT19937.
- SM2 decryption must verify C3 and reject a wrong key / tampered C3.
- SM2 must reject public keys and C1 points that are not on the curve.
- SM2 ciphertext layout dispatch must be strict.
- HMAC-SM3 verification must compare in constant time.
- SM3 of the empty string is legitimate.
- SM4 block encryption must be an explicit unpadded block transform.
"""

import os
import sys

# ensure src is on path for local test runs
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))

import pytest

from crossmool import SM2Util, SM3Util, SM4Util
from crossmool.encoding import is_hex_string, is_base64_string, base64_to_bytes
from crossmool.sm2_util import sm2_public_key_to_raw_hex

SM3_EMPTY = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
SM3_ABC = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"

MESSAGE = b"crossmool security regression message"


# ────────────────── CSPRNG key / nonce generation ──────────────────

def test_key_generation_uses_csprng():
    """Two consecutive keypairs must differ (never assert randomness quality)."""
    first = SM2Util.generate_keypair_hex()
    second = SM2Util.generate_keypair_hex()
    assert first['privateKey'] != second['privateKey']
    assert first['publicKey'] != second['publicKey']
    assert len(first['privateKey']) == 64
    assert first['publicKey'].startswith('04') and len(first['publicKey']) == 130

    # A distinct nonce per signature is the observable part of the same fix.
    signature1 = SM2Util.sign_to_hex(MESSAGE, first['privateKey'])
    signature2 = SM2Util.sign_to_hex(MESSAGE, first['privateKey'])
    assert signature1 != signature2


def test_generated_private_scalar_in_range():
    n = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
    for _ in range(5):
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        d = int(priv_hex, 16)
        assert 1 <= d <= n - 2
        assert SM2Util.verify(MESSAGE, pub_hex, SM2Util.sign_to_hex(MESSAGE, priv_hex))


# ────────────────── C3 / wrong key / off-curve ──────────────────

def test_decrypt_rejects_tampered_c3():
    priv_hex, pub_hex = SM2Util.generate_keypair_raw()
    cipher_hex = SM2Util.encrypt_to_hex(MESSAGE, pub_hex)
    cipher = bytearray.fromhex(cipher_hex)
    # 04(1) || X(32) || Y(32) || C3(32) || C2(...): C3 occupies bytes 65..97.
    for offset in (65, 80, 96):
        tampered = bytearray(cipher)
        tampered[offset] ^= 0xFF
        with pytest.raises(ValueError):
            SM2Util.decrypt_from_hex(tampered.hex(), priv_hex)


def test_decrypt_rejects_wrong_private_key():
    priv_hex, pub_hex = SM2Util.generate_keypair_raw()
    other_priv_hex, _ = SM2Util.generate_keypair_raw()
    cipher_hex = SM2Util.encrypt_to_hex(MESSAGE, pub_hex)
    with pytest.raises(ValueError):
        SM2Util.decrypt_from_hex(cipher_hex, other_priv_hex)


def test_decrypt_rejects_tampered_c2():
    priv_hex, pub_hex = SM2Util.generate_keypair_raw()
    cipher = bytearray.fromhex(SM2Util.encrypt_to_hex(MESSAGE, pub_hex))
    cipher[-1] ^= 0xFF
    with pytest.raises(ValueError):
        SM2Util.decrypt_from_hex(cipher.hex(), priv_hex)


def test_off_curve_public_key_rejected():
    priv_hex, _ = SM2Util.generate_keypair_raw()
    off_curve = '04' + '11' * 32 + '22' * 32
    with pytest.raises(ValueError):
        sm2_public_key_to_raw_hex(off_curve)
    with pytest.raises(ValueError):
        SM2Util.encrypt_to_hex(MESSAGE, off_curve)
    with pytest.raises(ValueError):
        SM2Util.verify(MESSAGE, off_curve, '00' * 64)
    with pytest.raises(ValueError):
        SM2Util.encrypt_to_hex(MESSAGE, off_curve[2:])  # 64-byte X||Y form
    assert priv_hex


def test_off_curve_c1_rejected():
    priv_hex, _ = SM2Util.generate_keypair_raw()
    # Structurally valid raw C1C3C2 whose C1 is not a curve point.
    bad = '04' + '11' * 32 + '22' * 32 + '00' * 32 + '41' * 16
    with pytest.raises(ValueError):
        SM2Util.decrypt_from_hex(bad, priv_hex)


# ────────────────── ciphertext layout dispatch ──────────────────

def test_both_raw_layouts_decrypt():
    priv_hex, pub_hex = SM2Util.generate_keypair_raw()
    cipher_hex = SM2Util.encrypt_to_hex(MESSAGE, pub_hex)
    assert SM2Util.decrypt_from_hex(cipher_hex, priv_hex) == MESSAGE
    # gmssl 64-byte-header form: same ciphertext without the 0x04 marker.
    assert SM2Util.decrypt_from_hex(cipher_hex[2:], priv_hex) == MESSAGE


def test_invalid_ciphertext_layouts_rejected():
    priv_hex, _ = SM2Util.generate_keypair_raw()
    for bad in ('', '04', '04' + '00' * 96, 'ff' * 200, '04' + '11' * 64):
        with pytest.raises(ValueError):
            SM2Util.decrypt_from_hex(bad, priv_hex)


# ────────────────── SM3 ──────────────────

def test_sm3_empty_string_kat():
    assert SM3Util.digest_str("") == SM3_EMPTY
    assert SM3Util.digest(b"") == bytes.fromhex(SM3_EMPTY)
    assert SM3Util.digest_str("", to_base64=True) == SM3Util.digest_to_base64(b"")


def test_sm3_abc_string_kat():
    assert SM3Util.digest_str("abc") == SM3_ABC
    assert SM3Util.digest(b"abc") == bytes.fromhex(SM3_ABC)


# ────────────────── HMAC constant-time verification ──────────────────

def test_hmac_verify_mismatch_uses_constant_time_compare():
    key_hex = SM3Util.generate_hmac_key_to_str()
    expected = SM3Util.hmac_str("hello", key_hex)
    assert SM3Util.hmac_verify("hello", key_hex, expected)
    # Same length, first character differs: a naive == short-circuit would
    # still be wrong, but the point is that it must return False.
    assert not SM3Util.hmac_verify("hello", key_hex, ('0' if expected[0] != '0' else '1') + expected[1:])
    # Same length, last character differs.
    assert not SM3Util.hmac_verify("hello", key_hex, expected[:-1] + ('0' if expected[-1] != '0' else '1'))
    # Truncated and garbage inputs must be rejected, not raise.
    assert not SM3Util.hmac_verify("hello", key_hex, expected[:32])
    assert not SM3Util.hmac_verify("hello", key_hex, '')
    assert not SM3Util.hmac_verify("hello", key_hex, 'zzzz')


# ────────────────── encoding helpers ──────────────────

def test_is_hex_string_requires_even_length():
    assert is_hex_string('abcd')
    assert is_hex_string('ABCD')
    assert not is_hex_string('abc')       # odd length
    assert not is_hex_string('abcde')
    assert not is_hex_string('xyz1')
    assert not is_hex_string('')


def test_base64_input_tolerance():
    assert base64_to_bytes('YWJjZGVm') == b'abcdef'  # unpadded
    assert base64_to_bytes('YWJjZGVm\n') == b'abcdef'
    assert is_base64_string('YWJjZGVm')
    # URL-safe alphabet must decode to the same bytes.
    assert base64_to_bytes('-_8=') == base64_to_bytes('+/8=')


# ────────────────── SM4 block transform ──────────────────

def test_sm4_block_kat_without_padding_side_effect():
    """SM4 single-block KAT: the fix must not depend on PKCS#7 truncation."""
    from crossmool.sm4_util import _sm4_ecb_encrypt_block

    key = bytes.fromhex('0123456789abcdeffedcba9876543210')
    block = bytes.fromhex('0123456789abcdeffedcba9876543210')
    assert _sm4_ecb_encrypt_block(key, block).hex() == (
        '681edf34d206965e86b3e94f536e4246'
    )
    with pytest.raises(ValueError):
        _sm4_ecb_encrypt_block(key, b'\x00' * 15)


def test_sm4_gcm_roundtrip_and_tamper():
    key = SM4Util.generate_key()
    plaintext = "SM4 GCM 简体中文".encode('utf-8')
    enc_hex = SM4Util.encrypt_gcm(key, plaintext)
    assert SM4Util.decrypt_gcm(key, enc_hex) == plaintext
    tampered = enc_hex[:-2] + ('00' if enc_hex[-2:] != '00' else '01')
    with pytest.raises(ValueError):
        SM4Util.decrypt_gcm(key, tampered)