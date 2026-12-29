import os
import sys

# ensure src is on path for local test runs
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))
from crossmool import SM3Util


def test_digest_known_vector():
    # SM3("abc") standard test vector (GB/T 32905-2016)
    data = b"abc"
    assert SM3Util.digest_to_hex(data) == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    assert len(SM3Util.digest(data)) == 32


def test_digest_str_unicode_consistency():
    s = "简体中文 繁體中文 English"
    assert SM3Util.digest_str(s) == SM3Util.digest_str(s)
    assert len(SM3Util.digest_str(s)) == 64
    assert len(SM3Util.digest_str(s, to_base64=True)) == 44  # 32 bytes -> base64


def test_hmac_roundtrip():
    key = SM3Util.generate_hmac_key(32)
    data = b"message"
    hmac_hex = SM3Util.hmac_to_hex(key, data)
    assert len(hmac_hex) == 64
    assert SM3Util.hmac_to_base64(key, data) != hmac_hex


def test_hmac_verify_string_api():
    key_hex = SM3Util.generate_hmac_key_to_str()
    msg = "hello"
    expected = SM3Util.hmac_str(key_hex, msg)
    assert SM3Util.hmac_verify(key_hex, msg, expected)
    assert not SM3Util.hmac_verify(key_hex, msg + "X", expected)


def test_hmac_cross_language_vector():
    # Fixed vector shared with Java/JS (key-first API): HMAC-SM3(HMAC_KEY_HEX, MSG)
    MSG = "Hello, 这是跨语言国密互通性测试数据"
    KEY = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    expected = "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6"
    assert SM3Util.hmac_str(KEY, MSG) == expected
    assert SM3Util.hmac_verify(KEY, MSG, expected)

# ===== 1.7.0 跨语言 HMAC-SM3 契约向量（8 种语言共用同一组期望值） =====
HMAC_KAT_KEY = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
HMAC_KAT = [
    ("跨语言 HMAC-SM3 一致性向量 v1.7.0", "fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b"),
    ("", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52"),
    ("deadbeef", "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30"),
]


def test_hmac_contract_vectors():
    for data, expected in HMAC_KAT:
        assert SM3Util.hmac_str(HMAC_KAT_KEY, data) == expected


def test_hmac_data_is_utf8_verbatim_and_empty_allowed():
    # data 不做 Hex/Base64 探测：短字符串按 UTF-8 字符算
    assert len("deadbeef".encode("utf-8")) == 8
    assert SM3Util.hmac_str(HMAC_KAT_KEY, "deadbeef") != SM3Util.hmac_to_hex(
        bytes.fromhex(HMAC_KAT_KEY), bytes.fromhex("deadbeef")
    )


def test_hmac_key_without_hex_or_base64_is_rejected():
    try:
        SM3Util.hmac_str("not-a-key", "data")
    except ValueError:
        return
    raise AssertionError("key must not fall back to UTF-8")
