import json
import os
import sys
import warnings

import pytest

# ensure src is on path for local test runs
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))
from crossmool import SM4Util
import crossmool.sm4_util as sm4_util
from crossmool.sm4_util import _sm4_ecb_encrypt_block


# 冻结向量由 C 参考实现生成，8 个语言必须逐字节复现。
_VECTORS_PATH = os.path.abspath(os.path.join(
    os.path.dirname(__file__), '..', '..', '..',
    'testcase', 'sm4-modes', 'vectors.json'))

with open(_VECTORS_PATH, encoding='utf-8') as _f:
    _VECTOR_DATA = json.load(_f)

_MODE_VECTORS = _VECTOR_DATA['vectors']
_NEGATIVE_CASES = _VECTOR_DATA['negativeCases']


def test_generate_key():
    key = SM4Util.generate_key()
    assert len(key) == 16
    assert len(SM4Util.generate_key_hex()) == 32
    assert len(SM4Util.generate_key_base64()) == 24  # 16 bytes -> base64 (with padding)


def test_encrypt_decrypt_hex_and_base64():
    key = SM4Util.generate_key()
    plaintext = "SM4 GCM 简体中文 繁體中文 English".encode('utf-8')

    enc_hex = SM4Util.encrypt_gcm(key, plaintext, to_base64=False)
    assert SM4Util.decrypt_gcm(key, enc_hex) == plaintext

    enc_b64 = SM4Util.encrypt_gcm(key, plaintext, to_base64=True)
    assert SM4Util.decrypt_gcm(key, enc_b64) == plaintext


def test_string_api_roundtrip():
    key = SM4Util.generate_key()
    plaintext = "hello SM4 string 简体中文"
    enc = SM4Util.encrypt_gcm_string(key, plaintext)
    assert SM4Util.decrypt_gcm_to_string(key, enc) == plaintext


def test_random_iv_produces_different_ciphertext():
    key = SM4Util.generate_key()
    ct1 = SM4Util.encrypt_gcm(key, b"same plaintext")
    ct2 = SM4Util.encrypt_gcm(key, b"same plaintext")
    assert ct1 != ct2


def test_tamper_detection():
    key = SM4Util.generate_key()
    enc_hex = SM4Util.encrypt_gcm(key, b"secret", to_base64=False)
    tampered = enc_hex[:-2] + "00"
    try:
        SM4Util.decrypt_gcm(key, tampered)
        assert False, "expected ValueError for tampered ciphertext"
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# SM4-CBC / SM4-ECB（PKCS#7，弃用兼容模式）
# 线格式与填充见 userdoc/sm4-cbc-ecb-spec.md；向量见
# testcase/sm4-modes/vectors.json。
# ---------------------------------------------------------------------------

def test_generate_cbc_iv():
    iv = sm4_util.generate_cbc_iv()
    assert isinstance(iv, bytes)
    assert len(iv) == 16
    assert sm4_util.generate_cbc_iv() != iv


def test_standard_gbt32907_vector():
    """优先断言 GB/T 32907-2016 附录 A 的标准向量（不依赖实现产物）。

    16 字节明文按 PKCS#7 补满整块，ECB 密文的前 16 字节就是标准单块结果。
    """
    key_hex = '0123456789abcdeffedcba9876543210'
    ct = sm4_util.encrypt_ecb_hex(key_hex, bytes.fromhex(key_hex))
    assert ct[:32] == '681edf34d206965e86b3e94f536e4246'
    assert len(ct) == 64  # 两个分组：16 字节明文 + 整块 0x10 * 16 填充


@pytest.mark.parametrize(
    'vector', _MODE_VECTORS, ids=[v['id'] for v in _MODE_VECTORS])
def test_frozen_cipher_vector(vector):
    key_hex = vector['key']
    plain = bytes.fromhex(vector['plainHex'])
    if vector['mode'] == 'cbc':
        cipher_hex = sm4_util.encrypt_cbc_hex_iv(key_hex, plain, vector['iv'])
    else:
        cipher_hex = sm4_util.encrypt_ecb_hex(key_hex, plain)
    assert cipher_hex == vector['cipherHex']

    # 同一向量必须能解回原始字节。
    if vector['mode'] == 'cbc':
        assert sm4_util.decrypt_cbc_hex(key_hex, cipher_hex) == plain
    else:
        assert sm4_util.decrypt_ecb_hex(key_hex, cipher_hex) == plain


def test_cbc_utf8_string_plaintext_matches_bytes():
    """str 明文按 UTF-8 编码，与 vectors.json 中的 plainHex 完全一致。"""
    vector = next(v for v in _MODE_VECTORS if v['id'] == 'cbc_utf8')
    assert vector['plainText'].encode('utf-8').hex() == vector['plainHex']
    cipher_hex = sm4_util.encrypt_cbc_hex_iv(
        vector['key'], vector['plainText'], vector['iv'])
    assert cipher_hex == vector['cipherHex']
    assert sm4_util.decrypt_cbc_to_str(vector['key'], cipher_hex) == vector['plainText']


def test_ecb_str_and_bytes_are_consistent():
    key_hex = SM4Util.generate_key_hex()
    text = 'ECB 字符串与字节一致'
    assert (sm4_util.encrypt_ecb_hex(key_hex, text)
            == sm4_util.encrypt_ecb_hex(key_hex, text.encode('utf-8')))

    cipher_hex = sm4_util.encrypt_ecb_hex(key_hex, text)
    assert sm4_util.decrypt_ecb_to_str(key_hex, cipher_hex) == text


def test_empty_plaintext_is_legal():
    """空明文合法：恰好补一个填充块，CBC 输出为 IV + 一个分组。"""
    key_hex = '0123456789abcdeffedcba9876543210'
    ecb = sm4_util.encrypt_ecb_hex(key_hex, b'')
    assert len(ecb) == 32  # 16 字节密文的 hex
    assert sm4_util.decrypt_ecb_hex(key_hex, ecb) == b''

    cbc = sm4_util.encrypt_cbc_hex(key_hex, b'')
    assert len(cbc) == 64  # IV(16) + 一个分组(16) 的 hex
    assert sm4_util.decrypt_cbc_hex(key_hex, cbc) == b''


def test_cbc_random_iv_differs_but_both_decrypt():
    key_hex = SM4Util.generate_key_hex()
    message = 'random IV 随机 IV'.encode('utf-8')
    first = sm4_util.encrypt_cbc_hex(key_hex, message)
    second = sm4_util.encrypt_cbc_hex(key_hex, message)
    assert first != second
    assert first[:32] != second[:32]  # IV 不同
    assert sm4_util.decrypt_cbc_hex(key_hex, first) == message
    assert sm4_util.decrypt_cbc_hex(key_hex, second) == message


def test_cbc_iv_length_is_validated():
    key_hex = SM4Util.generate_key_hex()
    with pytest.raises(ValueError):
        sm4_util.encrypt_cbc_hex_iv(key_hex, b'data', '00112233445566778899aabbccddee')  # 15 字节
    with pytest.raises(ValueError):
        sm4_util.encrypt_cbc_hex_iv(key_hex, b'data', 'zz' * 16)


@pytest.mark.parametrize(
    'case', _NEGATIVE_CASES, ids=[c['id'] for c in _NEGATIVE_CASES])
def test_frozen_negative_cases_raise(case):
    if 'plainHex' in case:
        # 密钥非法：加密入口必须直接报错，不得截断/补零。
        with pytest.raises(ValueError):
            sm4_util.encrypt_ecb_hex(case['key'], bytes.fromhex(case['plainHex']))
        return

    if case['mode'] == 'cbc':
        with pytest.raises(ValueError):
            sm4_util.decrypt_cbc_hex(case['key'], case['cipherHex'])
    else:
        with pytest.raises(ValueError):
            sm4_util.decrypt_ecb_hex(case['key'], case['cipherHex'])


def test_padding_is_fully_compared():
    """末字节取值合法但填充字节不一致时必须报错（逐字节整块比较）。"""
    key_hex = '0123456789abcdeffedcba9876543210'
    key = bytes.fromhex(key_hex)
    bad_last_block = b'\x03' * 15 + b'\x02'  # p=2，但前一个填充字节应为 2
    cipher_hex = _sm4_ecb_encrypt_block(key, bad_last_block).hex()
    with pytest.raises(ValueError):
        sm4_util.decrypt_ecb_hex(key_hex, cipher_hex)


def test_invalid_ciphertext_lengths_raise():
    key_hex = SM4Util.generate_key_hex()
    with pytest.raises(ValueError):
        sm4_util.decrypt_ecb_hex(key_hex, '')
    with pytest.raises(ValueError):
        sm4_util.decrypt_ecb_hex(key_hex, '00' * 17)   # 非 16 倍数
    with pytest.raises(ValueError):
        sm4_util.decrypt_cbc_hex(key_hex, '00' * 31)   # 短于 IV + 一个分组
    with pytest.raises(ValueError):
        sm4_util.decrypt_cbc_hex(key_hex, '00' * 33)   # 长度不整分组
    with pytest.raises(ValueError):
        sm4_util.decrypt_cbc_hex(key_hex, 'zz')        # 非 hex


def test_random_lengths_roundtrip_both_modes():
    """0..99 字节随机明文在 ECB 与 CBC 下都能原样解回。"""
    key_hex = SM4Util.generate_key_hex()
    for length in range(100):
        plain = os.urandom(length)
        assert sm4_util.decrypt_ecb_hex(
            key_hex, sm4_util.encrypt_ecb_hex(key_hex, plain)) == plain
        assert sm4_util.decrypt_cbc_hex(
            key_hex, sm4_util.encrypt_cbc_hex(key_hex, plain)) == plain


def test_deprecation_is_documented_but_not_raised_at_runtime():
    """弃用只在源码/文档标注：调用不得发出 DeprecationWarning。"""
    key_hex = SM4Util.generate_key_hex()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        cbc_hex = sm4_util.encrypt_cbc_hex(key_hex, b'no warning')
        sm4_util.decrypt_cbc_hex(key_hex, cbc_hex)
        ecb_hex = sm4_util.encrypt_ecb_hex(key_hex, b'no warning')
        sm4_util.decrypt_ecb_hex(key_hex, ecb_hex)
    assert not [w for w in caught if issubclass(w.category, DeprecationWarning)]


def test_deprecated_docstrings():
    for func in (sm4_util.encrypt_cbc_hex, sm4_util.encrypt_cbc_hex_iv,
                 sm4_util.decrypt_cbc_hex, sm4_util.decrypt_cbc_to_str,
                 sm4_util.encrypt_ecb_hex, sm4_util.decrypt_ecb_hex,
                 sm4_util.decrypt_ecb_to_str):
        doc = func.__doc__
        first_line = doc.strip().splitlines()[0]
        assert 'Deprecated since 1.6.0:' in doc
        assert '无完整性保护' in first_line
        assert '新项目必须使用 SM4-GCM' in first_line
        assert '兼容旧系统' in first_line
