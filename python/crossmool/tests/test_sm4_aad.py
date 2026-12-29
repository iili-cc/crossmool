"""SM4-GCM AAD 契约测试（crossmool 8 语言统一语义）。

线格式不变：``Hex|Base64(IV[12] ‖ CT ‖ Tag[16])``，AAD 不进线格式；
AAD 参与 Tag 计算，两端 AAD 不一致必须解密失败；空 AAD（不传 / ``b''`` /
``None``）必须与不带 AAD 的旧输出逐字节相同。

已知答案向量由独立实现（Node 的 crypto 走 OpenSSL ``sm4-gcm``）生成，
与 ``javascript/crossmool/test/sm4-aad.test.ts`` 使用同一组常量，
因此这里的断言同时证明了 JS 与 Python 的 AAD 结果互通一致。
"""

import inspect
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))
from crossmool import SM4Util
from crossmool.sm4_util import _normalize_aad

KEY_HEX = '0123456789abcdeffedcba9876543210'
KEY = bytes.fromhex(KEY_HEX)
IV = bytes.fromhex('000102030405060708090a0b')

# (id, plaintext, aad, wire_hex, wire_base64) —— OpenSSL sm4-gcm 冻结向量
VECTORS = [
    (
        'aad_ascii',
        b'SM4-GCM AAD interop payload',
        b'tenant=acme;v=1',
        '000102030405060708090a0b066c2cbcf6f2e43f25c1c78bb2321230fa96598d3030c7d3'
        '29d5cd91b978f93039cdf896dc16af56b73ff5',
        'AAECAwQFBgcICQoLBmwsvPby5D8lwceLsjISMPqWWY0wMMfTKdXNkbl4+TA5zfiW3BavVrc/9Q==',
    ),
    (
        'aad_empty',
        b'no aad payload',
        b'',
        '000102030405060708090a0b3b4e38f0d0d5896f05f9efc4ba38c93e1eaf91f4450e30ba'
        '290a3afd89e1',
        'AAECAwQFBgcICQoLO0448NDViW8F+e/EujjJPh6vkfRFDjC6KQo6/Ynh',
    ),
    (
        'aad_zero_byte',
        b'zero byte aad',
        b'\x00',
        '000102030405060708090a0b2f446afe91d3d06b01a0e2cabf61d7edbdee3e06141952e0'
        '18691d6f92',
        'AAECAwQFBgcICQoLL0Rq/pHT0GsBoOLKv2HX7b3uPgYUGVLgGGkdb5I=',
    ),
    (
        'aad_long',
        b'long aad payload',
        b'\x5a' * 33,
        '000102030405060708090a0b394e76f691d0c87b44f0e2d2b73307315267cc65b93df3da'
        'f7760c801251a06d',
        'AAECAwQFBgcICQoLOU529pHQyHtE8OLStzMHMVJnzGW5PfPa93YMgBJRoG0=',
    ),
]


@pytest.mark.parametrize('case_id,plaintext,aad,wire_hex,wire_base64', VECTORS)
def test_aad_known_answer_vectors(case_id, plaintext, aad, wire_hex, wire_base64):
    """AAD 真的参与 Tag 计算，并与独立实现逐字节一致。"""
    assert SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=aad) == wire_hex
    assert SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, aad=aad) == wire_hex
    assert SM4Util.encrypt_gcm_base64(KEY, plaintext, iv=IV, aad=aad) == wire_base64

    assert SM4Util.decrypt_gcm(KEY, wire_hex, aad) == plaintext
    assert SM4Util.decrypt_gcm_from_hex(KEY, wire_hex, aad) == plaintext
    assert SM4Util.decrypt_gcm_from_base64(KEY, wire_base64, aad) == plaintext
    assert SM4Util.decrypt_gcm(KEY, wire_base64, aad) == plaintext


def test_aad_roundtrip_hex_and_base64():
    plaintext = '带 AAD 的中文明文'.encode('utf-8')
    aad = b'tenant=acme;v=1'

    enc_hex = SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, aad=aad)
    assert len(bytes.fromhex(enc_hex)) == 12 + len(plaintext) + 16
    assert SM4Util.decrypt_gcm(KEY, enc_hex, aad) == plaintext
    assert SM4Util.decrypt_gcm_from_hex(KEY, enc_hex, aad) == plaintext

    enc_b64 = SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, to_base64=True, aad=aad)
    assert SM4Util.decrypt_gcm(KEY, enc_b64, aad) == plaintext
    assert SM4Util.decrypt_gcm_from_base64(KEY, enc_b64, aad) == plaintext

    # 字符串出口也带 AAD（含固定 IV 的具名出口）；1.8.0 尾部顺序 aad 在 to_base64 前，
    # 1.9.0 起 iv 是关键字专用参数（默认 None=随机 IV）
    enc_str = SM4Util.encrypt_gcm_string_with_iv(KEY, '字符串 AAD', IV, aad)
    assert SM4Util.decrypt_gcm_to_string(KEY, enc_str, aad) == '字符串 AAD'
    enc_str_b64 = SM4Util.encrypt_gcm_string_with_iv_base64(KEY, '字符串 AAD', IV, aad)
    assert SM4Util.decrypt_gcm_to_string(KEY, enc_str_b64, aad) == '字符串 AAD'
    assert SM4Util.encrypt_gcm_string(KEY, '字符串 AAD', aad=aad) != ''
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, '字符串 AAD', aad, False), aad) == '字符串 AAD'
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, '字符串 AAD', aad=aad, to_base64=True), aad
    ) == '字符串 AAD'
    # 1.9.0 新增：字符串出口用关键字固定 IV，与具名出口逐字节一致
    assert SM4Util.encrypt_gcm_string(KEY, '字符串 AAD', aad=aad, iv=IV) == enc_str
    assert SM4Util.encrypt_gcm_string(
        KEY, '字符串 AAD', aad=aad, to_base64=True, iv=IV) == enc_str_b64


def test_aad_mismatch_raises():
    plaintext = b'payload'
    aad = b'tenant=acme;v=1'
    enc = SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=aad)

    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm(KEY, enc)  # 漏传 AAD
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm(KEY, enc, b'')  # 空 AAD 不等于非空 AAD
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_from_hex(KEY, enc, b'tenant=acme;v=2')
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_to_string(KEY, enc)


def test_zero_byte_aad_is_not_empty_aad():
    plaintext = b'payload'
    zero = b'\x00'
    enc_zero = SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=zero)
    enc_none = SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV)
    assert enc_zero != enc_none
    assert SM4Util.decrypt_gcm(KEY, enc_zero, zero) == plaintext
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm(KEY, enc_zero, b'')


def test_empty_aad_equals_legacy_output():
    """空 AAD（不传 / b'' / None）与不带 AAD 的旧输出逐字节相同。"""
    plaintext = b'backwards compatible payload'

    legacy_hex = SM4Util.encrypt_gcm(KEY, plaintext, iv=IV)
    assert SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV) == legacy_hex
    assert SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=b'') == legacy_hex
    assert SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=None) == legacy_hex
    assert SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, aad=None) == legacy_hex

    legacy_b64 = SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, to_base64=True)
    assert SM4Util.encrypt_gcm_base64(KEY, plaintext, iv=IV) == legacy_b64
    assert SM4Util.encrypt_gcm_base64(KEY, plaintext, iv=IV, aad=b'') == legacy_b64
    assert SM4Util.encrypt_gcm_base64(KEY, plaintext, iv=IV, aad=None) == legacy_b64

    # 与独立实现（OpenSSL sm4-gcm，空 AAD）的冻结向量逐字节一致
    assert legacy_hex == (
        '000102030405060708090a0b37407bfac6d0db7b17a0e0c4b62c0721'
        'e19b45c86021dfc62adbc84b12e630b89daa48130b2feb7567a92708')
    assert legacy_b64 == (
        'AAECAwQFBgcICQoLN0B7+sbQ23sXoODEtiwHIeGbRchgId/GKtvISxLmMLidqkgTCy/rdWepJwg=')


def test_aad_does_not_change_wire_length_or_ciphertext_body():
    plaintext = b'same plaintext'
    aad = b'tenant=acme;v=1'
    with_aad = SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=aad)
    without_aad = SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV)
    body_len = (12 + len(plaintext)) * 2
    assert len(with_aad) == len(without_aad)
    assert with_aad[:body_len] == without_aad[:body_len]
    assert with_aad[body_len:] != without_aad[body_len:]


def test_aad_type_contract():
    """bytearray 视为字节；str/其他类型直接报错，不静默转换。"""
    plaintext = b'payload'
    assert SM4Util.encrypt_gcm_hex(
        KEY, plaintext, iv=IV, aad=bytearray(b'tenant=acme;v=1')
    ) == SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad=b'tenant=acme;v=1')

    with pytest.raises(TypeError):
        SM4Util.encrypt_gcm_hex(KEY, plaintext, iv=IV, aad='tenant=acme;v=1')
    with pytest.raises(TypeError):
        SM4Util.decrypt_gcm(KEY, '00' * 28, 'not-bytes')


def test_canonical_tail_order_puts_aad_before_encoding_flag():
    """1.8.0 契约：尾部顺序 ``key → data → iv → aad → to_base64``，编码开关永远最后。"""
    import inspect

    plaintext = b'legacy call sites'
    aad = b'tenant=acme;v=1'

    # 位置调用按新顺序：第 4 位是 aad，第 5 位是 to_base64
    assert SM4Util.encrypt_gcm(KEY, plaintext, IV, b'', False) == \
        SM4Util.encrypt_gcm(KEY, plaintext, iv=IV)
    assert SM4Util.encrypt_gcm(KEY, plaintext, IV, b'', True) == \
        SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, to_base64=True)
    assert SM4Util.encrypt_gcm(KEY, plaintext, IV, aad, False) == \
        SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, aad=aad)
    assert SM4Util.encrypt_gcm(KEY, plaintext, IV, aad, True) == \
        SM4Util.encrypt_gcm(KEY, plaintext, iv=IV, aad=aad, to_base64=True)

    # 签名口径：aad 在 to_base64 之前，两者都带默认值
    for name, expected in [
        ('encrypt_gcm', ['key', 'plaintext', 'iv', 'aad', 'to_base64']),
        ('decrypt_gcm', ['key', 'ciphertext_str', 'aad']),
        ('encrypt_gcm_hex', ['key', 'plaintext', 'iv', 'aad']),
        ('encrypt_gcm_base64', ['key', 'plaintext', 'iv', 'aad']),
        ('decrypt_gcm_from_hex', ['key', 'hex_str', 'aad']),
        ('decrypt_gcm_from_base64', ['key', 'base64_str', 'aad']),
        ('encrypt_gcm_string', ['key', 'plain_text', 'aad', 'to_base64', 'iv']),
        ('decrypt_gcm_to_string', ['key', 'ciphertext_str', 'aad']),
    ]:
        params = list(inspect.signature(getattr(SM4Util, name)).parameters)
        assert params == expected, name
        assert inspect.signature(getattr(SM4Util, name)).parameters['aad'].default is not inspect.Parameter.empty

    # 1.9.0：encrypt_gcm_string 的 iv 是**关键字专用**（默认 None=随机），
    # 因此老的位置参数调用（最多 4 个位置参数）完全不变。
    sig = inspect.signature(SM4Util.encrypt_gcm_string)
    assert sig.parameters['iv'].kind is inspect.Parameter.KEYWORD_ONLY, 'iv must be keyword-only'
    assert sig.parameters['iv'].default is None

    # 编码开关永远最后：凡是带 to_base64 的入口，它必须是最后一个**位置**参数
    # （1.9.0 起 encrypt_gcm_string 的 iv 是关键字专用，不参与位置顺序）
    for name in ('encrypt_gcm', 'encrypt_gcm_string'):
        sig = inspect.signature(getattr(SM4Util, name))
        positional = [p for p in sig.parameters.values()
                      if p.kind is not inspect.Parameter.KEYWORD_ONLY]
        assert positional[-1].name == 'to_base64', name

    # 字符串出口按新位置传 to_base64 仍然有效（随机 IV，故只验证可解回明文）
    enc = SM4Util.encrypt_gcm_string(KEY, 'legacy string', b'', True)
    assert SM4Util.decrypt_gcm_to_string(KEY, enc) == 'legacy string'


# ---------------------------------------------------------------------------
# "不传 aad"调用路径（aad 默认值契约）
#
# 用户要求：每个带 ``aad`` 入参的公开入口都必须能"不传 aad"，其实现就是调用带
# ``aad`` 的版本、传空值。Python 侧的做法是：所有 GCM 入口的 ``aad`` 都带默认值
# ``b''``，并且全部转发到同一段 GCM 核心（encrypt_gcm / decrypt_gcm），由
# ``_normalize_aad`` 把 ``None`` 与 ``b''`` 归一化为 ``b''`` —— 不存在"无 AAD
# 专用分支"或"无 AAD 专用函数"。
# ---------------------------------------------------------------------------

PT = b'default-aad equivalence payload'
STRING_PT = 'abc'

# 全部公开 GCM 入口（canonical 形状：key, data, iv, aad, flags）
GCM_ENTRIES = [
    'encrypt_gcm',
    'encrypt_gcm_hex',
    'encrypt_gcm_base64',
    'encrypt_gcm_string',
    'encrypt_gcm_string_with_iv',
    'encrypt_gcm_string_with_iv_base64',
    'decrypt_gcm',
    'decrypt_gcm_from_hex',
    'decrypt_gcm_from_base64',
    'decrypt_gcm_to_string',
]

AAD_DEFAULT_DOC = "不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致"


def test_normalize_aad_treats_none_as_empty():
    """``aad=None`` 由 ``_normalize_aad`` 归一化为 ``b''``，与"不传"完全等价。"""
    assert _normalize_aad(None) == b''
    assert _normalize_aad(b'') == b''
    assert _normalize_aad(bytearray(b'')) == b''
    assert _normalize_aad(memoryview(b'')) == b''
    # 非空 AAD 原样保留：空 AAD 与非空 AAD 不混为一谈（含单字节 0x00）
    assert _normalize_aad(b'\x00') == b'\x00'
    assert _normalize_aad(bytearray(b'tenant=acme;v=1')) == b'tenant=acme;v=1'
    assert _normalize_aad(memoryview(b'tenant=acme;v=1')) == b'tenant=acme;v=1'
    with pytest.raises(TypeError):
        _normalize_aad('tenant=acme;v=1')


@pytest.mark.parametrize('name', GCM_ENTRIES)
def test_every_gcm_entry_defaults_aad_to_empty_bytes(name):
    """每个公开 GCM 入口的 ``aad`` 都有默认值 ``b''``（必然存在"不传 aad"路径）。"""
    params = inspect.signature(getattr(SM4Util, name)).parameters
    assert 'aad' in params, name
    assert params['aad'].default == b'', name
    # canonical：aad 后面只允许出现 flags（to_base64）与关键字专用 iv，且都必须带默认值
    after = list(params)[list(params).index('aad') + 1:]
    assert after in ([], ['to_base64'], ['iv'], ['to_base64', 'iv']), (name, after)
    if 'iv' in after:
        assert params['iv'].kind is inspect.Parameter.KEYWORD_ONLY, name
        assert params['iv'].default is None, name


@pytest.mark.parametrize('name', GCM_ENTRIES)
def test_gcm_docstring_documents_default_aad(name):
    """文档字符串统一写明"不传 aad 等价于不使用 AAD"。"""
    doc = getattr(SM4Util, name).__doc__
    assert doc is not None, name
    assert AAD_DEFAULT_DOC in doc, name


def test_encrypt_gcm_three_default_aad_forms_identical():
    """a. 固定 key + 固定 12 字节 IV：不传 / ``b''`` / ``None`` 三者逐字节相同。"""
    omitted = SM4Util.encrypt_gcm(KEY, PT, IV)            # 不传 aad
    empty_pos = SM4Util.encrypt_gcm(KEY, PT, IV, b'')     # 位置传 b''
    none_pos = SM4Util.encrypt_gcm(KEY, PT, IV, None)     # 位置传 None
    empty_kw = SM4Util.encrypt_gcm(KEY, PT, iv=IV, aad=b'')
    none_kw = SM4Util.encrypt_gcm(KEY, PT, iv=IV, aad=None)

    assert omitted == empty_pos == none_pos == empty_kw == none_kw
    # 线格式不变：IV[12] + 密文 + Tag[16]
    assert len(bytes.fromhex(omitted)) == 12 + len(PT) + 16
    assert SM4Util.decrypt_gcm(KEY, omitted) == PT


def test_encrypt_gcm_hex_three_default_aad_forms_identical():
    """b. ``encrypt_gcm_hex`` 同样三种写法逐字节相同。"""
    omitted = SM4Util.encrypt_gcm_hex(KEY, PT, IV)
    assert omitted == SM4Util.encrypt_gcm_hex(KEY, PT, IV, b'')
    assert omitted == SM4Util.encrypt_gcm_hex(KEY, PT, IV, None)
    # Hex 出口与默认 Hex 出口的核心（encrypt_gcm）也是同一段实现
    assert omitted == SM4Util.encrypt_gcm(KEY, PT, IV)

    # Base64 兄弟入口（encrypt_gcm_hex 的 Base64 版本）同样三种写法等价
    b64_omitted = SM4Util.encrypt_gcm_base64(KEY, PT, IV)
    assert b64_omitted == SM4Util.encrypt_gcm_base64(KEY, PT, IV, b'')
    assert b64_omitted == SM4Util.encrypt_gcm_base64(KEY, PT, IV, None)
    assert SM4Util.decrypt_gcm_from_base64(KEY, b64_omitted) == PT


def test_aad_encrypted_ciphertext_cannot_decrypt_without_aad():
    """c. 非空 AAD 加密的密文"不传 aad"解密必须抛异常，绝不返回明文。"""
    aad = b'tenant=acme;v=1'
    enc_hex = SM4Util.encrypt_gcm_hex(KEY, PT, IV, aad)
    enc_b64 = SM4Util.encrypt_gcm_base64(KEY, PT, IV, aad)
    enc_str = SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV, aad)

    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm(KEY, enc_hex)                  # 不传 aad
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_from_hex(KEY, enc_hex)         # 不传 aad
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_from_base64(KEY, enc_b64)      # 不传 aad
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_to_string(KEY, enc_str)        # 不传 aad
    # 补上 aad 就能解回明文，证明失败原因确实是 AAD 不一致
    assert SM4Util.decrypt_gcm(KEY, enc_hex, aad) == PT
    assert SM4Util.decrypt_gcm_to_string(KEY, enc_str, aad) == STRING_PT


def test_no_aad_encrypt_decrypts_with_explicit_empty_aad():
    """d. 不传 aad 加密 → 显式 ``aad=b''``（或 ``None``）解密成功，明文一致。"""
    enc = SM4Util.encrypt_gcm(KEY, PT, IV)
    assert SM4Util.decrypt_gcm(KEY, enc, b'') == PT
    assert SM4Util.decrypt_gcm(KEY, enc, None) == PT
    assert SM4Util.decrypt_gcm_from_hex(KEY, enc, b'') == PT

    enc_b64 = SM4Util.encrypt_gcm_base64(KEY, PT, IV)
    assert SM4Util.decrypt_gcm_from_base64(KEY, enc_b64, b'') == PT
    assert SM4Util.decrypt_gcm_from_base64(KEY, enc_b64, None) == PT

    text_hex = SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV)
    assert SM4Util.decrypt_gcm_to_string(KEY, text_hex, b'') == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(KEY, text_hex, None) == STRING_PT


def test_encrypt_gcm_string_default_aad_equivalent():
    """e. 字符串出口默认随机 IV，故在解密侧断言等价；
    固定 IV 的具名出口与 1.9.0 的关键字 ``iv`` 仍要求逐字节相同。"""
    omitted = SM4Util.encrypt_gcm_string(KEY, STRING_PT)
    empty = SM4Util.encrypt_gcm_string(KEY, STRING_PT, b'')
    none = SM4Util.encrypt_gcm_string(KEY, STRING_PT, None)
    # 随机 IV：三者密文不必相同，但解密结果必须一致
    assert SM4Util.decrypt_gcm_to_string(KEY, omitted) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(KEY, empty, b'') == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(KEY, none, None) == STRING_PT

    # 固定 IV（关键字 iv=IV）：不传 / b'' / None 三种 AAD 写法逐字节相同
    kw = SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV)
    assert kw == SM4Util.encrypt_gcm_string(KEY, STRING_PT, b'', iv=IV)
    assert kw == SM4Util.encrypt_gcm_string(KEY, STRING_PT, None, iv=IV)
    assert kw == SM4Util.encrypt_gcm(KEY, STRING_PT.encode('utf-8'), IV)
    assert SM4Util.decrypt_gcm_to_string(KEY, kw, b'') == STRING_PT

    # 固定 IV：不传 / b'' / None 三种写法逐字节相同
    with_iv = SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV)
    assert with_iv == SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV, b'')
    assert with_iv == SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV, None)
    assert with_iv == SM4Util.encrypt_gcm(KEY, STRING_PT.encode('utf-8'), IV)
    assert SM4Util.decrypt_gcm_to_string(KEY, with_iv, b'') == STRING_PT

    b64_iv = SM4Util.encrypt_gcm_string_with_iv_base64(KEY, STRING_PT, IV)
    assert b64_iv == SM4Util.encrypt_gcm_string_with_iv_base64(KEY, STRING_PT, IV, b'')
    assert b64_iv == SM4Util.encrypt_gcm_string_with_iv_base64(KEY, STRING_PT, IV, None)
    assert SM4Util.decrypt_gcm_to_string(KEY, b64_iv, b'') == STRING_PT


def test_can_call_every_gcm_entry_without_aad():
    """所有公开入口都能"不传 aad"直接调用（这就是"不传 aad 调用路径"）。"""
    enc_hex = SM4Util.encrypt_gcm(KEY, PT, IV)
    enc_b64 = SM4Util.encrypt_gcm_base64(KEY, PT, IV)
    text_hex = SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV)

    assert SM4Util.encrypt_gcm_hex(KEY, PT, IV) == enc_hex
    assert SM4Util.decrypt_gcm(KEY, enc_hex) == PT
    assert SM4Util.decrypt_gcm_from_hex(KEY, enc_hex) == PT
    assert SM4Util.decrypt_gcm_from_base64(KEY, enc_b64) == PT
    assert SM4Util.decrypt_gcm_to_string(KEY, text_hex) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT)) == STRING_PT

    # 不传 aad 时没有走任何"另一套"实现：输出与显式 b'' 完全一致
    assert SM4Util.encrypt_gcm_hex(KEY, PT, IV) == \
        SM4Util.encrypt_gcm_hex(KEY, PT, IV, b'')


# ---------------------------------------------------------------------------
# 1.9.0：encrypt_gcm_string 的**关键字专用** iv（固定 IV 能力，且不破坏位置参数）
#
# `iv` 放在 ``*`` 之后、默认 ``None``（随机）。因此：
#   * 老的位置参数调用 ``(key, text, aad, to_base64)`` 一个字节都不变；
#   * 第 3 个位置参数仍然是 aad，绝不能被 iv 抢占；
#   * 规范顺序 ``key → data → iv → aad`` 用关键字表达（``iv=``, ``aad=``）。
# 实现只是转调已有的 ``encrypt_gcm_string_with_iv[_base64]``，不复制密码逻辑。
# ---------------------------------------------------------------------------

AAD = b'tenant=acme;v=1'


def test_encrypt_gcm_string_keyword_iv_is_reproducible():
    """同一 key + 同一 iv → 逐字节相同的密文（可复现），且能解回明文。"""
    first = SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV)
    second = SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV)
    assert first == second
    assert first.startswith(IV.hex())
    assert len(bytes.fromhex(first)) == 12 + len(STRING_PT.encode('utf-8')) + 16
    assert SM4Util.decrypt_gcm_to_string(KEY, first) == STRING_PT


def test_encrypt_gcm_string_keyword_iv_matches_named_entries():
    """关键字 iv 与既有具名出口（Hex / Base64）逐字节一致 = 同一段实现。"""
    assert SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV) == \
        SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV)
    assert SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV, to_base64=True) == \
        SM4Util.encrypt_gcm_string_with_iv_base64(KEY, STRING_PT, IV)
    assert SM4Util.encrypt_gcm_string(KEY, STRING_PT, AAD, True, iv=IV) == \
        SM4Util.encrypt_gcm_string_with_iv_base64(KEY, STRING_PT, IV, AAD)
    assert SM4Util.encrypt_gcm_string(KEY, STRING_PT, AAD, False, iv=IV) == \
        SM4Util.encrypt_gcm_string_with_iv(KEY, STRING_PT, IV, AAD)


def test_encrypt_gcm_string_keyword_iv_matches_frozen_vector():
    """固定 IV + 无 AAD：与独立实现（OpenSSL sm4-gcm）的冻结向量逐字节一致。"""
    assert SM4Util.encrypt_gcm_string(KEY, 'no aad payload', iv=IV) == (
        '000102030405060708090a0b3b4e38f0d0d5896f05f9efc4ba38c93e1eaf91f4450e30ba'
        '290a3afd89e1')


def test_encrypt_gcm_string_iv_is_keyword_only():
    """iv 不能按位置传：第 3/第 4 位仍是 aad / to_base64。"""
    with pytest.raises(TypeError):
        SM4Util.encrypt_gcm_string(KEY, STRING_PT, b'', False, IV)  # 第 5 个位置参数

    # 第 3 个位置参数仍是 aad（随机 IV）：能解出明文的前提是把它当 AAD 传回去
    enc = SM4Util.encrypt_gcm_string(KEY, STRING_PT, IV)
    assert SM4Util.decrypt_gcm_to_string(KEY, enc, IV) == STRING_PT
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm_to_string(KEY, enc)


def test_encrypt_gcm_string_legacy_positional_calls_unchanged():
    """证明老的位置参数调用全部仍然可用（最多 4 个位置参数）。"""
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT)) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT, b'')) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT, b'', False)) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT, AAD, False), AAD) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT, AAD, True), AAD) == STRING_PT
    # 不传 iv 时仍是随机 IV（CSPRNG），与 1.8.0 行为一致
    assert SM4Util.encrypt_gcm_string(KEY, STRING_PT) != \
        SM4Util.encrypt_gcm_string(KEY, STRING_PT)


def test_encrypt_gcm_string_iv_length_is_validated():
    """固定 IV 必须是 12 字节；非 12 且非空的长度直接报错，不静默截断。

    1.9.2 统一规则 R1：``iv=b''`` 不再报错（视为未提供 IV，随机 12 字节），
    但 16 字节之类的真实错误长度仍然必须拒绝。
    """
    with pytest.raises(ValueError, match='IV must be 12 bytes'):
        SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=b'\x00' * 16)
    with pytest.raises(ValueError, match='IV must be 12 bytes'):
        SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=b'\x00' * 11)
    assert SM4Util.decrypt_gcm_to_string(
        KEY, SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=IV)) == STRING_PT


def test_encrypt_gcm_string_empty_iv_uses_random_nonce():
    """R1（1.9.2）：``iv=b''`` = 未提供 IV → 随机 12 字节，两次不同且都能解回原文。"""
    first = SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=b'')
    second = SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=b'')

    # 线格式不变：IV[12] ‖ CT ‖ Tag[16]
    assert len(bytes.fromhex(first)) == 12 + len(STRING_PT.encode('utf-8')) + 16
    assert first[:24] != second[:24], 'empty IV must be replaced by a random nonce'
    assert SM4Util.decrypt_gcm_to_string(KEY, first) == STRING_PT
    assert SM4Util.decrypt_gcm_to_string(KEY, second) == STRING_PT


def test_encrypt_gcm_empty_iv_with_aad_uses_random_nonce():
    """R1：空 IV + AAD 同样走向随机 12 字节，Tag 仍认证 AAD。"""
    pt = STRING_PT.encode('utf-8')
    first = SM4Util.encrypt_gcm(KEY, pt, iv=b'', aad=AAD)
    second = SM4Util.encrypt_gcm(KEY, pt, iv=b'', aad=AAD)

    assert first[:24] != second[:24], 'empty IV must be replaced by a random nonce'
    assert SM4Util.decrypt_gcm(KEY, first, aad=AAD) == pt
    assert SM4Util.decrypt_gcm(KEY, second, aad=AAD) == pt
    with pytest.raises(ValueError, match='authentication failed'):
        SM4Util.decrypt_gcm(KEY, first)


@pytest.mark.parametrize('name', [
    'encrypt_gcm',
    'encrypt_gcm_hex',
    'encrypt_gcm_base64',
    'encrypt_gcm_string',
    'encrypt_gcm_string_with_iv',
    'encrypt_gcm_string_with_iv_base64',
])
def test_all_gcm_entries_accept_empty_iv_as_random(name):
    """所有入口自动继承 R1：``iv=b''`` 成功、随机 12 字节、可解密回原文。"""
    pt_bytes = STRING_PT.encode('utf-8')
    calls = {
        'encrypt_gcm': lambda: SM4Util.encrypt_gcm(KEY, pt_bytes, iv=b''),
        'encrypt_gcm_hex': lambda: SM4Util.encrypt_gcm_hex(KEY, pt_bytes, iv=b''),
        'encrypt_gcm_base64': lambda: SM4Util.encrypt_gcm_base64(KEY, pt_bytes, iv=b''),
        'encrypt_gcm_string': lambda: SM4Util.encrypt_gcm_string(KEY, STRING_PT, iv=b''),
        'encrypt_gcm_string_with_iv': lambda: SM4Util.encrypt_gcm_string_with_iv(
            KEY, STRING_PT, iv=b''),
        'encrypt_gcm_string_with_iv_base64': lambda: SM4Util.encrypt_gcm_string_with_iv_base64(
            KEY, STRING_PT, iv=b''),
    }
    first = calls[name]()
    second = calls[name]()
    assert first != second, name
    assert SM4Util.decrypt_gcm(KEY, first) == pt_bytes, name
    assert SM4Util.decrypt_gcm(KEY, second) == pt_bytes, name


@pytest.mark.parametrize('name', [
    'encrypt_gcm',
    'encrypt_gcm_hex',
    'encrypt_gcm_base64',
    'encrypt_gcm_string',
    'encrypt_gcm_string_with_iv',
    'encrypt_gcm_string_with_iv_base64',
])
def test_gcm_docstring_documents_fixed_iv_scope(name):
    """所有带 iv 的加密入口统一写明"固定 IV 仅用于可复现场景"。"""
    assert '固定 IV 仅用于可复现场景' in getattr(SM4Util, name).__doc__, name