"""crossmool 1.10.0 Seal 傻瓜门面契约测试（对应契约 §4 / §5 / §6）。

覆盖 ``userdoc/1.10.0-seal-facade-contract.md`` §6 的 12 条必备测试，并补充
门面语义测试：SM2 签名/验签的正负例（§5 要求）、非 UTF-8 明文拒绝（B-9）、
小写 Hex 输出（B-10）、``encoding='base64'``、以及 7 个入口的名称/参数
顺序/默认值快照（§2，用于防止门面外壳漂移）。

固定向量逐字断言，常量与 8 种语言共用同一组值。
"""

import base64
import inspect
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))

import crossmool
from crossmool import SM2Util, SM4Util, seal

# ── 契约 §5 固定向量 ────────────────────────────────────────────────────
KEY = '00112233445566778899aabbccddeeff'
IV = '000102030405060708090a0b'
PLAIN = 'crossmool facade 1.10'
AAD = 'orderId=123'
SM4KEY_HMAC = '00112233445566778899aabbccddeeff'

CIPHER_NO_AAD = (
    '000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce58'
    '50a4679a9ee274dc0e412c2e27f2131d'
)
CIPHER_WITH_AAD = (
    '000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce58'
    '3e375b326b49b08736984db63f465bfd'
)
DIGEST_PLAIN = (
    'add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb'
)
HMAC_PLAIN = (
    '2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360'
)


@pytest.fixture(scope='module')
def keypair():
    """一次性 SM2 密钥对（生成两个，用于"错误公钥"负例）。"""
    first = SM2Util.generate_keypair_hex()
    second = SM2Util.generate_keypair_hex()
    return first, second


# ── §6-1 / §6-2：固定向量 1、2 ─────────────────────────────────────────

def test_vector_encrypt_without_aad():
    assert seal.encrypt(PLAIN, KEY, iv=IV) == CIPHER_NO_AAD


def test_vector_encrypt_with_aad():
    assert seal.encrypt(PLAIN, KEY, aad=AAD, iv=IV) == CIPHER_WITH_AAD


# ── §6-3 / §6-4：固定向量 3、4 ─────────────────────────────────────────

def test_vector_digest():
    assert seal.digest(PLAIN) == DIGEST_PLAIN


def test_vector_hmac():
    assert seal.hmac(PLAIN, SM4KEY_HMAC) == HMAC_PLAIN


# ── §6-5：省略 iv → 随机，两次不同，且都能解回原文 ──────────────────────

def test_random_iv_is_unique_and_roundtrips():
    first = seal.encrypt(PLAIN, KEY)
    second = seal.encrypt(PLAIN, KEY)
    assert first != second
    assert len(first) == len(CIPHER_NO_AAD)
    assert seal.decrypt(first, KEY) == PLAIN
    assert seal.decrypt(second, KEY) == PLAIN


def test_explicit_empty_iv_means_random():
    sealed = seal.encrypt(PLAIN, KEY, iv='')
    assert sealed != CIPHER_NO_AAD
    assert seal.decrypt(sealed, KEY) == PLAIN


# ── §6-6：decrypt 自动识别 Base64 ──────────────────────────────────────

def test_decrypt_auto_detects_base64():
    as_base64 = base64.b64encode(bytes.fromhex(CIPHER_NO_AAD)).decode('ascii')
    assert seal.decrypt(as_base64, KEY) == PLAIN
    # Hex 与 Base64 两种写法必须解出同一明文
    assert seal.decrypt(CIPHER_NO_AAD, KEY) == PLAIN


def test_encrypt_base64_encoding_roundtrips():
    sealed = seal.encrypt(PLAIN, KEY, aad=AAD, iv=IV, encoding='base64')
    assert base64.b64decode(sealed).hex() == CIPHER_WITH_AAD
    assert seal.decrypt(sealed, KEY, aad=AAD) == PLAIN


# ── §6-7：AAD 不匹配 → 报错（B-8） ─────────────────────────────────────

def test_aad_mismatch_raises():
    sealed = seal.encrypt(PLAIN, KEY, aad=AAD, iv=IV)
    with pytest.raises(RuntimeError):
        seal.decrypt(sealed, KEY, aad='orderId=124')
    # 漏传 AAD 同样是认证失败，绝不能返回乱码
    with pytest.raises(RuntimeError):
        seal.decrypt(sealed, KEY)


# ── §6-8：key 非法（B-1） ──────────────────────────────────────────────

@pytest.mark.parametrize('bad_key', [
    '',
    '00112233445566778899aabbccddeef',      # 31 位
    '00112233445566778899aabbccddeeff00',   # 34 位
    'zz112233445566778899aabbccddeeff',     # 非 Hex
    '00112233445566778899aabbccddeefg',     # 非 Hex
])
def test_invalid_key_rejected(bad_key):
    with pytest.raises(ValueError):
        seal.encrypt(PLAIN, bad_key)
    with pytest.raises(ValueError):
        seal.decrypt(CIPHER_NO_AAD, bad_key)
    with pytest.raises(ValueError):
        seal.hmac(PLAIN, bad_key)


# ── §6-9：iv 长度错（B-2） ─────────────────────────────────────────────

@pytest.mark.parametrize('bad_iv', [
    '000102030405060708090a0',      # 11 字节
    '000102030405060708090a0b0c',   # 13 字节
    '000102030405060708090a0b00',   # 13 字节（奇偶正确但长度错）
    '000102030405060708090a0z',     # 非 Hex
])
def test_invalid_iv_rejected(bad_iv):
    with pytest.raises(ValueError):
        seal.encrypt(PLAIN, KEY, iv=bad_iv)


# ── §6-10：空明文往返（B-3） ───────────────────────────────────────────

def test_empty_plaintext_roundtrip():
    sealed = seal.encrypt('', KEY, iv=IV)
    assert seal.decrypt(sealed, KEY) == ''
    # 随机 IV 路径同样成立
    assert seal.decrypt(seal.encrypt('', KEY), KEY) == ''


# ── §6-11：verify 篡改签名 → False（B-7） ──────────────────────────────

def test_verify_accepts_valid_signature(keypair):
    first, _ = keypair
    signature = seal.sign(PLAIN, first['privateKey'])
    assert 140 <= len(signature) <= 144
    assert signature == signature.lower()
    assert seal.verify(PLAIN, signature, first['publicKey']) is True


def test_verify_rejects_tampered_signature(keypair):
    first, _ = keypair
    signature = seal.sign(PLAIN, first['privateKey'])
    # 逐位篡改首个十六进制字符
    tampered_char = '0' if signature[0] != '0' else '1'
    tampered = tampered_char + signature[1:]
    assert seal.verify(PLAIN, tampered, first['publicKey']) is False


def test_verify_rejects_tampered_data_and_wrong_key(keypair):
    first, second = keypair
    signature = seal.sign(PLAIN, first['privateKey'])
    assert seal.verify(PLAIN + 'x', signature, first['publicKey']) is False
    assert seal.verify(PLAIN, signature, second['publicKey']) is False


def test_verify_raises_only_on_malformed_input(keypair):
    first, _ = keypair
    signature = seal.sign(PLAIN, first['privateKey'])
    with pytest.raises(ValueError):
        seal.verify(PLAIN, 'not-hex-signature', first['publicKey'])
    with pytest.raises(ValueError):
        seal.verify(PLAIN, signature, '04deadbeef')


def test_sign_accepts_empty_data(keypair):
    first, _ = keypair
    signature = seal.sign('', first['privateKey'])
    assert seal.verify('', signature, first['publicKey']) is True


def test_invalid_private_key_rejected():
    with pytest.raises(ValueError):
        seal.sign(PLAIN, '')
    with pytest.raises(ValueError):
        seal.sign(PLAIN, '00' * 31)
    with pytest.raises(ValueError):
        seal.sign(PLAIN, 'zz' * 32)


# ── §6-12：keygen 输出 32 位小写 Hex，两次不相同 ───────────────────────

def test_keygen_shape_and_uniqueness():
    first = seal.keygen()
    second = seal.keygen()
    assert len(first) == 32 and len(second) == 32
    assert first == first.lower()
    assert all(ch in '0123456789abcdef' for ch in first)
    assert first != second
    # 产出可直接互喂 encrypt / hmac
    assert seal.decrypt(seal.encrypt(PLAIN, first), first) == PLAIN
    assert len(seal.hmac(PLAIN, first)) == 64


# ── B-9：明文不是合法 UTF-8 → decrypt 报错 ─────────────────────────────

def test_decrypt_rejects_non_utf8_plaintext():
    sealed = SM4Util.encrypt_gcm(bytes.fromhex(KEY), b'\xff\xfe\x00', iv=bytes.fromhex(IV))
    with pytest.raises(RuntimeError):
        seal.decrypt(sealed, KEY)


# ── B-10：输出小写 Hex、无前缀、无分隔 ─────────────────────────────────

def test_outputs_are_lowercase_hex():
    sealed = seal.encrypt(PLAIN, KEY, aad=AAD, iv=IV)
    for value in (sealed, seal.digest(PLAIN), seal.hmac(PLAIN, KEY)):
        assert value == value.lower()
        assert all(ch in '0123456789abcdef' for ch in value)
        assert not value.startswith('0x')


# ── 其它入参错误面 ─────────────────────────────────────────────────────

def test_invalid_encoding_rejected():
    with pytest.raises(ValueError):
        seal.encrypt(PLAIN, KEY, encoding='utf8')


def test_non_string_inputs_rejected():
    with pytest.raises(ValueError):
        seal.encrypt(b'bytes', KEY)
    with pytest.raises(ValueError):
        seal.digest(b'bytes')
    with pytest.raises(ValueError):
        seal.decrypt(CIPHER_NO_AAD, KEY, aad=b'bytes')


def test_decrypt_rejects_unrecognized_ciphertext_encoding():
    with pytest.raises(ValueError):
        seal.decrypt('这不是 Hex 也不是 Base64', KEY)


def test_decrypt_rejects_too_short_ciphertext():
    with pytest.raises(RuntimeError):
        seal.decrypt('000102030405060708090a0b', KEY)


def test_digest_empty_string_is_legal():
    # SM3('') 的已知答案，证明空字符串走的是真实摘要而不是被拒路径
    assert seal.digest('') == (
        '1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b'
    )


# ── §2：门面外壳不得漂移（名称 / 参数顺序 / 默认值） ────────────────────

def test_facade_signatures_are_frozen():
    expected = {
        'keygen': [],
        'encrypt': ['plain', 'key', 'aad', 'iv', 'encoding'],
        'decrypt': ['sealed', 'key', 'aad'],
        'digest': ['data'],
        'hmac': ['data', 'key'],
        'sign': ['data', 'private_key'],
        'verify': ['data', 'signature', 'public_key'],
    }
    for name, params in expected.items():
        fn = getattr(seal, name)
        assert list(inspect.signature(fn).parameters) == params

    defaults = {p.name: p.default
                for p in inspect.signature(seal.encrypt).parameters.values()
                if p.default is not inspect.Parameter.empty}
    assert defaults == {'aad': '', 'iv': '', 'encoding': 'hex'}
    assert inspect.signature(seal.decrypt).parameters['aad'].default == ''


def test_package_reexports_facade():
    for name in ('keygen', 'encrypt', 'decrypt', 'digest', 'hmac', 'sign', 'verify'):
        assert name in crossmool.__all__
        assert getattr(crossmool, name) is getattr(seal, name)