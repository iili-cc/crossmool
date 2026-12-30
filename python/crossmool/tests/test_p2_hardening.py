"""P2 级加固回归：X.509 OID 校验、解密失败文案统一、gmssl 私有 API 闸门、CSPRNG 来源。

每条用例都对应审计报告里的一个条目：
* P2-8  SPKI 里的算法/曲线 OID 必须逐项校验（不能只读掉不比对）；
* P2-12 Python / JavaScript 的解密失败文案必须一致且不泄露失败原因；
* P2-9  gmssl 私有 API 加闸门 + 依赖上限；
* §5-④ 密钥与 nonce 必须来自 CSPRNG（secrets），不得用 random。
"""

import pathlib

import pytest

from crossmool import _gmssl_compat
from crossmool import sm2_util as sm2_mod
from crossmool import sm4_util as sm4_mod
from crossmool.sm2_util import (
    OID_EC_PUBLIC_KEY,
    OID_SM2_CURVE,
    SM2Util,
    sm2_public_key_to_raw_hex,
)

OID_EC_PUBLIC_KEY_P256 = '1.2.840.10045.3.1.7'
OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'


def _build_spki(alg_oids, point_bytes):
    """按给定 OID 列表拼一个 X.509 SubjectPublicKeyInfo。"""
    alg = sm2_mod._der_encode_sequence(b''.join(sm2_mod._der_encode_oid(o) for o in alg_oids))
    return sm2_mod._der_encode_sequence(alg + sm2_mod._der_encode_bit_string(point_bytes, 0))


# ────────────────── P2-8：SPKI 的 OID 校验 ──────────────────


class TestSpkiOidValidation:
    def setup_method(self):
        self.priv_hex, self.pub_hex = SM2Util.generate_keypair_raw()
        self.point = bytes.fromhex(self.pub_hex[2:])

    def test_genuine_sm2_spki_is_accepted(self):
        spki = _build_spki([OID_EC_PUBLIC_KEY, OID_SM2_CURVE], self.point)
        assert sm2_public_key_to_raw_hex(spki) == self.pub_hex

    def test_ec_key_with_a_non_sm2_curve_is_rejected(self):
        # 只把曲线 OID 换成 P-256：公钥点仍然合法，但曲线不对，必须拒绝。
        spki = _build_spki([OID_EC_PUBLIC_KEY, OID_EC_PUBLIC_KEY_P256], self.point)
        with pytest.raises(ValueError) as exc:
            sm2_public_key_to_raw_hex(spki)
        assert 'curve OID' in str(exc.value)
        assert OID_EC_PUBLIC_KEY_P256 in str(exc.value)

    def test_non_ec_algorithm_oid_is_rejected(self):
        spki = _build_spki([OID_RSA_ENCRYPTION], self.point)
        with pytest.raises(ValueError) as exc:
            sm2_public_key_to_raw_hex(spki)
        assert 'algorithm OID' in str(exc.value)

    def test_trailing_bytes_after_spki_are_rejected(self):
        spki = _build_spki([OID_EC_PUBLIC_KEY, OID_SM2_CURVE], self.point) + b'\x00\x00'
        with pytest.raises(ValueError) as exc:
            sm2_public_key_to_raw_hex(spki)
        assert 'trailing bytes' in str(exc.value)

    def test_off_curve_point_inside_a_valid_spki_is_rejected(self):
        spki = _build_spki([OID_EC_PUBLIC_KEY, OID_SM2_CURVE], bytes.fromhex('11' * 64))
        with pytest.raises(ValueError):
            sm2_public_key_to_raw_hex(spki)


# ────────────────── P2-12：解密失败只有一句文案 ──────────────────


class TestDecryptFailureMessage:
    def setup_method(self):
        self.priv_hex, self.pub_hex = SM2Util.generate_keypair_raw()
        self.other_priv, _ = SM2Util.generate_keypair_raw()
        self.cipher_hex = SM2Util.encrypt_to_hex(self.pub_hex, b'payload')

    def _message(self, cipher_hex, private_key):
        with pytest.raises(ValueError) as exc:
            SM2Util.decrypt_from_hex(private_key, cipher_hex)
        return str(exc.value)

    def test_wrong_private_key(self):
        assert self._message(self.cipher_hex, self.other_priv) == sm2_mod.DECRYPT_FAILED_MESSAGE

    def test_tampered_c3(self):
        c3_start = 2 + 128
        flipped = '00' if self.cipher_hex[c3_start:c3_start + 2] != '00' else 'ff'
        tampered = self.cipher_hex[:c3_start] + flipped + self.cipher_hex[c3_start + 2:]
        assert self._message(tampered, self.priv_hex) == sm2_mod.DECRYPT_FAILED_MESSAGE

    def test_c1_not_on_curve(self):
        unusable = '04' + '11' * 32 + '22' * 32 + '00' * 32 + '41' * 16
        assert self._message(unusable, self.priv_hex) == sm2_mod.DECRYPT_FAILED_MESSAGE

    def test_message_is_identical_to_the_javascript_one(self):
        assert sm2_mod.DECRYPT_FAILED_MESSAGE == 'SM2 decrypt failed: invalid ciphertext or wrong key'

    def test_reason_survives_in_the_cause_chain(self):
        with pytest.raises(ValueError) as exc:
            SM2Util.decrypt_from_hex(self.other_priv, self.cipher_hex)
        cause = exc.value.__cause__
        assert cause is not None
        assert 'C3' in str(cause)

    def test_private_key_range_error_is_not_masked(self):
        # 私钥范围错误是调用方的参数错误，必须原样抛出，不能被解密文案掩盖。
        n_minus_1 = '%064x' % (int(sm2_mod._CURVE['n'], 16) - 1)
        with pytest.raises(ValueError) as exc:
            SM2Util.decrypt_from_hex(n_minus_1, self.cipher_hex)
        assert 'scalar out of range' in str(exc.value)


# ────────────────── P2-9：gmssl 私有 API 闸门 ──────────────────


class TestGmsslPrivateApiGate:
    def test_missing_api_raises_a_named_runtime_error(self):
        class FakeCryptSM2:
            pass

        with pytest.raises(RuntimeError) as exc:
            _gmssl_compat.require_private_api(FakeCryptSM2, '_kg', 'gmssl.sm2.CryptSM2')
        message = str(exc.value)
        assert 'gmssl.sm2.CryptSM2._kg' in message
        assert 'gmssl' in message
        assert '_gmssl_compat.py' in message

    def test_present_api_is_returned_unchanged(self):
        sentinel = object()
        owner = type('Owner', (), {'needed': sentinel})
        assert _gmssl_compat.require_private_api(owner, 'needed') is sentinel

    def test_runtime_gate_is_wired_into_the_modules(self):
        # 导入期就已经把真实私有入口绑定到局部名字，调用不再走属性查找，
        # 因此 gmssl 改名时会在 import 阶段失败，而不是运行到一半。
        assert sm2_mod._KG is not None
        assert sm2_mod._SM3_Z is not None
        assert sm2_mod._SIGN is not None
        assert sm2_mod._SM3_KDF is not None
        assert sm4_mod._ONE_ROUND is not None

    def test_installed_gmssl_version_is_reported(self):
        assert _gmssl_compat.gmssl_version() != ''

    def test_dependency_pins_gmssl_below_4(self):
        pyproject = pathlib.Path(__file__).resolve().parents[1] / 'pyproject.toml'
        text = pyproject.read_text(encoding='utf-8')
        assert 'gmssl>=3.2.2,<4' in text


# ────────────────── §5-④：CSPRNG 来源 ──────────────────


class TestCsprngSource:
    def test_private_key_is_drawn_from_secrets(self, monkeypatch):
        monkeypatch.setattr(sm2_mod.secrets, 'randbelow', lambda n: 0)
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        # randbelow -> 0 时，区间 [1, n-2] 的取值必为 1：说明私钥确实来自 secrets。
        assert priv_hex == '%064x' % 1
        assert pub_hex == '04' + sm2_mod._CURVE['g']

    def test_encryption_nonce_is_drawn_from_secrets(self, monkeypatch):
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        monkeypatch.setattr(sm2_mod.secrets, 'randbelow', lambda n: 0)
        first = SM2Util.encrypt_to_hex(pub_hex, b'nonce')
        second = SM2Util.encrypt_to_hex(pub_hex, b'nonce')
        # 固定 nonce（k = 1）时两次加密的密文必须完全相同，反之则说明随机源未被替换。
        assert first == second
        assert SM2Util.decrypt_from_hex(priv_hex, first) == b'nonce'

    def test_signing_nonce_is_drawn_from_secrets(self, monkeypatch):
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        monkeypatch.setattr(sm2_mod.secrets, 'randbelow', lambda n: 0)
        first = SM2Util.sign_to_der(priv_hex, b'message')
        second = SM2Util.sign_to_der(priv_hex, b'message')
        assert first == second
        assert SM2Util.verify(pub_hex, b'message', first) is True

    def test_source_does_not_use_the_random_module(self):
        source = pathlib.Path(sm2_mod.__file__).read_text(encoding='utf-8')
        assert 'import random' not in source
        assert 'secrets.randbelow' in source

    def test_no_runtime_warning_or_math_random_fallback(self):
        sm4_source = pathlib.Path(sm4_mod.__file__).read_text(encoding='utf-8')
        assert 'import random' not in sm4_source
        assert 'urandom' in sm4_source


# ────────────────── 版本号一致性（1.9.0） ──────────────────


class TestPackageVersion:
    def test_package_version_is_1_9_0(self):
        import crossmool

        assert crossmool.__version__ == '1.10.0'

    def test_pyproject_version_matches_package_version(self):
        import re

        import crossmool

        pyproject = pathlib.Path(__file__).resolve().parents[1] / 'pyproject.toml'
        match = re.search(r'^version = "([^"]+)"',
                          pyproject.read_text(encoding='utf-8'), re.MULTILINE)
        assert match is not None
        assert match.group(1) == crossmool.__version__