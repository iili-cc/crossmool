"""crossmool 1.10.0 — Seal 傻瓜门面（7 个模块级函数）。

本模块是"不需要懂密码学名词"的入口层：调用方只要提供字符串，不需要知道
模式、编码、IV、AAD、填充这些概念，就能在 5 分钟内写对 7 行代码。8 种语言的
名字、参数顺序、默认值、返回物与错误行为完全同构，权威口径见
``userdoc/1.10.0-seal-facade-contract.md``。

固定行为（契约 §1 / §4）
-------------------------
- 默认加密算法：SM4-GCM + 随机 12 字节 IV + Hex 输出；
  线格式 ``Hex(IV(12) ‖ CT ‖ Tag(16))``。
- 所有输出小写 Hex、无分隔、无前缀（B-10）；``decrypt`` 入场自动识别
  Hex 与 Base64，调用方无需声明。
- 错误口径（契约 §3）：入参错误抛 :class:`ValueError`，运算失败抛
  :class:`RuntimeError`。

"吸收既有 API 不一致"的实现说明
--------------------------------
本包 1.9.3 及以前的底层入口命名与参数顺序并不统一：``SM2Util.sign`` 是
``(private_key, content: str)``，``SM2Util.sign_to_hex`` 是
``(private_key, content: bytes)``，``SM2Util.verify`` 是
``(public_key, content: bytes, signature)``，而
``SM2Util.generate_keypair_hex()`` 返回 ``dict`` 而不是 ``tuple``。门面把
这些差异全部吸收在本文件内部：对外只有 ``(data, key)`` 一种顺序、只吃
``str``，内部自己取字节、取字段，绝不把底层的历史包袱泄露给调用方。

本模块**只做门面**，不复制任何密码学核心：加密/解密复用
:class:`crossmool.sm4_util.SM4Util`，摘要/认证复用
:class:`crossmool.sm3_util.SM3Util`，签名/验签复用
:class:`crossmool.sm2_util.SM2Util`。
"""

from typing import Optional

from crossmool.encoding import bytes_to_hex, hex_to_bytes, is_hex_string
from crossmool.sm2_util import SM2Util
from crossmool.sm3_util import SM3Util
from crossmool.sm4_util import GCM_IV_SIZE, SM4Util

__all__ = [
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "hmac",
    "sign",
    "verify",
]

# 契约 §2 / B-1：SM4 密钥是 16 字节，字符串形态固定 32 个十六进制字符。
_KEY_HEX_LEN = 32
# 契约 §2 / B-2：GCM IV 是 12 字节，字符串形态固定 24 个十六进制字符。
_IV_HEX_LEN = GCM_IV_SIZE * 2
# 契约 §2 / B-6：SM2 原始私钥 32 字节（64 个十六进制字符）。
_PRIVATE_KEY_HEX_LEN = 64
# 契约 §2 / B-6：SM2 非压缩公钥 04‖X‖Y，65 字节（130 个十六进制字符）。
_PUBLIC_KEY_HEX_LEN = 130

# 契约 §2：encoding 只允许这两个值。
_ENCODINGS = ("hex", "base64")


# ---------------------------------------------------------------------------
# 入参校验：全部集中在下面几个私有函数里。
#
# 统一返回"已经解析好的真实值"，错误一律抛 ValueError（入参错误）。门面的
# 每个出口在动手之前都会先跑完校验，避免"密钥错但密文已经算了一半"这种
# 半成品状态，也让 8 种语言的报错时机保持一致。
# ---------------------------------------------------------------------------

def _require_str(value: object, name: str) -> str:
    """要求某个入参是 ``str``（各语言门面只吃字符串）。"""
    if not isinstance(value, str):
        raise ValueError('%s must be a string' % name)
    return value


def _parse_key_hex(key: str) -> bytes:
    """解析 32 位 Hex 的 SM4 密钥（B-1）：空、非 Hex、长度不符都是入参错误。"""
    _require_str(key, 'key')
    if not is_hex_string(key):
        raise ValueError('invalid key: expected 32 hex chars (16 bytes)')
    raw = hex_to_bytes(key)
    if len(raw) * 2 != _KEY_HEX_LEN:
        raise ValueError('invalid key: expected 32 hex chars (16 bytes)')
    return raw


def _parse_iv_hex(iv: str) -> Optional[bytes]:
    """解析 24 位 Hex 的 GCM IV（B-2）；省略/空串返回 ``None``（→ 随机 IV）。"""
    _require_str(iv, 'iv')
    if iv == '':
        return None
    if not is_hex_string(iv):
        raise ValueError('invalid iv: expected 24 hex chars (12 bytes)')
    raw = hex_to_bytes(iv)
    if len(raw) != GCM_IV_SIZE:
        raise ValueError('invalid iv: expected 24 hex chars (12 bytes)')
    return raw


def _parse_private_key_hex(private_key: str) -> str:
    """校验 64 位 Hex 的 SM2 原始私钥（B-6），返回小写形态。"""
    _require_str(private_key, 'private_key')
    if not is_hex_string(private_key):
        raise ValueError('invalid private key: expected 64 hex chars (32 bytes)')
    if len(private_key.strip()) != _PRIVATE_KEY_HEX_LEN:
        raise ValueError('invalid private key: expected 64 hex chars (32 bytes)')
    return private_key.strip().lower()


def _parse_public_key_hex(public_key: str) -> str:
    """校验 130 位 Hex 的 SM2 非压缩公钥 ``04‖X‖Y``（B-6），返回小写形态。"""
    _require_str(public_key, 'public_key')
    if not is_hex_string(public_key):
        raise ValueError(
            'invalid public key: expected 130 hex chars (04||X||Y)')
    s = public_key.strip().lower()
    if len(s) != _PUBLIC_KEY_HEX_LEN or not s.startswith('04'):
        raise ValueError(
            'invalid public key: expected 130 hex chars (04||X||Y)')
    return s


def _parse_encoding(encoding: str) -> bool:
    """校验输出编码，返回 ``to_base64`` 开关。"""
    _require_str(encoding, 'encoding')
    if encoding not in _ENCODINGS:
        raise ValueError("invalid encoding: expected 'hex' or 'base64'")
    return encoding == 'base64'


def _decode_sealed(sealed: str, key: bytes, aad: bytes) -> bytes:
    """解密核心（Hex / Base64 自动识别由底层 ``decrypt_gcm`` 完成）。"""
    return SM4Util.decrypt_gcm(key, sealed, aad)


# ---------------------------------------------------------------------------
# 7 个公开入口（名字、参数顺序、默认值 8 语言同构，见契约 §2）
# ---------------------------------------------------------------------------

def keygen() -> str:
    """生成 SM4 随机密钥，返回 **32 位小写 Hex 字符串**（16 字节）。

    Returns:
        32 个十六进制字符的密钥，可直接喂给 :func:`encrypt` / :func:`hmac`。
    """
    return SM4Util.generate_key_hex()


def encrypt(plain: str, key: str, aad: str = '', iv: str = '',
            encoding: str = 'hex') -> str:
    """加密任意字符串，默认 SM4-GCM + 随机 IV + 小写 Hex 输出。

    Args:
        plain: 明文（UTF-8）。空字符串合法（B-3），可正常解回空串。
        key: 32 位 Hex 密钥（16 字节），可由 :func:`keygen` 产出。
        aad: 附加认证数据（UTF-8），只进 Tag 不进密文；默认空（不参与）。
        iv: 24 位 Hex（12 字节）；省略或空串 → 随机 12 字节 IV。
        encoding: 输出编码，只允许 ``'hex'``（默认）或 ``'base64'``。

    Returns:
        ``Hex(IV(12) ‖ CT ‖ Tag(16))``（``encoding='hex'``），全部小写。

    Raises:
        ValueError: 明文/密钥/AAD/IV/编码入参非法（B-1、B-2、B-10）。
        RuntimeError: 加密运算失败。
    """
    _require_str(plain, 'plain')
    key_bytes = _parse_key_hex(key)
    aad_text = _require_str(aad, 'aad')
    iv_bytes = _parse_iv_hex(iv)
    to_base64 = _parse_encoding(encoding)

    try:
        sealed = SM4Util.encrypt_gcm(
            key_bytes,
            plain.encode('utf-8'),
            iv=iv_bytes,
            aad=aad_text.encode('utf-8'),
            to_base64=to_base64,
        )
    except ValueError:
        # 走到这里说明校验已通过、失败出在运算层（例如 IV 长度在底层被拒），
        # 按契约 §3 归为运算失败。
        raise RuntimeError('seal encrypt failed') from None
    return sealed


def decrypt(sealed: str, key: str, aad: str = '') -> str:
    """解密：入场自动识别 Hex 与 Base64，返回 UTF-8 明文字符串。

    Args:
        sealed: 密文，Hex 或 Base64 均可（不需要调用方声明，契约 §2）。
        key: 32 位 Hex 密钥（16 字节）。
        aad: 与加密时完全一致的附加认证数据；不一致即认证失败。

    Returns:
        解密出的明文字符串（空密文可解回空串）。

    Raises:
        ValueError: 密钥/AAD/密文编码入参非法，或密文过短。
        RuntimeError: 认证失败（AAD 不一致）、或明文不是合法 UTF-8（B-8、B-9）。
    """
    key_bytes = _parse_key_hex(key)
    aad_text = _require_str(aad, 'aad')
    _require_str(sealed, 'sealed')

    # 密文既不是 Hex 也不是 Base64 属于调用方入参问题，必须原样抛 ValueError；
    # 已经能解码但认证失败才是运算失败（RuntimeError）。
    try:
        plain_bytes = _decode_sealed(sealed, key_bytes, aad_text.encode('utf-8'))
    except ValueError as exc:
        if 'must be Hex or Base64' in str(exc):
            raise
        raise RuntimeError('seal decrypt failed: %s' % exc) from exc

    try:
        return plain_bytes.decode('utf-8')
    except UnicodeDecodeError as exc:
        # B-9：绝不静默替换字符。
        raise RuntimeError(
            'seal decrypt failed: plaintext is not valid UTF-8') from exc


def digest(data: str) -> str:
    """SM3 摘要，返回 **64 位小写 Hex 字符串**。

    Args:
        data: 待摘要数据（UTF-8）。空字符串合法（B-4）。

    Returns:
        64 个十六进制字符的 SM3 摘要。
    """
    _require_str(data, 'data')
    try:
        return SM3Util.digest_str(data)
    except ValueError:
        raise RuntimeError('seal digest failed') from None


def hmac(data: str, key: str) -> str:
    """HMAC-SM3，返回 **64 位小写 Hex 字符串**。

    Args:
        data: 待认证数据（UTF-8），空字符串合法（B-4）。
        key: **32 位 Hex** 密钥（16 字节），与 :func:`keygen` 输出可直接互喂（B-5）。

    Returns:
        64 个十六进制字符的 HMAC-SM3 值。

    Raises:
        ValueError: 密钥为空、非 Hex 或长度不为 32 个十六进制字符（B-5）。
        RuntimeError: 运算失败。
    """
    _require_str(data, 'data')
    key_bytes = _parse_key_hex(key)
    try:
        return SM3Util.hmac_to_str(key_bytes, data.encode('utf-8'))
    except ValueError:
        raise RuntimeError('seal hmac failed') from None


def sign(data: str, private_key: str) -> str:
    """SM2 签名，返回 **DER 编码的小写 Hex 字符串**（长度 140~144）。

    底层 ``SM2Util`` 的历史包袱在这里被吸收：``sign(private_key, content: str)``
    与 ``sign_to_hex(private_key, content: bytes)`` 的参数顺序都是"密钥在前"，
    门面统一成"数据在前、只吃 str"，内部自己取 UTF-8 字节。

    Args:
        data: 待签名数据（UTF-8），空字符串合法（B-4）。
        private_key: 64 位 Hex 原始私钥（B-6）。

    Returns:
        DER 签名的小写 Hex（140~144 个字符）。

    Raises:
        ValueError: 私钥格式非法。
        RuntimeError: 签名运算失败。
    """
    _require_str(data, 'data')
    priv_hex = _parse_private_key_hex(private_key)
    try:
        return SM2Util.sign_to_hex(priv_hex, data.encode('utf-8'))
    except ValueError as exc:
        raise RuntimeError('seal sign failed: %s' % exc) from exc


def verify(data: str, signature: str, public_key: str) -> bool:
    """SM2 验签，返回**布尔值**（签名无效返回 ``False``，不抛异常 —— B-7）。

    Args:
        data: 原始数据（UTF-8）。
        signature: DER 签名的 Hex 字符串。
        public_key: 130 位 Hex 公钥（``04‖X‖Y``）。

    Returns:
        签名有效为 ``True``，无效为 ``False``。

    Raises:
        ValueError: 签名或公钥的编码/长度非法（B-7：只有这种情况才报错）。
        RuntimeError: 验签运算失败。
    """
    _require_str(data, 'data')
    _require_str(signature, 'signature')
    if not is_hex_string(signature):
        raise ValueError('invalid signature: expected hex string')
    pub_hex = _parse_public_key_hex(public_key)

    try:
        result = SM2Util.verify(pub_hex, data.encode('utf-8'), signature.strip())
    except ValueError as exc:
        # 公钥不在 SM2 曲线上属于"入参非法"，保持 ValueError；其余运算问题
        # 统一收敛成 RuntimeError。
        if 'not on the SM2 curve' in str(exc):
            raise
        raise RuntimeError('seal verify failed: %s' % exc) from exc
    return bool(result)


# 便于调试与文档生成：对外暴露的 7 个入口名字（契约 §2）。
__seal_entries__ = ('keygen', 'encrypt', 'decrypt', 'digest', 'hmac', 'sign',
                    'verify')