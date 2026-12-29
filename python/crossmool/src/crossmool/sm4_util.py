"""crossmool 的 SM2/SM3/SM4 工具集。

关于 SM4-CBC / SM4-ECB 的弃用标注方式（1.6.0 起）
------------------------------------------------
CBC 与 ECB 仅用于互通已经固化的老系统报文：二者都没有完整性保护（无 MAC /
认证标签），CBC 还额外允许填充预言（padding oracle）与块重排攻击，ECB 会直接
暴露明文结构（相同明文块产生相同密文块）。因此新增的 CBC/ECB 函数一律标注
``Deprecated since 1.6.0``，并在首行明确写出"仅兼容、无完整性保护、新项目必须
使用 SM4-GCM"。

本库刻意**不**在运行时抛出 ``DeprecationWarning``：
1. 老系统一旦调用量很大，每次调用都发一条警告会淹没日志，真正的错误反而看不见；
2. 互通探针（interop-150 矩阵）会高频调用这两个模式，运行时警告会让探针输出
   充满噪声，干扰检查点判定；
3. 8 个语言的弃用手段都是静态的（``__declspec(deprecated)`` /
   ``[[deprecated]]`` / ``@Deprecated`` / ``[Obsolete]`` / ``// Deprecated:`` /
   ``@deprecated`` / ``#[deprecated]``），只有 Python 有运行时警告机制。为了让
   8 语言行为保持一致，Python 也只在源码/文档层面标注，不改变运行时行为。

如果需要认证加密，请使用 :meth:`SM4Util.encrypt_gcm` / ``encrypt_gcm_hex``。
"""

import hmac
from os import urandom
from typing import Optional, Union

from crossmool.encoding import (
    bytes_to_hex, hex_to_bytes, bytes_to_base64, base64_to_bytes,
    is_hex_string, is_base64_string
)
from gmssl import sm4
from crossmool._gmssl_compat import require_private_api

# gmssl 私有 API 的导入期存在性检查（见 crossmool/_gmssl_compat.py）。
# CBC/ECB 的填充处理依赖原始 32 轮变换 one_round 与轮密钥 sk，这两者都是私有实现。
_ONE_ROUND = require_private_api(sm4.CryptSM4, 'one_round', 'gmssl.sm4.CryptSM4')

GCM_IV_SIZE = 12   # 96 bits
GCM_TAG_SIZE = 16  # 128 bits
BLOCK_SIZE = 16
CBC_IV_SIZE = 16   # CBC 的 IV 与分组等长（128 bit）

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def _inc32(counter: bytes) -> bytes:
    """GCM counter increment (increment the rightmost 32 bits)"""
    counter_int = int.from_bytes(counter, 'big')
    low_32 = (counter_int & 0xFFFFFFFF) + 1
    result = (counter_int & ~0xFFFFFFFF) | (low_32 & 0xFFFFFFFF)
    return result.to_bytes(16, 'big')

def _gf128_mul(x: int, y: int) -> int:
    """Multiply two elements in GF(2^128) with reduction polynomial x^128+x^7+x^2+x+1"""
    R = 0xE1000000000000000000000000000000
    MASK = (1 << 128) - 1
    z = 0
    v = y
    for i in range(128):
        if x & (1 << (127 - i)):
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z & MASK

def _ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """GHASH computation for GCM"""
    h_int = int.from_bytes(h, 'big')

    aad_padded = aad + b'\x00' * ((16 - len(aad) % 16) % 16)
    ct_padded = ciphertext + b'\x00' * ((16 - len(ciphertext) % 16) % 16)
    len_block = (len(aad) * 8).to_bytes(8, 'big') + (len(ciphertext) * 8).to_bytes(8, 'big')

    y = 0
    for i in range(0, len(aad_padded), 16):
        y ^= int.from_bytes(aad_padded[i:i + 16], 'big')
        y = _gf128_mul(y, h_int)
    for i in range(0, len(ct_padded), 16):
        y ^= int.from_bytes(ct_padded[i:i + 16], 'big')
        y = _gf128_mul(y, h_int)
    y ^= int.from_bytes(len_block, 'big')
    y = _gf128_mul(y, h_int)

    return y.to_bytes(16, 'big')

def _sm4_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt exactly one 16-byte block with SM4 (ECB, no padding).

    gmssl's ``crypt_ecb`` applies PKCS#7 padding internally and returns 32
    bytes for a 16-byte input, so truncating its output to 16 bytes relied on a
    side effect. ``one_round`` performs the raw 32-round block transformation,
    which is the primitive GCM/CTR needs.
    """
    if len(block) != BLOCK_SIZE:
        raise ValueError('SM4 block must be exactly 16 bytes')
    crypt = sm4.CryptSM4()
    crypt.set_key(key, sm4.SM4_ENCRYPT)
    sk = require_private_api(crypt, 'sk', 'gmssl.sm4.CryptSM4 instance')
    return bytes(_ONE_ROUND(crypt, sk, list(block)))

def _sm4_ecb_decrypt_block(key: bytes, block: bytes) -> bytes:
    """用 SM4 解密恰好一个 16 字节分组（ECB，无填充）。

    gmssl 的 ``crypt_ecb`` 解密时会调用 ``pkcs7_unpadding``（实现为
    ``data[:-data[-1]]``：既不校验填充值，空输入还会抛 ``IndexError``），
    因此 CBC/ECB 的填充校验不能交给它。这里同样使用 ``one_round`` 这一原始
    分组变换，把填充逻辑留在本模块中实现。
    """
    if len(block) != BLOCK_SIZE:
        raise ValueError('SM4 block must be exactly 16 bytes')
    crypt = sm4.CryptSM4()
    crypt.set_key(key, sm4.SM4_DECRYPT)
    sk = require_private_api(crypt, 'sk', 'gmssl.sm4.CryptSM4 instance')
    return bytes(_ONE_ROUND(crypt, sk, list(block)))

def _sm4_ctr_encrypt(key: bytes, counter: bytes, plaintext: bytes) -> bytes:
    """SM4 CTR mode encryption"""
    result = bytearray()
    for i in range(0, len(plaintext), BLOCK_SIZE):
        keystream = _sm4_ecb_encrypt_block(key, counter)
        block = plaintext[i:i + BLOCK_SIZE]
        result.extend(_xor_bytes(keystream[:len(block)], block))
        counter = _inc32(counter)
    return bytes(result)

def _detect_and_decode(s: str) -> bytes:
    """Auto-detect Hex/Base64 encoding and decode to bytes"""
    if is_hex_string(s):
        return hex_to_bytes(s)
    if is_base64_string(s):
        return base64_to_bytes(s)
    raise ValueError("Input string must be Hex or Base64 encoded")

def _normalize_aad(aad: Optional[bytes]) -> bytes:
    """把 AAD 参数统一成字节串（所有 GCM 出口共用同一套语义）。

    - ``None`` 与 ``b''`` 都表示"无 AAD"，规范化为 ``b''``。GCM 的 GHASH 对空
      AAD 与省略 AAD 的处理完全一致，因此两者的线格式逐字节相同。
    - 任意 ``bytes`` / ``bytearray`` / ``memoryview`` 原样使用：不做 strip、
      不用真值判断，所以 ``b'\\x00'``（1 个 0x00 字节）仍是 1 字节 AAD，绝不
      会静默退化成"无 AAD"。
    - 其他类型（例如 ``str``）直接抛 ``TypeError``，不静默转换。

    "不传 AAD"入口的唯一实现点：Python 侧不另设无 AAD 函数，而是所有 GCM 入口的
    ``aad`` 都带默认值 ``b''`` 并在这里归一化，于是"不传"== ``aad=b''`` ==
    ``aad=None``，一律进入同一段 GCM 核心。
    """
    if aad is None:
        return b''
    if isinstance(aad, bytes):
        return aad
    if isinstance(aad, (bytearray, memoryview)):
        return bytes(aad)
    raise TypeError('GCM AAD must be bytes or None')

# ---------------------------------------------------------------------------
# SM4-CBC / SM4-ECB（PKCS#7）——弃用兼容模式
#
# 线格式（与 userdoc/sm4-cbc-ecb-spec.md 及各语言实现逐字节一致）：
#   key        16 字节；字符串形态为 32 个十六进制字符
#   padding    PKCS#7，块长 16，永远至少补一个字节；
#              len % 16 == 0 时补整块 0x10 * 16；空明文补一个填充块
#   CBC 输出   Hex(IV[16] || ciphertext)，默认随机 IV
#   ECB 输出   Hex(ciphertext)，无 IV、确定性输出
#
# 填充与去填充在本模块内实现（不依赖 gmssl 的 pkcs7_padding/unpadding），
# 解密侧按整块逐字节比较校验填充，不做提前返回。
# ---------------------------------------------------------------------------

def _to_plaintext_bytes(plaintext: Union[str, bytes]) -> bytes:
    """把明文统一成字节串：``str`` 按 UTF-8 编码，``bytes`` 原样使用。"""
    if isinstance(plaintext, str):
        return plaintext.encode('utf-8')
    if isinstance(plaintext, (bytes, bytearray)):
        return bytes(plaintext)
    raise TypeError('plaintext must be str or bytes')

def _parse_sm4_hex_key(key_hex: str) -> bytes:
    """解析 32 个十六进制字符的 SM4 密钥。

    与 GCM 的密钥路径保持一致：大小写不敏感；非 hex 或长度不符直接报错，
    绝不静默截断或补零。
    """
    if not isinstance(key_hex, str) or not is_hex_string(key_hex):
        raise ValueError('invalid SM4 hex key: expected 32 hex chars')
    key = hex_to_bytes(key_hex)
    if len(key) != BLOCK_SIZE:
        raise ValueError('invalid SM4 hex key: expected 16 bytes (32 hex chars)')
    return key

def _decode_ciphertext_hex(ciphertext_hex: str) -> bytes:
    """解析密文十六进制串；非 hex 直接报错。"""
    if not isinstance(ciphertext_hex, str) or not is_hex_string(ciphertext_hex):
        raise ValueError('invalid SM4 ciphertext hex')
    return hex_to_bytes(ciphertext_hex)

def _pkcs7_pad(data: bytes) -> bytes:
    """按 PKCS#7 补填充（块长 16）：对齐时补整块 0x10，空数据补一个填充块。"""
    pad = BLOCK_SIZE - (len(data) % BLOCK_SIZE)  # 永远落在 1..16
    return data + bytes([pad]) * pad

def _pkcs7_unpad(data: bytes) -> bytes:
    """校验并去除 PKCS#7 填充。

    末字节 ``p`` 必须满足 ``1 <= p <= 16``，且末尾 ``p`` 个字节全部等于 ``p``。
    比较按整段逐字节进行（``diff |= b ^ p``，不提前返回），避免把填充检查做成
    可计时的预言。校验失败抛 ``ValueError``，绝不返回未去填充的数据。
    """
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError(
            'invalid SM4 ciphertext: length must be a positive multiple of 16 bytes')
    pad = data[-1]
    if pad < 1 or pad > BLOCK_SIZE:
        raise ValueError('invalid SM4 padding')
    diff = 0
    for b in data[-pad:]:
        diff |= b ^ pad
    if diff != 0:
        raise ValueError('invalid SM4 padding')
    return data[:-pad]

def _sm4_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """SM4-CBC 加密（调用方已完成 PKCS#7 填充），返回不含 IV 的密文。"""
    output = bytearray()
    previous = iv
    for i in range(0, len(plaintext), BLOCK_SIZE):
        block = _xor_bytes(plaintext[i:i + BLOCK_SIZE], previous)
        previous = _sm4_ecb_encrypt_block(key, block)
        output.extend(previous)
    return bytes(output)

def _sm4_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """SM4-CBC 解密（返回仍带 PKCS#7 填充的明文）。"""
    output = bytearray()
    previous = iv
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        output.extend(_xor_bytes(_sm4_ecb_decrypt_block(key, block), previous))
        previous = block
    return bytes(output)

def _sm4_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """SM4-ECB 加密（调用方已完成 PKCS#7 填充）。"""
    output = bytearray()
    for i in range(0, len(plaintext), BLOCK_SIZE):
        output.extend(_sm4_ecb_encrypt_block(key, plaintext[i:i + BLOCK_SIZE]))
    return bytes(output)

def _sm4_ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """SM4-ECB 解密（返回仍带 PKCS#7 填充的明文）。"""
    output = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        output.extend(_sm4_ecb_decrypt_block(key, ciphertext[i:i + BLOCK_SIZE]))
    return bytes(output)


def generate_cbc_iv() -> bytes:
    """生成 16 字节（128 bit）随机 CBC IV。

    IV 无需保密但**不可复用**：同一密钥下重复使用 IV 会泄露明文块之间的关系。
    """
    return urandom(CBC_IV_SIZE)

def encrypt_cbc_hex(key_hex: str, plaintext: Union[str, bytes]) -> str:
    """SM4-CBC 加密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 仅为互通既有老系统而保留，默认使用随机 IV，
    输出 ``Hex(IV[16] || ciphertext)``。

    Args:
        key_hex: 32 个十六进制字符（16 字节）的密钥。
        plaintext: ``str``（按 UTF-8 编码）或 ``bytes`` 明文。

    Returns:
        十六进制字符串：前 32 个字符为 IV，其后为 PKCS#7 填充后的密文。

    Raises:
        ValueError: 密钥非法。
        TypeError: 明文字符串类型不支持。
    """
    key = _parse_sm4_hex_key(key_hex)
    iv = generate_cbc_iv()
    ciphertext = _sm4_cbc_encrypt(key, iv, _pkcs7_pad(_to_plaintext_bytes(plaintext)))
    return bytes_to_hex(iv + ciphertext)

def encrypt_cbc_hex_iv(key_hex: str, plaintext: Union[str, bytes],
                       iv_hex: str) -> str:
    """SM4-CBC 加密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 使用调用方指定的 IV，供已知答案测试与老报文互通
    使用；生产调用方应省略 IV 走随机 IV 路径。输出 ``Hex(IV[16] || ciphertext)``。

    Args:
        key_hex: 32 个十六进制字符（16 字节）的密钥。
        plaintext: ``str``（按 UTF-8 编码）或 ``bytes`` 明文。
        iv_hex: 32 个十六进制字符（16 字节）的 IV。

    Returns:
        十六进制字符串：IV 前置，其后为 PKCS#7 填充后的密文。

    Raises:
        ValueError: 密钥或 IV 非法。
        TypeError: 明文字符串类型不支持。
    """
    key = _parse_sm4_hex_key(key_hex)
    if not isinstance(iv_hex, str) or not is_hex_string(iv_hex):
        raise ValueError('invalid SM4 CBC IV: expected 32 hex chars')
    iv = hex_to_bytes(iv_hex)
    if len(iv) != CBC_IV_SIZE:
        raise ValueError('invalid SM4 CBC IV: expected 16 bytes (32 hex chars)')
    ciphertext = _sm4_cbc_encrypt(key, iv, _pkcs7_pad(_to_plaintext_bytes(plaintext)))
    return bytes_to_hex(iv + ciphertext)

def decrypt_cbc_hex(key_hex: str, ciphertext_hex: str) -> bytes:
    """SM4-CBC 解密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 输入 ``Hex(IV[16] || ciphertext)``，前 32 个 hex
    字符作为 IV；解密后校验 PKCS#7 填充，填充非法即报错，绝不会返回部分去填充
    的数据。

    Args:
        key_hex: 32 个十六进制字符（16 字节）的密钥。
        ciphertext_hex: 十六进制字符串，长度为 IV + 至少一个分组。

    Returns:
        去填充后的明文字节。

    Raises:
        ValueError: 密钥非法、密文长度/格式非法或填充非法。
    """
    key = _parse_sm4_hex_key(key_hex)
    raw = _decode_ciphertext_hex(ciphertext_hex)
    if len(raw) < CBC_IV_SIZE + BLOCK_SIZE or (len(raw) - CBC_IV_SIZE) % BLOCK_SIZE != 0:
        raise ValueError(
            'invalid SM4-CBC ciphertext: expected IV (16 bytes) followed by '
            'at least one 16-byte block')
    iv = raw[:CBC_IV_SIZE]
    ciphertext = raw[CBC_IV_SIZE:]
    return _pkcs7_unpad(_sm4_cbc_decrypt(key, iv, ciphertext))

def decrypt_cbc_to_str(key_hex: str, ciphertext_hex: str) -> str:
    """SM4-CBC 解密并返回 UTF-8 字符串（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 等价于 :func:`decrypt_cbc_hex` 后再按 UTF-8 解码。

    Raises:
        ValueError: 密钥非法、密文长度/格式非法或填充非法。
        UnicodeDecodeError: 明文不是合法 UTF-8。
    """
    return decrypt_cbc_hex(key_hex, ciphertext_hex).decode('utf-8')

def encrypt_ecb_hex(key_hex: str, plaintext: Union[str, bytes]) -> str:
    """SM4-ECB 加密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: ECB 为确定性加密，相同明文块会产生相同密文块，
    会暴露明文结构；仅为互通既有老系统而保留。输出 ``Hex(ciphertext)``，无 IV。

    Args:
        key_hex: 32 个十六进制字符（16 字节）的密钥。
        plaintext: ``str``（按 UTF-8 编码）或 ``bytes`` 明文。

    Returns:
        PKCS#7 填充后的密文十六进制字符串。

    Raises:
        ValueError: 密钥非法。
        TypeError: 明文字符串类型不支持。
    """
    key = _parse_sm4_hex_key(key_hex)
    ciphertext = _sm4_ecb_encrypt(key, _pkcs7_pad(_to_plaintext_bytes(plaintext)))
    return bytes_to_hex(ciphertext)

def decrypt_ecb_hex(key_hex: str, ciphertext_hex: str) -> bytes:
    """SM4-ECB 解密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 输入 ``Hex(ciphertext)``，长度必须为正的 16 字节
    整数倍；解密后校验 PKCS#7 填充，填充非法即报错。

    Args:
        key_hex: 32 个十六进制字符（16 字节）的密钥。
        ciphertext_hex: 十六进制字符串密文。

    Returns:
        去填充后的明文字节。

    Raises:
        ValueError: 密钥非法、密文长度/格式非法或填充非法。
    """
    key = _parse_sm4_hex_key(key_hex)
    raw = _decode_ciphertext_hex(ciphertext_hex)
    if not raw or len(raw) % BLOCK_SIZE != 0:
        raise ValueError(
            'invalid SM4-ECB ciphertext: length must be a positive multiple '
            'of 16 bytes')
    return _pkcs7_unpad(_sm4_ecb_decrypt(key, raw))

def decrypt_ecb_to_str(key_hex: str, ciphertext_hex: str) -> str:
    """SM4-ECB 解密并返回 UTF-8 字符串（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

    Deprecated since 1.6.0: 等价于 :func:`decrypt_ecb_hex` 后再按 UTF-8 解码。

    Raises:
        ValueError: 密钥非法、密文长度/格式非法或填充非法。
        UnicodeDecodeError: 明文不是合法 UTF-8。
    """
    return decrypt_ecb_hex(key_hex, ciphertext_hex).decode('utf-8')

class SM4Util:
    @staticmethod
    def generate_key() -> bytes:
        return urandom(16)

    @staticmethod
    def generate_key_hex() -> str:
        return bytes_to_hex(SM4Util.generate_key())

    @staticmethod
    def generate_key_base64() -> str:
        return bytes_to_base64(SM4Util.generate_key())

    @staticmethod
    def parse_hex_key(hex_key: str) -> bytes:
        return hex_to_bytes(hex_key)

    @staticmethod
    def encrypt_gcm(key: bytes, plaintext: bytes, iv: Optional[bytes] = None,
                    aad: Optional[bytes] = b'', to_base64: bool = False) -> str:
        """
        SM4 GCM encrypt; returns Hex(IV[12] + ciphertext + Tag[16]) or Base64.

        Argument order follows the crossmool-wide 1.8.0 canonical contract
        ``(key, plaintext, iv, aad, to_base64)``: the key always comes first,
        the data second, then the IV, then the AAD, and the output-encoding
        switch is always the **last** parameter in every language of crossmool.
        C uses an ``out`` pointer rather than a boolean for that last slot.
        ``aad`` is optional and defaults to empty; when it is empty (``None`` or
        ``b''``) the wire bytes are the same in every language, and
        byte-identical to the pre-AAD API.

        AAD is authenticated by the tag but is **not** carried on the wire: the
        decrypting side must supply exactly the same AAD or authentication
        fails.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        三种写法 ``不传`` / ``aad=b''`` / ``aad=None`` 走同一段 GCM 核心
        （:func:`_normalize_aad` 把 ``None`` 与 ``b''`` 统一成 ``b''``），
        输出逐字节相同，线格式不因是否传 AAD 而改变。

        ``iv`` 默认 ``None``（随机 IV）。1.9.2 统一规则 R1：``iv`` 为 ``None``
        或长度为 0（``b''``）都视为"未提供 IV"，由 CSPRNG 生成 12 字节随机 IV；
        其它非 12 字节长度一律抛 ``ValueError``（消息含 ``12 bytes``），绝不静默
        截断或补零。IV 始终随密文输出，线格式恒为
        ``Hex|Base64(IV[12] ‖ CT ‖ Tag[16])``。

        固定 IV 仅用于可复现场景
        （已知答案测试、跨语言夹具、老报文互通）；生产调用方必须省略，同一密钥
        重复使用 IV 会同时摧毁 GCM 的机密性与真实性。
        """
        if len(key) != 16:
            raise ValueError('SM4 key must be 16 bytes')

        aad = _normalize_aad(aad)
        if iv is None or len(iv) == 0:
            iv = urandom(GCM_IV_SIZE)
        elif len(iv) != GCM_IV_SIZE:
            raise ValueError('SM4 GCM IV must be 12 bytes')
        j0 = iv + b'\x00\x00\x00\x01'
        h = _sm4_ecb_encrypt_block(key, b'\x00' * 16)
        ciphertext = _sm4_ctr_encrypt(key, _inc32(j0), plaintext)
        ghash_result = _ghash(h, aad, ciphertext)
        j0_encrypted = _sm4_ecb_encrypt_block(key, j0)
        tag = _xor_bytes(ghash_result, j0_encrypted)

        combined = iv + ciphertext + tag
        if to_base64:
            return bytes_to_base64(combined)
        return bytes_to_hex(combined)

    @staticmethod
    def decrypt_gcm(key: bytes, ciphertext_str: str, aad: Optional[bytes] = b'') -> bytes:
        """
        SM4 GCM decrypt; auto-detects Hex/Base64 input encoding.

        ``aad`` must match the value used at encryption time. A missing or
        different AAD raises ``ValueError`` (authentication failed); plaintext
        is never returned in that case. ``aad=None`` is equivalent to ``b''``.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        与 :meth:`encrypt_gcm` 共用 :func:`_normalize_aad`：``None`` 与 ``b''``
        都归一化为 ``b''``，因此"不传 AAD 加密 → 不传 AAD 解密"必然成功。
        """
        if len(key) != 16:
            raise ValueError('SM4 key must be 16 bytes')

        aad = _normalize_aad(aad)
        combined = _detect_and_decode(ciphertext_str)
        if len(combined) < GCM_IV_SIZE + GCM_TAG_SIZE:
            raise ValueError('Invalid GCM ciphertext: too short')

        iv = combined[:GCM_IV_SIZE]
        tag = combined[-GCM_TAG_SIZE:]
        ciphertext = combined[GCM_IV_SIZE:-GCM_TAG_SIZE]

        j0 = iv + b'\x00\x00\x00\x01'
        h = _sm4_ecb_encrypt_block(key, b'\x00' * 16)
        ghash_result = _ghash(h, aad, ciphertext)
        j0_encrypted = _sm4_ecb_encrypt_block(key, j0)
        computed_tag = _xor_bytes(ghash_result, j0_encrypted)

        if not hmac.compare_digest(computed_tag, tag):
            raise ValueError('SM4 GCM decryption failed (authentication failed)')

        return _sm4_ctr_encrypt(key, _inc32(j0), ciphertext)

    @staticmethod
    def encrypt_gcm_hex(key: bytes, plaintext: bytes, iv: Optional[bytes] = None,
                        aad: Optional[bytes] = b'') -> str:
        """SM4 GCM encrypt, canonical AAD shape ``(key, plaintext, iv, aad)``, Hex output.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`encrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。

        ``iv`` 默认 ``None``（随机 IV）；``iv=None`` 或 ``iv=b''`` → 随机 12 字节，
        其它长度抛 ``ValueError``（消息含 ``12 bytes``）。固定 IV 仅用于可复现场景。
        """
        return SM4Util.encrypt_gcm(key, plaintext, iv=iv, to_base64=False, aad=aad)

    @staticmethod
    def encrypt_gcm_base64(key: bytes, plaintext: bytes, iv: Optional[bytes] = None,
                           aad: Optional[bytes] = b'') -> str:
        """SM4 GCM encrypt, canonical AAD shape ``(key, plaintext, iv, aad)``, Base64 output.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`encrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。

        ``iv`` 默认 ``None``（随机 IV）；``iv=None`` 或 ``iv=b''`` → 随机 12 字节，
        其它长度抛 ``ValueError``（消息含 ``12 bytes``）。固定 IV 仅用于可复现场景。
        """
        return SM4Util.encrypt_gcm(key, plaintext, iv=iv, to_base64=True, aad=aad)

    @staticmethod
    def decrypt_gcm_from_hex(key: bytes, hex_str: str, aad: Optional[bytes] = b'') -> bytes:
        """SM4 GCM decrypt, Hex input only, canonical shape ``(key, ciphertext, aad)``.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`decrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。
        """
        if not is_hex_string(hex_str):
            raise ValueError("Input must be Hex encoded")
        return SM4Util.decrypt_gcm(key, hex_str, aad)

    @staticmethod
    def decrypt_gcm_from_base64(key: bytes, base64_str: str,
                                aad: Optional[bytes] = b'') -> bytes:
        """SM4 GCM decrypt, Base64 input only, canonical shape ``(key, ciphertext, aad)``.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`decrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。
        """
        if not is_base64_string(base64_str):
            raise ValueError("Input must be Base64 encoded")
        return SM4Util.decrypt_gcm(key, base64_str, aad)

    @staticmethod
    def encrypt_gcm_string(key: bytes, plain_text: str, aad: Optional[bytes] = b'',
                           to_base64: bool = False, *, iv: Optional[bytes] = None) -> str:
        """SM4 GCM encrypt a UTF-8 string.

        1.8.0 规范尾部顺序 ``(key, plain_text, aad, to_base64)``：AAD 在编码开关之前，
        ``to_base64`` 永远是最后一个位置参数。1.9.0 起追加**关键字专用**的 ``iv``
        （``*`` 之后、默认 ``None``=随机 IV）：老的位置参数调用逐字节不变，规范顺序
        ``key → data → iv → aad`` 用关键字写成
        ``encrypt_gcm_string(key, text, iv=iv, aad=aad)`` 即可。

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`encrypt_gcm`（单一核心），不因缺省 AAD 走独立分支；指定 ``iv``
        时转调既有具名出口 :meth:`encrypt_gcm_string_with_iv` /
        :meth:`encrypt_gcm_string_with_iv_base64`（薄包装，不复制密码逻辑）。

        固定 IV 仅用于可复现场景（已知答案测试、跨语言夹具、老报文互通）；生产调用方
        必须省略，同一密钥重复使用 IV 会同时摧毁 GCM 的机密性与真实性。

        1.9.2 统一规则 R1：``iv=None`` 或 ``iv=b''`` → 随机 12 字节 IV；
        其它长度抛 ``ValueError``（消息含 ``12 bytes``）。
        """
        if to_base64:
            return SM4Util.encrypt_gcm_string_with_iv_base64(
                key, plain_text, iv=iv, aad=aad)
        return SM4Util.encrypt_gcm_string_with_iv(key, plain_text, iv=iv, aad=aad)

    @staticmethod
    def encrypt_gcm_string_with_iv(key: bytes, plain_text: str, iv: Optional[bytes] = None,
                                   aad: Optional[bytes] = b'') -> str:
        """SM4 GCM encrypt a UTF-8 string in the canonical AAD shape
        ``(key, text, iv, aad)``; returns Hex. Use
        :meth:`encrypt_gcm_string_with_iv_base64` for Base64.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`encrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。

        ``iv`` 默认 ``None``（随机 IV）；``iv=None`` 或 ``iv=b''`` → 随机 12 字节，
        其它长度抛 ``ValueError``（消息含 ``12 bytes``）。固定 IV 仅用于可复现场景。
        """
        return SM4Util.encrypt_gcm(key, plain_text.encode('utf-8'), iv=iv,
                                   to_base64=False, aad=aad)

    @staticmethod
    def encrypt_gcm_string_with_iv_base64(key: bytes, plain_text: str,
                                          iv: Optional[bytes] = None,
                                          aad: Optional[bytes] = b'') -> str:
        """SM4 GCM encrypt a UTF-8 string with ``(key, text, iv, aad)``; returns Base64.

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`encrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。

        ``iv`` 默认 ``None``（随机 IV）；``iv=None`` 或 ``iv=b''`` → 随机 12 字节，
        其它长度抛 ``ValueError``（消息含 ``12 bytes``）。固定 IV 仅用于可复现场景。
        """
        return SM4Util.encrypt_gcm(key, plain_text.encode('utf-8'), iv=iv,
                                   to_base64=True, aad=aad)

    @staticmethod
    def decrypt_gcm_to_string(key: bytes, ciphertext_str: str,
                              aad: Optional[bytes] = b'') -> str:
        """SM4 GCM decrypt to a UTF-8 string; ``aad`` is appended at the end (backwards compatible).

        ``aad`` 不传（默认 ``b''``）等价于不使用 AAD，Tag 语义与不带 AAD 完全一致。
        转发到 :meth:`decrypt_gcm`（单一核心），不因缺省 AAD 走独立分支。
        """
        return SM4Util.decrypt_gcm(key, ciphertext_str, aad).decode('utf-8')

    # 以下为弃用兼容模式的类级入口，仅转发到模块级同名函数。
    # 首行同样标注：无完整性保护，仅兼容旧系统，新项目必须使用 SM4-GCM。

    @staticmethod
    def generate_cbc_iv() -> bytes:
        """生成 16 字节随机 CBC IV（弃用兼容模式；新项目必须使用 SM4-GCM）。"""
        return generate_cbc_iv()

    @staticmethod
    def encrypt_cbc_hex(key_hex: str, plaintext: Union[str, bytes]) -> str:
        """SM4-CBC 加密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`encrypt_cbc_hex`。
        """
        return encrypt_cbc_hex(key_hex, plaintext)

    @staticmethod
    def encrypt_cbc_hex_iv(key_hex: str, plaintext: Union[str, bytes],
                           iv_hex: str) -> str:
        """SM4-CBC 加密，使用指定 IV（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`encrypt_cbc_hex_iv`。
        """
        return encrypt_cbc_hex_iv(key_hex, plaintext, iv_hex)

    @staticmethod
    def decrypt_cbc_hex(key_hex: str, ciphertext_hex: str) -> bytes:
        """SM4-CBC 解密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`decrypt_cbc_hex`。
        """
        return decrypt_cbc_hex(key_hex, ciphertext_hex)

    @staticmethod
    def decrypt_cbc_to_str(key_hex: str, ciphertext_hex: str) -> str:
        """SM4-CBC 解密为字符串（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`decrypt_cbc_to_str`。
        """
        return decrypt_cbc_to_str(key_hex, ciphertext_hex)

    @staticmethod
    def encrypt_ecb_hex(key_hex: str, plaintext: Union[str, bytes]) -> str:
        """SM4-ECB 加密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`encrypt_ecb_hex`。
        """
        return encrypt_ecb_hex(key_hex, plaintext)

    @staticmethod
    def decrypt_ecb_hex(key_hex: str, ciphertext_hex: str) -> bytes:
        """SM4-ECB 解密（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`decrypt_ecb_hex`。
        """
        return decrypt_ecb_hex(key_hex, ciphertext_hex)

    @staticmethod
    def decrypt_ecb_to_str(key_hex: str, ciphertext_hex: str) -> str:
        """SM4-ECB 解密为字符串（仅兼容旧系统，无完整性保护；新项目必须使用 SM4-GCM）。

        Deprecated since 1.6.0: 详见模块级 :func:`decrypt_ecb_to_str`。
        """
        return decrypt_ecb_to_str(key_hex, ciphertext_hex)
