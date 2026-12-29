import hmac

from gmssl import sm3
from os import urandom
from crossmool.encoding import (
    bytes_to_hex, bytes_to_base64, hex_to_bytes, base64_to_bytes,
    is_hex_string, is_base64_string
)

class SM3Util:
    @staticmethod
    def digest(data: bytes) -> bytes:
        return bytes.fromhex(sm3.sm3_hash(list(data)))

    @staticmethod
    def digest_to_hex(data: bytes) -> str:
        return sm3.sm3_hash(list(data))

    @staticmethod
    def digest_to_bytes(data: bytes) -> bytes:
        return SM3Util.digest(data)

    @staticmethod
    def digest_to_base64(data: bytes) -> str:
        return bytes_to_base64(SM3Util.digest(data))

    @staticmethod
    def digest_to_str(data: bytes, to_base64: bool = False) -> str:
        digest_bytes = SM3Util.digest(data)
        if to_base64:
            return bytes_to_base64(digest_bytes)
        return bytes_to_hex(digest_bytes)

    @staticmethod
    def digest_str(input_str: str, to_base64: bool = False) -> str:
        # The empty string is a legitimate SM3 input (KAT
        # 1ab21d83...82aa2b); only a wrong type is rejected here.
        if not isinstance(input_str, str):
            raise ValueError("input_str must be a str")
        data = input_str.encode('utf-8')
        digest_bytes = SM3Util.digest(data)
        if to_base64:
            return bytes_to_base64(digest_bytes)
        return bytes_to_hex(digest_bytes)

    @staticmethod
    def hmac(key: bytes, data: bytes) -> bytes:
        block_size = 64
        if len(key) > block_size:
            key = SM3Util.digest(key)
        if len(key) < block_size:
            key = key + b"\x00" * (block_size - len(key))
        o_key = bytes((b ^ 0x5C) for b in key)
        i_key = bytes((b ^ 0x36) for b in key)
        inner = sm3.sm3_hash(list(i_key + data))
        inner_bytes = bytes.fromhex(inner)
        outer = sm3.sm3_hash(list(o_key + inner_bytes))
        return bytes.fromhex(outer)

    @staticmethod
    def hmac_from_str(key_str: str, data_str: str) -> bytes:
        """HMAC-SM3，字符串重载。

        跨语言契约（1.7.0 起，8 种语言一致）：
        - data_str 一律按 UTF-8 原样取字节，不做 Hex/Base64 探测，
          空字符串合法（RFC 2104 允许空消息）；
        - key_str 先按 Hex 解码，不是合法 Hex 时按标准 Base64 解码，
          两者都不是则抛 ValueError，绝不退化为 UTF-8。
        """
        if not key_str:
            raise ValueError("key_str cannot be empty")

        if is_hex_string(key_str):
            key_bytes = hex_to_bytes(key_str)
        elif is_base64_string(key_str):
            key_bytes = base64_to_bytes(key_str)
        else:
            raise ValueError("key_str must be Hex string or Base64 string")

        data_bytes = data_str.encode('utf-8') if isinstance(data_str, str) else data_str
        return SM3Util.hmac(key_bytes, data_bytes)

    @staticmethod
    def hmac_to_hex(key: bytes, data: bytes) -> str:
        return bytes_to_hex(SM3Util.hmac(key, data))

    @staticmethod
    def hmac_to_base64(key: bytes, data: bytes) -> str:
        return bytes_to_base64(SM3Util.hmac(key, data))

    @staticmethod
    def hmac_to_str(key: bytes, data: bytes, to_base64: bool = False) -> str:
        hmac_bytes = SM3Util.hmac(key, data)
        if to_base64:
            return bytes_to_base64(hmac_bytes)
        return bytes_to_hex(hmac_bytes)

    @staticmethod
    def hmac_str(key_str: str, data_str: str, to_base64: bool = False) -> str:
        hmac_bytes = SM3Util.hmac_from_str(key_str, data_str)
        if to_base64:
            return bytes_to_base64(hmac_bytes)
        return bytes_to_hex(hmac_bytes)

    @staticmethod
    def generate_hmac_key(key_length: int = 32) -> bytes:
        if key_length < 32:
            raise ValueError("key_length must be >= 32")
        return urandom(key_length)

    @staticmethod
    def generate_hmac_key_to_str(key_length: int = 32, to_base64: bool = False) -> str:
        key_bytes = SM3Util.generate_hmac_key(key_length)
        if to_base64:
            return bytes_to_base64(key_bytes)
        return bytes_to_hex(key_bytes)

    @staticmethod
    def hmac_verify(key_str: str, data_str: str, received_hmac: str) -> bool:
        """Verify an HMAC-SM3 value in constant time.

        ``received_hmac`` may be carried as Hex or Base64; both are decoded to
        raw bytes and compared with :func:`hmac.compare_digest`, so a mismatch
        never short-circuits on the first differing character.
        """
        if not isinstance(received_hmac, str):
            return False
        expected = SM3Util.hmac_from_str(key_str, data_str)
        received = received_hmac.strip()
        if is_hex_string(received):
            received_bytes = hex_to_bytes(received)
        elif is_base64_string(received):
            received_bytes = base64_to_bytes(received)
        else:
            return False
        return hmac.compare_digest(expected, received_bytes)
