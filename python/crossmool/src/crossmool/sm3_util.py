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
    def hmac(data: bytes, key: bytes) -> bytes:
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
    def hmac_from_str(data_str: str, key_str: str) -> bytes:
        if not key_str or not key_str.strip():
            raise ValueError("key_str cannot be empty")
        if not data_str or not data_str.strip():
            raise ValueError("data_str cannot be empty")

        if is_hex_string(key_str):
            key_bytes = hex_to_bytes(key_str)
        elif is_base64_string(key_str):
            key_bytes = base64_to_bytes(key_str)
        else:
            raise ValueError("key_str must be Hex string or Base64 string")

        if is_hex_string(data_str):
            data_bytes = hex_to_bytes(data_str)
        elif is_base64_string(data_str):
            data_bytes = base64_to_bytes(data_str)
        else:
            data_bytes = data_str.encode('utf-8')

        return SM3Util.hmac(data_bytes, key_bytes)

    @staticmethod
    def hmac_to_hex(data: bytes, key: bytes) -> str:
        return bytes_to_hex(SM3Util.hmac(data, key))

    @staticmethod
    def hmac_to_base64(data: bytes, key: bytes) -> str:
        return bytes_to_base64(SM3Util.hmac(data, key))

    @staticmethod
    def hmac_to_str(data: bytes, key: bytes, to_base64: bool = False) -> str:
        hmac_bytes = SM3Util.hmac(data, key)
        if to_base64:
            return bytes_to_base64(hmac_bytes)
        return bytes_to_hex(hmac_bytes)

    @staticmethod
    def hmac_str(data_str: str, key_str: str, to_base64: bool = False) -> str:
        hmac_bytes = SM3Util.hmac_from_str(data_str, key_str)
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
    def hmac_verify(data_str: str, key_str: str, received_hmac: str) -> bool:
        """Verify an HMAC-SM3 value in constant time.

        ``received_hmac`` may be carried as Hex or Base64; both are decoded to
        raw bytes and compared with :func:`hmac.compare_digest`, so a mismatch
        never short-circuits on the first differing character.
        """
        if not isinstance(received_hmac, str):
            return False
        expected = SM3Util.hmac_from_str(data_str, key_str)
        received = received_hmac.strip()
        if is_hex_string(received):
            received_bytes = hex_to_bytes(received)
        elif is_base64_string(received):
            received_bytes = base64_to_bytes(received)
        else:
            return False
        return hmac.compare_digest(expected, received_bytes)
