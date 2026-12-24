import base64
import re

# Hex text is accepted only when it is a whole number of bytes: an odd-length
# hex string can never be decoded and must not be silently reclassified as
# Base64 by callers that dispatch on the detected encoding.
_HEX_RE = re.compile(r"[0-9a-fA-F]+")

# Base64 body: standard alphabet plus the URL-safe "-_" variants. Padding is
# handled separately so unpadded input can be accepted too.
_B64_BODY_RE = re.compile(r"[A-Za-z0-9+/]+")

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def is_hex_string(s: str) -> bool:
    if not isinstance(s, str):
        return False
    s = s.strip()
    if not s or len(s) % 2 != 0:
        return False
    return _HEX_RE.fullmatch(s) is not None


def _normalize_base64(s: str) -> str:
    """Translate URL-safe characters and restore missing padding."""
    body = s.strip().replace("-", "+").replace("_", "/")
    remainder = len(body) % 4
    if remainder:
        body += "=" * (4 - remainder)
    return body


def is_base64_string(s: str) -> bool:
    if not isinstance(s, str):
        return False
    s = s.strip()
    if not s:
        return False
    body = s.rstrip("=")
    padding = len(s) - len(body)
    if not body or padding > 2 or not _B64_BODY_RE.fullmatch(body):
        return False
    # A padding-free value made only of hex digits whose length is not a
    # multiple of four is ambiguous with a malformed (odd-length) hex string.
    # Treat it as neither encoding so callers fail loudly instead of silently
    # decoding 16-bit fragments.
    if len(s) % 4 != 0 and all(ch in _HEX_DIGITS for ch in s):
        return False
    if len(body) % 4 == 1:
        return False
    try:
        base64.b64decode(_normalize_base64(s), validate=True)
        return True
    except Exception:
        return False


def hex_to_bytes(hex_str: str) -> bytes:
    return bytes.fromhex(hex_str.strip())


def bytes_to_hex(b: bytes) -> str:
    return b.hex()


def base64_to_bytes(s: str) -> bytes:
    """Decode Base64, tolerating missing padding and the URL-safe alphabet."""
    return base64.b64decode(_normalize_base64(s), validate=True)


def bytes_to_base64(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')


def detect_string_encoding(s: str) -> str:
    s = s.strip()
    if is_hex_string(s):
        return 'hex'
    if is_base64_string(s):
        return 'base64'
    return 'unknown'


def utf8_to_bytes(s: str) -> bytes:
    return s.encode('utf-8')


def bytes_to_utf8(b: bytes) -> str:
    return b.decode('utf-8')
