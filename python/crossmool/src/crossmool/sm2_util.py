import secrets
from hmac import compare_digest

from gmssl import sm2, sm3
from crossmool.encoding import (
    is_hex_string,
    is_base64_string,
    hex_to_bytes,
    bytes_to_hex,
    base64_to_bytes,
    bytes_to_base64,
    utf8_to_bytes,
)
from crossmool.der import DerReader

# SM2 signature/verification user ID (kept identical to Java BouncyCastle)
USER_ID = b"1234567812345678"

# Raw public key sizes in bytes: 64 (X||Y), 65 (0x04||X||Y), 33 (compressed point).
RAW_PUBLIC_KEY_LENGTHS = (64, 65, 33)

# Raw private scalar size in bytes.
RAW_PRIVATE_KEY_LENGTH = 32

# Raw r||s signature size in bytes. A DER-encoded SM2 signature is 8..72 bytes
# and is therefore classified by this length as well (never by the tag byte).
RAW_SIGNATURE_LENGTH = 64

# SM2 recommended curve parameters, read from gmssl so both layers agree.
_CURVE = sm2.default_ecc_table
_CURVE_P = int(_CURVE['p'], 16)
_CURVE_A = int(_CURVE['a'], 16)
_CURVE_B = int(_CURVE['b'], 16)
_CURVE_N = int(_CURVE['n'], 16)

# Iteration bound for the encrypt/sign retry loops. Each iteration draws a
# fresh CSPRNG nonce; the retry probability is negligible, so this bound is
# only a safety net against a broken RNG.
_MAX_NONCE_ATTEMPTS = 64


def _scalar_hex(value: int) -> str:
    """Format a scalar as a fixed 32-byte lowercase hex string."""
    return '%064x' % value


def _random_scalar_hex(low: int, high: int) -> str:
    """Draw a uniformly random scalar in [low, high] from the OS CSPRNG.

    ``secrets`` is used instead of ``gmssl.func.random_hex``: gmssl's helper is
    built on :mod:`random` (Mersenne Twister), which is not cryptographically
    secure and must never produce SM2 private keys or nonces.
    """
    if low < 1 or high < low:
        raise ValueError('Invalid SM2 scalar range')
    return _scalar_hex(low + secrets.randbelow(high - low + 1))


def _point_on_curve(x: int, y: int) -> bool:
    """True when (x, y) satisfies the SM2 curve equation y^2 = x^3 + ax + b."""
    if not (0 <= x < _CURVE_P and 0 <= y < _CURVE_P):
        return False
    return (y * y - (x * x * x + _CURVE_A * x + _CURVE_B)) % _CURVE_P == 0


def _point_bytes_on_curve(point_bytes: bytes) -> bool:
    """True when point_bytes is 64 bytes X||Y forming an SM2 curve point."""
    if len(point_bytes) != 64:
        return False
    return _point_on_curve(
        int.from_bytes(point_bytes[:32], 'big'),
        int.from_bytes(point_bytes[32:], 'big'),
    )


def _check_private_scalar(private_hex: str, upper: int) -> int:
    """Validate 1 <= d <= upper for an SM2 private scalar and return it."""
    d = int(private_hex, 16)
    if not 1 <= d <= upper:
        raise ValueError('Invalid SM2 private key: scalar out of range [1, %d]' % upper)
    return d


def _derive_public_key_hex(private_hex: str) -> str:
    """Compute the public point d*G and return it as 04||X||Y hex (130 chars)."""
    d = _check_private_scalar(private_hex, _CURVE_N - 1)
    temp = sm2.CryptSM2(private_key=private_hex, public_key='')
    point = temp._kg(d, _CURVE['g'])
    if point is None or len(point) != 128:
        raise ValueError('Failed to derive the SM2 public key')
    return '04' + point


def _kdf(xy_hex: str, out_len: int) -> bytes:
    """SM2 KDF (SM3 based), returning out_len bytes of keystream."""
    if out_len <= 0:
        return b''
    return bytes.fromhex(sm3.sm3_kdf(xy_hex.encode('utf8'), out_len))


def _sm3_hex(data: bytes) -> bytes:
    return bytes.fromhex(sm3.sm3_hash(list(data)))


def _split_ciphertext(cipher_bytes: bytes):
    """Split a raw C1C3C2 ciphertext strictly.

    Two raw layouts are accepted and nothing is guessed from a tag byte alone:
    the canonical ``04||X||Y||C3||C2`` form and the 64-byte-header form
    ``X||Y||C3||C2`` (C1 without the 0x04 marker, as produced by gmssl).

    Returns ``(c1_hex, c3_bytes, c2_bytes)`` where c1_hex is the 128-char
    X||Y hex form. The C1 point must be a valid point on the SM2 curve, so a
    tampered or malformed header is rejected instead of being decrypted.
    """
    candidates = []

    if len(cipher_bytes) >= 97 and cipher_bytes[0] == 0x04:
        c1 = cipher_bytes[1:65]
        c3 = cipher_bytes[65:97]
        c2 = cipher_bytes[97:]
        if c2 and _point_bytes_on_curve(c1):
            candidates.append(('04', c1.hex(), c3, c2))

    if len(cipher_bytes) >= 96:
        c1 = cipher_bytes[0:64]
        c3 = cipher_bytes[64:96]
        c2 = cipher_bytes[96:]
        if c2 and _point_bytes_on_curve(c1):
            candidates.append(('raw', c1.hex(), c3, c2))

    if not candidates:
        raise ValueError(
            'Invalid SM2 ciphertext: neither raw C1C3C2 (04||X||Y||C3||C2) '
            'nor raw C1C3C2 without the 0x04 marker (X||Y||C3||C2) with a C1 '
            'point on the SM2 curve'
        )
    # Both interpretations are valid points only with negligible probability
    # (~2^-128); the canonical 0x04-prefixed form wins that tie.
    chosen = candidates[0] if candidates[0][0] == '04' else candidates[-1]
    return chosen[1], chosen[2], chosen[3]


def _decompress_pub_hex(compressed_hex: str) -> str:
    """Decompress a 33-byte 0x02/0x03||X point into uncompressed 0x04||X||Y hex."""
    s = compressed_hex.strip().lower()
    prefix = int(s[:2], 16)
    if prefix not in (2, 3) or len(s) != 66:
        raise ValueError('Unsupported compressed public key encoding')
    curve_p = int(sm2.default_ecc_table['p'], 16)
    curve_a = int(sm2.default_ecc_table['a'], 16)
    curve_b = int(sm2.default_ecc_table['b'], 16)
    x = int(s[2:], 16)
    if x >= curve_p:
        raise ValueError('Invalid compressed public key: X out of range')
    rhs = (pow(x, 3, curve_p) + curve_a * x + curve_b) % curve_p
    # The SM2 prime satisfies p % 4 == 3, so the square root has a closed form.
    y = pow(rhs, (curve_p + 1) // 4, curve_p)
    if pow(y, 2, curve_p) != rhs:
        raise ValueError('Invalid compressed public key: X is not on the SM2 curve')
    if (y & 1) != (prefix - 2):
        y = curve_p - y
    return '04%064x%064x' % (x, y)


def _ensure_uncompressed_pubhex(hexstr: str) -> str:
    """Ensure the public key is in uncompressed form (04 + X + Y, 65 bytes / 130 hex chars).

    Length decides the branch: raw coordinates may start with any byte value
    (0x04 and 0x30 included), so no tag/prefix heuristic is applied.
    """
    s = hexstr.strip().lower()
    if len(s) == 128:
        result = '04' + s
    elif len(s) == 130 and s.startswith('04'):
        result = s
    elif len(s) == 66 and s[:2] in ('02', '03'):
        result = _decompress_pub_hex(s)
    else:
        raise ValueError('Unsupported public key hex length')
    # Reject off-curve points: gmssl happily computes with them, which turns a
    # malformed public key into silent nonsense (invalid-curve style attack).
    if not _point_bytes_on_curve(bytes.fromhex(result[2:])):
        raise ValueError('Invalid SM2 public key: point is not on the SM2 curve')
    return result

def sm2_public_key_to_raw_hex(key_input) -> str:
    """
    Convert a public key to raw uncompressed form (04 + X + Y, 66 bytes / 130 hex chars).
    Supports X.509 SPKI DER (HEX/Base64/bytes) and raw 65/64/33-byte forms
    (0x04||X||Y, X||Y, compressed 0x02/0x03||X) in HEX/Base64/bytes.
    """
    if isinstance(key_input, bytes):
        b = key_input
    else:
        s = key_input.strip()
        if is_hex_string(s):
            # Raw shapes are classified by length, never by the leading byte:
            # a raw coordinate may legitimately start with 0x04 or 0x30.
            if len(s) in (128, 66):
                return _ensure_uncompressed_pubhex(s)
            b = hex_to_bytes(s)
        elif is_base64_string(s):
            b = base64_to_bytes(s)
        else:
            try:
                return _ensure_uncompressed_pubhex(s)
            except ValueError as exc:
                raise ValueError('Unsupported public key format: %s' % exc)

    # Raw byte forms, again classified by length only.
    if len(b) in RAW_PUBLIC_KEY_LENGTHS:
        return _ensure_uncompressed_pubhex(bytes_to_hex(b))

    # X.509 SPKI DER format (starts with 0x30)
    if len(b) > 2 and b[0] == 0x30:
        try:
            spki = DerReader(b).read_sequence()
            # Read algorithm identifier (SEQUENCE)
            alg = spki.read_sequence()
            try:
                _ = alg.read_oid()  # EC OID
            except Exception:
                pass
            try:
                _ = alg.read_oid()  # Curve OID
            except Exception:
                pass
            # Read public key BIT STRING
            unused_bits, data = spki.read_bit_string()
            if unused_bits != 0:
                raise ValueError('Unsupported BIT STRING with unused bits')
            raw = bytes_to_hex(data)
            return _ensure_uncompressed_pubhex(raw)
        except Exception as e:
            raise ValueError(f'Failed to parse X.509 public key: {e}')

    # fallback: treat the input as raw bytes
    return _ensure_uncompressed_pubhex(bytes_to_hex(b))

def sm2_private_key_to_raw_hex(key_input) -> str:
    """
    Convert a private key to raw 32-byte HEX form.
    Supports PKCS#8 DER (HEX/Base64/bytes) and raw 64-char HEX.
    """
    if isinstance(key_input, bytes):
        b = key_input
    else:
        s = key_input.strip()
        if is_hex_string(s):
            # A raw scalar is exactly 64 hex chars. It is classified by length,
            # never by the leading byte: the scalar may start with 0x30, which is
            # also the ASN.1 SEQUENCE tag.
            if len(s) == 64:
                return s.lower()
            b = hex_to_bytes(s)
        elif is_base64_string(s):
            b = base64_to_bytes(s)
        else:
            raise ValueError('Unsupported private key format')

    # A raw scalar is exactly 32 bytes; every accepted DER encoding is longer.
    if len(b) == RAW_PRIVATE_KEY_LENGTH:
        return bytes_to_hex(b)

    if len(b) > 2 and b[0] == 0x30:
        # parse PKCS#8 DER format
        try:
            pki = DerReader(b).read_sequence()
            _ = pki.read_integer_bytes()  # version
            _ = pki.read_sequence()  # algorithm
            private_octets = pki.read_octet_string()
            # Parse ECPrivateKey from OCTET STRING
            ec = DerReader(private_octets).read_sequence()
            _ = ec.read_integer_bytes()  # version
            d_octets = ec.read_octet_string()  # private key bytes
            d_hex = bytes_to_hex(d_octets)
            if len(d_hex) < 64:
                d_hex = d_hex.rjust(64, '0')
            return d_hex
        except Exception as e:
            raise ValueError(f'Failed to parse PKCS#8 private key: {e}')

    # fallback: assume raw bytes
    hex_result = bytes_to_hex(b)
    if len(hex_result) < 64:
        hex_result = hex_result.rjust(64, '0')
    return hex_result

def _der_encode_int(i_bytes: bytes) -> bytes:
    """DER-encode an INTEGER."""
    bi = i_bytes.lstrip(b'\x00')
    if not bi:
        bi = b'\x00'
    if bi[0] & 0x80:
        bi = b'\x00' + bi
    length = len(bi)
    if length < 128:
        return b'\x02' + bytes([length]) + bi
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return b'\x02' + bytes([0x80 | len(len_bytes)]) + len_bytes + bi

def _der_encode_sequence(elements: bytes) -> bytes:
    """DER-encode a SEQUENCE."""
    length = len(elements)
    if length < 128:
        return b'\x30' + bytes([length]) + elements
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return b'\x30' + bytes([0x80 | len(len_bytes)]) + len_bytes + elements

def raw_rs_to_der(r_hex: str, s_hex: str) -> bytes:
    """Convert raw r||s into a DER-encoded signature."""
    r = bytes.fromhex(r_hex)
    s = bytes.fromhex(s_hex)
    r_enc = _der_encode_int(r)
    s_enc = _der_encode_int(s)
    return _der_encode_sequence(r_enc + s_enc)

# ────────────────── DER key encoding helpers ──────────────────

OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1'
OID_SM2_CURVE = '1.2.156.10197.1.301'

def _der_encode_oid(oid: str) -> bytes:
    """DER encode an OID string."""
    parts = [int(x) for x in oid.split('.')]
    result = [parts[0] * 40 + parts[1]]
    for v in parts[2:]:
        stack = [v & 0x7f]
        v >>= 7
        while v > 0:
            stack.insert(0, (v & 0x7f) | 0x80)
            v >>= 7
        result.extend(stack)
    content = bytes(result)
    if len(content) < 128:
        return b'\x06' + bytes([len(content)]) + content
    len_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, 'big')
    return b'\x06' + bytes([0x80 | len(len_bytes)]) + len_bytes + content

def _der_encode_octet_string(data: bytes) -> bytes:
    if len(data) < 128:
        return b'\x04' + bytes([len(data)]) + data
    len_bytes = len(data).to_bytes((len(data).bit_length() + 7) // 8, 'big')
    return b'\x04' + bytes([0x80 | len(len_bytes)]) + len_bytes + data

def _der_encode_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    content = bytes([unused_bits]) + data
    if len(content) < 128:
        return b'\x03' + bytes([len(content)]) + content
    len_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, 'big')
    return b'\x03' + bytes([0x80 | len(len_bytes)]) + len_bytes + content

def _der_encode_context_specific(tag_number: int, content: bytes) -> bytes:
    tag = 0xa0 | tag_number
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    len_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(len_bytes)]) + len_bytes + content

def _encode_public_key_to_der(pub_hex: str) -> bytes:
    """Encode raw-hex public key (130 chars, 04+X+Y) to X.509 SPKI DER."""
    pub_bytes = bytes.fromhex(pub_hex)  # 65 bytes
    alg_seq = _der_encode_sequence(
        _der_encode_oid(OID_EC_PUBLIC_KEY) + _der_encode_oid(OID_SM2_CURVE)
    )
    return _der_encode_sequence(alg_seq + _der_encode_bit_string(pub_bytes, 0))

def _encode_private_key_to_der(priv_hex: str, pub_hex: str) -> bytes:
    """Encode raw-hex keys to PKCS#8 PrivateKeyInfo DER."""
    d = bytes.fromhex(priv_hex)  # 32 bytes
    pub = bytes.fromhex(pub_hex)  # 65 bytes
    # ECPrivateKey (SEC1)
    ec_priv = _der_encode_sequence(
        _der_encode_int(b'\x01') +
        _der_encode_octet_string(d) +
        _der_encode_context_specific(1, _der_encode_bit_string(pub, 0))
    )
    # AlgorithmIdentifier
    alg_seq = _der_encode_sequence(
        _der_encode_oid(OID_EC_PUBLIC_KEY) + _der_encode_oid(OID_SM2_CURVE)
    )
    return _der_encode_sequence(
        _der_encode_int(b'\x00') + alg_seq + _der_encode_octet_string(ec_priv)
    )

def der_to_raw_rs(der_sig: bytes) -> (str, str):
    """Convert a DER-encoded signature back to r||s (strip DER INTEGER sign padding)."""
    d = DerReader(der_sig).read_sequence()
    r = d.read_integer_bytes()
    s = d.read_integer_bytes()
    # strip the leading 0x00 that DER INTEGER may add to represent a positive number
    r = r.lstrip(b'\x00') or b'\x00'
    s = s.lstrip(b'\x00') or b'\x00'
    r_hex = bytes_to_hex(r).rjust(64, '0')
    s_hex = bytes_to_hex(s).rjust(64, '0')
    return r_hex, s_hex

def _new_crypt(private_key='', public_key_hex=None, mode=0):
    """
    Construct a gmssl CryptSM2 instance while bypassing its __init__ lstrip("04")
    bug (which strips every leading '0'/'4' char instead of only the "04" prefix).
    gmssl internally expects the public key as 128 hex chars (X+Y, no 04 prefix).
    """
    crypt = sm2.CryptSM2(private_key=private_key, public_key='', mode=mode)
    if public_key_hex is not None:
        pub = public_key_hex.strip()
        if pub.startswith('04') and len(pub) == 130:
            pub = pub[2:]
        crypt.public_key = pub
    return crypt

class SM2Util:
    """
    SM2 encryption/decryption/signature utility class.
    Compatible with Java BouncyCastle SM2Engine (C1C3C2) and SM2Signer.

    Fully based on the low-level gmssl library to guarantee interop with Java BouncyCastle.
    """

    @staticmethod
    def generate_keypair_raw() -> (str, str):
        """Generate a raw keypair (private_hex, public_hex).

        The private scalar is drawn from the ``secrets`` CSPRNG in the valid
        range [1, n-2] and the public point is derived as d*G.
        """
        priv = _random_scalar_hex(1, _CURVE_N - 2)
        pub = _derive_public_key_hex(priv)
        return priv, pub

    @staticmethod
    def generate_keypair_hex() -> dict:
        """Generate a HEX keypair, returning {'publicKey': ..., 'privateKey': ...} (public key 130 chars, private key 64 chars)."""
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        return {'publicKey': pub_hex, 'privateKey': priv_hex}

    @staticmethod
    def generate_keypair_base64() -> dict:
        """Generate a Base64 keypair, returning {'publicKey': ..., 'privateKey': ...}."""
        priv_hex, pub_hex = SM2Util.generate_keypair_raw()
        return {
            'publicKey': bytes_to_base64(hex_to_bytes(pub_hex)),
            'privateKey': bytes_to_base64(hex_to_bytes(priv_hex))
        }

    @staticmethod
    def encrypt_to_hex(content: bytes, public_key) -> str:
        """
        Encrypt SM2 plaintext (C1C3C2 format, compatible with Java/Go).

        Standard C1C3C2 layout: 04||X(32)||Y(32)||C3(32)||C2(msg_len).

        The per-message nonce k is drawn from the ``secrets`` CSPRNG; gmssl's
        own ``encrypt`` cannot be used because it generates k with
        ``func.random_hex`` (Mersenne Twister).
        """
        pub_hex = sm2_public_key_to_raw_hex(public_key)
        data = bytes(content)
        if not data:
            raise ValueError('SM2 plaintext must not be empty')

        crypt = _new_crypt(private_key='', public_key_hex=pub_hex, mode=1)
        for _ in range(_MAX_NONCE_ATTEMPTS):
            k = int(_random_scalar_hex(1, _CURVE_N - 1), 16)
            c1 = crypt._kg(k, _CURVE['g'])
            xy = crypt._kg(k, crypt.public_key)
            if c1 is None or xy is None:
                continue
            x2, y2 = xy[:64], xy[64:]
            t = _kdf(xy, len(data))
            if not t or not any(t):
                # KDF output must not be all zero (GB/T 32918.4).
                continue
            c2 = bytes(a ^ b for a, b in zip(data, t))
            c3 = _sm3_hex(bytes.fromhex(x2) + data + bytes.fromhex(y2))
            return '04' + c1 + c3.hex() + c2.hex()
        raise ValueError('SM2 encryption failed: no usable nonce generated')

    @staticmethod
    def encrypt_to_bytes(content: bytes, public_key) -> bytes:
        """Encrypt SM2 plaintext and return the C1C3C2 ciphertext bytes."""
        return bytes.fromhex(SM2Util.encrypt_to_hex(content, public_key))

    @staticmethod
    def decrypt_from_bytes(cipher_bytes: bytes, private_key) -> bytes:
        """Decrypt C1C3C2 ciphertext bytes and return the plaintext bytes."""
        return SM2Util.decrypt_from_hex(cipher_bytes.hex(), private_key)

    @staticmethod
    def encrypt_to_base64(content: bytes, public_key) -> str:
        hex_out = SM2Util.encrypt_to_hex(content, public_key)
        return bytes_to_base64(bytes.fromhex(hex_out))

    @staticmethod
    def decrypt_from_hex(cipher_hex: str, private_key, public_key=None) -> bytes:
        """
        Decrypt SM2 ciphertext (C1C3C2 format, compatible with Java/Go/Python).

        Accepts the canonical ``04||X||Y||C3||C2`` layout and the gmssl
        ``X||Y||C3||C2`` layout (C1 without the 0x04 marker); the layout is
        resolved by strict structural validation, never by guessing from a
        single tag byte.

        C3 = SM3(x2 || M || y2) is recomputed and compared in constant time.
        A mismatch (tampered ciphertext or wrong private key) raises
        ValueError instead of returning garbage plaintext.
        """
        priv_hex = sm2_private_key_to_raw_hex(private_key)
        _check_private_scalar(priv_hex, _CURVE_N - 1)

        # get or derive the public key
        if public_key is not None:
            pub_hex = sm2_public_key_to_raw_hex(public_key)
        else:
            pub_hex = _derive_public_key_hex(priv_hex)

        cipher_bytes = hex_to_bytes(cipher_hex)
        c1_hex, c3, c2 = _split_ciphertext(cipher_bytes)

        crypt = _new_crypt(private_key=priv_hex, public_key_hex=pub_hex, mode=1)
        xy = crypt._kg(int(priv_hex, 16), c1_hex)
        if xy is None or len(xy) != 128:
            raise ValueError('Invalid SM2 ciphertext: C1 is not a usable point')
        x2, y2 = xy[:64], xy[64:]

        t = _kdf(xy, len(c2))
        if not t or not any(t):
            raise ValueError('SM2 decryption failed: KDF output is all zero')
        plaintext = bytes(a ^ b for a, b in zip(c2, t))

        expected_c3 = _sm3_hex(bytes.fromhex(x2) + plaintext + bytes.fromhex(y2))
        if not compare_digest(expected_c3, c3):
            raise ValueError(
                'SM2 decryption failed: C3 verification failed '
                '(ciphertext tampered or wrong private key)'
            )
        return plaintext

    @staticmethod
    def decrypt_from_base64(cipher_b64: str, private_key) -> bytes:
        cipher_bytes = base64_to_bytes(cipher_b64)
        return SM2Util.decrypt_from_hex(bytes_to_hex(cipher_bytes), private_key)

    @staticmethod
    def sign_to_der(content: bytes, private_key) -> bytes:
        """
        Sign SM2 plaintext and return a DER-encoded signature.
        Java: SM2Signer uses USER_ID="1234567812345678".

        The per-signature nonce k is drawn from the ``secrets`` CSPRNG.
        gmssl's ``sign_with_sm3`` would otherwise supply its own k from
        ``func.random_hex`` (Mersenne Twister), so the explicit-k ``sign``
        primitive is used instead.
        """
        priv_hex = sm2_private_key_to_raw_hex(private_key)
        _check_private_scalar(priv_hex, _CURVE_N - 2)

        # signing needs the public key for the Z value
        pub_hex = _derive_public_key_hex(priv_hex)

        crypt = _new_crypt(private_key=priv_hex, public_key_hex=pub_hex)
        # e = SM3(Z || M)
        e = bytes.fromhex(crypt._sm3_z(content))

        sig_raw = None
        for _ in range(_MAX_NONCE_ATTEMPTS):
            k_hex = _random_scalar_hex(1, _CURVE_N - 1)
            sig_raw = crypt.sign(e, k_hex)
            if sig_raw is not None:
                break
        if sig_raw is None:
            raise ValueError('SM2 signing failed: no usable nonce generated')

        if len(sig_raw) != 2 * RAW_SIGNATURE_LENGTH:
            raise ValueError('Invalid signature length')
        r = sig_raw[:RAW_SIGNATURE_LENGTH]
        s = sig_raw[RAW_SIGNATURE_LENGTH:]
        return raw_rs_to_der(r, s)

    @staticmethod
    def sign_to_hex(content: bytes, private_key) -> str:
        return SM2Util.sign_to_der(content, private_key).hex()

    @staticmethod
    def sign_to_base64(content: bytes, private_key) -> str:
        return bytes_to_base64(SM2Util.sign_to_der(content, private_key))

    @staticmethod
    def verify(content: bytes, public_key, signature) -> bool:
        """
        Verify an SM2 signature.
        Java: SM2Signer uses USER_ID="1234567812345678".
        gmssl's verify uses USER_ID = b"1234567812345678" by default.
        """
        pub_hex = sm2_public_key_to_raw_hex(public_key)

        # signature may be hex/base64/bytes; convert to raw r||s hex
        sig_bytes = None
        if isinstance(signature, bytes):
            sig_bytes = signature
        else:
            s = signature.strip()
            if is_hex_string(s):
                sig_bytes = bytes.fromhex(s)
            elif is_base64_string(s):
                sig_bytes = base64_to_bytes(s)
            else:
                raise ValueError('Unsupported signature encoding')

        # A raw r||s signature is exactly 64 bytes; DER signatures are 8..72 bytes
        # and may coincidentally start with the 0x30 SEQUENCE tag, so the length
        # decides first and the tag byte is only consulted for non-64-byte input.
        if len(sig_bytes) == RAW_SIGNATURE_LENGTH:
            sig_raw = sig_bytes.hex()
        elif len(sig_bytes) > 0 and sig_bytes[0] == 0x30:
            r_hex, s_hex = der_to_raw_rs(sig_bytes)
            sig_raw = (r_hex + s_hex)
        else:
            sig_raw = sig_bytes.hex()

        if len(sig_raw) != 2 * RAW_SIGNATURE_LENGTH:
            return False
        r = int(sig_raw[:RAW_SIGNATURE_LENGTH], 16)
        s = int(sig_raw[RAW_SIGNATURE_LENGTH:], 16)
        # r and s must be in [1, n-1]; gmssl's verify does not check this.
        if not (1 <= r < _CURVE_N and 1 <= s < _CURVE_N):
            return False

        crypt = _new_crypt(private_key=None, public_key_hex=pub_hex)
        return crypt.verify_with_sm3(sig_raw, content)

    # convenience wrappers similar to Java API
    @staticmethod
    def encrypt(content: str, public_key, to_base64: bool = False) -> str:
        b = utf8_to_bytes(content)
        return SM2Util.encrypt_to_base64(b, public_key) if to_base64 else SM2Util.encrypt_to_hex(b, public_key)

    @staticmethod
    def decrypt(cipher_text: str, private_key) -> str:
        s = cipher_text.strip()
        if is_hex_string(s):
            dec = SM2Util.decrypt_from_hex(s, private_key)
        else:
            dec = SM2Util.decrypt_from_base64(s, private_key)
        return dec.decode('utf-8')

    @staticmethod
    def sign(content: str, private_key, to_base64: bool = False) -> str:
        b = utf8_to_bytes(content)
        if to_base64:
            return SM2Util.sign_to_base64(b, private_key)
        return SM2Util.sign_to_hex(b, private_key)

    @staticmethod
    def verify_str(content: str, public_key, signature: str) -> bool:
        return SM2Util.verify(utf8_to_bytes(content), public_key, signature)

    # ────────────────── Encrypt+Sign / Verify+Decrypt ──────────────────

    @staticmethod
    def encrypt_sign(content: str, enc_public_key, sign_private_key, to_base64: bool = False) -> dict:
        """Encrypt and sign UTF-8 content. Returns {'ciphertext': ..., 'signature': ...}."""
        ct = SM2Util.encrypt(content, enc_public_key, to_base64=to_base64)
        sig = SM2Util.sign(ct, sign_private_key, to_base64=to_base64)
        return {'ciphertext': ct, 'signature': sig}

    @staticmethod
    def verify_decrypt(ciphertext: str, signature: str, sign_public_key, dec_private_key) -> str:
        """Verify signature then decrypt. Returns UTF-8 plaintext."""
        if not SM2Util.verify_str(ciphertext, sign_public_key, signature):
            raise ValueError('SM2 signature verification failed')
        return SM2Util.decrypt(ciphertext, dec_private_key)

    # ────────────────── PEM Export / Import ──────────────────

    @staticmethod
    def export_public_key_pem(pub_hex: str) -> str:
        """Export raw-hex public key (130 chars) as PEM (X.509 SubjectPublicKeyInfo)."""
        der = _encode_public_key_to_der(pub_hex)
        b64 = bytes_to_base64(der)
        lines = ['-----BEGIN PUBLIC KEY-----']
        for i in range(0, len(b64), 64):
            lines.append(b64[i:i + 64])
        lines.append('-----END PUBLIC KEY-----')
        return '\n'.join(lines)

    @staticmethod
    def export_private_key_pem(priv_hex: str, pub_hex: str) -> str:
        """Export raw-hex keys as PEM (PKCS#8 PrivateKeyInfo)."""
        der = _encode_private_key_to_der(priv_hex, pub_hex)
        b64 = bytes_to_base64(der)
        lines = ['-----BEGIN PRIVATE KEY-----']
        for i in range(0, len(b64), 64):
            lines.append(b64[i:i + 64])
        lines.append('-----END PRIVATE KEY-----')
        return '\n'.join(lines)

    @staticmethod
    def import_public_key_pem(pem: str) -> str:
        """Import PEM (X.509 SPKI) and return raw-hex public key (130 chars)."""
        begin = '-----BEGIN PUBLIC KEY-----'
        end = '-----END PUBLIC KEY-----'
        s = pem.find(begin)
        e = pem.find(end)
        if s == -1 or e == -1:
            raise ValueError('Invalid PEM: missing PUBLIC KEY boundaries')
        b64 = pem[s + len(begin):e].replace('\n', '').replace('\r', '').replace(' ', '')
        der = base64_to_bytes(b64)
        return sm2_public_key_to_raw_hex(der)

    @staticmethod
    def import_private_key_pem(pem: str) -> str:
        """Import PEM (PKCS#8) and return raw-hex private key (64 chars)."""
        begin = '-----BEGIN PRIVATE KEY-----'
        end = '-----END PRIVATE KEY-----'
        s = pem.find(begin)
        e = pem.find(end)
        if s == -1 or e == -1:
            raise ValueError('Invalid PEM: missing PRIVATE KEY boundaries')
        b64 = pem[s + len(begin):e].replace('\n', '').replace('\r', '').replace(' ', '')
        der = base64_to_bytes(b64)
        return sm2_private_key_to_raw_hex(der)
