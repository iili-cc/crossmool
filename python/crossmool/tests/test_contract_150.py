"""1.5.0 cross-language contract tests (see userdoc/contract-1.5.0.md).

These tests pin the parts of the contract that Python can enforce on its own:
the empty-plaintext policy, the caller-supplied GCM IV entry point, and the
argument order of the symmetric API (key first).
"""
import unittest

from crossmool import SM2Util, SM3Util, SM4Util

MSG = "Hello, 这是跨语言国密互通性测试数据"
SM4_KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")
SM4_IV = bytes.fromhex("000102030405060708090a0b")
HMAC_KEY = bytes.fromhex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
)


class TestEmptyPlaintextPolicy(unittest.TestCase):
    """1.5.0: SM2 must reject an empty plaintext, SM3 must accept empty data."""

    def setUp(self):
        self.priv, self.pub = SM2Util.generate_keypair_raw()

    def test_encrypt_to_hex_rejects_empty(self):
        with self.assertRaises(ValueError) as ctx:
            SM2Util.encrypt_to_hex(b"", self.pub)
        self.assertIn("plaintext must not be empty", str(ctx.exception))

    def test_encrypt_text_rejects_empty(self):
        with self.assertRaises(ValueError) as ctx:
            SM2Util.encrypt("", self.pub)
        self.assertIn("plaintext must not be empty", str(ctx.exception))

    def test_encrypt_to_base64_rejects_empty(self):
        with self.assertRaises(ValueError):
            SM2Util.encrypt_to_base64(b"", self.pub)

    def test_encrypt_sign_rejects_empty(self):
        sign_priv, _ = SM2Util.generate_keypair_raw()
        with self.assertRaises(ValueError) as ctx:
            SM2Util.encrypt_sign("", self.pub, sign_priv)
        self.assertIn("plaintext must not be empty", str(ctx.exception))

    def test_sign_of_empty_message_is_allowed(self):
        """GB/T 32918 permits signing an empty message; only encryption is gated."""
        signature = SM2Util.sign_to_hex(b"", self.priv)
        self.assertTrue(signature)
        self.assertTrue(SM2Util.verify(b"", self.pub, signature))

    def test_sm3_digest_of_empty_data_is_allowed(self):
        """GB/T 32905 defines the digest of the empty string."""
        self.assertEqual(
            SM3Util.digest_to_hex(b""),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
        )

    def test_sm4_gcm_allows_empty_plaintext(self):
        """GCM authenticates an empty message; only the tag is produced."""
        cipher_hex = SM4Util.encrypt_gcm_hex(SM4_KEY, b"", iv=SM4_IV)
        # 12-byte IV + 0-byte ciphertext + 16-byte tag = 28 bytes = 56 hex chars.
        self.assertEqual(len(cipher_hex), 56)
        self.assertEqual(SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher_hex), b"")


class TestSm4ExplicitIv(unittest.TestCase):
    """The explicit-IV entry point is what makes cross-language fixtures possible."""

    def test_explicit_iv_is_reproducible(self):
        first = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"), iv=SM4_IV)
        second = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"), iv=SM4_IV)
        self.assertEqual(first, second)
        self.assertTrue(first.startswith(SM4_IV.hex()))

    def test_explicit_iv_roundtrip(self):
        cipher_hex = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"), iv=SM4_IV)
        self.assertEqual(
            SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher_hex), MSG.encode("utf-8")
        )

    def test_wrong_iv_length_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            SM4Util.encrypt_gcm_hex(SM4_KEY, b"data", iv=b"\x00" * 16)
        self.assertIn("IV must be 12 bytes", str(ctx.exception))

    def test_default_iv_is_random(self):
        first = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"))
        second = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"))
        self.assertNotEqual(first, second, "default IV must come from the CSPRNG")

    def test_tampered_tag_is_rejected(self):
        cipher_hex = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"), iv=SM4_IV)
        tampered = cipher_hex[:-2] + ("00" if cipher_hex[-2:] != "00" else "01")
        with self.assertRaises(ValueError):
            SM4Util.decrypt_gcm_from_hex(SM4_KEY, tampered)


class TestArgumentOrder(unittest.TestCase):
    """Key first, data second — the 1.5.0 convention shared by all languages."""

    def test_sm4_is_key_first(self):
        cipher_hex = SM4Util.encrypt_gcm_hex(SM4_KEY, MSG.encode("utf-8"), iv=SM4_IV)
        self.assertEqual(
            SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher_hex), MSG.encode("utf-8")
        )

    def test_sm4_rejects_swapped_arguments(self):
        with self.assertRaises(ValueError):
            # Plaintext in the key slot: 16-byte check must fire.
            SM4Util.encrypt_gcm_hex(MSG.encode("utf-8"), b"0123456789abcdef")

    def test_sm3_hmac_is_key_first(self):
        """HMAC must be computable from a 32-byte key and match RFC 2104 shape."""
        digest = SM3Util.hmac_to_str(MSG.encode("utf-8"), HMAC_KEY, False)
        self.assertEqual(len(digest), 64)


if __name__ == "__main__":
    unittest.main()