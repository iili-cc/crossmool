# crossmool 1.5.0 cross-language interop probe (Python side).
#
# Two modes, shared by all eight language probes in this directory:
#   interop_py.py <out.json>        -> emit the reference vector file
#   interop_py.py verify <ref.json> -> consume another language's vector file
#
# The schema and the fixed vectors are frozen in testcase/interop-150/README.md.
import json
import sys

from crossmool import SM2Util, SM3Util, SM4Util

MSG = "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e"
K = {
    "sm2_enc_priv": "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03",
    "sm2_enc_pub": "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356",
    "sm2_sig_priv": "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3",
    "sm2_sig_pub": "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226",
    "sm4_key": "0123456789abcdeffedcba9876543210",
    "sm4_iv": "000102030405060708090a0b",
    "hmac_key": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
}
DATA = MSG.encode("utf-8")
HMAC_KEY = bytes.fromhex(K["hmac_key"])
SM4_KEY = bytes.fromhex(K["sm4_key"])
SM4_IV = bytes.fromhex(K["sm4_iv"])

# 1.8.0 SM4-GCM AAD checkpoint fixtures: "order-id:1001" and the same string
# with the last hex digit bumped ("order-id:1002") as the mismatching AAD.
AAD_HEX = "6f726465722d69643a31303031"
AAD_WRONG_HEX = "6f726465722d69643a31303032"
AAD = bytes.fromhex(AAD_HEX)
AAD_WRONG = bytes.fromhex(AAD_WRONG_HEX)

# 1.8.0 residual fixtures (NEW-CHECKPOINTS.md §1/§2).
# The long payload is the rising range 0x00..0xFF (256 bytes) followed by a
# 44-byte ASCII run, i.e. exactly 300 bytes / 600 hex chars.
PAYLOAD_300_ASCII = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH"
PAYLOAD_300 = bytes(range(256)) + PAYLOAD_300_ASCII
if len(PAYLOAD_300) != 300:
    raise RuntimeError("payload_300 construction is %d bytes, expected 300" % len(PAYLOAD_300))
# Raw private scalars for the upper-bound contract: n-1 can never sign (1+d is
# not invertible mod n), n-2 is the positive control.
PRIV_SCALAR_NM1 = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122"
PRIV_SCALAR_NM2 = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121"


def empty_plaintext_rejected():
    """1.5.0 contract: an empty SM2 plaintext must be rejected, not encrypted."""
    try:
        SM2Util.encrypt_to_hex(K["sm2_enc_pub"], b"")
    except ValueError:
        return True
    except Exception:  # noqa: BLE001 - any rejection counts, but never a silent success
        return True
    return False


def produce():
    ref = {
        "meta": {"lang": "python", "version": "1.10.0"},
        "sm3": {"digest_hex": SM3Util.digest_to_hex(DATA)},
        "sm3_hmac": {"hmac_hex": SM3Util.hmac_to_str(HMAC_KEY, DATA, False)},
        "sm2_encrypt": {"cipher_hex": SM2Util.encrypt_to_hex(K["sm2_enc_pub"], DATA)},
        "sm2_sign": {"signature_hex": SM2Util.sign_to_hex(K["sm2_sig_priv"], DATA)},
    }
    es = SM2Util.encrypt_sign(K["sm2_enc_pub"], K["sm2_sig_priv"], MSG, False)
    ref["sm2_encrypt_sign"] = {
        "cipher_hex": es["ciphertext"],
        "signature_hex": es["signature"],
    }
    ref["sm4"] = {
        "key_hex": K["sm4_key"],
        "cipher_hex": SM4Util.encrypt_gcm_hex(SM4_KEY, DATA, iv=SM4_IV),
    }
    # 1.7.0: the same GCM ciphertext in the Base64 transport encoding, plus the
    # HMAC-SM3 of the empty message (RFC 2104 allows it; all eight languages
    # must agree on the value rather than merely round-tripping).
    ref["sm4_base64"] = {
        "key_hex": K["sm4_key"],
        "cipher_b64": SM4Util.encrypt_gcm(SM4_KEY, DATA, iv=SM4_IV, to_base64=True),
    }
    ref["sm3_hmac_empty"] = {"hmac_hex": SM3Util.hmac_to_str(HMAC_KEY, b"", False)}
    # 1.6.0 deprecated compat modes, fixed 16-byte IV so the record reproduces.
    cbc_iv_hex = "000102030405060708090a0b0c0d0e0f"
    cbc_hex = SM4Util.encrypt_cbc_hex_iv(K["sm4_key"], DATA, cbc_iv_hex)
    ecb_hex = SM4Util.encrypt_ecb_hex(K["sm4_key"], DATA)
    # Fail here, not in the matrix, if this build cannot read its own legacy output.
    if SM4Util.decrypt_cbc_hex(K["sm4_key"], cbc_hex) != DATA:
        raise RuntimeError("SM4-CBC round-trip mismatch")
    if SM4Util.decrypt_ecb_hex(K["sm4_key"], ecb_hex) != DATA:
        raise RuntimeError("SM4-ECB round-trip mismatch")
    ref["sm4_cbc"] = {"key_hex": K["sm4_key"], "iv_hex": cbc_iv_hex, "cipher_hex": cbc_hex}
    ref["sm4_ecb"] = {"key_hex": K["sm4_key"], "cipher_hex": ecb_hex}
    ref["sm4_aad"] = aad_vector()
    # 1.8.0 residual sections: long deterministic payload, bare 64-byte public
    # key, raw private-scalar upper bound.
    ref["payload_300"] = payload_300_vector()
    ref["raw_pub_64"] = raw_pub_64_vector()
    ref["scalar_nm1"] = scalar_nm1_vector()
    return ref


def payload_300_vector():
    """1.8.0: long payload under a fixed key/IV, so GCM must be deterministic.

    Every language has to emit byte-identical ``cipher_hex`` / ``cipher_b64`` for
    the same payload; ``decrypt_hex`` proves this build can read it back.
    """
    cipher_hex = SM4Util.encrypt_gcm_hex(SM4_KEY, PAYLOAD_300, iv=SM4_IV)
    cipher_b64 = SM4Util.encrypt_gcm_base64(SM4_KEY, PAYLOAD_300, iv=SM4_IV)
    decrypt_hex = SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher_hex).hex()
    if decrypt_hex != PAYLOAD_300.hex():
        raise RuntimeError("payload_300 self-check: decrypted plaintext mismatch")
    return {
        "payload_hex": PAYLOAD_300.hex(),
        "cipher_hex": cipher_hex,
        "cipher_b64": cipher_b64,
        "decrypt_hex": decrypt_hex,
    }


def raw_pub_64_vector():
    """1.8.0: the SM2 encryption key imported without its leading 0x04 byte.

    ``pub_hex`` is X||Y only (128 hex chars) and must work for encryption,
    signing (with the matching raw private scalar) and self-verification.
    """
    pub_hex = K["sm2_enc_pub"][2:]
    cipher_hex = SM2Util.encrypt_to_hex(pub_hex, DATA)
    sig_hex = SM2Util.sign_to_hex(K["sm2_enc_priv"], DATA)
    self_ok = SM2Util.decrypt_from_hex(K["sm2_enc_priv"], cipher_hex) == DATA and bool(
        SM2Util.verify(pub_hex, DATA, sig_hex)
    )
    return {
        "pub_hex": pub_hex,
        "cipher_hex": cipher_hex,
        "sig_hex": sig_hex,
        "self_ok": bool(self_ok),
    }


def scalar_nm1_vector():
    """1.8.0: the raw scalar contract 1 <= d <= n-2, proven by real calls."""
    try:
        SM2Util.sign_to_hex(PRIV_SCALAR_NM1, DATA)
        rejected, error = False, ""
    except Exception as exc:  # noqa: BLE001 - the rejection reason is reported verbatim
        rejected, error = True, "%s: %s" % (type(exc).__name__, exc)
    try:
        SM2Util.sign_to_hex(PRIV_SCALAR_NM2, DATA)
        nm2_accepted = True
    except Exception:  # noqa: BLE001 - a broken positive control is data, not a crash
        nm2_accepted = False
    return {
        "priv_hex": PRIV_SCALAR_NM1,
        "rejected": rejected,
        "error": error,
        "nm2_accepted": nm2_accepted,
    }


def aad_vector():
    """1.8.0: SM4-GCM with optional AAD, plus the contract self-check.

    Three ciphertexts of the same message with the same key/IV:
    * ``cipher_hex``           - AAD "order-id:1001" authenticated by the tag
    * ``cipher_hex_no_aad``    - the pre-AAD API, no AAD at all
    * ``cipher_hex_empty_aad`` - the AAD API with an explicit empty AAD
    Empty AAD must be wire-identical to no AAD, so the last two must match.
    GCM never carries the AAD, so decrypting ``cipher_hex`` with a wrong (or
    empty) AAD must fail and must not yield plaintext.
    """
    cipher = SM4Util.encrypt_gcm_hex(SM4_KEY, DATA, iv=SM4_IV, aad=AAD)
    cipher_no_aad = SM4Util.encrypt_gcm_hex(SM4_KEY, DATA, iv=SM4_IV)
    cipher_empty_aad = SM4Util.encrypt_gcm_hex(SM4_KEY, DATA, iv=SM4_IV, aad=b"")

    return {
        "key_hex": K["sm4_key"],
        "iv_hex": K["sm4_iv"],
        "aad_hex": AAD_HEX,
        "cipher_hex": cipher,
        "cipher_hex_no_aad": cipher_no_aad,
        "cipher_hex_empty_aad": cipher_empty_aad,
        "aad_mismatch_rejected": aad_mismatch_rejected(cipher),
    }


def aad_mismatch_rejected(cipher):
    """Both a wrong AAD and an empty AAD must fail on an AAD-bound ciphertext."""
    for bad_aad in (AAD_WRONG, b""):
        try:
            SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher, bad_aad)
            return False
        except Exception:  # noqa: BLE001 - any rejection counts, plaintext must not appear
            continue
    return True


def _payload_300_section(ref, problems):
    section = ref.get("payload_300") or {}
    if not section:
        problems.append("reference section payload_300 is missing")
    return section


def long_payload_det_ok(ref, problems):
    """Consumer side: payload_hex must re-encrypt to the producer's cipher_hex."""
    section = _payload_300_section(ref, problems)
    payload_hex, cipher_hex = section.get("payload_hex"), section.get("cipher_hex")
    if not payload_hex or not cipher_hex:
        problems.append("reference field payload_300.payload_hex / cipher_hex is missing or empty")
        return False
    try:
        mine = SM4Util.encrypt_gcm_hex(SM4_KEY, bytes.fromhex(payload_hex), iv=SM4_IV)
    except Exception as exc:  # noqa: BLE001 - report, never raise
        problems.append("re-encrypting reference payload_300.payload_hex failed: %s" % exc)
        return False
    if mine.lower() != cipher_hex.lower():
        problems.append(
            "reference payload_300.cipher_hex is not the deterministic SM4-GCM output of payload_hex"
        )
        return False
    return True


def long_payload_dec_ok(ref, problems):
    section = _payload_300_section(ref, problems)
    payload_hex, cipher_hex = section.get("payload_hex"), section.get("cipher_hex")
    if not payload_hex or not cipher_hex:
        problems.append("reference field payload_300.payload_hex / cipher_hex is missing or empty")
        return False
    try:
        plain_hex = SM4Util.decrypt_gcm_from_hex(SM4_KEY, cipher_hex).hex()
    except Exception as exc:  # noqa: BLE001
        problems.append("decrypt reference payload_300.cipher_hex failed: %s" % exc)
        return False
    if plain_hex != payload_hex.lower():
        problems.append("decrypted reference payload_300.cipher_hex does not match payload_hex")
        return False
    return True


def long_payload_b64_ok(ref, problems):
    section = _payload_300_section(ref, problems)
    payload_hex, cipher_b64 = section.get("payload_hex"), section.get("cipher_b64")
    if not payload_hex or not cipher_b64:
        problems.append("reference field payload_300.payload_hex / cipher_b64 is missing or empty")
        return False
    try:
        plain_hex = SM4Util.decrypt_gcm_from_base64(SM4_KEY, cipher_b64).hex()
    except Exception as exc:  # noqa: BLE001
        problems.append("decrypt reference payload_300.cipher_b64 failed: %s" % exc)
        return False
    if plain_hex != payload_hex.lower():
        problems.append("decrypted reference payload_300.cipher_b64 does not match payload_hex")
        return False
    return True


def raw_pub64_dec_ok(ref, problems):
    """Consumer side: the producer's bare 64-byte public key record decrypts."""
    section = ref.get("raw_pub_64") or {}
    pub_hex, cipher_hex = section.get("pub_hex"), section.get("cipher_hex")
    if not pub_hex or not cipher_hex:
        problems.append("reference field raw_pub_64.pub_hex / cipher_hex is missing or empty")
        return False
    if len(pub_hex) != 128:
        problems.append(
            "reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key (%d hex chars)"
            % len(pub_hex)
        )
        return False
    try:
        plain = SM2Util.decrypt_from_hex(K["sm2_enc_priv"], cipher_hex)
    except Exception as exc:  # noqa: BLE001
        problems.append("decrypt reference raw_pub_64.cipher_hex failed: %s" % exc)
        return False
    if plain != DATA:
        problems.append("decrypted reference raw_pub_64.cipher_hex does not match the fixed message")
        return False
    return True


def raw_pub64_ver_ok(ref, problems):
    """Consumer side: the producer's signature verifies against the bare pubkey."""
    section = ref.get("raw_pub_64") or {}
    pub_hex, sig_hex = section.get("pub_hex"), section.get("sig_hex")
    if not pub_hex or not sig_hex:
        problems.append("reference field raw_pub_64.pub_hex / sig_hex is missing or empty")
        return False
    if len(pub_hex) != 128:
        problems.append(
            "reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key (%d hex chars)"
            % len(pub_hex)
        )
        return False
    try:
        ok = SM2Util.verify(pub_hex, DATA, sig_hex)
    except Exception as exc:  # noqa: BLE001
        problems.append("verify reference raw_pub_64.sig_hex failed: %s" % exc)
        return False
    if not ok:
        problems.append(
            "reference raw_pub_64.sig_hex did not verify against the bare 64-byte public key"
        )
    return bool(ok)


def scalar_bounds_ok(ref, problems):
    """Data checkpoint: the producer's own n-1 rejection / n-2 acceptance."""
    section = ref.get("scalar_nm1") or {}
    if not section:
        problems.append("reference section scalar_nm1 is missing")
        return False
    rejected = section.get("rejected") is True
    nm2_accepted = section.get("nm2_accepted") is True
    if not rejected:
        problems.append("reference scalar_nm1.rejected is not true: d = n-1 was not rejected")
    if not nm2_accepted:
        problems.append("reference scalar_nm1.nm2_accepted is not true: d = n-2 was rejected")
    return rejected and nm2_accepted


def verify(path):
    with open(path, encoding="utf-8") as f:
        ref = json.load(f)
    problems = []
    results = {}

    def get(obj, key):
        val = ref.get(obj, {}).get(key)
        if not val:
            problems.append(f"reference field {obj}.{key} is missing or empty")
        return val or ""

    want_digest = get("sm3", "digest_hex")
    if want_digest:
        results["sm3_ref_ok"] = want_digest == SM3Util.digest_to_hex(DATA)
    want_hmac = get("sm3_hmac", "hmac_hex")
    if want_hmac:
        results["sm3_hmac_ref_ok"] = want_hmac == SM3Util.hmac_to_str(HMAC_KEY, DATA, False)
    ct = get("sm2_encrypt", "cipher_hex")
    if ct:
        try:
            results["sm2_dec_ok"] = SM2Util.decrypt_from_hex(K["sm2_enc_priv"], ct) == DATA
        except Exception as exc:  # noqa: BLE001 - report, do not raise
            problems.append(f"decrypt reference sm2_encrypt ciphertext failed: {exc}")
    sig = get("sm2_sign", "signature_hex")
    if sig:
        results["sm2_ver_ok"] = SM2Util.verify(K["sm2_sig_pub"], DATA, sig)
    es = ref.get("sm2_encrypt_sign", {})
    es_ct, es_sig = es.get("cipher_hex"), es.get("signature_hex")
    if es_ct and es_sig:
        signed_ok = SM2Util.verify(K["sm2_sig_pub"], es_ct.encode("utf-8"), es_sig)
        try:
            plain = SM2Util.verify_decrypt(K["sm2_sig_pub"], K["sm2_enc_priv"], es_ct, es_sig)
            results["sm2_esvd_ok"] = bool(signed_ok) and plain == MSG
        except Exception as exc:  # noqa: BLE001
            problems.append(f"verify_decrypt on reference sm2_encrypt_sign failed: {exc}")
    sm4_ct = get("sm4", "cipher_hex")
    if sm4_ct:
        try:
            results["sm4_dec_ok"] = SM4Util.decrypt_gcm_from_hex(SM4_KEY, sm4_ct) == DATA
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4 ciphertext failed: {exc}")
    # 1.6.0 deprecated compat modes: a legacy peer's ciphertext is the only
    # thing that matters, since callers would otherwise ship garbage.
    cbc_ct = get("sm4_cbc", "cipher_hex")
    if cbc_ct:
        try:
            results["sm4_cbc_dec_ok"] = SM4Util.decrypt_cbc_hex(K["sm4_key"], cbc_ct) == DATA
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4_cbc ciphertext failed: {exc}")
    ecb_ct = get("sm4_ecb", "cipher_hex")
    if ecb_ct:
        try:
            results["sm4_ecb_dec_ok"] = SM4Util.decrypt_ecb_hex(K["sm4_key"], ecb_ct) == DATA
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4_ecb ciphertext failed: {exc}")
    results["empty_reject_ok"] = empty_plaintext_rejected()
    if not results["empty_reject_ok"]:
        problems.append("empty SM2 plaintext was accepted; 1.5.0 contract requires rejection")
    # 1.7.0 checkpoints
    empty_mac = get("sm3_hmac_empty", "hmac_hex")
    if empty_mac:
        results["hmac_empty_ok"] = empty_mac.lower() == SM3Util.hmac_to_str(HMAC_KEY, b"", False)
        if not results["hmac_empty_ok"]:
            problems.append("empty-message HMAC-SM3 mismatch")
    sm4_ct_b64 = get("sm4_base64", "cipher_b64")
    if sm4_ct_b64:
        try:
            results["sm4_b64_dec_ok"] = SM4Util.decrypt_gcm(SM4_KEY, sm4_ct_b64) == DATA
            if not results["sm4_b64_dec_ok"]:
                problems.append("Base64 GCM ciphertext decrypted to a different plaintext")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4_base64 cipher_b64 failed: {exc}")
    results["problems"] = problems
    # 1.8.0 SM4-GCM AAD checkpoints.
    aad_ref = ref.get("sm4_aad") or {}
    aad_ct = aad_ref.get("cipher_hex") or ""
    aad_producer = aad_ref.get("aad_hex") or ""
    if not aad_ct or not aad_producer:
        problems.append("reference field sm4_aad.cipher_hex/aad_hex is missing or empty")
    else:
        if aad_producer.lower() != AAD_HEX:
            problems.append(f"sm4_aad.aad_hex is {aad_producer}, want {AAD_HEX}")
        try:
            results["gcm_aad_kv_ok"] = (
                SM4Util.decrypt_gcm_from_hex(SM4_KEY, aad_ct, bytes.fromhex(aad_producer))
                == DATA
            )
            if not results["gcm_aad_kv_ok"]:
                problems.append("GCM AAD round-trip gave a different plaintext")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4_aad ciphertext with its AAD failed: {exc}")
        if aad_ref.get("aad_mismatch_rejected") is not True:
            problems.append("sm4_aad.aad_mismatch_rejected is not true")
            results["gcm_aad_kv_ok"] = False

    if not aad_ref.get("cipher_hex_no_aad") or not aad_ref.get("cipher_hex_empty_aad"):
        problems.append("reference field sm4_aad.cipher_hex_empty_aad/no_aad is missing or empty")
    else:
        no_aad = aad_ref["cipher_hex_no_aad"]
        empty_aad = aad_ref["cipher_hex_empty_aad"]
        try:
            same = no_aad.lower() == empty_aad.lower()
            if not same:
                problems.append("cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad")
            results["gcm_aad_empty_eq_ok"] = same and (
                SM4Util.decrypt_gcm_from_hex(SM4_KEY, no_aad, b"") == DATA
            )
            if not results["gcm_aad_empty_eq_ok"]:
                problems.append("empty-AAD decrypt of cipher_hex_no_aad did not return the message")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4_aad cipher_hex_no_aad with empty AAD failed: {exc}")

    if aad_ct:
        rejected = True
        for bad_aad in (AAD_WRONG, b""):
            try:
                SM4Util.decrypt_gcm_from_hex(SM4_KEY, aad_ct, bad_aad)
                rejected = False
            except Exception:  # noqa: BLE001 - expected authentication failure
                pass
        results["gcm_aad_mismatch_fail_ok"] = rejected
        if not rejected:
            problems.append("GCM AAD mismatch (wrong or empty AAD) decrypted an AAD-bound ciphertext")

    # 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3): each one is computed
    # here, recorded as its own boolean and appended to problems on failure.
    results["long_payload_det_ok"] = long_payload_det_ok(ref, problems)
    results["long_payload_dec_ok"] = long_payload_dec_ok(ref, problems)
    results["long_payload_b64_ok"] = long_payload_b64_ok(ref, problems)
    results["raw_pub64_dec_ok"] = raw_pub64_dec_ok(ref, problems)
    results["raw_pub64_ver_ok"] = raw_pub64_ver_ok(ref, problems)
    results["scalar_bounds_ok"] = scalar_bounds_ok(ref, problems)

    results["problems"] = problems
    results["ok"] = not problems and all(
        v for k, v in results.items() if k.endswith("_ok")
    )
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "verify":
        sys.exit(verify(sys.argv[2]))
    payload = json.dumps(produce(), ensure_ascii=False, indent=2)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        print(f"wrote {sys.argv[1]}")
    else:
        print(payload)