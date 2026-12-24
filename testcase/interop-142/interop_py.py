# crossmool 1.4.2 cross-language interop probe (Python side).
# Emits a reference vector file in the same schema as golang/cmd/interop_data,
# and optionally verifies a reference file produced by another language.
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
    "hmac_key": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
}
data = MSG.encode("utf-8")
hmac_key = bytes.fromhex(K["hmac_key"])


def produce():
    ref = {
        "sm3": {
            "digest_hex": SM3Util.digest_to_hex(data),
            "digest_b64": SM3Util.digest_to_str(data, True),
        },
        "sm3_hmac": {
            "hmac_hex": SM3Util.hmac_to_str(data, hmac_key, False),
            "hmac_b64": SM3Util.hmac_to_str(data, hmac_key, True),
        },
        "sm2_encrypt": {
            "cipher_hex": SM2Util.encrypt_to_hex(data, K["sm2_enc_pub"]),
            "cipher_b64": SM2Util.encrypt_to_base64(data, K["sm2_enc_pub"]),
        },
        "sm2_sign": {
            "signature_hex": SM2Util.sign_to_hex(data, K["sm2_sig_priv"]),
            "signature_b64": SM2Util.sign_to_base64(data, K["sm2_sig_priv"]),
        },
    }
    es = SM2Util.encrypt_sign(MSG, K["sm2_enc_pub"], K["sm2_sig_priv"], False)
    ref["sm2_encrypt_sign"] = {
        "cipher_hex": es["ciphertext"],
        "signature_hex": es["signature"],
    }
    sm4_key = bytes.fromhex(K["sm4_key"])
    ref["sm4"] = {
        "key_hex": K["sm4_key"],
        "cipher_hex": SM4Util.encrypt_gcm_hex(sm4_key, data),
    }
    return ref


def verify(path):
    with open(path, encoding="utf-8") as f:
        ref = json.load(f)
    problems = []
    results = {}

    def get(obj, key):
        val = ref.get(obj, {}).get(key)
        if not val:
            problems.append(f"reference field {obj}.{key} is missing or empty")
        return val

    if (want := get("sm3", "digest_hex")):
        results["sm3_ref_ok"] = want == SM3Util.digest_to_hex(data)
    if (want := get("sm3_hmac", "hmac_hex")):
        results["sm3_hmac_ref_ok"] = want == SM3Util.hmac_to_str(data, hmac_key, False)
    if (ct := get("sm2_encrypt", "cipher_hex")):
        try:
            results["sm2_dec_ok"] = SM2Util.decrypt_from_hex(ct, K["sm2_enc_priv"]) == data
        except Exception as exc:  # noqa: BLE001 - report, do not raise
            problems.append(f"decrypt reference sm2_encrypt ciphertext failed: {exc}")
    if (sig := get("sm2_sign", "signature_hex")):
        results["sm2_ver_ok"] = SM2Util.verify(data, K["sm2_sig_pub"], sig)
    es = ref.get("sm2_encrypt_sign", {})
    ct, sig = es.get("cipher_hex"), es.get("signature_hex")
    if ct and sig:
        verified = SM2Util.verify(ct.encode("utf-8"), K["sm2_sig_pub"], sig)
        try:
            plain = SM2Util.verify_decrypt(ct, sig, K["sm2_sig_pub"], K["sm2_enc_priv"])
            results["sm2_esvd_ok"] = bool(verified) and plain == MSG
        except Exception as exc:  # noqa: BLE001
            problems.append(f"verify_decrypt on reference sm2_encrypt_sign failed: {exc}")
    if (ct := get("sm4", "cipher_hex")):
        try:
            results["sm4_dec_ok"] = SM4Util.decrypt_gcm_from_hex(bytes.fromhex(K["sm4_key"]), ct) == data
        except Exception as exc:  # noqa: BLE001
            problems.append(f"decrypt reference sm4 ciphertext failed: {exc}")
    results["problems"] = problems
    results["ok"] = not problems and all(v for k, v in results.items() if k.endswith("_ok"))
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "verify":
        sys.exit(verify(sys.argv[2]))
    payload = json.dumps(produce(), ensure_ascii=False, indent=2)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fh:
            fh.write(payload)
        print(f"wrote {sys.argv[1]}")
    else:
        print(payload)