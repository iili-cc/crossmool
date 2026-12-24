// Command interop_test runs the Go side of the cross-language interoperability
// check. It emits its own vectors and, when given a reference JSON file
// produced by another language (see cmd/interop_data and the Java
// InteropDataGen), consumes the reference values and reports whether they
// decrypt/verify with the shared canonical keys.
//
// Usage:
//
//	go run ./cmd/interop_test [reference.json]
//
// The reference document uses the shared cross-language schema:
//
//	sm2_encrypt:     {cipher_hex, cipher_b64}
//	sm2_sign:        {signature_hex, signature_b64}
//	sm2_encrypt_sign:{cipher_hex, signature_hex}
//	sm3:             {digest_hex, digest_b64}
//	sm3_hmac:        {hmac_hex, hmac_b64}
//	sm4:             {cipher_hex, cipher_b64, key_hex}
//
// Every expected field must be present and non-empty; a missing field is
// reported in "problems" and makes the process exit non-zero, so a silently
// skipped comparison can no longer masquerade as a passing check.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	crossmool "cc.iili.tools/crossmool"
)

var D = map[string]string{"msg": "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e", "sm2_enc_priv": "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03", "sm2_enc_pub": "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356", "sm2_sig_priv": "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3", "sm2_sig_pub": "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226", "sm4_key": "0123456789abcdeffedcba9876543210", "sm4_iv": "000102030405060708090a0b", "hmac_key": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}

var EXP = map[string]string{"sm3": "0880efb46176002c6cd1d94bcc3d9d9161488e099317d34a4d6b28b7becef36b", "sm3_hmac": "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6"}

const MSG = "Hello, 这是跨语言国密互通性测试数据"

func main() {
	res := map[string]interface{}{}
	var problems []string
	fail := func(format string, args ...interface{}) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	// Locally computed vectors, checked against the pinned expectations.
	digest := crossmool.DigestToStr(MSG, false)
	res["sm3"] = digest
	res["sm3_ok"] = digest == EXP["sm3"]
	if !res["sm3_ok"].(bool) {
		fail("local SM3 digest mismatch: got %s want %s", digest, EXP["sm3"])
	}

	mac, err := crossmool.HMACToStr(MSG, D["hmac_key"], false)
	if err != nil {
		fail("local HMACToStr failed: %v", err)
	} else {
		res["sm3_hmac"] = mac
		res["sm3_hmac_ok"] = mac == EXP["sm3_hmac"]
		if !res["sm3_hmac_ok"].(bool) {
			fail("local HMAC-SM3 mismatch: got %s want %s", mac, EXP["sm3_hmac"])
		}
	}

	if ct, err := crossmool.Encrypt(MSG, D["sm2_enc_pub"], false); err != nil {
		fail("local SM2 encrypt failed: %v", err)
	} else {
		res["sm2_enc"] = ct
	}
	if sig, err := crossmool.Sign(MSG, D["sm2_sig_priv"], false); err != nil {
		fail("local SM2 sign failed: %v", err)
	} else {
		res["sm2_sig"] = sig
	}

	sm4Key, err := crossmool.DecodeHexString(D["sm4_key"])
	if err != nil {
		fail("invalid sm4 key fixture: %v", err)
	} else if enc, err := crossmool.EncryptGcm(sm4Key, []byte(MSG), false); err != nil {
		fail("local SM4-GCM encrypt failed: %v", err)
	} else {
		res["sm4_enc"] = enc
	}

	if len(os.Args) > 1 {
		checkReference(os.Args[1], res, fail)
	}

	if len(problems) > 0 {
		res["problems"] = problems
	}
	res["ok"] = len(problems) == 0

	out, err := json.Marshal(res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode result: %v\n", err)
		os.Exit(2)
	}
	fmt.Println(string(out))

	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(os.Stderr, "interop problem: %s\n", p)
		}
		os.Exit(1)
	}
}

// checkReference compares the Go implementation against a reference JSON
// document produced by another language binding.
func checkReference(path string, res map[string]interface{}, fail func(string, ...interface{})) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail("cannot read reference file %q: %v", path, err)
		return
	}
	var ref map[string]interface{}
	if err := json.Unmarshal(raw, &ref); err != nil {
		fail("cannot parse reference file %q: %v", path, err)
		return
	}

	// field returns a required non-empty string field of a reference object.
	field := func(obj map[string]interface{}, key string) (string, bool) {
		v, ok := obj[key].(string)
		if !ok || v == "" {
			fail("reference field %q is missing or empty", key)
			return "", false
		}
		return v, true
	}
	// object returns a required reference object.
	object := func(name string) (map[string]interface{}, bool) {
		obj, ok := ref[name].(map[string]interface{})
		if !ok {
			fail("reference field %q is missing or not an object", name)
			return nil, false
		}
		return obj, true
	}

	// SM3 digest
	if obj, ok := object("sm3"); ok {
		if v, ok := field(obj, "digest_hex"); ok {
			res["sm3_ref_ok"] = v == crossmool.DigestToStr(MSG, false)
		}
	}
	// SM3-HMAC
	if obj, ok := object("sm3_hmac"); ok {
		if v, ok := field(obj, "hmac_hex"); ok {
			mac, err := crossmool.HMACToStr(MSG, D["hmac_key"], false)
			if err != nil {
				fail("HMACToStr for reference comparison failed: %v", err)
			} else {
				res["sm3_hmac_ref_ok"] = v == mac
			}
		}
	}
	// SM2 encrypt -> decrypt with the canonical private key
	if obj, ok := object("sm2_encrypt"); ok {
		if ct, ok := field(obj, "cipher_hex"); ok {
			pt, err := crossmool.Decrypt(ct, D["sm2_enc_priv"])
			if err != nil {
				fail("decrypt reference sm2_encrypt ciphertext failed: %v", err)
			} else {
				res["sm2_dec_ok"] = pt == MSG
			}
		}
	}
	// SM2 sign -> verify with the canonical public key
	if obj, ok := object("sm2_sign"); ok {
		if sig, ok := field(obj, "signature_hex"); ok {
			ok, err := crossmool.Verify(MSG, D["sm2_sig_pub"], sig)
			if err != nil {
				fail("verify reference signature failed: %v", err)
			} else {
				res["sm2_ver_ok"] = ok
			}
		}
	}
	// SM2 encrypt+sign -> verify the signature over the ciphertext, then decrypt
	if obj, ok := object("sm2_encrypt_sign"); ok {
		ct, ctOK := field(obj, "cipher_hex")
		sig, sigOK := field(obj, "signature_hex")
		if ctOK && sigOK {
			verified, err := crossmool.Verify(ct, D["sm2_sig_pub"], sig)
			if err != nil {
				fail("verify reference encrypt+sign signature failed: %v", err)
			} else {
				pt, decErr := crossmool.Decrypt(ct, D["sm2_enc_priv"])
				if decErr != nil {
					fail("decrypt reference encrypt+sign ciphertext failed: %v", decErr)
				} else {
					res["sm2_esvd_ok"] = verified && pt == MSG
				}
			}
		}
	}
	// SM4-GCM -> decrypt with the canonical key
	if obj, ok := object("sm4"); ok {
		if ct, ok := field(obj, "cipher_hex"); ok {
			sk, err := crossmool.DecodeHexString(D["sm4_key"])
			if err != nil {
				fail("invalid sm4 key fixture: %v", err)
			} else if pt, err := crossmool.DecryptGcmToString(sk, ct); err != nil {
				fail("decrypt reference sm4 ciphertext failed: %v", err)
			} else {
				res["sm4_dec_ok"] = pt == MSG
			}
		}
	}
}
