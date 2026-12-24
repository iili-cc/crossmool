// crossmool-cpp 完整单元测试
// 覆盖 SM2 / SM3 / SM4 / Util 所有公开 API
#include <iostream>
#include <string>
#include <vector>
#include <cassert>
#include <stdexcept>

#include "SM2Util.h"
#include "SM3Util.h"
#include "SM4Util.h"
#include "HexUtil.h"
#include "Base64Util.h"
#include "StringUtil.h"
#include "SecureZero.h"

static int total = 0, passed = 0;

#define TEST(name, expr) do { \
    total++; \
    std::cout << "  [" << (expr ? "PASS" : "FAIL") << "] " << name << std::endl; \
    if (expr) passed++; \
} while(0)

void test_sm2_keygen() {
    std::cout << "\n--- SM2 Key Generation ---\n";
    auto kp_b64 = SM2Util::generateKeyPairBase64();
    TEST("generateKeyPairBase64 pub", !kp_b64.publicKey.empty());
    TEST("generateKeyPairBase64 priv", !kp_b64.privateKey.empty());
    TEST("Base64 pub decodable", Base64Util::isBase64String(kp_b64.publicKey));

    auto kp_hex = SM2Util::generateKeyPairHex();
    TEST("generateKeyPairHex pub", !kp_hex.publicKey.empty());
    TEST("generateKeyPairHex priv", !kp_hex.privateKey.empty());
    TEST("Hex pub len 130", kp_hex.publicKey.length() == 130);
    TEST("Hex priv len 64", kp_hex.privateKey.length() == 64);
    TEST("Pub starts with 04", kp_hex.publicKey.substr(0, 2) == "04");
    TEST("Hex pub is valid hex", HexUtil::isHexString(kp_hex.publicKey));

    auto kp_raw = SM2Util::generateKeyPairRaw();
    TEST("generateKeyPairRaw pub", !kp_raw.publicKey.empty());
    TEST("generateKeyPairRaw priv", !kp_raw.privateKey.empty());
    TEST("Raw pub is valid hex", HexUtil::isHexString(kp_raw.publicKey));
    TEST("Raw priv is valid hex", HexUtil::isHexString(kp_raw.privateKey));
}

void test_sm2_encrypt_decrypt() {
    std::cout << "\n--- SM2 Encrypt/Decrypt ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    std::string plain = "Hello, SM2 Encryption!";

    // encrypt(data, key, toBase64) / decrypt
    std::string ct_hex = SM2Util::encrypt(plain, kp.publicKey, false);
    TEST("encrypt hex not empty", !ct_hex.empty());
    std::string dec = SM2Util::decrypt(ct_hex, kp.privateKey);
    TEST("decrypt match", dec == plain);

    // encryptToHex
    std::string ct_hex2 = SM2Util::encryptToHex(plain, kp.publicKey);
    TEST("encryptToHex not empty", !ct_hex2.empty());

    // encryptToBase64
    std::string ct_b64 = SM2Util::encryptToBase64(plain, kp.publicKey);
    TEST("encryptToBase64 not empty", !ct_b64.empty());

    // Base64 encrypt + decrypt
    std::string ct_b64_2 = SM2Util::encrypt(plain, kp.publicKey, true);
    std::string dec2 = SM2Util::decrypt(ct_b64_2, kp.privateKey);
    TEST("Base64 roundtrip", dec2 == plain);

    // encryptToBytes
    auto ct_bytes = SM2Util::encryptToBytes(plain, kp.publicKey, "UTF-8");
    TEST("encryptToBytes not empty", !ct_bytes.empty());
    // Canonical cross-language wire format: 04 || C1(64) || C3(32) || C2(N).
    // sm2_encrypt() emits a DER SEQUENCE (0x30...), which no other crossmool
    // language can parse, so this must be raw C1C3C2.
    TEST("encryptToBytes starts with 04", ct_bytes.size() > 0 && ct_bytes[0] == 0x04);
    TEST("encryptToBytes length is 97 + plaintext",
         ct_bytes.size() == 97 + plain.size());

    // decryptToBytes (string input)
    auto dec_bytes = SM2Util::decryptToBytes(ct_hex, kp.privateKey);
    TEST("decryptToBytes match", std::string(dec_bytes.begin(), dec_bytes.end()) == plain);
}

void test_sm2_sign_verify() {
    std::cout << "\n--- SM2 Sign/Verify ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    std::string msg = "Message to sign";

    // sign(msg, key, toBase64=false) -> hex
    std::string sig_hex = SM2Util::sign(msg, kp.privateKey, false);
    TEST("sign hex not empty", !sig_hex.empty());
    TEST("sign hex is hex", HexUtil::isHexString(sig_hex));

    // verify correct
    bool ok = SM2Util::verify(msg, kp.publicKey, sig_hex);
    TEST("verify pass", ok);

    // verify wrong msg
    ok = SM2Util::verify("Wrong", kp.publicKey, sig_hex);
    TEST("verify fail wrong msg", !ok);

    // signToHex
    std::string sig_h2 = SM2Util::signToHex(msg, kp.privateKey);
    TEST("signToHex not empty", !sig_h2.empty());

    // signToBase64
    std::string sig_b64 = SM2Util::signToBase64(msg, kp.privateKey);
    TEST("signToBase64 not empty", !sig_b64.empty());
    TEST("signToBase64 is base64", Base64Util::isBase64String(sig_b64));
}

void test_sm2_encrypt_sign_combo() {
    std::cout << "\n--- SM2 Encrypt+Sign / Verify+Decrypt ---\n";
    auto enc_kp = SM2Util::generateKeyPairHex();
    auto sign_kp = SM2Util::generateKeyPairHex();
    std::string content = "Combo test content";

    auto pair = SM2Util::encryptSign(content, enc_kp.publicKey, sign_kp.privateKey, false);
    TEST("encryptSign ciphertext", !pair.ciphertext.empty());
    TEST("encryptSign signature", !pair.signature.empty());

    std::string result = SM2Util::verifyDecrypt(pair.ciphertext, pair.signature,
                                                  sign_kp.publicKey, enc_kp.privateKey);
    TEST("verifyDecrypt match", result == content);
}

void test_sm3_digest() {
    std::cout << "\n--- SM3 Digest ---\n";
    std::string input = "hello sm3";

    // digestToStr(string, charset, toBase64)
    std::string d = SM3Util::digestToStr(input, "UTF-8", false);
    TEST("digest hex len 64", d.length() == 64);
    TEST("digest hex is hex", HexUtil::isHexString(d));

    // digestToStr(string, charset, toBase64=true)
    std::string d3 = SM3Util::digestToStr(input, "UTF-8", true);
    TEST("digestToStr base64", Base64Util::isBase64String(d3));

    // hex deterministic
    std::string d4 = SM3Util::digestToStr(input, "UTF-8", false);
    TEST("SM3 deterministic", d == d4);

    // digest(vector) raw
    std::vector<unsigned char> v(input.begin(), input.end());
    auto raw = SM3Util::digest(v);
    TEST("digest raw len 32", raw.size() == 32);

    // digestToHex(vector)
    std::string hex = SM3Util::digestToHex(v);
    TEST("digestToHex len 64", hex.length() == 64);
}

void test_sm3_hmac() {
    std::cout << "\n--- SM3 HMAC ---\n";
    std::string key = SM3Util::generateHmacKeyToStr(32, false);
    std::string data = "test data";

    // hmacToStr(string, string)
    std::string hm = SM3Util::hmacToStr(data, key, false);
    TEST("hmacToStr hex len 64", hm.length() == 64);

    // hmacToStr(string, string, base64)
    std::string hm_b64 = SM3Util::hmacToStr(data, key, true);
    TEST("hmacToStr base64", Base64Util::isBase64String(hm_b64));

    // hmacVerify
    TEST("hmacVerify pass", SM3Util::hmacVerify(data, key, hm));
    // Test with invalid HMAC - should fail verification
    std::string wrongKey = SM3Util::generateHmacKeyToStr(32, false);
    std::string wrongHmac = SM3Util::hmacToStr(data, wrongKey, false);
    TEST("hmacVerify fail wrong key", !SM3Util::hmacVerify(data, key, wrongHmac));
    TEST("hmacVerify fail wrong data", !SM3Util::hmacVerify("wrong_data", key, hm));

    // hmac(vector, vector)
    std::vector<unsigned char> vKey = HexUtil::decodeHexStr(key);
    std::vector<unsigned char> vData(data.begin(), data.end());
    auto raw_hmac = SM3Util::hmac(vData, vKey);
    TEST("hmac raw len 32", raw_hmac.size() == 32);

    // generateHmacKey
    auto gk = SM3Util::generateHmacKey(32);
    TEST("generateHmacKey len 32", gk.size() == 32);

    auto gkStr = SM3Util::generateHmacKeyToStr(32, false);
    TEST("generateHmacKeyToStr hex len 64", gkStr.length() == 64);

    auto gkB64 = SM3Util::generateHmacKeyToStr(32, true);
    TEST("generateHmacKeyToStr base64", Base64Util::isBase64String(gkB64));
}

void test_sm4_gcm() {
    std::cout << "\n--- SM4 GCM ---\n";

    std::string keyHex = SM4Util::generateKeyAsHex();
    auto key = SM4Util::parseHexKey(keyHex);
    TEST("generateKeyAsHex len 32", keyHex.length() == 32);
    TEST("parseHexKey len 16", key.size() == 16);

    std::string plain = "Hello, SM4 GCM!";
    std::vector<unsigned char> vPlain(plain.begin(), plain.end());

    // encryptGcm / decryptGcm (hex default)
    std::string ct_hex = SM4Util::encryptGcm(key, vPlain, false);
    TEST("encryptGcm hex not empty", !ct_hex.empty());
    auto dec = SM4Util::decryptGcm(key, ct_hex);
    TEST("decryptGcm hex len match", dec.size() == vPlain.size());
    TEST("decryptGcm hex data", std::string(dec.begin(), dec.end()) == plain);

    // encryptGcm / decryptGcm (base64)
    std::string ct_b64 = SM4Util::encryptGcm(key, vPlain, true);
    auto dec_b64 = SM4Util::decryptGcm(key, ct_b64);
    TEST("decryptGcm b64 data", std::string(dec_b64.begin(), dec_b64.end()) == plain);

    // encryptGcmString / decryptGcmToString
    std::string ct_str = SM4Util::encryptGcmString(key, plain);
    TEST("encryptGcmString not empty", !ct_str.empty());
    std::string dec_str = SM4Util::decryptGcmToString(key, ct_str);
    TEST("decryptGcmToString match", dec_str == plain);

    // random IV
    std::string ct1 = SM4Util::encryptGcm(key, vPlain, false);
    std::string ct2 = SM4Util::encryptGcm(key, vPlain, false);
    TEST("random IV: ct differs", ct1 != ct2);

    // generateKey()
    auto keyVec = SM4Util::generateKey();
    TEST("generateKey len 16", keyVec.size() == 16);

    // empty plaintext
    std::vector<unsigned char> empty;
    std::string ct_empty = SM4Util::encryptGcm(key, empty, false);
    auto dec_empty = SM4Util::decryptGcm(key, ct_empty);
    TEST("empty plain roundtrip", dec_empty.empty());
}

void test_utils() {
    std::cout << "\n--- Utils ---\n";
    std::string src = "Hello World";
    std::vector<unsigned char> v(src.begin(), src.end());

    // Hex
    std::string hex = HexUtil::encodeHexStr(v);
    auto dec_h = HexUtil::decodeHexStr(hex);
    TEST("Hex roundtrip", std::string(dec_h.begin(), dec_h.end()) == src);
    TEST("isHexString", HexUtil::isHexString("deadbeef"));
    TEST("isHexString fail", !HexUtil::isHexString("xyz"));

    // Base64
    std::string b64 = Base64Util::encodeBase64Str(v);
    auto dec_b = Base64Util::decodeBase64Str(b64);
    TEST("Base64 roundtrip", std::string(dec_b.begin(), dec_b.end()) == src);
    TEST("isBase64String", Base64Util::isBase64String("SGVsbG8="));
    TEST("isBase64String fail", !Base64Util::isBase64String("!@#"));

    // String charset
    auto sb = StringUtil::stringToBytes("Test", "UTF-8");
    TEST("stringToBytes len", sb.size() == 4);
    std::string bs = StringUtil::bytesToString(sb, "UTF-8");
    TEST("bytesToString", bs == "Test");
    TEST("StringUtil isHex", StringUtil::isHexString("abcd"));
    TEST("StringUtil isBase64", StringUtil::isBase64String("SGVsbG8="));
}

/* Expect the given expression to throw std::invalid_argument with the exact
 * message from the 1.5.0 cross-language contract. */
#define CHECK_INVALID_ARGUMENT(name, expr, expected_msg) do { \
    total++; \
    bool matched_ = false; \
    std::string got_; \
    try { \
        (void)(expr); \
        got_ = "<no exception>"; \
    } catch (const std::invalid_argument& e) { \
        got_ = e.what(); \
        matched_ = (got_ == (expected_msg)); \
    } catch (const std::exception& e) { \
        got_ = std::string("wrong type: ") + e.what(); \
    } \
    std::cout << "  [" << (matched_ ? "PASS" : "FAIL") << "] " << name \
              << (matched_ ? "" : (" -> got: " + got_)) << std::endl; \
    if (matched_) passed++; \
} while (0)

void test_security_150() {
    std::cout << "\n--- Security (1.5.0) ---\n";

    /* --- secureZero() / ScopedZero really clear the memory --- */
    unsigned char scratch[64];
    std::memset(scratch, 0xA5, sizeof(scratch));
    crossmool::secureZero(scratch, sizeof(scratch));
    bool all_zero = true;
    for (size_t i = 0; i < sizeof(scratch); ++i) {
        if (static_cast<volatile unsigned char*>(scratch)[i] != 0x00) {
            all_zero = false;
            break;
        }
    }
    TEST("secureZero clears buffer", all_zero);

    {
        unsigned char guarded[32];
        std::memset(guarded, 0x5A, sizeof(guarded));
        {
            crossmool::ScopedZero guard(guarded, sizeof(guarded));
        }
        bool wiped = true;
        for (size_t i = 0; i < sizeof(guarded); ++i) {
            if (static_cast<volatile unsigned char*>(guarded)[i] != 0x00) {
                wiped = false;
                break;
            }
        }
        TEST("ScopedZero wipes on scope exit", wiped);
    }

    /* --- empty plaintext is rejected on every SM2 encrypt entry point --- */
    auto kp = SM2Util::generateKeyPairHex();
    const std::string kEmptyMsg = "plaintext must not be empty";
    std::vector<unsigned char> empty_bytes;
    std::vector<unsigned char> pub_bytes = HexUtil::decodeHexStr(kp.publicKey);

    CHECK_INVALID_ARGUMENT("encrypt(empty) rejected",
                           SM2Util::encrypt("", kp.publicKey), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToHex(empty) rejected",
                           SM2Util::encryptToHex("", kp.publicKey), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToBase64(empty) rejected",
                           SM2Util::encryptToBase64("", kp.publicKey), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToBytes(empty bytes) rejected",
                           SM2Util::encryptToBytes(empty_bytes, pub_bytes), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptSign(empty) rejected",
                           SM2Util::encryptSign("", kp.publicKey, kp.privateKey, false),
                           kEmptyMsg);

    /* --- signing an empty message stays legal (GB/T 32918.2) --- */
    bool empty_sign_ok = false;
    std::string empty_sig;
    try {
        empty_sig = SM2Util::signToHex("", kp.privateKey);
        empty_sign_ok = !empty_sig.empty() &&
                        SM2Util::verify("", kp.publicKey, empty_sig);
    } catch (const std::exception&) {
        empty_sign_ok = false;
    }
    TEST("sign(empty) still allowed and verifies", empty_sign_ok);

    /* --- zeroization must not disturb normal operations --- */
    const std::string msg = "zeroization regression";
    bool roundtrip_ok = false;
    try {
        std::string ct = SM2Util::encrypt(msg, kp.publicKey);
        roundtrip_ok = (SM2Util::decrypt(ct, kp.privateKey) == msg);
    } catch (const std::exception&) {
        roundtrip_ok = false;
    }
    TEST("encrypt/decrypt still works", roundtrip_ok);

    bool sign_ok = false;
    try {
        std::string sig = SM2Util::signToHex(msg, kp.privateKey);
        sign_ok = SM2Util::verify(msg, kp.publicKey, sig);
    } catch (const std::exception&) {
        sign_ok = false;
    }
    TEST("sign/verify still works", sign_ok);

    /* --- caller supplied SM4-GCM IV is reproducible --- */
    std::string sm4_key_hex = "0123456789abcdeffedcba9876543210";
    std::string sm4_iv_hex  = "000102030405060708090a0b";
    auto sm4_key = SM4Util::parseHexKey(sm4_key_hex);
    auto sm4_iv  = HexUtil::decodeHexStr(sm4_iv_hex);
    auto sm4_input = StringUtil::stringToBytes(msg, "UTF-8");
    std::string iv_ct1 = SM4Util::encryptGcmWithIv(sm4_key, sm4_iv, sm4_input);
    std::string iv_ct2 = SM4Util::encryptGcmWithIv(sm4_key, sm4_iv, sm4_input);
    TEST("encryptGcmWithIv deterministic", !iv_ct1.empty() && iv_ct1 == iv_ct2);
    TEST("encryptGcmWithIv uses caller iv", iv_ct1.rfind(sm4_iv_hex, 0) == 0);
    auto iv_pt = SM4Util::decryptGcm(sm4_key, iv_ct1);
    TEST("encryptGcmWithIv roundtrip", iv_pt == sm4_input);

    bool iv_rejected = false;
    try {
        SM4Util::encryptGcmWithIv(sm4_key, std::vector<unsigned char>(8, 0), sm4_input);
    } catch (const std::invalid_argument&) {
        iv_rejected = true;
    }
    TEST("encryptGcmWithIv rejects bad iv length", iv_rejected);

    bool key_rejected = false;
    try {
        SM4Util::encryptGcmWithIv(std::vector<unsigned char>(8, 0), sm4_iv, sm4_input);
    } catch (const std::invalid_argument&) {
        key_rejected = true;
    }
    TEST("encryptGcmWithIv rejects bad key length", key_rejected);
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "  crossmool-cpp Unit Test Suite" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_utils();
        test_sm2_keygen();
        test_sm2_encrypt_decrypt();
        test_sm2_sign_verify();
        test_sm2_encrypt_sign_combo();
        test_sm3_digest();
        test_sm3_hmac();
        test_sm4_gcm();
        test_security_150();

        std::cout << "\n========================================" << std::endl;
        std::cout << "  Results: " << passed << " / " << total << " passed";
        if (passed == total) {
            std::cout << "  [ALL PASS]" << std::endl;
        } else {
            std::cout << "  [" << (total - passed) << " FAILED]" << std::endl;
        }
        std::cout << "========================================" << std::endl;
        return (passed == total) ? 0 : 1;

    } catch (const std::exception& e) {
        std::cerr << "EXCEPTION: " << e.what() << std::endl;
        return 1;
    }
}
