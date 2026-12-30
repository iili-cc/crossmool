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

    // encrypt(key, data, toBase64) / decrypt
    std::string ct_hex = SM2Util::encrypt(kp.publicKey, plain, false);
    TEST("encrypt hex not empty", !ct_hex.empty());
    std::string dec = SM2Util::decrypt(kp.privateKey, ct_hex);
    TEST("decrypt match", dec == plain);

    // encryptToHex
    std::string ct_hex2 = SM2Util::encryptToHex(kp.publicKey, plain);
    TEST("encryptToHex not empty", !ct_hex2.empty());

    // encryptToBase64
    std::string ct_b64 = SM2Util::encryptToBase64(kp.publicKey, plain);
    TEST("encryptToBase64 not empty", !ct_b64.empty());

    // Base64 encrypt + decrypt
    std::string ct_b64_2 = SM2Util::encrypt(kp.publicKey, plain, true);
    std::string dec2 = SM2Util::decrypt(kp.privateKey, ct_b64_2);
    TEST("Base64 roundtrip", dec2 == plain);

    // encryptToBytes
    auto ct_bytes = SM2Util::encryptToBytes(kp.publicKey, plain, "UTF-8");
    TEST("encryptToBytes not empty", !ct_bytes.empty());
    // Canonical cross-language wire format: 04 || C1(64) || C3(32) || C2(N).
    // sm2_encrypt() emits a DER SEQUENCE (0x30...), which no other crossmool
    // language can parse, so this must be raw C1C3C2.
    TEST("encryptToBytes starts with 04", ct_bytes.size() > 0 && ct_bytes[0] == 0x04);
    TEST("encryptToBytes length is 97 + plaintext",
         ct_bytes.size() == 97 + plain.size());

    // decryptToBytes (string input)
    auto dec_bytes = SM2Util::decryptToBytes(kp.privateKey, ct_hex);
    TEST("decryptToBytes match", std::string(dec_bytes.begin(), dec_bytes.end()) == plain);
}

void test_sm2_sign_verify() {
    std::cout << "\n--- SM2 Sign/Verify ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    std::string msg = "Message to sign";

    // sign(key, msg, toBase64=false) -> hex
    std::string sig_hex = SM2Util::sign(kp.privateKey, msg, false);
    TEST("sign hex not empty", !sig_hex.empty());
    TEST("sign hex is hex", HexUtil::isHexString(sig_hex));

    // verify correct
    bool ok = SM2Util::verify(kp.publicKey, msg, sig_hex);
    TEST("verify pass", ok);

    // verify wrong msg
    ok = SM2Util::verify(kp.publicKey, "Wrong", sig_hex);
    TEST("verify fail wrong msg", !ok);

    // signToHex
    std::string sig_h2 = SM2Util::signToHex(kp.privateKey, msg);
    TEST("signToHex not empty", !sig_h2.empty());

    // signToBase64
    std::string sig_b64 = SM2Util::signToBase64(kp.privateKey, msg);
    TEST("signToBase64 not empty", !sig_b64.empty());
    TEST("signToBase64 is base64", Base64Util::isBase64String(sig_b64));
}

void test_sm2_encrypt_sign_combo() {
    std::cout << "\n--- SM2 Encrypt+Sign / Verify+Decrypt ---\n";
    auto enc_kp = SM2Util::generateKeyPairHex();
    auto sign_kp = SM2Util::generateKeyPairHex();
    std::string content = "Combo test content";

    auto pair = SM2Util::encryptSign(enc_kp.publicKey, sign_kp.privateKey, content, false);
    TEST("encryptSign ciphertext", !pair.ciphertext.empty());
    TEST("encryptSign signature", !pair.signature.empty());

    std::string result = SM2Util::verifyDecrypt(sign_kp.publicKey, enc_kp.privateKey,
                                                  pair.ciphertext, pair.signature);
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

    // hmacToStr(key, data)
    std::string hm = SM3Util::hmacToStr(key, data, false);
    TEST("hmacToStr hex len 64", hm.length() == 64);

    // hmacToStr(key, data, base64)
    std::string hm_b64 = SM3Util::hmacToStr(key, data, true);
    TEST("hmacToStr base64", Base64Util::isBase64String(hm_b64));

    // hmacVerify
    TEST("hmacVerify pass", SM3Util::hmacVerify(key, data, hm));
    // Test with invalid HMAC - should fail verification
    std::string wrongKey = SM3Util::generateHmacKeyToStr(32, false);
    std::string wrongHmac = SM3Util::hmacToStr(wrongKey, data, false);
    TEST("hmacVerify fail wrong key", !SM3Util::hmacVerify(key, data, wrongHmac));
    TEST("hmacVerify fail wrong data", !SM3Util::hmacVerify(key, "wrong_data", hm));

    // hmac(key, data)
    std::vector<unsigned char> vKey = HexUtil::decodeHexStr(key);
    std::vector<unsigned char> vData(data.begin(), data.end());
    auto raw_hmac = SM3Util::hmac(vKey, vData);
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
                           SM2Util::encrypt(kp.publicKey, ""), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToHex(empty) rejected",
                           SM2Util::encryptToHex(kp.publicKey, ""), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToBase64(empty) rejected",
                           SM2Util::encryptToBase64(kp.publicKey, ""), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptToBytes(empty bytes) rejected",
                           SM2Util::encryptToBytes(pub_bytes, empty_bytes), kEmptyMsg);
    CHECK_INVALID_ARGUMENT("encryptSign(empty) rejected",
                           SM2Util::encryptSign(kp.publicKey, kp.privateKey, "", false),
                           kEmptyMsg);

    /* --- signing an empty message stays legal (GB/T 32918.2) --- */
    bool empty_sign_ok = false;
    std::string empty_sig;
    try {
        empty_sig = SM2Util::signToHex(kp.privateKey, "");
        empty_sign_ok = !empty_sig.empty() &&
                        SM2Util::verify(kp.publicKey, "", empty_sig);
    } catch (const std::exception&) {
        empty_sign_ok = false;
    }
    TEST("sign(empty) still allowed and verifies", empty_sign_ok);

    /* --- zeroization must not disturb normal operations --- */
    const std::string msg = "zeroization regression";
    bool roundtrip_ok = false;
    try {
        std::string ct = SM2Util::encrypt(kp.publicKey, msg);
        roundtrip_ok = (SM2Util::decrypt(kp.privateKey, ct) == msg);
    } catch (const std::exception&) {
        roundtrip_ok = false;
    }
    TEST("encrypt/decrypt still works", roundtrip_ok);

    bool sign_ok = false;
    try {
        std::string sig = SM2Util::signToHex(kp.privateKey, msg);
        sign_ok = SM2Util::verify(kp.publicKey, msg, sig);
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
    std::string iv_ct1 = SM4Util::encryptGcmWithIv(sm4_key, sm4_input, sm4_iv);
    std::string iv_ct2 = SM4Util::encryptGcmWithIv(sm4_key, sm4_input, sm4_iv);
    TEST("encryptGcmWithIv deterministic", !iv_ct1.empty() && iv_ct1 == iv_ct2);
    TEST("encryptGcmWithIv uses caller iv", iv_ct1.rfind(sm4_iv_hex, 0) == 0);
    auto iv_pt = SM4Util::decryptGcm(sm4_key, iv_ct1);
    TEST("encryptGcmWithIv roundtrip", iv_pt == sm4_input);

    bool iv_rejected = false;
    try {
        SM4Util::encryptGcmWithIv(sm4_key, sm4_input, std::vector<unsigned char>(8, 0));
    } catch (const std::invalid_argument&) {
        iv_rejected = true;
    }
    TEST("encryptGcmWithIv rejects bad iv length", iv_rejected);

    /* 1.10.0 R1：空 IV（空 vector / 长度 0）不再是「长度错误」，而是「不指定 IV」
     * → 库内部随机生成 12 字节 IV；IV 仍然写在密文最前面，线格式不变。 */
    std::string empty_iv_ct1, empty_iv_ct2;
    bool empty_iv_ok = false;
    bool empty_iv_prefix = false;
    bool empty_iv_differs = false;
    try {
        empty_iv_ct1 = SM4Util::encryptGcmWithIv(sm4_key, sm4_input, std::vector<unsigned char>());
        empty_iv_ct2 = SM4Util::encryptGcmWithIv(sm4_key, sm4_input, std::vector<unsigned char>());

        /* 输出 = Hex(IV(12) ‖ CT ‖ Tag(16))：前 24 个 hex 字符就是 12 字节 IV */
        auto iv_prefix1 = HexUtil::decodeHexStr(empty_iv_ct1.substr(0, 24));
        empty_iv_prefix = iv_prefix1.size() == 12 &&
                          empty_iv_ct1.size() == (12 + sm4_input.size() + 16) * 2;
        empty_iv_differs = empty_iv_ct1 != empty_iv_ct2;

        auto pt1 = SM4Util::decryptGcm(sm4_key, empty_iv_ct1);
        auto pt2 = SM4Util::decryptGcm(sm4_key, empty_iv_ct2);
        empty_iv_ok = (pt1 == sm4_input) && (pt2 == sm4_input);
    } catch (const std::exception&) {
        empty_iv_ok = empty_iv_prefix = empty_iv_differs = false;
    }
    TEST("empty iv -> random 12-byte iv prefixed (hex 24 chars)", empty_iv_prefix);
    TEST("empty iv differs between two calls", empty_iv_differs);
    TEST("empty iv roundtrip decrypts", empty_iv_ok);

    /* 空 IV 规则同样适用于带 AAD 的入口（含「不传 AAD」的四参重载） */
    bool empty_iv_aad_ok = false;
    try {
        const std::string aadText = "aad-for-empty-iv";
        std::vector<unsigned char> aadBytes(aadText.begin(), aadText.end());
        std::string ct = SM4Util::encryptGcmWithAad(sm4_key, sm4_input, std::vector<unsigned char>(), aadBytes);
        empty_iv_aad_ok = SM4Util::decryptGcmWithAad(sm4_key, ct, aadBytes) == sm4_input &&
                          HexUtil::decodeHexStr(ct.substr(0, 24)).size() == 12;
    } catch (const std::exception&) {
        empty_iv_aad_ok = false;
    }
    TEST("empty iv with aad -> random iv + roundtrip", empty_iv_aad_ok);

    bool key_rejected = false;
    try {
        SM4Util::encryptGcmWithIv(std::vector<unsigned char>(8, 0), sm4_input, sm4_iv);
    } catch (const std::invalid_argument&) {
        key_rejected = true;
    }
    TEST("encryptGcmWithIv rejects bad key length", key_rejected);
}

void test_sm4_gcm_aad() {
    std::cout << "\n--- SM4 GCM AAD ---\n";

    /* 契约（8 种语言一致）：
     *   1) AAD 参与 Tag 计算、不进密文；两端 AAD 不一致 → 解密失败；
     *   2) aad 为空时与不带 AAD 的同名接口逐字节相同（老密文不受影响）；
     *   3) Hex / Base64 两个出口在相同 (key, data, iv, aad) 下编码同一串字节。 */
    std::vector<unsigned char> key(16);
    for (size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<unsigned char>(i);
    }

    std::vector<unsigned char> iv(12);
    for (size_t i = 0; i < iv.size(); ++i) {
        iv[i] = static_cast<unsigned char>(0xA0 + i);
    }

    const std::string plainStr = "AAD matters: field=amount;seq=42";
    std::vector<unsigned char> plain(plainStr.begin(), plainStr.end());
    const std::string aadStr = "field=amount;seq=42";
    const std::string otherAadStr = "field=account;seq=42";
    std::vector<unsigned char> aad(aadStr.begin(), aadStr.end());
    std::vector<unsigned char> otherAad(otherAadStr.begin(), otherAadStr.end());

    /* 1) 带 AAD 往返 */
    std::string ct = SM4Util::encryptGcmWithAad(key, plain, iv, aad, false);
    TEST("aad encrypt not empty", !ct.empty());
    TEST("aad roundtrip", SM4Util::decryptGcmWithAad(key, ct, aad) == plain);

    /* 2) AAD 不一致 / 省略 AAD 都必须抛异常，不能解出明文 */
    bool threw = false;
    try {
        SM4Util::decryptGcmWithAad(key, ct, otherAad);
    } catch (const std::exception&) {
        threw = true;
    }
    TEST("aad mismatch throws", threw);

    threw = false;
    try {
        SM4Util::decryptGcm(key, ct);
    } catch (const std::exception&) {
        threw = true;
    }
    TEST("aad omitted throws", threw);

    /* 3) 空 AAD 与不带 AAD 的旧接口逐字节相同（向后兼容锚点） */
    std::string ctNoAad = SM4Util::encryptGcmWithIv(key, plain, iv, false);
    std::string ctEmptyAad = SM4Util::encryptGcmWithAad(key, plain, iv,
                                                        std::vector<unsigned char>(), false);
    TEST("empty aad equals no aad", !ctNoAad.empty() && ctNoAad == ctEmptyAad);
    TEST("legacy decrypts empty-aad", SM4Util::decryptGcm(key, ctEmptyAad) == plain);

    /* 4) Base64 出口与 Hex 出口编码同一串字节 */
    std::string ctB64 = SM4Util::encryptGcmWithAad(key, plain, iv, aad, true);
    TEST("aad base64 decrypt", SM4Util::decryptGcmWithAad(key, ctB64, aad) == plain);

    /* 5) 字符串助手 */
    std::string ctStr = SM4Util::encryptGcmStringWithAad(key, plainStr, aad);
    TEST("aad string not empty", !ctStr.empty());
    TEST("aad string roundtrip", SM4Util::decryptGcmToStringWithAad(key, ctStr, aad) == plainStr);

    /* 6) 随机 IV 版本可自解自回 */
    std::string ctRand = SM4Util::encryptGcmStringWithAad(key, plainStr, aad);
    threw = false;
    try {
        SM4Util::decryptGcmToStringWithAad(key, ctRand, otherAad);
    } catch (const std::exception&) {
        threw = true;
    }
    TEST("aad random-iv mismatch throws", threw);
}

/* ============================================================================
 * 1.7.0 硬化测试（重建丢失的 59 条契约断言）
 *
 * 契约来源：
 *   - c/crossmool/tests/test_all.c（同契约的 C 实现，321 条断言）
 *   - testcase/interop-150/ref_c.json（跨语言固定向量，8 语言一致）
 *
 * 原则：每条断言都先对照 cpp/crossmool/src/*.cpp 的真实行为再落笔，
 *       不写“理想行为”。库实际表现与契约文字不一致的地方在断言注释里标明。
 * ==========================================================================*/

/* 执行 fn，把异常规格化成 "类型:消息"；未抛异常返回 "no-throw"。 */
template <typename F>
static std::string throwOf(F fn) {
    try {
        fn();
        return "no-throw";
    } catch (const std::invalid_argument& e) {
        return std::string("invalid_argument:") + e.what();
    } catch (const std::runtime_error& e) {
        return std::string("runtime_error:") + e.what();
    } catch (const std::exception& e) {
        return std::string("exception:") + e.what();
    } catch (...) {
        return "unknown";
    }
}

/* SM2 曲线的阶 n 及其相邻值，与 C 侧 hardening 用例取同一组常量。 */
static const char* kScalarZero    = "0000000000000000000000000000000000000000000000000000000000000000";
static const char* kScalarOne     = "0000000000000000000000000000000000000000000000000000000000000001";
static const char* kScalarNMinus2 = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121";
static const char* kScalarNMinus1 = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122";
static const char* kScalarN       = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";

/* 库内错误文案（逐条与 src 中的字面量核对过）。 */
static const char* kMsgScalar      = "Invalid SM2 private scalar: must satisfy 1 <= d <= n-2";
static const char* kMsgParseKey    = "Failed to parse private key from bytes";
static const char* kMsgDecrypt     = "SM2 decrypt failed: invalid ciphertext or wrong key";
static const char* kMsgEncPrivKey  = "invalid SM2 private key encoding: expected Hex or Base64";
static const char* kMsgEncPubKey   = "invalid SM2 public key encoding: expected Hex or Base64";
static const char* kMsgEncSig      = "invalid SM2 signature encoding: expected Hex or Base64";
static const char* kMsgEmptyPlain  = "plaintext must not be empty";
static const char* kMsgGcmShort    = "Invalid GCM ciphertext: too short";
static const char* kMsgGcmAuthFail = "SM4 GCM decryption failed (authentication failed)";
static const char* kMsgHmacKey     = "Key for HMAC-SM3 must be Hex string or Base64 string";

/* 1.7.0 跨语言固定输入（与 testcase/interop-150/probe_cpp.cpp 完全一致）。 */
static const char* kWireMsg         = "Hello, 这是跨语言国密互通性测试数据";
static const char* kSm4KeyHex       = "0123456789abcdeffedcba9876543210";
static const char* kSm4IvHex        = "000102030405060708090a0b";
static const char* kSm4CbcIvHex     = "000102030405060708090a0b0c0d0e0f";
static const char* kHmacKeyHex      = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
static const char* kSm3DigestRef    = "0880efb46176002c6cd1d94bcc3d9d9161488e099317d34a4d6b28b7becef36b";
static const char* kSm3HmacRef      = "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6";
static const char* kSm3HmacEmptyRef = "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52";
static const char* kSm4GcmRefHex    = "000102030405060708090a0b1d4474fdde9d89f7db19653374b4d1fd60568445e8d15b24fb5106a974578192c99f2bda83ef889eef1ecad681216d1db40ec166553c21ff2876dadb9f951eac88";
static const char* kSm4CbcRefHex    = "000102030405060708090a0b0c0d0e0f3d0fb05f5b058f14de0fbdb4b9e1af18536fbadf8b9748687bd968a77a23207cd1ed57c9f34e05bfb415db5d6b624e964009736cbe2baf330c8d3736bacb622c";
static const char* kSm4EcbRefHex    = "23c7e9182e11648d8453e7860e0c029e25a44313aff7acbd248bb56d759b48fe1b32a6b08b75897b0f09995a57a3769807179a5e480354b3516f837bb4bb69c2";

/* 1) SM2 私钥标量必须满足 1 <= d <= n-2 —— 拒绝 d=0 / n-1 / n / 超长，接受 d=1 / n-2 */
void test_sm2_scalar_bounds() {
    std::cout << "\n--- SM2 私钥标量范围 (1 <= d <= n-2) ---\n";
    const std::string msg = "scalar bounds";
    const std::string expectScalar = std::string("runtime_error:") + kMsgScalar;
    const std::string expectParse  = std::string("runtime_error:") + kMsgParseKey;

    TEST("d=0 拒绝", throwOf([&] { SM2Util::signToHex(kScalarZero, msg); }) == expectScalar);
    TEST("d=n-1 拒绝（(1+d) 在模 n 下不可逆）",
         throwOf([&] { SM2Util::signToHex(kScalarNMinus1, msg); }) == expectScalar);
    TEST("d=n 拒绝", throwOf([&] { SM2Util::signToHex(kScalarN, msg); }) == expectScalar);
    TEST("d 超长(64 字节) 拒绝",
         throwOf([&] { SM2Util::signToHex(std::string(kScalarZero) + kScalarZero, msg); }) == expectParse);
    TEST("d=n-1 在 Base64 出口同样拒绝",
         throwOf([&] { SM2Util::signToBase64(kScalarNMinus1, msg); }) == expectScalar);
    TEST("encryptSign 路径同样校验标量",
         throwOf([&] {
             auto kp = SM2Util::generateKeyPairHex();
             SM2Util::encryptSign(kp.publicKey, kScalarZero, "data", false);
         }) == expectScalar);

    bool one_ok = false;
    try {
        std::string sig = SM2Util::signToHex(kScalarOne, msg);
        one_ok = !sig.empty() && HexUtil::isHexString(sig);
    } catch (const std::exception&) {
        one_ok = false;
    }
    TEST("d=1 接受并可签名", one_ok);

    bool nm2_ok = false;
    try {
        std::string sig = SM2Util::signToHex(kScalarNMinus2, msg);
        nm2_ok = !sig.empty() && HexUtil::isHexString(sig);
    } catch (const std::exception&) {
        nm2_ok = false;
    }
    TEST("d=n-2 接受并可签名", nm2_ok);
}

/* 2) verify*：非法 Hex/奇数长度/截断/全零签名/r,s 越界 → 返回 false，不抛异常 */
void test_sm2_verify_semantics() {
    std::cout << "\n--- SM2 verify 畸形输入返回 false ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    const std::string msg = "Message to sign";
    auto msgBytes = StringUtil::stringToBytes(msg, "UTF-8");
    auto pubBytes = HexUtil::decodeHexStr(kp.publicKey);
    auto sigBytes = HexUtil::decodeHexStr(SM2Util::signToHex(kp.privateKey, msg));

    auto sigTrunc = sigBytes;
    sigTrunc.pop_back();
    sigTrunc.pop_back();
    auto sigFlip = sigBytes;
    sigFlip.back() ^= 0xFF;

    /* r = s = n 的 DER 编码：语法合法、数值越界 */
    auto nBytes = HexUtil::decodeHexStr(kScalarN);
    std::vector<unsigned char> sigOutOfRange;
    sigOutOfRange.push_back(0x30);
    sigOutOfRange.push_back(0x44);
    sigOutOfRange.push_back(0x02);
    sigOutOfRange.push_back(0x20);
    sigOutOfRange.insert(sigOutOfRange.end(), nBytes.begin(), nBytes.end());
    sigOutOfRange.push_back(0x02);
    sigOutOfRange.push_back(0x20);
    sigOutOfRange.insert(sigOutOfRange.end(), nBytes.begin(), nBytes.end());

    /* 控制组：合法签名通过 */
    TEST("bytes verify(合法签名) = true", SM2Util::verify(pubBytes, msgBytes, sigBytes));

    /* 逐项：全部返回 false，且不抛异常 */
    TEST("bytes verify(全零签名) = false",
         !SM2Util::verify(pubBytes, msgBytes, std::vector<unsigned char>(64, 0)));
    TEST("bytes verify(截断签名) = false", !SM2Util::verify(pubBytes, msgBytes, sigTrunc));
    TEST("bytes verify(空签名) = false",
         !SM2Util::verify(pubBytes, msgBytes, std::vector<unsigned char>()));
    TEST("bytes verify(垃圾签名) = false",
         !SM2Util::verify(pubBytes, msgBytes, std::vector<unsigned char>(70, 0xDE)));
    TEST("bytes verify(篡改 s 末字节) = false", !SM2Util::verify(pubBytes, msgBytes, sigFlip));
    TEST("bytes verify(r=s=n 越界) = false",
         !SM2Util::verify(pubBytes, msgBytes, sigOutOfRange));

    /* 字符串入口：Hex 形式同样只返回 false */
    TEST("str verify(全零 Hex 签名) = false",
         !SM2Util::verify(kp.publicKey, msg, std::string(128, '0')));
    TEST("str verify(截断 Hex 签名) = false",
         !SM2Util::verify(kp.publicKey, msg, HexUtil::encodeHexStr(sigTrunc)));
    TEST("str verify(篡改 Hex 签名) = false",
         !SM2Util::verify(kp.publicKey, msg, HexUtil::encodeHexStr(sigFlip)));
    TEST("str verify(越界 r,s 的 Hex DER) = false",
         !SM2Util::verify(kp.publicKey, msg, HexUtil::encodeHexStr(sigOutOfRange)));
    /* 奇数长度 Hex 不是 Hex，会回退成 Base64 解码（→ 2 字节），仍是 false 不是异常 */
    TEST("str verify(奇数长度 \"abc\") = false", !SM2Util::verify(kp.publicKey, msg, "abc"));

    /* 同一签名的 Base64 形式必须能通过（两种编码等价） */
    TEST("str verify(Base64 签名) = true",
         SM2Util::verify(kp.publicKey, msg, Base64Util::encodeBase64Str(sigBytes)));

    /* 公钥全零不是合法曲线点：这里抛异常（不是返回 false），如实断言 */
    TEST("bytes verify(全零公钥) 抛 runtime_error",
         throwOf([&] {
             SM2Util::verify(std::vector<unsigned char>(64, 0), msgBytes, sigBytes);
         }) == std::string("runtime_error:Failed to set public key for verification"));

    /* 完全不可识别为 Hex/Base64 的文本签名 → 参数错误 */
    TEST("str verify(文本签名) 抛 invalid_argument",
         throwOf([&] { SM2Util::verify(kp.publicKey, msg, "hello"); })
             == std::string("invalid_argument:") + kMsgEncSig);
}

/* 3) 密钥/签名编码只接受 Hex / Base64：任意 UTF-8 文本必须报参数错误 */
void test_sm2_key_encoding() {
    std::cout << "\n--- SM2 密钥/签名编码只接受 Hex 或 Base64 ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    const std::string msg = "encoding guard";
    const std::string cnText = "中文密钥";
    const std::string ct = SM2Util::encrypt(kp.publicKey, "payload");
    const std::string sig = SM2Util::signToHex(kp.privateKey, msg);
    const std::string expectPriv = std::string("invalid_argument:") + kMsgEncPrivKey;
    const std::string expectPub  = std::string("invalid_argument:") + kMsgEncPubKey;

    TEST("sign 私钥 \"hello\" 拒绝", throwOf([&] { SM2Util::signToHex("hello", msg); }) == expectPriv);
    TEST("sign 私钥中文拒绝", throwOf([&] { SM2Util::signToHex(cnText, msg); }) == expectPriv);
    TEST("sign 私钥空串拒绝", throwOf([&] { SM2Util::signToHex("", msg); }) == expectPriv);
    /* "abc" 是合法 Base64（解出 2 字节），能过编码检查但过不了密钥解析 */
    TEST("sign 私钥 \"abc\" 抛解析错误",
         throwOf([&] { SM2Util::signToHex("abc", msg); })
             == std::string("runtime_error:") + kMsgParseKey);

    TEST("decrypt 私钥 \"hello\" 拒绝", throwOf([&] { SM2Util::decrypt("hello", ct); }) == expectPriv);
    TEST("decrypt 私钥中文拒绝", throwOf([&] { SM2Util::decrypt(cnText, ct); }) == expectPriv);

    TEST("verify 公钥 \"hello\" 拒绝", throwOf([&] { SM2Util::verify("hello", msg, sig); }) == expectPub);
    TEST("verify 签名中文拒绝",
         throwOf([&] { SM2Util::verify(kp.publicKey, msg, cnText); })
             == std::string("invalid_argument:") + kMsgEncSig);

    /* encrypt 的字符串公钥走 Hex→Base64 回退，错误文案来自 Base64 解码器，仍是参数错误 */
    TEST("encrypt 公钥 \"hello\" 抛 invalid_argument",
         throwOf([&] { SM2Util::encrypt("hello", "payload"); })
             == std::string("invalid_argument:Invalid Base64 length"));
    TEST("encrypt 公钥中文抛 invalid_argument",
         throwOf([&] { SM2Util::encrypt(cnText, "payload"); })
             == std::string("invalid_argument:Invalid Base64 character in input"));
}

/* 4) 空明文在各入口一律拒绝；空消息签名仍合法 */
void test_sm2_empty_entrypoints() {
    std::cout << "\n--- SM2 空明文/空消息边界 ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    const std::string expect = std::string("invalid_argument:") + kMsgEmptyPlain;

    TEST("encryptToBytes(string 空) 拒绝",
         throwOf([&] { SM2Util::encryptToBytes(kp.publicKey, std::string()); }) == expect);
    TEST("encryptToBytes(空 bytes) 拒绝",
         throwOf([&] {
             SM2Util::encryptToBytes(HexUtil::decodeHexStr(kp.publicKey),
                                     std::vector<unsigned char>());
         }) == expect);

    bool empty_sign_ok = false;
    try {
        std::string sig = SM2Util::signToBase64(kp.privateKey, "");
        empty_sign_ok = !sig.empty() && SM2Util::verify(kp.publicKey, "", sig);
    } catch (const std::exception&) {
        empty_sign_ok = false;
    }
    TEST("signToBase64(空消息) 仍合法且可验证", empty_sign_ok);
}

/* 5) SM2 密文长度/格式校验：一切畸形密文都归一到同一个错误文案 */
void test_sm2_ciphertext_checks() {
    std::cout << "\n--- SM2 密文长度与格式校验 ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    auto privBytes = HexUtil::decodeHexStr(kp.privateKey);
    const std::string plain = "ciphertext shape";
    auto ct = SM2Util::encryptToBytes(HexUtil::decodeHexStr(kp.publicKey),
                                      std::vector<unsigned char>(plain.begin(), plain.end()));
    const std::string expect = std::string("runtime_error:") + kMsgDecrypt;

    auto ctTrunc = ct;
    ctTrunc.pop_back();
    auto ctNoPrefix = ct;
    ctNoPrefix.erase(ctNoPrefix.begin());          /* 去掉 04 前缀 */
    auto ctBadC3 = ct;
    ctBadC3[65] ^= 0xFF;                            /* 04 || X(32) || Y(32) 之后是 C3 */
    auto ctZeroC1 = ct;
    for (size_t i = 1; i <= 64; ++i) ctZeroC1[i] = 0x00;
    auto ctShort = ct;
    ctShort.resize(50);

    TEST("截断密文解密失败", throwOf([&] { SM2Util::decryptToBytes(privBytes, ctTrunc); }) == expect);
    TEST("去掉 04 前缀解密失败", throwOf([&] { SM2Util::decryptToBytes(privBytes, ctNoPrefix); }) == expect);
    TEST("篡改 C3 解密失败", throwOf([&] { SM2Util::decryptToBytes(privBytes, ctBadC3); }) == expect);
    TEST("C1 全零解密失败", throwOf([&] { SM2Util::decryptToBytes(privBytes, ctZeroC1); }) == expect);
    TEST("超短密文(50 字节) 解密失败", throwOf([&] { SM2Util::decryptToBytes(privBytes, ctShort); }) == expect);
    TEST("全零密文解密失败",
         throwOf([&] { SM2Util::decryptToBytes(privBytes, std::vector<unsigned char>(100, 0)); }) == expect);

    TEST("字符串入口截断密文文案一致",
         throwOf([&] { SM2Util::decrypt(kp.privateKey, HexUtil::encodeHexStr(ctTrunc)); }) == expect);
    TEST("错误私钥文案一致（不泄露具体失败原因）", throwOf([&] {
             auto other = SM2Util::generateKeyPairHex();
             SM2Util::decrypt(other.privateKey, HexUtil::encodeHexStr(ct));
         }) == expect);
    TEST("奇数长度 Hex 密文文案一致", throwOf([&] { SM2Util::decrypt(kp.privateKey, "abc"); }) == expect);

    /* 0x30 开头的输入会走 DER 兼容解析分支，文案不同 —— 如实钉住当前行为 */
    TEST("0x30 开头密文走 DER 分支并报格式错误", throwOf([&] {
             std::string s(160, '0');
             s[0] = '3';
             s[1] = '0';
             SM2Util::decrypt(kp.privateKey, s);
         }) == std::string("runtime_error:Invalid SM2 ciphertext: missing X"));
}

/* 6) SM4-GCM 线格式：固定密钥+IV 与 C 参考向量逐字节一致；Hex 与 Base64 编码同一串记录 */
void test_sm4_gcm_wire_format() {
    std::cout << "\n--- SM4-GCM 线格式与跨语言向量 ---\n";
    auto key = SM4Util::parseHexKey(kSm4KeyHex);
    auto iv = HexUtil::decodeHexStr(kSm4IvHex);
    auto plain = StringUtil::stringToBytes(kWireMsg, "UTF-8");

    std::string ctHex = SM4Util::encryptGcmWithIv(key, plain, iv, false);
    TEST("GCM 密文与 ref_c.sm4.cipher_hex 逐字节一致", ctHex == kSm4GcmRefHex);
    TEST("固定 IV 下 GCM 密文可复现",
         ctHex == SM4Util::encryptGcmWithIv(key, plain, iv, false));
    TEST("密文以 IV 开头（线格式 IV||CT||Tag）", ctHex.rfind(kSm4IvHex, 0) == 0);
    TEST("线格式长度 = IV12 + 明文49 + Tag16",
         ctHex.size() == (12 + plain.size() + 16) * 2);

    std::string ctB64 = SM4Util::encryptGcmWithIv(key, plain, iv, true);
    TEST("Base64 与 Hex 编码同一串记录",
         Base64Util::encodeBase64Str(HexUtil::decodeHexStr(ctHex)) == ctB64);
    TEST("Base64 记录可直接解密",
         SM4Util::decryptGcm(key, ctB64) == plain);
    TEST("Hex 记录可直接解密", SM4Util::decryptGcm(key, ctHex) == plain);

    /* GCM 最短合法记录 = IV12 + Tag16 = 28 字节 */
    TEST("27 字节密文报太短",
         throwOf([&] {
             SM4Util::decryptGcm(key, HexUtil::encodeHexStr(std::vector<unsigned char>(27, 0)));
         }) == std::string("runtime_error:") + kMsgGcmShort);
    TEST("28 字节密文通过长度检查、卡在认证",
         throwOf([&] {
             SM4Util::decryptGcm(key, HexUtil::encodeHexStr(std::vector<unsigned char>(28, 0)));
         }) == std::string("runtime_error:") + kMsgGcmAuthFail);

    std::string tampered = ctHex;
    tampered[tampered.size() - 1] = (tampered.back() == '0') ? '1' : '0';
    TEST("Tag 被篡改 → 认证失败",
         throwOf([&] { SM4Util::decryptGcm(key, tampered); })
             == std::string("runtime_error:") + kMsgGcmAuthFail);
    TEST("非 Hex/Base64 密文报参数错误",
         throwOf([&] { SM4Util::decryptGcm(key, "not base64 !!"); })
             == std::string("invalid_argument:ciphertext must be Hex or Base64 encoded string"));
}

/* 7) SM4 CBC/ECB（已废弃但必须钉住）：KAT、PKCS#7 块边界、只接受 Hex */
void test_sm4_legacy_kat() {
    std::cout << "\n--- SM4 CBC/ECB 兼容模式 (deprecated) ---\n";
    auto plain = StringUtil::stringToBytes(kWireMsg, "UTF-8");

    std::string cbcHex = SM4Util::encryptCbcHex(kSm4KeyHex, plain, kSm4CbcIvHex);
    TEST("CBC 密文与 ref_c.sm4_cbc.cipher_hex 一致", cbcHex == kSm4CbcRefHex);
    TEST("CBC 密文以调用方 IV 开头", cbcHex.rfind(kSm4CbcIvHex, 0) == 0);
    TEST("CBC 解密回原文", SM4Util::decryptCbcHex(kSm4KeyHex, cbcHex) == kWireMsg);

    std::string ecbHex = SM4Util::encryptEcbHex(kSm4KeyHex, plain);
    TEST("ECB 密文与 ref_c.sm4_ecb.cipher_hex 一致", ecbHex == kSm4EcbRefHex);
    TEST("ECB 解密回原文", SM4Util::decryptEcbHex(kSm4KeyHex, ecbHex) == kWireMsg);

    /* PKCS#7：长度恒为 (len/16 + 1) * 16，对齐时也追加整块 */
    TEST("ECB 空明文 → 1 块", SM4Util::encryptEcbHex(kSm4KeyHex, std::vector<unsigned char>()).size() == 32);
    TEST("ECB 15 字节 → 1 块", SM4Util::encryptEcbHex(kSm4KeyHex, std::string(15, 'A')).size() == 32);
    TEST("ECB 16 字节 → 2 块（整块追加）", SM4Util::encryptEcbHex(kSm4KeyHex, std::string(16, 'A')).size() == 64);
    TEST("ECB 17 字节 → 2 块", SM4Util::encryptEcbHex(kSm4KeyHex, std::string(17, 'A')).size() == 64);
    TEST("CBC 15 字节 → IV + 1 块",
         SM4Util::encryptCbcHex(kSm4KeyHex, std::string(15, 'A'), kSm4CbcIvHex).size() == 64);
    TEST("CBC 16 字节 → IV + 2 块",
         SM4Util::encryptCbcHex(kSm4KeyHex, std::string(16, 'A'), kSm4CbcIvHex).size() == 96);

    /* 两种模式只接受 Hex 密钥/IV/密文 */
    TEST("ECB 非 Hex 密钥拒绝",
         throwOf([&] { SM4Util::encryptEcbHex("zz", "x"); })
             == std::string("invalid_argument:invalid SM4 hex key"));
    TEST("ECB 密钥长度不足拒绝",
         throwOf([&] { SM4Util::encryptEcbHex("00112233", "x"); })
             == std::string("invalid_argument:invalid SM4 hex key"));
    TEST("CBC IV 长度错误拒绝",
         throwOf([&] { SM4Util::encryptCbcHex(kSm4KeyHex, "x", "00112233"); })
             == std::string("invalid_argument:invalid SM4 CBC iv: expected 32 hex chars (16 bytes)"));
    TEST("ECB 非 Hex 密文拒绝",
         throwOf([&] { SM4Util::decryptEcbHex(kSm4KeyHex, "zz"); })
             == std::string("invalid_argument:invalid SM4 ECB ciphertext hex"));
    TEST("ECB 密文长度非 16 倍数拒绝",
         throwOf([&] { SM4Util::decryptEcbHex(kSm4KeyHex, "00112233"); })
             == std::string("runtime_error:invalid SM4 ECB ciphertext length: must be a non-zero multiple of 16 bytes"));
    TEST("CBC 密文缺少 IV 前缀拒绝",
         throwOf([&] { SM4Util::decryptCbcHex(kSm4KeyHex, "00112233"); })
             == std::string("runtime_error:invalid SM4 CBC ciphertext: expected Hex(IV[16] || ciphertext)"));

    std::string ecbOneBlock = SM4Util::encryptEcbHex(kSm4KeyHex, std::string(16, 'A'));
    std::string corrupted = ecbOneBlock;
    corrupted[corrupted.size() - 1] = (corrupted.back() == '0') ? '1' : '0';
    TEST("ECB 填充被破坏拒绝",
         throwOf([&] { SM4Util::decryptEcbHex(kSm4KeyHex, corrupted); })
             == std::string("runtime_error:invalid SM4 PKCS#7 padding"));
}

/* 7b) 1.8.0：SM4-GCM「不传 AAD」调用路径。
 *
 * 契约：所有「无 AAD」入口（encryptGcm / encryptGcmWithIv / encryptGcmString /
 * decryptGcm / decryptGcmToString）一律实现为「委托 *WithAad + 空 AAD」；
 * 同时 4 个 *WithAad 各增加一个不传 aad 参数的同名重载，行为与传空 AAD 等价。
 *
 * 注意：本文件所有空 AAD 都显式写成 std::vector<unsigned char>()，不写 `{}` ——
 *       `{}` 会被静默解析成 bool toBase64（MSVC 实测，不报错），表达不了「空 AAD」。
 */
void test_sm4_gcm_no_aad_paths() {
    std::cout << "\n--- SM4-GCM 无 AAD 调用路径 ---\n";

    auto key = SM4Util::parseHexKey(kSm4KeyHex);
    auto iv = HexUtil::decodeHexStr(kSm4IvHex);
    auto plain = StringUtil::stringToBytes(kWireMsg, "UTF-8");
    const std::string expectAuth = std::string("runtime_error:") + kMsgGcmAuthFail;

    /* a) 固定 key + 固定 12 字节 IV：无 AAD 入口与「空 AAD」逐字节一致 */
    std::string viaIv = SM4Util::encryptGcmWithIv(key, plain, iv, false);
    std::string viaEmptyAad =
        SM4Util::encryptGcmWithAad(key, plain, iv, std::vector<unsigned char>(), false);
    TEST("无AAD: encryptGcmWithIv == encryptGcmWithAad(空AAD) 逐字节",
         !viaIv.empty() && viaIv == viaEmptyAad);
    TEST("无AAD: 与跨语言固定向量 ref_c.sm4.cipher_hex 一致", viaIv == kSm4GcmRefHex);

    /* b) 新增「不传 aad」的同名重载 */
    std::string viaOverload = SM4Util::encryptGcmWithAad(key, plain, iv, false);
    TEST("无AAD: 新重载 encryptGcmWithAad(k,in,iv,false) 与上两者一致",
         viaOverload == viaIv && viaOverload == viaEmptyAad);
    TEST("无AAD: 新重载 Base64 出口与 encryptGcmWithIv(...,true) 同字节",
         SM4Util::encryptGcmWithAad(key, plain, iv, true) ==
             SM4Util::encryptGcmWithIv(key, plain, iv, true));

    /* c) 非空 AAD 的密文走无 AAD 路径必须抛认证失败，不能解出明文 */
    std::vector<unsigned char> aad =
        StringUtil::stringToBytes("field=amount;seq=42", "UTF-8");
    std::string ctAad = SM4Util::encryptGcmWithAad(key, plain, iv, aad, false);
    TEST("无AAD: 带AAD密文被 decryptGcm 拒绝（认证失败）",
         throwOf([&] { SM4Util::decryptGcm(key, ctAad); }) == expectAuth);
    TEST("无AAD: 带AAD密文被无AAD重载 decryptGcmWithAad 拒绝",
         throwOf([&] { SM4Util::decryptGcmWithAad(key, ctAad); }) == expectAuth);

    /* d) 无 AAD 加密 → 空 AAD 解密成功，明文一致 */
    TEST("无AAD: decryptGcm 解回明文", SM4Util::decryptGcm(key, viaOverload) == plain);
    TEST("无AAD: 无AAD重载 decryptGcmWithAad 解回明文",
         SM4Util::decryptGcmWithAad(key, viaOverload) == plain);
    TEST("无AAD: 五参 decryptGcmWithAad(空AAD) 解回明文",
         SM4Util::decryptGcmWithAad(key, viaOverload, std::vector<unsigned char>()) == plain);

    /* e) 字符串层：encryptGcmStringWithAad(k,plain) 与 encryptGcmString(k,plain) 等价 */
    std::string ctStrOverload = SM4Util::encryptGcmStringWithAad(key, kWireMsg);
    std::string ctStrLegacy = SM4Util::encryptGcmString(key, kWireMsg);
    TEST("无AAD字符串: 新重载输出为 Hex 且记录长度与 encryptGcmString 相同",
         !ctStrOverload.empty() && HexUtil::isHexString(ctStrOverload) &&
             ctStrOverload.size() == ctStrLegacy.size());
    TEST("无AAD字符串: 新重载可被 decryptGcmToString 解回",
         SM4Util::decryptGcmToString(key, ctStrOverload) == kWireMsg);
    TEST("无AAD字符串: 新重载可被无AAD重载 decryptGcmToStringWithAad 解回",
         SM4Util::decryptGcmToStringWithAad(key, ctStrOverload) == kWireMsg);
    TEST("无AAD字符串: encryptGcmString 输出可被无AAD重载解开",
         SM4Util::decryptGcmToStringWithAad(key, ctStrLegacy) == kWireMsg);
    TEST("无AAD字符串: 无AAD记录被非空AAD解密拒绝",
         throwOf([&] { SM4Util::decryptGcmToStringWithAad(key, ctStrOverload, aad); }) ==
             expectAuth);
    TEST("无AAD字符串: 随机 IV（两次密文不同）",
         SM4Util::encryptGcmStringWithAad(key, kWireMsg) !=
             SM4Util::encryptGcmStringWithAad(key, kWireMsg));

    /* f) encryptGcm（库内随机 IV）同样走「带 AAD 版本 + 空 AAD」 */
    std::string ctRandomIv = SM4Util::encryptGcm(key, plain, false);
    TEST("无AAD: encryptGcm 随机 IV 记录可自解",
         SM4Util::decryptGcm(key, ctRandomIv) == plain &&
             ctRandomIv.size() == (12 + plain.size() + 16) * 2);
}

/* 8) SM3 / HMAC-SM3 参考向量与密钥编码约束 */void test_sm3_kat() {
    std::cout << "\n--- SM3 / HMAC-SM3 跨语言向量 ---\n";
    auto msgBytes = StringUtil::stringToBytes(kWireMsg, "UTF-8");
    auto keyBytes = HexUtil::decodeHexStr(kHmacKeyHex);

    TEST("SM3 摘要与 ref_c.sm3.digest_hex 一致", SM3Util::digestToHex(msgBytes) == kSm3DigestRef);
    TEST("SM3 字符串入口同一结果",
         SM3Util::digestToStr(kWireMsg, "UTF-8", false) == kSm3DigestRef);
    TEST("HMAC-SM3 与 ref_c.sm3_hmac.hmac_hex 一致",
         SM3Util::hmacToStr(keyBytes, msgBytes, false) == kSm3HmacRef);
    TEST("HMAC-SM3 字符串入口同一结果",
         SM3Util::hmacToStr(kHmacKeyHex, kWireMsg, false) == kSm3HmacRef);
    TEST("HMAC-SM3(空消息) 与 ref_c.sm3_hmac_empty.hmac_hex 一致",
         SM3Util::hmacToStr(keyBytes, std::vector<unsigned char>(), false) == kSm3HmacEmptyRef);
    TEST("HMAC-SM3(空消息, 字符串入口) 同一结果",
         SM3Util::hmacToStr(kHmacKeyHex, std::string(), false) == kSm3HmacEmptyRef);
    TEST("HMAC base64 出口与 hex 出口同字节",
         Base64Util::encodeBase64Str(HexUtil::decodeHexStr(
             SM3Util::hmacToStr(keyBytes, msgBytes, false)))
             == SM3Util::hmacToStr(keyBytes, msgBytes, true));

    /* HMAC 密钥同样只接受 Hex / Base64 */
    TEST("HMAC 密钥 \"not-a-key\" 拒绝",
         throwOf([&] { SM3Util::hmacToStr("not-a-key", "data", false); })
             == std::string("invalid_argument:") + kMsgHmacKey);
    TEST("HMAC 密钥中文拒绝",
         throwOf([&] { SM3Util::hmacToStr("中文密钥", "data", false); })
             == std::string("invalid_argument:") + kMsgHmacKey);
    TEST("HMAC 密钥 Base64 与 Hex 等价",
         SM3Util::hmacToStr(Base64Util::encodeBase64Str(keyBytes), "data", false)
             == SM3Util::hmacToStr(kHmacKeyHex, "data", false));

    TEST("hmacVerify 接受 Base64 形式的 HMAC",
         SM3Util::hmacVerify(kHmacKeyHex, "data",
                             Base64Util::encodeBase64Str(
                                 HexUtil::decodeHexStr(SM3Util::hmacToStr(kHmacKeyHex, "data", false)))));
    TEST("hmacVerify 拒绝截短的 HMAC", !SM3Util::hmacVerify(kHmacKeyHex, "data", "00"));
}

/* 9) Utils 层：Hex / Base64 严格性与已知不一致口径 */
void test_util_strictness() {
    std::cout << "\n--- Utils 严格性 (Hex/Base64) ---\n";

    TEST("Hex 奇数长度拒绝",
         throwOf([&] { HexUtil::decodeHexStr("abc"); })
             == std::string("invalid_argument:Hex string must have even length"));
    TEST("Hex 非法字符拒绝",
         throwOf([&] { HexUtil::decodeHexStr("zz"); })
             == std::string("invalid_argument:Invalid hex character"));
    TEST("Hex 空串解码为空", HexUtil::decodeHexStr("").empty());
    TEST("isHexString(空串) = false", !HexUtil::isHexString(""));
    TEST("isHexString(0x 前缀) = false", !HexUtil::isHexString("0x12"));
    TEST("Hex 大小写都接受", HexUtil::decodeHexStr("AABB") == HexUtil::decodeHexStr("aabb"));

    /* Base64：缺省补位宽松、URL-safe 变体、无空白容忍 */
    auto decUnpadded = Base64Util::decodeBase64Str("SGVsbG8");
    auto decPadded = Base64Util::decodeBase64Str("SGVsbG8=");
    TEST("Base64 缺省补位可解", std::string(decUnpadded.begin(), decUnpadded.end()) == "Hello");
    TEST("Base64 标准补位同一结果", decUnpadded == decPadded);
    TEST("Base64 URL-safe 变体可解", Base64Util::decodeBase64Str("-_-_").size() == 3);
    TEST("Base64 标准表同一长度", Base64Util::decodeBase64Str("+/+/").size() == 3);
    TEST("Base64 前导空白拒绝",
         throwOf([&] { Base64Util::decodeBase64Str("  SGVsbG8="); })
             == std::string("invalid_argument:Invalid Base64 character in input"));
    TEST("Base64 内嵌空白拒绝",
         throwOf([&] { Base64Util::decodeBase64Str("SGVs bG8="); })
             == std::string("invalid_argument:Invalid Base64 character in input"));
    TEST("Base64 中间补位拒绝",
         throwOf([&] { Base64Util::decodeBase64Str("SGV=sbG8"); })
             == std::string("invalid_argument:Base64 padding before the end of input"));
    TEST("Base64 补位超过 2 个拒绝",
         throwOf([&] { Base64Util::decodeBase64Str("====="); })
             == std::string("invalid_argument:Invalid Base64 length"));
    TEST("Base64 长度 %4==1 拒绝",
         throwOf([&] { Base64Util::decodeBase64Str("TWFuT"); })
             == std::string("invalid_argument:Invalid Base64 length"));

    /* 已知不一致口径（库实际行为，如实钉住，不做理想化断言）：
       decodeBase64Str("=") 返回空向量，而 isBase64String("=") 判 false。 */
    TEST("口径: decodeBase64Str(\"=\") 返回空", Base64Util::decodeBase64Str("=").empty());
    TEST("口径: isBase64String(\"=\") = false", !Base64Util::isBase64String("="));
    /* 已知歧义口径：纯 Hex 文本同时也是合法 Base64；库在 *_Hex 入口优先按 Hex 解释。 */
    TEST("口径: \"deadbeef\" 同时是 Hex 与 Base64",
         HexUtil::isHexString("deadbeef") && Base64Util::isBase64String("deadbeef"));
    TEST("口径: Hex 优先（4 字节而非 6 字节）", HexUtil::decodeHexStr("deadbeef").size() == 4);
}
/* 7c) 1.9.0：aad 位置的花括号改为「转发」，不再静默绑到 bool toBase64。
      empty `{}` == 显式空 vector；`{0x61,0x62}` == 显式 2 字节 vector。 */
void test_sm4_brace_aad_forwarding() {
    std::cout << "\n--- SM4 GCM brace AAD forwarding (1.9.0) ---\n";
    std::vector<unsigned char> key(16, 0x01);
    std::vector<unsigned char> plain{'h', 'e', 'l', 'l', 'o'};
    std::vector<unsigned char> iv(12, 0x00);

    std::string viaBraceEmpty = SM4Util::encryptGcmWithAad(key, plain, iv, {});
    std::string viaVectorEmpty = SM4Util::encryptGcmWithAad(
        key, plain, iv, std::vector<unsigned char>());
    TEST("花括号空AAD == 显式空 vector（逐字节）", viaBraceEmpty == viaVectorEmpty);

    std::string viaBraceAad = SM4Util::encryptGcmWithAad(key, plain, iv, {0x61, 0x62});
    std::string viaVectorAad = SM4Util::encryptGcmWithAad(
        key, plain, iv, std::vector<unsigned char>{0x61, 0x62});
    TEST("花括号 2 字节 AAD == 显式 vector（逐字节）", viaBraceAad == viaVectorAad);
    TEST("花括号 AAD 真的进了 Tag（与空 AAD 密文不同）", viaBraceAad != viaBraceEmpty);
    TEST("花括号 AAD 可解密还原原文",
         SM4Util::decryptGcmWithAad(key, viaBraceAad,
                                    std::vector<unsigned char>{0x61, 0x62}) == plain);

    bool emptyAadRejected = false, wrongAadRejected = false;
    try {
        (void)SM4Util::decryptGcmWithAad(key, viaBraceAad, std::vector<unsigned char>());
    } catch (const std::exception&) { emptyAadRejected = true; }
    try {
        (void)SM4Util::decryptGcmWithAad(key, viaBraceAad,
                                         std::vector<unsigned char>{0x61, 0x63});
    } catch (const std::exception&) { wrongAadRejected = true; }
    TEST("花括号 AAD 缺失时解密失败", emptyAadRejected);
    TEST("花括号 AAD 不一致时解密失败", wrongAadRejected);

    /* 花括号 AAD 与输出编码可以同时指定：第 5 参 true 走 Base64，
       转换结果必须与「显式 vector + true」逐字节相同。 */
    std::string viaBraceAadB64 = SM4Util::encryptGcmWithAad(key, plain, iv, {0x61, 0x62}, true);
    std::string viaVectorAadB64 = SM4Util::encryptGcmWithAad(
        key, plain, iv, std::vector<unsigned char>{0x61, 0x62}, true);
    TEST("花括号 AAD + Base64 == 显式 vector + Base64（逐字节）", viaBraceAadB64 == viaVectorAadB64);
    TEST("花括号 AAD + Base64 与 Hex 输出不同编码", viaBraceAadB64 != viaBraceAad);
}

/* 8) 构建版本：头文件版本宏必须与 CMakeLists 的 project(VERSION) 一致。
      这里钉住三段宏与字符串，防止只改其中一处（1.9.1 就是只改了字符串，
      PATCH 停在 1，断言却写死 0，直到 1.10.0 才暴露出来）。 */
void test_build_version() {
    std::cout << "\n--- Build Version ---\n";
    TEST("CROSSMOOL_CPP_VERSION == \"1.10.0\"", std::string(CROSSMOOL_CPP_VERSION) == "1.10.0");
    TEST("版本宏三段与字符串一致",
         CROSSMOOL_CPP_VERSION_MAJOR == 1 &&
         CROSSMOOL_CPP_VERSION_MINOR == 10 &&
         CROSSMOOL_CPP_VERSION_PATCH == 0);
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "  crossmool-cpp Unit Test Suite  v" CROSSMOOL_CPP_VERSION << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_build_version();
        test_util_strictness();
        test_sm2_scalar_bounds();
        test_sm2_verify_semantics();
        test_sm2_key_encoding();
        test_sm2_empty_entrypoints();
        test_sm2_ciphertext_checks();
        test_sm3_kat();
        test_sm4_gcm_wire_format();
        test_sm4_brace_aad_forwarding();
        test_sm4_legacy_kat();
        test_utils();
        test_sm2_keygen();
        test_sm2_encrypt_decrypt();
        test_sm2_sign_verify();
        test_sm2_encrypt_sign_combo();
        test_sm3_digest();
        test_sm3_hmac();
        test_sm4_gcm();
        test_sm4_gcm_aad();
        test_sm4_gcm_no_aad_paths();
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
