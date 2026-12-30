// crossmool-cpp Seal 傻瓜门面测试（1.10.0）
// 逐条覆盖 userdoc/1.10.0-seal-facade-contract.md §6 的 12 条，
// 并对 §4 B-1..B-10 做额外断言。风格对齐 tests/test_all.cpp。
#include <iostream>
#include <string>
#include <vector>

#include "seal.h"
#include "SM2Util.h"
#include "Base64Util.h"
#include "HexUtil.h"

static int total = 0, passed = 0;

#define TEST(name, expr) do { \
    total++; \
    std::cout << "  [" << (expr ? "PASS" : "FAIL") << "] " << name << std::endl; \
    if (expr) passed++; \
} while(0)

/* 捕获异常类别：invalid_argument / runtime_error / other / none */
template <typename F>
static std::string throwOf(F&& fn) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return "invalid_argument";
    } catch (const std::runtime_error&) {
        return "runtime_error";
    } catch (const std::exception&) {
        return "other";
    }
    return "none";
}

/* ---- 契约 §5 固定向量（与 8 语言逐字一致） ----------------------------- */
static const char* kKeyHex = "00112233445566778899aabbccddeeff";
static const char* kIvHex = "000102030405060708090a0b";
static const char* kPlain = "crossmool facade 1.10";
static const char* kAad = "orderId=123";
static const char* kHmacKeyHex = "00112233445566778899aabbccddeeff";

static const char* kRefEncryptNoAad =
    "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d";
static const char* kRefEncryptWithAad =
    "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd";
static const char* kRefDigest =
    "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb";
static const char* kRefHmac =
    "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360";

static bool isLowerHex(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* 1) 固定向量 1：无 AAD 的 encrypt 逐字节相等（IV 固定） */
static void test_vector_encrypt_no_aad() {
    std::cout << "\n--- Seal vector 1: encrypt(no AAD) ---\n";
    std::string out = crossmool::seal::encrypt(kPlain, kKeyHex, "", kIvHex);
    TEST("encrypt(PLAIN, KEY, iv=IV) 逐字相等", out == kRefEncryptNoAad);
    TEST("密文为小写 Hex、无分隔无前缀（B-10）", isLowerHex(out));
    TEST("密文长度 = 24(IV) + 2*明文 + 32(Tag)", out.size() == 24 + 2 * std::string(kPlain).size() + 32);
    TEST("固定 IV 回归：decrypt 还原原文",
         crossmool::seal::decrypt(out, kKeyHex) == kPlain);
}

/* 2) 固定向量 2：带 AAD 的 encrypt 逐字节相等 */
static void test_vector_encrypt_with_aad() {
    std::cout << "\n--- Seal vector 2: encrypt(with AAD) ---\n";
    std::string out = crossmool::seal::encrypt(kPlain, kKeyHex, kAad, kIvHex);
    TEST("encrypt(PLAIN, KEY, iv=IV, aad=AAD) 逐字相等", out == kRefEncryptWithAad);
    TEST("带 AAD 密文与无 AAD 密文不同（AAD 进了 Tag）", out != kRefEncryptNoAad);
    TEST("带 AAD 密文 decrypt 还原原文",
         crossmool::seal::decrypt(out, kKeyHex, kAad) == kPlain);
}

/* 3) 固定向量 3：digest 相等 */
static void test_vector_digest() {
    std::cout << "\n--- Seal vector 3: digest ---\n";
    std::string out = crossmool::seal::digest(kPlain);
    TEST("digest(PLAIN) 逐字相等", out == kRefDigest);
    TEST("digest 为 64 位小写 Hex", out.size() == 64 && isLowerHex(out));
    TEST("digest 空字符串合法（B-4）", crossmool::seal::digest("").size() == 64);
}

/* 4) 固定向量 4：hmac 相等 */
static void test_vector_hmac() {
    std::cout << "\n--- Seal vector 4: hmac ---\n";
    std::string out = crossmool::seal::hmac(kPlain, kHmacKeyHex);
    TEST("hmac(PLAIN, SM4KEY_HMAC) 逐字相等", out == kRefHmac);
    TEST("hmac 为 64 位小写 Hex", out.size() == 64 && isLowerHex(out));
    TEST("hmac 空 data 合法（B-4）", crossmool::seal::hmac("", kHmacKeyHex).size() == 64);
}

/* 5) encrypt 省略 IV → 两次结果不同（随机），且都能 decrypt 回原文 */
static void test_random_iv() {
    std::cout << "\n--- Seal 5: random IV ---\n";
    std::string a = crossmool::seal::encrypt(kPlain, kKeyHex);
    std::string b = crossmool::seal::encrypt(kPlain, kKeyHex);
    TEST("省略 iv：两次密文不同", a != b);
    TEST("省略 iv：两次密文都带 24 位 Hex IV 前缀且能解回原文",
         a.size() > 24 && b.size() > 24 &&
         crossmool::seal::decrypt(a, kKeyHex) == kPlain &&
         crossmool::seal::decrypt(b, kKeyHex) == kPlain);
    TEST("省略 iv 的线格式长度 = 24 + 2*明文 + 32",
         a.size() == 24 + 2 * std::string(kPlain).size() + 32);
}

/* 6) decrypt 自动识别 Base64 输入（固定向量密文转 Base64 后仍能解开） */
static void test_base64_autodetect() {
    std::cout << "\n--- Seal 6: Base64 autodetect ---\n";
    auto raw = HexUtil::decodeHexStr(kRefEncryptNoAad);
    std::string b64 = Base64Util::encodeBase64Str(raw);
    TEST("固定向量密文的 Base64 形态可被自动识别并解回原文",
         crossmool::seal::decrypt(b64, kKeyHex) == kPlain);
    TEST("同一密文的 Hex 形态仍解回原文",
         crossmool::seal::decrypt(kRefEncryptNoAad, kKeyHex) == kPlain);
    TEST("Base64 形态带 AAD 也自动识别",
         crossmool::seal::decrypt(
             Base64Util::encodeBase64Str(HexUtil::decodeHexStr(kRefEncryptWithAad)),
             kKeyHex, kAad) == kPlain);
}

/* 7) AAD 不匹配 → 报错（B-8） */
static void test_aad_mismatch() {
    std::cout << "\n--- Seal 7: AAD mismatch (B-8) ---\n";
    std::string sealed = crossmool::seal::encrypt(kPlain, kKeyHex, kAad, kIvHex);
    TEST("AAD 不一致 → runtime_error",
         throwOf([&] { (void)crossmool::seal::decrypt(sealed, kKeyHex, "orderId=124"); }) == "runtime_error");
    TEST("漏传 AAD → runtime_error",
         throwOf([&] { (void)crossmool::seal::decrypt(sealed, kKeyHex); }) == "runtime_error");
    TEST("多传 AAD（无 AAD 密文）→ runtime_error",
         throwOf([&] { (void)crossmool::seal::decrypt(kRefEncryptNoAad, kKeyHex, kAad); }) == "runtime_error");
}

/* 8) key 非法（空/非 Hex/长度错）→ 入参错误（B-1） */
static void test_invalid_key() {
    std::cout << "\n--- Seal 8: invalid key (B-1) ---\n";
    TEST("encrypt 空 key → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, ""); }) == "invalid_argument");
    TEST("encrypt 非 Hex key → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, std::string(32, 'z')); }) == "invalid_argument");
    TEST("encrypt 长度不符 key → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, std::string(30, 'a')); }) == "invalid_argument");
    TEST("decrypt 空 key → invalid_argument",
         throwOf([&] { (void)crossmool::seal::decrypt(kRefEncryptNoAad, ""); }) == "invalid_argument");
    TEST("hmac 非 Hex key → invalid_argument（B-5）",
         throwOf([&] { (void)crossmool::seal::hmac(kPlain, "not-a-hex-key"); }) == "invalid_argument");
    TEST("hmac 长度≠32 key → invalid_argument（B-5）",
         throwOf([&] { (void)crossmool::seal::hmac(kPlain, std::string(64, 'a')); }) == "invalid_argument");
}

/* 9) iv 长度错 → 入参错误（B-2） */
static void test_invalid_iv() {
    std::cout << "\n--- Seal 9: invalid iv (B-2) ---\n";
    TEST("iv 长度 22 位 → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, kKeyHex, "", "000102030405060708090a"); }) == "invalid_argument");
    TEST("iv 长度 32 位 → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, kKeyHex, "", "000102030405060708090a0b0c0d0e0f"); }) == "invalid_argument");
    TEST("iv 非 Hex → invalid_argument",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, kKeyHex, "", std::string(24, 'g')); }) == "invalid_argument");
    TEST("iv 长度错在带 AAD 时同样拒绝",
         throwOf([&] { (void)crossmool::seal::encrypt(kPlain, kKeyHex, kAad, "000102"); }) == "invalid_argument");
}

/* 10) 空明文往返（B-3） */
static void test_empty_plaintext() {
    std::cout << "\n--- Seal 10: empty plaintext (B-3) ---\n";
    std::string sealed = crossmool::seal::encrypt("", kKeyHex);
    TEST("空明文可正常加密（密文非空）", !sealed.empty());
    TEST("空明文 encrypt→decrypt 回空串", crossmool::seal::decrypt(sealed, kKeyHex) == "");
    std::string sealedFixed = crossmool::seal::encrypt("", kKeyHex, kAad, kIvHex);
    TEST("空明文 + AAD 往返为空串",
         crossmool::seal::decrypt(sealedFixed, kKeyHex, kAad) == "");
    TEST("空明文密文长度 = 24 + 32",
         sealed.size() == 24 + 32);
}

/* 11) verify 篡改签名 → false（B-7） */
static void test_verify_tamper() {
    std::cout << "\n--- Seal 11: verify tamper (B-7) ---\n";
    auto kp = SM2Util::generateKeyPairHex();
    std::string sig = crossmool::seal::sign(kPlain, kp.privateKey);
    TEST("sign 输出为小写 Hex 且长度 140~144",
         isLowerHex(sig) && sig.size() >= 140 && sig.size() <= 144);
    TEST("verify(data, sign(data, priv), pub) == true",
         crossmool::seal::verify(kPlain, sig, kp.publicKey) == true);

    std::string tampered = sig;
    tampered[tampered.size() - 1] = (tampered.back() == '0') ? '1' : '0';
    TEST("篡改签名任一 hex 字符 → false（不抛异常）",
         crossmool::seal::verify(kPlain, tampered, kp.publicKey) == false);

    std::string midTampered = sig;
    midTampered[midTampered.size() / 2] = (midTampered[midTampered.size() / 2] == '0') ? '1' : '0';
    TEST("篡改签名中间字符 → false",
         crossmool::seal::verify(kPlain, midTampered, kp.publicKey) == false);

    auto other = SM2Util::generateKeyPairHex();
    TEST("错误公钥 → false",
         crossmool::seal::verify(kPlain, sig, other.publicKey) == false);
    TEST("错误数据 → false",
         crossmool::seal::verify("other data", sig, kp.publicKey) == false);

    TEST("verify 非 Hex 签名 → invalid_argument（格式非法才抛）",
         throwOf([&] { (void)crossmool::seal::verify(kPlain, "zz", kp.publicKey); }) == "invalid_argument");
    TEST("verify 公钥长度不符 → invalid_argument（B-6）",
         throwOf([&] { (void)crossmool::seal::verify(kPlain, sig, std::string(128, 'a')); }) == "invalid_argument");
    TEST("sign 私钥长度不符 → invalid_argument（B-6）",
         throwOf([&] { (void)crossmool::seal::sign(kPlain, std::string(62, 'a')); }) == "invalid_argument");
    TEST("sign 私钥非 Hex → invalid_argument",
         throwOf([&] { (void)crossmool::seal::sign(kPlain, std::string(64, 'x')); }) == "invalid_argument");
    TEST("sign 空数据合法（B-4）",
         crossmool::seal::verify("", crossmool::seal::sign("", kp.privateKey), kp.publicKey) == true);
}

/* 12) keygen 输出 32 位小写 Hex，且两个连续调用不相同 */
static void test_keygen() {
    std::cout << "\n--- Seal 12: keygen ---\n";
    std::string k1 = crossmool::seal::keygen();
    std::string k2 = crossmool::seal::keygen();
    TEST("keygen 输出 32 位小写 Hex", k1.size() == 32 && isLowerHex(k1));
    TEST("两个连续调用不相同", k1 != k2);
    std::string sealed = crossmool::seal::encrypt(kPlain, k1);
    TEST("keygen 输出可直接互喂 encrypt/decrypt",
         crossmool::seal::decrypt(sealed, k1) == kPlain);
    TEST("keygen 输出可直接互喂 hmac",
         crossmool::seal::hmac(kPlain, k1).size() == 64);
}

/* 13) B-9：明文不是合法 UTF-8 → decrypt 报错（不静默替换字符） */
static void test_non_utf8_plaintext() {
    std::cout << "\n--- Seal 13: non-UTF-8 plaintext (B-9) ---\n";
    const std::string badBytes("\xC3\x28", 2); /* 非法 UTF-8 序列 */
    std::string sealedBad = crossmool::seal::encrypt(badBytes, kKeyHex);
    TEST("非法 UTF-8 明文可正常加密（密文非空）",
         !sealedBad.empty() && sealedBad.size() == 24 + 2 * badBytes.size() + 32);
    TEST("解密出非法 UTF-8 → runtime_error（不静默替换）",
         throwOf([&] { (void)crossmool::seal::decrypt(sealedBad, kKeyHex); }) == "runtime_error");
    TEST("合法 UTF-8 多字节明文仍正常往返",
         crossmool::seal::decrypt(crossmool::seal::encrypt("你好，国密", kKeyHex), kKeyHex) == "你好，国密");
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "  crossmool-cpp Seal Facade Test Suite  v1.10.0" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_vector_encrypt_no_aad();
        test_vector_encrypt_with_aad();
        test_vector_digest();
        test_vector_hmac();
        test_random_iv();
        test_base64_autodetect();
        test_aad_mismatch();
        test_invalid_key();
        test_invalid_iv();
        test_empty_plaintext();
        test_verify_tamper();
        test_keygen();
        test_non_utf8_plaintext();

        std::cout << "\n========================================" << std::endl;
        std::cout << "  Results: " << passed << " / " << total << " passed";
        if (passed == total) {
            std::cout << "  [ALL PASS]" << std::endl;
        } else {
            std::cout << "  [" << (total - passed) << " FAILED]" << std::endl;
        }
        std::cout << "========================================" << std::endl;
        return (passed == total) ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << "EXCEPTION: " << e.what() << std::endl;
        return 3;
    }
}
