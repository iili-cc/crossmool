/**
 * crossmool-c Seal 傻瓜门面单元测试（1.10.0）
 *
 * 覆盖 userdoc/1.10.0-seal-facade-contract.md §6 的 12 条，外加几条同族加固：
 *   1  固定向量 1：无 AAD 的 encrypt 逐字节相等（§5）
 *   2  固定向量 2：带 AAD 的 encrypt 逐字节相等（§5）
 *   3  固定向量 3：digest 相等（§5）
 *   4  固定向量 4：hmac 相等（§5）
 *   5  encrypt 省略 iv → 两次结果不同（随机），且都能 decrypt 回原文
 *   6  decrypt 自动识别 Base64 输入
 *   7  AAD 不匹配 → 报错（B-8）
 *   8  key 非法（空 / 非 Hex / 长度错）→ 入参错误（B-1）
 *   9  iv 长度错 → 入参错误（B-2）
 *   10 空明文往返（B-3）
 *   11 verify 篡改签名 → false（B-7）；错误公钥 → false
 *   12 keygen 输出 32 位小写 Hex，且两个连续调用不相同
 * 附加：B-6 签名长度 / 私钥私钥口径、B-9 非 UTF-8 明文、B-10 小写 Hex、
 *       digest/hmac 空串合法（B-4）、AAD 固定向量可解回原文。
 *
 * 断言风格与 tests/test_all.c 保持一致（同一个 TEST 宏 + 计数 + 非 0 退出码）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crossmool.h"
#include "crossmool_seal.h"

static int total = 0;
static int passed = 0;

#define TEST(name, expr) do { \
    total++; \
    if (expr) { \
        passed++; \
        printf("  [PASS] %s\n", name); \
    } else { \
        printf("  [FAIL] %s\n", name); \
    } \
} while(0)

/* ================================================================
 * 契约 §5 固定向量（必须逐字断言，8 语言逐字节相等）
 * ================================================================ */
static const char* KEY   = "00112233445566778899aabbccddeeff";
static const char* IV    = "000102030405060708090a0b";
static const char* PLAIN = "crossmool facade 1.10";
static const char* AAD   = "orderId=123";

static const char* VEC_ENC_NO_AAD =
    "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d";
static const char* VEC_ENC_AAD =
    "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd";
static const char* VEC_DIGEST =
    "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb";
static const char* VEC_HMAC =
    "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360";

/* 小写 Hex 判定（B-10：无前缀、无分隔、无大写） */
static int is_lower_hex(const char* s) {
    size_t i;
    if (s == NULL || s[0] == '\0') return 0;
    for (i = 0; s[i]; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/* 把 Hex 密文转成 Base64（测试 decrypt 的编码自动识别） */
static char* hex_to_base64(const char* hex) {
    unsigned char* raw = NULL;
    size_t raw_len = 0;
    char* b64 = NULL;
    if (crossmool_hex_decode(hex, &raw, &raw_len) != CROSSMOOL_SUCCESS) return NULL;
    if (crossmool_base64_encode(raw, raw_len, &b64) != CROSSMOOL_SUCCESS) b64 = NULL;
    crossmool_free(raw);
    return b64;
}

/* 篡改一个 Hex 字符，保持「仍然是合法 Hex」——用来验证「签名格式合法但不匹配」
 * 必须得到 false，而不是异常（B-7）。 */
static char* tamper_hex(const char* hex) {
    char* copy;
    size_t len;
    size_t pos;
    if (hex == NULL) return NULL;
    copy = crossmool_strdup(hex);
    if (copy == NULL) return NULL;
    len = strlen(copy);
    if (len == 0) return copy;
    pos = len / 2;                       /* 改中段，避开 DER 头部的长度字段 */
    copy[pos] = (copy[pos] == '0') ? '1' : '0';
    return copy;
}

/* ================================================================
 * 1 / 2：固定向量 1、2（encrypt 无 AAD / 带 AAD）
 * ================================================================ */
static void test_vector_encrypt(void) {
    char* ct = NULL;
    char* ct_aad = NULL;
    char* pt = NULL;

    printf("\n--- Seal: 固定向量（encrypt）---\n");

    /* 1. 无 AAD，固定 IV，逐字节相等 */
    TEST("encrypt(PLAIN,KEY,iv=IV) rc",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, IV, &ct) == CROSSMOOL_SUCCESS);
    TEST("encrypt(PLAIN,KEY,iv=IV) 逐字节等于 §5 向量 1",
         ct != NULL && strcmp(ct, VEC_ENC_NO_AAD) == 0);
    TEST("encrypt 输出小写 Hex、无前缀无分隔（B-10）", is_lower_hex(ct));

    /* 2. 带 AAD，固定 IV，逐字节相等 */
    TEST("encrypt(PLAIN,KEY,iv=IV,aad=AAD) rc",
         crossmool_seal_encrypt(PLAIN, KEY, AAD, IV, &ct_aad) == CROSSMOOL_SUCCESS);
    TEST("encrypt(PLAIN,KEY,iv=IV,aad=AAD) 逐字节等于 §5 向量 2",
         ct_aad != NULL && strcmp(ct_aad, VEC_ENC_AAD) == 0);

    /* AAD 只在 Tag 里生效：密文前缀（IV+CT）必须与不带 AAD 的完全一致 */
    TEST("AAD 不改变 IV+CT 前缀，只改 Tag",
         ct != NULL && ct_aad != NULL && strlen(ct) == strlen(ct_aad) &&
         strncmp(ct, ct_aad, strlen(ct) - 32) == 0);

    /* 两个向量都必须能解回原文 */
    TEST("decrypt(向量 1) == PLAIN",
         crossmool_seal_decrypt(ct, KEY, NULL, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, PLAIN) == 0);
    crossmool_free(pt); pt = NULL;

    TEST("decrypt(向量 2, aad=AAD) == PLAIN",
         crossmool_seal_decrypt(ct_aad, KEY, AAD, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, PLAIN) == 0);
    crossmool_free(pt); pt = NULL;

    crossmool_free(ct);
    crossmool_free(ct_aad);
}

/* ================================================================
 * 3 / 4：固定向量 3、4（digest / hmac）
 * ================================================================ */
static void test_vector_digest_hmac(void) {
    char* dg = NULL;
    char* mac = NULL;

    printf("\n--- Seal: 固定向量（digest / hmac）---\n");

    dg = crossmool_seal_digest(PLAIN);
    TEST("digest(PLAIN) 逐字节等于 §5 向量 3", dg != NULL && strcmp(dg, VEC_DIGEST) == 0);
    TEST("digest 输出 64 位小写 Hex", dg != NULL && strlen(dg) == 64 && is_lower_hex(dg));
    crossmool_free(dg);

    mac = crossmool_seal_hmac(PLAIN, KEY);
    TEST("hmac(PLAIN,KEY) 逐字节等于 §5 向量 4", mac != NULL && strcmp(mac, VEC_HMAC) == 0);
    TEST("hmac 输出 64 位小写 Hex", mac != NULL && strlen(mac) == 64 && is_lower_hex(mac));
    crossmool_free(mac);

    /* B-4：空字符串合法（digest/hmac 的 data 按 UTF-8 取字节） */
    dg = crossmool_seal_digest("");
    TEST("digest(\"\") 是合法调用（B-4）", dg != NULL && strlen(dg) == 64);
    crossmool_free(dg);

    mac = crossmool_seal_hmac("", KEY);
    TEST("hmac(\"\",KEY) 是合法调用（B-4）", mac != NULL && strlen(mac) == 64);
    crossmool_free(mac);

    /* B-5：hmac 的 key 与 keygen 同口径，非法 key 直接失败 */
    TEST("hmac 非 Hex key → NULL（B-5）", crossmool_seal_hmac(PLAIN, "zz112233445566778899aabbccddeeff") == NULL);
    TEST("hmac 长度≠32 的 key → NULL（B-5）", crossmool_seal_hmac(PLAIN, "0011223344556677") == NULL);
    TEST("hmac 空 key → NULL（B-5）", crossmool_seal_hmac(PLAIN, "") == NULL);
    TEST("hmac NULL key → NULL（B-5）", crossmool_seal_hmac(PLAIN, NULL) == NULL);
}

/* ================================================================
 * 5：encrypt 省略 iv → 随机，两次不同，且都能解密
 * ================================================================ */
static void test_random_iv(void) {
    char* ct1 = NULL;
    char* ct2 = NULL;
    char* pt1 = NULL;
    char* pt2 = NULL;

    printf("\n--- Seal: 随机 IV（省略 iv）---\n");

    TEST("encrypt 不传 iv（NULL）rc",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, NULL, &ct1) == CROSSMOOL_SUCCESS);
    TEST("encrypt 传入空串 iv 等价于省略（B-2）",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, "", &ct2) == CROSSMOOL_SUCCESS);
    TEST("两次随机 IV 的密文不相同（随机性）",
         ct1 != NULL && ct2 != NULL && strcmp(ct1, ct2) != 0);

    TEST("随机 IV 密文 1 可解回原文",
         crossmool_seal_decrypt(ct1, KEY, NULL, &pt1) == CROSSMOOL_SUCCESS &&
         pt1 != NULL && strcmp(pt1, PLAIN) == 0);
    TEST("随机 IV 密文 2 可解回原文",
         crossmool_seal_decrypt(ct2, KEY, NULL, &pt2) == CROSSMOOL_SUCCESS &&
         pt2 != NULL && strcmp(pt2, PLAIN) == 0);

    /* 随机 IV 密文长度口径：24 位 IV Hex + 明文 2 倍 + 32 位 Tag Hex */
    TEST("密文长度 = 24 + 2*len(PLAIN) + 32",
         ct1 != NULL && strlen(ct1) == 24 + 2 * strlen(PLAIN) + 32);

    crossmool_free(ct1);
    crossmool_free(ct2);
    crossmool_free(pt1);
    crossmool_free(pt2);
}

/* ================================================================
 * 6：decrypt 自动识别 Base64 输入
 * ================================================================ */
static void test_base64_autodetect(void) {
    char* ct = NULL;
    char* b64 = NULL;
    char* b64_aad = NULL;
    char* pt = NULL;

    printf("\n--- Seal: decrypt 自动识别 Base64 ---\n");

    TEST("准备固定向量密文", crossmool_seal_encrypt(PLAIN, KEY, NULL, IV, &ct) == CROSSMOOL_SUCCESS);
    b64 = hex_to_base64(ct);
    TEST("固定向量密文可转 Base64", b64 != NULL && b64[0] != '\0');

    TEST("decrypt(Base64) 自动识别并解回原文（无需声明编码）",
         b64 != NULL && crossmool_seal_decrypt(b64, KEY, NULL, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, PLAIN) == 0);
    crossmool_free(pt); pt = NULL;

    /* 带 AAD 的 Base64 也要能自动识别 */
    crossmool_free(ct);
    ct = NULL;
    TEST("准备带 AAD 的固定向量密文",
         crossmool_seal_encrypt(PLAIN, KEY, AAD, IV, &ct) == CROSSMOOL_SUCCESS &&
         strcmp(ct, VEC_ENC_AAD) == 0);
    b64_aad = hex_to_base64(ct);
    TEST("decrypt(Base64, aad=AAD) 自动识别并解回原文",
         b64_aad != NULL && crossmool_seal_decrypt(b64_aad, KEY, AAD, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, PLAIN) == 0);
    crossmool_free(pt);

    crossmool_free(ct);
    crossmool_free(b64);
    crossmool_free(b64_aad);
}

/* ================================================================
 * 7：AAD 不匹配 → 报错（B-8）
 * ================================================================ */
static void test_aad_mismatch(void) {
    char* ct = NULL;
    char* pt = (char*)0x1;   /* 故意置脏：失败路径必须不写 out_plain */

    printf("\n--- Seal: AAD 不匹配（B-8）---\n");

    TEST("准备带 AAD 的密文",
         crossmool_seal_encrypt(PLAIN, KEY, AAD, IV, &ct) == CROSSMOOL_SUCCESS);

    TEST("AAD 不一致 → CROSSMOOL_ERR_ENCRYPT_DECRYPT",
         crossmool_seal_decrypt(ct, KEY, "orderId=999", &pt) == CROSSMOOL_ERR_ENCRYPT_DECRYPT);
    TEST("AAD 不一致时 out_plain 未被写成明文（不会返回乱码）", pt == NULL);

    pt = (char*)0x1;
    TEST("加密带 AAD、解密不传 AAD → 报错",
         crossmool_seal_decrypt(ct, KEY, NULL, &pt) == CROSSMOOL_ERR_ENCRYPT_DECRYPT);

    /* 无 AAD 的密文，解密时多传 AAD 同样必须失败 */
    crossmool_free(ct);
    ct = NULL;
    pt = (char*)0x1;
    TEST("准备无 AAD 的密文",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, IV, &ct) == CROSSMOOL_SUCCESS);
    TEST("加密无 AAD、解密传 AAD → 报错",
         crossmool_seal_decrypt(ct, KEY, AAD, &pt) == CROSSMOOL_ERR_ENCRYPT_DECRYPT);

    crossmool_free(ct);
}

/* ================================================================
 * 8 / 9：key、iv 入参校验（B-1 / B-2）
 * ================================================================ */
static void test_param_validation(void) {
    char* out = NULL;

    printf("\n--- Seal: 入参校验（B-1 / B-2）---\n");

    /* B-1：key 必须 32 位 Hex */
    TEST("key 为空串 → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, "", NULL, NULL, &out) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("key 非 Hex → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, "zz112233445566778899aabbccddeeff", NULL, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("key 长度 30 → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, "00112233445566778899aabbccddee", NULL, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("key 长度 34 → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, "00112233445566778899aabbccddeeff00", NULL, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("key 带 0x 前缀 → INVALID_PARAM（不做隐式宽容）",
         crossmool_seal_encrypt(PLAIN, "0x112233445566778899aabbccddeeff00", NULL, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("key 为 NULL → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, NULL, NULL, NULL, &out) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("decrypt 的 key 非法同样报错",
         crossmool_seal_decrypt(VEC_ENC_NO_AAD, "00112233", NULL, &out) == CROSSMOOL_ERR_INVALID_PARAM);

    /* B-2：iv 必须 24 位 Hex */
    TEST("iv 长度 22 → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, "000102030405060708090a", &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("iv 长度 26 → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, "000102030405060708090a0b0c", &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("iv 非 Hex → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, "000102030405060708090a0z", &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("iv 为 16 字节（CBC 口径）→ INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, "000102030405060708090a0b0c0d0e0f", &out)
             == CROSSMOOL_ERR_INVALID_PARAM);

    /* 失败时出参必须是 NULL，不能把脏指针交给调用方 */
    TEST("encrypt 失败时 out_cipher 被置 NULL", out == NULL);
    out = (char*)0x1;
    TEST("decrypt 失败时 out_plain 被置 NULL",
         crossmool_seal_decrypt(VEC_ENC_NO_AAD, "0011", NULL, &out) != CROSSMOOL_SUCCESS && out == NULL);

    /* NULL 出参本身也是入参错误，不能崩溃 */
    TEST("encrypt out_cipher == NULL → INVALID_PARAM",
         crossmool_seal_encrypt(PLAIN, KEY, NULL, NULL, NULL) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("decrypt out_plain == NULL → INVALID_PARAM",
         crossmool_seal_decrypt(VEC_ENC_NO_AAD, KEY, NULL, NULL) == CROSSMOOL_ERR_INVALID_PARAM);
}

/* ================================================================
 * 10：空明文往返（B-3）
 * ================================================================ */
static void test_empty_plaintext(void) {
    char* ct = NULL;
    char* pt = NULL;

    printf("\n--- Seal: 空明文往返（B-3）---\n");

    TEST("encrypt(\"\") 成功", crossmool_seal_encrypt("", KEY, NULL, IV, &ct) == CROSSMOOL_SUCCESS);
    TEST("空明文的密文仍以固定 IV 开头",
         ct != NULL && strncmp(ct, IV, strlen(IV)) == 0);
    TEST("空明文的密文长度 = 24 + 0 + 32", ct != NULL && strlen(ct) == 24 + 32);
    TEST("decrypt 空明文密文 → 解出空串",
         crossmool_seal_decrypt(ct, KEY, NULL, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && pt[0] == '\0');
    crossmool_free(ct); ct = NULL;
    crossmool_free(pt); pt = NULL;

    /* 空明文 + AAD + 随机 IV 的组合也必须能往返 */
    TEST("空明文 + AAD + 随机 IV 往返",
         crossmool_seal_encrypt("", KEY, AAD, NULL, &ct) == CROSSMOOL_SUCCESS &&
         crossmool_seal_decrypt(ct, KEY, AAD, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && pt[0] == '\0');

    crossmool_free(ct);
    crossmool_free(pt);
}

/* ================================================================
 * 11：SM2 签名 / 验签（B-6 / B-7；§5「SM2 不设固定向量」的等效断言）
 * ================================================================ */
static void test_sign_verify(void) {
    crossmool_sm2_keypair_t kp1;
    crossmool_sm2_keypair_t kp2;
    char* sig = NULL;
    char* sig2 = NULL;
    char* bad = NULL;
    int valid = -1;
    int rc;

    printf("\n--- Seal: sign / verify（B-6 / B-7）---\n");

    memset(&kp1, 0, sizeof(kp1));
    memset(&kp2, 0, sizeof(kp2));
    TEST("生成 SM2 密钥对 1", crossmool_sm2_generate_keypair_hex(&kp1) == CROSSMOOL_SUCCESS && kp1.private_key_hex != NULL && kp1.public_key_hex != NULL);
    TEST("生成 SM2 密钥对 2", crossmool_sm2_generate_keypair_hex(&kp2) == CROSSMOOL_SUCCESS && kp2.public_key_hex != NULL);
    TEST("私钥是 64 位 Hex（B-6）",
         kp1.private_key_hex != NULL && strlen(kp1.private_key_hex) == 64 && is_lower_hex(kp1.private_key_hex));
    TEST("公钥是 130 位 Hex 且以 04 开头（B-6）",
         kp1.public_key_hex != NULL && strlen(kp1.public_key_hex) == 130 &&
         strncmp(kp1.public_key_hex, "04", 2) == 0);

    TEST("sign(PLAIN) 成功", crossmool_seal_sign(PLAIN, kp1.private_key_hex, &sig) == CROSSMOOL_SUCCESS);
    TEST("签名为 DER 编码 Hex，长度 140~144",
         sig != NULL && strlen(sig) >= 140 && strlen(sig) <= 144 && is_lower_hex(sig));

    /* 正确签名 → true（rc 成功 + valid == 1） */
    valid = -1;
    rc = crossmool_seal_verify(PLAIN, sig, kp1.public_key_hex, &valid);
    TEST("verify(正确签名) rc == CROSSMOOL_SUCCESS", rc == CROSSMOOL_SUCCESS);
    TEST("verify(正确签名) == true", valid == 1);

    /* 篡改签名 → false，且不是错误（B-7） */
    bad = tamper_hex(sig);
    valid = -1;
    rc = crossmool_seal_verify(PLAIN, bad, kp1.public_key_hex, &valid);
    TEST("verify(篡改签名) 仍是执行成功（不是异常）", rc == CROSSMOOL_SUCCESS);
    TEST("verify(篡改签名) == false（B-7）", valid == 0);

    /* 错误公钥（格式合法、但与签名不匹配）→ false */
    valid = -1;
    rc = crossmool_seal_verify(PLAIN, sig, kp2.public_key_hex, &valid);
    TEST("verify(错误公钥) rc == CROSSMOOL_SUCCESS", rc == CROSSMOOL_SUCCESS);
    TEST("verify(错误公钥) == false", valid == 0);

    /* 篡改原文 → false */
    valid = -1;
    rc = crossmool_seal_verify("crossmool facade 1.11", sig, kp1.public_key_hex, &valid);
    TEST("verify(篡改原文) == false", rc == CROSSMOOL_SUCCESS && valid == 0);

    /* SM2 签名随机化：同一 (data, key) 两次签名不相等，但都能验过 */
    TEST("sign 同一数据两次 → 签名不同（SM2 随机 k）",
         crossmool_seal_sign(PLAIN, kp1.private_key_hex, &sig2) == CROSSMOOL_SUCCESS &&
         sig2 != NULL && strcmp(sig, sig2) != 0);
    valid = -1;
    TEST("第二份签名同样 verify == true",
         crossmool_seal_verify(PLAIN, sig2, kp1.public_key_hex, &valid) == CROSSMOOL_SUCCESS && valid == 1);

    /* 空串签名同样合法（B-4） */
    crossmool_free(sig2);
    sig2 = NULL;
    valid = -1;
    TEST("空串可 sign 且 verify == true（B-4）",
         crossmool_seal_sign("", kp1.private_key_hex, &sig2) == CROSSMOOL_SUCCESS &&
         crossmool_seal_verify("", sig2, kp1.public_key_hex, &valid) == CROSSMOOL_SUCCESS &&
         valid == 1);

    /* 入参错误：null 出参 / null data / null valid 都必须是负值而不是崩溃 */
    TEST("sign out_signature_hex == NULL → INVALID_PARAM",
         crossmool_seal_sign(PLAIN, kp1.private_key_hex, NULL) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("sign data == NULL → INVALID_PARAM",
         crossmool_seal_sign(NULL, kp1.private_key_hex, &sig2) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("verify valid == NULL → INVALID_PARAM",
         crossmool_seal_verify(PLAIN, sig, kp1.public_key_hex, NULL) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("verify data == NULL → INVALID_PARAM",
         crossmool_seal_verify(NULL, sig, kp1.public_key_hex, &valid) == CROSSMOOL_ERR_INVALID_PARAM);

    crossmool_free(sig);
    crossmool_free(sig2);
    crossmool_free(bad);
    crossmool_sm2_keypair_cleanup(&kp1);
    crossmool_sm2_keypair_cleanup(&kp2);
}

/* ================================================================
 * 12：keygen 输出 32 位小写 Hex，且两次不同
 * ================================================================ */
static void test_keygen(void) {
    char* k1 = crossmool_seal_keygen();
    char* k2 = crossmool_seal_keygen();
    char* ct = NULL;
    char* pt = NULL;

    printf("\n--- Seal: keygen ---\n");

    TEST("keygen 返回 32 位小写 Hex（B-10）",
         k1 != NULL && strlen(k1) == 32 && is_lower_hex(k1));
    TEST("keygen 两次调用不相同",
         k1 != NULL && k2 != NULL && strcmp(k1, k2) != 0);

    /* keygen 的输出可以直接喂给 encrypt / decrypt / hmac（互喂口径） */
    TEST("keygen 输出可直接用于 encrypt/decrypt 往返",
         k1 != NULL &&
         crossmool_seal_encrypt(PLAIN, k1, NULL, NULL, &ct) == CROSSMOOL_SUCCESS &&
         crossmool_seal_decrypt(ct, k1, NULL, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, PLAIN) == 0);
    {
        char* mac = crossmool_seal_hmac(PLAIN, k1);
        TEST("keygen 输出可直接用于 hmac（B-5 同口径）", mac != NULL && strlen(mac) == 64);
        crossmool_free(mac);
    }

    crossmool_free(k1);
    crossmool_free(k2);
    crossmool_free(ct);
    crossmool_free(pt);
}

/* ================================================================
 * 附加：B-9（非 UTF-8 明文必须报错，不能静默替换字符）
 * ================================================================ */
static void test_invalid_utf8(void) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    const unsigned char raw[] = {0xFF, 0xFE, 0x41};   /* 非法 UTF-8 序列 */
    char* ct = NULL;
    char* pt = (char*)0x1;
    size_t i;

    printf("\n--- Seal: 非 UTF-8 明文（B-9）---\n");

    TEST("解析固定 key", crossmool_sm4_parse_hex_key(KEY, key) == CROSSMOOL_SUCCESS);
    for (i = 0; i < CROSSMOOL_SM4_GCM_IV_SIZE; i++) iv[i] = (unsigned char)i;

    /* 用底层入口制造合法密文，其明文是非法 UTF-8 字节 */
    TEST("底层加密非法 UTF-8 字节成功",
         crossmool_sm4_encrypt_gcm_hex_iv(key, raw, sizeof(raw), iv, &ct) == CROSSMOOL_SUCCESS);
    TEST("Seal decrypt 遇到非法 UTF-8 明文 → 报错（B-9），不返回乱码",
         crossmool_seal_decrypt(ct, KEY, NULL, &pt) == CROSSMOOL_ERR_FORMAT_CONVERSION && pt == NULL);

    crossmool_free(ct);
}

/* ================================================================
 * 主函数
 * ================================================================ */
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("============================================\n");
    printf("  crossmool-c  Seal Facade Tests (1.10.0)\n");
    printf("  Version: %s\n", crossmool_version());
    printf("============================================\n");

    test_vector_encrypt();
    test_vector_digest_hmac();
    test_random_iv();
    test_base64_autodetect();
    test_aad_mismatch();
    test_param_validation();
    test_empty_plaintext();
    test_sign_verify();
    test_keygen();
    test_invalid_utf8();

    printf("\n============================================\n");
    printf("  Results: %d / %d passed", passed, total);
    if (passed == total) {
        printf("  [ALL PASS]\n");
    } else {
        printf("  [%d FAILED]\n", total - passed);
    }
    printf("============================================\n");

    return (passed == total) ? 0 : 1;
}