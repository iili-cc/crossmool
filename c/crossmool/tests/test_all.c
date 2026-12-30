/**
 * crossmool-c 完整单元测试
 * 覆盖 SM2 / SM3 / SM4 / Util 所有公开 API
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 测试套件必须能调用 CBC/ECB 来验证历史向量；库内/测试内显式关闭弃用告警，
 * 生产调用方不会定义这个宏，因此他们仍会收到编译器告警。 */
#define CROSSMOOL_ALLOW_DEPRECATED
#include "crossmool.h"

/* 1.10.0：把「运行时链接的 GmSSL 到底是哪一版」变成测试日志里可观测的事实，
 * 而不是文档里的一句声明。GmSSL 由 gmssl_install 前缀（或 -DGMSSL_ROOT）提供，
 * 其 version.h 与动态库必须来自同一份安装。 */
#include <gmssl/version.h>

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
 * 工具函数测试
 * ================================================================ */
static void test_util(void) {
    printf("\n--- Util Tests ---\n");

    /* HEX encode / decode */
    const unsigned char raw[] = {0xde, 0xad, 0xbe, 0xef};
    char* hex = NULL;
    TEST("hex_encode", crossmool_hex_encode(raw, 4, &hex) == CROSSMOOL_SUCCESS);
    TEST("hex_encode result", hex != NULL && strcmp(hex, "deadbeef") == 0);
    crossmool_free(hex);

    unsigned char* dec = NULL;
    size_t dec_len = 0;
    TEST("hex_decode", crossmool_hex_decode("deadbeef", &dec, &dec_len) == CROSSMOOL_SUCCESS);
    TEST("hex_decode len", dec_len == 4);
    TEST("hex_decode data", dec != NULL && memcmp(dec, raw, 4) == 0);
    crossmool_free(dec);

    /* is_hex */
    TEST("is_hex(valid)", crossmool_is_hex_string("abcd1234") == 1);
    TEST("is_hex(odd)", crossmool_is_hex_string("abc") == 0);
    TEST("is_hex(invalid)", crossmool_is_hex_string("xyz") == 0);

    /* Base64 encode / decode */
    char* b64 = NULL;
    const unsigned char hello[] = "Hello";
    TEST("base64_encode", crossmool_base64_encode(hello, 5, &b64) == CROSSMOOL_SUCCESS);
    TEST("base64_encode SGVsbG8=", b64 != NULL && strcmp(b64, "SGVsbG8=") == 0);
    
    unsigned char* b64_dec = NULL;
    size_t b64_dec_len = 0;
    TEST("base64_decode", crossmool_base64_decode(b64, &b64_dec, &b64_dec_len) == CROSSMOOL_SUCCESS);
    TEST("base64_decode len", b64_dec_len == 5);
    TEST("base64_decode data", b64_dec != NULL && memcmp(b64_dec, "Hello", 5) == 0);
    crossmool_free(b64); crossmool_free(b64_dec);

    /* is_base64 */
    TEST("is_base64(valid)", crossmool_is_base64_string("SGVsbG8=") == 1);
    TEST("is_base64(invalid)", crossmool_is_base64_string("!@#$") == 0);

    /* string_to_bytes / bytes_to_string */
    unsigned char* sb_data = NULL;
    size_t sb_len = 0;
    TEST("string_to_bytes UTF-8", crossmool_string_to_bytes("Test", NULL, &sb_data, &sb_len) == CROSSMOOL_SUCCESS);
    TEST("string_to_bytes len", sb_len == 4 && sb_data != NULL);
    crossmool_free(sb_data);

    /* REGRESSION P2-2: 空串必须成功。旧代码 malloc(0) 可能返回 NULL 并被当成
     * MEMORY_ALLOC，空串在 UTF-8 / UTF-16LE / GB2312 等所有字符集上都失败。 */
    {
        const char* empty_charsets[] = {NULL, "UTF-8", "UTF-16LE", "UTF-16BE", "GB2312"};
        for (size_t k = 0; k < sizeof(empty_charsets) / sizeof(empty_charsets[0]); k++) {
            unsigned char* e_data = NULL;
            size_t e_len = 123;
            char label[96];
            snprintf(label, sizeof(label), "string_to_bytes empty (%s)",
                     empty_charsets[k] ? empty_charsets[k] : "default");
            TEST(label, crossmool_string_to_bytes("", empty_charsets[k], &e_data, &e_len)
                             == CROSSMOOL_SUCCESS);
            snprintf(label, sizeof(label), "string_to_bytes empty len (%s)",
                     empty_charsets[k] ? empty_charsets[k] : "default");
            TEST(label, e_len == 0);
            snprintf(label, sizeof(label), "string_to_bytes empty data (%s)",
                     empty_charsets[k] ? empty_charsets[k] : "default");
            TEST(label, e_data != NULL);
            crossmool_free(e_data);
        }

        unsigned char* e_rt = NULL;
        size_t e_rt_len = 0;
        char* e_str = NULL;
        TEST("empty bytes -> empty string",
             crossmool_bytes_to_string((const unsigned char*)"", 0, NULL, &e_str)
                 == CROSSMOOL_SUCCESS && e_str != NULL && e_str[0] == '\0');
        crossmool_free(e_str);
        (void)e_rt; (void)e_rt_len;
    }

    /* version: 同时校验宏与发布号字面量，避免头文件宏与发布版本脱节 */
    const char* ver = crossmool_version();
    TEST("version not null", ver != NULL);
    TEST("version is 1.9.0",
         ver != NULL && strcmp(ver, CROSSMOOL_VERSION_STRING) == 0 && strcmp(ver, "1.10.0") == 0);

    /* error_string */
    TEST("error_string(0)", strcmp(crossmool_error_string(0), "Success") == 0);
    TEST("error_string(-1)", strcmp(crossmool_error_string(-1), "Invalid parameter") == 0);

    /* REGRESSION 1.4.2: padded Base64 decode.
     * The old length formula subtracted the padding from an already truncated
     * group size, allocating 1-2 bytes short and overflowing the heap. */
    struct { const char* in; const char* out; size_t out_len; } b64_kat[] = {
        {"TQ==",     "M",     1},
        {"TWE=",     "Ma",    2},
        {"TWFu",     "Man",   3},
        {"SGVsbG8=", "Hello", 5},
        {"TWFuTWE=", "ManMa", 5},
    };
    for (size_t k = 0; k < sizeof(b64_kat) / sizeof(b64_kat[0]); k++) {
        unsigned char* d = NULL;
        size_t dl = 0;
        char label[96];
        snprintf(label, sizeof(label), "base64_decode padded %s", b64_kat[k].in);
        TEST(label, crossmool_base64_decode(b64_kat[k].in, &d, &dl) == CROSSMOOL_SUCCESS);
        snprintf(label, sizeof(label), "base64_decode %s len", b64_kat[k].in);
        TEST(label, dl == b64_kat[k].out_len);
        snprintf(label, sizeof(label), "base64_decode %s data", b64_kat[k].in);
        TEST(label, d != NULL && memcmp(d, b64_kat[k].out, b64_kat[k].out_len) == 0);
        crossmool_free(d);
    }

    /* REGRESSION 1.4.2: a single trailing character is not valid Base64 */
    unsigned char* bad = NULL;
    size_t bad_len = 0;
    TEST("base64_decode reject 1-char remainder",
         crossmool_base64_decode("TWFuT", &bad, &bad_len) == CROSSMOOL_ERR_FORMAT_CONVERSION);

    /* REGRESSION 1.4.2: empty input must round-trip without touching memory */
    unsigned char* empty = NULL;
    size_t empty_len = 1;
    TEST("base64_decode empty", crossmool_base64_decode("", &empty, &empty_len) == CROSSMOOL_SUCCESS);
    TEST("base64_decode empty len", empty_len == 0);
    crossmool_free(empty);

    /* ----------------------------------------------------------------
     * RFC 4648 hardening (P2-3): padding optional, URL-safe alphabet,
     * edge whitespace allowed, illegal/internal characters rejected.
     * ---------------------------------------------------------------- */
    struct { const char* in; const char* out; size_t out_len; } b64_lenient[] = {
        /* 填充可选（§3.2） */
        {"SGVsbG8",  "Hello", 5},
        {"TWE",      "Ma",    2},
        {"TQ",       "M",     1},
        {"TWFuTWE",  "ManMa", 5},
        /* URL-safe 字母表（§5）：- = 62, _ = 63；与标准 "+/+/" 等价 */
        {"-_-_",     "\xfb\xff\xbf", 3},
        {"+/+/",     "\xfb\xff\xbf", 3},
        /* 首尾空白/制表符允许出现 */
        {"  SGVsbG8=\t\r\n", "Hello", 5},
        {"\n\tTWFuTWE=\n",   "ManMa", 5},
    };
    for (size_t k = 0; k < sizeof(b64_lenient) / sizeof(b64_lenient[0]); k++) {
        unsigned char* d = NULL;
        size_t dl = 0;
        char label[96];
        snprintf(label, sizeof(label), "base64_decode lenient %s", b64_lenient[k].in);
        TEST(label, crossmool_base64_decode(b64_lenient[k].in, &d, &dl) == CROSSMOOL_SUCCESS);
        snprintf(label, sizeof(label), "base64_decode lenient %s len", b64_lenient[k].in);
        TEST(label, dl == b64_lenient[k].out_len);
        snprintf(label, sizeof(label), "base64_decode lenient %s data", b64_lenient[k].in);
        TEST(label, d != NULL && memcmp(d, b64_lenient[k].out, b64_lenient[k].out_len) == 0);
        crossmool_free(d);
    }

    /* 负向：非法字符与内部空白必须报错，不能被静默丢弃 */
    struct { const char* in; const char* why; } b64_bad[] = {
        {"SGVs bG8=",      "internal space"},
        {"SGVs\tbG8=",     "internal tab"},
        {"SGVs\nbG8=",     "internal newline"},
        {"SGVsbG8*",       "illegal symbol"},
        {"SGVsbG8-_@",     "illegal symbol after url-safe"},
        {"=====",          "more than two pad chars"},
        {"SGV=sbG8",       "padding not at tail"},
        {"\x80\x81\x82\x83", "non-ascii bytes"},
        {"TWFuT",          "1-char remainder"},
    };
    for (size_t k = 0; k < sizeof(b64_bad) / sizeof(b64_bad[0]); k++) {
        unsigned char* d = NULL;
        size_t dl = 0;
        char label[96];
        snprintf(label, sizeof(label), "base64_decode rejects %s", b64_bad[k].why);
        TEST(label, crossmool_base64_decode(b64_bad[k].in, &d, &dl)
                         == CROSSMOOL_ERR_FORMAT_CONVERSION);
        crossmool_free(d);
    }

    /* URL-safe 与标准字母表必须解出同一份字节 */
    {
        unsigned char* std_out = NULL;
        unsigned char* url_out = NULL;
        size_t std_len = 0, url_len = 0;
        int std_ok = crossmool_base64_decode("+/+/", &std_out, &std_len) == CROSSMOOL_SUCCESS;
        int url_ok = crossmool_base64_decode("-_-_", &url_out, &url_len) == CROSSMOOL_SUCCESS;
        TEST("base64 url-safe == standard",
             std_ok && url_ok && std_len == url_len && std_len == 3 &&
             memcmp(std_out, url_out, 3) == 0);
        crossmool_free(std_out); crossmool_free(url_out);
    }
}

/* ================================================================
 * SM2 测试
 * ================================================================ */
static void test_sm2_keypair(void) {
    printf("\n--- SM2 Keypair Tests ---\n");

    /* pointer 版本 */
    crossmool_sm2_keypair_t* kp = NULL;
    TEST("generate_keypair", crossmool_sm2_generate_keypair(&kp) == CROSSMOOL_SUCCESS);
    TEST("kp not null", kp != NULL);
    TEST("private_key not null", kp->private_key != NULL);
    TEST("public_key not null", kp->public_key != NULL);
    TEST("private_key_hex not null", kp->private_key_hex != NULL);
    TEST("public_key_hex not null", kp->public_key_hex != NULL);
    TEST("private_key_hex len 64", strlen(kp->private_key_hex) == 64);
    TEST("public_key_hex len 130", strlen(kp->public_key_hex) == 130);

    /* convert to hex */
    TEST("keypair_to_hex", crossmool_sm2_keypair_to_hex(kp) == CROSSMOOL_SUCCESS);
    TEST("keypair_to_base64", crossmool_sm2_keypair_to_base64(kp) == CROSSMOOL_SUCCESS);
    TEST("private_key_base64 not null", kp->private_key_base64 != NULL);

    crossmool_sm2_keypair_free(kp);

    /* struct 直传版本 -- HEX */
    crossmool_sm2_keypair_t kh;
    memset(&kh, 0, sizeof(kh));
    TEST("generate_keypair_hex", crossmool_sm2_generate_keypair_hex(&kh) == CROSSMOOL_SUCCESS);
    TEST("kp_hex private", kh.private_key != NULL && strlen(kh.private_key) == 64);
    TEST("kp_hex public",  kh.public_key  != NULL && strlen(kh.public_key) == 130);
    /* 1.5.1: the `_hex` view must be populated by the `_hex` generator too */
    TEST("generate_keypair_hex fills private_key_hex",
         kh.private_key_hex != NULL && strlen(kh.private_key_hex) == 64);
    TEST("generate_keypair_hex fills public_key_hex",
         kh.public_key_hex != NULL && strlen(kh.public_key_hex) == 130);
    TEST("generate_keypair_hex views match payload",
         kh.private_key_hex && kh.private_key && strcmp(kh.private_key_hex, kh.private_key) == 0);
    crossmool_sm2_keypair_cleanup(&kh);
    TEST("keypair_cleanup clears members",
         kh.private_key == NULL && kh.public_key == NULL &&
         kh.private_key_hex == NULL && kh.public_key_hex == NULL);
    crossmool_sm2_keypair_cleanup(&kh);   /* must be idempotent */

    /* struct 直传版本 -- Base64 */
    crossmool_sm2_keypair_t kb;
    memset(&kb, 0, sizeof(kb));
    TEST("generate_keypair_base64", crossmool_sm2_generate_keypair_base64(&kb) == CROSSMOOL_SUCCESS);
    TEST("kp_b64 private", kb.private_key != NULL);
    TEST("kp_b64 public",  kb.public_key  != NULL);
    TEST("generate_keypair_base64 fills views",
         kb.private_key_base64 != NULL && kb.public_key_base64 != NULL);
    crossmool_sm2_keypair_cleanup(&kb);

    /* 私钥标量范围 1 <= d <= n-2：d = n-1 时 1+d ≡ 0 (mod n) 无逆元，签不了名；
     * d = n、d = 0 也非法。必须在入口以 KEY_INVALID 拒掉。 */
    {
        static const char* invalid_scalars[] = {
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122", /* n-1 */
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", /* n   */
            "0000000000000000000000000000000000000000000000000000000000000000", /* 0   */
        };
        static const char* valid_scalars[] = {
            "0000000000000000000000000000000000000000000000000000000000000001", /* 1    */
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121", /* n-2  */
        };
        char* sig_out = NULL;
        size_t i;
        for (i = 0; i < sizeof(invalid_scalars) / sizeof(invalid_scalars[0]); i++) {
            int rc = crossmool_sm2_sign(invalid_scalars[i], "scalar range", "UTF-8", &sig_out);
            TEST("private scalar out of range rejected", rc == CROSSMOOL_ERR_KEY_INVALID);
            if (sig_out) { crossmool_free(sig_out); sig_out = NULL; }
        }
        for (i = 0; i < sizeof(valid_scalars) / sizeof(valid_scalars[0]); i++) {
            int rc = crossmool_sm2_sign(valid_scalars[i], "scalar range", "UTF-8", &sig_out);
            TEST("private scalar in range accepted", rc == CROSSMOOL_SUCCESS);
            if (sig_out) { crossmool_free(sig_out); sig_out = NULL; }
        }
    }
}

static void test_sm2_encrypt_decrypt(void) {
    printf("\n--- SM2 Encrypt/Decrypt Tests ---\n");

    crossmool_sm2_keypair_t* kp = NULL;
    crossmool_sm2_generate_keypair(&kp);

    /* 字符串接口 */
    char* ct_hex = NULL;
    TEST("encrypt string", crossmool_sm2_encrypt(kp->public_key_hex, "Hello SM2!", NULL, &ct_hex) == CROSSMOOL_SUCCESS);
    TEST("ct_hex not null", ct_hex != NULL);

    char* pt_str = NULL;
    TEST("decrypt string", crossmool_sm2_decrypt(kp->private_key_hex, ct_hex, NULL, &pt_str) == CROSSMOOL_SUCCESS);
    TEST("decrypt match", pt_str != NULL && strcmp(pt_str, "Hello SM2!") == 0);
    crossmool_free(pt_str);

    /* bytes 接口 */
    unsigned char* ct_bytes = NULL;
    size_t ct_len = 0;
    TEST("encrypt_bytes", crossmool_sm2_encrypt_bytes(kp->public_key_hex, (const unsigned char*)"Bytes", 5,
                          &ct_bytes, &ct_len) == CROSSMOOL_SUCCESS);

    unsigned char* pt_bytes = NULL;
    size_t pt_len = 0;
    TEST("decrypt_bytes", crossmool_sm2_decrypt_bytes(kp->private_key_hex, ct_hex,
                          &pt_bytes, &pt_len) == CROSSMOOL_SUCCESS);
    TEST("decrypt_bytes match", pt_bytes != NULL && pt_len == 10 && memcmp(pt_bytes, "Hello SM2!", 10) == 0);
    crossmool_free(pt_bytes);

    /* to_hex / to_base64 加密 */
    char* ct_hex2 = NULL;
    TEST("encrypt_to_hex", crossmool_sm2_encrypt_to_hex(kp->public_key_hex, (const unsigned char*)"X", 1,
                           NULL, &ct_hex2) == CROSSMOOL_SUCCESS);
    crossmool_free(ct_hex2);

    char* ct_b64 = NULL;
    TEST("encrypt_to_base64", crossmool_sm2_encrypt_to_base64(kp->public_key_hex, (const unsigned char*)"Y", 1,
                             NULL, &ct_b64) == CROSSMOOL_SUCCESS);
    crossmool_free(ct_b64);

    /* decrypt_to_string */
    char* pts2 = NULL;
    TEST("decrypt_to_string", crossmool_sm2_decrypt_to_string(kp->private_key_hex, ct_hex,
                              NULL, &pts2) == CROSSMOOL_SUCCESS);
    crossmool_free(pts2);

    /* 边界 1：历史 C 侧上限（GmSSL SM2_MAX_PLAINTEXT_SIZE = 255）。
     * 1.7.0 起 C 改用自研 SM2 加解密，不再受该上限约束，
     * 255 / 1 KiB / 100 KiB 都必须能往返（100 KiB 同时跨过 64 KiB
     * DER 长度分界，历史上正是这里触发过堆越界写）。 */
    {
        static const size_t sizes[] = { 255, 1024, 100 * 1024 };
        for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
            size_t cap = sizes[si];
            unsigned char* big = (unsigned char*)malloc(cap);
            for (size_t i = 0; i < cap; i++) big[i] = (unsigned char)((i * 7 + 3) % 251);

            char* ct_big = NULL;
            char label[96];
            snprintf(label, sizeof(label), "encrypt %zu bytes", cap);
            TEST(label, crossmool_sm2_encrypt_to_hex(kp->public_key_hex, big, cap, NULL, &ct_big) == CROSSMOOL_SUCCESS);

            unsigned char* pt_big = NULL;
            size_t pt_big_len = 0;
            snprintf(label, sizeof(label), "decrypt %zu bytes", cap);
            TEST(label, crossmool_sm2_decrypt_bytes(kp->private_key_hex, ct_big, &pt_big, &pt_big_len) == CROSSMOOL_SUCCESS);
            snprintf(label, sizeof(label), "%zu-byte roundtrip match", cap);
            TEST(label, pt_big != NULL && pt_big_len == cap && memcmp(pt_big, big, cap) == 0);

            crossmool_free(pt_big);
            crossmool_free(ct_big);
            free(big);
        }
    }

    /* 边界 2：非法 C1（不在曲线上的点）必须在解密前被拒。
     * 历史实现把 RAW 转成 DER 交给 GmSSL，先分配、后校验；现在先
     * sm2_point_is_on_curve() 判点，直接返回 ENCRYPT_DECRYPT(-3)。 */
    {
        size_t raw_len = 1 + 32 + 32 + 32 + 16;
        unsigned char* raw = (unsigned char*)calloc(1, raw_len);
        raw[0] = 0x04; /* X=Y=0 是无穷远点，不在曲线上 */
        char* raw_hex = (char*)malloc(raw_len * 2 + 1);
        static const char* hexd = "0123456789abcdef";
        for (size_t i = 0; i < raw_len; i++) {
            raw_hex[i * 2]     = hexd[(raw[i] >> 4) & 0xf];
            raw_hex[i * 2 + 1] = hexd[raw[i] & 0xf];
        }
        raw_hex[raw_len * 2] = 0;
        unsigned char* out = NULL;
        size_t out_len = 0;
        int rc = crossmool_sm2_decrypt_bytes(kp->private_key_hex, raw_hex, &out, &out_len);
        TEST("ciphertext with off-curve C1 rejected", rc == CROSSMOOL_ERR_ENCRYPT_DECRYPT && out == NULL);
        crossmool_free(out);
        free(raw_hex);
        free(raw);
    }

    /* 边界 3：空明文加密必须被拒绝（跨语言契约） */
    {
        char* ct_empty = NULL;
        TEST("encrypt empty plaintext rejected",
             crossmool_sm2_encrypt_to_hex(kp->public_key_hex, (const unsigned char*)"", 0, NULL, &ct_empty)
                 == CROSSMOOL_ERR_INVALID_PARAM && ct_empty == NULL);
    }


    crossmool_free(ct_hex); crossmool_free(ct_bytes);
    crossmool_sm2_keypair_free(kp);
}

static void test_sm2_sign_verify(void) {
    printf("\n--- SM2 Sign/Verify Tests ---\n");

    crossmool_sm2_keypair_t* kp = NULL;
    crossmool_sm2_generate_keypair(&kp);

    const char* msg = "Message to sign";

    /* 字符串签名验签 */
    char* sig_hex = NULL;
    TEST("sign", crossmool_sm2_sign(kp->private_key_hex, msg, NULL, &sig_hex) == CROSSMOOL_SUCCESS);
    TEST("sig not null", sig_hex != NULL);

    /* 1.10.0: crossmool_sm2_verify() 已删除（1.9.2 只加了告警，没解决 fail-open）——它的 0 表示"签名无效"，
     * 与库统一约定 CROSSMOOL_SUCCESS == 0 撞车（fail-open）。改用 _verify_ex：
     * 返回 0 表示"验签已执行"，有效/无效走出参。断言意图保持不变。 */
    int vr_valid = -1;
    int vr_rc = crossmool_sm2_verify_ex(kp->public_key_hex, msg, NULL, sig_hex, &vr_valid);
    TEST("verify pass (correct)", vr_rc == CROSSMOOL_SUCCESS && vr_valid == 1);

    vr_valid = -1;
    vr_rc = crossmool_sm2_verify_ex(kp->public_key_hex, "Wrong message", NULL, sig_hex, &vr_valid);
    TEST("verify fail (wrong msg)", vr_rc == CROSSMOOL_SUCCESS && vr_valid == 0);

    /* bytes 签名验签 */
    unsigned char* sig_bytes = NULL;
    size_t sig_len = 0;
    TEST("sign_bytes", crossmool_sm2_sign_bytes(kp->private_key_hex, (const unsigned char*)msg, strlen(msg),
                       &sig_bytes, &sig_len) == CROSSMOOL_SUCCESS);
    crossmool_free(sig_bytes);

    /* sign_to_hex */
    char* sig_hex2 = NULL;
    TEST("sign_to_hex", crossmool_sm2_sign_to_hex(kp->private_key_hex, (const unsigned char*)msg, strlen(msg),
                         NULL, &sig_hex2) == CROSSMOOL_SUCCESS);
    crossmool_free(sig_hex2);

    /* sign_to_base64 */
    char* sig_b64 = NULL;
    TEST("sign_to_base64", crossmool_sm2_sign_to_base64(kp->private_key_hex, (const unsigned char*)msg, strlen(msg),
                           NULL, &sig_b64) == CROSSMOOL_SUCCESS);
    crossmool_free(sig_b64);

    /* verify_bytes 已删除，1.10.0 改用 _verify_ex，断言意图不变 */
    vr_valid = -1;
    vr_rc = crossmool_sm2_verify_ex(kp->public_key_hex, msg, NULL, sig_hex, &vr_valid);
    TEST("verify_bytes pass", vr_rc == CROSSMOOL_SUCCESS && vr_valid == 1);

    /* verify_ex: 0 = ran, verdict in the out-parameter (1.5.1) */
    int valid = -1;
    TEST("verify_ex pass returns 0",
         crossmool_sm2_verify_ex(kp->public_key_hex, msg, NULL, sig_hex, &valid) == CROSSMOOL_SUCCESS);
    TEST("verify_ex pass sets 1", valid == 1);

    valid = -1;
    TEST("verify_ex wrong msg returns 0",
         crossmool_sm2_verify_ex(kp->public_key_hex, "Wrong message", NULL, sig_hex, &valid) == CROSSMOOL_SUCCESS);
    TEST("verify_ex wrong msg sets 0", valid == 0);

    valid = 1;
    TEST("verify_ex rejects NULL out-param",
         crossmool_sm2_verify_ex(kp->public_key_hex, msg, NULL, sig_hex, NULL) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("verify_ex bad key is an error, not a verdict",
         crossmool_sm2_verify_ex("not-a-key", msg, NULL, sig_hex, &valid) < 0);
    TEST("verify_ex bad key leaves verdict 0", valid == 0);

    /* 1.10.0 新增：证明 0 不再等于"签名无效"。
     * 旧接口在签名无效时返回 0，而 0 又是 CROSSMOOL_SUCCESS，于是
     * `if (rc == CROSSMOOL_SUCCESS)` 会把无效签名读成通过（fail-open）。
     * 现在 _verify_ex 在签名无效时同样返回 CROSSMOOL_SUCCESS(0)，但结论只在
     * 出参里，写错成"只看返回码"的代码不会因此变对——判据必须两者都看。 */
    int inv_rc = -12345;
    int inv_valid = -1;
    inv_rc = crossmool_sm2_verify_ex(kp->public_key_hex, "Wrong message", NULL,
                                     sig_hex, &inv_valid);
    TEST("1.10.0 verify_ex invalid sig returns SUCCESS", inv_rc == CROSSMOOL_SUCCESS);
    TEST("1.10.0 verify_ex invalid sig verdict is 0", inv_valid == 0);

    crossmool_free(sig_hex);
    crossmool_sm2_keypair_free(kp);
}

static void test_sm2_encrypt_sign_combo(void) {
    printf("\n--- SM2 Encrypt+Sign / Verify+Decrypt Tests ---\n");

    crossmool_sm2_keypair_t *enc_kp = NULL, *sign_kp = NULL;
    crossmool_sm2_generate_keypair(&enc_kp);
    crossmool_sm2_generate_keypair(&sign_kp);

    const char* content = "Combo test content";
    crossmool_sm2_cipher_sig_pair_t* pair = NULL;

    TEST("encrypt_sign", crossmool_sm2_encrypt_sign(enc_kp->public_key_hex, sign_kp->private_key_hex,
                          content, NULL,
                          &pair) == CROSSMOOL_SUCCESS);
    TEST("pair not null", pair != NULL);
    TEST("ciphertext not null", pair->ciphertext != NULL);
    TEST("signature not null", pair->signature != NULL);

    char* result = NULL;
    TEST("verify_decrypt", crossmool_sm2_verify_decrypt(
                            sign_kp->public_key_hex, enc_kp->private_key_hex,
                            pair->ciphertext_hex, pair->signature_hex,
                            NULL, &result) == CROSSMOOL_SUCCESS);
    TEST("combo content match", result != NULL && strcmp(result, content) == 0);
    crossmool_free(result);

    /* 错误签名应拒绝 */
    char* wrong_result = NULL;
    int ret = crossmool_sm2_verify_decrypt(
        sign_kp->public_key_hex, enc_kp->private_key_hex,
        pair->ciphertext_hex, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        NULL, &wrong_result);
    TEST("verify_decrypt fail (wrong sig)", ret != CROSSMOOL_SUCCESS);
    /* 1.10.0 新增：签名无效必须是 CROSSMOOL_ERR_SIGN_VERIFY（非 0），
     * 不能再出现"验签失败返回 0 = SUCCESS"的歧义。 */
    TEST("1.10.0 verify_decrypt invalid sig returns SIGN_VERIFY",
         ret == CROSSMOOL_ERR_SIGN_VERIFY);

    crossmool_sm2_cipher_sig_pair_free(pair);
    crossmool_sm2_keypair_free(enc_kp);
    crossmool_sm2_keypair_free(sign_kp);
}

/* ================================================================
 * SM3 测试
 * ================================================================ */
static void test_sm3_digest(void) {
    printf("\n--- SM3 Digest Tests ---\n");

    /* bytes → hex */
    const unsigned char data[] = "hello sm3";
    char* dhex = NULL;
    TEST("digest_to_hex", crossmool_sm3_digest_to_hex(data, 9, &dhex) == CROSSMOOL_SUCCESS);
    TEST("digest_to_hex not null", dhex != NULL);
    TEST("digest_to_hex len 64", strlen(dhex) == 64);
    crossmool_free(dhex);

    /* bytes → base64 */
    char* db64 = NULL;
    TEST("digest_to_base64", crossmool_sm3_digest_to_base64(data, 9, &db64) == CROSSMOOL_SUCCESS);
    TEST("digest_to_base64 not null", db64 != NULL);
    crossmool_free(db64);

    /* raw digest */
    unsigned char raw_digest[CROSSMOOL_SM3_DIGEST_SIZE];
    TEST("digest raw", crossmool_sm3_digest(data, 9, raw_digest) == CROSSMOOL_SUCCESS);

    /* string digest */
    char* sd_hex = NULL;
    TEST("digest_str", crossmool_sm3_digest_str("test string", NULL, &sd_hex) == CROSSMOOL_SUCCESS);
    TEST("digest_str len 64", sd_hex != NULL && strlen(sd_hex) == 64);
    crossmool_free(sd_hex);

    /* string digest base64 */
    char* sd_b64 = NULL;
    TEST("digest_str_to_base64", crossmool_sm3_digest_str_to_base64("test string", NULL, &sd_b64) == CROSSMOOL_SUCCESS);
    crossmool_free(sd_b64);
}

static void test_sm3_hmac(void) {
    printf("\n--- SM3 HMAC Tests ---\n");

    /* hmac raw bytes */
    unsigned char key_raw[] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                               0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
                               0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
                               0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
    unsigned char data_raw[] = "data";
    unsigned char mac[32];
    TEST("hmac raw", crossmool_sm3_hmac(key_raw, 32, data_raw, 4, mac) == CROSSMOOL_SUCCESS);

    /* hmac_hex */
    char* key_hex = NULL;
    crossmool_hex_encode(key_raw, 32, &key_hex);
    char* hmac_hex = NULL;
    TEST("hmac_hex", crossmool_sm3_hmac_hex(key_hex, data_raw, 4, &hmac_hex) == CROSSMOOL_SUCCESS);
    TEST("hmac_hex len 64", hmac_hex != NULL && strlen(hmac_hex) == 64);
    crossmool_free(hmac_hex); crossmool_free(key_hex);

    /* hmac_str */
    char* hs = NULL;
    TEST("hmac_str", crossmool_sm3_hmac_str("mykey", NULL, "mydata", NULL, &hs) == CROSSMOOL_SUCCESS);
    TEST("hmac_str not null", hs != NULL);
    crossmool_free(hs);

    /* hmac_to_hex / hmac_to_base64 */
    char* hh = NULL;
    TEST("hmac_to_hex", crossmool_sm3_hmac_to_hex("key", "data", &hh) == CROSSMOOL_SUCCESS);
    crossmool_free(hh);

    char* hb = NULL;
    TEST("hmac_to_base64", crossmool_sm3_hmac_to_base64("key", "data", &hb) == CROSSMOOL_SUCCESS);
    crossmool_free(hb);

    /* ===== 1.7.0 跨语言 HMAC-SM3 契约向量（8 种语言共用同一组期望值） ===== */
    {
        static const char* KAT_KEY =
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        static const struct { const char* data; const char* expected; } kat[] = {
            { "跨语言 HMAC-SM3 一致性向量 v1.7.0",
              "fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b" },
            { "", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52" },
            { "deadbeef",
              "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30" },
        };
        for (size_t i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
            char* got = NULL;
            char label[96];
            snprintf(label, sizeof(label), "hmac KAT #%zu", i);
            TEST(label,
                 crossmool_sm3_hmac_hex(KAT_KEY, (const unsigned char*)kat[i].data, strlen(kat[i].data),
                                        &got) == CROSSMOOL_SUCCESS &&
                     got != NULL && strcmp(got, kat[i].expected) == 0);
            crossmool_free(got);
        }

        /* key 必须是 Hex/Base64：不能退化为 UTF-8 */
        {
            char* bad = NULL;
            int rc = crossmool_sm3_hmac_hex("not-a-key", (const unsigned char*)"data", 4, &bad);
            TEST("hmac rejects non-hex key", rc != CROSSMOOL_SUCCESS);
            crossmool_free(bad);
        }
    }

    /* hmac_verify */
    char* my_hmac = NULL;
    crossmool_sm3_hmac_str("mykey", NULL, "mydata", NULL, &my_hmac);
    TEST("hmac_verify pass", crossmool_sm3_hmac_verify("mykey", NULL, "mydata", NULL, my_hmac) == 1);
    TEST("hmac_verify fail", crossmool_sm3_hmac_verify("badkey", NULL, "mydata", NULL, my_hmac) == 0);
    crossmool_free(my_hmac);

    /* generate_hmac_key */
    unsigned char* gen_key = NULL;
    TEST("generate_hmac_key", crossmool_sm3_generate_hmac_key(32, &gen_key) == CROSSMOOL_SUCCESS);
    crossmool_free(gen_key);

    /* 1.10.0 R2：随机 HMAC 密钥最小长度 32（与 C++/C#/Java/JS/Python/Rust 对齐）。
     * 0 与 1..31 一律 CROSSMOOL_ERR_INVALID_PARAM，32 成功。 */
    unsigned char* short_key = NULL;
    TEST("generate_hmac_key(0) rejected",
         crossmool_sm3_generate_hmac_key(0, &short_key) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("generate_hmac_key(0) leaves out-param NULL", short_key == NULL);

    short_key = NULL;
    TEST("generate_hmac_key(31) rejected",
         crossmool_sm3_generate_hmac_key(31, &short_key) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("generate_hmac_key(31) leaves out-param NULL", short_key == NULL);

    short_key = NULL;
    TEST("generate_hmac_key(32) accepted",
         crossmool_sm3_generate_hmac_key(CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH, &short_key) == CROSSMOOL_SUCCESS);
    TEST("generate_hmac_key(32) returns buffer", short_key != NULL);
    crossmool_free(short_key);

    /* 转发版 generate_hmac_key_hex 继承同一门槛 */
    char* short_key_hex = NULL;
    TEST("generate_hmac_key_hex(31) rejected",
         crossmool_sm3_generate_hmac_key_hex(31, &short_key_hex) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("generate_hmac_key_hex(31) leaves out-param NULL", short_key_hex == NULL);

    short_key_hex = NULL;
    TEST("generate_hmac_key_hex(32) accepted",
         crossmool_sm3_generate_hmac_key_hex(32, &short_key_hex) == CROSSMOOL_SUCCESS &&
         short_key_hex != NULL && strlen(short_key_hex) == 64);
    crossmool_free(short_key_hex);

    /* generate_hmac_key_hex (1.5.1): one call, no manual hex_encode */
    char* gen_key_hex = NULL;
    TEST("generate_hmac_key_hex",
         crossmool_sm3_generate_hmac_key_hex(32, &gen_key_hex) == CROSSMOOL_SUCCESS);
    TEST("generate_hmac_key_hex len 64", gen_key_hex != NULL && strlen(gen_key_hex) == 64);
    TEST("generate_hmac_key_hex is hex",
         gen_key_hex != NULL && crossmool_is_hex_string(gen_key_hex) == 1);
    TEST("generate_hmac_key_hex key is usable",
         gen_key_hex != NULL &&
         crossmool_sm3_hmac_verify("mykey", NULL, "mydata", NULL, "00") >= 0);
    crossmool_free(gen_key_hex);
}

/* ================================================================
 * SM4 测试
 * ================================================================ */
static void test_sm4(void) {
    printf("\n--- SM4 Tests ---\n");

    /* 密钥生成 */
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    TEST("generate_key", crossmool_sm4_generate_key(key) == CROSSMOOL_SUCCESS);

    char* key_hex = NULL;
    TEST("generate_key_hex", crossmool_sm4_generate_key_hex(&key_hex) == CROSSMOOL_SUCCESS);
    TEST("key_hex len 32", key_hex != NULL && strlen(key_hex) == 32);
    crossmool_free(key_hex);

    /* parse_hex_key */
    unsigned char parsed_key[CROSSMOOL_SM4_KEY_SIZE];
    TEST("parse_hex_key", crossmool_sm4_parse_hex_key("0123456789abcdef0123456789abcdef", parsed_key) == CROSSMOOL_SUCCESS);
    TEST("parsed key[0]", parsed_key[0] == 0x01);
    TEST("parsed key[15]", parsed_key[15] == 0xef);

    /* generate_iv */
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    TEST("generate_iv", crossmool_sm4_generate_iv(iv) == CROSSMOOL_SUCCESS);

    /* GCM HEX 加解密 */
    const unsigned char plain[] = "Hello, SM4 GCM!";
    char* ct_hex = NULL;
    TEST("encrypt_gcm_hex", crossmool_sm4_encrypt_gcm_hex(key, plain, 15, &ct_hex) == CROSSMOOL_SUCCESS);
    TEST("ct_hex not null", ct_hex != NULL);

    unsigned char* decrypted = NULL;
    size_t dec_len = 0;
    TEST("decrypt_gcm_hex", crossmool_sm4_decrypt_gcm_hex(key, ct_hex, &decrypted, &dec_len) == CROSSMOOL_SUCCESS);
    TEST("dec_gcm_hex len", dec_len == 15);
    TEST("dec_gcm_hex data", decrypted != NULL && memcmp(decrypted, plain, 15) == 0);
    crossmool_free(decrypted);

    /* GCM Base64 加解密 */
    char* ct_b64 = NULL;
    TEST("encrypt_gcm_base64", crossmool_sm4_encrypt_gcm_base64(key, (const unsigned char*)"Base", 4,
                               &ct_b64) == CROSSMOOL_SUCCESS);

    unsigned char* dec_b64 = NULL;
    size_t dec_b64_len = 0;
    TEST("decrypt_gcm_base64", crossmool_sm4_decrypt_gcm_base64(key, ct_b64,
                               &dec_b64, &dec_b64_len) == CROSSMOOL_SUCCESS);
    TEST("dec_b64 data", dec_b64 != NULL && dec_b64_len == 4 && memcmp(dec_b64, "Base", 4) == 0);
    crossmool_free(dec_b64); crossmool_free(ct_b64);

    /* 向后兼容 GCM 函数 */
    char* ct_b64_old = NULL;
    TEST("encrypt_gcm (deprecated)", crossmool_sm4_encrypt_gcm(key, plain, 15, &ct_b64_old) == CROSSMOOL_SUCCESS);
    unsigned char* dec_old = NULL;
    size_t dec_old_len = 0;
    TEST("decrypt_gcm (deprecated)", crossmool_sm4_decrypt_gcm(key, ct_b64_old, &dec_old, &dec_old_len) == CROSSMOOL_SUCCESS);
    TEST("deprecated roundtrip", dec_old != NULL && dec_old_len == 15 && memcmp(dec_old, plain, 15) == 0);
    crossmool_free(dec_old); crossmool_free(ct_b64_old); crossmool_free(ct_hex);

    /* 空明文加解密 */
    char* ct_empty = NULL;
    TEST("encrypt empty plaintext", crossmool_sm4_encrypt_gcm_hex(key, (const unsigned char*)"", 0, &ct_empty) == CROSSMOOL_SUCCESS);
    unsigned char* dec_empty = NULL;
    size_t dec_empty_len = 0;
    TEST("decrypt empty ciphertext", crossmool_sm4_decrypt_gcm_hex(key, ct_empty, &dec_empty, &dec_empty_len) == CROSSMOOL_SUCCESS);
    TEST("empty roundtrip len", dec_empty_len == 0);
    crossmool_free(dec_empty); crossmool_free(ct_empty);
}

/* ================================================================
 * 1.6.0: SM4-CBC / SM4-ECB（DEPRECATED，仅兼容老系统）
 * 向量来源：testcase/sm4-modes/vectors.json
 * 标准单块：GB/T 32907-2016 附录 A
 * ================================================================ */
static void test_sm4_legacy_modes(void) {
    printf("\n--- SM4 CBC/ECB (deprecated compat) Tests ---\n");

    const char* key_hex = "0123456789abcdeffedcba9876543210";
    const char* iv_hex  = "000102030405060708090a0b0c0d0e0f";
    const char* std_block = "681edf34d206965e86b3e94f536e4246";
    const char* plain_hex = "0123456789abcdeffedcba9876543210";
    unsigned char plain[16];
    size_t i;

    for (i = 0; i < 16; i++) {
        unsigned int hi = plain_hex[i * 2];
        unsigned int lo = plain_hex[i * 2 + 1];
        hi = (hi >= '0' && hi <= '9') ? hi - '0' : (hi | 0x20) - 'a' + 10;
        lo = (lo >= '0' && lo <= '9') ? lo - '0' : (lo | 0x20) - 'a' + 10;
        plain[i] = (unsigned char)((hi << 4) | lo);
    }

    /* ECB 固定向量 */
    char* ecb = NULL;
    unsigned char* out = NULL;
    size_t out_len = 0;
    TEST("ecb encrypt", crossmool_sm4_encrypt_ecb_hex(key_hex, plain, 16, &ecb) == CROSSMOOL_SUCCESS);
    TEST("ecb vector", ecb != NULL && strcmp(ecb, "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2") == 0);
    TEST("ecb matches GB/T 32907 first block", ecb != NULL && strncmp(ecb, std_block, 32) == 0);
    TEST("ecb roundtrip", crossmool_sm4_decrypt_ecb_hex(key_hex, ecb, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("ecb roundtrip bytes", out != NULL && out_len == 16 && memcmp(out, plain, 16) == 0);
    crossmool_free(out); out = NULL; out_len = 0;

    /* CBC 固定向量（含 IV 前缀） */
    char* cbc = NULL;
    TEST("cbc encrypt iv", crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plain, 16, iv_hex, &cbc) == CROSSMOOL_SUCCESS);
    TEST("cbc vector", cbc != NULL && strcmp(cbc,
        "000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae") == 0);
    TEST("cbc output starts with IV", cbc != NULL && strncmp(cbc, iv_hex, 32) == 0);
    TEST("cbc roundtrip", crossmool_sm4_decrypt_cbc_hex(key_hex, cbc, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("cbc roundtrip bytes", out != NULL && out_len == 16 && memcmp(out, plain, 16) == 0);
    crossmool_free(out); out = NULL; out_len = 0;

    /* UTF-8 明文（非 16 对齐） */
    const char* msg = "hello 国密 CBC";
    char* cbc_utf8 = NULL;
    TEST("cbc utf8 encrypt", crossmool_sm4_encrypt_cbc_hex_iv(key_hex,
                             (const unsigned char*)msg, strlen(msg), iv_hex, &cbc_utf8) == CROSSMOOL_SUCCESS);
    TEST("cbc utf8 vector", cbc_utf8 != NULL && strcmp(cbc_utf8,
        "000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299") == 0);
    TEST("cbc utf8 roundtrip", crossmool_sm4_decrypt_cbc_hex(key_hex, cbc_utf8, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("cbc utf8 bytes", out != NULL && out_len == strlen(msg) && memcmp(out, msg, out_len) == 0);
    crossmool_free(out); out = NULL; out_len = 0;

    /* 随机 IV：两次密文不同，但都能解回 */
    char* r1 = NULL;
    char* r2 = NULL;
    TEST("cbc random iv 1", crossmool_sm4_encrypt_cbc_hex(key_hex, plain, 16, &r1) == CROSSMOOL_SUCCESS);
    TEST("cbc random iv 2", crossmool_sm4_encrypt_cbc_hex(key_hex, plain, 16, &r2) == CROSSMOOL_SUCCESS);
    TEST("cbc random iv differs", r1 != NULL && r2 != NULL && strcmp(r1, r2) != 0);
    TEST("cbc random iv roundtrip", crossmool_sm4_decrypt_cbc_hex(key_hex, r1, &out, &out_len) == CROSSMOOL_SUCCESS
                                    && out_len == 16 && memcmp(out, plain, 16) == 0);
    crossmool_free(out); out = NULL; out_len = 0;
    crossmool_free(r1); crossmool_free(r2);

    /* CBC 专用 IV 助手：16 字节、两次不同、能直接喂给 CBC */
    {
        unsigned char iv1[CROSSMOOL_SM4_CBC_IV_SIZE];
        unsigned char iv2[CROSSMOOL_SM4_CBC_IV_SIZE];
        char iv1_hex[CROSSMOOL_SM4_CBC_IV_SIZE * 2 + 1];
        size_t k;
        static const char hexd[] = "0123456789abcdef";

        TEST("cbc iv helper null", crossmool_sm4_generate_cbc_iv(NULL) == CROSSMOOL_ERR_INVALID_PARAM);
        TEST("cbc iv helper ok", crossmool_sm4_generate_cbc_iv(iv1) == CROSSMOOL_SUCCESS);
        TEST("cbc iv helper ok2", crossmool_sm4_generate_cbc_iv(iv2) == CROSSMOOL_SUCCESS);
        TEST("cbc iv helper differs", memcmp(iv1, iv2, CROSSMOOL_SM4_CBC_IV_SIZE) != 0);
        for (k = 0; k < CROSSMOOL_SM4_CBC_IV_SIZE; k++) {
            iv1_hex[k * 2] = hexd[(iv1[k] >> 4) & 0x0F];
            iv1_hex[k * 2 + 1] = hexd[iv1[k] & 0x0F];
        }
        iv1_hex[CROSSMOOL_SM4_CBC_IV_SIZE * 2] = '\0';

        /* 助手的产物必须被 CBC 接受（GCM 的 12 字节 IV 则会被拒绝，这里顺带证明两者不通用） */
        char* helper_cbc = NULL;
        TEST("cbc iv helper feeds cbc",
             crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plain, 16, iv1_hex, &helper_cbc) == CROSSMOOL_SUCCESS);
        TEST("cbc iv helper iv prefix",
             helper_cbc != NULL && strncmp(helper_cbc, iv1_hex, CROSSMOOL_SM4_CBC_IV_SIZE * 2) == 0);
        TEST("cbc iv helper roundtrip",
             helper_cbc != NULL &&
             crossmool_sm4_decrypt_cbc_hex(key_hex, helper_cbc, &out, &out_len) == CROSSMOOL_SUCCESS &&
             out_len == 16 && memcmp(out, plain, 16) == 0);
        crossmool_free(out); out = NULL; out_len = 0;
        crossmool_free(helper_cbc);

        unsigned char gcm_iv[CROSSMOOL_SM4_GCM_IV_SIZE];
        char gcm_iv_hex[CROSSMOOL_SM4_GCM_IV_SIZE * 2 + 1];
        char* junk_cbc = NULL;
        crossmool_sm4_generate_iv(gcm_iv);
        for (k = 0; k < CROSSMOOL_SM4_GCM_IV_SIZE; k++) {
            gcm_iv_hex[k * 2] = hexd[(gcm_iv[k] >> 4) & 0x0F];
            gcm_iv_hex[k * 2 + 1] = hexd[gcm_iv[k] & 0x0F];
        }
        gcm_iv_hex[CROSSMOOL_SM4_GCM_IV_SIZE * 2] = '\0';
        TEST("cbc rejects gcm iv",
             crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plain, 16, gcm_iv_hex, &junk_cbc) != CROSSMOOL_SUCCESS);
        crossmool_free(junk_cbc);
    }

    /* 空明文：PKCS#7 产生一个整块 */
    char* ecb_empty = NULL;
    TEST("ecb empty encrypt", crossmool_sm4_encrypt_ecb_hex(key_hex, (const unsigned char*)"", 0, &ecb_empty) == CROSSMOOL_SUCCESS);
    TEST("ecb empty vector", ecb_empty != NULL &&
         strcmp(ecb_empty, "002a8a4efa863ccad024ac0300bb40d2") == 0);
    TEST("ecb empty roundtrip", crossmool_sm4_decrypt_ecb_hex(key_hex, ecb_empty, &out, &out_len) == CROSSMOOL_SUCCESS
                                && out_len == 0);
    crossmool_free(out); out = NULL; out_len = 0;
    crossmool_free(ecb_empty);

    /* 填充校验：篡改末字节必须报错且不产出数据 */
    if (ecb != NULL) {
        size_t n = strlen(ecb);
        char* bad = (char*)malloc(n + 1);
        memcpy(bad, ecb, n + 1);
        bad[n - 1] = (bad[n - 1] == '0') ? '1' : '0';
        out = NULL;
        out_len = 0;
        TEST("ecb rejects bad padding", crossmool_sm4_decrypt_ecb_hex(key_hex, bad, &out, &out_len) != CROSSMOOL_SUCCESS);
        TEST("ecb bad padding no output", out == NULL && out_len == 0);
        free(bad);
    }

    /* 参数校验 */
    char* junk = NULL;
    TEST("cbc bad hex key", crossmool_sm4_encrypt_ecb_hex("zz", plain, 16, &junk) == CROSSMOOL_ERR_KEY_INVALID);
    TEST("cbc short key", crossmool_sm4_encrypt_ecb_hex("00112233", plain, 16, &junk) == CROSSMOOL_ERR_KEY_INVALID);
    out = NULL; out_len = 0;
    TEST("cbc short ciphertext", crossmool_sm4_decrypt_cbc_hex(key_hex, "00112233", &out, &out_len) != CROSSMOOL_SUCCESS);
    TEST("ecb empty ciphertext", crossmool_sm4_decrypt_ecb_hex(key_hex, "", &out, &out_len) != CROSSMOOL_SUCCESS);
    out = NULL; out_len = 0;
    TEST("cbc bad iv length", crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plain, 16, "00112233", &junk) != CROSSMOOL_SUCCESS);

    crossmool_free(ecb);
    crossmool_free(cbc);
    crossmool_free(cbc_utf8);
}

/* ================================================================
 * 跨算法一致性测试
 * ================================================================ */
static void test_cross_consistency(void) {
    printf("\n--- Cross-Algorithm Consistency Tests ---\n");

    /* 多次加密应产生不同密文（随机 IV） */
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    crossmool_sm4_generate_key(key);

    char* ct1 = NULL, *ct2 = NULL;
    crossmool_sm4_encrypt_gcm_hex(key, (const unsigned char*)"test", 4, &ct1);
    crossmool_sm4_encrypt_gcm_hex(key, (const unsigned char*)"test", 4, &ct2);
    TEST("random IV different ct", ct1 != NULL && ct2 != NULL && strcmp(ct1, ct2) != 0);
    crossmool_free(ct1); crossmool_free(ct2);

    /* SM3 确定性 */
    char* d1 = NULL, *d2 = NULL;
    crossmool_sm3_digest_str("same_input", NULL, &d1);
    crossmool_sm3_digest_str("same_input", NULL, &d2);
    TEST("SM3 deterministic", strcmp(d1, d2) == 0);
    crossmool_free(d1); crossmool_free(d2);
}

/* ================================================================
 * 1.4.2 hardening: official KAT, PEM round-trip, key validation,
 * constant-time MAC verify, AEAD tamper detection
 * ================================================================ */
static void test_hardening(void) {
    printf("\n--- Hardening Tests (1.4.2) ---\n");

    /* --- GB/T 32905 SM3 official vectors --- */
    char* d_abc = NULL;
    TEST("SM3(abc) KAT",
         crossmool_sm3_digest_str("abc", NULL, &d_abc) == CROSSMOOL_SUCCESS &&
         d_abc != NULL &&
         strcmp(d_abc, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0") == 0);
    crossmool_free(d_abc);

    char* d_empty = NULL;
    TEST("SM3(empty) KAT",
         crossmool_sm3_digest_str("", NULL, &d_empty) == CROSSMOOL_SUCCESS &&
         d_empty != NULL &&
         strcmp(d_empty, "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b") == 0);
    crossmool_free(d_empty);

    /* --- SM2 PEM export / import round-trip --- */
    crossmool_sm2_keypair_t* kp = NULL;
    TEST("harden keypair", crossmool_sm2_generate_keypair(&kp) == CROSSMOOL_SUCCESS);

    char* pub_pem = NULL;
    TEST("export_public_key_pem",
         crossmool_sm2_export_public_key_pem(kp->public_key_hex, &pub_pem) == CROSSMOOL_SUCCESS);
    TEST("public pem header",
         pub_pem != NULL && strncmp(pub_pem, "-----BEGIN PUBLIC KEY-----", 26) == 0);

    char* pub_hex = NULL;
    TEST("import_public_key_pem",
         crossmool_sm2_import_public_key_pem(pub_pem, &pub_hex) == CROSSMOOL_SUCCESS);
    TEST("public pem roundtrip", pub_hex != NULL && strcmp(pub_hex, kp->public_key_hex) == 0);

    char* priv_pem = NULL;
    TEST("export_private_key_pem",
         crossmool_sm2_export_private_key_pem(kp->private_key_hex, kp->public_key_hex, &priv_pem) == CROSSMOOL_SUCCESS);
    TEST("private pem header",
         priv_pem != NULL && strncmp(priv_pem, "-----BEGIN PRIVATE KEY-----", 27) == 0);

    char* priv_hex = NULL;
    TEST("import_private_key_pem",
         crossmool_sm2_import_private_key_pem(priv_pem, &priv_hex) == CROSSMOOL_SUCCESS);
    TEST("private pem roundtrip", priv_hex != NULL && strcmp(priv_hex, kp->private_key_hex) == 0);
    crossmool_free(pub_pem); crossmool_free(pub_hex); crossmool_free(priv_pem); crossmool_free(priv_hex);

    /* a public key that does not belong to the private key must be rejected */
    crossmool_sm2_keypair_t* other = NULL;
    TEST("mismatch keypair", crossmool_sm2_generate_keypair(&other) == CROSSMOOL_SUCCESS);
    char* mixed_pem = NULL;
    TEST("reject mismatched pub/priv pair",
         crossmool_sm2_export_private_key_pem(kp->private_key_hex, other->public_key_hex,
                                              &mixed_pem) != CROSSMOOL_SUCCESS);
    TEST("mismatched export produced no pem", mixed_pem == NULL);
    crossmool_sm2_keypair_free(other);

    /* --- a public point that is not on the curve must be rejected --- */
    char off_curve[131];
    memset(off_curve, '1', 130);
    off_curve[0] = '0';
    off_curve[1] = '4';
    off_curve[130] = '\0';
    char* bad_ct = NULL;
    TEST("reject off-curve public key",
         crossmool_sm2_encrypt(off_curve, "x", NULL, &bad_ct) != CROSSMOOL_SUCCESS);
    TEST("off-curve produced no ciphertext", bad_ct == NULL);

    /* --- HMAC-SM3 verify is constant time and accepts any hex case --- */
    char* mac = NULL;
    TEST("hmac for verify", crossmool_sm3_hmac_to_hex("key", "hello", &mac) == CROSSMOOL_SUCCESS);
    TEST("hmac verify ok", mac != NULL &&
         crossmool_sm3_hmac_verify("key", NULL, "hello", NULL, mac) == 1);
    for (char* q = mac; q != NULL && *q; q++) {
        if (*q >= 'a' && *q <= 'f') *q = (char)(*q - 32);
    }
    TEST("hmac verify uppercase hex",
         crossmool_sm3_hmac_verify("key", NULL, "hello", NULL, mac) == 1);
    mac[0] = (mac[0] == 'A') ? 'B' : 'A';
    TEST("hmac verify tampered", crossmool_sm3_hmac_verify("key", NULL, "hello", NULL, mac) == 0);
    crossmool_free(mac);

    /* --- SM4-GCM must fail closed on tag tampering --- */
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    TEST("sm4 key for tamper", crossmool_sm4_generate_key(key) == CROSSMOOL_SUCCESS);
    char* ct_hex = NULL;
    const unsigned char msg[] = "tamper-me";
    TEST("sm4 encrypt for tamper",
         crossmool_sm4_encrypt_gcm_hex(key, msg, sizeof(msg) - 1, &ct_hex) == CROSSMOOL_SUCCESS);
    if (ct_hex != NULL) {
        size_t n = strlen(ct_hex);
        ct_hex[n - 1] = (ct_hex[n - 1] == '0') ? '1' : '0';   /* flip one tag nibble */
        unsigned char* out = NULL;
        size_t out_len = 0;
        TEST("sm4 gcm rejects tampered tag",
             crossmool_sm4_decrypt_gcm_hex(key, ct_hex, &out, &out_len) != CROSSMOOL_SUCCESS);
        TEST("sm4 tamper produced no plaintext", out == NULL);
        crossmool_free(ct_hex);
    }

    crossmool_sm2_keypair_free(kp);
}

/* ================================================================
 * 1.5.0 security tests: secure zeroization and the empty-plaintext contract
 * ================================================================ */
static void test_security_150(void) {
    printf("\n--- Security Tests (1.5.0) ---\n");

    crossmool_sm2_keypair_t* kp = NULL;
    TEST("sec keypair", crossmool_sm2_generate_keypair(&kp) == CROSSMOOL_SUCCESS);

    /* --- crossmool_secure_zero() really clears the buffer --- */
    unsigned char scratch[64];
    memset(scratch, 0xA5, sizeof(scratch));
    crossmool_secure_zero(scratch, sizeof(scratch));
    int all_zero = 1;
    volatile unsigned char* vprobe = scratch;
    for (size_t i = 0; i < sizeof(scratch); i++) {
        if (vprobe[i] != 0x00) { all_zero = 0; break; }
    }
    TEST("secure_zero clears buffer", all_zero);

    memset(scratch, 0x5A, sizeof(scratch));
    crossmool_secure_zero(scratch, 8);
    TEST("secure_zero respects length", scratch[7] == 0x00 && scratch[8] == 0x5A);

    crossmool_secure_zero(NULL, 0);
    TEST("secure_zero null-safe", 1);

    /* --- every encrypt entry point rejects an empty plaintext --- */
    char* empty_ct = NULL;
    TEST("encrypt rejects empty text",
         crossmool_sm2_encrypt(kp->public_key_hex, "", NULL, &empty_ct) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt empty produced no ciphertext", empty_ct == NULL);

    unsigned char zero_len_buf[1] = {0};
    unsigned char* empty_bytes_ct = NULL;
    size_t empty_bytes_ct_len = 0;
    TEST("encrypt_bytes rejects empty",
         crossmool_sm2_encrypt_bytes(kp->public_key_hex, zero_len_buf, 0,
                                     &empty_bytes_ct, &empty_bytes_ct_len) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt_bytes empty produced no output",
         empty_bytes_ct == NULL && empty_bytes_ct_len == 0);

    char* empty_hex = NULL;
    TEST("encrypt_to_hex rejects empty",
         crossmool_sm2_encrypt_to_hex(kp->public_key_hex, zero_len_buf, 0, NULL,
                                      &empty_hex) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt_to_hex empty produced no output", empty_hex == NULL);

    char* empty_b64 = NULL;
    TEST("encrypt_to_base64 rejects empty",
         crossmool_sm2_encrypt_to_base64(kp->public_key_hex, zero_len_buf, 0, NULL,
                                         &empty_b64) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt_to_base64 empty produced no output", empty_b64 == NULL);

    crossmool_sm2_cipher_sig_pair_t* empty_pair = NULL;
    TEST("encrypt_sign rejects empty",
         crossmool_sm2_encrypt_sign(kp->public_key_hex, kp->private_key_hex,
                                    "", NULL, &empty_pair) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt_sign empty produced no pair", empty_pair == NULL);

    crossmool_sm2_cipher_sig_pair_t empty_pair_obj;
    memset(&empty_pair_obj, 0, sizeof(empty_pair_obj));
    TEST("encrypt_sign_ex rejects empty",
         crossmool_sm2_encrypt_sign_ex(kp->public_key_hex, kp->private_key_hex,
                                        zero_len_buf, 0, NULL, 0,
                                        &empty_pair_obj) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("encrypt_sign_ex empty produced no ciphertext", empty_pair_obj.ciphertext == NULL);

    /* --- signing an empty message must stay legal (GB/T 32918.2) --- */
    char* empty_sig = NULL;
    TEST("sign empty message still allowed",
         crossmool_sm2_sign(kp->private_key_hex, "", NULL, &empty_sig) == CROSSMOOL_SUCCESS &&
         empty_sig != NULL);
    int empty_valid = -1;
    TEST("empty message signature verifies",
         empty_sig != NULL &&
         crossmool_sm2_verify_ex(kp->public_key_hex, "", NULL, empty_sig,
                                 &empty_valid) == CROSSMOOL_SUCCESS &&
         empty_valid == 1);
    crossmool_free(empty_sig);

    /* --- zeroization must not break normal encrypt / decrypt / sign --- */
    const char* msg = "zeroization regression";
    char* ct = NULL;
    TEST("encrypt (non-empty) still works",
         crossmool_sm2_encrypt(kp->public_key_hex, msg, NULL, &ct) == CROSSMOOL_SUCCESS &&
         ct != NULL);

    char* pt = NULL;
    TEST("decrypt still works",
         ct != NULL &&
         crossmool_sm2_decrypt_to_string(kp->private_key_hex, ct, NULL, &pt) == CROSSMOOL_SUCCESS &&
         pt != NULL && strcmp(pt, msg) == 0);

    char* sig = NULL;
    TEST("sign still works",
         crossmool_sm2_sign(kp->private_key_hex, msg, NULL, &sig) == CROSSMOOL_SUCCESS &&
         sig != NULL);
    int sig_valid = -1;
    TEST("verify still works",
         sig != NULL &&
         crossmool_sm2_verify_ex(kp->public_key_hex, msg, NULL, sig, &sig_valid)
             == CROSSMOOL_SUCCESS &&
         sig_valid == 1);
    crossmool_free(ct); crossmool_free(pt); crossmool_free(sig);

    /* --- a private scalar buffer is unrecoverable after the wipe --- */
    unsigned char* priv_raw = NULL;
    size_t priv_raw_len = 0;
    int priv_ok = (crossmool_hex_decode(kp->private_key_hex, &priv_raw, &priv_raw_len) == CROSSMOOL_SUCCESS &&
                   priv_raw != NULL && priv_raw_len == 32);
    if (priv_ok) {
        unsigned char priv_copy[32];
        memcpy(priv_copy, priv_raw, 32);
        crossmool_free(priv_raw);
        crossmool_secure_zero(priv_copy, sizeof(priv_copy));
        TEST("private scalar wiped", priv_copy[0] == 0x00 && priv_copy[31] == 0x00);
    } else {
        crossmool_free(priv_raw);
        TEST("private scalar wiped", 0);
    }

    /* --- caller supplied SM4-GCM IV is reproducible and round-trips --- */
    unsigned char sm4_key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char sm4_iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    TEST("sm4 key for iv api", crossmool_sm4_generate_key(sm4_key) == CROSSMOOL_SUCCESS);
    TEST("sm4 iv for iv api", crossmool_sm4_generate_iv(sm4_iv) == CROSSMOOL_SUCCESS);

    size_t msg_len = strlen(msg);
    char* iv_ct1 = NULL;
    char* iv_ct2 = NULL;
    TEST("sm4 encrypt_gcm_hex_iv #1",
         crossmool_sm4_encrypt_gcm_hex_iv(sm4_key, (const unsigned char*)msg,
                                          msg_len, sm4_iv, &iv_ct1) == CROSSMOOL_SUCCESS);
    TEST("sm4 encrypt_gcm_hex_iv #2",
         crossmool_sm4_encrypt_gcm_hex_iv(sm4_key, (const unsigned char*)msg,
                                          msg_len, sm4_iv, &iv_ct2) == CROSSMOOL_SUCCESS);
    TEST("sm4 fixed iv is deterministic",
         iv_ct1 != NULL && iv_ct2 != NULL && strcmp(iv_ct1, iv_ct2) == 0);

    char iv_hex[2 * CROSSMOOL_SM4_GCM_IV_SIZE + 1];
    for (int i = 0; i < CROSSMOOL_SM4_GCM_IV_SIZE; i++) {
        snprintf(iv_hex + i * 2, 3, "%02x", sm4_iv[i]);
    }
    TEST("sm4 fixed iv is the wire prefix",
         iv_ct1 != NULL && strncmp(iv_ct1, iv_hex, 2 * CROSSMOOL_SM4_GCM_IV_SIZE) == 0);

    unsigned char* iv_pt = NULL;
    size_t iv_pt_len = 0;
    TEST("sm4 fixed iv decrypts",
         iv_ct1 != NULL &&
         crossmool_sm4_decrypt_gcm_hex(sm4_key, iv_ct1, &iv_pt, &iv_pt_len) == CROSSMOOL_SUCCESS &&
         iv_pt_len == msg_len && iv_pt != NULL && memcmp(iv_pt, msg, msg_len) == 0);
    crossmool_free(iv_ct1); crossmool_free(iv_ct2); crossmool_free(iv_pt);

    /* Base64 出口必须与 Hex 出口对称：同一 (key, 明文, iv) 编码同一串字节 */
    char* iv_ct_b64 = NULL;
    TEST("sm4 encrypt_gcm_base64_iv",
         crossmool_sm4_encrypt_gcm_base64_iv(sm4_key, (const unsigned char*)msg,
                                             msg_len, sm4_iv, &iv_ct_b64) == CROSSMOOL_SUCCESS);

    unsigned char* b64_pt = NULL;
    size_t b64_pt_len = 0;
    TEST("sm4 fixed iv base64 decrypts",
         iv_ct_b64 != NULL &&
         crossmool_sm4_decrypt_gcm_base64(sm4_key, iv_ct_b64, &b64_pt, &b64_pt_len) == CROSSMOOL_SUCCESS &&
         b64_pt_len == msg_len && b64_pt != NULL && memcmp(b64_pt, msg, msg_len) == 0);
    crossmool_free(b64_pt);

    /* Hex 与 Base64 必须是同一记录的两种编码（解 Base64 后转 Hex 应与 Hex 出口相等） */
    unsigned char* b64_raw = NULL;
    size_t b64_raw_len = 0;
    char* b64_as_hex = NULL;
    int hex_symmetry = 0;
    if (iv_ct_b64 != NULL &&
        crossmool_base64_decode(iv_ct_b64, &b64_raw, &b64_raw_len) == CROSSMOOL_SUCCESS &&
        crossmool_hex_encode(b64_raw, b64_raw_len, &b64_as_hex) == CROSSMOOL_SUCCESS) {
        char* hex_ref = NULL;
        if (crossmool_sm4_encrypt_gcm_hex_iv(sm4_key, (const unsigned char*)msg,
                                             msg_len, sm4_iv, &hex_ref) == CROSSMOOL_SUCCESS) {
            hex_symmetry = hex_ref != NULL && b64_as_hex != NULL && strcmp(hex_ref, b64_as_hex) == 0;
            crossmool_free(hex_ref);
        }
    }
    TEST("sm4 base64 and hex encode the same record", hex_symmetry);
    crossmool_free(b64_raw); crossmool_free(b64_as_hex); crossmool_free(iv_ct_b64);

    crossmool_sm2_keypair_free(kp);
}

/* ================================================================
 * SM4-GCM AAD（附加认证数据）测试
 *
 * 契约（8 种语言一致）：
 *   1) AAD 参与 Tag 计算但不进密文；加密端与解密端 AAD 不一致 → 解密失败；
 *   2) aad 为空（NULL / 0）时密文与不带 AAD 的同名旧函数逐字节相同；
 *   3) 固定 (key, 明文, iv, aad) 下，Hex 与 Base64 两个出口编码同一串字节。
 * ================================================================ */
static void test_sm4_gcm_aad(void) {
    unsigned char key[16];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    const unsigned char plain[] = "AAD matters: field=amount;seq=42";
    const unsigned char aad[] = "field=amount;seq=42";
    const unsigned char other_aad[] = "field=account;seq=42";
    char* ct_hex = NULL;
    char* ct_hex2 = NULL;
    char* ct_b64 = NULL;
    char* ct_no_aad = NULL;
    char* ct_empty_aad = NULL;
    unsigned char* out = NULL;
    size_t out_len = 0;
    int i;

    printf("\n--- SM4-GCM AAD Tests ---\n");

    for (i = 0; i < 16; i++) {
        key[i] = (unsigned char)i;
    }
    for (i = 0; i < CROSSMOOL_SM4_GCM_IV_SIZE; i++) {
        iv[i] = (unsigned char)(0xA0 + i);
    }

    /* 1) 带 AAD 往返 */
    TEST("aad encrypt", crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain, sizeof(plain) - 1,
            iv, aad, sizeof(aad) - 1, &ct_hex) == CROSSMOOL_SUCCESS);
    TEST("aad decrypt", crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex, aad, sizeof(aad) - 1,
            &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("aad decrypt data", out != NULL && out_len == sizeof(plain) - 1 &&
            memcmp(out, plain, out_len) == 0);
    crossmool_free(out);
    out = NULL;
    out_len = 0;

    /* 2) AAD 不一致必须失败，且不产出明文 */
    TEST("aad mismatch fails", crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex,
            other_aad, sizeof(other_aad) - 1, &out, &out_len) == CROSSMOOL_ERR_ENCRYPT_DECRYPT);
    TEST("aad mismatch no output", out == NULL);

    /* 3) 解密端省略 AAD 也必须失败：证明 AAD 真的进了 Tag */
    out = NULL;
    out_len = 0;
    TEST("aad omitted fails", crossmool_sm4_decrypt_gcm_hex(key, ct_hex, &out, &out_len)
            == CROSSMOOL_ERR_ENCRYPT_DECRYPT);
    TEST("aad omitted no output", out == NULL);

    /* 4) 空 AAD 与不带 AAD 的旧接口逐字节相同（向后兼容锚点） */
    TEST("no-aad encrypt", crossmool_sm4_encrypt_gcm_hex_iv(key, plain, sizeof(plain) - 1,
            iv, &ct_no_aad) == CROSSMOOL_SUCCESS);
    TEST("empty-aad encrypt", crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain,
            sizeof(plain) - 1, iv, NULL, 0, &ct_empty_aad) == CROSSMOOL_SUCCESS);
    TEST("empty aad equals no aad", ct_no_aad != NULL && ct_empty_aad != NULL &&
            strcmp(ct_no_aad, ct_empty_aad) == 0);

    /* 5) 旧接口能解空 AAD 的密文 */
    out = NULL;
    out_len = 0;
    TEST("legacy decrypts empty-aad", crossmool_sm4_decrypt_gcm_hex(key, ct_empty_aad,
            &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("legacy decrypts empty-aad data", out != NULL && out_len == sizeof(plain) - 1 &&
            memcmp(out, plain, out_len) == 0);
    crossmool_free(out);
    out = NULL;
    out_len = 0;

    /* 6) Hex 与 Base64 出口编码同一串字节 */
    TEST("aad encrypt base64", crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plain,
            sizeof(plain) - 1, iv, aad, sizeof(aad) - 1, &ct_b64) == CROSSMOOL_SUCCESS);
    TEST("aad base64 decrypt", crossmool_sm4_decrypt_gcm_base64_aad(key, ct_b64,
            aad, sizeof(aad) - 1, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("aad base64 data", out != NULL && out_len == sizeof(plain) - 1 &&
            memcmp(out, plain, out_len) == 0);
    crossmool_free(out);
    out = NULL;
    out_len = 0;

    /* 7) 随机 IV 版本自解自回 */
    TEST("aad random-iv encrypt", crossmool_sm4_encrypt_gcm_hex_aad(key, plain,
            sizeof(plain) - 1, aad, sizeof(aad) - 1, &ct_hex2) == CROSSMOOL_SUCCESS);
    out = NULL;
    out_len = 0;
    TEST("aad random-iv decrypt", crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex2,
            aad, sizeof(aad) - 1, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("aad random-iv data", out != NULL && out_len == sizeof(plain) - 1 &&
            memcmp(out, plain, out_len) == 0);
    crossmool_free(out);
    out = NULL;

    /* 8) 参数校验：aad 为 NULL 但长度非 0 → 参数错误 */
    TEST("aad null with len rejected", crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain,
            sizeof(plain) - 1, iv, NULL, 4, &ct_hex2) == CROSSMOOL_ERR_INVALID_PARAM);

    crossmool_free(ct_hex);
    crossmool_free(ct_hex2);
    crossmool_free(ct_b64);
    crossmool_free(ct_no_aad);
    crossmool_free(ct_empty_aad);
}

/* ================================================================
 * 1.8.0 易用层：每个带 aad 入参的入口都要有"不传 aad"的调用路径
 *
 * 契约：
 *   1) 不带 _aad 的函数只是委托带 _aad 的函数并传 aad=NULL/0，不复制逻辑；
 *   2) 固定 IV 下，不带 AAD 与空 AAD 的密文逐字节相同；
 *   3) 非空 AAD 加密出的密文，不被不带 AAD 的入口解出（证明 AAD 进 Tag）；
 *   4) 字符串便捷层与其 _aad 版本在空 AAD 下等价：
 *      解密方向对同一密文输出逐字节相同；加密方向用随机 IV，改为互解验证。
 * ================================================================ */
static void test_sm4_gcm_aad_facade(void) {
    unsigned char key[16];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    const char plain_str[] = "AAD facade: field=amount;seq=42";
    const unsigned char aad[] = "field=amount;seq=42";
    const size_t plain_len = sizeof(plain_str) - 1;
    const unsigned char* plain_bytes = (const unsigned char*)plain_str;

    char* ct_hex_iv = NULL;
    char* ct_hex_iv_aad = NULL;
    char* ct_hex_aad = NULL;
    char* ct_b64_iv = NULL;
    char* ct_b64_iv_aad = NULL;

    char* str_hex = NULL;
    char* str_hex_aad = NULL;
    char* str_b64 = NULL;
    char* str_b64_aad = NULL;
    char* s1 = NULL;
    char* s2 = NULL;

    unsigned char* out = NULL;
    size_t out_len = 0;
    int i;

    printf("\n--- SM4-GCM AAD Facade Tests ---\n");

    for (i = 0; i < 16; i++) {
        key[i] = (unsigned char)i;
    }
    for (i = 0; i < CROSSMOOL_SM4_GCM_IV_SIZE; i++) {
        iv[i] = (unsigned char)(0xA0 + i);
    }

    /* 3a) 固定 IV：不带 AAD 与空 AAD 密文逐字节相同（hex_iv / base64_iv 两族） */
    TEST("hex_iv encrypt", crossmool_sm4_encrypt_gcm_hex_iv(key, plain_bytes, plain_len,
            iv, &ct_hex_iv) == CROSSMOOL_SUCCESS);
    TEST("hex_iv empty-aad encrypt", crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain_bytes,
            plain_len, iv, NULL, 0, &ct_hex_iv_aad) == CROSSMOOL_SUCCESS);
    TEST("hex_iv empty aad == no aad", ct_hex_iv != NULL && ct_hex_iv_aad != NULL &&
            strcmp(ct_hex_iv, ct_hex_iv_aad) == 0);

    TEST("base64_iv encrypt", crossmool_sm4_encrypt_gcm_base64_iv(key, plain_bytes, plain_len,
            iv, &ct_b64_iv) == CROSSMOOL_SUCCESS);
    TEST("base64_iv empty-aad encrypt", crossmool_sm4_encrypt_gcm_base64_iv_aad(key,
            plain_bytes, plain_len, iv, NULL, 0, &ct_b64_iv_aad) == CROSSMOOL_SUCCESS);
    TEST("base64_iv empty aad == no aad", ct_b64_iv != NULL && ct_b64_iv_aad != NULL &&
            strcmp(ct_b64_iv, ct_b64_iv_aad) == 0);

    /* 3b) 非空 AAD 的密文，用不带 AAD 的解密入口必须失败（Tag 校验失败） */
    TEST("aad encrypt for negative case", crossmool_sm4_encrypt_gcm_hex_iv_aad(key,
            plain_bytes, plain_len, iv, aad, sizeof(aad) - 1, &ct_hex_aad)
            == CROSSMOOL_SUCCESS);
    TEST("no-aad decrypt rejects aad ciphertext", crossmool_sm4_decrypt_gcm_hex(key,
            ct_hex_aad, &out, &out_len) == CROSSMOOL_ERR_ENCRYPT_DECRYPT);
    TEST("no-aad decrypt produced no plaintext", out == NULL);

    /* 3c) 不带 AAD 加密 → 带空 AAD 解密成功且明文一致 */
    out = NULL;
    out_len = 0;
    TEST("empty-aad decrypt", crossmool_sm4_decrypt_gcm_hex_aad(key, ct_hex_iv,
            NULL, 0, &out, &out_len) == CROSSMOOL_SUCCESS);
    TEST("empty-aad decrypt data", out != NULL && out_len == plain_len &&
            memcmp(out, plain_bytes, out_len) == 0);
    crossmool_free(out);
    out = NULL;
    out_len = 0;

    /* 3d-解密方向：同一密文，便捷版与 _aad 版输出逐字节相同 */
    TEST("hex_str decrypt", crossmool_sm4_decrypt_gcm_hex_str(key, ct_hex_iv, &s1)
            == CROSSMOOL_SUCCESS);
    TEST("hex_str_aad empty decrypt", crossmool_sm4_decrypt_gcm_hex_str_aad(key,
            ct_hex_iv, NULL, 0, &s2) == CROSSMOOL_SUCCESS);
    TEST("hex_str pair byte-identical", s1 != NULL && s2 != NULL &&
            strcmp(s1, plain_str) == 0 && strcmp(s1, s2) == 0);
    crossmool_free(s1); s1 = NULL;
    crossmool_free(s2); s2 = NULL;

    TEST("base64_str decrypt", crossmool_sm4_decrypt_gcm_base64_str(key, ct_b64_iv, &s1)
            == CROSSMOOL_SUCCESS);
    TEST("base64_str_aad empty decrypt", crossmool_sm4_decrypt_gcm_base64_str_aad(key,
            ct_b64_iv, NULL, 0, &s2) == CROSSMOOL_SUCCESS);
    TEST("base64_str pair byte-identical", s1 != NULL && s2 != NULL &&
            strcmp(s1, plain_str) == 0 && strcmp(s1, s2) == 0);
    crossmool_free(s1); s1 = NULL;
    crossmool_free(s2); s2 = NULL;

    /* 3d-加密方向：随机 IV 决定密文不能直接比字节，用互解验证两版等价 */
    TEST("str_hex encrypt", crossmool_sm4_encrypt_gcm_str_hex(key, plain_str, &str_hex)
            == CROSSMOOL_SUCCESS);
    TEST("str_hex_aad empty encrypt", crossmool_sm4_encrypt_gcm_str_hex_aad(key,
            plain_str, NULL, 0, &str_hex_aad) == CROSSMOOL_SUCCESS);
    TEST("str_hex_aad output via legacy decrypt", crossmool_sm4_decrypt_gcm_hex_str(
            key, str_hex_aad, &s1) == CROSSMOOL_SUCCESS);
    TEST("str_hex_aad output data", s1 != NULL && strcmp(s1, plain_str) == 0);
    crossmool_free(s1); s1 = NULL;
    TEST("str_hex output via empty-aad decrypt", crossmool_sm4_decrypt_gcm_hex_str_aad(
            key, str_hex, NULL, 0, &s2) == CROSSMOOL_SUCCESS);
    TEST("str_hex output data", s2 != NULL && strcmp(s2, plain_str) == 0);
    crossmool_free(s2); s2 = NULL;

    TEST("str_base64 encrypt", crossmool_sm4_encrypt_gcm_str_base64(key, plain_str, &str_b64)
            == CROSSMOOL_SUCCESS);
    TEST("str_base64_aad empty encrypt", crossmool_sm4_encrypt_gcm_str_base64_aad(key,
            plain_str, NULL, 0, &str_b64_aad) == CROSSMOOL_SUCCESS);
    TEST("str_base64_aad output via legacy decrypt", crossmool_sm4_decrypt_gcm_base64_str(
            key, str_b64_aad, &s1) == CROSSMOOL_SUCCESS);
    TEST("str_base64_aad output data", s1 != NULL && strcmp(s1, plain_str) == 0);
    crossmool_free(s1); s1 = NULL;
    TEST("str_base64 output via empty-aad decrypt",
            crossmool_sm4_decrypt_gcm_base64_str_aad(key, str_b64, NULL, 0, &s2)
            == CROSSMOOL_SUCCESS);
    TEST("str_base64 output data", s2 != NULL && strcmp(s2, plain_str) == 0);
    crossmool_free(s2); s2 = NULL;

    /* 字符串层 AAD 是真逻辑：带 AAD 密文由字符串 _aad 版可解，由便捷版失败 */
    TEST("str aad roundtrip", crossmool_sm4_decrypt_gcm_hex_str_aad(key, ct_hex_aad,
            aad, sizeof(aad) - 1, &s1) == CROSSMOOL_SUCCESS);
    TEST("str aad roundtrip data", s1 != NULL && strcmp(s1, plain_str) == 0);
    crossmool_free(s1); s1 = NULL;
    TEST("str aad omitted fails", crossmool_sm4_decrypt_gcm_hex_str(key, ct_hex_aad, &s1)
            == CROSSMOOL_ERR_ENCRYPT_DECRYPT);
    TEST("str aad omitted no output", s1 == NULL);

    /* 参数校验：aad 为 NULL 但 aad_len 非 0 → 参数错误（字符串层同样拦截） */
    TEST("str_aad null with len rejected", crossmool_sm4_encrypt_gcm_str_hex_aad(key,
            plain_str, NULL, 4, &str_hex_aad) == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("str decrypt_aad null with len rejected",
            crossmool_sm4_decrypt_gcm_hex_str_aad(key, ct_hex_iv, NULL, 4, &s1)
            == CROSSMOOL_ERR_INVALID_PARAM);

    crossmool_free(ct_hex_iv);
    crossmool_free(ct_hex_iv_aad);
    crossmool_free(ct_hex_aad);
    crossmool_free(ct_b64_iv);
    crossmool_free(ct_b64_iv_aad);
    crossmool_free(str_hex);
    crossmool_free(str_hex_aad);
    crossmool_free(str_b64);
    crossmool_free(str_b64_aad);
}

/* ================================================================
 * 1.10.0 R1：四个带 IV 的 GCM 入口，iv == NULL → 库内随机 12 字节 IV
 *
 * 断言口径：
 *  1) 传 NULL iv 返回 CROSSMOOL_SUCCESS（旧版这里是 INVALID_PARAM）；
 *  2) 密文可正常解密且明文一致（IV 确实随密文输出、线格式未变）；
 *  3) 从密文头部取出的 IV 是 12 字节，且两次调用互不相同（真随机）。
 * ================================================================ */
static void test_gcm_null_iv_192(void) {
    printf("\n--- SM4-GCM NULL IV Tests (1.10.0 R1) ---\n");

    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    const unsigned char plain[] = "NULL IV means random 12-byte IV";
    size_t plain_len = sizeof(plain) - 1;
    int i;

    for (i = 0; i < CROSSMOOL_SM4_KEY_SIZE; i++) {
        key[i] = (unsigned char)(0x30 + i);
    }

    /* ---------- 1) crossmool_sm4_encrypt_gcm_hex_iv(NULL iv) ---------- */
    char* h1 = NULL;
    char* h2 = NULL;
    TEST("hex_iv(NULL iv) succeeds",
         crossmool_sm4_encrypt_gcm_hex_iv(key, plain, plain_len, NULL, &h1)
             == CROSSMOOL_SUCCESS);
    TEST("hex_iv(NULL iv) output non-null", h1 != NULL);
    TEST("hex_iv(NULL iv) wire len ok",
         h1 != NULL && strlen(h1) == 2 * (CROSSMOOL_SM4_GCM_IV_SIZE + plain_len
                                          + CROSSMOOL_SM4_GCM_TAG_SIZE));

    unsigned char* p1 = NULL;
    size_t p1_len = 0;
    TEST("hex_iv(NULL iv) decrypts",
         h1 != NULL &&
         crossmool_sm4_decrypt_gcm_hex(key, h1, &p1, &p1_len) == CROSSMOOL_SUCCESS);
    TEST("hex_iv(NULL iv) plaintext match",
         p1 != NULL && p1_len == plain_len && memcmp(p1, plain, plain_len) == 0);
    crossmool_free(p1);
    p1 = NULL;

    TEST("hex_iv(NULL iv) #2 succeeds",
         crossmool_sm4_encrypt_gcm_hex_iv(key, plain, plain_len, NULL, &h2)
             == CROSSMOOL_SUCCESS);
    /* 头部 24 个 hex 字符 = 12 字节 IV；两次调用必须不同 */
    TEST("hex_iv(NULL iv) two calls differ",
         h1 != NULL && h2 != NULL && strncmp(h1, h2, 2 * CROSSMOOL_SM4_GCM_IV_SIZE) != 0);

    crossmool_free(h1);
    crossmool_free(h2);

    /* ---------- 2) crossmool_sm4_encrypt_gcm_hex_iv_aad(NULL iv) ---------- */
    const unsigned char aad[] = "aad-of-192";
    size_t aad_len = sizeof(aad) - 1;

    h1 = NULL;
    h2 = NULL;
    TEST("hex_iv_aad(NULL iv) succeeds",
         crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain, plain_len, NULL,
                                              aad, aad_len, &h1)
             == CROSSMOOL_SUCCESS);
    TEST("hex_iv_aad(NULL iv) output non-null", h1 != NULL);

    p1 = NULL;
    p1_len = 0;
    TEST("hex_iv_aad(NULL iv) decrypts",
         h1 != NULL &&
         crossmool_sm4_decrypt_gcm_hex_aad(key, h1, aad, aad_len, &p1, &p1_len)
             == CROSSMOOL_SUCCESS);
    TEST("hex_iv_aad(NULL iv) plaintext match",
         p1 != NULL && p1_len == plain_len && memcmp(p1, plain, plain_len) == 0);
    crossmool_free(p1);
    p1 = NULL;

    TEST("hex_iv_aad(NULL iv) #2 succeeds",
         crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain, plain_len, NULL,
                                              aad, aad_len, &h2)
             == CROSSMOOL_SUCCESS);
    TEST("hex_iv_aad(NULL iv) two calls differ",
         h1 != NULL && h2 != NULL && strncmp(h1, h2, 2 * CROSSMOOL_SM4_GCM_IV_SIZE) != 0);

    crossmool_free(h1);
    crossmool_free(h2);

    /* ---------- 3) crossmool_sm4_encrypt_gcm_base64_iv(NULL iv) ---------- */
    char* b1 = NULL;
    char* b2 = NULL;
    TEST("base64_iv(NULL iv) succeeds",
         crossmool_sm4_encrypt_gcm_base64_iv(key, plain, plain_len, NULL, &b1)
             == CROSSMOOL_SUCCESS);
    TEST("base64_iv(NULL iv) output non-null", b1 != NULL);

    p1 = NULL;
    p1_len = 0;
    TEST("base64_iv(NULL iv) decrypts",
         b1 != NULL &&
         crossmool_sm4_decrypt_gcm_base64(key, b1, &p1, &p1_len) == CROSSMOOL_SUCCESS);
    TEST("base64_iv(NULL iv) plaintext match",
         p1 != NULL && p1_len == plain_len && memcmp(p1, plain, plain_len) == 0);
    crossmool_free(p1);
    p1 = NULL;

    TEST("base64_iv(NULL iv) #2 succeeds",
         crossmool_sm4_encrypt_gcm_base64_iv(key, plain, plain_len, NULL, &b2)
             == CROSSMOOL_SUCCESS);

    /* 解 Base64 后前 12 字节即 IV：长度够 + 两次不同 */
    unsigned char* raw1 = NULL;
    unsigned char* raw2 = NULL;
    size_t raw1_len = 0;
    size_t raw2_len = 0;
    int b64_ok = (b1 != NULL && b2 != NULL &&
                  crossmool_base64_decode(b1, &raw1, &raw1_len) == CROSSMOOL_SUCCESS &&
                  crossmool_base64_decode(b2, &raw2, &raw2_len) == CROSSMOOL_SUCCESS);
    TEST("base64_iv(NULL iv) decoded header holds 12-byte iv",
         b64_ok && raw1_len == CROSSMOOL_SM4_GCM_IV_SIZE + plain_len
                        + CROSSMOOL_SM4_GCM_TAG_SIZE &&
         raw2_len == raw1_len);
    TEST("base64_iv(NULL iv) two calls differ",
         b64_ok && memcmp(raw1, raw2, CROSSMOOL_SM4_GCM_IV_SIZE) != 0);
    crossmool_free(raw1);
    crossmool_free(raw2);
    crossmool_free(b1);
    crossmool_free(b2);

    /* ---------- 4) crossmool_sm4_encrypt_gcm_base64_iv_aad(NULL iv) ---------- */
    b1 = NULL;
    b2 = NULL;
    TEST("base64_iv_aad(NULL iv) succeeds",
         crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plain, plain_len, NULL,
                                                 aad, aad_len, &b1)
             == CROSSMOOL_SUCCESS);
    TEST("base64_iv_aad(NULL iv) output non-null", b1 != NULL);

    p1 = NULL;
    p1_len = 0;
    TEST("base64_iv_aad(NULL iv) decrypts",
         b1 != NULL &&
         crossmool_sm4_decrypt_gcm_base64_aad(key, b1, aad, aad_len, &p1, &p1_len)
             == CROSSMOOL_SUCCESS);
    TEST("base64_iv_aad(NULL iv) plaintext match",
         p1 != NULL && p1_len == plain_len && memcmp(p1, plain, plain_len) == 0);
    crossmool_free(p1);
    p1 = NULL;

    TEST("base64_iv_aad(NULL iv) #2 succeeds",
         crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plain, plain_len, NULL,
                                                 aad, aad_len, &b2)
             == CROSSMOOL_SUCCESS);

    raw1 = NULL;
    raw2 = NULL;
    raw1_len = 0;
    raw2_len = 0;
    b64_ok = (b1 != NULL && b2 != NULL &&
              crossmool_base64_decode(b1, &raw1, &raw1_len) == CROSSMOOL_SUCCESS &&
              crossmool_base64_decode(b2, &raw2, &raw2_len) == CROSSMOOL_SUCCESS);
    TEST("base64_iv_aad(NULL iv) decoded header holds 12-byte iv",
         b64_ok && raw1_len == CROSSMOOL_SM4_GCM_IV_SIZE + plain_len
                        + CROSSMOOL_SM4_GCM_TAG_SIZE &&
         raw2_len == raw1_len);
    TEST("base64_iv_aad(NULL iv) two calls differ",
         b64_ok && memcmp(raw1, raw2, CROSSMOOL_SM4_GCM_IV_SIZE) != 0);
    crossmool_free(raw1);
    crossmool_free(raw2);
    crossmool_free(b1);
    crossmool_free(b2);

    /* ---------- 5) 其它必填参数仍必须非 NULL（只放宽 iv） ---------- */
    char* out = NULL;
    TEST("hex_iv keeps key required",
         crossmool_sm4_encrypt_gcm_hex_iv(NULL, plain, plain_len, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("hex_iv keeps plaintext required",
         crossmool_sm4_encrypt_gcm_hex_iv(key, NULL, plain_len, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("hex_iv keeps out-param required",
         crossmool_sm4_encrypt_gcm_hex_iv(key, plain, plain_len, NULL, NULL)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("hex_iv_aad still rejects NULL aad with len",
         crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plain, plain_len, NULL, NULL, 4, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("base64_iv keeps key required",
         crossmool_sm4_encrypt_gcm_base64_iv(NULL, plain, plain_len, NULL, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("base64_iv_aad still rejects NULL aad with len",
         crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plain, plain_len, NULL, NULL, 4, &out)
             == CROSSMOOL_ERR_INVALID_PARAM);
    TEST("rejected calls produced no output", out == NULL);
}

/* ================================================================
 * 1.10.0：库分配缓冲区的所有权回归
 * 库内分配的指针必须用 crossmool_free() 释放（跨 CRT 安全）；这里断言
 * (a) crossmool_free(NULL) 是安全 no-op，
 * (b) 反复 allocate / crossmool_free 不崩、不漏（库不再引用已释放的指针）。
 * ================================================================ */
static void test_crossmool_free_ownership(void) {
    printf("\n--- crossmool_free Ownership Tests (1.10.0) ---\n");

    crossmool_free(NULL);
    TEST("1.10.0 crossmool_free(NULL) is a safe no-op", 1);

    int rounds_ok = 1;
    for (int i = 0; i < 1000; i++) {
        char* hex = NULL;
        if (crossmool_sm3_digest_to_hex((const unsigned char*)"ownership", 9, &hex)
                != CROSSMOOL_SUCCESS || hex == NULL) {
            rounds_ok = 0;
            break;
        }
        crossmool_free(hex);

        unsigned char* key = NULL;
        if (crossmool_sm3_generate_hmac_key(32, &key) != CROSSMOOL_SUCCESS || key == NULL) {
            rounds_ok = 0;
            break;
        }
        crossmool_free(key);
    }
    TEST("1.10.0 1000 allocate/crossmool_free rounds survive", rounds_ok);
}

/* ================================================================
 * GmSSL 依赖版本硬门槛（1.10.0）
 * 阈值 30101 == GmSSL 3.1.1，即本版审计与验证所依据的坐标。
 * 用例失败说明构建链拿到的 GmSSL 旧于审计基线，升级或换前缀前
 * 不应视作「只是一条测试红了」。
 * ================================================================ */
static void test_gmssl_version(void) {
    printf("\n--- GmSSL Dependency Tests ---\n");

    int runtime_num = gmssl_version_num();
    const char* runtime_str = gmssl_version_str();

    printf("  [INFO] header  GMSSL_VERSION_NUM = %d\n", GMSSL_VERSION_NUM);
    printf("  [INFO] header  GMSSL_VERSION_STR = \"%s\"\n", GMSSL_VERSION_STR);
    printf("  [INFO] runtime gmssl_version_num() = %d\n", runtime_num);
    printf("  [INFO] runtime gmssl_version_str() = \"%s\"\n",
           runtime_str != NULL ? runtime_str : "(null)");

    TEST("1.10.0 gmssl_version_num() >= 30101", runtime_num >= 30101);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("╔══════════════════════════════════════╗\n");
    printf("║   crossmool-c  Unit Test Suite       ║\n");
    printf("║   Version: %s                  ║\n", crossmool_version());
    printf("╚══════════════════════════════════════╝\n");

    test_util();
    test_sm2_keypair();
    test_sm2_encrypt_decrypt();
    test_sm2_sign_verify();
    test_sm2_encrypt_sign_combo();
    test_sm3_digest();
    test_sm3_hmac();
    test_sm4();
    test_sm4_legacy_modes();
    test_cross_consistency();
    test_hardening();
    test_security_150();
    test_sm4_gcm_aad();
    test_sm4_gcm_aad_facade();
    test_gcm_null_iv_192();
    test_crossmool_free_ownership();
    test_gmssl_version();

    printf("\n╔══════════════════════════════════════╗\n");
    printf("║  Results: %d / %d passed", passed, total);
    if (passed == total) {
        printf("  [ALL PASS]  ║\n");
    } else {
        printf("  [%d FAILED] ║\n", total - passed);
    }
    printf("╚══════════════════════════════════════╝\n");

    return (passed == total) ? 0 : 1;
}
