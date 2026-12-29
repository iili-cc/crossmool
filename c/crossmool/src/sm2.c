/* 1.9.2：本文件必须继续实现 crossmool_sm2_verify() / crossmool_sm2_verify_bytes()
 * （它们的原型已标为废弃），因此在这里关闭弃用告警；外部调用方仍会收到告警。 */
#define CROSSMOOL_ALLOW_DEPRECATED
#include "crossmool_sm2.h"
#include "crossmool_util.h"
/* 禁用 GmSSL 的 error_print()/fprintf(stderr) 宏，
 * 避免 DLL 与 EXE 使用不同 CRT 实例时 stderr 为 NULL 导致崩溃 */
#ifdef DEBUG
#undef DEBUG
#endif
#define DEBUG 0
#include <gmssl/sm2.h>
#include <gmssl/sm3.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// SM2 密钥长度
#define SM2_PRIVATE_KEY_SIZE              32
#define SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE  65
#define SM2_SIGNATURE_MAX_SIZE            72

/* Forward declarations for internal helpers used before their definitions.
 * Without them MSVC raises C4013 (implicit declaration) and then assumes an
 * int return type, which is undefined behaviour on x64. */
static int sm2_der_to_raw_c1c3c2(const unsigned char* der, size_t der_len,
                                 unsigned char** raw_out, size_t* raw_len);

/* ====================================================
 * 内部辅助：解码公钥字节 → SM2_POINT
 * 支持：
 *   - 65 字节非压缩格式（04||x||y）
 *   - 64 字节裸格式（x||y）
 *   - X.509 SubjectPublicKeyInfo DER/ASN.1 编码（Java BouncyCastle 默认输出）
 * ==================================================== */
static int decode_public_key_to_point(const char* public_key, SM2_POINT* point)
{
    unsigned char* buf = NULL;
    size_t buf_len = 0;
    int ret;

    if (crossmool_is_hex_string(public_key)) {
        ret = crossmool_hex_decode(public_key, &buf, &buf_len);
    } else {
        ret = crossmool_base64_decode(public_key, &buf, &buf_len);
    }
    if (ret != CROSSMOOL_SUCCESS) return CROSSMOOL_ERR_KEY_INVALID;

    if (buf_len == SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE && buf[0] == 0x04) {
        /* 65 字节非压缩格式：04 || x[32] || y[32] */
        memcpy(point->x, buf + 1, 32);
        memcpy(point->y, buf + 1 + 32, 32);
        free(buf);
        return CROSSMOOL_SUCCESS;
    } else if (buf_len == 64) {
        /* 64 字节裸格式：x[32] || y[32] */
        memcpy(point->x, buf, 32);
        memcpy(point->y, buf + 32, 32);
        free(buf);
        return CROSSMOOL_SUCCESS;
    } else if (buf_len > 65) {
        /* 可能是 X.509 SubjectPublicKeyInfo DER 编码，尝试用 GmSSL 解析 */
        const unsigned char* p = buf;
        size_t len = buf_len;
        SM2_KEY sm2_key;
        memset(&sm2_key, 0, sizeof(sm2_key));
        int gmssl_ret = sm2_public_key_info_from_der(&sm2_key, &p, &len);
        if (gmssl_ret == 1) {
            /* 成功从 X.509 DER 提取公钥点 */
            memcpy(point, &sm2_key.public_key, sizeof(SM2_POINT));
            crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
            free(buf);
            return CROSSMOOL_SUCCESS;
        }
        /* 尝试 ECPrivateKey DER 格式（ECDSA 签名用公钥） */
        p = buf;
        len = buf_len;
        memset(&sm2_key, 0, sizeof(sm2_key));
        gmssl_ret = sm2_private_key_from_der(&sm2_key, &p, &len);
        if (gmssl_ret == 1) {
            memcpy(point, &sm2_key.public_key, sizeof(SM2_POINT));
            crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
            free(buf);
            return CROSSMOOL_SUCCESS;
        }
        crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
        free(buf);
        return CROSSMOOL_ERR_KEY_INVALID;
    } else {
        free(buf);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
}

/* 保留字节数组版本，仅供 keypair_to_hex/base64 使用 */
static int decode_public_key(const char* public_key,
                              unsigned char* out_bytes,
                              size_t* out_len)
{
    unsigned char* buf = NULL;
    size_t buf_len = 0;
    int ret;

    if (crossmool_is_hex_string(public_key)) {
        ret = crossmool_hex_decode(public_key, &buf, &buf_len);
    } else {
        ret = crossmool_base64_decode(public_key, &buf, &buf_len);
    }
    if (ret != CROSSMOOL_SUCCESS) return CROSSMOOL_ERR_KEY_INVALID;
    if (buf_len != SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE) {
        free(buf);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
    memcpy(out_bytes, buf, buf_len);
    *out_len = buf_len;
    free(buf);
    return CROSSMOOL_SUCCESS;
}

static int decode_private_key(const char* private_key,
                               unsigned char* out_bytes,
                               size_t* out_len)
{
    unsigned char* buf = NULL;
    size_t buf_len = 0;
    int ret;

    if (crossmool_is_hex_string(private_key)) {
        ret = crossmool_hex_decode(private_key, &buf, &buf_len);
    } else {
        ret = crossmool_base64_decode(private_key, &buf, &buf_len);
    }
    if (ret != CROSSMOOL_SUCCESS) return CROSSMOOL_ERR_KEY_INVALID;

    if (buf_len == SM2_PRIVATE_KEY_SIZE) {
        /* 32 字节原始私钥 */
        memcpy(out_bytes, buf, buf_len);
        *out_len = buf_len;
        crossmool_secure_zero(buf, buf_len);
        free(buf);
        return CROSSMOOL_SUCCESS;
    } else if (buf_len > 32) {
        /* 可能是 PKCS#8 PrivateKeyInfo DER 编码，尝试用 GmSSL 解析 */
        const unsigned char* p = buf;
        size_t len = buf_len;
        const unsigned char* attrs = NULL;
        size_t attrslen = 0;
        SM2_KEY sm2_key;
        memset(&sm2_key, 0, sizeof(sm2_key));
        int gmssl_ret = sm2_private_key_info_from_der(&sm2_key, &attrs, &attrslen, &p, &len);
        if (gmssl_ret == 1) {
            /* 成功从 PKCS#8 DER 提取私钥（32 字节） */
            memcpy(out_bytes, sm2_key.private_key, SM2_PRIVATE_KEY_SIZE);
            *out_len = SM2_PRIVATE_KEY_SIZE;
            crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
            crossmool_secure_zero(buf, buf_len);
            free(buf);
            return CROSSMOOL_SUCCESS;
        }
        crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
        crossmool_secure_zero(buf, buf_len);
        free(buf);
        return CROSSMOOL_ERR_KEY_INVALID;
    } else {
        crossmool_secure_zero(buf, buf_len);
        free(buf);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
}

/* ====================================================
 * 密钥生成
 * ==================================================== */

int crossmool_sm2_generate_keypair(crossmool_sm2_keypair_t** keypair)
{
    if (keypair == NULL) return CROSSMOOL_ERR_INVALID_PARAM;

    crossmool_sm2_keypair_t* kp =
        (crossmool_sm2_keypair_t*)calloc(1, sizeof(crossmool_sm2_keypair_t));
    if (kp == NULL) return CROSSMOOL_ERR_MEMORY_ALLOC;

    SM2_KEY key;
    if (sm2_key_generate(&key) < 0) {
        free(kp);
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    /* 默认存储 HEX 格式 */
    int ret = crossmool_hex_encode(key.private_key, SM2_PRIVATE_KEY_SIZE,
                                   &kp->private_key);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(&key, sizeof(key));
        free(kp);
        return ret;
    }

    unsigned char pub_bytes[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
    sm2_point_to_uncompressed_octets(&key.public_key, pub_bytes);
    ret = crossmool_hex_encode(pub_bytes, SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE,
                               &kp->public_key);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(&key, sizeof(key));
        free(kp->private_key);
        free(kp);
        return ret;
    }

    /* 同时填充 _hex 字段（复制一份） */
    kp->private_key_hex = crossmool_strdup(kp->private_key);
    kp->public_key_hex  = crossmool_strdup(kp->public_key);
    /* The freshly generated key pair is fully materialised in kp; drop the
     * stack copy including the private scalar. */
    crossmool_secure_zero(&key, sizeof(key));
    if (!kp->private_key_hex || !kp->public_key_hex) {
        crossmool_sm2_keypair_free(kp);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    *keypair = kp;
    return CROSSMOOL_SUCCESS;
}

int crossmool_sm2_keypair_to_hex(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return CROSSMOOL_ERR_INVALID_PARAM;

    /* private_key 字段已存储（可能是 HEX 或 Base64），
       统一解码再重新编码为 HEX */
    unsigned char priv_bytes[SM2_PRIVATE_KEY_SIZE];
    unsigned char pub_bytes[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
    size_t len = 0;
    int ret;

    ret = decode_private_key(keypair->private_key, priv_bytes, &len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = decode_public_key(keypair->public_key, pub_bytes, &len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    if (keypair->private_key_hex) { free(keypair->private_key_hex); keypair->private_key_hex = NULL; }
    if (keypair->public_key_hex)  { free(keypair->public_key_hex);  keypair->public_key_hex  = NULL; }

    ret = crossmool_hex_encode(priv_bytes, SM2_PRIVATE_KEY_SIZE, &keypair->private_key_hex);
    crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_hex_encode(pub_bytes, SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE, &keypair->public_key_hex);
    return ret;
}

int crossmool_sm2_keypair_to_base64(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char priv_bytes[SM2_PRIVATE_KEY_SIZE];
    unsigned char pub_bytes[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
    size_t len = 0;
    int ret;

    ret = decode_private_key(keypair->private_key, priv_bytes, &len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = decode_public_key(keypair->public_key, pub_bytes, &len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    if (keypair->private_key_base64) { free(keypair->private_key_base64); keypair->private_key_base64 = NULL; }
    if (keypair->public_key_base64)  { free(keypair->public_key_base64);  keypair->public_key_base64  = NULL; }

    ret = crossmool_base64_encode(priv_bytes, SM2_PRIVATE_KEY_SIZE, &keypair->private_key_base64);
    crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_base64_encode(pub_bytes, SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE, &keypair->public_key_base64);
    return ret;
}

int crossmool_sm2_generate_keypair_base64(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    SM2_KEY key;
    int ret;
    if (sm2_key_generate(&key) < 0) return CROSSMOOL_ERR_ENCRYPT_DECRYPT;

    ret = crossmool_base64_encode(key.private_key, SM2_PRIVATE_KEY_SIZE, &keypair->private_key);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    unsigned char pub_bytes[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
    sm2_point_to_uncompressed_octets(&key.public_key, pub_bytes);
    ret = crossmool_base64_encode(pub_bytes, SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE, &keypair->public_key);
    if (ret != CROSSMOOL_SUCCESS) {
        free(keypair->private_key); keypair->private_key = NULL;
    }
    crossmool_secure_zero(&key, sizeof(key));
    if (ret == CROSSMOOL_SUCCESS) {
        keypair->private_key_base64 = crossmool_strdup(keypair->private_key);
        keypair->public_key_base64  = crossmool_strdup(keypair->public_key);
        if (!keypair->private_key_base64 || !keypair->public_key_base64) {
            ret = CROSSMOOL_ERR_MEMORY_ALLOC;
        }
    }
    return ret;
}

int crossmool_sm2_generate_keypair_hex(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    SM2_KEY key;
    int ret;
    if (sm2_key_generate(&key) < 0) return CROSSMOOL_ERR_ENCRYPT_DECRYPT;

    ret = crossmool_hex_encode(key.private_key, SM2_PRIVATE_KEY_SIZE, &keypair->private_key);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    unsigned char pub_bytes[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
    sm2_point_to_uncompressed_octets(&key.public_key, pub_bytes);
    ret = crossmool_hex_encode(pub_bytes, SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE, &keypair->public_key);
    if (ret != CROSSMOOL_SUCCESS) {
        free(keypair->private_key); keypair->private_key = NULL;
    }
    crossmool_secure_zero(&key, sizeof(key));
    /* 1.5.1: `_hex` in the function name used to leave `private_key_hex` /
     * `public_key_hex` NULL, so callers had to guess that the payload sits in
     * the unprefixed fields. Fill the view the name promises. */
    if (ret == CROSSMOOL_SUCCESS) {
        keypair->private_key_hex = crossmool_strdup(keypair->private_key);
        keypair->public_key_hex  = crossmool_strdup(keypair->public_key);
        if (!keypair->private_key_hex || !keypair->public_key_hex) {
            ret = CROSSMOOL_ERR_MEMORY_ALLOC;
        }
    }
    return ret;
}

void crossmool_sm2_keypair_free(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return;
    if (keypair->private_key)      { free(keypair->private_key);      keypair->private_key      = NULL; }
    if (keypair->public_key)       { free(keypair->public_key);       keypair->public_key       = NULL; }
    if (keypair->private_key_hex)  { free(keypair->private_key_hex);  keypair->private_key_hex  = NULL; }
    if (keypair->public_key_hex)   { free(keypair->public_key_hex);   keypair->public_key_hex   = NULL; }
    if (keypair->private_key_base64){ free(keypair->private_key_base64); keypair->private_key_base64 = NULL; }
    if (keypair->public_key_base64) { free(keypair->public_key_base64);  keypair->public_key_base64  = NULL; }
    free(keypair);
}

/* ====================================================
 * SM2 加解密核心（自研，直接产出跨语言契约格式）
 *
 * 为什么不调用 GmSSL 的 sm2_encrypt/sm2_decrypt：
 *   GmSSL 把报文封进 SM2_CIPHERTEXT，其 ciphertext_size 是 uint8_t、
 *   并硬性检查 SM2_MAX_PLAINTEXT_SIZE = 255 字节，加解密两侧都会
 *   拒绝 >255 字节的报文；而 Java/C#/Go/JS/Python/Rust 六个实现没有
 *   这个上限。结果就是"语言 1 加密、语言 2 解密"在跨过 255 字节时
 *   直接断掉，且只表现为 -3 加密/解密失败（用户无从判断）。
 *
 * 这里只使用 GmSSL 的曲线运算与 KDF 原语，自己按 GM/T 0003.4 组装：
 *   密文 = 04 || C1x || C1y || C3 || C2
 *   加密：k∈[1,n-1] → C1 = kG → S = k·Pb → t = KDF(x2||y2, klen)
 *         → C2 = M xor t → C3 = SM3(x2 || M || y2)
 *   解密：S = d·C1 → 同法派生 → 先验 C3 再输出明文
 * 附带收益：不再有 RAW→DER→GmSSL 的双转换（那是历史上越界写 bug 的来源）。
 * ==================================================== */
#define SM2_RAW_C3_OFFSET  (1 + 32 + 32)
#define SM2_RAW_C2_OFFSET  (SM2_RAW_C3_OFFSET + 32)
#define SM2_KDF_MAX_RETRY  16

/* SM2 曲线阶 n（SM2P256V1），用于私钥范围校验：1 <= d <= n-1 */
static const unsigned char SM2_ORDER_N[32] = {
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x72, 0x03, 0xDF, 0x6B, 0x21, 0xC6, 0x05, 0x2B,
    0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x23
};

/* 定长时间比较：认证标签比对不允许因内容提前返回 */
static int sm2_ct_equal(const unsigned char* a, const unsigned char* b, size_t len)
{
    unsigned char diff = 0;
    size_t i;
    for (i = 0; i < len; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* GM/T 0003.4 KDF(Z, klen)：全零输出按规范视为失败（调用方重取随机数） */
static int sm2_kdf_derive(const unsigned char z[64], unsigned char* out, size_t out_len)
{
    SM3_KDF_CTX ctx;
    size_t i;
    int nonzero = 0;

    sm3_kdf_init(&ctx, out_len);
    sm3_kdf_update(&ctx, z, 64);
    sm3_kdf_finish(&ctx, out);
    crossmool_secure_zero(&ctx, sizeof(ctx));

    for (i = 0; i < out_len; i++) {
        if (out[i] != 0) { nonzero = 1; break; }
    }
    return nonzero ? 0 : -1;
}

/* 私钥范围校验：1 <= d <= n-1（拒绝 0 与 >= n，与 Java/Python 判定一致） */
/* 合法私钥标量：1 <= d <= n-2（GB/T 32918.1）。
 * 不是形式主义：SM2 签名要用 (1+d)^-1 mod n，d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，
 * 密钥根本签不了名。在入口就拒掉，而不是等签名函数内部炸开。 */
static int sm2_private_scalar_is_valid(const unsigned char d[32])
{
    static const unsigned char SM2_ORDER_N_MINUS_1[32] = {
        0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x72, 0x03, 0xDF, 0x6B, 0x21, 0xC6, 0x05, 0x2B,
        0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x22
    };
    int i;
    int all_zero = 1;
    for (i = 0; i < 32; i++) {
        if (d[i] != 0) { all_zero = 0; break; }
    }
    if (all_zero) return 0;
    return memcmp(d, SM2_ORDER_N_MINUS_1, 32) < 0;
}

static int sm2_encrypt_raw(const SM2_POINT* public_key,
                           const unsigned char* plaintext, size_t plaintext_len,
                           unsigned char** ciphertext, size_t* ciphertext_len)
{
    SM2_BN k;
    unsigned char k_bytes[32];
    SM2_POINT c1;
    SM2_POINT s;
    unsigned char z[64];
    unsigned char* t = NULL;
    unsigned char* out = NULL;
    SM3_CTX sctx;
    size_t i;
    size_t total;
    int attempt;
    int kdf_ok = 0;
    int ret = -1;

    memset(&c1, 0, sizeof(c1));
    memset(&s, 0, sizeof(s));
    memset(k, 0, sizeof(k));

    if (plaintext_len == 0 || plaintext_len > SIZE_MAX - SM2_RAW_C2_OFFSET) return -1;

    t = (unsigned char*)malloc(plaintext_len);
    if (!t) return -1;

    for (attempt = 0; attempt < SM2_KDF_MAX_RETRY; attempt++) {
        if (sm2_fn_rand(k) < 0) goto cleanup;
        if (sm2_bn_is_zero(k)) continue;
        sm2_bn_to_bytes(k, k_bytes);

        if (sm2_point_mul_generator(&c1, k_bytes) < 0) goto cleanup;
        if (sm2_point_mul(&s, k_bytes, public_key) < 0) goto cleanup;
        if (sm2_point_is_at_infinity(&s)) continue; /* 概率可忽略，重取 k */

        memcpy(z, s.x, 32);
        memcpy(z + 32, s.y, 32);
        if (sm2_kdf_derive(z, t, plaintext_len) != 0) continue; /* 全零，重取 k */

        kdf_ok = 1;
        break;
    }
    if (!kdf_ok) goto cleanup;

    total = SM2_RAW_C2_OFFSET + plaintext_len;
    out = (unsigned char*)malloc(total);
    if (!out) goto cleanup;

    out[0] = 0x04;
    memcpy(out + 1, c1.x, 32);
    memcpy(out + 33, c1.y, 32);
    for (i = 0; i < plaintext_len; i++) {
        out[SM2_RAW_C2_OFFSET + i] = (unsigned char)(plaintext[i] ^ t[i]);
    }

    /* C3 = SM3(x2 || M || y2) */
    sm3_init(&sctx);
    sm3_update(&sctx, s.x, 32);
    sm3_update(&sctx, plaintext, plaintext_len);
    sm3_update(&sctx, s.y, 32);
    sm3_finish(&sctx, out + SM2_RAW_C3_OFFSET);
    crossmool_secure_zero(&sctx, sizeof(sctx));

    *ciphertext = out;
    *ciphertext_len = total;
    out = NULL;
    ret = 0;

cleanup:
    if (out) { crossmool_secure_zero(out, SM2_RAW_C2_OFFSET + plaintext_len); free(out); }
    if (t) { crossmool_secure_zero(t, plaintext_len); free(t); }
    crossmool_secure_zero(k, sizeof(k));
    crossmool_secure_zero(k_bytes, sizeof(k_bytes));
    crossmool_secure_zero(&s, sizeof(s));
    crossmool_secure_zero(&c1, sizeof(c1));
    return ret;
}

static int sm2_decrypt_raw(const unsigned char* private_key,
                           const unsigned char* ciphertext, size_t ciphertext_len,
                           unsigned char** plaintext, size_t* plaintext_len)
{
    SM2_POINT c1;
    SM2_POINT s;
    unsigned char z[64];
    unsigned char c3[32];
    unsigned char* t = NULL;
    unsigned char* msg = NULL;
    SM3_CTX sctx;
    size_t msg_len;
    size_t i;
    int ret = -1;

    memset(&c1, 0, sizeof(c1));
    memset(&s, 0, sizeof(s));

    if (ciphertext == NULL || ciphertext_len <= SM2_RAW_C2_OFFSET) return -1;
    if (ciphertext[0] != 0x04) return -1;

    memcpy(c1.x, ciphertext + 1, 32);
    memcpy(c1.y, ciphertext + 33, 32);
    /* C1 必须在曲线上且非无穷远点：否则属于非法密文，直接拒绝 */
    if (sm2_point_is_at_infinity(&c1)) return -1;
    if (sm2_point_is_on_curve(&c1) != 1) return -1;

    if (sm2_point_mul(&s, private_key, &c1) < 0) return -1;
    if (sm2_point_is_at_infinity(&s)) return -1;

    msg_len = ciphertext_len - SM2_RAW_C2_OFFSET;
    t = (unsigned char*)malloc(msg_len);
    msg = (unsigned char*)malloc(msg_len);
    if (!t || !msg) goto cleanup;

    memcpy(z, s.x, 32);
    memcpy(z + 32, s.y, 32);
    if (sm2_kdf_derive(z, t, msg_len) != 0) goto cleanup; /* 全零 → 密文非法 */

    for (i = 0; i < msg_len; i++) {
        msg[i] = (unsigned char)(ciphertext[SM2_RAW_C2_OFFSET + i] ^ t[i]);
    }

    /* 先验 C3 再输出，绝不把未认证的明文交出去 */
    sm3_init(&sctx);
    sm3_update(&sctx, s.x, 32);
    sm3_update(&sctx, msg, msg_len);
    sm3_update(&sctx, s.y, 32);
    sm3_finish(&sctx, c3);
    crossmool_secure_zero(&sctx, sizeof(sctx));

    if (!sm2_ct_equal(c3, ciphertext + SM2_RAW_C3_OFFSET, 32)) goto cleanup;

    *plaintext = msg;
    *plaintext_len = msg_len;
    msg = NULL;
    ret = 0;

cleanup:
    if (msg) { crossmool_secure_zero(msg, msg_len); free(msg); }
    if (t) { crossmool_secure_zero(t, msg_len); free(t); }
    crossmool_secure_zero(&s, sizeof(s));
    crossmool_secure_zero(&c1, sizeof(c1));
    crossmool_secure_zero(c3, sizeof(c3));
    return ret;
}

/* ====================================================
 * 内部核心加密（字节数组输入/输出）
 * ==================================================== */
static int sm2_encrypt_core(const unsigned char* content, size_t content_len,
                             const char* public_key,
                             unsigned char** ciphertext, size_t* ciphertext_len)
{
    SM2_POINT pub;
    int ret;

    if (content_len == 0) {
        /* 跨语言契约：SM2 加密拒绝空明文（所有加密入口都收敛到这里） */
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    memset(&pub, 0, sizeof(pub));
    ret = decode_public_key_to_point(public_key, &pub);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    if (sm2_point_is_at_infinity(&pub) || sm2_point_is_on_curve(&pub) != 1) {
        crossmool_secure_zero(&pub, sizeof(pub));
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    ret = sm2_encrypt_raw(&pub, content, content_len, ciphertext, ciphertext_len);
    crossmool_secure_zero(&pub, sizeof(pub));
    if (ret != 0) return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    return CROSSMOOL_SUCCESS;
}

static const unsigned char* der_read_len(const unsigned char* p,
                                        const unsigned char* end,
                                        size_t* out_len) {
    if (p == NULL || out_len == NULL || p >= end) return NULL;
    unsigned char b = *p++;
    if (b < 0x80) {
        *out_len = b;
        return p;
    }
    size_t n = (size_t)(b & 0x7f);
    if (n == 0 || n > 4 || (size_t)(end - p) < n) return NULL; /* indefinite or overlong */
    size_t v = 0;
    for (size_t i = 0; i < n; i++) v = (v << 8) | (size_t)(*p++);
    *out_len = v;
    return p;
}

/* ====================================================
 * 内部辅助：将 GmSSL 的 DER SEQUENCE 格式密文转换为 RAW C1C3C2 格式
 *
 * GmSSL sm2_encrypt 输出格式:
 *   SM2Cipher ::= SEQUENCE {
 *       XCoordinate  INTEGER,
 *       YCoordinate  INTEGER,
 *       HASH         OCTET STRING SIZE(32),
 *       CipherText   OCTET STRING }
 *
 * 目标输出格式:
 *   04 || x[32] || y[32] || c3[32] || c2[N]
 *
 * FIX-020: 新增函数，解决与 Python/Go/JS/Java/C# 的跨语言兼容性
 * ==================================================== */
static int sm2_der_to_raw_c1c3c2(const unsigned char* der, size_t der_len,
                                  unsigned char** raw_out, size_t* raw_len)
{
    /* 最小长度: SEQUENCE hdr(4) + INTEGER(2) + INTEGER(2+32) + OCT(2+32) + OCT(2+1) */
    if (!der || der_len < 80) return -1;
    if (der[0] != 0x30) return -1; /* 必须是 SEQUENCE */

    const unsigned char* end = der + der_len;

    /* Strict DER walker: every read is bounds checked and lengths come from
     * der_read_len(), so a hostile ciphertext can no longer walk off the buffer
     * (CWE-125). */
    const unsigned char* p = der + 1;
    size_t seq_len = 0;
    p = der_read_len(p, end, &seq_len);
    if (p == NULL || (size_t)(end - p) < seq_len) return -1;

    /* INTEGER XCoordinate */
    size_t xi_len = 0;
    if (p >= end || *p++ != 0x02) return -1;
    p = der_read_len(p, end, &xi_len);
    if (p == NULL || xi_len == 0 || (size_t)(end - p) < xi_len) return -1;
    const unsigned char* xv = p;
    p += xi_len;

    /* INTEGER YCoordinate */
    size_t yi_len = 0;
    if (p >= end || *p++ != 0x02) return -1;
    p = der_read_len(p, end, &yi_len);
    if (p == NULL || yi_len == 0 || (size_t)(end - p) < yi_len) return -1;
    const unsigned char* yv = p;
    p += yi_len;

    /* OCTET STRING c3 (HASH, 32 bytes) */
    size_t c3_len = 0;
    if (p >= end || *p++ != 0x04) return -1;
    p = der_read_len(p, end, &c3_len);
    if (p == NULL || c3_len != 32 || (size_t)(end - p) < c3_len) return -1;
    const unsigned char* c3 = p;
    p += c3_len;

    /* OCTET STRING c2 (CipherText) */
    size_t c2_len = 0;
    if (p >= end || *p++ != 0x04) return -1;
    p = der_read_len(p, end, &c2_len);
    if (p == NULL || (size_t)(end - p) < c2_len) return -1;
    const unsigned char* c2 = p;

    /* Right-align the big-endian integers into 32-byte fields (a leading 0x00
     * pad byte is dropped, anything longer than 32 bytes is invalid). */
    unsigned char x_buf[32] = {0};
    unsigned char y_buf[32] = {0};
    if (xi_len > 32) { xi_len--; xv++; }
    if (yi_len > 32) { yi_len--; yv++; }
    if (xi_len == 0 || xi_len > 32 || yi_len == 0 || yi_len > 32) return -1;
    memcpy(x_buf + (32 - xi_len), xv, xi_len);
    memcpy(y_buf + (32 - yi_len), yv, yi_len);

    /* 组装: 04 + x[32] + y[32] + c3[32] + c2 */
    size_t total = 1 + 32 + 32 + 32 + (size_t)c2_len;
    unsigned char* out = (unsigned char*)malloc(total);
    if (!out) return -1;

    unsigned char* op = out;
    *op++ = 0x04;
    memcpy(op, x_buf, 32); op += 32;
    memcpy(op, y_buf, 32); op += 32;
    memcpy(op, c3, 32); op += 32;
    memcpy(op, c2, c2_len);

    *raw_out = out;
    *raw_len = total;
    return 0;
}

/* ====================================================
 * 内部核心解密
 * 输入两种密文格式：
 *   1. 契约格式 RAW C1C3C2（04||x[32]||y[32]||C3[32]||C2[N]）
 *   2. 历史 GmSSL DER SEQUENCE 格式（30 开头），仅做兼容读入，
 *      先转成 RAW 再走同一套自研解密（因此同样没有 255 字节上限）
 * ==================================================== */
static int sm2_decrypt_core(const char* ciphertext_str, const char* private_key,
                             unsigned char** plaintext, size_t* plaintext_len)
{
    unsigned char priv_bytes[SM2_PRIVATE_KEY_SIZE];
    size_t priv_len = 0;
    unsigned char* ct_bytes = NULL;
    size_t ct_len = 0;
    unsigned char* raw = NULL;
    size_t raw_len = 0;
    int ret;

    memset(priv_bytes, 0, sizeof(priv_bytes));

    ret = decode_private_key(private_key, priv_bytes, &priv_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return ret;
    }

    if (priv_len != SM2_PRIVATE_KEY_SIZE || !sm2_private_scalar_is_valid(priv_bytes)) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    if (crossmool_is_hex_string(ciphertext_str))
        ret = crossmool_hex_decode(ciphertext_str, &ct_bytes, &ct_len);
    else
        ret = crossmool_base64_decode(ciphertext_str, &ct_bytes, &ct_len);

    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    if (ct_len > 0 && ct_bytes[0] == 0x30) {
        /* 历史 DER 格式 → RAW（纯格式转换，不含密码运算） */
        if (sm2_der_to_raw_c1c3c2(ct_bytes, ct_len, &raw, &raw_len) != 0) {
            free(ct_bytes);
            crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
            return CROSSMOOL_ERR_FORMAT_CONVERSION;
        }
        free(ct_bytes);
    } else {
        raw = ct_bytes;
        raw_len = ct_len;
    }

    ret = sm2_decrypt_raw(priv_bytes, raw, raw_len, plaintext, plaintext_len);
    crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
    if (raw) { crossmool_secure_zero(raw, raw_len); free(raw); }
    if (ret != 0) return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    return CROSSMOOL_SUCCESS;
}

/* ====================================================
 * 内部核心签名（使用 SM3-with-ID，与 Java 保持一致）
 * Java 使用的 USER_ID 为 "1234567812345678"
 * ==================================================== */
static int sm2_sign_core(const unsigned char* content, size_t content_len,
                          const char* private_key,
                          unsigned char** signature, size_t* sig_len)
{
    unsigned char priv_bytes[SM2_PRIVATE_KEY_SIZE];
    size_t priv_len = 0;
    SM2_KEY key;
    SM2_SIGN_CTX ctx;
    unsigned char sig_buf[SM2_SIGNATURE_MAX_SIZE];
    size_t sig_buf_len = 0;
    int ret;

    /* 先清零再解码：解码失败时数组不会被写入，未初始化的栈内容不应留在
     * 生命周期里；随后所有返回路径（含失败路径）都必须 secure_zero。 */
    memset(priv_bytes, 0, sizeof(priv_bytes));

    ret = decode_private_key(private_key, priv_bytes, &priv_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return ret;
    }

    /* 签名前必须先卡标量范围：d <= 0 或 d >= n-1 的密钥签不了名（后者 1+d 无逆元），
     * 不能把这种密钥喂给底层的签名计算。 */
    if (priv_len != SM2_PRIVATE_KEY_SIZE || !sm2_private_scalar_is_valid(priv_bytes)) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    if (sm2_key_set_private_key(&key, priv_bytes) < 0) {
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    /* 使用 SM3-with-ID 进行签名，USER_ID 与 Java 保持一致
     * NOTE: an empty message is legal for SM2 (GB/T 32918.2) and must stay so;
     * only encryption rejects empty input in 1.5.0. */
    ret = sm2_sign_init(&ctx, &key, "1234567812345678", 16);
    if (ret < 0) {
        crossmool_secure_zero(&ctx, sizeof(ctx));
        crossmool_secure_zero(&key, sizeof(key));
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_SIGN_VERIFY;
    }

    ret = sm2_sign_update(&ctx, content, content_len);
    if (ret < 0) {
        crossmool_secure_zero(&ctx, sizeof(ctx));
        crossmool_secure_zero(&key, sizeof(key));
        crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
        return CROSSMOOL_ERR_SIGN_VERIFY;
    }

    ret = sm2_sign_finish(&ctx, sig_buf, &sig_buf_len);
    /* sm2_sign_finish() consumes the per-signature context, which holds the
     * derived Z value and the key material. */
    crossmool_secure_zero(&ctx, sizeof(ctx));
    crossmool_secure_zero(&key, sizeof(key));
    crossmool_secure_zero(priv_bytes, sizeof(priv_bytes));
    if (ret < 0) return CROSSMOOL_ERR_SIGN_VERIFY;

    *signature = (unsigned char*)malloc(sig_buf_len);
    if (!*signature) {
        crossmool_secure_zero(sig_buf, sizeof(sig_buf));
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    memcpy(*signature, sig_buf, sig_buf_len);
    *sig_len = sig_buf_len;
    crossmool_secure_zero(sig_buf, sizeof(sig_buf));
    return CROSSMOOL_SUCCESS;
}

/* ====================================================
 * 内部辅助：将 Java DER 编码签名转换为 GmSSL 期望的 r||s 格式
 * Java BouncyCastle 输出：SEQUENCE { INTEGER r, INTEGER s }
 * GmSSL 期望格式：r[32 字节] || s[32 字节]（共 64 字节）
 * ==================================================== */
static int sm2_signature_der_to_raw(const unsigned char* der_sig, size_t der_len,
                                     unsigned char* raw_sig, size_t* raw_len)
{
    const unsigned char* p = der_sig;
    const unsigned char* end = der_sig + der_len;

    /* 解析 SEQUENCE 头 */
    if (p >= end || *p != 0x30) return -1;  /* 不是 DER SEQUENCE */
    p++;

    /* 解析 SEQUENCE 长度 */
    if (p >= end) return -1;
    size_t seq_len = *p;
    if (seq_len & 0x80) {  /* 长格式长度 */
        size_t len_bytes = seq_len & 0x7f;
        if (len_bytes == 0 || p + len_bytes > end) return -1;
        seq_len = 0;
        for (size_t i = 0; i < len_bytes; i++) {
            seq_len = (seq_len << 8) | p[1 + i];
        }
        p += 1 + len_bytes;
    } else {
        p++;
    }

    if (p + seq_len > end) return -1;
    end = p + seq_len;  /* 更新结束位置 */

    /* 解析 INTEGER r */
    if (p >= end || *p != 0x02) return -1;  /* 不是 INTEGER */
    p++;
    if (p >= end) return -1;
    size_t r_len = *p;
    if (r_len & 0x80) {  /* 长格式长度 */
        size_t len_bytes = r_len & 0x7f;
        if (len_bytes == 0 || p + len_bytes > end) return -1;
        r_len = 0;
        for (size_t i = 0; i < len_bytes; i++) {
            r_len = (r_len << 8) | p[1 + i];
        }
        p += 1 + len_bytes;
    } else {
        p++;
    }
    if (p + r_len > end) return -1;

    /* 保存 r 的起始位置 */
    const unsigned char* r_start = p;
    /* 跳过 r 值 */
    p += r_len;
    
    /* 解析 INTEGER s */
    if (p >= end || *p != 0x02) return -1;  /* 不是 INTEGER */
    p++;
    if (p >= end) return -1;
    size_t s_len = *p;
    if (s_len & 0x80) {  /* 长格式长度 */
        size_t len_bytes = s_len & 0x7f;
        if (len_bytes == 0 || p + len_bytes > end) return -1;
        s_len = 0;
        for (size_t i = 0; i < len_bytes; i++) {
            s_len = (s_len << 8) | p[1 + i];
        }
        p += 1 + len_bytes;
    } else {
        p++;
    }
    if (p + s_len > end) return -1;

    /* 将 r 和 s 填充为各 32 字节并拼接 */
    memset(raw_sig, 0, 32);
    memset(raw_sig + 32, 0, 32);
    
    /* 处理 r：跳过前导零（ASN.1 INTEGER 为表示正数可能添加 0x00） */
    size_t r_offset = 0;
    while (r_offset < r_len && r_start[r_offset] == 0x00) {
        r_offset++;
    }
    size_t r_actual_len = r_len - r_offset;
    if (r_actual_len > 32) r_actual_len = 32;
    memcpy(raw_sig + 32 - r_actual_len, r_start + r_offset, r_actual_len);
    
    /* 处理 s：跳过前导零 */
    size_t s_offset = 0;
    while (s_offset < s_len && p[s_offset] == 0x00) {
        s_offset++;
    }
    size_t s_actual_len = s_len - s_offset;
    if (s_actual_len > 32) s_actual_len = 32;
    memcpy(raw_sig + 64 - s_actual_len, p + s_offset, s_actual_len);

    *raw_len = 64;
    return 0;
}

/* ====================================================
 * 内部核心验签（使用 SM3-with-ID，与 Java 保持一致）
 * Java 使用的 USER_ID 为 "1234567812345678"
 * ==================================================== */
static int sm2_verify_core(const unsigned char* content, size_t content_len,
                            const char* signature_str, const char* public_key)
{
    unsigned char* sig_bytes = NULL;
    size_t sig_len = 0;
    SM2_KEY key;
    SM2_POINT tmp_pub;
    SM2_SIGN_CTX ctx;
    int ret;

    memset(&key, 0, sizeof(SM2_KEY));
    memset(&tmp_pub, 0, sizeof(SM2_POINT));
    ret = decode_public_key_to_point(public_key, &tmp_pub);
    if (ret != CROSSMOOL_SUCCESS) return CROSSMOOL_ERR_KEY_INVALID;

    if (crossmool_is_hex_string(signature_str))
        ret = crossmool_hex_decode(signature_str, &sig_bytes, &sig_len);
    else
        ret = crossmool_base64_decode(signature_str, &sig_bytes, &sig_len);

    if (ret != CROSSMOOL_SUCCESS) return CROSSMOOL_ERR_FORMAT_CONVERSION;

    /* 设置公钥（同时验证点是否在曲线上） */
    if (sm2_key_set_public_key(&key, &tmp_pub) < 0) {
        free(sig_bytes);
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    /* 使用 SM3-with-ID 进行验签，USER_ID 与 Java 保持一致 */
    ret = sm2_verify_init(&ctx, &key, "1234567812345678", 16);
    if (ret < 0) {
        free(sig_bytes);
        return CROSSMOOL_ERR_SIGN_VERIFY;
    }

    ret = sm2_verify_update(&ctx, content, content_len);
    if (ret < 0) {
        free(sig_bytes);
        return CROSSMOOL_ERR_SIGN_VERIFY;
    }

    /* GmSSL 的 sm2_verify_finish 期望 DER 格式签名，直接使用 */
    ret = sm2_verify_finish(&ctx, sig_bytes, sig_len);
    free(sig_bytes);

    /* sm2_verify_finish: 1 = success, <= 0 = failure */
    if (ret == 1) return 1;  /* 验签成功 */
    return 0;                 /* 验签失败 */
}

/* ====================================================
 * 公开 API 实现（简化字符串接口）
 * ==================================================== */

int crossmool_sm2_encrypt(
    const char* public_key, const char* content, const char* charset,
    char** ciphertext_hex)
{
    if (!content || !public_key || !ciphertext_hex) return CROSSMOOL_ERR_INVALID_PARAM;

    /* Honour `charset` instead of ignoring it: the old code fed strlen() bytes
     * to SM2, so a UTF-16 or GB2312 plaintext was silently encrypted as if it
     * were UTF-8 and could not be recovered with the documented contract. */
    unsigned char* data = NULL;
    size_t data_len = 0;
    int ret = crossmool_string_to_bytes(content, charset, &data, &data_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    unsigned char* ct = NULL;
    size_t ct_len = 0;
    ret = sm2_encrypt_core(data, data_len, public_key, &ct, &ct_len);
    free(data);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_hex_encode(ct, ct_len, ciphertext_hex);
    free(ct);
    return ret;
}

int crossmool_sm2_decrypt(
    const char* private_key, const char* ciphertext, const char* charset,
    char** plaintext_str)
{
    if (!ciphertext || !private_key || !plaintext_str) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* pt = NULL;
    size_t pt_len = 0;
    int ret = sm2_decrypt_core(ciphertext, private_key, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    ret = crossmool_bytes_to_string(pt, pt_len, charset, plaintext_str);
    free(pt);
    return ret;
}

int crossmool_sm2_sign(
    const char* private_key, const char* content, const char* charset,
    char** signature_hex)
{
    if (!content || !private_key || !signature_hex) return CROSSMOOL_ERR_INVALID_PARAM;

    /* `charset` is part of the signing contract: it decides the exact byte
     * string that gets hashed, so it must not be ignored. */
    unsigned char* data = NULL;
    size_t data_len = 0;
    int ret = crossmool_string_to_bytes(content, charset, &data, &data_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    unsigned char* sig = NULL;
    size_t sig_len = 0;
    ret = sm2_sign_core(data, data_len, private_key, &sig, &sig_len);
    free(data);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_hex_encode(sig, sig_len, signature_hex);
    free(sig);
    return ret;
}

int crossmool_sm2_verify(
    const char* public_key, const char* content, const char* charset,
    const char* signature)
{
    if (!content || !signature || !public_key) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* data = NULL;
    size_t data_len = 0;
    int ret = crossmool_string_to_bytes(content, charset, &data, &data_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    ret = sm2_verify_core(data, data_len, signature, public_key);
    free(data);
    return ret;
}

int crossmool_sm2_verify_ex(
    const char* public_key, const char* content, const char* charset,
    const char* signature, int* signature_valid)
{
    if (!signature_valid) return CROSSMOOL_ERR_INVALID_PARAM;

    *signature_valid = 0;

    int rc = crossmool_sm2_verify(public_key, content, charset, signature);
    if (rc < 0) return rc;             /* 真正的错误：密钥/编码/参数问题 */
    *signature_valid = (rc == 1) ? 1 : 0;
    return CROSSMOOL_SUCCESS;          /* 验签已执行，结果见 *signature_valid */
}

void crossmool_sm2_keypair_cleanup(crossmool_sm2_keypair_t* keypair)
{
    if (keypair == NULL) return;
    if (keypair->private_key)       { free(keypair->private_key);       keypair->private_key       = NULL; }
    if (keypair->public_key)        { free(keypair->public_key);        keypair->public_key        = NULL; }
    if (keypair->private_key_hex)   { free(keypair->private_key_hex);   keypair->private_key_hex   = NULL; }
    if (keypair->public_key_hex)    { free(keypair->public_key_hex);    keypair->public_key_hex    = NULL; }
    if (keypair->private_key_base64){ free(keypair->private_key_base64); keypair->private_key_base64 = NULL; }
    if (keypair->public_key_base64) { free(keypair->public_key_base64);  keypair->public_key_base64  = NULL; }
}

/* ====================================================
 * 字节数组接口
 * ==================================================== */

int crossmool_sm2_encrypt_bytes(
    const char* public_key, const unsigned char* content, size_t content_len,
    unsigned char** ciphertext, size_t* ciphertext_len)
{
    if (!content || !public_key || !ciphertext || !ciphertext_len)
        return CROSSMOOL_ERR_INVALID_PARAM;
    return sm2_encrypt_core(content, content_len, public_key, ciphertext, ciphertext_len);
}

int crossmool_sm2_encrypt_to_hex(
    const char* public_key, const unsigned char* content, size_t content_len,
    const char* charset, char** ciphertext_hex)
{
    /* Byte-oriented interface: `content` is already encoded, so `charset` is
     * informational only and performs no conversion here. */
    (void)charset;
    if (!content || !public_key || !ciphertext_hex) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* ct = NULL; size_t ct_len = 0;
    int ret = sm2_encrypt_core(content, content_len, public_key, &ct, &ct_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_hex_encode(ct, ct_len, ciphertext_hex);
    free(ct);
    return ret;
}

int crossmool_sm2_encrypt_to_base64(
    const char* public_key, const unsigned char* content, size_t content_len,
    const char* charset, char** ciphertext_base64)
{
    /* Byte-oriented interface: `content` is already encoded, so `charset` is
     * informational only and performs no conversion here. */
    (void)charset;
    if (!content || !public_key || !ciphertext_base64) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* ct = NULL; size_t ct_len = 0;
    int ret = sm2_encrypt_core(content, content_len, public_key, &ct, &ct_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_base64_encode(ct, ct_len, ciphertext_base64);
    free(ct);
    return ret;
}

int crossmool_sm2_decrypt_bytes(
    const char* private_key, const char* ciphertext,
    unsigned char** plaintext, size_t* plaintext_len)
{
    if (!ciphertext || !private_key || !plaintext || !plaintext_len)
        return CROSSMOOL_ERR_INVALID_PARAM;
    return sm2_decrypt_core(ciphertext, private_key, plaintext, plaintext_len);
}

int crossmool_sm2_decrypt_to_string(
    const char* private_key, const char* ciphertext, const char* charset,
    char** plaintext_str)
{
    unsigned char* pt = NULL; size_t pt_len = 0;
    int ret = sm2_decrypt_core(ciphertext, private_key, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_bytes_to_string(pt, pt_len, charset, plaintext_str);
    free(pt);
    return ret;
}

int crossmool_sm2_sign_bytes(
    const char* private_key, const unsigned char* content, size_t content_len,
    unsigned char** signature, size_t* signature_len)
{
    if (!content || !private_key || !signature || !signature_len)
        return CROSSMOOL_ERR_INVALID_PARAM;
    return sm2_sign_core(content, content_len, private_key, signature, signature_len);
}

int crossmool_sm2_sign_to_hex(
    const char* private_key, const unsigned char* content, size_t content_len,
    const char* charset, char** signature_hex)
{
    /* Byte-oriented interface: `content` is already encoded, so `charset` is
     * informational only and performs no conversion here. */
    (void)charset;
    if (!content || !private_key || !signature_hex) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* sig = NULL; size_t sig_len = 0;
    int ret = sm2_sign_core(content, content_len, private_key, &sig, &sig_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_hex_encode(sig, sig_len, signature_hex);
    free(sig);
    return ret;
}

int crossmool_sm2_sign_to_base64(
    const char* private_key, const unsigned char* content, size_t content_len,
    const char* charset, char** signature_base64)
{
    /* Byte-oriented interface: `content` is already encoded, so `charset` is
     * informational only and performs no conversion here. */
    (void)charset;
    if (!content || !private_key || !signature_base64) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* sig = NULL; size_t sig_len = 0;
    int ret = sm2_sign_core(content, content_len, private_key, &sig, &sig_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_base64_encode(sig, sig_len, signature_base64);
    free(sig);
    return ret;
}

int crossmool_sm2_verify_bytes(
    const char* public_key, const unsigned char* content, size_t content_len,
    const char* signature)
{
    if (!content || !signature || !public_key) return CROSSMOOL_ERR_INVALID_PARAM;
    return sm2_verify_core(content, content_len, signature, public_key);
}

/* ====================================================
 * 组合接口
 * ==================================================== */

int crossmool_sm2_encrypt_sign(
    const char* enc_public_key, const char* sign_private_key,
    const char* content, const char* charset,
    crossmool_sm2_cipher_sig_pair_t** result)
{
    if (!content || !enc_public_key || !sign_private_key || !result)
        return CROSSMOOL_ERR_INVALID_PARAM;

    /* 1.5.0: empty plaintext is rejected before any output buffer is created. */
    if (content[0] == '\0') return CROSSMOOL_ERR_INVALID_PARAM;

    crossmool_sm2_cipher_sig_pair_t* pair =
        (crossmool_sm2_cipher_sig_pair_t*)calloc(1, sizeof(crossmool_sm2_cipher_sig_pair_t));
    if (!pair) return CROSSMOOL_ERR_MEMORY_ALLOC;

    int ret = crossmool_sm2_encrypt(enc_public_key, content, charset, &pair->ciphertext_hex);
    if (ret != CROSSMOOL_SUCCESS) { free(pair); return ret; }
    pair->ciphertext = crossmool_strdup(pair->ciphertext_hex);

    /* 对密文字符串签名，与 Java SM2Util.encryptSign 一致 */
    ret = crossmool_sm2_sign(sign_private_key, pair->ciphertext_hex, "UTF-8", &pair->signature_hex);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_sm2_cipher_sig_pair_free(pair);
        return ret;
    }
    pair->signature = crossmool_strdup(pair->signature_hex);

    *result = pair;
    return CROSSMOOL_SUCCESS;
}

int crossmool_sm2_verify_decrypt(
    const char* sign_public_key, const char* dec_private_key,
    const char* ciphertext, const char* signature,
    const char* charset, char** plaintext)
{
    if (!ciphertext || !signature || !sign_public_key || !dec_private_key || !plaintext)
        return CROSSMOOL_ERR_INVALID_PARAM;

    /* 先验签：对密文字符串 (UTF-8) 进行验签，与 Java SM2Util.verifyDecrypt 一致 */
    int ret = sm2_verify_core((const unsigned char*)ciphertext, strlen(ciphertext), signature, sign_public_key);
    if (ret != 1) {
        return (ret < 0) ? ret : CROSSMOOL_ERR_SIGN_VERIFY;
    }

    /* 验签成功后再解密 */
    unsigned char* pt = NULL; size_t pt_len = 0;
    ret = sm2_decrypt_core(ciphertext, dec_private_key, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    /* 转换为字符串 */
    ret = crossmool_bytes_to_string(pt, pt_len, charset, plaintext);
    free(pt);
    return ret;
}

int crossmool_sm2_encrypt_sign_ex(
    const char* enc_public_key, const char* sign_private_key,
    const unsigned char* content, size_t content_len, const char* charset,
    int to_base64, crossmool_sm2_cipher_sig_pair_t* result)
{
    if (!content || !enc_public_key || !sign_private_key || !result)
        return CROSSMOOL_ERR_INVALID_PARAM;
    /* Byte-oriented interface: `content` is already encoded, so `charset` is
     * informational only and performs no conversion here. */
    (void)charset;
    /* 1.5.0: empty plaintext is rejected before any output buffer is created. */
    if (content_len == 0) return CROSSMOOL_ERR_INVALID_PARAM;

    int ret;
    if (to_base64) {
        ret = crossmool_sm2_encrypt_to_base64(enc_public_key, content, content_len, charset,
                                               &result->ciphertext);
    } else {
        ret = crossmool_sm2_encrypt_to_hex(enc_public_key, content, content_len, charset,
                                            &result->ciphertext);
    }
    if (ret != CROSSMOOL_SUCCESS) return ret;

    if (to_base64) {
        ret = crossmool_sm2_sign_to_base64(sign_private_key, content, content_len, charset,
                                            &result->signature);
    } else {
        ret = crossmool_sm2_sign_to_hex(sign_private_key, content, content_len, charset,
                                         &result->signature);
    }
    if (ret != CROSSMOOL_SUCCESS) {
        free(result->ciphertext); result->ciphertext = NULL;
    }
    return ret;
}

void crossmool_sm2_cipher_sig_pair_free(crossmool_sm2_cipher_sig_pair_t* pair)
{
    if (!pair) return;
    if (pair->ciphertext)        { free(pair->ciphertext);        pair->ciphertext        = NULL; }
    if (pair->signature)         { free(pair->signature);         pair->signature         = NULL; }
    if (pair->ciphertext_hex)    { free(pair->ciphertext_hex);    pair->ciphertext_hex    = NULL; }
    if (pair->signature_hex)     { free(pair->signature_hex);     pair->signature_hex     = NULL; }
    if (pair->ciphertext_base64) { free(pair->ciphertext_base64); pair->ciphertext_base64 = NULL; }
    if (pair->signature_base64)  { free(pair->signature_base64);  pair->signature_base64  = NULL; }
    free(pair);
}

/* ============================================================
 * PEM Export / Import
 * ============================================================ */

static int der_to_pem(const char* type, const unsigned char* der, size_t der_len, char** pem_out)
{
    /* 防御性校验：静态辅助函数目前只由公开 API 传入字面量类型，
     * 但 type == NULL 会在下方 strlen()/snprintf("%s") 处解引用 NULL。 */
    if (type == NULL || der == NULL || pem_out == NULL || der_len == 0)
        return CROSSMOOL_ERR_INVALID_PARAM;

    char* b64 = NULL;
    int ret = crossmool_base64_encode(der, der_len, &b64);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    size_t b64_len = strlen(b64);
    size_t type_len = strlen(type);
    size_t lines = (b64_len + 63) / 64;           /* one '\n' per 64-char body line */
    size_t head_len = strlen("-----BEGIN -----\n") + type_len;
    size_t tail_len = strlen("-----END -----\n") + type_len;

    /* Exact size: BEGIN header + body lines + END footer + NUL.  The previous
     * estimate was short by ~11 bytes and both sprintf calls below wrote past
     * the allocation. */
    size_t pem_len = head_len + b64_len + lines + tail_len + 1;
    char* pem = (char*)malloc(pem_len);
    if (!pem) { free(b64); return CROSSMOOL_ERR_MEMORY_ALLOC; }

    char* p = pem;
    size_t remain = pem_len;
    int written = snprintf(p, remain, "-----BEGIN %s-----\n", type);
    if (written < 0 || (size_t)written >= remain) { free(b64); free(pem); return CROSSMOOL_ERR_FORMAT_CONVERSION; }
    p += written; remain -= (size_t)written;

    for (size_t i = 0; i < b64_len; i += 64) {
        size_t chunk = b64_len - i;
        if (chunk > 64) chunk = 64;
        memcpy(p, b64 + i, chunk);
        p += chunk; remain -= chunk;
        *p++ = '\n'; remain--;
    }

    written = snprintf(p, remain, "-----END %s-----\n", type);
    if (written < 0 || (size_t)written >= remain) { free(b64); free(pem); return CROSSMOOL_ERR_FORMAT_CONVERSION; }

    free(b64);
    *pem_out = pem;
    return CROSSMOOL_SUCCESS;
}

static int pem_to_der(const char* type, const char* pem, unsigned char** der_out, size_t* der_len)
{
    /* 同上：type 为 NULL 时 snprintf("%s") 是未定义行为，先挡住。 */
    if (type == NULL || pem == NULL || der_out == NULL || der_len == NULL)
        return CROSSMOOL_ERR_INVALID_PARAM;

    char begin[128], end[128];
    snprintf(begin, sizeof(begin), "-----BEGIN %s-----", type);
    snprintf(end, sizeof(end), "-----END %s-----", type);

    const char* start = strstr(pem, begin);
    const char* finish = strstr(pem, end);
    if (!start || !finish || finish <= start) {
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }
    start += strlen(begin);

    // Extract base64 content (remove whitespace)
    size_t b64_len = finish - start;
    char* b64 = (char*)malloc(b64_len + 1);
    if (!b64) return CROSSMOOL_ERR_MEMORY_ALLOC;
    size_t j = 0;
    for (size_t i = 0; i < b64_len; i++) {
        if (start[i] != ' ' && start[i] != '\n' && start[i] != '\r' && start[i] != '\t') {
            b64[j++] = start[i];
        }
    }
    b64[j] = '\0';

    int ret = crossmool_base64_decode(b64, der_out, der_len);
    free(b64);
    return ret;
}

int crossmool_sm2_export_public_key_pem(const char* public_key_hex, char** pem_out)
{
    if (!public_key_hex || !pem_out) return CROSSMOOL_ERR_INVALID_PARAM;

    // Build SM2_KEY with only the public key set
    SM2_KEY sm2_key;
    memset(&sm2_key, 0, sizeof(sm2_key));
    SM2_POINT point;
    if (decode_public_key_to_point(public_key_hex, &point) != CROSSMOOL_SUCCESS) {
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    if (sm2_key_set_public_key(&sm2_key, &point) != 1) {
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    /* GmSSL's *_to_der is a two-pass API: the first call with out == NULL only
     * reports the required length, the second one writes into the buffer.
     * The previous single call left der == NULL and der_to_pem then encoded a
     * NULL buffer, so this export always failed. */
    size_t der_len = 0;
    if (sm2_public_key_info_to_der(&sm2_key, NULL, &der_len) != 1 || der_len == 0) {
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    uint8_t* der = (uint8_t*)malloc(der_len);
    if (der == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    uint8_t* der_p = der;
    if (sm2_public_key_info_to_der(&sm2_key, &der_p, &der_len) != 1) {
        free(der);
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    int ret = der_to_pem("PUBLIC KEY", der, der_len, pem_out);
    free(der);
    return ret;
}

int crossmool_sm2_export_private_key_pem(const char* private_key_hex, const char* public_key_hex, char** pem_out)
{
    if (!private_key_hex || !pem_out) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* priv_bytes = NULL;
    size_t priv_len = 0;
    int ret = crossmool_hex_decode(private_key_hex, &priv_bytes, &priv_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    if (priv_len != 32) { crossmool_secure_zero(priv_bytes, priv_len); free(priv_bytes); return CROSSMOOL_ERR_KEY_INVALID; }

    SM2_KEY sm2_key;
    memset(&sm2_key, 0, sizeof(sm2_key));
    memcpy(sm2_key.private_key, priv_bytes, 32);
    crossmool_secure_zero(priv_bytes, priv_len);
    free(priv_bytes);

    // Set the public key by deriving it from the private key
    if (sm2_key_set_private_key(&sm2_key, sm2_key.private_key) != 1) {
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    /* When the caller supplies a public key, it must match the one derived from
     * the private key; otherwise the exported PKCS#8 PEM would silently carry a
     * mismatched pair. */
    if (public_key_hex != NULL) {
        SM2_POINT supplied;
        memset(&supplied, 0, sizeof(supplied));
        if (decode_public_key_to_point(public_key_hex, &supplied) != CROSSMOOL_SUCCESS) {
            return CROSSMOOL_ERR_KEY_INVALID;
        }
        unsigned char derived_octets[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
        unsigned char supplied_octets[SM2_PUBLIC_KEY_UNCOMPRESSED_SIZE];
        sm2_point_to_uncompressed_octets(&sm2_key.public_key, derived_octets);
        sm2_point_to_uncompressed_octets(&supplied, supplied_octets);
        if (memcmp(derived_octets, supplied_octets, sizeof(derived_octets)) != 0) {
            return CROSSMOOL_ERR_KEY_INVALID;
        }
    }

    /* Same two-pass contract as the public key export (see above). */
    size_t der_len = 0;
    if (sm2_private_key_info_to_der(&sm2_key, NULL, &der_len) != 1 || der_len == 0) {
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    uint8_t* der = (uint8_t*)malloc(der_len);
    if (der == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    uint8_t* der_p = der;
    if (sm2_private_key_info_to_der(&sm2_key, &der_p, &der_len) != 1) {
        crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
        free(der);
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    ret = der_to_pem("PRIVATE KEY", der, der_len, pem_out);
    /* GmSSL reports the DER length through *outlen in an in/out contract, so
     * the bytes actually written are derived from the advanced pointer. */
    crossmool_secure_zero(der, (size_t)(der_p - der));
    free(der);
    crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
    return ret;
}

int crossmool_sm2_import_public_key_pem(const char* pem, char** hex_out)
{
    if (!pem || !hex_out) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* der = NULL;
    size_t der_len = 0;
    int ret = pem_to_der("PUBLIC KEY", pem, &der, &der_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    SM2_KEY sm2_key;
    memset(&sm2_key, 0, sizeof(sm2_key));
    const uint8_t* der_ptr = der;
    size_t remaining = der_len;
    if (sm2_public_key_info_from_der(&sm2_key, &der_ptr, &remaining) != 1) {
        free(der);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
    free(der);

    unsigned char pub_bytes[65];
    sm2_point_to_uncompressed_octets(&sm2_key.public_key, pub_bytes);
    ret = crossmool_hex_encode(pub_bytes, 65, hex_out);
    return ret;
}

int crossmool_sm2_import_private_key_pem(const char* pem, char** hex_out)
{
    if (!pem || !hex_out) return CROSSMOOL_ERR_INVALID_PARAM;

    unsigned char* der = NULL;
    size_t der_len = 0;
    int ret = pem_to_der("PRIVATE KEY", pem, &der, &der_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;

    SM2_KEY sm2_key;
    memset(&sm2_key, 0, sizeof(sm2_key));
    const uint8_t* der_ptr = der;
    size_t remaining = der_len;
    const uint8_t* attrs = NULL;
    size_t attrs_len = 0;
    if (sm2_private_key_info_from_der(&sm2_key, &attrs, &attrs_len, &der_ptr, &remaining) != 1) {
        crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
        free(der);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
    /* The PEM payload decodes to the raw private key; both the DER buffer and
     * the parsed SM2_KEY must not survive in memory. */
    crossmool_secure_zero(der, der_len);
    free(der);

    ret = crossmool_hex_encode(sm2_key.private_key, 32, hex_out);
    crossmool_secure_zero(&sm2_key, sizeof(sm2_key));
    return ret;
}
