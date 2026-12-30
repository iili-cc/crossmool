/**
 * crossmool-c Seal 傻瓜门面（1.10.0）
 *
 * 唯一目标（契约见 userdoc/1.10.0-seal-facade-contract.md）：
 * 调用方不需要知道「模式 / 编码 / IV / AAD / 填充」这些词，也能在 5 分钟内
 * 写对 7 行代码，且换一门语言时函数名、参数顺序、默认值、返回物、
 * 错误行为完全一致。
 *
 * ================== 本文件只做门面，不实现任何算法 ==================
 * 七个入口全部转发给 1.9.3 已有入口（纯增量，不碰老入口的语义）：
 *   keygen  -> crossmool_sm4_generate_key_hex()
 *   encrypt -> crossmool_sm4_encrypt_gcm_str_hex()
 *              / _gcm_hex_iv() / _gcm_str_hex_aad() / _gcm_hex_iv_aad()
 *   decrypt -> crossmool_sm4_decrypt_gcm_{hex|base64}_str[_aad]()
 *              （入场先自动识别 Hex / Base64）
 *   digest  -> crossmool_sm3_digest_to_hex()
 *   hmac    -> crossmool_sm3_hmac_hex()
 *   sign    -> crossmool_sm2_sign_to_hex()
 *   verify  -> crossmool_sm2_verify_ex()（rc 与 *valid 的映射见下）
 *
 * 门面自己只承担三件「语言外壳」职责：
 *   1) 契约要求的入参校验（key 必须 32 位 Hex，iv 必须 24 位 Hex）；
 *   2) decrypt 的 Hex / Base64 自动识别；
 *   3) B-9：解出的明文必须是合法 UTF-8，否则报错，不静默替换字符。
 * 线格式、Tag 计算、AAD 语义、密钥解析全部沿用底层，不做二次实现。
 */

#include "crossmool_seal.h"

#include "crossmool_sm2.h"
#include "crossmool_sm3.h"
#include "crossmool_sm4.h"
#include "crossmool_util.h"

#include <stdlib.h>
#include <string.h>

/* Seal 的固定长度口径（契约 §4 B-1 / B-2） */
#define SEAL_KEY_HEX_CHARS  (CROSSMOOL_SM4_KEY_SIZE * 2)        /* 32 位 Hex = 16 字节 */
#define SEAL_IV_HEX_CHARS   (CROSSMOOL_SM4_GCM_IV_SIZE * 2)     /* 24 位 Hex = 12 字节 */

/* ------------------------------------------------------------------
 * 门面内部小工具（不对外）
 * ------------------------------------------------------------------ */

/**
 * 判断 s 是否恰好是 chars 个 Hex 字符。
 *
 * 只接受 [0-9a-fA-F]：契约 B-1/B-2 要求「空、非 Hex、长度不符」都算入参错误，
 * 因此这里不放过 0x 前缀、空格、'-' 分隔符这类「看起来像 Hex」的写法。
 * s 为 NULL 直接判否（不是崩溃）。
 */
static int seal_is_hex_exact(const char* s, size_t chars) {
    size_t i;
    if (s == NULL) return 0;
    if (strlen(s) != chars) return 0;
    for (i = 0; i < chars; i++) {
        char c = s[i];
        int is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!is_hex) return 0;
    }
    return 1;
}

/**
 * 把 out_bytes 个 Hex 字符解析成字节（调用前必须已用 seal_is_hex_exact 校验过）。
 * 在门面内部用它把 iv_hex 变成固定 IV 的 12 字节缓冲，避免额外分配。
 */
static void seal_hex_to_bytes(const char* hex, unsigned char* out, size_t out_bytes) {
    size_t i;
    for (i = 0; i < out_bytes; i++) {
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        unsigned int h = (hi >= '0' && hi <= '9') ? (unsigned int)(hi - '0')
                                                  : (unsigned int)((hi | 0x20) - 'a' + 10);
        unsigned int l = (lo >= '0' && lo <= '9') ? (unsigned int)(lo - '0')
                                                  : (unsigned int)((lo | 0x20) - 'a' + 10);
        out[i] = (unsigned char)((h << 4) | l);
    }
}

/**
 * 校验一段字节是否严格合法 UTF-8（契约 B-9）。
 *
 * 为什么门面要自己做：底层的 crossmool_sm4_decrypt_gcm_*_str() 只是 memcpy +
 * 补 '\0'，不会校验编码；如果门面不校验，非 UTF-8 明文会被原样返回成
 * 「乱码字符串」，契约要求的却是「报错」。这里按 RFC 3629 拒绝：
 *   - 孤立续字节 / 截断的多字节序列；
 *   - 过长编码（overlong）；
 *   - 代理区 U+D800..U+DFFF；
 *   - 超过 U+10FFFF。
 * 注意：门面是「字符串进、字符串出」的 API，返回物以 '\0' 结尾，因此本函数
 * 只校验到第一个 '\0' 为止（内嵌 NUL 的明文无法用字符串承载，属调用方责任）。
 *
 * @return 1 = 合法 UTF-8（可安全当 C 字符串返回）；0 = 非法
 */
static int seal_is_valid_utf8_string(const char* s) {
    const unsigned char* p = (const unsigned char*)s;
    while (*p) {
        unsigned char c = *p;
        size_t extra;
        unsigned int cp;

        if (c < 0x80) { p++; continue; }            /* ASCII（0x00 已被 while 挡住） */
        if (c >= 0xC2 && c <= 0xDF) { extra = 1; cp = c & 0x1Fu; }
        else if (c >= 0xE0 && c <= 0xEF) { extra = 2; cp = c & 0x0Fu; }
        else if (c >= 0xF0 && c <= 0xF4) { extra = 3; cp = c & 0x07u; }
        else return 0;                               /* 0x80..0xC1 / 0xF5..0xFF：非法首字节 */

        p++;
        while (extra--) {
            if ((*p & 0xC0u) != 0x80u) return 0;     /* 续字节缺失或格式错误 */
            cp = (cp << 6) | (unsigned int)(*p & 0x3Fu);
            p++;
        }

        if (cp < 0x80u) return 0;                    /* overlong */
        if (cp >= 0xD800u && cp <= 0xDFFFu) return 0; /* UTF-16 代理区 */
        if (cp > 0x10FFFFu) return 0;                 /* 超出 Unicode 范围 */
    }
    return 1;
}

/** aad 的「空 = 不参与」口径（契约 §2 opts.aad 默认空） */
static int seal_aad_present(const char* aad) {
    return aad != NULL && aad[0] != '\0';
}

/** iv 的「省略 / 空 = 随机」口径（契约 §2 opts.iv 默认空、§4 B-2） */
static int seal_iv_present(const char* iv_hex) {
    return iv_hex != NULL && iv_hex[0] != '\0';
}

/* ------------------------------------------------------------------
 * 1) keygen
 * ------------------------------------------------------------------ */

char* crossmool_seal_keygen(void) {
    char* key_hex = NULL;
    /* 底层已经是 16 字节随机 + 小写 Hex（util_hex 的字母表是 0123456789abcdef），
     * 契约要求的「32 位小写 Hex」不需要门面再转换一次。 */
    if (crossmool_sm4_generate_key_hex(&key_hex) != CROSSMOOL_SUCCESS) {
        return NULL;
    }
    return key_hex;
}

/* ------------------------------------------------------------------
 * 2) encrypt
 * ------------------------------------------------------------------ */

int crossmool_seal_encrypt(const char* plain, const char* key_hex,
                           const char* aad, const char* iv_hex,
                           char** out_cipher) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    size_t aad_len;
    int has_aad;
    int has_iv;

    if (out_cipher == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    *out_cipher = NULL;

    /* B-1：key 必须 32 位 Hex（16 字节），空 / 非 Hex / 长度不符都是入参错误 */
    if (plain == NULL || !seal_is_hex_exact(key_hex, SEAL_KEY_HEX_CHARS)) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    seal_hex_to_bytes(key_hex, key, CROSSMOOL_SM4_KEY_SIZE);

    /* B-2：iv 给了就必须 24 位 Hex；没给（NULL / 空串）由库生成随机 IV */
    has_iv = seal_iv_present(iv_hex);
    if (has_iv) {
        if (!seal_is_hex_exact(iv_hex, SEAL_IV_HEX_CHARS)) return CROSSMOOL_ERR_INVALID_PARAM;
        seal_hex_to_bytes(iv_hex, iv, CROSSMOOL_SM4_GCM_IV_SIZE);
    }

    /* AAD 只进 Tag 不进密文；空 AAD 与不传 AAD 逐字节等价（底层保证），
     * 因此这里统一收敛成「不传」。 */
    has_aad = seal_aad_present(aad);
    aad_len = has_aad ? strlen(aad) : 0;

    /* 四个组合分别落到 1.9.3 的四个既有入口上，线格式完全相同 */
    if (has_iv && has_aad) {
        return crossmool_sm4_encrypt_gcm_hex_iv_aad(
            key, (const unsigned char*)plain, strlen(plain),
            iv, (const unsigned char*)aad, aad_len, out_cipher);
    }
    if (has_iv) {
        return crossmool_sm4_encrypt_gcm_hex_iv(
            key, (const unsigned char*)plain, strlen(plain), iv, out_cipher);
    }
    if (has_aad) {
        return crossmool_sm4_encrypt_gcm_str_hex_aad(
            key, plain, (const unsigned char*)aad, aad_len, out_cipher);
    }
    return crossmool_sm4_encrypt_gcm_str_hex(key, plain, out_cipher);
}

/* ------------------------------------------------------------------
 * 3) decrypt
 * ------------------------------------------------------------------ */

int crossmool_seal_decrypt(const char* sealed, const char* key_hex,
                           const char* aad, char** out_plain) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    size_t aad_len;
    int has_aad;
    int use_hex;
    int ret;
    char* plain = NULL;

    if (out_plain == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    *out_plain = NULL;

    /* B-1：key 必须 32 位 Hex */
    if (sealed == NULL || !seal_is_hex_exact(key_hex, SEAL_KEY_HEX_CHARS)) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    seal_hex_to_bytes(key_hex, key, CROSSMOOL_SM4_KEY_SIZE);

    /* 编码自动识别（契约 §2：decrypt 忽略 encoding，入场自动判定）：
     * 纯 Hex（偶数长度、全 [0-9a-fA-F]）走 Hex 入口，否则按 Base64 走。
     * crossmool_is_hex_string() 正是这个口径（奇数长度 / 非 Hex 字符返回 0）。 */
    use_hex = crossmool_is_hex_string(sealed);

    has_aad = seal_aad_present(aad);
    aad_len = has_aad ? strlen(aad) : 0;

    if (use_hex && has_aad) {
        ret = crossmool_sm4_decrypt_gcm_hex_str_aad(
            key, sealed, (const unsigned char*)aad, aad_len, &plain);
    } else if (use_hex) {
        ret = crossmool_sm4_decrypt_gcm_hex_str(key, sealed, &plain);
    } else if (has_aad) {
        ret = crossmool_sm4_decrypt_gcm_base64_str_aad(
            key, sealed, (const unsigned char*)aad, aad_len, &plain);
    } else {
        ret = crossmool_sm4_decrypt_gcm_base64_str(key, sealed, &plain);
    }

    /* AAD 不一致 / Tag 校验失败都在这里：CROSSMOOL_ERR_ENCRYPT_DECRYPT，
     * 底层不会解出乱码（契约 B-8）。 */
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_free(plain);
        return ret;
    }

    /* B-9：明文必须是合法 UTF-8，否则报错而不是返回乱码 */
    if (!seal_is_valid_utf8_string(plain)) {
        crossmool_free(plain);
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    *out_plain = plain;
    return CROSSMOOL_SUCCESS;
}

/* ------------------------------------------------------------------
 * 4) digest
 * ------------------------------------------------------------------ */

char* crossmool_seal_digest(const char* data) {
    char* digest_hex = NULL;
    if (data == NULL) return NULL;

    /* B-4：data 按 UTF-8 取字节；空串合法（空串摘要 = SM3("")）。
     * 用字节版 _to_hex 而不是 _str：门面已经在 C 字符串层面拿到了 UTF-8 字节，
     * 再走一遍 charset 转换只会多一次拷贝，语义完全相同。 */
    if (crossmool_sm3_digest_to_hex((const unsigned char*)data, strlen(data),
                                    &digest_hex) != CROSSMOOL_SUCCESS) {
        return NULL;
    }
    return digest_hex;
}

/* ------------------------------------------------------------------
 * 5) hmac
 * ------------------------------------------------------------------ */

char* crossmool_seal_hmac(const char* data, const char* key_hex) {
    char* mac_hex = NULL;

    if (data == NULL) return NULL;

    /* B-5：hmac 的 key 与 keygen 输出同口径——32 位 Hex（16 字节）；
     * 非 Hex 或长度≠32 是入参错误。底层 crossmool_sm3_hmac_hex() 也接受更长的
     * Hex 密钥（1.9.2 的「≥32 字节」规则管的是随机密钥生成，不是长度上限），
     * 但门面只承诺 32 位 Hex，超出契约口径的输入在这里就被挡掉。 */
    if (!seal_is_hex_exact(key_hex, SEAL_KEY_HEX_CHARS)) return NULL;

    if (crossmool_sm3_hmac_hex(key_hex, (const unsigned char*)data, strlen(data),
                               &mac_hex) != CROSSMOOL_SUCCESS) {
        return NULL;
    }
    return mac_hex;
}

/* ------------------------------------------------------------------
 * 6) sign
 * ------------------------------------------------------------------ */

int crossmool_seal_sign(const char* data, const char* private_key_hex,
                        char** out_signature_hex) {
    if (out_signature_hex == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    *out_signature_hex = NULL;

    if (data == NULL || private_key_hex == NULL) return CROSSMOOL_ERR_INVALID_PARAM;

    /* B-4：data 按 UTF-8 取字节，空串合法；
     * B-6：私钥接受 64 位 Hex 原始私钥，格式校验交给底层（它会区分
     *      私钥非法 = CROSSMOOL_ERR_KEY_INVALID 与入参错误）。 */
    return crossmool_sm2_sign_to_hex(private_key_hex, (const unsigned char*)data,
                                     strlen(data), NULL, out_signature_hex);
}

/* ------------------------------------------------------------------
 * 7) verify
 * ------------------------------------------------------------------ */

int crossmool_seal_verify(const char* data, const char* signature_hex,
                          const char* public_key_hex, int* valid) {
    int verdict = 0;
    int ret;

    if (valid == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    if (data == NULL || signature_hex == NULL || public_key_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* crossmool_sm2_verify_ex() 的口径：返回值只表示「验签是否跑起来了」，
     * 结论在 verdict 里。这正是契约 §3 要的语义，门面不做 1/0 反转。 */
    ret = crossmool_sm2_verify_ex(public_key_hex, data, NULL, signature_hex, &verdict);

    if (ret == CROSSMOOL_SUCCESS) {
        *valid = (verdict == 1) ? 1 : 0;   /* B-7：无效签名 = false，不是错误 */
        return CROSSMOOL_SUCCESS;
    }

    /* 底层把「验签流程本身没走完」报成 CROSSMOOL_ERR_SIGN_VERIFY 时，
     * 按 B-7 归一化成「签名无效」而不是把异常抛给调用方：
     * 签名格式合法但与公钥/原文不匹配，结果是 false。 */
    if (ret == CROSSMOOL_ERR_SIGN_VERIFY) {
        *valid = 0;
        return CROSSMOOL_SUCCESS;
    }

    /* 真正的入参 / 密钥格式错误：返回负值，且按契约不写 *valid */
    return ret;
}