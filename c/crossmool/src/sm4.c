/* 本文件自己就是 CBC/ECB 的实现者：内部会调用被标记弃用的接口，
 * 用官方逃生口关掉库内编译告警。调用方不在库内，看不到这个定义，
 * 因此他们一旦调用仍然会收到告警。 */
#define CROSSMOOL_ALLOW_DEPRECATED

#include "crossmool_sm4.h"
#include "crossmool_util.h"
#ifdef DEBUG
#undef DEBUG
#endif
#define DEBUG 0
#include <gmssl/sm4.h>
#include <gmssl/rand.h>
#include <stdlib.h>
#include <string.h>

/**
 * 生成 SM4 密钥
 * @param key 输出参数，存储生成的密钥（至少 16 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
int crossmool_sm4_generate_key(unsigned char* key) {
    if (key == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    if (rand_bytes(key, CROSSMOOL_SM4_KEY_SIZE) != 1) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    return CROSSMOOL_SUCCESS;
}

/**
 * 生成 SM4 密钥（返回 HEX 字符串）
 * @param key_hex 输出参数，存储 HEX 编码的密钥
 * @return 成功返回 0，失败返回负数错误码
 * @note 调用者需调用 free() 释放 key_hex 内存
 */
int crossmool_sm4_generate_key_hex(char** key_hex) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    int ret;

    if (key_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    ret = crossmool_sm4_generate_key(key);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    ret = crossmool_hex_encode(key, CROSSMOOL_SM4_KEY_SIZE, key_hex);

    crossmool_secure_zero(key, sizeof(key));
    return ret;
}

int crossmool_sm4_generate_key_base64(char** key_base64) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    int ret;
    if (key_base64 == NULL) return CROSSMOOL_ERR_INVALID_PARAM;
    ret = crossmool_sm4_generate_key(key);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    ret = crossmool_base64_encode(key, CROSSMOOL_SM4_KEY_SIZE, key_base64);
    crossmool_secure_zero(key, sizeof(key));
    return ret;
}

/**
 * 解析 HEX 密钥字符串
 * @param hex_key HEX 编码的密钥字符串
 * @param key 输出参数，存储解析后的密钥（至少 16 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
int crossmool_sm4_parse_hex_key(const char* hex_key, unsigned char* key) {
    unsigned char* decoded_key = NULL;
    size_t key_len = 0;
    int ret;

    if (hex_key == NULL || key == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    ret = crossmool_hex_decode(hex_key, &decoded_key, &key_len);
    if (ret != CROSSMOOL_SUCCESS || key_len != CROSSMOOL_SM4_KEY_SIZE) {
        if (decoded_key) {
            crossmool_secure_zero(decoded_key, key_len);
            free(decoded_key);
        }
        return CROSSMOOL_ERR_KEY_INVALID;
    }

    memcpy(key, decoded_key, CROSSMOOL_SM4_KEY_SIZE);
    /* 明文密钥的解析中间缓冲区必须擦除 */
    crossmool_secure_zero(decoded_key, key_len);
    free(decoded_key);

    return CROSSMOOL_SUCCESS;
}

/**
 * 生成随机 IV（12 字节）
 * @param iv 输出参数，存储生成的 IV（至少 12 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
int crossmool_sm4_generate_iv(unsigned char* iv) {
    if (iv == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    if (rand_bytes(iv, CROSSMOOL_SM4_GCM_IV_SIZE) != 1) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    return CROSSMOOL_SUCCESS;
}

/**
 * 内部：使用调用方提供的 IV 与 AAD 执行 GCM 加密（HEX 输出）
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 *
 * AAD（附加认证数据）参与 Tag 计算但不进密文：AAD 为 NULL 或长度为 0 时
 * 与 1.7.0 的旧行为逐字节相同（GCM 空 AAD 的 GHASH 输入为空串）。
 */
static int sm4_gcm_encrypt_hex_with_iv(
    const unsigned char* key,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
) {
    unsigned char* ciphertext = NULL;
    unsigned char tag[CROSSMOOL_SM4_GCM_TAG_SIZE];
    unsigned char* combined = NULL;
    size_t combined_len;
    SM4_KEY sm4_key;
    int ret;

    /* 分配密文缓冲区（GCM 密文长度与明文相同，无填充；len == 0 时留 1 字节避免 malloc(0) 歧义） */
    ciphertext = (unsigned char*)malloc(plaintext_len > 0 ? plaintext_len : 1);
    if (ciphertext == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    /* 设置加密密钥并执行 GCM 加密 */
    sm4_set_encrypt_key(&sm4_key, key);
    if (sm4_gcm_encrypt(&sm4_key, iv, CROSSMOOL_SM4_GCM_IV_SIZE,
            aad, aad_len, plaintext, plaintext_len,
            ciphertext, CROSSMOOL_SM4_GCM_TAG_SIZE, tag) != 1) {
        /* 密钥扩展结果必须擦除后再返回 */
        crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
        crossmool_secure_zero(tag, sizeof(tag));
        free(ciphertext);
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));

    /* 组合 IV + 密文 + Tag */
    combined_len = CROSSMOOL_SM4_GCM_IV_SIZE + plaintext_len + CROSSMOOL_SM4_GCM_TAG_SIZE;
    combined = (unsigned char*)malloc(combined_len);
    if (combined == NULL) {
        crossmool_secure_zero(ciphertext, plaintext_len);
        free(ciphertext);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    memcpy(combined, iv, CROSSMOOL_SM4_GCM_IV_SIZE);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE, ciphertext, plaintext_len);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE + plaintext_len, tag, CROSSMOOL_SM4_GCM_TAG_SIZE);

    free(ciphertext);

    /* HEX 编码 */
    ret = crossmool_hex_encode(combined, combined_len, ciphertext_hex);

    free(combined);

    return ret;
}

/**
 * SM4 GCM 模式加密（返回 HEX 字符串）【优先使用】
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note 调用者需调用 free() 释放 ciphertext_hex 内存
 */
int crossmool_sm4_encrypt_gcm_hex(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
) {
    return crossmool_sm4_encrypt_gcm_hex_aad(key, plaintext, plaintext_len,
                                             NULL, 0, ciphertext_hex);
}

/**
 * SM4 GCM 模式加密（返回 HEX 字符串，带 AAD）
 *
 * AAD（附加认证数据）参与 Tag 计算但不写入密文：接收方必须提供完全相同的
 * AAD 才能解密成功。aad 传 NULL 或 aad_len 传 0 时，密文与
 * crossmool_sm4_encrypt_gcm_hex() 逐字节相同。
 *
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param aad 附加认证数据，可为 NULL
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note 调用者需调用 free() 释放 ciphertext_hex 内存
 */
int crossmool_sm4_encrypt_gcm_hex_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
) {
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 生成随机 IV */
    ret = crossmool_sm4_generate_iv(iv);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    return sm4_gcm_encrypt_hex_with_iv(key, iv, aad, aad_len,
                                       plaintext, plaintext_len, ciphertext_hex);
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 HEX 字符串）
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * 1.8.0：参数顺序为 (key, 明文, len, iv, out)
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param iv 调用方指定的 IV（12 字节）
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note 该接口用于跨语言互通测试等需要固定 IV 复现密文的场景，
 *       常规业务请使用 crossmool_sm4_encrypt_gcm_hex() 由库内部生成随机 IV。
 * @note 1.9.2：iv 传 NULL 等价于"由库生成随机 12 字节 IV"，其余参数仍不可为 NULL。
 */
int crossmool_sm4_encrypt_gcm_hex_iv(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    char** ciphertext_hex
) {
    return crossmool_sm4_encrypt_gcm_hex_iv_aad(key, plaintext, plaintext_len, iv,
                                                NULL, 0, ciphertext_hex);
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 HEX 字符串，带 AAD）
 *
 * 1.8.0：参数顺序为 (key, 明文, len, iv, aad)
 * 1.9.2：iv == NULL 表示"由库生成随机 12 字节 IV"，与随机 IV 入口一致；
 *        其它参数（key/plaintext/ciphertext_hex）仍要求非 NULL。
 * @param iv 调用方指定的 IV（12 字节）；传 NULL 则由库内部生成随机 IV
 * @param aad 附加认证数据，可为 NULL
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @note aad 为空时与 crossmool_sm4_encrypt_gcm_hex_iv() 逐字节相同。
 * @note IV 始终随密文输出，线格式不变：Hex(IV(12)‖CT‖Tag(16))。
 */
int crossmool_sm4_encrypt_gcm_hex_iv_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
) {
    unsigned char random_iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 1.9.2 统一规则：iv == NULL → 使用随机 12 字节 IV（与其它 7 种语言一致） */
    if (iv == NULL) {
        ret = crossmool_sm4_generate_iv(random_iv);
        if (ret != CROSSMOOL_SUCCESS) {
            return ret;
        }
        iv = random_iv;
    }

    ret = sm4_gcm_encrypt_hex_with_iv(key, iv, aad, aad_len,
                                      plaintext, plaintext_len, ciphertext_hex);
    crossmool_secure_zero(random_iv, sizeof(random_iv));
    return ret;
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 Base64 字符串）
 *
 * 与 crossmool_sm4_encrypt_gcm_hex_iv 对称：同一 (key, plaintext, iv) 下，
 * Hex 与 Base64 两个出口编码的是同一串 IV‖CT‖Tag 字节。
 */
static int sm4_gcm_encrypt_base64_with_iv(
    const unsigned char* key,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_base64
) {
    unsigned char* ciphertext = NULL;
    unsigned char tag[CROSSMOOL_SM4_GCM_TAG_SIZE];
    unsigned char* combined = NULL;
    size_t combined_len;
    SM4_KEY sm4_key;
    int ret;

    /* 分配密文缓冲区（GCM 密文长度与明文相同，无填充）。
     * 明文可以为空（GCM 的合法用例），此时 malloc(0) 返回值由实现决定，
     * 不能据此报内存错误。 */
    ciphertext = (unsigned char*)malloc(plaintext_len > 0 ? plaintext_len : 1);
    if (ciphertext == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    /* 设置加密密钥并执行 GCM 加密 */
    sm4_set_encrypt_key(&sm4_key, key);
    if (sm4_gcm_encrypt(&sm4_key, iv, CROSSMOOL_SM4_GCM_IV_SIZE,
            aad, aad_len, plaintext, plaintext_len,
            ciphertext, CROSSMOOL_SM4_GCM_TAG_SIZE, tag) != 1) {
        crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
        crossmool_secure_zero(ciphertext, plaintext_len);
        free(ciphertext);
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));

    /* 组合 IV + 密文 + Tag */
    combined_len = CROSSMOOL_SM4_GCM_IV_SIZE + plaintext_len + CROSSMOOL_SM4_GCM_TAG_SIZE;
    combined = (unsigned char*)malloc(combined_len);
    if (combined == NULL) {
        crossmool_secure_zero(ciphertext, plaintext_len);
        free(ciphertext);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    memcpy(combined, iv, CROSSMOOL_SM4_GCM_IV_SIZE);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE, ciphertext, plaintext_len);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE + plaintext_len, tag, CROSSMOOL_SM4_GCM_TAG_SIZE);

    crossmool_secure_zero(ciphertext, plaintext_len);
    free(ciphertext);

    /* Base64 编码 */
    ret = crossmool_base64_encode(combined, combined_len, ciphertext_base64);

    crossmool_secure_zero(combined, combined_len);
    free(combined);

    return ret;
}

/**
 * SM4 GCM 模式加密（返回 Base64 字符串）
 * 输出格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 */
int crossmool_sm4_encrypt_gcm_base64(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_base64
) {
    return crossmool_sm4_encrypt_gcm_base64_aad(key, plaintext, plaintext_len,
                                                NULL, 0, ciphertext_base64);
}

/**
 * SM4 GCM 模式加密（返回 Base64 字符串，带 AAD）
 *
 * @note aad 为空时与 crossmool_sm4_encrypt_gcm_base64() 逐字节相同。
 */
int crossmool_sm4_encrypt_gcm_base64_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
) {
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_base64 == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 生成随机 IV */
    ret = crossmool_sm4_generate_iv(iv);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    return sm4_gcm_encrypt_base64_with_iv(key, iv, aad, aad_len,
                                          plaintext, plaintext_len, ciphertext_base64);
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 Base64 字符串）
 *
 * 与 crossmool_sm4_encrypt_gcm_hex_iv() 对称，用于需要固定 IV 复现
 * 向量的场景；常规业务请用 crossmool_sm4_encrypt_gcm_base64()。
 * 1.8.0：参数顺序为 (key, 明文, len, iv, out)
 * 1.9.2：iv 传 NULL 等价于"由库生成随机 12 字节 IV"，其余参数仍不可为 NULL。
 */
int crossmool_sm4_encrypt_gcm_base64_iv(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    char** ciphertext_base64
) {
    return crossmool_sm4_encrypt_gcm_base64_iv_aad(key, plaintext, plaintext_len, iv,
                                                   NULL, 0, ciphertext_base64);
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 Base64 字符串，带 AAD）
 *
 * 1.8.0：参数顺序为 (key, 明文, len, iv, aad)
 * 1.9.2：iv == NULL 表示"由库生成随机 12 字节 IV"，与随机 IV 入口一致；
 *        其它参数（key/plaintext/ciphertext_base64）仍要求非 NULL。
 * @param iv 调用方指定的 IV（12 字节）；传 NULL 则由库内部生成随机 IV
 * @note aad 为空时与 crossmool_sm4_encrypt_gcm_base64_iv() 逐字节相同。
 * @note IV 始终随密文输出，线格式不变：Base64(IV(12)‖CT‖Tag(16))。
 */
int crossmool_sm4_encrypt_gcm_base64_iv_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
) {
    unsigned char random_iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_base64 == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 1.9.2 统一规则：iv == NULL → 使用随机 12 字节 IV（与其它 7 种语言一致） */
    if (iv == NULL) {
        ret = crossmool_sm4_generate_iv(random_iv);
        if (ret != CROSSMOOL_SUCCESS) {
            return ret;
        }
        iv = random_iv;
    }

    ret = sm4_gcm_encrypt_base64_with_iv(key, iv, aad, aad_len,
                                         plaintext, plaintext_len, ciphertext_base64);
    crossmool_secure_zero(random_iv, sizeof(random_iv));
    return ret;
}

/**
 * 内部：GCM 解密核心
 *
 * 入参 decoded 为已解码的 IV‖CT‖Tag 字节串（由调用方负责释放），aad 为可选的
 * 附加认证数据：aad == NULL 或 aad_len == 0 时与 1.7.0 的旧行为完全等价。
 * AAD 不匹配会体现在 Tag 校验失败上，不会解出错误明文。
 */
static int sm4_gcm_decrypt_common(
    const unsigned char* key,
    unsigned char* decoded,
    size_t decoded_len,
    const unsigned char* aad,
    size_t aad_len,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    const unsigned char* iv;
    const unsigned char* ciphertext;
    const unsigned char* tag;
    size_t ciphertext_len;
    unsigned char* output = NULL;
    SM4_KEY sm4_key;

    /* 检查最小长度：IV(12) + Tag(16) = 28 字节，密文可以为 0 字节 */
    if (decoded_len < CROSSMOOL_SM4_GCM_IV_SIZE + CROSSMOOL_SM4_GCM_TAG_SIZE) {
        free(decoded);
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    /* 解析 IV + 密文 + Tag */
    iv = decoded;
    ciphertext = decoded + CROSSMOOL_SM4_GCM_IV_SIZE;
    ciphertext_len = decoded_len - CROSSMOOL_SM4_GCM_IV_SIZE - CROSSMOOL_SM4_GCM_TAG_SIZE;
    tag = decoded + CROSSMOOL_SM4_GCM_IV_SIZE + ciphertext_len;

    /* 分配明文缓冲区 */
    output = (unsigned char*)malloc(ciphertext_len > 0 ? ciphertext_len : 1);
    if (output == NULL) {
        free(decoded);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    /* 设置解密密钥并执行 GCM 解密 */
    sm4_set_encrypt_key(&sm4_key, key);
    if (sm4_gcm_decrypt(&sm4_key, iv, CROSSMOOL_SM4_GCM_IV_SIZE,
            aad, aad_len, ciphertext, ciphertext_len,
            tag, CROSSMOOL_SM4_GCM_TAG_SIZE, output) != 1) {
        crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
        crossmool_secure_zero(output, ciphertext_len);
        free(output);
        free(decoded);
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
    free(decoded);

    *plaintext = output;
    *plaintext_len = ciphertext_len;

    return CROSSMOOL_SUCCESS;
}

/**
 * SM4 GCM 模式解密（从 HEX 字符串）【优先使用】
 * 输入格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 */
int crossmool_sm4_decrypt_gcm_hex(
    const unsigned char* key,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    return crossmool_sm4_decrypt_gcm_hex_aad(key, ciphertext_hex, NULL, 0,
                                             plaintext, plaintext_len);
}

/**
 * SM4 GCM 模式解密（从 HEX 字符串，带 AAD）
 *
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note AAD 必须与加密端完全一致（含长度）；不一致时返回
 *       CROSSMOOL_ERR_ENCRYPT_DECRYPT，不会解出错误明文。
 */
int crossmool_sm4_decrypt_gcm_hex_aad(
    const unsigned char* key,
    const char* ciphertext_hex,
    const unsigned char* aad,
    size_t aad_len,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    unsigned char* decoded = NULL;
    size_t decoded_len = 0;
    int ret;

    if (key == NULL || ciphertext_hex == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* HEX 解码 */
    ret = crossmool_hex_decode(ciphertext_hex, &decoded, &decoded_len);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    return sm4_gcm_decrypt_common(key, decoded, decoded_len, aad, aad_len,
                                  plaintext, plaintext_len);
}

/**
 * SM4 GCM 模式解密（从 Base64 字符串）
 * 输入格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 */
int crossmool_sm4_decrypt_gcm_base64(
    const unsigned char* key,
    const char* ciphertext_base64,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    return crossmool_sm4_decrypt_gcm_base64_aad(key, ciphertext_base64, NULL, 0,
                                                plaintext, plaintext_len);
}

/**
 * SM4 GCM 模式解密（从 Base64 字符串，带 AAD）
 *
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note 与 crossmool_sm4_decrypt_gcm_hex_aad 语义一致。
 */
int crossmool_sm4_decrypt_gcm_base64_aad(
    const unsigned char* key,
    const char* ciphertext_base64,
    const unsigned char* aad,
    size_t aad_len,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    unsigned char* decoded = NULL;
    size_t decoded_len = 0;
    int ret;

    if (key == NULL || ciphertext_base64 == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    if (aad == NULL && aad_len != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* Base64 解码 */
    ret = crossmool_base64_decode(ciphertext_base64, &decoded, &decoded_len);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    return sm4_gcm_decrypt_common(key, decoded, decoded_len, aad, aad_len,
                                  plaintext, plaintext_len);
}

/* ====================================================
 * 向后兼容包装（deprecated），保留旧函数名
 * ==================================================== */

int crossmool_sm4_encrypt_gcm(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_base64
) {
    return crossmool_sm4_encrypt_gcm_base64(key, plaintext, plaintext_len, ciphertext_base64);
}

int crossmool_sm4_decrypt_gcm(
    const unsigned char* key,
    const char* ciphertext_base64,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    return crossmool_sm4_decrypt_gcm_base64(key, ciphertext_base64, plaintext, plaintext_len);
}

/* ====================================================
 * UTF-8 字符串便捷层
 *
 * 每对函数遵循同一约定：
 *   *_aad   真正实现（AAD 参与 Tag 计算、不写入密文）
 *   无 _aad 便捷版 = 调用 *_aad 版本并传 NULL/0
 * 因此"不传 AAD"与"传空 AAD"逐字节等价，跨语言互通时两端都走便捷版即可。
 * ==================================================== */

int crossmool_sm4_encrypt_gcm_str_hex(const unsigned char* key, const char* plaintext_str, char** ciphertext_hex) {
    return crossmool_sm4_encrypt_gcm_str_hex_aad(key, plaintext_str, NULL, 0, ciphertext_hex);
}

int crossmool_sm4_encrypt_gcm_str_hex_aad(
    const unsigned char* key,
    const char* plaintext_str,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
) {
    if (!key || !plaintext_str || !ciphertext_hex) return CROSSMOOL_ERR_INVALID_PARAM;
    return crossmool_sm4_encrypt_gcm_hex_aad(key, (const unsigned char*)plaintext_str,
                                             strlen(plaintext_str), aad, aad_len,
                                             ciphertext_hex);
}

int crossmool_sm4_encrypt_gcm_str_base64(const unsigned char* key, const char* plaintext_str, char** ciphertext_base64) {
    return crossmool_sm4_encrypt_gcm_str_base64_aad(key, plaintext_str, NULL, 0, ciphertext_base64);
}

int crossmool_sm4_encrypt_gcm_str_base64_aad(
    const unsigned char* key,
    const char* plaintext_str,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
) {
    if (!key || !plaintext_str || !ciphertext_base64) return CROSSMOOL_ERR_INVALID_PARAM;
    return crossmool_sm4_encrypt_gcm_base64_aad(key, (const unsigned char*)plaintext_str,
                                                strlen(plaintext_str), aad, aad_len,
                                                ciphertext_base64);
}

/* 字符串解密公共收尾：把 (pt, pt_len) 转成以 '\0' 结尾的字符串 */
static int sm4_utf8_string_from_bytes(unsigned char* pt, size_t pt_len, char** plaintext_str) {
    *plaintext_str = (char*)malloc(pt_len + 1);
    if (!*plaintext_str) { free(pt); return CROSSMOOL_ERR_MEMORY_ALLOC; }
    memcpy(*plaintext_str, pt, pt_len);
    (*plaintext_str)[pt_len] = '\0';
    free(pt);
    return CROSSMOOL_SUCCESS;
}

int crossmool_sm4_decrypt_gcm_hex_str(const unsigned char* key, const char* ciphertext_hex, char** plaintext_str) {
    return crossmool_sm4_decrypt_gcm_hex_str_aad(key, ciphertext_hex, NULL, 0, plaintext_str);
}

int crossmool_sm4_decrypt_gcm_hex_str_aad(
    const unsigned char* key,
    const char* ciphertext_hex,
    const unsigned char* aad,
    size_t aad_len,
    char** plaintext_str
) {
    unsigned char* pt = NULL;
    size_t pt_len = 0;
    int ret;

    if (!key || !ciphertext_hex || !plaintext_str) return CROSSMOOL_ERR_INVALID_PARAM;

    ret = crossmool_sm4_decrypt_gcm_hex_aad(key, ciphertext_hex, aad, aad_len, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    return sm4_utf8_string_from_bytes(pt, pt_len, plaintext_str);
}

int crossmool_sm4_decrypt_gcm_base64_str(const unsigned char* key, const char* ciphertext_base64, char** plaintext_str) {
    return crossmool_sm4_decrypt_gcm_base64_str_aad(key, ciphertext_base64, NULL, 0, plaintext_str);
}

int crossmool_sm4_decrypt_gcm_base64_str_aad(
    const unsigned char* key,
    const char* ciphertext_base64,
    const unsigned char* aad,
    size_t aad_len,
    char** plaintext_str
) {
    unsigned char* pt = NULL;
    size_t pt_len = 0;
    int ret;

    if (!key || !ciphertext_base64 || !plaintext_str) return CROSSMOOL_ERR_INVALID_PARAM;

    ret = crossmool_sm4_decrypt_gcm_base64_aad(key, ciphertext_base64, aad, aad_len, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    return sm4_utf8_string_from_bytes(pt, pt_len, plaintext_str);
}

/* ==================================================================
 * SM4-CBC / SM4-ECB（1.6.0，DEPRECATED）
 *
 * 只为兼容已固化的老系统报文，契约见 userdoc/sm4-cbc-ecb-spec.md：
 *   key     16 字节（hex 32 字符）
 *   padding PKCS#7，块长 16，空明文产生整块填充
 *   CBC     Hex(IV[16] ‖ 密文)
 *   ECB     Hex(密文)
 * 新项目禁止使用，一律走 GCM。
 * ================================================================== */

#define SM4_BLOCK_LEN 16

/* PKCS#7 填充：源数据复制到新分配的缓冲并追加填充。
 * 长度恒为 (len / 16 + 1) * 16 —— 明文正好对齐时也要追加整块 0x10*16，
 * 否则解密侧无法区分"有填充"与"无填充"。 */
static int sm4_pkcs7_pad(const unsigned char* data, size_t data_len,
                         unsigned char** padded, size_t* padded_len) {
    size_t pad = SM4_BLOCK_LEN - (data_len % SM4_BLOCK_LEN);
    size_t total = data_len + pad;
    unsigned char* buf;

    buf = (unsigned char*)malloc(total);
    if (buf == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    if (data_len > 0) {
        memcpy(buf, data, data_len);
    }
    memset(buf + data_len, (int)pad, pad);

    *padded = buf;
    *padded_len = total;
    return CROSSMOOL_SUCCESS;
}

/* PKCS#7 去填充：全量逐字节比较，不做提前返回，避免把填充校验变成计时预言。
 * 非法填充返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT，且不产生输出。 */
static int sm4_pkcs7_unpad(const unsigned char* data, size_t data_len,
                           size_t* out_len) {
    unsigned char pad;
    unsigned char bad = 0;
    size_t i;

    if (data_len == 0 || data_len % SM4_BLOCK_LEN != 0) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    pad = data[data_len - 1];
    if (pad == 0 || pad > SM4_BLOCK_LEN) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    for (i = 0; i < SM4_BLOCK_LEN; i++) {
        unsigned char in_pad = (i < pad) ? 1 : 0;
        unsigned char byte = data[data_len - 1 - i];
        bad |= (unsigned char)(in_pad & (byte ^ pad));
    }
    if (bad != 0) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    *out_len = data_len - (size_t)pad;
    return CROSSMOOL_SUCCESS;
}

/* 单块 ECB 加密（同一密钥调度复用） */
static void sm4_ecb_encrypt_blocks(const SM4_KEY* key,
                                   const unsigned char* in, unsigned char* out,
                                   size_t len) {
    size_t off;
    for (off = 0; off < len; off += SM4_BLOCK_LEN) {
        sm4_encrypt(key, in + off, out + off);
    }
}

/* 单块 ECB 解密 */
static void sm4_ecb_decrypt_blocks(const SM4_KEY* key,
                                   const unsigned char* in, unsigned char* out,
                                   size_t len) {
    size_t off;
    for (off = 0; off < len; off += SM4_BLOCK_LEN) {
        sm4_decrypt(key, in + off, out + off);
    }
}

/* CBC 加密：out = IV ‖ C，C_i = E(P_i ^ C_{i-1})，C_0 = IV */
static int sm4_cbc_encrypt_raw(const unsigned char* key,
                               const unsigned char* iv,
                               const unsigned char* padded, size_t padded_len,
                               char** ciphertext_hex) {
    SM4_KEY sm4_key;
    unsigned char* out;
    unsigned char prev[SM4_BLOCK_LEN];
    size_t off = 0;
    size_t i;
    int ret;

    out = (unsigned char*)malloc(SM4_BLOCK_LEN + padded_len);
    if (out == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    memcpy(out, iv, SM4_BLOCK_LEN);
    memcpy(prev, iv, SM4_BLOCK_LEN);

    sm4_set_encrypt_key(&sm4_key, key);
    while (off < padded_len) {
        unsigned char block[SM4_BLOCK_LEN];
        for (i = 0; i < SM4_BLOCK_LEN; i++) {
            block[i] = (unsigned char)(padded[off + i] ^ prev[i]);
        }
        sm4_encrypt(&sm4_key, block, out + SM4_BLOCK_LEN + off);
        memcpy(prev, out + SM4_BLOCK_LEN + off, SM4_BLOCK_LEN);
        off += SM4_BLOCK_LEN;
    }
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
    crossmool_secure_zero(prev, sizeof(prev));

    ret = crossmool_hex_encode(out, SM4_BLOCK_LEN + padded_len, ciphertext_hex);
    free(out);
    return ret;
}

/* CBC 解密：输入含 IV 前缀的密文，输出已去填充的明文 */
static int sm4_cbc_decrypt_raw(const unsigned char* key,
                               const unsigned char* data, size_t data_len,
                               unsigned char** plaintext, size_t* plaintext_len) {
    SM4_KEY sm4_key;
    unsigned char* out;
    unsigned char prev[SM4_BLOCK_LEN];
    size_t ct_len;
    size_t off = 0;
    size_t i;
    size_t out_len = 0;
    int ret;

    if (data_len < 2 * SM4_BLOCK_LEN || (data_len - SM4_BLOCK_LEN) % SM4_BLOCK_LEN != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    ct_len = data_len - SM4_BLOCK_LEN;

    out = (unsigned char*)malloc(ct_len);
    if (out == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    memcpy(prev, data, SM4_BLOCK_LEN);

    sm4_set_decrypt_key(&sm4_key, key);
    while (off < ct_len) {
        unsigned char block[SM4_BLOCK_LEN];
        sm4_decrypt(&sm4_key, data + SM4_BLOCK_LEN + off, block);
        for (i = 0; i < SM4_BLOCK_LEN; i++) {
            out[off + i] = (unsigned char)(block[i] ^ prev[i]);
        }
        memcpy(prev, data + SM4_BLOCK_LEN + off, SM4_BLOCK_LEN);
        crossmool_secure_zero(block, sizeof(block));
        off += SM4_BLOCK_LEN;
    }
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));
    crossmool_secure_zero(prev, sizeof(prev));

    ret = sm4_pkcs7_unpad(out, ct_len, &out_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(out, ct_len);
        free(out);
        return ret;
    }

    *plaintext = out;
    *plaintext_len = out_len;
    return CROSSMOOL_SUCCESS;
}

/* ECB 加密：out = C */
static int sm4_ecb_encrypt_raw(const unsigned char* key,
                               const unsigned char* padded, size_t padded_len,
                               char** ciphertext_hex) {
    SM4_KEY sm4_key;
    unsigned char* out;
    int ret;

    out = (unsigned char*)malloc(padded_len);
    if (out == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    sm4_set_encrypt_key(&sm4_key, key);
    sm4_ecb_encrypt_blocks(&sm4_key, padded, out, padded_len);
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));

    ret = crossmool_hex_encode(out, padded_len, ciphertext_hex);
    free(out);
    return ret;
}

/* ECB 解密 */
static int sm4_ecb_decrypt_raw(const unsigned char* key,
                               const unsigned char* data, size_t data_len,
                               unsigned char** plaintext, size_t* plaintext_len) {
    SM4_KEY sm4_key;
    unsigned char* out;
    size_t out_len = 0;
    int ret;

    if (data_len == 0 || data_len % SM4_BLOCK_LEN != 0) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    out = (unsigned char*)malloc(data_len);
    if (out == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    sm4_set_decrypt_key(&sm4_key, key);
    sm4_ecb_decrypt_blocks(&sm4_key, data, out, data_len);
    crossmool_secure_zero(&sm4_key, sizeof(sm4_key));

    ret = sm4_pkcs7_unpad(out, data_len, &out_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(out, data_len);
        free(out);
        return ret;
    }

    *plaintext = out;
    *plaintext_len = out_len;
    return CROSSMOOL_SUCCESS;
}

/* hex key -> 16 字节；长度或字符非法一律拒绝（不静默截断） */
static int sm4_key_from_hex(const char* key_hex, unsigned char* key) {
    unsigned char* decoded = NULL;
    size_t decoded_len = 0;
    int ret;

    if (key_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    ret = crossmool_hex_decode(key_hex, &decoded, &decoded_len);
    if (ret != CROSSMOOL_SUCCESS) {
        return CROSSMOOL_ERR_KEY_INVALID;
    }
    if (decoded_len != CROSSMOOL_SM4_KEY_SIZE) {
        crossmool_secure_zero(decoded, decoded_len);
        free(decoded);
        return CROSSMOOL_ERR_KEY_INVALID;
    }
    memcpy(key, decoded, CROSSMOOL_SM4_KEY_SIZE);
    crossmool_secure_zero(decoded, decoded_len);
    free(decoded);
    return CROSSMOOL_SUCCESS;
}

int crossmool_sm4_encrypt_cbc_hex_iv(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const char* iv_hex,
    char** ciphertext_hex
) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char iv[CROSSMOOL_SM4_CBC_IV_SIZE];
    unsigned char* iv_raw = NULL;
    size_t iv_len = 0;
    unsigned char* padded = NULL;
    size_t padded_len = 0;
    int ret;

    if (key_hex == NULL || iv_hex == NULL || ciphertext_hex == NULL ||
        (plaintext == NULL && plaintext_len > 0)) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    *ciphertext_hex = NULL;

    ret = sm4_key_from_hex(key_hex, key);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }
    ret = crossmool_hex_decode(iv_hex, &iv_raw, &iv_len);
    if (ret != CROSSMOOL_SUCCESS || iv_len != CROSSMOOL_SM4_CBC_IV_SIZE) {
        if (iv_raw != NULL) {
            free(iv_raw);
        }
        crossmool_secure_zero(key, sizeof(key));
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    memcpy(iv, iv_raw, CROSSMOOL_SM4_CBC_IV_SIZE);
    free(iv_raw);

    ret = sm4_pkcs7_pad(plaintext, plaintext_len, &padded, &padded_len);
    if (ret == CROSSMOOL_SUCCESS) {
        ret = sm4_cbc_encrypt_raw(key, iv, padded, padded_len, ciphertext_hex);
    }

    if (padded != NULL) {
        crossmool_secure_zero(padded, padded_len);
        free(padded);
    }
    crossmool_secure_zero(key, sizeof(key));
    crossmool_secure_zero(iv, sizeof(iv));
    return ret;
}

int crossmool_sm4_generate_cbc_iv(unsigned char* iv) {
    if (iv == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    if (rand_bytes(iv, CROSSMOOL_SM4_CBC_IV_SIZE) != 1) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }

    return CROSSMOOL_SUCCESS;
}

int crossmool_sm4_encrypt_cbc_hex(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
) {
    unsigned char iv[CROSSMOOL_SM4_CBC_IV_SIZE];
    char iv_hex[CROSSMOOL_SM4_CBC_IV_SIZE * 2 + 1];
    static const char hex_digits[] = "0123456789abcdef";
    size_t i;
    int ret;

    if (key_hex == NULL || ciphertext_hex == NULL ||
        (plaintext == NULL && plaintext_len > 0)) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* CBC 需要 16 字节 IV；crossmool_sm4_generate_iv() 是 GCM 的 12 字节 IV，
     * 不能复用，这里走 CBC 专用的随机源。 */
    if (crossmool_sm4_generate_cbc_iv(iv) != CROSSMOOL_SUCCESS) {
        return CROSSMOOL_ERR_ENCRYPT_DECRYPT;
    }
    for (i = 0; i < CROSSMOOL_SM4_CBC_IV_SIZE; i++) {
        iv_hex[i * 2] = hex_digits[(iv[i] >> 4) & 0x0F];
        iv_hex[i * 2 + 1] = hex_digits[iv[i] & 0x0F];
    }
    iv_hex[CROSSMOOL_SM4_CBC_IV_SIZE * 2] = '\0';

    ret = crossmool_sm4_encrypt_cbc_hex_iv(key_hex, plaintext, plaintext_len, iv_hex, ciphertext_hex);
    crossmool_secure_zero(iv, sizeof(iv));
    crossmool_secure_zero(iv_hex, sizeof(iv_hex));
    return ret;
}

int crossmool_sm4_decrypt_cbc_hex(
    const char* key_hex,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char* raw = NULL;
    size_t raw_len = 0;
    int ret;

    if (key_hex == NULL || ciphertext_hex == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    *plaintext = NULL;
    *plaintext_len = 0;

    ret = sm4_key_from_hex(key_hex, key);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }
    ret = crossmool_hex_decode(ciphertext_hex, &raw, &raw_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(key, sizeof(key));
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    ret = sm4_cbc_decrypt_raw(key, raw, raw_len, plaintext, plaintext_len);
    crossmool_secure_zero(raw, raw_len);
    free(raw);
    crossmool_secure_zero(key, sizeof(key));
    return ret;
}

int crossmool_sm4_encrypt_ecb_hex(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char* padded = NULL;
    size_t padded_len = 0;
    int ret;

    if (key_hex == NULL || ciphertext_hex == NULL ||
        (plaintext == NULL && plaintext_len > 0)) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    *ciphertext_hex = NULL;

    ret = sm4_key_from_hex(key_hex, key);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }
    ret = sm4_pkcs7_pad(plaintext, plaintext_len, &padded, &padded_len);
    if (ret == CROSSMOOL_SUCCESS) {
        ret = sm4_ecb_encrypt_raw(key, padded, padded_len, ciphertext_hex);
    }
    if (padded != NULL) {
        crossmool_secure_zero(padded, padded_len);
        free(padded);
    }
    crossmool_secure_zero(key, sizeof(key));
    return ret;
}

int crossmool_sm4_decrypt_ecb_hex(
    const char* key_hex,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char* raw = NULL;
    size_t raw_len = 0;
    int ret;

    if (key_hex == NULL || ciphertext_hex == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    *plaintext = NULL;
    *plaintext_len = 0;

    ret = sm4_key_from_hex(key_hex, key);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }
    ret = crossmool_hex_decode(ciphertext_hex, &raw, &raw_len);
    if (ret != CROSSMOOL_SUCCESS) {
        crossmool_secure_zero(key, sizeof(key));
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    ret = sm4_ecb_decrypt_raw(key, raw, raw_len, plaintext, plaintext_len);
    crossmool_secure_zero(raw, raw_len);
    free(raw);
    crossmool_secure_zero(key, sizeof(key));
    return ret;
}
