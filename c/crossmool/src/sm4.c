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
 * 内部：使用调用方提供的 IV 执行 GCM 加密
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 */
static int sm4_gcm_encrypt_hex_with_iv(
    const unsigned char* key,
    const unsigned char* iv,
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
            NULL, 0, plaintext, plaintext_len,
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
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 生成随机 IV */
    ret = crossmool_sm4_generate_iv(iv);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    return sm4_gcm_encrypt_hex_with_iv(key, iv, plaintext, plaintext_len, ciphertext_hex);
}

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 HEX 字符串）
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param iv 调用方指定的 IV（12 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note 该接口用于跨语言互通测试等需要固定 IV 复现密文的场景，
 *       常规业务请使用 crossmool_sm4_encrypt_gcm_hex() 由库内部生成随机 IV。
 */
int crossmool_sm4_encrypt_gcm_hex_iv(
    const unsigned char* key,
    const unsigned char* iv,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
) {
    if (key == NULL || iv == NULL || plaintext == NULL || ciphertext_hex == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    return sm4_gcm_encrypt_hex_with_iv(key, iv, plaintext, plaintext_len, ciphertext_hex);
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
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    unsigned char* ciphertext = NULL;
    unsigned char tag[CROSSMOOL_SM4_GCM_TAG_SIZE];
    unsigned char* combined = NULL;
    size_t combined_len;
    SM4_KEY sm4_key;
    int ret;

    if (key == NULL || plaintext == NULL || ciphertext_base64 == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* 生成随机 IV */
    ret = crossmool_sm4_generate_iv(iv);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    /* 分配密文缓冲区（GCM 密文长度与明文相同，无填充） */
    ciphertext = (unsigned char*)malloc(plaintext_len);
    if (ciphertext == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    /* 设置加密密钥并执行 GCM 加密 */
    sm4_set_encrypt_key(&sm4_key, key);
    if (sm4_gcm_encrypt(&sm4_key, iv, CROSSMOOL_SM4_GCM_IV_SIZE,
            NULL, 0, plaintext, plaintext_len,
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
        free(ciphertext);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    memcpy(combined, iv, CROSSMOOL_SM4_GCM_IV_SIZE);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE, ciphertext, plaintext_len);
    memcpy(combined + CROSSMOOL_SM4_GCM_IV_SIZE + plaintext_len, tag, CROSSMOOL_SM4_GCM_TAG_SIZE);

    free(ciphertext);

    /* Base64 编码 */
    ret = crossmool_base64_encode(combined, combined_len, ciphertext_base64);

    free(combined);

    return ret;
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
    unsigned char* decoded = NULL;
    size_t decoded_len = 0;
    const unsigned char* iv;
    const unsigned char* ciphertext;
    const unsigned char* tag;
    size_t ciphertext_len;
    unsigned char* output = NULL;
    SM4_KEY sm4_key;
    int ret;

    if (key == NULL || ciphertext_hex == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* HEX 解码 */
    ret = crossmool_hex_decode(ciphertext_hex, &decoded, &decoded_len);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

    /* 检查最小长度：IV(12) + Tag(16) = 28 字节 */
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
            NULL, 0, ciphertext, ciphertext_len,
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
 * SM4 GCM 模式解密（从 Base64 字符串）
 * 输入格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 */
int crossmool_sm4_decrypt_gcm_base64(
    const unsigned char* key,
    const char* ciphertext_base64,
    unsigned char** plaintext,
    size_t* plaintext_len
) {
    unsigned char* decoded = NULL;
    size_t decoded_len = 0;
    const unsigned char* iv;
    const unsigned char* ciphertext;
    const unsigned char* tag;
    size_t ciphertext_len;
    unsigned char* output = NULL;
    SM4_KEY sm4_key;
    int ret;

    if (key == NULL || ciphertext_base64 == NULL || plaintext == NULL || plaintext_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }

    /* Base64 解码 */
    ret = crossmool_base64_decode(ciphertext_base64, &decoded, &decoded_len);
    if (ret != CROSSMOOL_SUCCESS) {
        return ret;
    }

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
            NULL, 0, ciphertext, ciphertext_len,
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

/* UTF-8 string convenience wrappers */

int crossmool_sm4_encrypt_gcm_str_hex(const unsigned char* key, const char* plaintext_str, char** ciphertext_hex) {
    if (!key || !plaintext_str || !ciphertext_hex) return CROSSMOOL_ERR_INVALID_PARAM;
    return crossmool_sm4_encrypt_gcm_hex(key, (const unsigned char*)plaintext_str, strlen(plaintext_str), ciphertext_hex);
}

int crossmool_sm4_encrypt_gcm_str_base64(const unsigned char* key, const char* plaintext_str, char** ciphertext_base64) {
    if (!key || !plaintext_str || !ciphertext_base64) return CROSSMOOL_ERR_INVALID_PARAM;
    return crossmool_sm4_encrypt_gcm_base64(key, (const unsigned char*)plaintext_str, strlen(plaintext_str), ciphertext_base64);
}

int crossmool_sm4_decrypt_gcm_hex_str(const unsigned char* key, const char* ciphertext_hex, char** plaintext_str) {
    if (!key || !ciphertext_hex || !plaintext_str) return CROSSMOOL_ERR_INVALID_PARAM;
    unsigned char* pt = NULL;
    size_t pt_len = 0;
    int ret = crossmool_sm4_decrypt_gcm_hex(key, ciphertext_hex, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    *plaintext_str = (char*)malloc(pt_len + 1);
    if (!*plaintext_str) { free(pt); return CROSSMOOL_ERR_MEMORY_ALLOC; }
    memcpy(*plaintext_str, pt, pt_len);
    (*plaintext_str)[pt_len] = '\0';
    free(pt);
    return CROSSMOOL_SUCCESS;
}

int crossmool_sm4_decrypt_gcm_base64_str(const unsigned char* key, const char* ciphertext_base64, char** plaintext_str) {
    if (!key || !ciphertext_base64 || !plaintext_str) return CROSSMOOL_ERR_INVALID_PARAM;
    unsigned char* pt = NULL;
    size_t pt_len = 0;
    int ret = crossmool_sm4_decrypt_gcm_base64(key, ciphertext_base64, &pt, &pt_len);
    if (ret != CROSSMOOL_SUCCESS) return ret;
    *plaintext_str = (char*)malloc(pt_len + 1);
    if (!*plaintext_str) { free(pt); return CROSSMOOL_ERR_MEMORY_ALLOC; }
    memcpy(*plaintext_str, pt, pt_len);
    (*plaintext_str)[pt_len] = '\0';
    free(pt);
    return CROSSMOOL_SUCCESS;
}
