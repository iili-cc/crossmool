#ifndef CROSSMOOL_SM4_H
#define CROSSMOOL_SM4_H

#include "crossmool_error.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CROSSMOOL_SM4_KEY_SIZE 16       // SM4 密钥长度（16 字节）
#define CROSSMOOL_SM4_GCM_IV_SIZE 12    // GCM IV 长度（12 字节 = 96 bits）
#define CROSSMOOL_SM4_GCM_TAG_SIZE 16   // GCM 认证标签长度（16 字节 = 128 bits）

/**
 * 生成 SM4 密钥
 * @param key 输出参数，存储生成的密钥（至少 16 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm4_generate_key(unsigned char* key);

/**
 * 生成 SM4 密钥（返回 HEX 字符串）
 * @param key_hex 输出参数，存储 HEX 编码的密钥
 * @return 成功返回 0，失败返回负数错误码
 * @note key_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_generate_key_hex(char** key_hex);

/**
 * 生成 SM4 密钥（返回 Base64 字符串）
 * @param key_base64 输出参数，存储 Base64 编码的密钥
 * @return 成功返回 0，失败返回负数错误码
 * @note key_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_generate_key_base64(char** key_base64);

/**
 * 解析 HEX 密钥字符串
 * @param hex_key HEX 编码的密钥字符串
 * @param key 输出参数，存储解析后的密钥（至少 16 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm4_parse_hex_key(const char* hex_key, unsigned char* key);

/**
 * 生成随机 IV（12 字节）
 * @param iv 输出参数，存储生成的 IV（至少 12 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm4_generate_iv(unsigned char* iv);

/**
 * SM4 GCM 模式加密（返回 HEX 字符串）【优先使用】
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_hex(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
);

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 HEX 字符串）
 * 输出格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param iv 调用方指定的 IV（12 字节）；**传 NULL 则由库生成随机 12 字节 IV**（1.9.2）
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 *       该接口用于跨语言互通测试等需要固定 IV 复现密文的场景；
 *       常规业务请使用 crossmool_sm4_encrypt_gcm_hex() 由库内部生成随机 IV。
 *       1.8.0：参数顺序由 (key, iv, 明文) 改为 (key, 明文, iv)。
 *       1.9.2：统一规则——iv == NULL（或 iv 长度 0）表示"由库生成随机 12 字节 IV"，
 *              只有实际传入的 IV 长度不是 12 字节才报参数错误；key/plaintext/
 *              ciphertext_hex 仍要求非 NULL。IV 始终随密文输出，线格式不变。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_hex_iv(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    char** ciphertext_hex
);

/**
 * SM4 GCM 模式加密（返回 Base64 字符串）
 * 输出格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param ciphertext_base64 输出参数，存储 Base64 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_base64(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_base64
);

/**
 * SM4 GCM 模式加密（使用调用方指定的 IV，返回 Base64 字符串）
 * 输出格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param plaintext 明文数据
 * @param plaintext_len 明文长度
 * @param iv 调用方指定的 IV（12 字节）；**传 NULL 则由库生成随机 12 字节 IV**（1.9.2）
 * @param ciphertext_base64 输出参数，存储 Base64 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 *       与 crossmool_sm4_encrypt_gcm_hex_iv() 对称：同一组 (key, 明文, iv)
 *       下，Hex 与 Base64 出口编码的是同一串 IV‖CT‖Tag 字节。
 *       1.8.0：参数顺序由 (key, iv, 明文) 改为 (key, 明文, iv)。
 *       1.9.2：iv == NULL → 随机 12 字节 IV；线格式不变。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_base64_iv(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    char** ciphertext_base64
);

/**
 * SM4 GCM 模式解密（从 HEX 字符串）【优先使用】
 * 输入格式：Hex(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param ciphertext_hex HEX 编码的（IV + 密文 + Tag）
 * @param plaintext 输出参数，存储解密后的明文
 * @param plaintext_len 输出参数，存储明文长度
 * @return 成功返回 0，失败返回负数错误码
 * @note plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_hex(
    const unsigned char* key,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/**
 * SM4 GCM 模式解密（从 Base64 字符串）
 * 输入格式：Base64(IV[12字节] + 密文 + Tag[16字节])
 * @param key 密钥（16 字节）
 * @param ciphertext_base64 Base64 编码的（IV + 密文 + Tag）
 * @param plaintext 输出参数，存储解密后的明文
 * @param plaintext_len 输出参数，存储明文长度
 * @return 成功返回 0，失败返回负数错误码
 * @note plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_base64(
    const unsigned char* key,
    const char* ciphertext_base64,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/* ====================================================
 * AAD（附加认证数据）变体
 *
 * 语义（8 种语言一致）：AAD 参与 Tag 计算、不写入密文；接收方必须提供
 * 完全相同的 AAD 才能解密成功（不一致 → CROSSMOOL_ERR_ENCRYPT_DECRYPT）。
 * aad 传 NULL / aad_len 传 0 时，密文与不带 AAD 的同名函数逐字节相同，
 * 因此纯空 AAD 的老实现与新实现互相可解。
 *
 * 线格式不变：Hex/Base64(IV[12] ‖ CT ‖ Tag[16])；AAD 属于调用双方的约定，
 * 不进记录。跨语言互通的前提是两端 AAD 相同（都不传即双方为空）。
 * ==================================================== */

/**
 * SM4 GCM 模式加密（返回 HEX 字符串，带 AAD，随机 IV）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_hex_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
);

/**
 * SM4 GCM 模式加密（返回 HEX 字符串，带 AAD，固定 IV）
 * 1.8.0：参数顺序为 (key, 明文, len, iv, aad)
 * @param iv 调用方指定的 IV（12 字节）；**传 NULL 则由库生成随机 12 字节 IV**（1.9.2）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 *       1.9.2：iv == NULL → 随机 IV；IV 随密文输出，线格式 Hex(IV(12)‖CT‖Tag(16)) 不变。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_hex_iv_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
);

/**
 * SM4 GCM 模式加密（返回 Base64 字符串，带 AAD，随机 IV）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_base64_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
);

/**
 * SM4 GCM 模式加密（返回 Base64 字符串，带 AAD，固定 IV）
 * 1.8.0：参数顺序为 (key, 明文, len, iv, aad)
 * @param iv 调用方指定的 IV（12 字节）；**传 NULL 则由库生成随机 12 字节 IV**（1.9.2）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 *       1.9.2：iv == NULL → 随机 IV；IV 随密文输出，线格式 Base64(IV(12)‖CT‖Tag(16)) 不变。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_base64_iv_aad(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const unsigned char* iv,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
);

/**
 * SM4 GCM 模式解密（从 HEX 字符串，带 AAD）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note AAD 与加密端不一致时返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT，
 *       不会解出错误明文。plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_hex_aad(
    const unsigned char* key,
    const char* ciphertext_hex,
    const unsigned char* aad,
    size_t aad_len,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/**
 * SM4 GCM 模式解密（从 Base64 字符串，带 AAD）
 * @param aad 附加认证数据，可为 NULL；aad_len 为字节数
 * @note 语义与 crossmool_sm4_decrypt_gcm_hex_aad 一致。
 *       plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_base64_aad(
    const unsigned char* key,
    const char* ciphertext_base64,
    const unsigned char* aad,
    size_t aad_len,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/**
 * @deprecated 请使用 crossmool_sm4_encrypt_gcm_hex 或 crossmool_sm4_encrypt_gcm_base64
 * SM4 GCM 模式加密（返回 Base64 字符串，保持向后兼容）
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm(
    const unsigned char* key,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_base64
);

/**
 * @deprecated 请使用 crossmool_sm4_decrypt_gcm_hex 或 crossmool_sm4_decrypt_gcm_base64
 * SM4 GCM 模式解密（保持向后兼容）
 * @note plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm(
    const unsigned char* key,
    const char* ciphertext_base64,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/* ====================================================
 * 字符串便捷层的 AAD 变体（1.8.0 易用层）
 *
 * 每个函数都有成对的两版：
 *   带 _aad    —— 真正实现，AAD 参与 Tag 计算、不写入密文；
 *   不带 _aad  —— 直接委托带 _aad 版本并传 aad=NULL / aad_len=0。
 * 因此 aad 传 NULL 或 aad_len 传 0 时，两版输出逐字节相同；
 * 绝大多数不关心 AAD 的调用方用不带 _aad 的便捷版即可。
 * 参数顺序统一为：密钥 → 数据 → aad/aad_len → 输出参数。
 * ==================================================== */

/**
 * SM4 GCM 加密（UTF-8 字符串输入，返回 HEX 密文）
 * @param key 密钥（16 字节）
 * @param plaintext_str 明文字符串（UTF-8）
 * @param ciphertext_hex 输出 HEX 密文
 * @return 成功返回 0
 * @note 等价于 crossmool_sm4_encrypt_gcm_str_hex_aad(..., NULL, 0, ...)。
 *       ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_str_hex(
    const unsigned char* key,
    const char* plaintext_str,
    char** ciphertext_hex
);

/**
 * SM4 GCM 加密（UTF-8 字符串输入，返回 HEX 密文，带 AAD）
 * @param key 密钥（16 字节）
 * @param plaintext_str 明文字符串（UTF-8，长度由 strlen 决定）
 * @param aad 附加认证数据，可为 NULL；参与 Tag 计算但不写入密文
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @param ciphertext_hex 输出参数，存储 HEX 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note 接收方必须提供完全相同的 AAD 才能解密成功；
 *       ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_str_hex_aad(
    const unsigned char* key,
    const char* plaintext_str,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_hex
);

/**
 * SM4 GCM 加密（UTF-8 字符串输入，返回 Base64 密文）
 * @note 等价于 crossmool_sm4_encrypt_gcm_str_base64_aad(..., NULL, 0, ...)。
 *       ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_str_base64(
    const unsigned char* key,
    const char* plaintext_str,
    char** ciphertext_base64
);

/**
 * SM4 GCM 加密（UTF-8 字符串输入，返回 Base64 密文，带 AAD）
 * @param key 密钥（16 字节）
 * @param plaintext_str 明文字符串（UTF-8，长度由 strlen 决定）
 * @param aad 附加认证数据，可为 NULL；参与 Tag 计算但不写入密文
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @param ciphertext_base64 输出参数，存储 Base64 编码的 IV+密文+Tag
 * @return 成功返回 0，失败返回负数错误码
 * @note ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_encrypt_gcm_str_base64_aad(
    const unsigned char* key,
    const char* plaintext_str,
    const unsigned char* aad,
    size_t aad_len,
    char** ciphertext_base64
);

/**
 * SM4 GCM 解密（从 HEX 密文，返回 UTF-8 明文字符串）
 * @param key 密钥（16 字节）
 * @param ciphertext_hex HEX 密文
 * @param plaintext_str 输出 UTF-8 明文
 * @return 成功返回 0
 * @note 等价于 crossmool_sm4_decrypt_gcm_hex_str_aad(..., NULL, 0, ...)。
 *       plaintext_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_hex_str(
    const unsigned char* key,
    const char* ciphertext_hex,
    char** plaintext_str
);

/**
 * SM4 GCM 解密（从 HEX 密文，返回 UTF-8 明文字符串，带 AAD）
 * @param key 密钥（16 字节）
 * @param ciphertext_hex HEX 编码的 IV+密文+Tag
 * @param aad 附加认证数据，可为 NULL；必须与加密端完全一致（含长度）
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @param plaintext_str 输出参数，存储以 '\0' 结尾的 UTF-8 明文
 * @return 成功返回 0；AAD 不一致或 Tag 校验失败返回
 *         CROSSMOOL_ERR_ENCRYPT_DECRYPT，不会解出错误明文
 * @note plaintext_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_hex_str_aad(
    const unsigned char* key,
    const char* ciphertext_hex,
    const unsigned char* aad,
    size_t aad_len,
    char** plaintext_str
);

/**
 * SM4 GCM 解密（从 Base64 密文，返回 UTF-8 明文字符串）
 * @note 等价于 crossmool_sm4_decrypt_gcm_base64_str_aad(..., NULL, 0, ...)。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_base64_str(
    const unsigned char* key,
    const char* ciphertext_base64,
    char** plaintext_str
);

/**
 * SM4 GCM 解密（从 Base64 密文，返回 UTF-8 明文字符串，带 AAD）
 * @param key 密钥（16 字节）
 * @param ciphertext_base64 Base64 编码的 IV+密文+Tag
 * @param aad 附加认证数据，可为 NULL；必须与加密端完全一致（含长度）
 * @param aad_len AAD 字节数，aad 为 NULL 时必须为 0
 * @param plaintext_str 输出参数，存储以 '\0' 结尾的 UTF-8 明文
 * @return 成功返回 0；AAD 不一致或 Tag 校验失败返回
 *         CROSSMOOL_ERR_ENCRYPT_DECRYPT
 * @note 语义与 crossmool_sm4_decrypt_gcm_hex_str_aad 一致。
 *       plaintext_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆。
 */
CROSSMOOL_API int crossmool_sm4_decrypt_gcm_base64_str_aad(
    const unsigned char* key,
    const char* ciphertext_base64,
    const unsigned char* aad,
    size_t aad_len,
    char** plaintext_str
);

/* ==================================================================
 * SM4-CBC / SM4-ECB（1.6.0，DEPRECATED / 仅用于兼容老系统）
 * ==================================================================
 *
 * 为什么存在：跨系统对接时，对方系统 10 年前把 SM4-CBC 或 SM4-ECB 固化进了报文，
 * 改造代价不在本库这边。库不提供，调用方就只能自己拼 javax.crypto / OpenSSL /
 * 手写轮函数，那才是真正的风险点。
 *
 * 为什么标死弃用：
 *   - 两者都没有完整性保护（无认证标签），密文可被篡改且无法发现；
 *   - ECB 泄漏明文结构：相同明文块 → 相同密文块；
 *   - CBC 存在填充预言（padding oracle）与块重排风险，即使本库做了填充校验，
 *     也仍然不是认证加密。
 * **新项目禁止使用，一律用 crossmool_sm4_encrypt_gcm_hex()（GCM）。**
 *
 * 契约（与其余 7 个语言逐字节一致，详见 userdoc/sm4-cbc-ecb-spec.md）：
 *   - 密钥：16 字节；字符串形态为 32 个 hex 字符（与 GCM 相同）。
 *   - 填充：PKCS#7，块长 16；明文为空时产生一个整块填充。
 *   - CBC 输出：Hex(IV ‖ 密文)，IV 固定 16 字节且前置；解密取前 32 个 hex 字符为 IV。
 *   - ECB 输出：Hex(密文)，无 IV，确定性。
 *   - 解密必须校验填充，填充非法返回 CROSSMOOL_ERR_ENCRYPT_DECRYPT。
 *   - 输出缓冲由库分配，调用方用 crossmool_free() 释放。
 */

#define CROSSMOOL_SM4_CBC_IV_SIZE 16    /* CBC IV 长度（16 字节） */
#define CROSSMOOL_SM4_BLOCK_SIZE 16     /* SM4 分组长度（16 字节） */

/**
 * 生成 SM4-CBC 用的随机 IV（16 字节）
 *
 * 与 crossmool_sm4_generate_iv()（GCM 的 12 字节 IV）**不是**同一个东西：
 * 把 12 字节 IV 传给 CBC 会被拒绝。CBC 需要 CROSSMOOL_SM4_CBC_IV_SIZE 字节。
 *
 * 本函数本身不涉及 SM4-CBC 的弃用语义（生成随机数是中性的），因此**没有**标记 deprecated；
 * 但用它拼出的 CBC 密文仍无完整性保护。
 *
 * @param iv 输出缓冲，至少 CROSSMOOL_SM4_CBC_IV_SIZE（16）字节
 * @return 成功返回 0；失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm4_generate_cbc_iv(unsigned char* iv);

/**
 * SM4-CBC 加密（随机 IV，返回 HEX）
 * @param key_hex 32 个 hex 字符的密钥
 * @param plaintext 明文字节
 * @param plaintext_len 明文长度（0 合法）
 * @param ciphertext_hex 输出 Hex(IV ‖ 密文)，需 crossmool_free()
 * @return 成功返回 0
 * @deprecated 无完整性保护，新项目请使用 crossmool_sm4_encrypt_gcm_hex()
 */
CROSSMOOL_API CROSSMOOL_DEPRECATED("SM4-CBC has no integrity protection; use crossmool_sm4_encrypt_gcm_hex() instead")
int crossmool_sm4_encrypt_cbc_hex(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
);

/**
 * SM4-CBC 加密（指定 IV，返回 HEX）
 * 1.8.0：参数顺序为 (key, 明文, len, iv)，与 GCM 固定 IV 入口一致。
 * @param iv_hex 32 个 hex 字符的 IV（16 字节）；用于复现向量，业务代码不要用固定 IV
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 * @deprecated 无完整性保护，新项目请使用 crossmool_sm4_encrypt_gcm_hex()
 */
CROSSMOOL_API CROSSMOOL_DEPRECATED("SM4-CBC has no integrity protection; use crossmool_sm4_encrypt_gcm_hex() instead")
int crossmool_sm4_encrypt_cbc_hex_iv(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    const char* iv_hex,
    char** ciphertext_hex
);

/**
 * SM4-CBC 解密（HEX 输入，含 IV 前缀）
 * @param plaintext 输出明文字节，需 crossmool_free()；填充非法时返回错误且不产生输出
 * @deprecated 无完整性保护，新项目请使用 crossmool_sm4_decrypt_gcm_hex()
 */
CROSSMOOL_API CROSSMOOL_DEPRECATED("SM4-CBC has no integrity protection; use crossmool_sm4_decrypt_gcm_hex() instead")
int crossmool_sm4_decrypt_cbc_hex(
    const char* key_hex,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/**
 * SM4-ECB 加密（返回 HEX）
 * @note ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 * @deprecated ECB 泄漏明文结构且无完整性保护，新项目请使用 crossmool_sm4_encrypt_gcm_hex()
 */
CROSSMOOL_API CROSSMOOL_DEPRECATED("SM4-ECB leaks plaintext structure and has no integrity protection; use crossmool_sm4_encrypt_gcm_hex() instead")
int crossmool_sm4_encrypt_ecb_hex(
    const char* key_hex,
    const unsigned char* plaintext,
    size_t plaintext_len,
    char** ciphertext_hex
);

/**
 * SM4-ECB 解密（HEX 输入）
 * @note plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 * @deprecated ECB 泄漏明文结构且无完整性保护，新项目请使用 crossmool_sm4_decrypt_gcm_hex()
 */
CROSSMOOL_API CROSSMOOL_DEPRECATED("SM4-ECB leaks plaintext structure and has no integrity protection; use crossmool_sm4_decrypt_gcm_hex() instead")
int crossmool_sm4_decrypt_ecb_hex(
    const char* key_hex,
    const char* ciphertext_hex,
    unsigned char** plaintext,
    size_t* plaintext_len
);

#ifdef __cplusplus
}
#endif

#endif // CROSSMOOL_SM4_H
