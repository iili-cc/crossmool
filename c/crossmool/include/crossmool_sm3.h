#ifndef CROSSMOOL_SM3_H
#define CROSSMOOL_SM3_H

#include "crossmool_error.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CROSSMOOL_SM3_DIGEST_SIZE 32  // SM3 杂凑值长度（32 字节）

/* HMAC-SM3 随机密钥的最小长度（1.9.2）
 *
 * 与 C++/C#/Java/JS/Python/Rust 统一：crossmool_sm3_generate_hmac_key() 与
 * crossmool_sm3_generate_hmac_key_hex() 要求 key_length >= 32 字节，否则
 * 返回 CROSSMOOL_ERR_INVALID_PARAM。32 字节 = HMAC 的块长门槛与 SM3 摘要
 * 长度，短于此长度的随机密钥熵不足，且会让 HMAC 的密钥填充走退化分支。
 * （1.9.1 及更早的 C 实现只拒绝 0，1–31 会正常返回，与本头文件注释矛盾。）
 */
#define CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH 32

/* ====================================================
 * 杂凑计算
 * ==================================================== */

/**
 * SM3 杂凑（返回字节数组）
 * @param data 输入数据
 * @param data_len 数据长度
 * @param digest 输出参数，存储杂凑值（至少 32 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm3_digest(
    const unsigned char* data,
    size_t data_len,
    unsigned char* digest
);

/**
 * SM3 杂凑（字节数组输入，返回 HEX 字符串）
 * @param data 输入数据
 * @param data_len 数据长度
 * @param digest_hex 输出参数
 * @return 成功返回 0，失败返回负数错误码
 * @note digest_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_digest_to_hex(
    const unsigned char* data,
    size_t data_len,
    char** digest_hex
);

/**
 * SM3 杂凑（字节数组输入，返回 Base64 字符串）
 * @note digest_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_digest_to_base64(
    const unsigned char* data,
    size_t data_len,
    char** digest_base64
);

/**
 * SM3 杂凑（字符串输入，返回 HEX 字符串）
 * @param str 输入字符串
 * @param charset 字符集（NULL 表示 UTF-8）
 * @param digest_hex 输出 HEX 杂凑值
 * @return 成功返回 0，失败返回负数错误码
 * @note digest_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_digest_str(
    const char* str,
    const char* charset,
    char** digest_hex
);

/**
 * SM3 杂凑（字符串输入，返回 Base64 字符串）
 * @note digest_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_digest_str_to_base64(
    const char* str,
    const char* charset,
    char** digest_base64
);

/* ====================================================
 * HMAC-SM3
 * ==================================================== */

/**
 * 生成 HMAC-SM3 密钥
 * @param key_length 密钥长度（字节，至少 CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH = 32）
 * @param key 输出参数，存储生成的密钥
 * @return 成功返回 0；key_length < 32 或 key == NULL 返回 CROSSMOOL_ERR_INVALID_PARAM，
 *         其它失败返回负数错误码
 * @note key 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 * @note 1.9.2：与其它 7 种语言统一，key_length < 32 一律报 CROSSMOOL_ERR_INVALID_PARAM
 */
CROSSMOOL_API int crossmool_sm3_generate_hmac_key(
    size_t key_length,
    unsigned char** key
);

/**
 * 生成 HMAC-SM3 密钥并直接输出 HEX 字符串（1.5.1 新增）
 *
 * 与其它语言一致：其它 7 种语言的 HMAC 接口都直接使用 HEX 密钥字符串，
 * 而 C 之前只能先生成裸字节密钥、再自己调用 crossmool_hex_encode 转换。
 * 该函数一步完成，密钥可直接写入数据库/配置文件，也可直接传给
 * crossmool_sm3_hmac_str / crossmool_sm3_hmac_verify。
 *
 * @param key_length 密钥长度（字节，至少 CROSSMOOL_SM3_MIN_HMAC_KEY_LENGTH = 32，推荐 32）
 * @param key_hex 输出参数，存储 HEX 密钥字符串（小写，长度为 2*key_length）
 * @return 成功返回 0；key_length < 32 或 key_hex == NULL 返回 CROSSMOOL_ERR_INVALID_PARAM，
 *         其它失败返回负数错误码
 * @note key_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 * @note 1.9.2：key_length < 32 的限制由 crossmool_sm3_generate_hmac_key() 继承，
 *       本函数不再单独判断，行为与裸字节版本完全一致
 */
CROSSMOOL_API int crossmool_sm3_generate_hmac_key_hex(
    size_t key_length,
    char** key_hex
);

/**
 * HMAC-SM3（字节数组输入，返回字节数组）
 * 1.8.0：密钥在前，数据在后（原顺序为 data, key）
 * @param key HMAC 密钥
 * @param key_len 密钥长度
 * @param data 输入数据
 * @param data_len 数据长度
 * @param mac 输出参数，存储 HMAC 值（至少 32 字节）
 * @return 成功返回 0，失败返回负数错误码
 */
CROSSMOOL_API int crossmool_sm3_hmac(
    const unsigned char* key,
    size_t key_len,
    const unsigned char* data,
    size_t data_len,
    unsigned char* mac
);

/**
 * HMAC-SM3（HEX 编码密钥，字节数组数据，返回 HEX 字符串）
 * @note hmac_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_hmac_hex(
    const char* key_hex,
    const unsigned char* data,
    size_t data_len,
    char** hmac_hex
);

/**
 * HMAC-SM3（字符串密钥和数据，返回 HEX 字符串）
 * 1.8.0：密钥在前，数据在后
 * @param key_str 密钥字符串
 * @param charset 密钥字符集（NULL 表示 UTF-8）
 * @param data_str 数据字符串
 * @param data_charset 数据字符集（NULL 表示 UTF-8）
 * @param hmac_hex 输出 HEX 格式 HMAC 值
 * @return 成功返回 0，失败返回负数错误码
 * @note hmac_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_hmac_str(
    const char* key_str,
    const char* charset,
    const char* data_str,
    const char* data_charset,
    char** hmac_hex
);

/**
 * HMAC-SM3（字符串接口，返回 HEX）
 * @param key HMAC 密钥（支持 HEX 或 Base64 字符串）
 * @param data 输入数据（支持 HEX、Base64 或 UTF-8 字符串）
 * @param mac_hex 输出参数，存储 HEX 编码的 HMAC 值
 * @return 成功返回 0，失败返回负数错误码
 * @note mac_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_hmac_to_hex(
    const char* key,
    const char* data,
    char** mac_hex
);

/**
 * HMAC-SM3（字符串接口，返回 Base64）
 * @note mac_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm3_hmac_to_base64(
    const char* key,
    const char* data,
    char** mac_base64
);

/**
 * 验证 HMAC-SM3（字符串接口）
 * 1.8.0：密钥在前，数据在后，接收到的 HMAC 垫底
 * @param key 密钥字符串
 * @param charset 密钥字符集（NULL 表示 UTF-8）
 * @param data 数据字符串
 * @param data_charset 数据字符集（NULL 表示 UTF-8）
 * @param received_mac 接收到的 HMAC（HEX 或 Base64）
 * @return 验证成功返回 1，失败返回 0，错误返回负数
 */
CROSSMOOL_API int crossmool_sm3_hmac_verify(
    const char* key,
    const char* charset,
    const char* data,
    const char* data_charset,
    const char* received_mac
);

#ifdef __cplusplus
}
#endif

#endif // CROSSMOOL_SM3_H
