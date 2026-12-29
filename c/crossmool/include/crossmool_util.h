#ifndef CROSSMOOL_UTIL_H
#define CROSSMOOL_UTIL_H

#include "crossmool_error.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * 判断字符串是否为 HEX 格式
 * @param str 输入字符串
 * @return 是 HEX 格式返回 1，否则返回 0
 */
CROSSMOOL_API int crossmool_is_hex_string(const char* str);

/**
 * 判断字符串是否为 Base64 格式
 * @param str 输入字符串
 * @return 是 Base64 格式返回 1，否则返回 0
 */
CROSSMOOL_API int crossmool_is_base64_string(const char* str);

/**
 * HEX 编码
 * @param data 输入数据
 * @param data_len 数据长度
 * @param hex_str 输出参数，存储 HEX 编码字符串
 * @return 成功返回 0，失败返回负数错误码
 * @note hex_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_hex_encode(const unsigned char* data, size_t data_len, char** hex_str);

/**
 * HEX 解码
 * @param hex_str HEX 编码字符串
 * @param data 输出参数，存储解码后的数据
 * @param data_len 输出参数，存储数据长度
 * @return 成功返回 0，失败返回负数错误码
 * @note data 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_hex_decode(const char* hex_str, unsigned char** data, size_t* data_len);

/**
 * Base64 编码
 * @param data 输入数据
 * @param data_len 数据长度
 * @param base64_str 输出参数，存储 Base64 编码字符串
 * @return 成功返回 0，失败返回负数错误码
 * @note base64_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_base64_encode(const unsigned char* data, size_t data_len, char** base64_str);

/**
 * Base64 解码
 * @param base64_str Base64 编码字符串
 * @param data 输出参数，存储解码后的数据
 * @param data_len 输出参数，存储数据长度
 * @return 成功返回 0，失败返回负数错误码
 * @note data 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_base64_decode(const char* base64_str, unsigned char** data, size_t* data_len);

/**
 * 字符串转字节数组（支持字符集）
 * @param str 输入字符串
 * @param charset 字符集（如"UTF-8"、"GBK"）
 * @param data 输出参数，存储字节数组
 * @param data_len 输出参数，存储字节长度
 * @return 成功返回 0，失败返回负数错误码
 * @note data 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_string_to_bytes(
    const char* str,
    const char* charset,
    unsigned char** data,
    size_t* data_len
);

/**
 * 字节数组转字符串（支持字符集）
 * @param data 字节数组
 * @param data_len 字节长度
 * @param charset 字符集
 * @param str 输出参数，存储字符串
 * @return 成功返回 0，失败返回负数错误码
 * @note str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_bytes_to_string(
    const unsigned char* data,
    size_t data_len,
    const char* charset,
    char** str
);

/**
 * 安全擦除内存（编译器不会优化掉）
 *
 * Overwrites len bytes at ptr with zeros using a mechanism the compiler may not
 * elide (SecureZeroMemory / explicit_bzero / volatile writes). Use it on any
 * stack or heap copy of private keys, scalar values, key schedules and KDF
 * intermediate buffers right before the buffer goes out of scope or is freed.
 * @param ptr 待擦除缓冲区起始地址（NULL 安全跳过）
 * @param len 待擦除字节数
 */
CROSSMOOL_API void crossmool_secure_zero(void* ptr, size_t len);

/**
 * 复制一个以 NUL 结尾的字符串（可移植的 strdup，1.5.1 新增）
 *
 * 内部用于给 keypair 的 `_hex` / `_base64` 视图建立独立副本。
 * `_strdup()` 只在 MSVC 存在，MinGW/GCC/Clang/Linux 下没有这个符号，
 * 因此对外提供一个自己的实现。返回的内存需用 crossmool_free() 释放。
 *
 * @param s 源字符串（NULL 时返回 NULL）
 * @return 新分配的副本，失败返回 NULL
 */
CROSSMOOL_API char* crossmool_strdup(const char* s);

/**
 * 清理全局资源（可选调用）
 */
CROSSMOOL_API void crossmool_cleanup(void);

#ifdef __cplusplus
}
#endif

#endif // CROSSMOOL_UTIL_H