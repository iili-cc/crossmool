#include "crossmool_util.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

// Base64 编码表
static const char base64_table[] = 
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Base64 解码表
static const int base64_decode_table[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
    -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1
};

/**
 * 判断字符串是否为 Base64 格式
 * @param str 输入字符串
 * @return 是 Base64 格式返回 1，否则返回 0
 */
int crossmool_is_base64_string(const char* str) {
    if (str == NULL || str[0] == '\0') {
        return 0;
    }
    
    size_t len = strlen(str);
    
    // Base64 长度必须是 4 的倍数
    if (len % 4 != 0) {
        return 0;
    }
    
    // 检查每个字符
    for (size_t i = 0; i < len; i++) {
        char c = str[i];
        
        // 允许换行符和回车符
        if (c == '\n' || c == '\r' || c == ' ') {
            continue;
        }
        
        // 检查是否为有效的 Base64 字符
        if (c == '=') {
            // 填充符只能出现在末尾
            if (i < len - 2) {
                return 0;
            }
            // 最后一个填充符后面不能有非填充符
            for (size_t j = i + 1; j < len; j++) {
                if (str[j] != '=' && str[j] != '\n' && str[j] != '\r' && str[j] != ' ') {
                    return 0;
                }
            }
        } else {
            int idx = (unsigned char)c;
            if (idx > 127 || base64_decode_table[idx] == -1) {
                return 0;
            }
        }
    }
    
    return 1;
}

/**
 * Base64 编码
 * @param data 输入数据
 * @param data_len 数据长度
 * @param base64_str 输出参数，存储 Base64 编码字符串
 * @return 成功返回 0，失败返回负数错误码
 * @note 调用者需调用 free() 释放 base64_str 内存
 */
int crossmool_base64_encode(const unsigned char* data, size_t data_len, char** base64_str) {
    if (data == NULL || base64_str == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    
    // 计算输出长度：每 3 字节输入生成 4 字节输出
    size_t encoded_len = (data_len / 3) * 4 + (data_len % 3 > 0 ? 4 : 0);
    encoded_len += 1;  // +1 for null terminator
    
    *base64_str = (char*)malloc(encoded_len);
    if (*base64_str == NULL) {
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }
    
    size_t i = 0, j = 0;
    size_t remaining = data_len;
    while (remaining > 0) {
        unsigned char b0 = data[i++];
        remaining--;
        
        (*base64_str)[j++] = base64_table[b0 >> 2];
        
        if (remaining > 0) {
            unsigned char b1 = data[i++];
            remaining--;
            (*base64_str)[j++] = base64_table[((b0 & 0x03) << 4) | (b1 >> 4)];
            
            if (remaining > 0) {
                unsigned char b2 = data[i++];
                remaining--;
                (*base64_str)[j++] = base64_table[((b1 & 0x0F) << 2) | (b2 >> 6)];
                (*base64_str)[j++] = base64_table[b2 & 0x3F];
            } else {
                /* Only 2 bytes in this group: 3rd char from b1 low, 4th char = padding */
                (*base64_str)[j++] = base64_table[((b1 & 0x0F) << 2)];
                (*base64_str)[j++] = '=';
            }
        } else {
            /* Only 1 byte in this group: 2nd char from b0 low, 3rd+4th = padding */
            (*base64_str)[j++] = base64_table[(b0 & 0x03) << 4];
            (*base64_str)[j++] = '=';
            (*base64_str)[j++] = '=';
        }
    }
    
    (*base64_str)[j] = '\0';
    
    return CROSSMOOL_SUCCESS;
}

/** 是否为允许出现在首尾的空白字符（内部空白仍然非法）。 */
static int base64_is_edge_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

/** 单个字符的 Base64 值：标准字母表 + RFC 4648 §5 的 URL-safe '-' / '_'。 */
static int base64_value(unsigned char c) {
    if (c >= 128) return -1;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return base64_decode_table[c];
}

/**
 * Base64 解码
 *
 * 遵循 RFC 4648：
 *   - §3.2 填充可选：不带 '=' 的输入只要能整除/余 2/余 3 也能解码；
 *     长度模 4 余 1 在结构上不可能编码任何字节，一律报错。
 *   - §5 同时接受 URL-safe 字母表 '-' / '_'（与 '+' / '/' 等价）。
 *   - 首尾允许空白（含 \t、\r、\n）；内部空白与任何非法字符一律报错，
 *     绝不静默丢弃（静默丢弃会把截断/脏数据解成"看起来合法"的短结果）。
 *   - 填充符只能出现在末尾，且最多两个。
 *
 * @param base64_str Base64 编码字符串
 * @param data 输出参数，存储解码后的数据（非 NULL，可 free）
 * @param data_len 输出参数，存储数据长度（空输入为 0）
 * @return 成功返回 0，失败返回负数错误码
 * @note 调用者需调用 free() 释放 data 内存
 */
int crossmool_base64_decode(const char* base64_str, unsigned char** data, size_t* data_len) {
    if (base64_str == NULL || data == NULL || data_len == NULL) {
        return CROSSMOOL_ERR_INVALID_PARAM;
    }
    
    size_t str_len = strlen(base64_str);

    /* 去掉首尾空白：允许调用方直接传入带换行的 PEM 片段。 */
    size_t begin = 0;
    size_t end = str_len;
    while (begin < end && base64_is_edge_space((unsigned char)base64_str[begin])) begin++;
    while (end > begin && base64_is_edge_space((unsigned char)base64_str[end - 1])) end--;

    /* 单遍扫描：统计数据字符/填充并校验结构，非法字符立即失败。 */
    size_t data_chars = 0;
    size_t pad_chars = 0;
    unsigned char* values = NULL;
    size_t body_len = end - begin;
    if (body_len > 0) {
        values = (unsigned char*)malloc(body_len);
        if (values == NULL) {
            return CROSSMOOL_ERR_MEMORY_ALLOC;
        }
    }

    int ok = 1;
    for (size_t i = begin; i < end; i++) {
        unsigned char c = (unsigned char)base64_str[i];
        if (c == '=') {
            pad_chars++;
            continue;
        }
        if (pad_chars > 0) {
            /* 填充之后又出现数据字符：'=' 不在末尾。 */
            ok = 0;
            break;
        }
        int v = base64_value(c);
        if (v < 0) {
            /* 含内部空白、控制字符、非法符号；不静默丢弃。 */
            ok = 0;
            break;
        }
        values[data_chars++] = (unsigned char)v;
    }

    if (!ok || pad_chars > 2) {
        free(values);
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    size_t remainder = data_chars % 4;
    if (remainder == 1) {
        /* A single trailing character cannot encode any byte. */
        free(values);
        return CROSSMOOL_ERR_FORMAT_CONVERSION;
    }

    size_t out_len = (data_chars / 4) * 3 + (remainder == 0 ? 0 : remainder - 1);

    /* 空输入也返回一块可 free 的缓冲区，调用方无需特判。 */
    unsigned char* out = (unsigned char*)malloc(out_len + 1);
    if (out == NULL) {
        free(values);
        return CROSSMOOL_ERR_MEMORY_ALLOC;
    }

    size_t j = 0;
    size_t i = 0;
    while (i + 4 <= data_chars) {
        out[j++] = (unsigned char)((values[i] << 2) | (values[i + 1] >> 4));
        out[j++] = (unsigned char)((values[i + 1] << 4) | (values[i + 2] >> 2));
        out[j++] = (unsigned char)((values[i + 2] << 6) | values[i + 3]);
        i += 4;
    }
    if (data_chars - i > 1) {
        out[j++] = (unsigned char)((values[i] << 2) | (values[i + 1] >> 4));
    }
    if (data_chars - i > 2) {
        out[j++] = (unsigned char)((values[i + 1] << 4) | (values[i + 2] >> 2));
    }

    free(values);
    out[j] = '\0';   /* 方便调用方当 C 字符串使用；不计入 data_len */
    *data = out;
    *data_len = j;

    return CROSSMOOL_SUCCESS;
}