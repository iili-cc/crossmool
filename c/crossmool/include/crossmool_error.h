#ifndef CROSSMOOL_ERROR_H
#define CROSSMOOL_ERROR_H

/* DLL 导出控制 */
#ifdef _MSC_VER
  #ifdef CROSSMOOL_BUILD_DLL
    #define CROSSMOOL_API __declspec(dllexport)
  #else
    #ifdef CROSSMOOL_USE_DLL
      #define CROSSMOOL_API __declspec(dllimport)
    #else
      #define CROSSMOOL_API
    #endif
  #endif
#else
  #define CROSSMOOL_API
#endif

/* 弃用标注（1.6.0）
 *
 * 用于标记"仅为兼容老系统而保留"的接口：SM4-CBC / SM4-ECB。
 * 这两种模式没有完整性保护，新项目禁止使用；编译器会在调用点直接告警，
 * 让接手的人一眼看到风险，而不是去翻文档。
 * 需要在本库内部或测试里使用（逐项验证历史向量）时，可定义
 * CROSSMOOL_ALLOW_DEPRECATED 关闭告警。
 */
#ifndef CROSSMOOL_ALLOW_DEPRECATED
  #if defined(_MSC_VER)
    #define CROSSMOOL_DEPRECATED(msg) __declspec(deprecated(msg))
  #elif defined(__GNUC__) || defined(__clang__)
    #define CROSSMOOL_DEPRECATED(msg) __attribute__((deprecated(msg)))
  #else
    #define CROSSMOOL_DEPRECATED(msg)
  #endif
#else
  #define CROSSMOOL_DEPRECATED(msg)
#endif

/* CROSSMOOL_DEPRECATED_MSG(msg) 是同一机制的可读别名（1.9.2）
 *
 * 语义与 CROSSMOOL_DEPRECATED 完全一致，只是把"带消息"这件事写进名字，
 * 让新加的弃用标注读起来更直白：
 *   CROSSMOOL_API CROSSMOOL_DEPRECATED_MSG("...") int foo(...);
 * 同样受 CROSSMOOL_ALLOW_DEPRECATED 控制。
 *
 * 1.9.3 现状：本宏当前无使用者——它唯二的使用点
 * crossmool_sm2_verify() / crossmool_sm2_verify_bytes() 已被直接删除
 * （保留弃用告警并不能消除 fail-open，所以 1.9.3 改为删符号）。
 * 宏本身按"未来统一口径"保留为过渡工具，不删除；新加弃用标注时可直接用它。
 */
#define CROSSMOOL_DEPRECATED_MSG(msg) CROSSMOOL_DEPRECATED(msg)

#ifdef __cplusplus
extern "C" {
#endif

// 成功状态码
// 成功判据是 CROSSMOOL_SUCCESS（0）；本库没有 CROSSMOOL_OK 宏。
// 外部用户实际踩过的坑：写 CROSSMOOL_OK 会编译不过（未定义标识符），
// 或自己定义成别的值后把失败当成功。判成功只认 CROSSMOOL_SUCCESS。
#define CROSSMOOL_SUCCESS  0

// 错误状态码
#define CROSSMOOL_ERR_INVALID_PARAM     -1  // 参数错误
#define CROSSMOOL_ERR_MEMORY_ALLOC      -2  // 内存分配失败
#define CROSSMOOL_ERR_ENCRYPT_DECRYPT   -3  // 加密/解密失败
#define CROSSMOOL_ERR_SIGN_VERIFY       -4  // 签名/验签失败
#define CROSSMOOL_ERR_FORMAT_CONVERSION -5  // 格式转换错误
#define CROSSMOOL_ERR_KEY_INVALID       -6  // 密钥无效
#define CROSSMOOL_ERR_CHARSET_INVALID   -7  // 字符集不支持

/**
 * 获取错误描述字符串
 * @param error_code 错误码
 * @return 错误描述字符串（静态字符串，无需释放）
 */
CROSSMOOL_API const char* crossmool_error_string(int error_code);

/**
 * 获取库版本号
 * @return 版本号字符串（格式：major.minor.patch）
 */
CROSSMOOL_API const char* crossmool_version(void);

/**
 * 释放本库返回的内存（1.5.1 新增）
 *
 * 本库所有输出参数（密文、明文、签名、密钥、PEM 等）都由库内部 malloc 分配。
 * 在 Windows 上直接调用应用侧的 free() 释放，一旦应用与 DLL 使用的 CRT 版本
 * 不同（/MD、静态 CRT、不同 VS 版本）就会破坏堆——这是跨 DLL 分配/释放的
 * 经典崩溃。用 crossmool_free() 释放即可，无需关心 CRT 如何链接。
 *
 * 对 NULL 安全；对非本库分配的指针行为未定义（与 free 相同）。
 * @param ptr 本库返回的指针
 */
CROSSMOOL_API void crossmool_free(void* ptr);

#ifdef __cplusplus
}
#endif

#endif // CROSSMOOL_ERROR_H