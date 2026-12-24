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

#ifdef __cplusplus
extern "C" {
#endif

// 成功状态码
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