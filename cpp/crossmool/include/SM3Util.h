#ifndef SM3UTIL_H
#define SM3UTIL_H

#include "crossmool_config.h"
#include <initializer_list>
#include <string>
#include <vector>

class CROSSMOOL_API SM3Util {
public:
    /**
     * Generate SM3 hash for byte array
     */
    static std::vector<unsigned char> digest(const std::vector<unsigned char>& input);

    /**
     * Generate SM3 hash for byte array and return as hex string
     */
    static std::string digestToHex(const std::vector<unsigned char>& input);

    /**
     * Generate SM3 hash for byte array and return as hex or base64 string
     */
    static std::string digestToStr(const std::vector<unsigned char>& input, bool toBase64 = false);

    /**
     * Generate SM3 hash for string with specified charset and return as hex or base64 string.
     *
     * 1.5.1: this is the only string overload. A separate
     * `digestToStr(const std::string&)` used to sit next to it, and because this
     * one has defaults too, `digestToStr(msg)` was an ambiguous call that failed
     * to compile - the single most common way to hash a string. The default
     * arguments already cover that call form.
     */
    static std::string digestToStr(const std::string& input, const std::string& charset = "UTF-8", bool toBase64 = false);

    /**
     * 已删除（1.9.2）：拦下 digestToStr("abc", {}) 这类写法。
     *
     * 原因：`digestToStr("abc", {})` 里的 `{}` 不会报错，而是被静默当成
     * **charset 传了空字符串**（{} → std::string 走默认构造），于是调用方
     * 明明想表达「编码参数用默认值 / 空输入」，实际却把 charset 换成了 ""。
     * 参数含义被整体换位，输出与预期不符却没有任何提示。
     * 1.9.2 把 `{}` 从静默绑定变成编译期错误（initializer_list 精确匹配优先于
     * 用户自定义转换），与 SM4Util.h 的既定做法一致。
     *
     * 正确写法：不指定 charset/编码就写 digestToStr("abc")；
     *           要 Base64 就写 digestToStr("abc", "UTF-8", true)。
     */
    static std::string digestToStr(const std::string& input,
                                   std::initializer_list<int> ambiguousBraces) = delete;

    /**
     * Generate random key for HMAC-SM3 with specified length
     */
    static std::vector<unsigned char> generateHmacKey(int keyLengthInBytes = 32);

    /**
     * 已删除（1.9.2）：拦下 generateHmacKey({}) 这类写法。
     *
     * 原因：唯一形参是 int keyLengthInBytes，`{}` 会以标准转换静默绑定成
     * **0 字节长度**（等价于 generateHmacKey(0)），既没有任何告警，也看不出
     * 调用方是想「用默认 32 字节」还是「要一个空 key」。0 字节 key 后续再拿去
     * 做 HMAC 只会得到一个看不懂的错误。
     * 1.9.2 把 `{}` 从静默绑定变成编译期错误。
     *
     * 正确写法：用默认长度就写 generateHmacKey()；指定长度写 generateHmacKey(32)。
     */
    static std::vector<unsigned char> generateHmacKey(std::initializer_list<int> ambiguousBraces) = delete;

    /**
     * Generate random key for HMAC-SM3 and return as hex or base64 string
     */
    static std::string generateHmacKeyToStr(int keyLengthInBytes = 32, bool toBase64 = false);

    /**
     * 已删除（1.9.2）：拦下 SM3Util::generateHmacKeyToStr({}) 这类写法。
     *
     * 原因：第一形参是 int keyLengthInBytes，`{}` 静默绑定成 0 字节，随后在
     * 运行期抛出与「参数写错」毫无关联的异常（用户看到的是库内部报错，根本
     * 想不到是自己少写了一个长度）。1.9.2 把这种调用变成编译期错误。
     *
     * 正确写法：generateHmacKeyToStr()、（…, 32）或（…, 32, true）。
     */
    static std::string generateHmacKeyToStr(std::initializer_list<int> ambiguousBraces) = delete;

    /**
     * Perform HMAC-SM3 operation
     *
     * 1.8.0 canonical order: (key, data) —— the key comes first, like every
     * other keyed entry point in the library.
     */
    static std::vector<unsigned char> hmac(const std::vector<unsigned char>& key, const std::vector<unsigned char>& data);

    /**
     * Perform HMAC-SM3 operation with string parameters
     *
     * 1.8.0 canonical order: (key, data).
     */
    static std::vector<unsigned char> hmac(const std::string& key, const std::string& data);

    /**
     * Perform HMAC-SM3 operation and return as hex or base64 string
     *
     * 1.8.0 canonical order: (key, data, toBase64) —— the encoding flag stays last.
     */
    static std::string hmacToStr(const std::vector<unsigned char>& key, const std::vector<unsigned char>& data, bool toBase64 = false);

    /**
     * Perform HMAC-SM3 operation with string parameters and return as hex or base64 string
     *
     * 1.8.0 canonical order: (key, data, toBase64).
     */
    static std::string hmacToStr(const std::string& key, const std::string& data, bool toBase64 = false);

    /**
     * Verify HMAC-SM3 signature
     *
     * 1.8.0 canonical order: (key, data, receivedHmac).
     */
    static bool hmacVerify(const std::string& key, const std::string& data, const std::string& receivedHmac);
};

// 1.5.1: `crossmool::SM3Util` alias; see the note in SM2Util.h.
namespace crossmool {
using ::SM3Util;
}

#endif // SM3UTIL_H