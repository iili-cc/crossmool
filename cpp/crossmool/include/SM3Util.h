#ifndef SM3UTIL_H
#define SM3UTIL_H

#include "crossmool_config.h"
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
     * Generate random key for HMAC-SM3 with specified length
     */
    static std::vector<unsigned char> generateHmacKey(int keyLengthInBytes = 32);

    /**
     * Generate random key for HMAC-SM3 and return as hex or base64 string
     */
    static std::string generateHmacKeyToStr(int keyLengthInBytes = 32, bool toBase64 = false);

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