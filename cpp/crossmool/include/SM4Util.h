#ifndef SM4UTIL_H
#define SM4UTIL_H

#include "crossmool_config.h"
#include <string>
#include <vector>

class CROSSMOOL_API SM4Util {
public:
    static std::vector<unsigned char> generateKey();

    static std::string generateKeyAsHex();

    static std::string generateKeyAsBase64();

    static std::vector<unsigned char> parseHexKey(const std::string& hexKey);

    /**
     * SM4 GCM 加密，返回 Hex(IV[12] + 密文 + Tag[16]) 默认，toBase64=true 返回 Base64
     */
    static std::string encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64 = false);

    /**
     * SM4 GCM 加密（使用调用方指定的 12 字节 IV）
     * 输出格式与 encryptGcm 相同：IV[12] + 密文 + Tag[16]
     *
     * 该接口用于跨语言互通测试等需要固定 IV 复现密文的场景；
     * 常规业务请使用 encryptGcm() 由库内部生成随机 IV。
     */
    static std::string encryptGcmWithIv(const std::vector<unsigned char>& key,
                                        const std::vector<unsigned char>& iv,
                                        const std::vector<unsigned char>& input,
                                        bool toBase64 = false);

    /**
     * SM4 GCM 解密，输入自动检测 Hex 或 Base64 格式
     */
    static std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded);

    /**
     * SM4 GCM 加密（字符串输入），返回 Base64(IV[12] + 密文 + Tag[16])
     */
    static std::string encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText);

    /**
     * SM4 GCM 解密返回字符串
     */
    static std::string decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextBase64);
};

// 1.5.1: `crossmool::SM4Util` alias; see the note in SM2Util.h.
namespace crossmool {
using ::SM4Util;
}

#endif // SM4UTIL_H
