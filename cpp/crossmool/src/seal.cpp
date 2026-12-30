/*
 * crossmool 1.10.0 — Seal 傻瓜门面（C++ 实现）
 *
 * 本文件**只做门面**：参数校验、默认值填充、Hex/Base64 自动识别、
 * 明文字节与 UTF-8 校验、异常语义统一。
 * 全部密码学运算复用既有实现：
 *   SM4-GCM  → SM4Util::encryptGcmWithAad / decryptGcmWithAad
 *   SM3      → SM3Util::digestToHex
 *   HMAC-SM3 → SM3Util::hmacToStr
 *   SM2      → SM2Util::signToHex / verify
 * 不复制算法、不改线格式、不触碰任何 USE_GMSSL 分支。
 */

#include "seal.h"

#include "SM2Util.h"
#include "SM3Util.h"
#include "SM4Util.h"
#include "Base64Util.h"
#include "HexUtil.h"

#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

namespace crossmool {
namespace seal {
namespace {

typedef std::vector<unsigned char> Bytes;

/* ---- 入参格式规约（契约 §4 B-1/B-2/B-5/B-6） ---------------------------- */

const std::size_t kKeyHexLen = 32;        /* 16 字节 SM4 密钥 / HMAC 密钥 */
const std::size_t kIvHexLen = 24;         /* 12 字节 GCM IV */
const std::size_t kPrivateKeyHexLen = 64; /* 32 字节 SM2 原始私钥 */
const std::size_t kPublicKeyHexLen = 130; /* 65 字节 04‖X‖Y 公钥 */

bool isHexString(const std::string& value) {
    if (value.empty() || value.size() % 2 != 0) {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        const bool digit = (c >= '0' && c <= '9');
        const bool lower = (c >= 'a' && c <= 'f');
        const bool upper = (c >= 'A' && c <= 'F');
        if (!digit && !lower && !upper) {
            return false;
        }
    }
    return true;
}

/* 按 2 字符一组解码；调用前必须已通过 isHexString / 长度校验。
   直接复用 HexUtil（大小写 Hex 都接受），门面不重复实现编码转换。 */
Bytes hexToBytes(const std::string& hex) {
    return HexUtil::decodeHexStr(hex);
}

Bytes stringToBytes(const std::string& text) {
    return Bytes(text.begin(), text.end());
}

/* 32 位 Hex key → 16 字节（B-1 / B-5）；不符合即入参错误。 */
Bytes requireKeyBytes(const std::string& keyHex, const char* what) {
    if (keyHex.empty()) {
        throw std::invalid_argument(std::string(what) + " must not be empty");
    }
    if (keyHex.size() != kKeyHexLen || !isHexString(keyHex)) {
        throw std::invalid_argument(std::string(what) + " must be 32 hex characters (16 bytes)");
    }
    return hexToBytes(keyHex);
}

/* IV：空 = 交给库随机生成；非空必须是 24 位 Hex（B-2）。 */
Bytes optionalIvBytes(const std::string& ivHex) {
    if (ivHex.empty()) {
        return Bytes();
    }
    if (ivHex.size() != kIvHexLen || !isHexString(ivHex)) {
        throw std::invalid_argument("iv must be 24 hex characters (12 bytes) when provided");
    }
    return hexToBytes(ivHex);
}

/* ---- B-9：解密结果必须是合法 UTF-8，不能静默替换字符 ------------------ */

bool isValidUtf8(const std::string& text) {
    std::size_t i = 0;
    const std::size_t n = text.size();
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        std::size_t extra = 0;
        unsigned int codepoint = 0;
        unsigned int minCodepoint = 0;

        if (c < 0x80) {
            ++i;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            extra = 1;
            codepoint = c & 0x1Fu;
            minCodepoint = 0x80u;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            codepoint = c & 0x0Fu;
            minCodepoint = 0x800u;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            codepoint = c & 0x07u;
            minCodepoint = 0x10000u;
        } else {
            return false; /* 续字节打头或 5/6 字节形态（UTF-8 不允许） */
        }

        if (i + extra >= n) {
            return false; /* 截断 */
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            const unsigned char cc = static_cast<unsigned char>(text[i + k]);
            if ((cc & 0xC0) != 0x80) {
                return false; /* 非法续字节 */
            }
            codepoint = (codepoint << 6) | (cc & 0x3Fu);
        }

        if (codepoint < minCodepoint) {
            return false; /* overlong 编码 */
        }
        if (codepoint >= 0xD800u && codepoint <= 0xDFFFu) {
            return false; /* UTF-16 代理区，UTF-8 非法 */
        }
        if (codepoint > 0x10FFFFu) {
            return false; /* 超出 Unicode 范围 */
        }
        i += extra + 1;
    }
    return true;
}

} // namespace

/* 异常语义统一（契约 §3 + §4 B-7）：
 *   入参错误保持 std::invalid_argument；已知运算失败保持 std::runtime_error；
 *   其它标准异常统一升级为 std::runtime_error，绝不让意外异常类型漏给调用方。 */
#define CROSSMOOL_SEAL_CATCH_TAIL                                         \
    catch (const std::invalid_argument&) { throw; }                       \
    catch (const std::runtime_error&) { throw; }                          \
    catch (const std::exception& e) {                                     \
        throw std::runtime_error(std::string("seal operation failed: ") + e.what()); \
    }

std::string keygen() {
    try {
        /* SM4Util::generateKeyAsHex() 已是 32 位小写 Hex（CSPRNG）。 */
        const std::string key = SM4Util::generateKeyAsHex();
        if (key.size() != kKeyHexLen || !isHexString(key)) {
            throw std::runtime_error("SM4 key generation returned an unexpected encoding");
        }
        return key;
    } catch (...) {
        /* 生成失败（CSPRNG 不可用）属运算错误。 */
        throw std::runtime_error("seal keygen failed");
    }
}

std::string encrypt(const std::string& plain,
                    const std::string& keyHex,
                    const std::string& aad,
                    const std::string& ivHex) {
    try {
        const Bytes key = requireKeyBytes(keyHex, "key");
        const Bytes iv = optionalIvBytes(ivHex); /* 空 → 库内部随机 12 字节 */
        const Bytes plainBytes = stringToBytes(plain);
        const Bytes aadBytes = stringToBytes(aad); /* 空 AAD 与「不参与」逐字节等价 */

        /* toBase64=false 显式写出：门面固定小写 Hex 输出（B-10）。 */
        return SM4Util::encryptGcmWithAad(key, plainBytes, iv, aadBytes, false);
    } CROSSMOOL_SEAL_CATCH_TAIL
}

std::string decrypt(const std::string& sealed,
                    const std::string& keyHex,
                    const std::string& aad) {
    try {
        const Bytes key = requireKeyBytes(keyHex, "key");
        if (sealed.empty()) {
            throw std::invalid_argument("sealed must not be empty");
        }

        /* 自动识别（契约 §2 / 测试 6）：偶数长度且全 hex 字符 → Hex 分支，
           否则 → Base64 分支。底层 decryptGcmWithAad 用完全相同的判定规则，
           这里直接交给它，因此调用方无需声明编码。 */
        const bool looksLikeHex = (sealed.size() % 2 == 0) && isHexString(sealed);
        if (!looksLikeHex && !Base64Util::isBase64String(sealed)) {
            throw std::invalid_argument("sealed must be Hex or Base64 encoded string");
        }

        const Bytes aadBytes = stringToBytes(aad);
        const Bytes plainBytes = SM4Util::decryptGcmWithAad(key, sealed, aadBytes);

        const std::string plain(plainBytes.begin(), plainBytes.end());
        if (!isValidUtf8(plain)) {
            /* B-9：不静默替换字符，直接报错。 */
            throw std::runtime_error("decrypted plaintext is not valid UTF-8");
        }
        return plain;
    } CROSSMOOL_SEAL_CATCH_TAIL
}

std::string digest(const std::string& data) {
    try {
        return SM3Util::digestToHex(stringToBytes(data));
    } CROSSMOOL_SEAL_CATCH_TAIL
}

std::string hmac(const std::string& data, const std::string& keyHex) {
    try {
        const Bytes key = requireKeyBytes(keyHex, "key");
        return SM3Util::hmacToStr(key, stringToBytes(data), false);
    } CROSSMOOL_SEAL_CATCH_TAIL
}

std::string sign(const std::string& data, const std::string& privateKeyHex) {
    try {
        if (privateKeyHex.size() != kPrivateKeyHexLen || !isHexString(privateKeyHex)) {
            throw std::invalid_argument(
                "privateKey must be 64 hex characters (32-byte raw SM2 scalar)");
        }
        return SM2Util::signToHex(privateKeyHex, data);
    } CROSSMOOL_SEAL_CATCH_TAIL
}

bool verify(const std::string& data,
            const std::string& signatureHex,
            const std::string& publicKeyHex) {
    try {
        if (publicKeyHex.size() != kPublicKeyHexLen || !isHexString(publicKeyHex)) {
            throw std::invalid_argument(
                "publicKey must be 130 hex characters (04 || X || Y)");
        }
        if (signatureHex.empty() || !isHexString(signatureHex)) {
            throw std::invalid_argument("signature must be a non-empty even-length hex string");
        }
        /* B-7：签名无效只返回 false（底层 sm2_verify_finish <= 0 即 false），不抛异常。 */
        return SM2Util::verify(publicKeyHex, data, signatureHex);
    } CROSSMOOL_SEAL_CATCH_TAIL
}

} // namespace seal
} // namespace crossmool