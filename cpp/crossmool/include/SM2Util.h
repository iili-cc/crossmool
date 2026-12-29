#ifndef SM2UTIL_H
#define SM2UTIL_H

#include "crossmool_config.h"
#include <initializer_list>
#include <string>
#include <vector>

// SM2 signature max size (DER encoded, from GmSSL)
#define SM2_SIGNATURE_DER_MAX_SIZE 72

class CROSSMOOL_API SM2Util {
private:
    static const std::string USER_ID;

public:
    // Key pair structure similar to Java implementation
    struct KeyPair {
        std::string publicKey;
        std::string privateKey;
    };

    // Result pair for encryption + signature
    struct CiphertextSignaturePair {
        std::string ciphertext;
        std::string signature;
    };

    /**
     * Generate SM2 key pair and return as Base64 encoded strings
     */
    static KeyPair generateKeyPairBase64();

    /**
     * Generate SM2 key pair and return as Hex encoded strings
     */
    static KeyPair generateKeyPairHex();

    /**
     * Generate SM2 key pair and return as DER-encoded Hex strings.
     * Public key: Hex of X.509 SubjectPublicKeyInfo DER.
     * Private key: Hex of PKCS#8 PrivateKeyInfo DER.
     * These are the standard interchange formats compatible with Go/Rust/Java.
     */
    static KeyPair generateKeyPairRaw();

    /**
     * Encrypt data with public key (raw bytes), return as byte array
     *
     * 1.8.0 canonical order: (publicKey, content).
     */
    static std::vector<unsigned char> encryptToBytes(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content);

    /**
     * Encrypt string with public key using specified charset, return as byte array
     *
     * 1.8.0 canonical order: (publicKey, content, charset).
     */
    static std::vector<unsigned char> encryptToBytes(const std::string& publicKey, const std::string& content, const std::string& charset = "UTF-8");

    /**
     * Encrypt string with public key and return as hex string
     *
     * 1.8.0 canonical order: (publicKey, content).
     */
    static std::string encryptToHex(const std::string& publicKey, const std::string& content);

    /**
     * Encrypt string with public key and return as base64 string
     *
     * 1.8.0 canonical order: (publicKey, content).
     */
    static std::string encryptToBase64(const std::string& publicKey, const std::string& content);

    /**
     * Encrypt string with public key and return as either hex or base64
     *
     * 1.8.0 canonical order: (publicKey, content, toBase64) —— the encoding flag
     * always stays last.
     */
    static std::string encrypt(const std::string& publicKey, const std::string& content, bool toBase64 = false);

    /**
     * Decrypt byte array with private key (raw bytes), return as byte array
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::vector<unsigned char> decryptToBytes(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content);

    /**
     * Decrypt string (hex/base64 format) with private key, return as byte array
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::vector<unsigned char> decryptToBytes(const std::string& privateKey, const std::string& content);

    /**
     * Decrypt string (hex/base64 format) with private key, return as string with specified charset
     *
     * 1.8.0 canonical order: (privateKey, content, charset).
     */
    static std::string decryptToCharset(const std::string& privateKey, const std::string& content, const std::string& charset = "UTF-8");

    /**
     * Main decrypt method returning UTF-8 string
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::string decrypt(const std::string& privateKey, const std::string& content);

    /**
     * Sign byte array with private key (raw bytes), return as byte array
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::vector<unsigned char> sign(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content);

    /**
     * Sign string with private key using specified charset, return as byte array
     *
     * 1.8.0 canonical order: (privateKey, content, charset).
     */
    static std::vector<unsigned char> sign(const std::string& privateKey, const std::string& content, const std::string& charset = "UTF-8");

    /**
     * Sign string with private key and return as hex string
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::string signToHex(const std::string& privateKey, const std::string& content);

    /**
     * Sign string with private key and return as base64 string
     *
     * 1.8.0 canonical order: (privateKey, content).
     */
    static std::string signToBase64(const std::string& privateKey, const std::string& content);

    /**
     * Sign string with private key and return as either hex or base64
     *
     * 1.8.0 canonical order: (privateKey, content, toBase64) —— the encoding flag
     * always stays last.
     */
    static std::string sign(const std::string& privateKey, const std::string& content, bool toBase64 = false);

    /**
     * 已删除（1.9.2）：拦下 sign(key, content, {}) 这类写法。
     *
     * 原因：本类的两个三参 sign 重载参数个数完全相同：
     *   sign(privateKey, content, const std::string& charset = "UTF-8") -> vector<unsigned char>
     *   sign(privateKey, content, bool toBase64 = false)                -> std::string
     * 写 `SM2Util::sign(key, content, {})` 时，`{}` 既能构造 std::string（空
     * charset），也能初始化 bool（false）；MSVC 实测静默选中 **bool 重载**
     * （{} → bool 是标准转换，优先于构造 std::string 的用户自定义转换）。
     * 后果不是报错，而是**返回类型从 std::vector<unsigned char> 悄悄变成
     * std::string**，于是 signToHex 之类的后续处理、局部变量、比较逻辑全部
     * 按另一套语义走，编译还照样通过。
     * 1.9.2 把 `{}` 从静默绑定变成编译期错误（initializer_list 精确匹配优先），
     * 与 SM4Util.h 的既定做法一致。
     *
     * 正确写法：要字节签名（DER）就写 sign(key, content) 或
     *           sign(key, content, "UTF-8")；要 Base64 文本就写
     *           sign(key, content, true)；要 Hex 用 signToHex。
     */
    static std::vector<unsigned char> sign(const std::string& privateKey,
                                           const std::string& content,
                                           std::initializer_list<int> ambiguousBraces) = delete;

    /**
     * Verify signature for byte array content with public key (raw bytes)
     *
     * 1.8.0 canonical order: (publicKey, content, signature) —— the signature
     * comes after the data, matching the string overload below byte for byte.
     */
    static bool verify(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content, const std::vector<unsigned char>& signature);

    /**
     * Verify signature for string content with public key using specified charset
     *
     * 1.8.0 canonical order: (publicKey, content, signature, charset) —— same
     * key/data/signature order as the byte-array overload above (the two entry
     * points used to be reversed).
     */
    static bool verify(const std::string& publicKey, const std::string& content, const std::string& signature, const std::string& charset = "UTF-8");

    /**
     * Encrypt and sign content, returning both ciphertext and signature
     *
     * 1.8.0 canonical order: (encPublicKey, signPrivateKey, content, toBase64)
     * —— both keys form the leading key group (encrypt key first, then sign key).
     */
    static CiphertextSignaturePair encryptSign(const std::string& encPublicKey, const std::string& signPrivateKey, const std::string& content, bool toBase64 = false);

    /**
     * 已删除（1.9.2）：拦下 encryptSign(encPub, signPriv, content, {}) 这类写法。
     *
     * 原因：末参是 bool toBase64，本函数只有一个候选，`{}` 会静默绑定成
     * false——既不报错，也读不出调用方意图（是否想传别的编码 / 空数据）。
     * 1.9.2 把 `{}` 从静默绑定变成编译期错误；想用 Hex 输出直接省略末参，
     * 想用 Base64 显式写 encryptSign(encPub, signPriv, content, true)。
     */
    static CiphertextSignaturePair encryptSign(const std::string& encPublicKey,
                                               const std::string& signPrivateKey,
                                               const std::string& content,
                                               std::initializer_list<int> ambiguousBraces) = delete;

    /**
     * Verify signature and decrypt content
     *
     * 1.8.0 canonical order: (signPublicKey, decPrivateKey, content, signature).
     */
    static std::string verifyDecrypt(const std::string& signPublicKey, const std::string& decPrivateKey, const std::string& content, const std::string& signature);

    // ── PEM Export/Import ──

    /**
     * Encode DER bytes to PEM string.
     * @param der  DER-encoded key bytes in hex format
     * @param type PEM label ("PUBLIC KEY" or "PRIVATE KEY")
     */
    static std::string exportKeyPem(const std::string& derHex, const std::string& type);

    /**
     * Decode PEM string to DER hex.
     * @param pem  PEM-encoded key
     * @param type expected PEM label
     * @return DER bytes in hex format
     */
    static std::string importKeyPem(const std::string& pem, const std::string& type);
};

// 1.5.1: the classes stay in the global namespace for source compatibility, but
// the documented spelling `crossmool::SM2Util` is provided as an alias so both
// forms compile. Moving the classes themselves into a namespace is a 2.0 change.
namespace crossmool {
using ::SM2Util;
}

#endif // SM2UTIL_H
