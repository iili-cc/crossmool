#include "SM4Util.h"
#include "StringUtil.h"
#include "HexUtil.h"
#include "Base64Util.h"
#include "SecureZero.h"
#include <vector>
#include <string>
#include <random>
#include <cstring>
#include <stdexcept>

#ifdef USE_GMSSL
#include <gmssl/sm4.h>
#include <gmssl/aead.h>
#include <gmssl/rand.h>
#endif

static const size_t GCM_IV_SIZE = 12;
static const size_t GCM_TAG_SIZE = 16;

#ifdef USE_GMSSL
/* Fill buf from the platform CSPRNG (GmSSL rand_bytes -> BCryptGenRandom /
 * getrandom). std::mt19937 is deterministic: 624 output words recover the whole
 * stream, so it must never produce SM4 keys or GCM IVs. */
static void fillSecureRandom(unsigned char* buf, size_t len) {
    if (buf == NULL || len == 0) {
        throw std::invalid_argument("fillSecureRandom: empty buffer");
    }
    if (rand_bytes(buf, len) != 1) {
        throw std::runtime_error("CSPRNG failure while generating SM4 key material");
    }
}
#endif

/* 生成随机 12 字节 GCM IV。GmSSL 构建走平台 CSPRNG（rand_bytes）；
 * 无 GmSSL 构建只能退到 std::random_device —— 该构建仅用于编译检查，
 * 绝不可用于生产。放在 #ifdef 之外是为了让字符串入口在两条构建分支下都能编译
 * （此前 encryptGcmStringWithAad 直接调用 fillSecureRandom，未启用 USE_GMSSL
 * 的构建会因符号未定义而编译失败）。 */
static std::vector<unsigned char> randomGcmIv() {
    std::vector<unsigned char> iv(GCM_IV_SIZE);
#ifdef USE_GMSSL
    fillSecureRandom(iv.data(), iv.size());
#else
    std::random_device rd;
    for (auto& byte : iv) {
        byte = static_cast<unsigned char>(rd() & 0xFF);
    }
#endif
    return iv;
}

std::vector<unsigned char> SM4Util::generateKey() {
    std::vector<unsigned char> key(16);
#ifdef USE_GMSSL
    fillSecureRandom(key.data(), key.size());
#else
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    for (auto& byte : key) {
        byte = static_cast<unsigned char>(dis(gen));
    }
#endif

    return key;
}

std::string SM4Util::generateKeyAsHex() {
    auto key = generateKey();
    return HexUtil::encodeHexStr(key);
}

std::string SM4Util::generateKeyAsBase64() {
    auto key = generateKey();
    return Base64Util::encodeBase64Str(key);
}

std::vector<unsigned char> SM4Util::parseHexKey(const std::string& hexKey) {
    return HexUtil::decodeHexStr(hexKey);
}

std::string SM4Util::encryptGcm(const std::vector<unsigned char>& key, const std::vector<unsigned char>& input, bool toBase64) {
#ifdef USE_GMSSL
    if (key.size() != 16) {
        throw std::invalid_argument("SM4 key must be 16 bytes (128 bits)");
    }

    /* 生成随机 IV */
    std::vector<unsigned char> iv(GCM_IV_SIZE);
    fillSecureRandom(iv.data(), iv.size());

    /* 统一实现方向：无 AAD 入口 = 带 AAD 入口 + 空 AAD。
     * 这里必须显式写出 std::vector<unsigned char>()，不能写 {}：
     * {} 同时可匹配 (key,input,iv,aad,toBase64) 与 (key,input,iv,bool) 两个重载。 */
    return encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(), toBase64);
#else
    return encryptGcmWithAad(key, input, std::vector<unsigned char>(GCM_IV_SIZE, 0),
                             std::vector<unsigned char>(), toBase64);
#endif
}

std::string SM4Util::encryptGcmWithIv(const std::vector<unsigned char>& key,
                                      const std::vector<unsigned char>& input,
                                      const std::vector<unsigned char>& iv,
                                      bool toBase64) {
    /* 统一实现方向：委托带 AAD 的版本 + 空 AAD，本函数不自带 GCM 逻辑。 */
    return encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(), toBase64);
}

std::string SM4Util::encryptGcmWithAad(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& input,
                                       const std::vector<unsigned char>& iv,
                                       bool toBase64) {
    /* 不传 AAD 的同名重载：等价于传空 AAD，然后走完整的 GCM 实现。 */
    return encryptGcmWithAad(key, input, iv, std::vector<unsigned char>(), toBase64);
}

std::string SM4Util::encryptGcmWithAad(const std::vector<unsigned char>& key,
                                       const std::vector<unsigned char>& input,
                                       const std::vector<unsigned char>& iv,
                                       const std::vector<unsigned char>& aad,
                                       bool toBase64) {
#ifdef USE_GMSSL
    if (key.size() != 16) {
        throw std::invalid_argument("SM4 key must be 16 bytes (128 bits)");
    }
    /* 1.9.2 R1：空 IV（空 vector / 长度 0）表示「调用方不指定 IV」→ 现场生成
     * 随机 12 字节 IV（复用 randomGcmIv()，与 encryptGcmStringWithAad 同一实现）。
     * 其它非 12 字节长度仍然抛 std::invalid_argument，绝不静默截断或补零。
     * IV 始终随密文输出，线格式不因本规则变化：
     *   Hex|Base64(IV(12) ‖ CT ‖ Tag(16))。 */
    std::vector<unsigned char> effectiveIv;
    if (iv.empty()) {
        effectiveIv = randomGcmIv();
    } else if (iv.size() != GCM_IV_SIZE) {
        throw std::invalid_argument("SM4 GCM IV must be 12 bytes (96 bits)");
    } else {
        effectiveIv = iv;
    }

    /* GCM 加密 */
    std::vector<unsigned char> ciphertext(input.size());
    unsigned char tag[GCM_TAG_SIZE];

    SM4_KEY sm4_key;
    // The expanded key schedule must not survive the call.
    crossmool::ScopedZero keyScheduleGuard(&sm4_key, sizeof(sm4_key));
    sm4_set_encrypt_key(&sm4_key, key.data());

    /* 空 AAD 传 NULL/0（与 1.7.0 旧行为逐字节等价） */
    const unsigned char* aadPtr = aad.empty() ? NULL : aad.data();

    int ret = sm4_gcm_encrypt(
        &sm4_key,
        effectiveIv.data(), effectiveIv.size(),
        aadPtr, aad.size(),
        input.data(), input.size(),
        ciphertext.data(),
        GCM_TAG_SIZE,
        tag
    );

    if (ret != 1) {
        throw std::runtime_error("SM4 GCM encryption failed");
    }

    /* 组合: IV(12) + 密文 + Tag(16)——effectiveIv 是实际生效的 IV（可能是随机生成的） */
    std::vector<unsigned char> combined;
    combined.reserve(effectiveIv.size() + ciphertext.size() + GCM_TAG_SIZE);
    combined.insert(combined.end(), effectiveIv.begin(), effectiveIv.end());
    combined.insert(combined.end(), ciphertext.begin(), ciphertext.end());
    combined.insert(combined.end(), tag, tag + GCM_TAG_SIZE);

    if (toBase64) {
        return Base64Util::encodeBase64Str(combined);
    }
    return HexUtil::encodeHexStr(combined);
#else
    /* 无 GmSSL 时没有真实 SM4-GCM：带 AAD 的请求必须显式失败，不能退化成 XOR 假实现 */
    if (!aad.empty()) {
        throw std::runtime_error("SM4 GCM with AAD requires a real SM4 implementation (GmSSL, USE_GMSSL=1)");
    }
    /* Stub implementation */
    std::vector<unsigned char> output = input;
    for (size_t i = 0; i < output.size(); ++i) {
        output[i] ^= key[i % key.size()];
    }
    if (toBase64) {
        return Base64Util::encodeBase64Str(output);
    }
    return HexUtil::encodeHexStr(output);
#endif
}

std::vector<unsigned char> SM4Util::decryptGcm(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded) {
    /* 统一实现方向：委托带 AAD 的版本 + 空 AAD。 */
    return decryptGcmWithAad(key, ciphertextEncoded, std::vector<unsigned char>());
}

std::vector<unsigned char> SM4Util::decryptGcmWithAad(const std::vector<unsigned char>& key,
                                                      const std::string& ciphertextEncoded) {
    /* 不传 AAD 的同名重载：等价于传空 AAD。 */
    return decryptGcmWithAad(key, ciphertextEncoded, std::vector<unsigned char>());
}

std::vector<unsigned char> SM4Util::decryptGcmWithAad(const std::vector<unsigned char>& key,
                                                      const std::string& ciphertextEncoded,
                                                      const std::vector<unsigned char>& aad) {
#ifdef USE_GMSSL
    if (key.size() != 16) {
        throw std::invalid_argument("SM4 key must be 16 bytes (128 bits)");
    }

    /* 自动检测 Hex 或 Base64 */
    std::vector<unsigned char> combined;
    if (HexUtil::isHexString(ciphertextEncoded)) {
        combined = HexUtil::decodeHexStr(ciphertextEncoded);
    } else if (Base64Util::isBase64String(ciphertextEncoded)) {
        combined = Base64Util::decodeBase64Str(ciphertextEncoded);
    } else {
        throw std::invalid_argument("ciphertext must be Hex or Base64 encoded string");
    }

    if (combined.size() < GCM_IV_SIZE + GCM_TAG_SIZE) {
        throw std::runtime_error("Invalid GCM ciphertext: too short");
    }

    /* 拆分 IV、密文、Tag */
    std::vector<unsigned char> iv(combined.begin(), combined.begin() + GCM_IV_SIZE);
    size_t ciphertextLen = combined.size() - GCM_IV_SIZE - GCM_TAG_SIZE;
    std::vector<unsigned char> ciphertext(combined.begin() + GCM_IV_SIZE, combined.begin() + GCM_IV_SIZE + ciphertextLen);
    std::vector<unsigned char> tag(combined.begin() + GCM_IV_SIZE + ciphertextLen, combined.end());

    /* GCM 解密 */
    std::vector<unsigned char> plaintext(ciphertextLen > 0 ? ciphertextLen : 1);

    SM4_KEY sm4_key;
    // The expanded key schedule must not survive the call.
    crossmool::ScopedZero keyScheduleGuard(&sm4_key, sizeof(sm4_key));
    sm4_set_encrypt_key(&sm4_key, key.data());

    /* 空 AAD 传 NULL/0（与 1.7.0 旧行为逐字节等价） */
    const unsigned char* aadPtr = aad.empty() ? NULL : aad.data();

    int ret = sm4_gcm_decrypt(
        &sm4_key,
        iv.data(), iv.size(),
        aadPtr, aad.size(),
        ciphertext.data(), ciphertext.size(),
        tag.data(), tag.size(),
        plaintext.data()
    );

    if (ret != 1) {
        /* 不泄漏“是 AAD 错还是密文错”——统一认证失败 */
        throw std::runtime_error("SM4 GCM decryption failed (authentication failed)");
    }

    plaintext.resize(ciphertextLen);
    return plaintext;
#else
    /* 无 GmSSL 时没有真实 SM4-GCM：带 AAD 的请求必须显式失败，不能退化成 XOR 假实现 */
    if (!aad.empty()) {
        throw std::runtime_error("SM4 GCM with AAD requires a real SM4 implementation (GmSSL, USE_GMSSL=1)");
    }
    /* Stub implementation */
    std::vector<unsigned char> combined;
    if (HexUtil::isHexString(ciphertextEncoded)) {
        combined = HexUtil::decodeHexStr(ciphertextEncoded);
    } else {
        combined = Base64Util::decodeBase64Str(ciphertextEncoded);
    }
    std::vector<unsigned char> output = combined;
    for (size_t i = 0; i < output.size(); ++i) {
        output[i] ^= key[i % key.size()];
    }
    return output;
#endif
}

std::string SM4Util::encryptGcmString(const std::vector<unsigned char>& key, const std::string& plainText) {
    /* 统一实现方向：委托带 AAD 的字符串版本 + 空 AAD。
     * 输出仍为 Hex(IV ‖ 密文 ‖ Tag)（toBase64 = false），与 1.7.0 逐字节一致。 */
    return encryptGcmStringWithAad(key, plainText, std::vector<unsigned char>());
}

std::string SM4Util::decryptGcmToString(const std::vector<unsigned char>& key, const std::string& ciphertextEncoded) {
    /* 统一实现方向：委托带 AAD 的字符串版本 + 空 AAD；
     * 底层 decryptGcmWithAad 内部自动识别 Hex / Base64，参数不是"只收 Base64"。 */
    return decryptGcmToStringWithAad(key, ciphertextEncoded, std::vector<unsigned char>());
}

std::string SM4Util::encryptGcmStringWithAad(const std::vector<unsigned char>& key,
                                             const std::string& plainText,
                                             const std::vector<unsigned char>& aad) {
    auto input = StringUtil::stringToBytes(plainText, "UTF-8");

    std::vector<unsigned char> iv = randomGcmIv();

    return encryptGcmWithAad(key, input, iv, aad, false);
}

std::string SM4Util::encryptGcmStringWithAad(const std::vector<unsigned char>& key,
                                             const std::string& plainText) {
    /* 不传 AAD 的同名重载：等价于传空 AAD。 */
    return encryptGcmStringWithAad(key, plainText, std::vector<unsigned char>());
}

std::string SM4Util::decryptGcmToStringWithAad(const std::vector<unsigned char>& key,
                                               const std::string& ciphertextEncoded,
                                               const std::vector<unsigned char>& aad) {
    auto plaintext = decryptGcmWithAad(key, ciphertextEncoded, aad);
    return StringUtil::bytesToString(plaintext, "UTF-8");
}

std::string SM4Util::decryptGcmToStringWithAad(const std::vector<unsigned char>& key,
                                               const std::string& ciphertextEncoded) {
    /* 不传 AAD 的同名重载：等价于传空 AAD。 */
    return decryptGcmToStringWithAad(key, ciphertextEncoded, std::vector<unsigned char>());
}

/* ==================================================================
 * SM4-CBC / SM4-ECB（1.6.0，DEPRECATED）
 *
 * 只为兼容已固化的老系统报文而存在，契约见 userdoc/sm4-cbc-ecb-spec.md：
 *   key     16 字节（hex 32 字符）
 *   padding PKCS#7，块长 16，对齐时也追加整块 0x10*16，空明文产生一块
 *   CBC     Hex(IV[16] ‖ 密文)
 *   ECB     Hex(密文)
 * 字节级参考实现是 c/crossmool/src/sm4.c，两者输出必须逐字节一致。
 * 新项目禁止使用，一律走 GCM。
 * ================================================================== */

#ifdef USE_GMSSL

namespace {

const size_t CBC_BLOCK_SIZE = 16;

/* 单块加解密原语：只封装 GmSSL 的块级接口
 * （sm4_set_encrypt_key / sm4_set_decrypt_key + sm4_encrypt / sm4_decrypt）。
 * GCM 走的是 aead 接口，两条路径互不影响。两个方向的密钥调度各扩展一次供
 * 多块复用，并在对象析构时擦除，不留驻内存。 */
class Sm4BlockCipher {
public:
    explicit Sm4BlockCipher(const std::vector<unsigned char>& key);
    void encryptBlock(const unsigned char* in, unsigned char* out) const;
    void decryptBlock(const unsigned char* in, unsigned char* out) const;

private:
    SM4_KEY encKey_;
    SM4_KEY decKey_;
    crossmool::ScopedZero encKeyGuard_;
    crossmool::ScopedZero decKeyGuard_;
};

Sm4BlockCipher::Sm4BlockCipher(const std::vector<unsigned char>& key)
    : encKeyGuard_(&encKey_, sizeof(encKey_)),
      decKeyGuard_(&decKey_, sizeof(decKey_)) {
    sm4_set_encrypt_key(&encKey_, key.data());
    sm4_set_decrypt_key(&decKey_, key.data());
}

void Sm4BlockCipher::encryptBlock(const unsigned char* in, unsigned char* out) const {
    sm4_encrypt(&encKey_, in, out);
}

void Sm4BlockCipher::decryptBlock(const unsigned char* in, unsigned char* out) const {
    // GmSSL 的 sm4_decrypt 是 sm4_encrypt 的别名，解密语义由解密调度提供
    sm4_decrypt(&decKey_, in, out);
}

/* 从 CSPRNG 取 16 字节 IV，返回 32 个 hex 字符 */
std::string randomIvHex() {
    std::vector<unsigned char> iv(CBC_BLOCK_SIZE);
    crossmool::ScopedZero ivGuard(iv.data(), iv.size());
    fillSecureRandom(iv.data(), iv.size());
    return HexUtil::encodeHexStr(iv);
}

/* hex key -> 16 字节；长度或字符非法一律报错，绝不静默截断或补零 */
std::vector<unsigned char> parseKeyHex16(const std::string& keyHex) {
    if (!HexUtil::isHexString(keyHex) || keyHex.size() != CBC_BLOCK_SIZE * 2) {
        throw std::invalid_argument("invalid SM4 hex key");
    }
    return HexUtil::decodeHexStr(keyHex);
}

/* hex IV -> 16 字节；长度或字符非法一律报错 */
std::vector<unsigned char> parseIvHex16(const std::string& ivHex) {
    if (!HexUtil::isHexString(ivHex) || ivHex.size() != CBC_BLOCK_SIZE * 2) {
        throw std::invalid_argument("invalid SM4 CBC iv: expected 32 hex chars (16 bytes)");
    }
    return HexUtil::decodeHexStr(ivHex);
}

/* 密文 hex -> 字节；非 hex 属于格式错误，不返回部分结果 */
std::vector<unsigned char> decodeCipherHex(const std::string& cipherHex, const char* mode) {
    if (!HexUtil::isHexString(cipherHex)) {
        throw std::invalid_argument(std::string("invalid SM4 ") + mode + " ciphertext hex");
    }
    return HexUtil::decodeHexStr(cipherHex);
}

/* PKCS#7 填充：长度恒为 (len / 16 + 1) * 16 —— 明文正好对齐时也要追加整块
 * 0x10*16，否则解密侧无法区分"有填充"与"无填充"。 */
std::vector<unsigned char> pkcs7Pad(const std::vector<unsigned char>& data) {
    size_t pad = CBC_BLOCK_SIZE - (data.size() % CBC_BLOCK_SIZE);
    std::vector<unsigned char> out(data);
    out.insert(out.end(), pad, static_cast<unsigned char>(pad));
    return out;
}

/* PKCS#7 去填充：末字节 p 必须 1 ≤ p ≤ 16 且末尾 p 字节全为 p。
 * 比较按整块全量逐字节进行、不做提前返回，避免把填充校验变成可计时的预言。
 * 非法填充抛异常，绝不返回未去填充的数据。 */
std::vector<unsigned char> pkcs7Unpad(const std::vector<unsigned char>& data) {
    if (data.empty() || data.size() % CBC_BLOCK_SIZE != 0) {
        throw std::runtime_error("invalid SM4 PKCS#7 padding: length is not a whole number of blocks");
    }
    unsigned char pad = data.back();
    if (pad == 0 || static_cast<size_t>(pad) > CBC_BLOCK_SIZE) {
        throw std::runtime_error("invalid SM4 PKCS#7 padding");
    }
    unsigned char diff = 0;
    for (size_t i = 0; i < CBC_BLOCK_SIZE; ++i) {
        unsigned char inPad = (i < static_cast<size_t>(pad)) ? 1 : 0;
        diff |= static_cast<unsigned char>(inPad & (data[data.size() - 1 - i] ^ pad));
    }
    if (diff != 0) {
        throw std::runtime_error("invalid SM4 PKCS#7 padding");
    }
    return std::vector<unsigned char>(data.begin(), data.end() - pad);
}

/* CBC 加密：out = IV ‖ C，C_i = E(P_i ^ C_{i-1})，C_{-1} = IV */
std::string cbcEncryptHex(const std::vector<unsigned char>& plaintext,
                          const std::string& keyHex,
                          const std::vector<unsigned char>& iv) {
    std::vector<unsigned char> key = parseKeyHex16(keyHex);
    crossmool::ScopedZero keyGuard(key.data(), key.size());

    std::vector<unsigned char> padded = pkcs7Pad(plaintext);
    crossmool::ScopedZero paddedGuard(padded.data(), padded.size());

    std::vector<unsigned char> out(CBC_BLOCK_SIZE + padded.size());
    std::memcpy(out.data(), iv.data(), CBC_BLOCK_SIZE);

    Sm4BlockCipher cipher(key);
    unsigned char prev[CBC_BLOCK_SIZE];
    unsigned char block[CBC_BLOCK_SIZE];
    crossmool::ScopedZero prevGuard(prev, sizeof(prev));
    crossmool::ScopedZero blockGuard(block, sizeof(block));
    std::memcpy(prev, iv.data(), CBC_BLOCK_SIZE);

    for (size_t off = 0; off < padded.size(); off += CBC_BLOCK_SIZE) {
        for (size_t i = 0; i < CBC_BLOCK_SIZE; ++i) {
            block[i] = static_cast<unsigned char>(padded[off + i] ^ prev[i]);
        }
        cipher.encryptBlock(block, out.data() + CBC_BLOCK_SIZE + off);
        std::memcpy(prev, out.data() + CBC_BLOCK_SIZE + off, CBC_BLOCK_SIZE);
    }

    return HexUtil::encodeHexStr(out);
}

/* CBC 解密：输入 Hex(IV ‖ C)，输出已去填充的明文 */
std::vector<unsigned char> cbcDecryptBytes(const std::string& cipherHex, const std::string& keyHex) {
    std::vector<unsigned char> key = parseKeyHex16(keyHex);
    crossmool::ScopedZero keyGuard(key.data(), key.size());

    std::vector<unsigned char> data = decodeCipherHex(cipherHex, "CBC");
    /* IV(16) + 至少一个块，且去掉 IV 之后必须整块对齐，不做"猜" */
    if (data.size() < 2 * CBC_BLOCK_SIZE ||
        (data.size() - CBC_BLOCK_SIZE) % CBC_BLOCK_SIZE != 0) {
        throw std::runtime_error("invalid SM4 CBC ciphertext: expected Hex(IV[16] || ciphertext)");
    }
    size_t cipherLen = data.size() - CBC_BLOCK_SIZE;

    Sm4BlockCipher cipher(key);
    std::vector<unsigned char> padded(cipherLen);
    crossmool::ScopedZero paddedGuard(padded.data(), padded.size());
    unsigned char prev[CBC_BLOCK_SIZE];
    unsigned char block[CBC_BLOCK_SIZE];
    crossmool::ScopedZero prevGuard(prev, sizeof(prev));
    crossmool::ScopedZero blockGuard(block, sizeof(block));
    std::memcpy(prev, data.data(), CBC_BLOCK_SIZE);

    for (size_t off = 0; off < cipherLen; off += CBC_BLOCK_SIZE) {
        cipher.decryptBlock(data.data() + CBC_BLOCK_SIZE + off, block);
        for (size_t i = 0; i < CBC_BLOCK_SIZE; ++i) {
            padded[off + i] = static_cast<unsigned char>(block[i] ^ prev[i]);
        }
        std::memcpy(prev, data.data() + CBC_BLOCK_SIZE + off, CBC_BLOCK_SIZE);
    }

    return pkcs7Unpad(padded);
}

/* ECB 加密：out = C，无 IV，确定性输出 */
std::string ecbEncryptHex(const std::vector<unsigned char>& plaintext, const std::string& keyHex) {
    std::vector<unsigned char> key = parseKeyHex16(keyHex);
    crossmool::ScopedZero keyGuard(key.data(), key.size());

    std::vector<unsigned char> padded = pkcs7Pad(plaintext);
    crossmool::ScopedZero paddedGuard(padded.data(), padded.size());

    Sm4BlockCipher cipher(key);
    std::vector<unsigned char> out(padded.size());
    for (size_t off = 0; off < padded.size(); off += CBC_BLOCK_SIZE) {
        cipher.encryptBlock(padded.data() + off, out.data() + off);
    }

    return HexUtil::encodeHexStr(out);
}

/* ECB 解密：输入 Hex(C)，输出已去填充的明文 */
std::vector<unsigned char> ecbDecryptBytes(const std::string& cipherHex, const std::string& keyHex) {
    std::vector<unsigned char> key = parseKeyHex16(keyHex);
    crossmool::ScopedZero keyGuard(key.data(), key.size());

    std::vector<unsigned char> data = decodeCipherHex(cipherHex, "ECB");
    /* 长度必须 > 0 且整块对齐（空密文不可能来自合法加密） */
    if (data.empty() || data.size() % CBC_BLOCK_SIZE != 0) {
        throw std::runtime_error("invalid SM4 ECB ciphertext length: must be a non-zero multiple of 16 bytes");
    }

    Sm4BlockCipher cipher(key);
    std::vector<unsigned char> padded(data.size());
    crossmool::ScopedZero paddedGuard(padded.data(), padded.size());
    for (size_t off = 0; off < data.size(); off += CBC_BLOCK_SIZE) {
        cipher.decryptBlock(data.data() + off, padded.data() + off);
    }

    return pkcs7Unpad(padded);
}

}  // namespace

std::string SM4Util::encryptCbcHex(const std::string& keyHex, const std::string& plaintext) {
    return cbcEncryptHex(StringUtil::stringToBytes(plaintext, "UTF-8"), keyHex,
                         parseIvHex16(randomIvHex()));
}

std::string SM4Util::encryptCbcHex(const std::string& keyHex, const std::string& plaintext, const std::string& ivHex) {
    return cbcEncryptHex(StringUtil::stringToBytes(plaintext, "UTF-8"), keyHex, parseIvHex16(ivHex));
}

std::string SM4Util::encryptCbcHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext, const std::string& ivHex) {
    return cbcEncryptHex(plaintext, keyHex, parseIvHex16(ivHex));
}

std::string SM4Util::decryptCbcHex(const std::string& keyHex, const std::string& cipherHex) {
    return StringUtil::bytesToString(cbcDecryptBytes(cipherHex, keyHex), "UTF-8");
}

std::vector<unsigned char> SM4Util::decryptCbcBytes(const std::string& keyHex, const std::string& cipherHex) {
    return cbcDecryptBytes(cipherHex, keyHex);
}

std::string SM4Util::generateCbcIvHex() {
    return randomIvHex();
}

std::string SM4Util::encryptEcbHex(const std::string& keyHex, const std::string& plaintext) {
    return ecbEncryptHex(StringUtil::stringToBytes(plaintext, "UTF-8"), keyHex);
}

std::string SM4Util::encryptEcbHex(const std::string& keyHex, const std::vector<unsigned char>& plaintext) {
    return ecbEncryptHex(plaintext, keyHex);
}

std::string SM4Util::decryptEcbHex(const std::string& keyHex, const std::string& cipherHex) {
    return StringUtil::bytesToString(ecbDecryptBytes(cipherHex, keyHex), "UTF-8");
}

std::vector<unsigned char> SM4Util::decryptEcbBytes(const std::string& keyHex, const std::string& cipherHex) {
    return ecbDecryptBytes(cipherHex, keyHex);
}

#else  // !USE_GMSSL

/* 无 GmSSL 时不允许退化成假实现：CBC/ECB 的 9 个加解密入口一律抛错。
 * 正常构建不会走到这里（CMake 找不到 GmSSL 时直接 FATAL_ERROR）。
 * 唯一的例外是 generateCbcIvHex()：它只需要随机字节，与 SM4 后端无关。 */

std::string SM4Util::encryptCbcHex(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-CBC requires a GmSSL-enabled build");
}

std::string SM4Util::encryptCbcHex(const std::string&, const std::string&, const std::string&) {
    throw std::runtime_error("SM4-CBC requires a GmSSL-enabled build");
}

std::string SM4Util::encryptCbcHex(const std::string&, const std::vector<unsigned char>&, const std::string&) {
    throw std::runtime_error("SM4-CBC requires a GmSSL-enabled build");
}

std::string SM4Util::decryptCbcHex(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-CBC requires a GmSSL-enabled build");
}

std::vector<unsigned char> SM4Util::decryptCbcBytes(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-CBC requires a GmSSL-enabled build");
}

std::string SM4Util::generateCbcIvHex() {
    /* 与 generateKey() 的无 GmSSL 回退同一策略：随机源 = std::random_device。
     * 该构建只能用于编译检查，绝不可用于生产加密。 */
    std::random_device rd;
    std::vector<unsigned char> iv(16);
    for (auto& byte : iv) {
        byte = static_cast<unsigned char>(rd() & 0xFF);
    }
    return HexUtil::encodeHexStr(iv);
}

std::string SM4Util::encryptEcbHex(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-ECB requires a GmSSL-enabled build");
}

std::string SM4Util::encryptEcbHex(const std::string&, const std::vector<unsigned char>&) {
    throw std::runtime_error("SM4-ECB requires a GmSSL-enabled build");
}

std::string SM4Util::decryptEcbHex(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-ECB requires a GmSSL-enabled build");
}

std::vector<unsigned char> SM4Util::decryptEcbBytes(const std::string&, const std::string&) {
    throw std::runtime_error("SM4-ECB requires a GmSSL-enabled build");
}

#endif  // USE_GMSSL
