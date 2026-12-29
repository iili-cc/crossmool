#include "SM2Util.h"
#include "StringUtil.h"
#include "HexUtil.h"
#include "Base64Util.h"
#include "SecureZero.h"
#include <string>
#include <vector>
#include <cstring>
#include <cstdio>
#include <cctype>
#include <stdexcept>

// Conditional compilation based on GmSSL availability
#ifdef USE_GMSSL
/* 禁用 GmSSL 的 error_print()/fprintf(stderr) 宏，
 * 避免 DLL 与 EXE 使用不同 CRT 实例时 stderr 为 NULL 导致崩溃 */
#ifdef DEBUG
#undef DEBUG
#endif
#define DEBUG 0
#include <gmssl/sm2.h>
#include <gmssl/error.h>
#else
/* 没有 GmSSL 就不存在任何可用的 SM2 实现。历史版本在这里保留了一套
 * XOR 伪实现（私钥→"公钥"异或推导、签名=哈希异或私钥、验签=重算比对），
 * 它能编译、能自洽跑通测试，但**没有任何密码学意义**：任何人拿到公钥即可
 * 伪造签名/解密密文。现在改成编译期硬失败，杜绝"能编过就当能用"。
 * 注：CMake 也会在缺少 GmSSL 时 FATAL_ERROR，这里再兜一层，防止有人绕过
 * CMake 直接编译本文件。 */
#error "crossmool C++ SM2 requires a real SM2 implementation (GmSSL, USE_GMSSL=1); the no-GmSSL XOR stub implementation was removed"
#endif

const std::string SM2Util::USER_ID = "1234567812345678";

/* ============================================================
 * 内部辅助：解码公钥字节数组 → SM2_POINT
 * 支持：
 *   - 65 字节非压缩格式（04||x||y）
 *   - 64 字节裸格式（x||y）
 *   - X.509 SubjectPublicKeyInfo DER/ASN.1 编码
 *   - ECPrivateKey DER（提取其中的公钥部分）
 * 参考: C 项目 sm2.c decode_public_key_to_point()
 * ============================================================ */
#ifdef USE_GMSSL
static int decodePublicKeyToPoint(const uint8_t* keyBytes, size_t keyLen, SM2_POINT* point)
{
    if (keyLen == 65 && keyBytes[0] == 0x04) {
        /* 65 字节非压缩格式：04 || x[32] || y[32] */
        memcpy(point->x, keyBytes + 1, 32);
        memcpy(point->y, keyBytes + 1 + 32, 32);
        return 1;
    } else if (keyLen == 64) {
        /* 64 字节裸格式：x[32] || y[32] */
        memcpy(point->x, keyBytes, 32);
        memcpy(point->y, keyBytes + 32, 32);
        return 1;
    } else if (keyLen > 65) {
        /* 可能是 X.509 SubjectPublicKeyInfo DER 编码 */
        const uint8_t* p = keyBytes;
        size_t len = keyLen;
        SM2_KEY sm2_key;
        memset(&sm2_key, 0, sizeof(sm2_key));
        int ret = sm2_public_key_info_from_der(&sm2_key, &p, &len);
        if (ret == 1) {
            memcpy(point, &sm2_key.public_key, sizeof(SM2_POINT));
            return 1;
        }
        /* 尝试 ECPrivateKey DER 格式（从中提取公钥） */
        p = keyBytes;
        len = keyLen;
        memset(&sm2_key, 0, sizeof(sm2_key));
        ret = sm2_private_key_from_der(&sm2_key, &p, &len);
        if (ret == 1) {
            memcpy(point, &sm2_key.public_key, sizeof(SM2_POINT));
            return 1;
        }
        return 0;
    }
    return 0;
}

/* ============================================================
 * Internal helper: convert a GmSSL SM2Cipher DER SEQUENCE into the canonical
 * cross-language wire format `04 || x[32] || y[32] || C3[32] || C2[N]`.
 *
 * sm2_encrypt() emits DER, but every other crossmool language consumes raw
 * C1C3C2, so returning the DER bytes from encryptToBytes() broke interop for
 * every non-C consumer. The walker is fully bounds-checked.
 * ============================================================ */
static std::vector<uint8_t> sm2_der_to_raw_c1c3c2(const uint8_t* der, size_t der_len)
{
    if (der == NULL || der_len < 80 || der[0] != 0x30) {
        throw std::runtime_error("Invalid SM2 ciphertext: not a DER SEQUENCE");
    }
    const uint8_t* end = der + der_len;

    auto read_len = [&end](const uint8_t* p, size_t* out) -> const uint8_t* {
        if (p == NULL || p >= end) return NULL;
        uint8_t b = *p++;
        if (b < 0x80) { *out = b; return p; }
        size_t n = (size_t)(b & 0x7f);
        if (n == 0 || n > 4 || (size_t)(end - p) < n) return NULL;
        size_t v = 0;
        for (size_t i = 0; i < n; i++) v = (v << 8) | (size_t)(*p++);
        *out = v;
        return p;
    };

    const uint8_t* p = der + 1;
    size_t seq_len = 0;
    p = read_len(p, &seq_len);
    if (p == NULL || (size_t)(end - p) < seq_len) {
        throw std::runtime_error("Invalid SM2 ciphertext: bad SEQUENCE length");
    }

    size_t xi_len = 0, yi_len = 0, c3_len = 0, c2_len = 0;
    if (p >= end || *p++ != 0x02) throw std::runtime_error("Invalid SM2 ciphertext: missing X");
    p = read_len(p, &xi_len);
    if (p == NULL || xi_len == 0 || xi_len > 33 || (size_t)(end - p) < xi_len) {
        throw std::runtime_error("Invalid SM2 ciphertext: bad X");
    }
    const uint8_t* xv = p; p += xi_len;

    if (p >= end || *p++ != 0x02) throw std::runtime_error("Invalid SM2 ciphertext: missing Y");
    p = read_len(p, &yi_len);
    if (p == NULL || yi_len == 0 || yi_len > 33 || (size_t)(end - p) < yi_len) {
        throw std::runtime_error("Invalid SM2 ciphertext: bad Y");
    }
    const uint8_t* yv = p; p += yi_len;

    if (p >= end || *p++ != 0x04) throw std::runtime_error("Invalid SM2 ciphertext: missing C3");
    p = read_len(p, &c3_len);
    if (p == NULL || c3_len != 32 || (size_t)(end - p) < c3_len) {
        throw std::runtime_error("Invalid SM2 ciphertext: bad C3");
    }
    const uint8_t* c3 = p; p += c3_len;

    if (p >= end || *p++ != 0x04) throw std::runtime_error("Invalid SM2 ciphertext: missing C2");
    p = read_len(p, &c2_len);
    if (p == NULL || (size_t)(end - p) < c2_len) {
        throw std::runtime_error("Invalid SM2 ciphertext: bad C2");
    }
    const uint8_t* c2 = p;

    /* Drop a single leading 0x00 pad byte, then right-align into 32 bytes. */
    if (xi_len > 32) { xi_len--; xv++; }
    if (yi_len > 32) { yi_len--; yv++; }
    if (xi_len == 0 || xi_len > 32 || yi_len == 0 || yi_len > 32) {
        throw std::runtime_error("Invalid SM2 ciphertext: point coordinate out of range");
    }

    std::vector<uint8_t> out(1 + 32 + 32 + 32 + c2_len, 0);
    size_t off = 0;
    out[off++] = 0x04;
    memcpy(out.data() + off + (32 - xi_len), xv, xi_len); off += 32;
    memcpy(out.data() + off + (32 - yi_len), yv, yi_len); off += 32;
    memcpy(out.data() + off, c3, 32); off += 32;
    memcpy(out.data() + off, c2, c2_len);
    return out;
}

/* ============================================================
 * 内部辅助：解码私钥字节数组 → SM2_KEY
 * 支持：
 *   - 32 字节原始私钥（自动重建公钥）
 *   - PKCS#8 PrivateKeyInfo DER 编码
 *   - ECPrivateKey DER 编码（RFC 5915，含或不含 [0] params）
 *
 * 注意：GmSSL 的 sm2_private_key_info_from_der 要求内层 ECPrivateKey
 * 必须包含 [0] EXPLICIT parameters。对于缺少此字段的密钥，需要直接
 * 调用 sm2_private_key_from_der 并手动补充公钥。
 * ============================================================ */
/* ============================================================
 * SM2 加解密核心（自研，直接产出跨语言契约格式 04||C1x||C1y||C3||C2）
 *
 * 不用 GmSSL 的 sm2_encrypt/sm2_decrypt：SM2_CIPHERTEXT 的
 * ciphertext_size 是 uint8_t，且 SM2_MAX_PLAINTEXT_SIZE = 255，
 * 两侧都拒绝 >255 字节报文，而其余 6 个语言实现没有该上限，
 * 导致跨语言互通在 255 字节处直接断裂（C 侧同步改用同一套算法）。
 * ============================================================ */
#define SM2_CPP_C3_OFFSET (1 + 32 + 32)
#define SM2_CPP_C2_OFFSET (SM2_CPP_C3_OFFSET + 32)
#define SM2_CPP_KDF_RETRY 16

/* SM2 曲线阶 n：私钥范围 1 <= d <= n-1 */
static const uint8_t SM2_CPP_ORDER_N[32] = {
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x72, 0x03, 0xDF, 0x6B, 0x21, 0xC6, 0x05, 0x2B,
    0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x23
};

// 私钥标量合法范围 1 <= d <= n-2（GB/T 32918.1）。
// 上界不是形式主义：SM2 签名要用 (1+d)^-1 mod n，d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，
// 该密钥根本签不了名，必须在入口拒绝。
static bool sm2_cpp_scalar_is_valid(const uint8_t d[32]) {
    static const uint8_t SM2_CPP_ORDER_N_MINUS_1[32] = {
        0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x72, 0x03, 0xDF, 0x6B, 0x21, 0xC6, 0x05, 0x2B,
        0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x22
    };
    bool allZero = true;
    for (int i = 0; i < 32; ++i) {
        if (d[i] != 0) { allZero = false; break; }
    }
    return !allZero && memcmp(d, SM2_CPP_ORDER_N_MINUS_1, 32) < 0;
}

static bool sm2_cpp_ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/* GM/T 0003.4 KDF(Z, klen)；输出全零按规范视为失败 */
static bool sm2_cpp_kdf(const uint8_t z[64], uint8_t* out, size_t outLen) {
    SM3_KDF_CTX ctx;
    sm3_kdf_init(&ctx, outLen);
    sm3_kdf_update(&ctx, z, 64);
    sm3_kdf_finish(&ctx, out);
    crossmool::ScopedZero ctxGuard(&ctx, sizeof(ctx));
    for (size_t i = 0; i < outLen; ++i) {
        if (out[i] != 0) return true;
    }
    return false;
}

static std::vector<uint8_t> sm2_cpp_encrypt_raw(const SM2_POINT& pub,
                                               const uint8_t* msg, size_t msgLen) {
    SM2_BN k;
    uint8_t kBytes[32];
    SM2_POINT c1, s;
    uint8_t z[64];
    std::vector<uint8_t> t(msgLen);
    std::vector<uint8_t> out;
    SM3_CTX sctx;
    bool ok = false;

    memset(&c1, 0, sizeof(c1));
    memset(&s, 0, sizeof(s));
    memset(k, 0, sizeof(k));
    crossmool::ScopedZero kGuard(k, sizeof(k));
    crossmool::ScopedZero sGuard(&s, sizeof(s));
    crossmool::ScopedZero c1Guard(&c1, sizeof(c1));

    for (int attempt = 0; attempt < SM2_CPP_KDF_RETRY; ++attempt) {
        if (sm2_fn_rand(k) < 0) break;
        if (sm2_bn_is_zero(k)) continue;
        sm2_bn_to_bytes(k, kBytes);

        if (sm2_point_mul_generator(&c1, kBytes) < 0) break;
        if (sm2_point_mul(&s, kBytes, &pub) < 0) break;
        if (sm2_point_is_at_infinity(&s)) continue;

        memcpy(z, s.x, 32);
        memcpy(z + 32, s.y, 32);
        if (!sm2_cpp_kdf(z, t.data(), msgLen)) continue;

        ok = true;
        break;
    }
    crossmool::ScopedZero kBytesGuard(kBytes, sizeof(kBytes));
    if (!ok) {
        throw std::runtime_error("SM2 encryption failed");
    }

    out.resize(SM2_CPP_C2_OFFSET + msgLen);
    out[0] = 0x04;
    memcpy(out.data() + 1, c1.x, 32);
    memcpy(out.data() + 33, c1.y, 32);
    for (size_t i = 0; i < msgLen; ++i) {
        out[SM2_CPP_C2_OFFSET + i] = (uint8_t)(msg[i] ^ t[i]);
    }

    /* C3 = SM3(x2 || M || y2) */
    sm3_init(&sctx);
    sm3_update(&sctx, s.x, 32);
    sm3_update(&sctx, msg, msgLen);
    sm3_update(&sctx, s.y, 32);
    sm3_finish(&sctx, out.data() + SM2_CPP_C3_OFFSET);
    crossmool::ScopedZero ctxGuard(&sctx, sizeof(sctx));

    return out;
}

static std::vector<uint8_t> sm2_cpp_decrypt_raw(const uint8_t priv[32],
                                               const uint8_t* ct, size_t ctLen) {
    if (ct == nullptr || ctLen <= SM2_CPP_C2_OFFSET || ct[0] != 0x04) {
        throw std::runtime_error("SM2 decrypt failed: invalid ciphertext or wrong key");
    }

    SM2_POINT c1, s;
    uint8_t z[64];
    uint8_t c3[32];
    SM3_CTX sctx;

    memset(&c1, 0, sizeof(c1));
    memset(&s, 0, sizeof(s));
    crossmool::ScopedZero c1Guard(&c1, sizeof(c1));
    crossmool::ScopedZero sGuard(&s, sizeof(s));

    memcpy(c1.x, ct + 1, 32);
    memcpy(c1.y, ct + 33, 32);
    if (sm2_point_is_at_infinity(&c1) || sm2_point_is_on_curve(&c1) != 1) {
        throw std::runtime_error("SM2 decrypt failed: invalid ciphertext or wrong key");
    }
    if (sm2_point_mul(&s, priv, &c1) < 0 || sm2_point_is_at_infinity(&s)) {
        throw std::runtime_error("SM2 decrypt failed: invalid ciphertext or wrong key");
    }

    size_t msgLen = ctLen - SM2_CPP_C2_OFFSET;
    std::vector<uint8_t> t(msgLen);
    std::vector<uint8_t> msg(msgLen);
    memcpy(z, s.x, 32);
    memcpy(z + 32, s.y, 32);
    if (!sm2_cpp_kdf(z, t.data(), msgLen)) {
        throw std::runtime_error("SM2 decrypt failed: invalid ciphertext or wrong key");
    }
    for (size_t i = 0; i < msgLen; ++i) {
        msg[i] = (uint8_t)(ct[SM2_CPP_C2_OFFSET + i] ^ t[i]);
    }

    /* 先验 C3 再输出明文 */
    sm3_init(&sctx);
    sm3_update(&sctx, s.x, 32);
    sm3_update(&sctx, msg.data(), msgLen);
    sm3_update(&sctx, s.y, 32);
    sm3_finish(&sctx, c3);
    crossmool::ScopedZero ctxGuard(&sctx, sizeof(sctx));

    if (!sm2_cpp_ct_equal(c3, ct + SM2_CPP_C3_OFFSET, 32)) {
        throw std::runtime_error("SM2 decrypt failed: invalid ciphertext or wrong key");
    }
    return msg;
}

/* ============================================================
 * 内部辅助：将 GmSSL 的 DER SEQUENCE 格式私钥/密文解析
 * ============================================================ */
static int decodePrivateKeyToKey(const uint8_t* keyBytes, size_t keyLen, SM2_KEY* key)
{
    memset(key, 0, sizeof(SM2_KEY));

    if (keyLen == 32) {
        /* 32 字节原始私钥 */
        memcpy(key->private_key, keyBytes, 32);
        return sm2_key_set_private_key(key, keyBytes); // 同时重建公钥
    } else if (keyLen > 32) {
        /* 尝试 PKCS#8 PrivateKeyInfo DER 编码 */
        const uint8_t* p = keyBytes;
        size_t len = keyLen;
        const uint8_t* attrs = NULL;
        size_t attrslen = 0;
        int ret = sm2_private_key_info_from_der(key, &attrs, &attrslen, &p, &len);
        if (ret == 1) {
            return 1;
        }

        /* 尝试 ECPrivateKey (RFC 5915) DER 格式（无外层 PKCS#8 包装） */
        p = keyBytes;
        len = keyLen;
        memset(key, 0, sizeof(SM2_KEY));
        ret = sm2_private_key_from_der(key, &p, &len);
        if (ret == 1) {
            return 1;
        }

        /* 对于缺少 [0] params 但包含 [1] public key 的 ECPrivateKey，
         * sm2_private_key_from_der 会失败。手动提取私钥字节并用 sm2_key_set_private_key 重建公钥。
         *
         * ECPrivateKey ::= SEQUENCE {
         *   version    INTEGER { v1(1) },
         *   privateKey OCTET STRING,
         *   parameters [0] EXPLICIT ECParameters OPTIONAL,  -- 可选
         *   publicKey  [1] EXPLICIT BIT STRING OPTIONAL        -- 可选
         * }
         */
        if (keyLen > 35 && keyBytes[0] == 0x30) {
            const uint8_t* pp = keyBytes;
            size_t remaining = keyLen;

            /* 解析外层 SEQUENCE */
            if (remaining < 2 || pp[0] != 0x30) return 0;
            pp++; remaining--;
            size_t seq_len;
            if (remaining < 1) return 0;
            if (pp[0] < 0x80) { seq_len = pp[0]; pp++; remaining--; }
            else if (pp[0] == 0x81) {
                if (remaining < 2) {
                    throw std::invalid_argument("Malformed ECPrivateKey DER: truncated length field");
                }
                seq_len = pp[1]; pp += 2; remaining -= 2;
            }
            else if (pp[0] == 0x82) {
                if (remaining < 3) {
                    throw std::invalid_argument("Malformed ECPrivateKey DER: truncated length field");
                }
                seq_len = (size_t(pp[1]) << 8) | pp[2]; pp += 3; remaining -= 3;
            }
            else return 0;

            /* 跳过 version INTEGER */
            if (remaining < 3 || pp[0] != 0x02) return 0;
            size_t ver_len = pp[1];
            /* 关键边界校验：ver_len 直接来自输入（最大 255），2 + ver_len 可能
             * 大于 remaining。旧代码 `remaining -= 2 + ver_len` 会让 size_t
             * 无符号下溢成接近 SIZE_MAX 的值，其后的 pp[0]/pp[1] 读取越界
             * （ver_len = 0xFF 即可触发）。非法输入一律抛 invalid_argument。 */
            if (remaining < 2 + ver_len) {
                throw std::invalid_argument("Malformed ECPrivateKey DER: version field length exceeds input");
            }
            pp += 2 + ver_len; remaining -= 2 + ver_len;

            /* 提取 privateKey OCTET STRING */
            if (remaining < 2 || pp[0] != 0x04) return 0;
            size_t pk_len = pp[1];
            pp += 2; remaining -= 2;
            if (pk_len != 32 || remaining < 32) return 0;

            /* 用原始私钥重建 SM2_KEY（含公钥） */
            return sm2_key_set_private_key(key, pp);
        }

        return 0;
    }
    return 0;
}
#endif /* USE_GMSSL */

/* ============================================================
 * 密钥生成
 * ============================================================ */

SM2Util::KeyPair SM2Util::generateKeyPairBase64() {
#ifdef USE_GMSSL
    SM2_KEY key;
    memset(&key, 0, sizeof(key));
    // The generated private scalar leaves the scope with the function; wipe it
    // on every path, including the throws below.
    crossmool::ScopedZero keyGuard(&key, sizeof(key));

    if (sm2_key_generate(&key) != 1) {
        throw std::runtime_error("Failed to generate SM2 key pair");
    }

    // Use stack buffer (avoid CRT mismatch with GmSSL malloc)
    unsigned char pub_bytes[65];
    sm2_point_to_uncompressed_octets(&key.public_key, pub_bytes);

    KeyPair pair;
    pair.publicKey = Base64Util::encodeBase64Str(std::vector<unsigned char>(pub_bytes, pub_bytes + 65));
    pair.privateKey = Base64Util::encodeBase64Str(std::vector<unsigned char>(key.private_key, key.private_key + 32));
    return pair;
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

SM2Util::KeyPair SM2Util::generateKeyPairHex() {
#ifdef USE_GMSSL
    SM2_KEY key;
    memset(&key, 0, sizeof(key));
    // The generated private scalar leaves the scope with the function; wipe it
    // on every path, including the throws below.
    crossmool::ScopedZero keyGuard(&key, sizeof(key));

    if (sm2_key_generate(&key) != 1) {
        throw std::runtime_error("Failed to generate SM2 key pair");
    }

    // Use stack buffer (avoid CRT mismatch with GmSSL malloc)
    unsigned char pub_bytes[65];
    sm2_point_to_uncompressed_octets(&key.public_key, pub_bytes);

    KeyPair pair;
    pair.publicKey = HexUtil::encodeHexStr(std::vector<unsigned char>(pub_bytes, pub_bytes + 65));
    pair.privateKey = HexUtil::encodeHexStr(std::vector<unsigned char>(key.private_key, key.private_key + 32));
    return pair;
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

SM2Util::KeyPair SM2Util::generateKeyPairRaw() {
#ifdef USE_GMSSL
    SM2_KEY key;
    memset(&key, 0, sizeof(key));
    // The generated private scalar leaves the scope with the function; wipe it
    // on every path, including the throws below.
    crossmool::ScopedZero keyGuard(&key, sizeof(key));

    if (sm2_key_generate(&key) != 1) {
        throw std::runtime_error("Failed to generate SM2 key pair");
    }

    // GmSSL to_der API is two-pass: pass 1 (out == NULL) only measures the
    // length, pass 2 (out != NULL) writes into a caller-owned buffer. It never
    // mallocs, so the caller must not free anything (the old malloc/free usage
    // dereferenced a NULL pointer and caused a segfault).
    size_t pub_der_len = 0;
    size_t priv_der_len = 0;
    if (sm2_public_key_info_to_der(&key, NULL, &pub_der_len) != 1) {
        throw std::runtime_error("Failed to measure public key X.509 DER length");
    }
    if (sm2_private_key_info_to_der(&key, NULL, &priv_der_len) != 1) {
        throw std::runtime_error("Failed to measure private key PKCS#8 DER length");
    }

    std::vector<unsigned char> pub_der(pub_der_len);
    std::vector<unsigned char> priv_der(priv_der_len);
    // PKCS#8 DER embeds the raw private scalar; wipe it before the vector dies.
    crossmool::ScopedZero privDerGuard(priv_der.data(), priv_der.size());

    uint8_t* pub_p = pub_der.data();
    uint8_t* priv_p = priv_der.data();
    if (sm2_public_key_info_to_der(&key, &pub_p, &pub_der_len) != 1) {
        throw std::runtime_error("Failed to encode public key to X.509 DER");
    }
    if (sm2_private_key_info_to_der(&key, &priv_p, &priv_der_len) != 1) {
        throw std::runtime_error("Failed to encode private key to PKCS#8 DER");
    }

    KeyPair pair;
    pair.publicKey = HexUtil::encodeHexStr(pub_der);
    pair.privateKey = HexUtil::encodeHexStr(priv_der);
    return pair;
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

/* ============================================================
 * 加密
 * ============================================================ */

std::vector<unsigned char> SM2Util::encryptToBytes(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content) {
    // 1.5.0 cross-language contract: encrypting an empty plaintext is rejected
    // everywhere (C, C++, Java, ...) instead of producing a C1C3C2 blob whose
    // C2 part is empty and that some peers interpret as an error.
    if (content.empty()) {
        throw std::invalid_argument("plaintext must not be empty");
    }
#ifdef USE_GMSSL
    SM2_POINT point;

    if (!decodePublicKeyToPoint(publicKey.data(), publicKey.size(), &point)) {
        throw std::runtime_error("Failed to parse public key from bytes");
    }
    if (sm2_point_is_at_infinity(&point) || sm2_point_is_on_curve(&point) != 1) {
        throw std::runtime_error("Failed to parse public key from bytes");
    }

    // 自研实现（GM/T 0003.4），不受 GmSSL 255 字节明文上限约束
    return sm2_cpp_encrypt_raw(point, content.data(), content.size());
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

std::vector<unsigned char> SM2Util::encryptToBytes(const std::string& publicKey, const std::string& content, const std::string& charset) {
    if (content.empty()) {
        throw std::invalid_argument("plaintext must not be empty");
    }
    auto contentBytes = StringUtil::stringToBytes(content, charset);
    auto publicKeyBytes = HexUtil::isHexString(publicKey) ? HexUtil::decodeHexStr(publicKey) : Base64Util::decodeBase64Str(publicKey);
    return encryptToBytes(publicKeyBytes, contentBytes);
}

std::string SM2Util::encryptToHex(const std::string& publicKey, const std::string& content) {
    auto encrypted = encryptToBytes(publicKey, content);
    return HexUtil::encodeHexStr(encrypted);
}

std::string SM2Util::encryptToBase64(const std::string& publicKey, const std::string& content) {
    auto encrypted = encryptToBytes(publicKey, content);
    return Base64Util::encodeBase64Str(encrypted);
}

std::string SM2Util::encrypt(const std::string& publicKey, const std::string& content, bool toBase64) {
    if (toBase64) {
        return encryptToBase64(publicKey, content);
    } else {
        return encryptToHex(publicKey, content);
    }
}

/* ============================================================
 * 解密
 * 支持 GmSSL DER SEQUENCE 格式 (30开头) 和 Java RAW C1C3C2 格式 (04开头)
 * ============================================================ */

std::vector<unsigned char> SM2Util::decryptToBytes(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content) {
#ifdef USE_GMSSL
    SM2_KEY key;
    crossmool::ScopedZero keyGuard(&key, sizeof(key));
    if (!decodePrivateKeyToKey(privateKey.data(), privateKey.size(), &key)) {
        throw std::runtime_error("Failed to parse private key from bytes");
    }
    if (!sm2_cpp_scalar_is_valid(key.private_key)) {
        throw std::runtime_error("Failed to parse private key from bytes");
    }

    // 检测密文格式: 0x30 = 历史 GmSSL DER SEQUENCE（转 RAW 后兼容读入），
    // 其余按契约 RAW C1C3C2 处理。
    const uint8_t* ct_data = content.data();
    size_t ct_len = content.size();

    std::vector<uint8_t> raw_ct;
    if (ct_len > 0 && ct_data[0] == 0x30) {
        raw_ct = sm2_der_to_raw_c1c3c2(ct_data, ct_len);
        ct_data = raw_ct.data();
        ct_len = raw_ct.size();
    }

    // 自研实现（GM/T 0003.4），先验 C3 再输出明文
    return sm2_cpp_decrypt_raw(key.private_key, ct_data, ct_len);
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

std::vector<unsigned char> SM2Util::decryptToBytes(const std::string& privateKey, const std::string& content) {
    // Determine if content is hex or base64
    bool isHex = HexUtil::isHexString(content);
    auto contentBytes = isHex ?
        HexUtil::decodeHexStr(content) :
        Base64Util::decodeBase64Str(content);

    // Determine if privateKey is hex or base64 encoded and decode accordingly
    bool isPrivKeyHex = HexUtil::isHexString(privateKey);
    bool isPrivKeyBase64 = Base64Util::isBase64String(privateKey);

    std::vector<unsigned char> privateKeyBytes;
    if (isPrivKeyHex) {
        privateKeyBytes = HexUtil::decodeHexStr(privateKey);
    } else if (isPrivKeyBase64) {
        privateKeyBytes = Base64Util::decodeBase64Str(privateKey);
    } else {
        throw std::invalid_argument("invalid SM2 private key encoding: expected Hex or Base64");
    }

    crossmool::ScopedZero privateKeyGuard(privateKeyBytes.data(), privateKeyBytes.size());
    return decryptToBytes(privateKeyBytes, contentBytes);
}

std::string SM2Util::decryptToCharset(const std::string& privateKey, const std::string& content, const std::string& charset) {
    auto decryptedBytes = decryptToBytes(privateKey, content);
    return StringUtil::bytesToString(decryptedBytes, charset);
}

std::string SM2Util::decrypt(const std::string& privateKey, const std::string& content) {
    return decryptToCharset(privateKey, content, "UTF-8");
}

/* ============================================================
 * 签名 (使用 SM2_SIGN_CTX 上下文 API，与 Java SM3-with-ID 一致)
 * ============================================================ */

std::vector<unsigned char> SM2Util::sign(const std::vector<unsigned char>& privateKey, const std::vector<unsigned char>& content) {
#ifdef USE_GMSSL
    SM2_KEY key;
    // Wipes the parsed private key on every exit path, including throws below.
    crossmool::ScopedZero keyGuard(&key, sizeof(key));
    if (!decodePrivateKeyToKey(privateKey.data(), privateKey.size(), &key)) {
        throw std::runtime_error("Failed to parse private key from bytes");
    }
    // 签名前先卡标量范围：d = 0 或 d >= n-1 的密钥签不了名（d = n-1 时 1+d 无逆元），
    // 不能喂给底层签名计算。
    if (!sm2_cpp_scalar_is_valid(key.private_key)) {
        throw std::runtime_error("Invalid SM2 private scalar: must satisfy 1 <= d <= n-2");
    }

    SM2_SIGN_CTX ctx;
    // The signing context carries the key schedule and the running Z value.
    crossmool::ScopedZero ctxGuard(&ctx, sizeof(ctx));
    uint8_t sig_buf[SM2_SIGNATURE_DER_MAX_SIZE];
    size_t sig_len = sizeof(sig_buf);

    // Use SM3-with-ID signing context, USER_ID consistent with Java ("1234567812345678")
    if (sm2_sign_init(&ctx, &key, USER_ID.c_str(), USER_ID.length()) != 1) {
        throw std::runtime_error("SM2 sign init failed");
    }
    if (sm2_sign_update(&ctx, content.data(), content.size()) != 1) {
        throw std::runtime_error("SM2 sign update failed");
    }
    if (sm2_sign_finish(&ctx, sig_buf, &sig_len) != 1) {
        throw std::runtime_error("SM2 sign finish failed");
    }

    return std::vector<unsigned char>(sig_buf, sig_buf + sig_len);
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

std::vector<unsigned char> SM2Util::sign(const std::string& privateKey, const std::string& content, const std::string& charset) {
    auto contentBytes = StringUtil::stringToBytes(content, charset);
    // Determine if privateKey is hex or base64 encoded and decode accordingly
    bool isHex = HexUtil::isHexString(privateKey);
    bool isBase64 = Base64Util::isBase64String(privateKey);

    std::vector<unsigned char> privateKeyBytes;
    if (isHex) {
        privateKeyBytes = HexUtil::decodeHexStr(privateKey);
    } else if (isBase64) {
        privateKeyBytes = Base64Util::decodeBase64Str(privateKey);
    } else {
        throw std::invalid_argument("invalid SM2 private key encoding: expected Hex or Base64");
    }

    crossmool::ScopedZero privateKeyGuard(privateKeyBytes.data(), privateKeyBytes.size());
    return sign(privateKeyBytes, contentBytes);
}

std::string SM2Util::signToHex(const std::string& privateKey, const std::string& content) {
    auto contentBytes = StringUtil::stringToBytes(content, "UTF-8");
    // Decode privateKey from hex or base64
    bool isHex = HexUtil::isHexString(privateKey);
    bool isBase64 = Base64Util::isBase64String(privateKey);
    std::vector<unsigned char> privateKeyBytes;
    if (isHex) {
        privateKeyBytes = HexUtil::decodeHexStr(privateKey);
    } else if (isBase64) {
        privateKeyBytes = Base64Util::decodeBase64Str(privateKey);
    } else {
        throw std::invalid_argument("invalid SM2 private key encoding: expected Hex or Base64");
    }
    crossmool::ScopedZero privateKeyGuard(privateKeyBytes.data(), privateKeyBytes.size());
    auto signature = sign(privateKeyBytes, contentBytes);
    return HexUtil::encodeHexStr(signature);
}

std::string SM2Util::signToBase64(const std::string& privateKey, const std::string& content) {
    auto contentBytes = StringUtil::stringToBytes(content, "UTF-8");
    // Decode privateKey from hex or base64
    bool isHex = HexUtil::isHexString(privateKey);
    bool isBase64 = Base64Util::isBase64String(privateKey);
    std::vector<unsigned char> privateKeyBytes;
    if (isHex) {
        privateKeyBytes = HexUtil::decodeHexStr(privateKey);
    } else if (isBase64) {
        privateKeyBytes = Base64Util::decodeBase64Str(privateKey);
    } else {
        throw std::invalid_argument("invalid SM2 private key encoding: expected Hex or Base64");
    }
    crossmool::ScopedZero privateKeyGuard(privateKeyBytes.data(), privateKeyBytes.size());
    auto signature = sign(privateKeyBytes, contentBytes);
    return Base64Util::encodeBase64Str(signature);
}

std::string SM2Util::sign(const std::string& privateKey, const std::string& content, bool toBase64) {
    if (toBase64) {
        return signToBase64(privateKey, content);
    } else {
        return signToHex(privateKey, content);
    }
}

/* ============================================================
 * 验签 (使用 SM2_SIGN_CTX 上下文 API)
 * ============================================================ */

bool SM2Util::verify(const std::vector<unsigned char>& publicKey, const std::vector<unsigned char>& content, const std::vector<unsigned char>& signature) {
#ifdef USE_GMSSL
    SM2_KEY key;
    SM2_POINT point;

    if (!decodePublicKeyToPoint(publicKey.data(), publicKey.size(), &point)) {
        throw std::runtime_error("Failed to parse public key from bytes");
    }

    memset(&key, 0, sizeof(key));
    if (sm2_key_set_public_key(&key, &point) != 1) {
        throw std::runtime_error("Failed to set public key for verification");
    }

    SM2_SIGN_CTX ctx;

    // Use SM3-with-ID verify context
    if (sm2_verify_init(&ctx, &key, USER_ID.c_str(), USER_ID.length()) != 1) {
        throw std::runtime_error("SM2 verify init failed");
    }
    if (sm2_verify_update(&ctx, content.data(), content.size()) != 1) {
        throw std::runtime_error("SM2 verify update failed");
    }
    // sm2_verify_finish: 1=success, <=0=failure
    int ret = sm2_verify_finish(&ctx, signature.data(), signature.size());
    return (ret == 1);
#else
#error "crossmool C++ SM2 requires a real SM2 implementation; no-GmSSL stub removed"
#endif
}

bool SM2Util::verify(const std::string& publicKey, const std::string& content, const std::string& signature, const std::string& charset) {
    auto contentBytes = StringUtil::stringToBytes(content, charset);

    // Determine if publicKey is hex or base64 encoded and decode accordingly
    bool isPublicKeyHex = HexUtil::isHexString(publicKey);
    bool isPublicKeyBase64 = Base64Util::isBase64String(publicKey);

    std::vector<unsigned char> publicKeyBytes;
    if (isPublicKeyHex) {
        publicKeyBytes = HexUtil::decodeHexStr(publicKey);
    } else if (isPublicKeyBase64) {
        publicKeyBytes = Base64Util::decodeBase64Str(publicKey);
    } else {
        throw std::invalid_argument("invalid SM2 public key encoding: expected Hex or Base64");
    }

    // Determine if signature is hex or base64 encoded and decode accordingly
    bool isSignatureHex = HexUtil::isHexString(signature);
    bool isSignatureBase64 = Base64Util::isBase64String(signature);

    std::vector<unsigned char> signatureBytes;
    if (isSignatureHex) {
        signatureBytes = HexUtil::decodeHexStr(signature);
    } else if (isSignatureBase64) {
        signatureBytes = Base64Util::decodeBase64Str(signature);
    } else {
        throw std::invalid_argument("invalid SM2 signature encoding: expected Hex or Base64");
    }

    return verify(publicKeyBytes, contentBytes, signatureBytes);
}

/* ============================================================
 * 组合操作：加密+签名 / 验签+解密
 * ============================================================ */

SM2Util::CiphertextSignaturePair SM2Util::encryptSign(const std::string& encPublicKey, const std::string& signPrivateKey, const std::string& content, bool toBase64) {
    // 1.5.0 cross-language contract: the combined operation inherits the
    // empty-plaintext rejection of encrypt().
    if (content.empty()) {
        throw std::invalid_argument("plaintext must not be empty");
    }
    std::string encrypted = encrypt(encPublicKey, content, toBase64);
    std::string signature = sign(signPrivateKey, encrypted, toBase64);
    return {encrypted, signature};
}

std::string SM2Util::verifyDecrypt(const std::string& signPublicKey, const std::string& decPrivateKey, const std::string& content, const std::string& signature) {
    bool isValid = verify(signPublicKey, content, signature);
    if (isValid) {
        return decrypt(decPrivateKey, content);
    } else {
        throw std::runtime_error("SM2 verification failed");
    }
}

/* ============================================================
 * PEM Export / Import
 * ============================================================ */

static std::string toPem(const std::string& type, const std::vector<unsigned char>& der) {
    std::string b64 = Base64Util::encodeBase64Str(der);
    std::string result = "-----BEGIN " + type + "-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        result += b64.substr(i, 64) + "\n";
    }
    result += "-----END " + type + "-----\n";
    return result;
}

static std::vector<unsigned char> fromPem(const std::string& pem, const std::string& type) {
    std::string begin = "-----BEGIN " + type + "-----";
    std::string end   = "-----END " + type + "-----";
    size_t start = pem.find(begin);
    size_t finish = pem.find(end);
    if (start == std::string::npos || finish == std::string::npos) {
        throw std::runtime_error("Invalid PEM: missing " + type + " boundaries");
    }
    size_t body_begin = start + begin.size();
    /* END 必须位于 BEGIN 之后：否则 finish - body_begin 无符号下溢，
     * substr() 抛 std::out_of_range（调用方看到的是"vector::_M_range_check"
     * 之类的意外异常，而不是可读的非法 PEM 错误）。 */
    if (finish < body_begin) {
        throw std::invalid_argument("Invalid PEM: END boundary precedes BEGIN boundary");
    }
    std::string b64 = pem.substr(body_begin, finish - body_begin);
    /* ::isspace(char) 对负值（>= 0x80 的字节）是未定义行为，必须先转
     * unsigned char 再交给 <cctype>。 */
    b64.erase(std::remove_if(b64.begin(), b64.end(),
                             [](char c) {
                                 return std::isspace(static_cast<unsigned char>(c)) != 0;
                             }),
              b64.end());
    return Base64Util::decodeBase64Str(b64);
}

std::string SM2Util::exportKeyPem(const std::string& derHex, const std::string& type) {
    auto der = HexUtil::decodeHexStr(derHex);
    return toPem(type, der);
}

std::string SM2Util::importKeyPem(const std::string& pem, const std::string& type) {
    auto der = fromPem(pem, type);
    return HexUtil::encodeHexStr(der);
}
