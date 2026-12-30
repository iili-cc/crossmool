/*
 * crossmool 1.5.0 cross-language interop probe -- C++ side.
 *
 * Usage:
 *   probe_cpp <out.json>          write the vector file
 *   probe_cpp verify <ref.json>   validate another language's vector file
 *   probe_cpp                     print the vector file to stdout
 *
 * Only the public crossmool C++ API is used. The JSON writer is hand-written and
 * the reader is a minimal object-scoped field extractor, so the build needs no
 * third-party JSON dependency.
 */
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "SM2Util.h"
#include "SM3Util.h"
#include "SM4Util.h"
#include "HexUtil.h"
#include "StringUtil.h"

namespace {

const char kLang[] = "cpp";
const char kVersion[] = "1.10.0";

/* Fixed inputs shared by every language implementation. */
const char kMsg[] = "Hello, 这是跨语言国密互通性测试数据";

const char kEncPriv[] = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03";
const char kEncPub[] =
    "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856"
    "c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356";
const char kSigPriv[] = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
const char kSigPub[] =
    "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3c"
    "cbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";
const char kSm4Key[] = "0123456789abcdeffedcba9876543210";
const char kSm4Iv[] = "000102030405060708090a0b";
/* 1.6.0 deprecated SM4-CBC compat vectors use a 16-byte IV. */
const char kSm4CbcIv[] = "000102030405060708090a0b0c0d0e0f";
const char kHmacKey[] =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

const std::string kEmptyMsg = "plaintext must not be empty";

/* 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", plus the same AAD with its
 * last hex digit bumped ("order-id:1002") for the mismatch checkpoints. */
const char kSm4Aad[] = "6f726465722d69643a31303031";
const char kSm4AadWrong[] = "6f726465722d69643a31303032";

/* 1.8.0 residual-checkpoint fixtures (testcase/interop-150/NEW-CHECKPOINTS.md).
 * kPayload300 is 0x00..0xFF (256 bytes) followed by this 44-byte ASCII tail, so it
 * is exactly 300 bytes: a payload that catches 8-bit length truncation and
 * strlen()-based length handling in any implementation on the wire.
 * The scalar fixtures are the two outermost private-key values: d = n-1 must be
 * refused (SM2 signing needs (1+d)^-1 mod n, and 1+(n-1) = 0 has no inverse),
 * d = n-2 is the largest legal scalar and must be accepted. */
const char kPayload300Tail[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
const size_t kPayload300Len = 300;
const char kPrivScalarNm1[] = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
const char kPrivScalarNm2[] = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121";

std::string toLowerAscii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool hexEqualsNoCase(const std::string& a, const std::string& b) {
    return a.size() == b.size() && toLowerAscii(a) == toLowerAscii(b);
}

/* ================================================================
 * Minimal JSON reader
 *
 * Fields are always looked up inside a named object: "cipher_hex" and
 * "signature_hex" appear in two different objects (sm2_encrypt /
 * sm2_encrypt_sign), and a plain "first match" search would mix them up.
 * ================================================================ */

bool jsonObjectBody(const std::string& json, const std::string& obj, std::string& out) {
    const std::string needle = "\"" + obj + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();

    auto skipWs = [&json](size_t& p) {
        while (p < json.size() && (json[p] == ' ' || json[p] == '\t' ||
                                    json[p] == '\r' || json[p] == '\n')) {
            ++p;
        }
    };

    skipWs(pos);
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    skipWs(pos);
    if (pos >= json.size() || json[pos] != '{') return false;
    ++pos;

    const size_t bodyStart = pos;
    int depth = 1;
    bool inString = false;
    while (pos < json.size()) {
        const char c = json[pos];
        if (inString) {
            if (c == '\\' && pos + 1 < json.size()) {
                pos += 2;
                continue;
            }
            if (c == '"') inString = false;
        } else if (c == '"') {
            inString = true;
        } else if (c == '{') {
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0) {
                out = json.substr(bodyStart, pos - bodyStart);
                return true;
            }
        }
        ++pos;
    }
    return false;
}

bool jsonStringField(const std::string& body, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();

    auto skipWs = [&body](size_t& p) {
        while (p < body.size() && (body[p] == ' ' || body[p] == '\t' ||
                                    body[p] == '\r' || body[p] == '\n')) {
            ++p;
        }
    };

    skipWs(pos);
    if (pos >= body.size() || body[pos] != ':') return false;
    ++pos;
    skipWs(pos);
    if (pos >= body.size() || body[pos] != '"') return false;
    ++pos;

    std::string value;
    while (pos < body.size() && body[pos] != '"') {
        char c = body[pos];
        if (c == '\\' && pos + 1 < body.size()) {
            ++pos;
            c = body[pos];
        }
        value.push_back(c);
        ++pos;
    }
    out = value;
    return true;
}

bool jsonObjectGet(const std::string& json, const std::string& obj,
                   const std::string& key, std::string& out) {
    std::string body;
    if (!jsonObjectBody(json, obj, body)) return false;
    return jsonStringField(body, key, out);
}

/* Copy the raw token of "key" inside body (booleans/numbers); false when absent. */
bool jsonRawField(const std::string& body, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = body.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();

    auto skipWs = [&body](size_t& p) {
        while (p < body.size() && (body[p] == ' ' || body[p] == '\t' ||
                                    body[p] == '\r' || body[p] == '\n')) {
            ++p;
        }
    };

    skipWs(pos);
    if (pos >= body.size() || body[pos] != ':') return false;
    ++pos;
    skipWs(pos);

    std::string token;
    while (pos < body.size() && body[pos] != ',' && body[pos] != '}' &&
           body[pos] != '\r' && body[pos] != '\n') {
        token.push_back(body[pos]);
        ++pos;
    }
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) token.pop_back();
    out = token;
    return !token.empty();
}

/* Read a JSON boolean inside a named object: 1 = true, 0 = false, -1 = absent. */
int jsonObjectBool(const std::string& json, const std::string& obj, const std::string& key) {
    std::string body;
    std::string token;
    if (!jsonObjectBody(json, obj, body)) return -1;
    if (!jsonRawField(body, key, token)) return -1;
    if (token == "true") return 1;
    if (token == "false") return 0;
    return -1;
}

/* ================================================================
 * Vector generation
 * ================================================================ */

/* Build the fixed 300-byte payload: 0x00..0xFF then the 44-byte ASCII tail.
 * Throws when the constants and kPayload300Len disagree, so a typo can never
 * silently shorten the payload on the wire. */
std::vector<unsigned char> payload300() {
    std::vector<unsigned char> out;
    out.reserve(kPayload300Len);
    for (unsigned int i = 0; i < 256; ++i) out.push_back(static_cast<unsigned char>(i));
    const std::string tail(kPayload300Tail);
    if (tail.size() != kPayload300Len - 256) {
        throw std::runtime_error("PAYLOAD_300 fixture is not 300 bytes");
    }
    out.insert(out.end(), tail.begin(), tail.end());
    if (out.size() != kPayload300Len) {
        throw std::runtime_error("PAYLOAD_300 fixture is not 300 bytes");
    }
    return out;
}

/* Defined further down next to the verification helpers; declared here because the
 * 1.8.0 raw_pub_64 self check decrypts its own record with kEncPriv. */
bool decryptMatches(const std::string& cipherHex, const std::vector<unsigned char>& msg);

struct Vectors {
    std::string sm3Digest;
    std::string sm3Hmac;
    std::string sm2Cipher;
    std::string sm2Sign;
    std::string esCipher;
    std::string esSign;
    std::string sm4Cipher;
    /* 1.7.0: Base64 transport form of the same record, plus HMAC-SM3 of the
     * empty message (all eight languages must agree on the value). */
    std::string sm4CipherB64;
    std::string sm3HmacEmpty;
    /* 1.6.0 deprecated compat modes: legacy interop only, new projects use GCM. */
    std::string sm4CbcCipher;
    std::string sm4EcbCipher;
    /* 1.8.0 SM4-GCM with optional AAD: the AAD is authenticated by the tag and
     * never carried on the wire, so it is echoed as a shared parameter. */
    std::string sm4AadCipher;
    std::string sm4AadCipherNoAad;
    std::string sm4AadCipherEmptyAad;
    bool sm4AadMismatchRejected = false;
    /* 1.8.0 residual checkpoints: a 300-byte payload that covers every byte value,
     * a bare 64-byte SM2 public key (X||Y, no 0x04 prefix), and the d = n-1 /
     * d = n-2 scalar boundary. */
    std::string p300PayloadHex;
    std::string p300CipherHex;
    std::string p300CipherB64;
    std::string p300DecryptHex;
    std::string rawPubHex;
    std::string rawPubCipher;
    std::string rawPubSig;
    bool rawPubSelfOk = false;
    std::string scalarNm1Priv;
    std::string scalarNm1Error;
    bool scalarNm1Rejected = false;
    bool scalarNm2Accepted = false;
};

/* Runs every operation with the fixed inputs; returns 0 on success. */
int generateVectors(Vectors& v) {
    try {
        const std::vector<unsigned char> msg = StringUtil::stringToBytes(kMsg, "UTF-8");
        const std::vector<unsigned char> hmacKey = HexUtil::decodeHexStr(kHmacKey);
        const std::vector<unsigned char> sm4Key = HexUtil::decodeHexStr(kSm4Key);
        const std::vector<unsigned char> sm4Iv = HexUtil::decodeHexStr(kSm4Iv);

        v.sm3Digest = SM3Util::digestToHex(msg);
        v.sm3Hmac = SM3Util::hmacToStr(hmacKey, msg, false);
        v.sm2Cipher = SM2Util::encryptToHex(kEncPub, kMsg);
        v.sm2Sign = SM2Util::signToHex(kSigPriv, kMsg);

        const SM2Util::CiphertextSignaturePair pair =
            SM2Util::encryptSign(kEncPub, kSigPriv, kMsg, false);
        v.esCipher = pair.ciphertext;
        v.esSign = pair.signature;

        v.sm4Cipher = SM4Util::encryptGcmWithIv(sm4Key, msg, sm4Iv, false);
        /* 1.7.0: same bytes, Base64 transport encoding, plus the empty-message
         * HMAC-SM3 whose value is fixed by RFC 2104 on the agreed key. */
        v.sm4CipherB64 = SM4Util::encryptGcmWithIv(sm4Key, msg, sm4Iv, true);
        v.sm3HmacEmpty = SM3Util::hmacToStr(hmacKey, std::vector<unsigned char>(), false);

        /* 1.6.0 deprecated compat modes: fixed 16-byte IV so the record
         * reproduces, and a local decrypt of our own output so a broken build
         * fails here instead of poisoning the interop matrix. */
        v.sm4CbcCipher = SM4Util::encryptCbcHex(kSm4Key, kMsg, kSm4CbcIv);
        v.sm4EcbCipher = SM4Util::encryptEcbHex(kSm4Key, kMsg);
        if (SM4Util::decryptCbcBytes(kSm4Key, v.sm4CbcCipher) != msg) {
            std::cerr << "probe_cpp: SM4-CBC round-trip mismatch" << std::endl;
            return -1;
        }
        if (SM4Util::decryptEcbBytes(kSm4Key, v.sm4EcbCipher) != msg) {
            std::cerr << "probe_cpp: SM4-ECB round-trip mismatch" << std::endl;
            return -1;
        }

        /* 1.8.0 SM4-GCM with optional AAD. Same message, key and IV as `sm4`, so
         * cipher_hex must agree with every other implementation. An AAD-bound
         * record must reject a wrong and an empty AAD, and an explicit empty AAD
         * must reproduce the pre-AAD ciphertext byte for byte. */
        const std::vector<unsigned char> aad = HexUtil::decodeHexStr(kSm4Aad);
        const std::vector<unsigned char> wrongAad = HexUtil::decodeHexStr(kSm4AadWrong);
        v.sm4AadCipher = SM4Util::encryptGcmWithAad(sm4Key, msg, sm4Iv, aad, false);
        v.sm4AadCipherNoAad = SM4Util::encryptGcmWithIv(sm4Key, msg, sm4Iv, false);
        v.sm4AadCipherEmptyAad =
            SM4Util::encryptGcmWithAad(sm4Key, msg, sm4Iv, std::vector<unsigned char>(), false);
        if (v.sm4AadCipher.empty() || v.sm4AadCipherNoAad.empty() || v.sm4AadCipherEmptyAad.empty()) {
            std::cerr << "probe_cpp: SM4-GCM AAD vector generation produced an empty field" << std::endl;
            return -1;
        }
        if (v.sm4AadCipherEmptyAad != v.sm4AadCipherNoAad) {
            std::cerr << "probe_cpp: empty AAD changed the ciphertext" << std::endl;
            return -1;
        }
        if (SM4Util::decryptGcmWithAad(sm4Key, v.sm4AadCipher, aad) != msg) {
            std::cerr << "probe_cpp: SM4-GCM AAD round-trip mismatch" << std::endl;
            return -1;
        }
        const std::vector<std::vector<unsigned char> > badAads = {
            wrongAad, std::vector<unsigned char>()};
        for (size_t i = 0; i < badAads.size(); ++i) {
            try {
                (void)SM4Util::decryptGcmWithAad(sm4Key, v.sm4AadCipher, badAads[i]);
                std::cerr << "probe_cpp: AAD mismatch was accepted on an AAD-bound ciphertext"
                          << std::endl;
                return -1;
            } catch (const std::exception&) {
                /* Expected: authentication failure, no plaintext is returned. */
            }
        }
        v.sm4AadMismatchRejected = true;

        /* 1.8.0 residual checkpoints: the three data classes the 14 original
         * checkpoints never exercise. Everything is a real call against the
         * library; nothing is hardcoded except the agreed fixtures. */
        {
            const std::vector<unsigned char> payload = payload300();
            v.p300PayloadHex = HexUtil::encodeHexStr(payload);
            /* Fixed key + fixed IV: this record must be byte-identical in all
             * eight languages, which is what the determinism checkpoint compares. */
            v.p300CipherHex = SM4Util::encryptGcmWithIv(sm4Key, payload, sm4Iv, false);
            /* Same bytes through the Base64 transport encoding. */
            v.p300CipherB64 = SM4Util::encryptGcmWithIv(sm4Key, payload, sm4Iv, true);
            /* Local round trip: a probe that cannot recover its own 300-byte
             * payload must fail here instead of shipping a bogus record. */
            if (SM4Util::decryptGcm(sm4Key, v.p300CipherHex) != payload) {
                std::cerr << "probe_cpp: 300-byte payload hex round-trip mismatch" << std::endl;
                return -1;
            }
            if (SM4Util::decryptGcm(sm4Key, v.p300CipherB64) != payload) {
                std::cerr << "probe_cpp: 300-byte payload Base64 round-trip mismatch" << std::endl;
                return -1;
            }
            v.p300DecryptHex = HexUtil::encodeHexStr(SM4Util::decryptGcm(sm4Key, v.p300CipherHex));
            if (v.p300DecryptHex != v.p300PayloadHex) {
                std::cerr << "probe_cpp: 300-byte payload decrypt_hex mismatch" << std::endl;
                return -1;
            }
        }

        /* raw_pub_64: kEncPub without the SEC1 0x04 prefix (bare X||Y, 64 bytes).
         * Encrypting with the bare key only succeeds if the decoder accepts it. */
        {
            const std::string fullPub(kEncPub);
            if (fullPub.size() != 2 * 65) {
                std::cerr << "probe_cpp: kEncPub is not a 65-byte uncompressed point" << std::endl;
                return -1;
            }
            v.rawPubHex = fullPub.substr(2);
            v.rawPubCipher = SM2Util::encryptToHex(v.rawPubHex, kMsg);
            v.rawPubSig = SM2Util::signToHex(kEncPriv, kMsg);
            v.rawPubSelfOk = decryptMatches(v.rawPubCipher, msg) &&
                             SM2Util::verify(v.rawPubHex, kMsg, v.rawPubSig);
            if (!v.rawPubSelfOk) {
                std::cerr << "probe_cpp: bare 64-byte public key self check failed" << std::endl;
            }
        }

        /* scalar_nm1: real calls, no hardcoded verdicts. d = n-2 is the largest
         * legal scalar and must sign; d = n-1 has no (1+d)^-1 mod n and must fail. */
        {
            v.scalarNm1Priv = kPrivScalarNm1;
            try {
                const std::string sig = SM2Util::signToHex(kPrivScalarNm1, kMsg);
                v.scalarNm1Rejected = sig.empty();
                v.scalarNm1Error = v.scalarNm1Rejected ? std::string()
                                                       : std::string("sign accepted d=n-1 (unexpected)");
            } catch (const std::exception& e) {
                v.scalarNm1Rejected = true;
                v.scalarNm1Error = e.what();
            }
            try {
                v.scalarNm2Accepted = !SM2Util::signToHex(kPrivScalarNm2, kMsg).empty();
            } catch (const std::exception&) {
                v.scalarNm2Accepted = false;
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "probe_cpp: vector generation failed: " << e.what() << std::endl;
        return -1;
    }

    if (v.sm3Digest.empty() || v.sm3Hmac.empty() || v.sm2Cipher.empty() ||
        v.sm2Sign.empty() || v.esCipher.empty() || v.esSign.empty() ||
        v.sm4Cipher.empty()) {
        std::cerr << "probe_cpp: vector generation produced an empty field" << std::endl;
        return -1;
    }
    if (v.p300PayloadHex.empty() || v.p300CipherHex.empty() || v.p300CipherB64.empty() ||
        v.p300DecryptHex.empty() || v.rawPubHex.empty() || v.rawPubCipher.empty() ||
        v.rawPubSig.empty()) {
        std::cerr << "probe_cpp: 1.8.0 checkpoint vector generation produced an empty field"
                  << std::endl;
        return -1;
    }
    return 0;
}

void printVectors(std::ostream& os, const Vectors& v) {
    os << "{\n";
    os << "  \"meta\": {\"lang\": \"" << kLang << "\", \"version\": \"" << kVersion << "\"},\n";
    os << "  \"sm3\": {\"digest_hex\": \"" << v.sm3Digest << "\"},\n";
    os << "  \"sm3_hmac\": {\"hmac_hex\": \"" << v.sm3Hmac << "\"},\n";
    os << "  \"sm2_encrypt\": {\"cipher_hex\": \"" << v.sm2Cipher << "\"},\n";
    os << "  \"sm2_sign\": {\"signature_hex\": \"" << v.sm2Sign << "\"},\n";
    os << "  \"sm2_encrypt_sign\": {\"cipher_hex\": \"" << v.esCipher
       << "\", \"signature_hex\": \"" << v.esSign << "\"},\n";
    os << "  \"sm4\": {\"key_hex\": \"" << kSm4Key << "\", \"cipher_hex\": \"" << v.sm4Cipher
       << "\"},\n";
    os << "  \"sm4_base64\": {\"key_hex\": \"" << kSm4Key << "\", \"cipher_b64\": \""
       << v.sm4CipherB64 << "\"},\n";
    os << "  \"sm3_hmac_empty\": {\"hmac_hex\": \"" << v.sm3HmacEmpty << "\"},\n";
    os << "  \"sm4_cbc\": {\"key_hex\": \"" << kSm4Key << "\", \"iv_hex\": \"" << kSm4CbcIv
       << "\", \"cipher_hex\": \"" << v.sm4CbcCipher << "\"},\n";
    os << "  \"sm4_ecb\": {\"key_hex\": \"" << kSm4Key << "\", \"cipher_hex\": \"" << v.sm4EcbCipher
       << "\"},\n";
    os << "  \"sm4_aad\": {\"key_hex\": \"" << kSm4Key << "\", \"iv_hex\": \"" << kSm4Iv
       << "\", \"aad_hex\": \"" << kSm4Aad << "\", \"cipher_hex\": \"" << v.sm4AadCipher
       << "\", \"cipher_hex_no_aad\": \"" << v.sm4AadCipherNoAad
       << "\", \"cipher_hex_empty_aad\": \"" << v.sm4AadCipherEmptyAad
       << "\", \"aad_mismatch_rejected\": " << (v.sm4AadMismatchRejected ? "true" : "false")
       << "},\n";
    /* 1.8.0 residual checkpoints. `payload_300` carries the shared fixture key/IV so
     * a consumer can recompute the deterministic record from payload_hex alone. */
    os << "  \"payload_300\": {\"key_hex\": \"" << kSm4Key << "\", \"iv_hex\": \"" << kSm4Iv
       << "\", \"payload_hex\": \"" << v.p300PayloadHex << "\", \"cipher_hex\": \""
       << v.p300CipherHex << "\", \"cipher_b64\": \"" << v.p300CipherB64
       << "\", \"decrypt_hex\": \"" << v.p300DecryptHex << "\"},\n";
    os << "  \"raw_pub_64\": {\"pub_hex\": \"" << v.rawPubHex << "\", \"cipher_hex\": \""
       << v.rawPubCipher << "\", \"sig_hex\": \"" << v.rawPubSig
       << "\", \"self_ok\": " << (v.rawPubSelfOk ? "true" : "false") << "},\n";
    os << "  \"scalar_nm1\": {\"priv_hex\": \"" << v.scalarNm1Priv << "\", \"rejected\": "
       << (v.scalarNm1Rejected ? "true" : "false") << ", \"error\": \"" << v.scalarNm1Error
       << "\", \"nm2_accepted\": " << (v.scalarNm2Accepted ? "true" : "false") << "}\n";
    os << "}\n";
}

/* ================================================================
 * Verification of a reference vector file
 * ================================================================ */

class Problems {
public:
    void add(const std::string& text) { items_.push_back(text); }
    size_t count() const { return items_.size(); }
    const std::vector<std::string>& items() const { return items_; }

private:
    std::vector<std::string> items_;
};

void printBool(const char* key, bool value, bool last) {
    std::cout << "  \"" << key << "\": " << (value ? "true" : "false")
              << (last ? "" : ",") << "\n";
}

/* Decrypt a reference ciphertext with kEncPriv and compare with the message bytes. */
bool decryptMatches(const std::string& cipherHex, const std::vector<unsigned char>& msg) {
    if (cipherHex.empty()) return false;
    try {
        return SM2Util::decryptToBytes(kEncPriv, cipherHex) == msg;
    } catch (const std::exception&) {
        return false;
    }
}

/* Own-language self check: SM2 must reject an empty plaintext with a
 * std::invalid_argument carrying the agreed message. */
bool emptyPlaintextRejected() {
    try {
        (void)SM2Util::encrypt(kEncPub, std::string());
    } catch (const std::invalid_argument& e) {
        return std::string(e.what()) == kEmptyMsg;
    } catch (const std::exception&) {
        return false;
    }
    return false;
}

int verifyReference(const std::string& path) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in) {
        std::cout << "{\n  \"problems\": [\"cannot read reference file\"],\n  \"ok\": false\n}\n";
        std::cerr << "probe_cpp: cannot read " << path << std::endl;
        return 1;
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    const std::string json = buf.str();

    Problems problems;
    const std::vector<unsigned char> msg = StringUtil::stringToBytes(kMsg, "UTF-8");
    const std::vector<unsigned char> hmacKey = HexUtil::decodeHexStr(kHmacKey);

    /* Locally computed digests */
    const std::string myDigest = SM3Util::digestToHex(msg);
    const std::string myHmac = SM3Util::hmacToStr(hmacKey, msg, false);

    std::string ref;
    bool sm3Ok = false;
    if (!jsonObjectGet(json, "sm3", "digest_hex", ref)) {
        problems.add("missing field: sm3.digest_hex");
    } else if (!hexEqualsNoCase(ref, myDigest)) {
        problems.add("sm3 digest mismatch");
    } else {
        sm3Ok = true;
    }

    bool sm3HmacOk = false;
    if (!jsonObjectGet(json, "sm3_hmac", "hmac_hex", ref)) {
        problems.add("missing field: sm3_hmac.hmac_hex");
    } else if (!hexEqualsNoCase(ref, myHmac)) {
        problems.add("hmac-sm3 mismatch");
    } else {
        sm3HmacOk = true;
    }

    /* SM2 decrypt of the reference ciphertext */
    std::string refCipher;
    bool sm2DecOk = false;
    if (!jsonObjectGet(json, "sm2_encrypt", "cipher_hex", refCipher)) {
        problems.add("missing field: sm2_encrypt.cipher_hex");
    } else if (!decryptMatches(refCipher, msg)) {
        problems.add("sm2 decrypt did not return the test message");
    } else {
        sm2DecOk = true;
    }

    /* SM2 signature verification of the reference signature */
    std::string refSign;
    bool sm2VerOk = false;
    if (!jsonObjectGet(json, "sm2_sign", "signature_hex", refSign)) {
        problems.add("missing field: sm2_sign.signature_hex");
    } else if (!SM2Util::verify(kSigPub, kMsg, refSign)) {
        problems.add("sm2 signature verification failed");
    } else {
        sm2VerOk = true;
    }

    /* Combined operation: signature over the ciphertext STRING + decryption */
    std::string esCipher;
    std::string esSign;
    bool esvdOk = false;
    const bool haveEsCipher = jsonObjectGet(json, "sm2_encrypt_sign", "cipher_hex", esCipher);
    const bool haveEsSign = jsonObjectGet(json, "sm2_encrypt_sign", "signature_hex", esSign);
    if (!haveEsCipher) problems.add("missing field: sm2_encrypt_sign.cipher_hex");
    if (!haveEsSign) problems.add("missing field: sm2_encrypt_sign.signature_hex");
    if (haveEsCipher && haveEsSign) {
        const bool sigOk = SM2Util::verify(kSigPub, esCipher, esSign);
        if (!sigOk) {
            problems.add("encrypt_sign signature does not cover the ciphertext string");
        }
        if (!decryptMatches(esCipher, msg)) {
            problems.add("encrypt_sign ciphertext did not decrypt to the test message");
        }
        esvdOk = sigOk;
    }

    /* SM4-GCM decrypt of the reference ciphertext */
    std::string sm4Cipher;
    std::string sm4KeyHex;
    bool sm4DecOk = false;
    if (!jsonObjectGet(json, "sm4", "cipher_hex", sm4Cipher)) {
        problems.add("missing field: sm4.cipher_hex");
    } else {
        if (jsonObjectGet(json, "sm4", "key_hex", sm4KeyHex) && !hexEqualsNoCase(sm4KeyHex, kSm4Key)) {
            problems.add("sm4.key_hex is not the agreed fixed key");
        }
        bool ok = false;
        try {
            const std::vector<unsigned char> key = HexUtil::decodeHexStr(kSm4Key);
            ok = SM4Util::decryptGcm(key, sm4Cipher) == msg;
        } catch (const std::exception&) {
            ok = false;
        }
        if (ok) {
            sm4DecOk = true;
        } else {
            problems.add("sm4-gcm decrypt did not return the test message");
        }
    }

    /* 1.6.0 deprecated compat modes: a peer's legacy record is the only thing that
     * matters, otherwise callers would ship unreadable data to the old system. */
    std::string sm4CbcCipher;
    bool sm4CbcDecOk = false;
    if (!jsonObjectGet(json, "sm4_cbc", "cipher_hex", sm4CbcCipher)) {
        problems.add("missing field: sm4_cbc.cipher_hex");
    } else {
        bool ok = false;
        try {
            ok = SM4Util::decryptCbcBytes(kSm4Key, sm4CbcCipher) == msg;
        } catch (const std::exception&) {
            ok = false;
        }
        sm4CbcDecOk = ok;
        if (!ok) {
            problems.add("sm4-cbc decrypt did not return the test message");
        }
    }

    std::string sm4EcbCipher;
    bool sm4EcbDecOk = false;
    if (!jsonObjectGet(json, "sm4_ecb", "cipher_hex", sm4EcbCipher)) {
        problems.add("missing field: sm4_ecb.cipher_hex");
    } else {
        bool ok = false;
        try {
            ok = SM4Util::decryptEcbBytes(kSm4Key, sm4EcbCipher) == msg;
        } catch (const std::exception&) {
            ok = false;
        }
        sm4EcbDecOk = ok;
        if (!ok) {
            problems.add("sm4-ecb decrypt did not return the test message");
        }
    }

    /* 1.7.0 checkpoints */
    bool hmacEmptyOk = false;
    {
        std::string ref;
        if (!jsonObjectGet(json, "sm3_hmac_empty", "hmac_hex", ref)) {
            problems.add("missing field: sm3_hmac_empty.hmac_hex");
        } else if (hexEqualsNoCase(ref, SM3Util::hmacToStr(hmacKey, std::vector<unsigned char>(), false))) {
            hmacEmptyOk = true;
        } else {
            problems.add("empty-message HMAC-SM3 mismatch against reference");
        }
    }

    bool sm4B64Ok = false;
    {
        std::string ref;
        std::string refKey;
        if (!jsonObjectGet(json, "sm4_base64", "cipher_b64", ref)) {
            problems.add("missing field: sm4_base64.cipher_b64");
        } else {
            if (jsonObjectGet(json, "sm4_base64", "key_hex", refKey) && !hexEqualsNoCase(refKey, kSm4Key)) {
                problems.add("sm4_base64.key_hex is not the agreed fixed key");
            }
            bool ok = false;
            try {
                const std::vector<unsigned char> key = HexUtil::decodeHexStr(kSm4Key);
                ok = SM4Util::decryptGcm(key, ref) == msg;
            } catch (const std::exception&) {
                ok = false;
            }
            sm4B64Ok = ok;
            if (!ok) {
                problems.add("sm4-gcm Base64 decrypt did not return the test message");
            }
        }
    }

    /* 1.8.0 SM4-GCM AAD checkpoints: decrypt the producer's AAD-bound record with
     * the producer's own AAD, require an explicit empty AAD to be wire-identical to
     * no AAD, and require both a wrong AAD and an empty AAD to fail on that record. */
    bool gcmAadKvOk = false;
    bool gcmAadEmptyEqOk = false;
    bool gcmAadMismatchOk = false;
    {
        std::string aadCipher;
        std::string aadHex;
        int producerRejected = -1;
        if (!jsonObjectGet(json, "sm4_aad", "cipher_hex", aadCipher)) {
            problems.add("missing field: sm4_aad.cipher_hex");
        } else if (!jsonObjectGet(json, "sm4_aad", "aad_hex", aadHex)) {
            problems.add("missing field: sm4_aad.aad_hex");
        } else {
            const std::vector<unsigned char> key = HexUtil::decodeHexStr(kSm4Key);
            const std::vector<unsigned char> aad = HexUtil::decodeHexStr(aadHex);
            if (!hexEqualsNoCase(aadHex, kSm4Aad)) {
                problems.add("sm4_aad.aad_hex is not the agreed fixed AAD");
            }

            bool kvOk = false;
            try {
                kvOk = SM4Util::decryptGcmWithAad(key, aadCipher, aad) == msg;
            } catch (const std::exception&) {
                kvOk = false;
            }
            gcmAadKvOk = kvOk;
            if (!kvOk) {
                problems.add("sm4_aad.cipher_hex did not decrypt to the test message with its AAD");
            }

            bool rejected = true;
            const std::vector<std::vector<unsigned char> > badAads = {
                HexUtil::decodeHexStr(kSm4AadWrong), std::vector<unsigned char>()};
            for (size_t i = 0; i < badAads.size() && rejected; ++i) {
                try {
                    (void)SM4Util::decryptGcmWithAad(key, aadCipher, badAads[i]);
                    rejected = false;
                } catch (const std::exception&) {
                    /* Expected: authentication failure, no plaintext returned. */
                }
            }
            if (!rejected) {
                problems.add("sm4_aad.cipher_hex was accepted under a wrong or empty AAD");
            }
            gcmAadMismatchOk = rejected;
        }

        producerRejected = jsonObjectBool(json, "sm4_aad", "aad_mismatch_rejected");
        if (producerRejected != 1) {
            problems.add("sm4_aad.aad_mismatch_rejected is not true");
            gcmAadKvOk = false;
        }
    }

    {
        std::string aadNoAad;
        std::string aadEmptyAad;
        if (!jsonObjectGet(json, "sm4_aad", "cipher_hex_no_aad", aadNoAad)) {
            problems.add("missing field: sm4_aad.cipher_hex_no_aad");
        } else if (!jsonObjectGet(json, "sm4_aad", "cipher_hex_empty_aad", aadEmptyAad)) {
            problems.add("missing field: sm4_aad.cipher_hex_empty_aad");
        } else {
            const bool same = hexEqualsNoCase(aadNoAad, aadEmptyAad);
            if (!same) {
                problems.add("sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad");
            }
            bool decOk = false;
            try {
                const std::vector<unsigned char> key = HexUtil::decodeHexStr(kSm4Key);
                decOk = SM4Util::decryptGcmWithAad(key, aadNoAad, std::vector<unsigned char>()) == msg;
            } catch (const std::exception&) {
                decOk = false;
            }
            if (!decOk) {
                problems.add("empty-AAD decrypt of sm4_aad.cipher_hex_no_aad failed");
            }
            gcmAadEmptyEqOk = same && decOk;
        }
    }

    /* ---- 1.8.0 residual checkpoints ---------------------------------------------
     * long_payload_*: 300 bytes covering 0x00..0xFF. The determinism checkpoint
     *   recomputes the record from payload_hex with the shared key/IV; the two
     *   decrypt checkpoints prove both transport encodings carry the same bytes.
     * raw_pub64_*: the producer's public key as bare 64-byte X||Y (no 0x04). The
     *   point is the import, so the key is always taken from the JSON, never from
     *   this probe's own constant.
     * scalar_bounds_ok: pure data check of the producer's real d = n-1 / n-2 calls. */
    bool longPayloadDetOk = false;
    bool longPayloadDecOk = false;
    bool longPayloadB64Ok = false;
    {
        std::string refPayloadHex;
        std::string refCipher;
        std::string refB64;
        if (!jsonObjectGet(json, "payload_300", "payload_hex", refPayloadHex)) {
            problems.add("missing field: payload_300.payload_hex");
        } else {
            std::vector<unsigned char> payload;
            bool decoded = true;
            try {
                payload = HexUtil::decodeHexStr(refPayloadHex);
            } catch (const std::exception&) {
                decoded = false;
            }
            if (!decoded || payload.size() != kPayload300Len) {
                problems.add("payload_300.payload_hex is not 300 bytes of hex");
            } else {
                const std::vector<unsigned char> key = HexUtil::decodeHexStr(kSm4Key);
                const std::vector<unsigned char> iv = HexUtil::decodeHexStr(kSm4Iv);

                if (!jsonObjectGet(json, "payload_300", "cipher_hex", refCipher)) {
                    problems.add("missing field: payload_300.cipher_hex");
                } else {
                    /* (a) deterministic wire format: our own record for the same payload. */
                    bool detOk = false;
                    try {
                        detOk = hexEqualsNoCase(refCipher, SM4Util::encryptGcmWithIv(key, payload, iv, false));
                    } catch (const std::exception&) {
                        detOk = false;
                    }
                    if (!detOk) {
                        problems.add(
                            "payload_300.cipher_hex is not the deterministic 300-byte GCM record");
                    }
                    longPayloadDetOk = detOk;

                    /* (b) decrypt the producer's Hex record back to payload_hex. */
                    bool decOk = false;
                    try {
                        decOk = SM4Util::decryptGcm(key, refCipher) == payload;
                    } catch (const std::exception&) {
                        decOk = false;
                    }
                    if (!decOk) {
                        problems.add("payload_300.cipher_hex did not decrypt to payload_hex");
                    }
                    longPayloadDecOk = decOk;
                }

                /* (c) same bytes through the Base64 transport encoding. */
                if (!jsonObjectGet(json, "payload_300", "cipher_b64", refB64)) {
                    problems.add("missing field: payload_300.cipher_b64");
                } else {
                    bool b64Ok = false;
                    try {
                        b64Ok = SM4Util::decryptGcm(key, refB64) == payload;
                    } catch (const std::exception&) {
                        b64Ok = false;
                    }
                    if (!b64Ok) {
                        problems.add("payload_300.cipher_b64 did not decrypt to payload_hex");
                    }
                    longPayloadB64Ok = b64Ok;
                }
            }
        }
    }

    bool rawPub64DecOk = false;
    bool rawPub64VerOk = false;
    {
        std::string refPub;
        std::string refCipher;
        std::string refSig;
        if (!jsonObjectGet(json, "raw_pub_64", "pub_hex", refPub)) {
            problems.add("missing field: raw_pub_64.pub_hex");
        } else if (refPub.size() != 2 * 64) {
            problems.add("raw_pub_64.pub_hex is not a bare 64-byte (128 hex) public key");
        } else {
            /* Import the producer's key as X||Y: a 65-byte-only parser fails here. */
            if (!jsonObjectGet(json, "raw_pub_64", "cipher_hex", refCipher)) {
                problems.add("missing field: raw_pub_64.cipher_hex");
            } else if (!decryptMatches(refCipher, msg)) {
                problems.add("raw_pub_64.cipher_hex did not decrypt with kEncPriv to the test message");
            } else {
                rawPub64DecOk = true;
            }

            if (!jsonObjectGet(json, "raw_pub_64", "sig_hex", refSig)) {
                problems.add("missing field: raw_pub_64.sig_hex");
            } else {
                bool verOk = false;
                try {
                    verOk = SM2Util::verify(refPub, kMsg, refSig);
                } catch (const std::exception&) {
                    verOk = false;
                }
                if (!verOk) {
                    problems.add(
                        "raw_pub_64.sig_hex did not verify under the bare 64-byte public key");
                }
                rawPub64VerOk = verOk;
            }
        }
    }

    bool scalarBoundsOk = false;
    {
        std::string refPriv;
        int producedRejected = -1;
        int producedNm2 = -1;
        if (!jsonObjectGet(json, "scalar_nm1", "priv_hex", refPriv)) {
            problems.add("missing field: scalar_nm1.priv_hex");
        } else if (!hexEqualsNoCase(refPriv, kPrivScalarNm1)) {
            problems.add("scalar_nm1.priv_hex is not the agreed d=n-1 fixture");
        }
        producedRejected = jsonObjectBool(json, "scalar_nm1", "rejected");
        if (producedRejected != 1) {
            problems.add("producer accepted d=n-1 (SM2 scalar bound is 1 <= d <= n-2)");
        }
        producedNm2 = jsonObjectBool(json, "scalar_nm1", "nm2_accepted");
        if (producedNm2 != 1) {
            problems.add("producer rejected the legal scalar d=n-2");
        }
        scalarBoundsOk = (producedRejected == 1 && producedNm2 == 1);
    }

    /* Own-language contract self check */
    const bool emptyOk = emptyPlaintextRejected();
    if (!emptyOk) {
        problems.add("this language accepted an empty SM2 plaintext");
    }

    std::cout << "{\n";
    printBool("sm3_ref_ok", sm3Ok, false);
    printBool("sm3_hmac_ref_ok", sm3HmacOk, false);
    printBool("sm2_dec_ok", sm2DecOk, false);
    printBool("sm2_ver_ok", sm2VerOk, false);
    printBool("sm2_esvd_ok", esvdOk, false);
    printBool("sm4_dec_ok", sm4DecOk, false);
    printBool("sm4_b64_dec_ok", sm4B64Ok, false);
    printBool("hmac_empty_ok", hmacEmptyOk, false);
    printBool("sm4_cbc_dec_ok", sm4CbcDecOk, false);
    printBool("sm4_ecb_dec_ok", sm4EcbDecOk, false);
    printBool("gcm_aad_kv_ok", gcmAadKvOk, false);
    printBool("gcm_aad_empty_eq_ok", gcmAadEmptyEqOk, false);
    printBool("gcm_aad_mismatch_fail_ok", gcmAadMismatchOk, false);
    printBool("empty_reject_ok", emptyOk, false);
    printBool("long_payload_det_ok", longPayloadDetOk, false);
    printBool("long_payload_dec_ok", longPayloadDecOk, false);
    printBool("long_payload_b64_ok", longPayloadB64Ok, false);
    printBool("raw_pub64_dec_ok", rawPub64DecOk, false);
    printBool("raw_pub64_ver_ok", rawPub64VerOk, false);
    printBool("scalar_bounds_ok", scalarBoundsOk, false);
    std::cout << "  \"problems\": [";
    for (size_t i = 0; i < problems.count(); ++i) {
        std::cout << (i == 0 ? "" : ", ") << "\"" << problems.items()[i] << "\"";
    }
    std::cout << "],\n";
    printBool("ok", problems.count() == 0, true);
    std::cout << "}\n";

    return problems.count() == 0 ? 0 : 1;
}

int writeVectorsFile(const std::string& path) {
    Vectors v;
    if (generateVectors(v) != 0) return 1;
    std::ofstream out(path.c_str(), std::ios::binary);
    if (!out) {
        std::cerr << "probe_cpp: cannot write " << path << std::endl;
        return 1;
    }
    printVectors(out, v);
    out.close();
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 3 && std::strcmp(argv[1], "verify") == 0) {
        return verifyReference(argv[2]);
    }
    if (argc >= 2) {
        return writeVectorsFile(argv[1]);
    }

    Vectors v;
    if (generateVectors(v) != 0) return 1;
    printVectors(std::cout, v);
    return 0;
}