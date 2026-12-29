#ifndef CROSSMOOL_SM2_H
#define CROSSMOOL_SM2_H

#include "crossmool_error.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// SM2 keypair structure (stores both HEX and Base64 formats)
typedef struct {
    char* private_key;          // Original private key (Base64 or HEX)
    char* public_key;           // Original public key (Base64 or HEX)
    char* private_key_hex;      // HEX format private key
    char* public_key_hex;       // HEX format public key
    char* private_key_base64;   // Base64 format private key
    char* public_key_base64;    // Base64 format public key
} crossmool_sm2_keypair_t;

// Ciphertext and signature pair structure
typedef struct {
    char* ciphertext;       // Ciphertext (same format as encryption)
    char* signature;        // Signature (same format as signing)
    char* ciphertext_hex;   // HEX format ciphertext
    char* signature_hex;    // HEX format signature
    char* ciphertext_base64;// Base64 format ciphertext
    char* signature_base64; // Base64 format signature
} crossmool_sm2_cipher_sig_pair_t;

/* ====================================================
 * Key Generation
 * ==================================================== */

/**
 * Generate SM2 keypair (returns pointer, auto-allocates memory)
 * Keys are stored in HEX format in private_key/public_key fields by default
 * @param keypair Output parameter, stores generated keypair pointer
 * @return 0 on success, negative error code on failure
 * @note Caller must call crossmool_sm2_keypair_free() to release memory
 */
CROSSMOOL_API int crossmool_sm2_generate_keypair(crossmool_sm2_keypair_t** keypair);

/**
 * Convert keypair to HEX format (fills private_key_hex / public_key_hex fields)
 * @param keypair Generated keypair
 * @return 0 on success, negative error code on failure
 */
CROSSMOOL_API int crossmool_sm2_keypair_to_hex(crossmool_sm2_keypair_t* keypair);

/**
 * Convert keypair to Base64 format (fills private_key_base64 / public_key_base64 fields)
 * @param keypair Generated keypair
 * @return 0 on success, negative error code on failure
 */
CROSSMOOL_API int crossmool_sm2_keypair_to_base64(crossmool_sm2_keypair_t* keypair);

/**
 * Generate SM2 keypair (Base64 encoded, direct struct)
 * @param keypair Output parameter, stores generated keypair
 * @return 0 on success, negative error code on failure
 */
CROSSMOOL_API int crossmool_sm2_generate_keypair_base64(crossmool_sm2_keypair_t* keypair);

/**
 * Generate SM2 keypair (HEX encoded, direct struct)
 * @param keypair Output parameter, stores generated keypair
 * @return 0 on success, negative error code on failure
 */
CROSSMOOL_API int crossmool_sm2_generate_keypair_hex(crossmool_sm2_keypair_t* keypair);

/**
 * Free keypair memory (pointer version)
 * @param keypair Keypair pointer to free
 */
CROSSMOOL_API void crossmool_sm2_keypair_free(crossmool_sm2_keypair_t* keypair);

/**
 * Release the strings inside a keypair the caller owns (added in 1.5.1)
 *
 * crossmool_sm2_generate_keypair_hex(&kp) fills a stack keypair, and there was
 * no matching cleanup: calling crossmool_sm2_keypair_free(&kp) on it would try
 * to free a stack address. This function frees the six string members, sets
 * them to NULL and leaves the struct itself alone, so `keypair_t kp;` works
 * without leaking:
 *
 *     crossmool_sm2_keypair_t kp;
 *     if (crossmool_sm2_generate_keypair_hex(&kp) == CROSSMOOL_SUCCESS) { ... }
 *     crossmool_sm2_keypair_cleanup(&kp);
 *
 * Safe to call twice; a zeroed keypair is a no-op.
 * @param keypair Keypair whose members should be released (may be NULL)
 */
CROSSMOOL_API void crossmool_sm2_keypair_cleanup(crossmool_sm2_keypair_t* keypair);

/* ====================================================
 * Encryption / Decryption
 * ==================================================== */

/**
 * SM2 encryption (auto-detect charset, output HEX string)
 * 1.8.0: key first, then data, then charset, out last.
 * @param public_key Public key (supports HEX or Base64)
 * @param content  Plaintext string (C string, null-terminated)
 * @param charset  Character set (can be NULL for UTF-8)
 * @param ciphertext_hex Output HEX format ciphertext
 * @return 0 on success, negative error code on failure
 * @note 出参 ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_encrypt(
    const char* public_key,
    const char* content,
    const char* charset,
    char** ciphertext_hex
);

/**
 * SM2 decryption (auto-detect format, output string)
 * 1.8.0: key first, then cipher, then charset, out last.
 * @param private_key Private key (supports HEX or Base64)
 * @param ciphertext Ciphertext (HEX or Base64 string)
 * @param charset Character set (can be NULL)
 * @param plaintext_str Output plaintext string
 * @return 0 on success, negative error code on failure
 * @note 出参 plaintext_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_decrypt(
    const char* private_key,
    const char* ciphertext,
    const char* charset,
    char** plaintext_str
);

/**
 * SM2 encryption (returns byte array)
 * 1.8.0: key first, then data, out/out_len last.
 * @param public_key Public key
 * @param content Plaintext data
 * @param content_len Plaintext length
 * @param ciphertext Output ciphertext
 * @param ciphertext_len Output ciphertext length
 * @return 0 on success, negative error code on failure
 * @note 出参 ciphertext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_encrypt_bytes(
    const char* public_key,
    const unsigned char* content,
    size_t content_len,
    unsigned char** ciphertext,
    size_t* ciphertext_len
);

/**
 * SM2 encryption (returns HEX string, byte array input)
 * @note 出参 ciphertext_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_encrypt_to_hex(
    const char* public_key,
    const unsigned char* content,
    size_t content_len,
    const char* charset,
    char** ciphertext_hex
);

/**
 * SM2 encryption (returns Base64 string, byte array input)
 * @note 出参 ciphertext_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_encrypt_to_base64(
    const char* public_key,
    const unsigned char* content,
    size_t content_len,
    const char* charset,
    char** ciphertext_base64
);

/**
 * SM2 decryption (returns byte array)
 * @note 出参 plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_decrypt_bytes(
    const char* private_key,
    const char* ciphertext,
    unsigned char** plaintext,
    size_t* plaintext_len
);

/**
 * SM2 decryption and convert to string
 * @note 出参 plaintext_str 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_decrypt_to_string(
    const char* private_key,
    const char* ciphertext,
    const char* charset,
    char** plaintext_str
);

/* ====================================================
 * Signing / Verification
 * ==================================================== */

/**
 * SM2 signing (auto-detect charset, output HEX string)
 * 1.8.0: key first, then data, then charset, out last.
 * @param private_key Private key (supports HEX or Base64)
 * @param content Data to sign (C string)
 * @param charset Character set (can be NULL)
 * @param signature_hex Output HEX format signature
 * @return 0 on success, negative error code on failure
 * @note 出参 signature_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_sign(
    const char* private_key,
    const char* content,
    const char* charset,
    char** signature_hex
);

/**
 * SM2 verification
 *
 * ⚠️ Return value convention differs from every other function in this library:
 * this one returns **1 = signature valid, 0 = signature invalid**, and a
 * negative value only on a real error (bad parameter etc.).
 *
 * CROSSMOOL_SUCCESS is 0, so the natural-looking `if (rc == 0) { /* ok *\/ }`
 * reads an INVALID signature as success - a fail-open. Prefer
 * crossmool_sm2_verify_ex() (1.5.1+) below, which follows the 0 = success
 * convention and reports validity through an out-parameter.
 *
 * 1.8.0: `(public_key, content, charset, signature)` - the key leads and the
 * signature stays after the data.
 *
 * @param public_key Public key (HEX or Base64)
 * @param content Original string (C string)
 * @param charset Character set (can be NULL)
 * @param signature Signature (HEX or Base64)
 * @return 1 on success, 0 on failure, negative on error
 *
 * @deprecated 1.9.2. This legacy return convention collides with the library-wide
 * CROSSMOOL_SUCCESS == 0: `if (rc == CROSSMOOL_SUCCESS)` reads an INVALID
 * signature as success (fail-open). Use crossmool_sm2_verify_ex() instead,
 * which returns 0 = verification ran and reports the verdict through its
 * `signature_valid` out-parameter.
 */
CROSSMOOL_API
CROSSMOOL_DEPRECATED_MSG("crossmool_sm2_verify: 0 means INVALID signature, not CROSSMOOL_SUCCESS; use crossmool_sm2_verify_ex() instead")
int crossmool_sm2_verify(
    const char* public_key,
    const char* content,
    const char* charset,
    const char* signature
);

/**
 * SM2 verification, 0 = success convention (added in 1.5.1)
 *
 * Same work as crossmool_sm2_verify(), but the return value means what it means
 * everywhere else in the library: 0 = the operation ran, negative = it did not.
 * Whether the signature is valid comes back through `signature_valid`:
 * 1 = valid, 0 = invalid.
 *
 * 1.8.0: `(public_key, content, charset, signature, signature_valid)`.
 *
 * @param public_key Public key (HEX or Base64)
 * @param content Original string (C string)
 * @param charset Character set (can be NULL)
 * @param signature Signature (HEX or Base64)
 * @param signature_valid Output: 1 = valid, 0 = invalid. Must not be NULL.
 * @return 0 when verification ran (check *signature_valid), negative on error
 */
CROSSMOOL_API int crossmool_sm2_verify_ex(
    const char* public_key,
    const char* content,
    const char* charset,
    const char* signature,
    int* signature_valid
);

/**
 * SM2 signing (byte array input, returns byte array)
 * @note 出参 signature 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_sign_bytes(
    const char* private_key,
    const unsigned char* content,
    size_t content_len,
    unsigned char** signature,
    size_t* signature_len
);

/**
 * SM2 signing (byte array input, returns HEX string)
 * @note 出参 signature_hex 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_sign_to_hex(
    const char* private_key,
    const unsigned char* content,
    size_t content_len,
    const char* charset,
    char** signature_hex
);

/**
 * SM2 signing (byte array input, returns Base64 string)
 * @note 出参 signature_base64 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_sign_to_base64(
    const char* private_key,
    const unsigned char* content,
    size_t content_len,
    const char* charset,
    char** signature_base64
);

/**
 * SM2 verification (byte array input)
 *
 * Same legacy return convention as crossmool_sm2_verify(): 1 = valid,
 * 0 = invalid, negative = error.
 *
 * @deprecated 1.9.2. 0 means INVALID, not CROSSMOOL_SUCCESS, so
 * `if (rc == CROSSMOOL_SUCCESS)` fails open. Use crossmool_sm2_verify_ex()
 * (0 = ran, verdict in `signature_valid`) instead.
 */
CROSSMOOL_API
CROSSMOOL_DEPRECATED_MSG("crossmool_sm2_verify_bytes: 0 means INVALID signature, not CROSSMOOL_SUCCESS; use crossmool_sm2_verify_ex() instead")
int crossmool_sm2_verify_bytes(
    const char* public_key,
    const unsigned char* content,
    size_t content_len,
    const char* signature
);

/* ====================================================
 * Encrypt+Sign / Verify+Decrypt
 * ==================================================== */

/**
 * Encrypt and sign (string input, output HEX)
 * 1.8.0: both keys lead (encryption key -> signing key), then the data.
 * @param enc_public_key Encryption public key
 * @param sign_private_key Signing private key
 * @param content Plaintext string
 * @param charset Character set (can be NULL)
 * @param result Output ciphertext-signature pair pointer (auto-allocated)
 * @return 0 on success, negative error code on failure
 * @note Caller must call crossmool_sm2_cipher_sig_pair_free() to release memory
 */
CROSSMOOL_API int crossmool_sm2_encrypt_sign(
    const char* enc_public_key,
    const char* sign_private_key,
    const char* content,
    const char* charset,
    crossmool_sm2_cipher_sig_pair_t** result
);

/**
 * Verify and decrypt (string output)
 * 1.8.0: both keys lead (verification key -> decryption key), then cipher, then sig.
 * @param sign_public_key Verification public key
 * @param dec_private_key Decryption private key
 * @param ciphertext Ciphertext (HEX or Base64)
 * @param signature Signature (HEX or Base64)
 * @param charset Character set (can be NULL)
 * @param plaintext Output plaintext string
 * @return 0 on success, negative error code on failure
 * @note 出参 plaintext 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_verify_decrypt(
    const char* sign_public_key,
    const char* dec_private_key,
    const char* ciphertext,
    const char* signature,
    const char* charset,
    char** plaintext
);

/**
 * Encrypt and sign (byte array input, supports HEX or Base64 output)
 * @param to_base64 0=HEX, 1=Base64
 * @note 本入口写入调用方自带的结构体，只分配 ciphertext / signature 两个成员；
 *       释放时对这两个成员分别调用 crossmool_free()。
 *       不要对栈上的结构体调用 crossmool_sm2_cipher_sig_pair_free()——它连结构体
 *       本身一起 free，传栈地址会破坏堆。出参由库内分配，必须用 crossmool_free()
 *       释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下同样会破坏堆。
 */
CROSSMOOL_API int crossmool_sm2_encrypt_sign_ex(
    const char* enc_public_key,
    const char* sign_private_key,
    const unsigned char* content,
    size_t content_len,
    const char* charset,
    int to_base64,
    crossmool_sm2_cipher_sig_pair_t* result
);

/**
 * Free ciphertext-signature pair memory (pointer version)
 *
 * ⚠️ 该函数先释放 6 个成员，再 free(pair) 释放结构体本身：
 * 只接受 crossmool_sm2_encrypt_sign() 这类由库分配的堆结构体指针；
 * 对栈上的 crossmool_sm2_cipher_sig_pair_t 调用会 free 掉栈地址（堆破坏）。
 * 栈结构体（如 crossmool_sm2_encrypt_sign_ex() 的用法）请对成员
 * ciphertext / signature 分别调用 crossmool_free()。
 */
CROSSMOOL_API void crossmool_sm2_cipher_sig_pair_free(crossmool_sm2_cipher_sig_pair_t* pair);

/* ============================================================
 * PEM Export / Import
 * ============================================================ */

/**
 * Export public key as PEM string (X.509 SubjectPublicKeyInfo).
 * @param public_key_hex  public key in hex format (04+X+Y, 130 chars)
 * @param pem_out         output PEM string (caller must call crossmool_free())
 * @return 0 on success, negative on error
 * @note 出参 pem_out 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_export_public_key_pem(const char* public_key_hex, char** pem_out);

/**
 * Export private key as PEM string (PKCS#8 PrivateKeyInfo).
 * @param private_key_hex private key in hex format (64 chars)
 * @param public_key_hex  public key in hex format (to embed in PKCS#8)
 * @param pem_out         output PEM string (caller must call crossmool_free())
 * @return 0 on success, negative on error
 * @note 出参 pem_out 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_export_private_key_pem(const char* private_key_hex, const char* public_key_hex, char** pem_out);

/**
 * Import public key from PEM string, returning hex key (04+X+Y, 130 chars).
 * @param pem        PEM string (X.509 SubjectPublicKeyInfo)
 * @param hex_out    output hex public key (caller must call crossmool_free())
 * @return 0 on success, negative on error
 * @note 出参 hex_out 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_import_public_key_pem(const char* pem, char** hex_out);

/**
 * Import private key from PEM string, returning hex key (64 chars).
 * @param pem        PEM string (PKCS#8 PrivateKeyInfo)
 * @param hex_out    output hex private key (caller must call crossmool_free())
 * @return 0 on success, negative on error
 * @note 出参 hex_out 由库内分配，必须用 crossmool_free() 释放；直接用 free() 在跨 CRT / 不同 VS 运行时版本下会破坏堆
 */
CROSSMOOL_API int crossmool_sm2_import_private_key_pem(const char* pem, char** hex_out);

#ifdef __cplusplus
}
#endif

#endif // CROSSMOOL_SM2_H