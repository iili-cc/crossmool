/*
 * crossmool 1.5.0 cross-language interop probe -- C side.
 *
 * Usage:
 *   probe_c <out.json>          write the vector file
 *   probe_c verify <ref.json>   validate another language's vector file
 *   probe_c                     print the vector file to stdout
 *
 * Only the public crossmool C API is used. The JSON writer is hand-written and
 * the reader is a minimal object-scoped field extractor, so the build needs no
 * third-party JSON dependency.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1.6.0: the probe deliberately exercises the deprecated SM4-CBC/ECB compat API,
 * so it opts out of the compiler deprecation warnings the library emits. */
#define CROSSMOOL_ALLOW_DEPRECATED
#include "crossmool.h"

#define PROBE_LANG    "c"
#define PROBE_VERSION "1.10.0"

/* Fixed inputs shared by every language implementation. */
static const char MSG[] = "Hello, 这是跨语言国密互通性测试数据";

#define ENC_PRIV "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03"
#define ENC_PUB  "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856" \
                 "c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356"
#define SIG_PRIV "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3"
#define SIG_PUB  "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3c" \
                 "cbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226"
#define SM4_KEY  "0123456789abcdeffedcba9876543210"
#define SM4_IV   "000102030405060708090a0b"
/* 1.6.0 deprecated SM4-CBC compat vectors use a 16-byte IV. */
#define SM4_CBC_IV "000102030405060708090a0b0c0d0e0f"
#define HMAC_KEY "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
/* 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", plus the same AAD with its
 * last hex digit bumped ("order-id:1002") for the mismatch checkpoints. */
#define SM4_AAD       "6f726465722d69643a31303031"
#define SM4_AAD_WRONG "6f726465722d69643a31303032"

/* 1.8.0 residual-checkpoint fixtures (testcase/interop-150/NEW-CHECKPOINTS.md).
 * PAYLOAD_300 is 0x00..0xFF (256 bytes) followed by this 44-byte ASCII tail, so it
 * is exactly 300 bytes: a payload that catches 8-bit length truncation and
 * strlen()-based length handling in any implementation on the wire.
 * The scalar fixtures are the two outermost private-key values: d = n-1 must be
 * refused (SM2 signing needs (1+d)^-1 mod n, and 1+(n-1) = 0 has no inverse),
 * d = n-2 is the largest legal scalar and must be accepted. */
#define PAYLOAD_300_TAIL "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH"
#define PAYLOAD_300_LEN  300
#define PRIV_SCALAR_NM1  "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122"
#define PRIV_SCALAR_NM2  "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121"

#define FIELD_MAX 8192

/* ================================================================
 * Small helpers
 * ================================================================ */

static int hex_equal_nocase(const char* a, const char* b) {
    if (a == NULL || b == NULL) return 0;
    if (strlen(a) != strlen(b)) return 0;
    for (size_t i = 0; a[i] != '\0'; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'F') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'F') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return 1;
}

static int bytes_equal(const unsigned char* a, size_t a_len,
                       const unsigned char* b, size_t b_len) {
    if (a_len != b_len) return 0;
    if (a_len == 0) return 1;
    return memcmp(a, b, a_len) == 0;
}

/* Read a whole file into a NUL terminated heap buffer (caller frees). */
static char* read_file(const char* path) {
    FILE* fp = fopen(path, "rb");
    if (fp == NULL) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long size = ftell(fp);
    if (size < 0) { fclose(fp); return NULL; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }

    char* buf = (char*)malloc((size_t)size + 1);
    if (buf == NULL) { fclose(fp); return NULL; }
    size_t got = fread(buf, 1, (size_t)size, fp);
    fclose(fp);
    buf[got] = '\0';
    return buf;
}

/* ================================================================
 * Minimal JSON reader
 *
 * The vector file has a fixed shape, so a full parser is unnecessary. Fields
 * are always looked up inside a named object: "cipher_hex" and "signature_hex"
 * appear in two different objects (sm2_encrypt / sm2_encrypt_sign), and a
 * plain "first match" search would silently mix them up.
 * ================================================================ */

/* Copy the body between the braces of the object named "obj" into out. */
static int json_object_body(const char* json, const char* obj,
                            char* out, size_t out_size) {
    if (json == NULL || obj == NULL || out == NULL || out_size == 0) return 0;

    char needle[128];
    if (strlen(obj) + 3 >= sizeof(needle)) return 0;
    snprintf(needle, sizeof(needle), "\"%s\"", obj);

    const char* p = strstr(json, needle);
    if (p == NULL) return 0;
    p += strlen(needle);

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '{') return 0;
    p++;

    int depth = 1;
    int in_string = 0;
    size_t written = 0;
    while (*p != '\0') {
        char c = *p;
        if (in_string) {
            if (c == '\\' && p[1] != '\0') {
                if (written + 1 < out_size) out[written++] = c;
                p++;
                c = *p;
            } else if (c == '"') {
                in_string = 0;
            }
        } else if (c == '"') {
            in_string = 1;
        } else if (c == '{') {
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0) {
                out[written] = '\0';
                return 1;
            }
        }
        if (written + 1 < out_size) out[written++] = c;
        p++;
    }
    return 0;
}

/* Copy the first string value of "key" inside body into out. */
static int json_string_field(const char* body, const char* key,
                             char* out, size_t out_size) {
    if (body == NULL || key == NULL || out == NULL || out_size == 0) return 0;

    char needle[128];
    if (strlen(key) + 3 >= sizeof(needle)) return 0;
    snprintf(needle, sizeof(needle), "\"%s\"", key);

    const char* p = strstr(body, needle);
    if (p == NULL) return 0;
    p += strlen(needle);

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;

    size_t written = 0;
    while (*p != '\0' && *p != '"') {
        char c = *p;
        if (c == '\\' && p[1] != '\0') {
            p++;
            c = *p;
        }
        if (written + 1 < out_size) out[written++] = c;
        p++;
    }
    out[written] = '\0';
    return 1;
}

/* Object scoped lookup: json_object_get(json, "sm2_encrypt", "cipher_hex", ...) */
static int json_object_get(const char* json, const char* obj, const char* key,
                           char* out, size_t out_size) {
    char body[FIELD_MAX * 2];
    if (!json_object_body(json, obj, body, sizeof(body))) return 0;
    return json_string_field(body, key, out, out_size);
}

/* Copy the raw token of "key" inside body (booleans/numbers); 1 when found. */
static int json_raw_field(const char* body, const char* key, char* out, size_t out_size) {
    if (body == NULL || key == NULL || out == NULL || out_size == 0) return 0;

    char needle[128];
    if (strlen(key) + 3 >= sizeof(needle)) return 0;
    snprintf(needle, sizeof(needle), "\"%s\"", key);

    const char* p = strstr(body, needle);
    if (p == NULL) return 0;
    p += strlen(needle);

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;

    size_t written = 0;
    while (*p != '\0' && *p != ',' && *p != '}' && *p != '\n' && *p != '\r') {
        if (written + 1 < out_size) out[written++] = *p;
        p++;
    }
    while (written > 0 && (out[written - 1] == ' ' || out[written - 1] == '\t')) written--;
    out[written] = '\0';
    return written > 0;
}

/* Read a JSON boolean inside a named object: 1 = true, 0 = false/absent. */
static int json_object_bool(const char* json, const char* obj, const char* key, int* value) {
    char body[FIELD_MAX * 2];
    char token[32] = {0};
    *value = 0;
    if (!json_object_body(json, obj, body, sizeof(body))) return 0;
    if (!json_raw_field(body, key, token, sizeof(token))) return 0;
    if (strcmp(token, "true") == 0) {
        *value = 1;
        return 1;
    }
    if (strcmp(token, "false") == 0) {
        return 1;
    }
    return 0;
}

/* ================================================================
 * Vector generation
 * ================================================================ */

typedef struct {
    char sm3_digest[256];
    char sm3_hmac[256];
    char sm2_cipher[FIELD_MAX];
    char sm2_sign[FIELD_MAX];
    char es_cipher[FIELD_MAX];
    char es_sign[FIELD_MAX];
    char sm4_cipher[FIELD_MAX];
    /* 1.7.0: Base64 transport form of the same record, plus HMAC-SM3 of the
     * empty message (all eight languages must agree on the value). */
    char sm4_cipher_b64[FIELD_MAX];
    char sm3_hmac_empty[256];
    /* 1.6.0 deprecated compat modes: legacy interop only, new projects use GCM. */
    char sm4_cbc_cipher[FIELD_MAX];
    char sm4_ecb_cipher[FIELD_MAX];
    /* 1.8.0 SM4-GCM with optional AAD: the AAD is authenticated by the tag and
     * never carried on the wire, so it is echoed as a shared parameter. */
    char sm4_aad_cipher[FIELD_MAX];
    char sm4_aad_cipher_no_aad[FIELD_MAX];
    char sm4_aad_cipher_empty_aad[FIELD_MAX];
    int sm4_aad_mismatch_rejected; /* 1 when both a wrong and an empty AAD fail */
    /* 1.8.0 residual checkpoints: a 300-byte payload that covers every byte value,
     * a bare 64-byte SM2 public key (X||Y, no 0x04 prefix), and the d = n-1 /
     * d = n-2 scalar boundary. Sized from the record layout instead of FIELD_MAX:
     * Hex(IV[12] || CT[300] || Tag[16]) is 656 hex characters. */
    char p300_payload_hex[2 * PAYLOAD_300_LEN + 1];
    char p300_cipher_hex[2 * (PAYLOAD_300_LEN + 28) + 1];
    char p300_cipher_b64[4 * (PAYLOAD_300_LEN + 28) / 3 + 8];
    char p300_decrypt_hex[2 * PAYLOAD_300_LEN + 1];
    char raw_pub_hex[129];
    char raw_pub_cipher[FIELD_MAX];
    char raw_pub_sig[FIELD_MAX];
    int raw_pub_self_ok;
    char scalar_nm1_priv[65];
    char scalar_nm1_error[256];
    int scalar_nm1_rejected;
    int scalar_nm2_accepted;
} vectors_t;

/* Defined further down next to the verification helpers; declared here because
 * the 1.8.0 raw_pub_64 self check decrypts its own record with ENC_PRIV. */
static int decrypt_matches(const char* cipher_hex, const unsigned char* msg, size_t msg_len);

/*
 * 1.10.0: crossmool_sm2_verify_bytes() was deleted (its 1 = valid / 0 = invalid
 * convention collides with CROSSMOOL_SUCCESS == 0, i.e. fail-open). The probe
 * messages are fixed UTF-8 payloads without embedded NUL bytes, so a
 * NUL-terminated copy can go through crossmool_sm2_verify_ex(), whose "charset
 * NULL => UTF-8 => byte-verbatim copy" path hashes exactly the same bytes.
 *
 * Return contract is unchanged (this is NOT a relaxed check):
 *   1 = signature valid, 0 = signature invalid, <0 = verification error.
 */
static int verify_sig_bytes(const char* pub, const unsigned char* data, size_t data_len,
                            const char* sig) {
    char* text = NULL;
    int valid = 0;
    int rc;

    if (pub == NULL || sig == NULL || (data == NULL && data_len != 0))
        return CROSSMOOL_ERR_INVALID_PARAM;

    text = (char*)malloc(data_len + 1);
    if (text == NULL) return CROSSMOOL_ERR_MEMORY_ALLOC;
    if (data_len > 0) memcpy(text, data, data_len);
    text[data_len] = '\0';

    rc = crossmool_sm2_verify_ex(pub, text, NULL, sig, &valid);
    free(text); /* local malloc, not a library allocation: free() is correct here */

    if (rc != CROSSMOOL_SUCCESS) return rc;
    return valid ? 1 : 0;
}

/* Build the fixed 300-byte payload: 0x00..0xFF then the 44-byte ASCII tail.
 * Returns 0 if the constants and the declared length disagree, so a typo can
 * never silently shorten the payload on the wire. */
static int build_payload_300(unsigned char* out, size_t out_size) {
    static const char tail[] = PAYLOAD_300_TAIL;
    const size_t tail_len = sizeof(tail) - 1; /* 44: no NUL */
    if (out_size < PAYLOAD_300_LEN) return 0;
    if (tail_len != (size_t)PAYLOAD_300_LEN - 256) return 0;
    for (size_t i = 0; i < 256; i++) out[i] = (unsigned char)i;
    memcpy(out + 256, tail, tail_len);
    return 1;
}

/* Runs every operation with the fixed inputs; returns 0 on success. */
static int generate_vectors(vectors_t* v) {
    memset(v, 0, sizeof(*v));

    unsigned char* msg = NULL;
    size_t msg_len = 0;
    if (crossmool_string_to_bytes(MSG, "UTF-8", &msg, &msg_len) != CROSSMOOL_SUCCESS) {
        fprintf(stderr, "probe_c: cannot encode the test message\n");
        return -1;
    }

    int rc = -1;
    unsigned char sm4_key_bytes[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char sm4_iv_bytes[CROSSMOOL_SM4_GCM_IV_SIZE];
    char* out = NULL;

    /* SM3 digest */
    if (crossmool_sm3_digest_to_hex(msg, msg_len, &out) != CROSSMOOL_SUCCESS) goto done;
    snprintf(v->sm3_digest, sizeof(v->sm3_digest), "%s", out);
    free(out); out = NULL;

    /* HMAC-SM3 */
    if (crossmool_sm3_hmac_hex(HMAC_KEY, msg, msg_len, &out) != CROSSMOOL_SUCCESS) goto done;
    snprintf(v->sm3_hmac, sizeof(v->sm3_hmac), "%s", out);
    free(out); out = NULL;

    /* SM2 encrypt (C1C3C2 hex) */
    if (crossmool_sm2_encrypt_to_hex(ENC_PUB, msg, msg_len, "UTF-8", &out) != CROSSMOOL_SUCCESS) goto done;
    snprintf(v->sm2_cipher, sizeof(v->sm2_cipher), "%s", out);
    free(out); out = NULL;

    /* SM2 sign (DER hex) */
    if (crossmool_sm2_sign_to_hex(SIG_PRIV, msg, msg_len, "UTF-8", &out) != CROSSMOOL_SUCCESS) goto done;
    snprintf(v->sm2_sign, sizeof(v->sm2_sign), "%s", out);
    free(out); out = NULL;

    /* SM2 encrypt + sign in one shot.
     * The pointer variant is used because crossmool_sm2_cipher_sig_pair_free()
     * also frees the pair object itself; a stack pair must never be passed to
     * that function. */
    {
        crossmool_sm2_cipher_sig_pair_t* pair = NULL;
        if (crossmool_sm2_encrypt_sign(ENC_PUB, SIG_PRIV, MSG, "UTF-8", &pair) != CROSSMOOL_SUCCESS) {
            goto done;
        }
        if (pair == NULL || pair->ciphertext_hex == NULL || pair->signature_hex == NULL) {
            crossmool_sm2_cipher_sig_pair_free(pair);
            goto done;
        }
        snprintf(v->es_cipher, sizeof(v->es_cipher), "%s", pair->ciphertext_hex);
        snprintf(v->es_sign, sizeof(v->es_sign), "%s", pair->signature_hex);
        crossmool_sm2_cipher_sig_pair_free(pair);
    }

    /* SM4-GCM with the fixed IV */
    if (crossmool_sm4_parse_hex_key(SM4_KEY, sm4_key_bytes) != CROSSMOOL_SUCCESS) goto done;
    {
        unsigned char* iv_bytes = NULL;
        size_t iv_len = 0;
        if (crossmool_hex_decode(SM4_IV, &iv_bytes, &iv_len) != CROSSMOOL_SUCCESS) {
            free(iv_bytes);
            goto done;
        }
        if (iv_len != sizeof(sm4_iv_bytes)) {
            free(iv_bytes);
            goto done;
        }
        memcpy(sm4_iv_bytes, iv_bytes, sizeof(sm4_iv_bytes));
        free(iv_bytes);
    }

    if (crossmool_sm4_encrypt_gcm_hex_iv(sm4_key_bytes, msg, msg_len, sm4_iv_bytes, &out) != CROSSMOOL_SUCCESS) {
        goto done;
    }
    snprintf(v->sm4_cipher, sizeof(v->sm4_cipher), "%s", out);
    free(out); out = NULL;

    /* 1.7.0: the Base64 transport encoding of the same bytes. The C surface only
     * exposes the random-IV Base64 variant, so this record is produced with a
     * library-generated IV; peers are only required to decrypt it, while the
     * deterministic equality claim stays on the Hex(IV||CT||Tag) line above. */
    if (crossmool_sm4_encrypt_gcm_base64(sm4_key_bytes, msg, msg_len, &out) != CROSSMOOL_SUCCESS) {
        goto done;
    }
    snprintf(v->sm4_cipher_b64, sizeof(v->sm4_cipher_b64), "%s", out);
    free(out); out = NULL;

    /* 1.7.0: HMAC-SM3 over the empty message. */
    if (crossmool_sm3_hmac_hex(HMAC_KEY, msg, 0, &out) != CROSSMOOL_SUCCESS) {
        goto done;
    }
    snprintf(v->sm3_hmac_empty, sizeof(v->sm3_hmac_empty), "%s", out);
    free(out); out = NULL;

    /* 1.6.0 deprecated compat modes. Fixed 16-byte IV so the record reproduces,
     * and a local decrypt of our own output so a broken build fails here instead
     * of poisoning the whole interop matrix with bogus peer-broken reports. */
    if (crossmool_sm4_encrypt_cbc_hex_iv(SM4_KEY, msg, msg_len, SM4_CBC_IV, &out) != CROSSMOOL_SUCCESS) {
        goto done;
    }
    snprintf(v->sm4_cbc_cipher, sizeof(v->sm4_cbc_cipher), "%s", out);
    free(out); out = NULL;
    {
        unsigned char* back = NULL;
        size_t back_len = 0;
        if (crossmool_sm4_decrypt_cbc_hex(SM4_KEY, v->sm4_cbc_cipher, &back, &back_len) != CROSSMOOL_SUCCESS) {
            free(back);
            goto done;
        }
        int same = bytes_equal(back, back_len, msg, msg_len);
        crossmool_secure_zero(back, back_len);
        free(back);
        if (!same) goto done;
    }

    if (crossmool_sm4_encrypt_ecb_hex(SM4_KEY, msg, msg_len, &out) != CROSSMOOL_SUCCESS) {
        goto done;
    }
    snprintf(v->sm4_ecb_cipher, sizeof(v->sm4_ecb_cipher), "%s", out);
    free(out); out = NULL;
    {
        unsigned char* back = NULL;
        size_t back_len = 0;
        if (crossmool_sm4_decrypt_ecb_hex(SM4_KEY, v->sm4_ecb_cipher, &back, &back_len) != CROSSMOOL_SUCCESS) {
            free(back);
            goto done;
        }
        int same = bytes_equal(back, back_len, msg, msg_len);
        crossmool_secure_zero(back, back_len);
        free(back);
        if (!same) goto done;
    }

    /* 1.8.0 SM4-GCM with optional AAD. Same message, key and IV as the record
     * above, so cipher_hex must agree with every other implementation. An
     * AAD-bound record must reject both a wrong AAD and an empty AAD (the tag
     * authenticates the AAD), and an explicit empty AAD must reproduce the
     * pre-AAD ciphertext byte for byte. */
    {
        unsigned char* aad_bytes = NULL;
        size_t aad_len = 0;
        unsigned char* wrong_bytes = NULL;
        size_t wrong_len = 0;
        if (crossmool_hex_decode(SM4_AAD, &aad_bytes, &aad_len) != CROSSMOOL_SUCCESS || aad_bytes == NULL) {
            free(aad_bytes);
            goto done;
        }
        if (crossmool_hex_decode(SM4_AAD_WRONG, &wrong_bytes, &wrong_len) != CROSSMOOL_SUCCESS ||
            wrong_bytes == NULL) {
            free(aad_bytes);
            free(wrong_bytes);
            goto done;
        }

        if (crossmool_sm4_encrypt_gcm_hex_iv_aad(sm4_key_bytes, msg, msg_len, sm4_iv_bytes,
                                                 aad_bytes, aad_len, &out) != CROSSMOOL_SUCCESS) {
            goto aad_done;
        }
        snprintf(v->sm4_aad_cipher, sizeof(v->sm4_aad_cipher), "%s", out);
        free(out); out = NULL;

        if (crossmool_sm4_encrypt_gcm_hex_iv_aad(sm4_key_bytes, msg, msg_len, sm4_iv_bytes,
                                                 (const unsigned char*)"", 0, &out) != CROSSMOOL_SUCCESS) {
            goto aad_done;
        }
        snprintf(v->sm4_aad_cipher_empty_aad, sizeof(v->sm4_aad_cipher_empty_aad), "%s", out);
        free(out); out = NULL;

        if (crossmool_sm4_encrypt_gcm_hex_iv(sm4_key_bytes, msg, msg_len, sm4_iv_bytes, &out) !=
            CROSSMOOL_SUCCESS) {
            goto aad_done;
        }
        snprintf(v->sm4_aad_cipher_no_aad, sizeof(v->sm4_aad_cipher_no_aad), "%s", out);
        free(out); out = NULL;

        /* The empty-AAD record must be identical to the pre-AAD one. */
        if (!hex_equal_nocase(v->sm4_aad_cipher_empty_aad, v->sm4_aad_cipher_no_aad)) goto aad_done;

        /* Round trip with the right AAD. */
        {
            unsigned char* back = NULL;
            size_t back_len = 0;
            int rc_dec = crossmool_sm4_decrypt_gcm_hex_aad(sm4_key_bytes, v->sm4_aad_cipher,
                                                          aad_bytes, aad_len, &back, &back_len);
            int same = (rc_dec == CROSSMOOL_SUCCESS) && bytes_equal(back, back_len, msg, msg_len);
            if (back != NULL) {
                crossmool_secure_zero(back, back_len);
                free(back);
            }
            if (!same) goto aad_done;
        }

        /* A wrong AAD and an empty AAD must both be rejected (no plaintext). */
        {
            const unsigned char* bad[2];
            size_t bad_len[2];
            int rejected = 1;
            bad[0] = wrong_bytes;
            bad_len[0] = wrong_len;
            bad[1] = (const unsigned char*)"";
            bad_len[1] = 0;
            for (int i = 0; i < 2; i++) {
                unsigned char* plain = NULL;
                size_t plain_len = 0;
                if (crossmool_sm4_decrypt_gcm_hex_aad(sm4_key_bytes, v->sm4_aad_cipher,
                                                      bad[i], bad_len[i], &plain,
                                                      &plain_len) == CROSSMOOL_SUCCESS) {
                    rejected = 0;
                }
                if (plain != NULL) {
                    crossmool_secure_zero(plain, plain_len);
                    free(plain);
                }
            }
            if (!rejected) goto aad_done;
            v->sm4_aad_mismatch_rejected = 1;
        }

        rc = 0;
    aad_done:
        crossmool_secure_zero(aad_bytes, aad_len);
        crossmool_secure_zero(wrong_bytes, wrong_len);
        free(aad_bytes);
        free(wrong_bytes);
        free(out);
        out = NULL;
        if (rc != 0) goto done;
    }

    /* 1.8.0 residual checkpoints: the three data classes the 14 original
     * checkpoints never exercise. Everything here is a real call against the
     * library; nothing is hardcoded except the agreed fixtures. */
    {
        unsigned char payload[PAYLOAD_300_LEN];
        unsigned char* back = NULL;
        size_t back_len = 0;

        if (!build_payload_300(payload, sizeof(payload))) {
            fprintf(stderr, "probe_c: PAYLOAD_300 fixture is not 300 bytes\n");
            goto done;
        }
        if (crossmool_hex_encode(payload, sizeof(payload), &out) != CROSSMOOL_SUCCESS) goto done;
        snprintf(v->p300_payload_hex, sizeof(v->p300_payload_hex), "%s", out);
        free(out); out = NULL;

        /* Fixed key + fixed IV: this record must be byte-identical in all eight
         * languages, which is exactly what the determinism checkpoint compares. */
        if (crossmool_sm4_encrypt_gcm_hex_iv(sm4_key_bytes, payload, sizeof(payload), sm4_iv_bytes,
                                             &out) != CROSSMOOL_SUCCESS) {
            goto done;
        }
        snprintf(v->p300_cipher_hex, sizeof(v->p300_cipher_hex), "%s", out);
        free(out); out = NULL;

        /* Same bytes through the Base64 transport encoding. */
        if (crossmool_sm4_encrypt_gcm_base64_iv(sm4_key_bytes, payload, sizeof(payload),
                                                sm4_iv_bytes, &out) != CROSSMOOL_SUCCESS) {
            goto done;
        }
        snprintf(v->p300_cipher_b64, sizeof(v->p300_cipher_b64), "%s", out);
        free(out); out = NULL;

        /* Local round trip: a probe that cannot recover its own 300-byte payload
         * must fail here instead of shipping a bogus record to the matrix. */
        if (crossmool_sm4_decrypt_gcm_hex(sm4_key_bytes, v->p300_cipher_hex, &back, &back_len) !=
            CROSSMOOL_SUCCESS) {
            free(back);
            goto done;
        }
        if (!bytes_equal(back, back_len, payload, sizeof(payload))) {
            crossmool_secure_zero(back, back_len);
            free(back);
            goto done;
        }
        if (crossmool_hex_encode(back, back_len, &out) != CROSSMOOL_SUCCESS) {
            crossmool_secure_zero(back, back_len);
            free(back);
            goto done;
        }
        snprintf(v->p300_decrypt_hex, sizeof(v->p300_decrypt_hex), "%s", out);
        free(out); out = NULL;
        crossmool_secure_zero(back, back_len);
        free(back);
        crossmool_secure_zero(payload, sizeof(payload));
    }

    /* raw_pub_64: ENC_PUB without the SEC1 0x04 prefix (bare X||Y, 64 bytes). */
    {
        const char* raw_pub = ENC_PUB + 2; /* skip the "04" of the uncompressed point */
        const size_t want_hex = 2 * 64;
        if (strlen(raw_pub) != want_hex) {
            fprintf(stderr, "probe_c: ENC_PUB is not a 65-byte uncompressed point\n");
            goto done;
        }
        snprintf(v->raw_pub_hex, sizeof(v->raw_pub_hex), "%s", raw_pub);

        /* Encrypt with the bare key: this only succeeds if the decoder accepts
         * X||Y without a 0x04 prefix. */
        if (crossmool_sm2_encrypt_to_hex(raw_pub, msg, msg_len, "UTF-8", &out) != CROSSMOOL_SUCCESS) {
            goto done;
        }
        snprintf(v->raw_pub_cipher, sizeof(v->raw_pub_cipher), "%s", out);
        free(out); out = NULL;

        if (crossmool_sm2_sign_to_hex(ENC_PRIV, msg, msg_len, "UTF-8", &out) != CROSSMOOL_SUCCESS) {
            goto done;
        }
        snprintf(v->raw_pub_sig, sizeof(v->raw_pub_sig), "%s", out);
        free(out); out = NULL;

        /* Self check: decrypt our own record with ENC_PRIV and verify the
         * signature under the bare public key. Reported as false (with the
         * reason in the report) rather than faked if the import is unsupported. */
        v->raw_pub_self_ok = 0;
        if (decrypt_matches(v->raw_pub_cipher, msg, msg_len) &&
            verify_sig_bytes(raw_pub, msg, msg_len, v->raw_pub_sig) == 1) {
            v->raw_pub_self_ok = 1;
        }
    }

    /* scalar_nm1: real calls, no hardcoded verdicts. d = n-2 is the largest legal
     * scalar (正对照) and must sign; d = n-1 has no (1+d)^-1 mod n and must fail. */
    {
        char* sig = NULL;
        int rc_nm1 = crossmool_sm2_sign_to_hex(PRIV_SCALAR_NM1, msg, msg_len, "UTF-8", &sig);
        snprintf(v->scalar_nm1_priv, sizeof(v->scalar_nm1_priv), "%s", PRIV_SCALAR_NM1);
        if (rc_nm1 == CROSSMOOL_SUCCESS) {
            v->scalar_nm1_rejected = 0;
            snprintf(v->scalar_nm1_error, sizeof(v->scalar_nm1_error),
                     "rc=0 sign accepted d=n-1 (unexpected)");
        } else {
            v->scalar_nm1_rejected = 1;
            snprintf(v->scalar_nm1_error, sizeof(v->scalar_nm1_error), "rc=%d %s", rc_nm1,
                     crossmool_error_string(rc_nm1));
        }
        if (sig != NULL) {
            crossmool_secure_zero(sig, strlen(sig));
            free(sig);
            sig = NULL;
        }

        v->scalar_nm2_accepted = 0;
        if (crossmool_sm2_sign_to_hex(PRIV_SCALAR_NM2, msg, msg_len, "UTF-8", &sig) ==
                CROSSMOOL_SUCCESS &&
            sig != NULL) {
            v->scalar_nm2_accepted = 1;
        }
        if (sig != NULL) {
            crossmool_secure_zero(sig, strlen(sig));
            free(sig);
            sig = NULL;
        }
    }

    rc = 0;

done:
    free(out);
    free(msg);
    crossmool_secure_zero(sm4_key_bytes, sizeof(sm4_key_bytes));
    return rc;
}

static void print_vectors(FILE* fp, const vectors_t* v) {
    fprintf(fp, "{\n");
    fprintf(fp, "  \"meta\": {\"lang\": \"%s\", \"version\": \"%s\"},\n", PROBE_LANG, PROBE_VERSION);
    fprintf(fp, "  \"sm3\": {\"digest_hex\": \"%s\"},\n", v->sm3_digest);
    fprintf(fp, "  \"sm3_hmac\": {\"hmac_hex\": \"%s\"},\n", v->sm3_hmac);
    fprintf(fp, "  \"sm2_encrypt\": {\"cipher_hex\": \"%s\"},\n", v->sm2_cipher);
    fprintf(fp, "  \"sm2_sign\": {\"signature_hex\": \"%s\"},\n", v->sm2_sign);
    fprintf(fp, "  \"sm2_encrypt_sign\": {\"cipher_hex\": \"%s\", \"signature_hex\": \"%s\"},\n",
            v->es_cipher, v->es_sign);
    fprintf(fp, "  \"sm4\": {\"key_hex\": \"%s\", \"cipher_hex\": \"%s\"},\n", SM4_KEY, v->sm4_cipher);
    fprintf(fp, "  \"sm4_base64\": {\"key_hex\": \"%s\", \"cipher_b64\": \"%s\"},\n",
            SM4_KEY, v->sm4_cipher_b64);
    fprintf(fp, "  \"sm3_hmac_empty\": {\"hmac_hex\": \"%s\"},\n", v->sm3_hmac_empty);
    fprintf(fp, "  \"sm4_cbc\": {\"key_hex\": \"%s\", \"iv_hex\": \"%s\", \"cipher_hex\": \"%s\"},\n",
            SM4_KEY, SM4_CBC_IV, v->sm4_cbc_cipher);
    fprintf(fp, "  \"sm4_ecb\": {\"key_hex\": \"%s\", \"cipher_hex\": \"%s\"},\n", SM4_KEY, v->sm4_ecb_cipher);
    fprintf(fp, "  \"sm4_aad\": {\"key_hex\": \"%s\", \"iv_hex\": \"%s\", \"aad_hex\": \"%s\", "
                "\"cipher_hex\": \"%s\", \"cipher_hex_no_aad\": \"%s\", "
                "\"cipher_hex_empty_aad\": \"%s\", \"aad_mismatch_rejected\": %s},\n",
            SM4_KEY, SM4_IV, SM4_AAD, v->sm4_aad_cipher, v->sm4_aad_cipher_no_aad,
            v->sm4_aad_cipher_empty_aad, v->sm4_aad_mismatch_rejected ? "true" : "false");
    /* 1.8.0 residual checkpoints. `payload_300` carries the shared fixture key/IV so
     * a consumer can recompute the deterministic record from payload_hex alone. */
    fprintf(fp, "  \"payload_300\": {\"key_hex\": \"%s\", \"iv_hex\": \"%s\", "
                "\"payload_hex\": \"%s\", \"cipher_hex\": \"%s\", \"cipher_b64\": \"%s\", "
                "\"decrypt_hex\": \"%s\"},\n",
            SM4_KEY, SM4_IV, v->p300_payload_hex, v->p300_cipher_hex, v->p300_cipher_b64,
            v->p300_decrypt_hex);
    fprintf(fp, "  \"raw_pub_64\": {\"pub_hex\": \"%s\", \"cipher_hex\": \"%s\", "
                "\"sig_hex\": \"%s\", \"self_ok\": %s},\n",
            v->raw_pub_hex, v->raw_pub_cipher, v->raw_pub_sig,
            v->raw_pub_self_ok ? "true" : "false");
    fprintf(fp, "  \"scalar_nm1\": {\"priv_hex\": \"%s\", \"rejected\": %s, \"error\": \"%s\", "
                "\"nm2_accepted\": %s}\n",
            v->scalar_nm1_priv, v->scalar_nm1_rejected ? "true" : "false", v->scalar_nm1_error,
            v->scalar_nm2_accepted ? "true" : "false");
    fprintf(fp, "}\n");
}

/* ================================================================
 * Verification of a reference vector file
 * ================================================================ */

#define MAX_PROBLEMS 64

typedef struct {
    char items[MAX_PROBLEMS][256];
    int count;
} problems_t;

static void add_problem(problems_t* p, const char* fmt, const char* arg) {
    if (p->count >= MAX_PROBLEMS) return;
    snprintf(p->items[p->count], sizeof(p->items[0]), fmt, arg == NULL ? "" : arg);
    p->count++;
}

static void print_bool(const char* key, int value, int last) {
    printf("  \"%s\": %s%s\n", key, value ? "true" : "false", last ? "" : ",");
}

/* Decrypt cipher_hex with ENC_PRIV and compare with the fixed message. */
static int decrypt_matches(const char* cipher_hex, const unsigned char* msg, size_t msg_len) {
    unsigned char* plain = NULL;
    size_t plain_len = 0;
    if (cipher_hex == NULL || cipher_hex[0] == '\0') return 0;
    if (crossmool_sm2_decrypt_bytes(ENC_PRIV, cipher_hex, &plain, &plain_len) != CROSSMOOL_SUCCESS) {
        free(plain);
        return 0;
    }
    int ok = bytes_equal(plain, plain_len, msg, msg_len);
    if (plain != NULL) {
        crossmool_secure_zero(plain, plain_len);
        free(plain);
    }
    return ok;
}

/* Own-language self check: SM2 must reject an empty plaintext. */
static int empty_plaintext_rejected(void) {
    char* cipher = NULL;
    int ret = crossmool_sm2_encrypt(ENC_PUB, "", NULL, &cipher);
    int ok = (ret == CROSSMOOL_ERR_INVALID_PARAM) && (cipher == NULL);
    free(cipher);
    return ok;
}

/*
 * Decrypt an AAD-bound reference record with the given AAD.
 *   -1 = decryption failed (rejected), 1 = decrypted to the shared message,
 *    2 = decrypted but returned a different plaintext (a real interop failure).
 */
static int sm4_aad_decrypt_status(const char* cipher_hex,
                                  const unsigned char* aad, size_t aad_len,
                                  const unsigned char* msg, size_t msg_len) {
    unsigned char key_bytes[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char* plain = NULL;
    size_t plain_len = 0;
    int status = -1;

    if (cipher_hex == NULL || cipher_hex[0] == '\0') return -1;
    if (crossmool_sm4_parse_hex_key(SM4_KEY, key_bytes) != CROSSMOOL_SUCCESS) return -1;
    if (crossmool_sm4_decrypt_gcm_hex_aad(key_bytes, cipher_hex, aad, aad_len, &plain, &plain_len) ==
        CROSSMOOL_SUCCESS) {
        status = bytes_equal(plain, plain_len, msg, msg_len) ? 1 : 2;
    }
    if (plain != NULL) {
        crossmool_secure_zero(plain, plain_len);
        free(plain);
    }
    crossmool_secure_zero(key_bytes, sizeof(key_bytes));
    return status;
}

static int verify_reference(const char* path) {
    char* json = read_file(path);
    if (json == NULL) {
        printf("  \"problems\": [\"cannot read reference file\"],\n  \"ok\": false\n}\n");
        fprintf(stderr, "probe_c: cannot read %s\n", path);
        return 1;
    }

    problems_t problems;
    memset(&problems, 0, sizeof(problems));

    unsigned char* msg = NULL;
    size_t msg_len = 0;
    if (crossmool_string_to_bytes(MSG, "UTF-8", &msg, &msg_len) != CROSSMOOL_SUCCESS) {
        free(json);
        printf("  \"problems\": [\"cannot encode the test message\"],\n  \"ok\": false\n}\n");
        return 1;
    }

    /* Locally computed digests */
    char my_digest[256] = {0};
    char my_hmac[256] = {0};
    char* out = NULL;
    if (crossmool_sm3_digest_to_hex(msg, msg_len, &out) == CROSSMOOL_SUCCESS) {
        snprintf(my_digest, sizeof(my_digest), "%s", out);
        free(out);
        out = NULL;
    }
    if (crossmool_sm3_hmac_hex(HMAC_KEY, msg, msg_len, &out) == CROSSMOOL_SUCCESS) {
        snprintf(my_hmac, sizeof(my_hmac), "%s", out);
        free(out);
        out = NULL;
    }

    char ref_digest[256] = {0};
    char ref_hmac[256] = {0};
    int sm3_ok = 0;
    if (!json_object_get(json, "sm3", "digest_hex", ref_digest, sizeof(ref_digest))) {
        add_problem(&problems, "missing field: sm3.digest_hex%s", NULL);
    } else if (!hex_equal_nocase(ref_digest, my_digest)) {
        add_problem(&problems, "sm3 digest mismatch%s", NULL);
    } else {
        sm3_ok = 1;
    }

    int sm3_hmac_ok = 0;
    if (!json_object_get(json, "sm3_hmac", "hmac_hex", ref_hmac, sizeof(ref_hmac))) {
        add_problem(&problems, "missing field: sm3_hmac.hmac_hex%s", NULL);
    } else if (!hex_equal_nocase(ref_hmac, my_hmac)) {
        add_problem(&problems, "hmac-sm3 mismatch%s", NULL);
    } else {
        sm3_hmac_ok = 1;
    }

    /* SM2 decrypt of the reference ciphertext */
    char ref_cipher[FIELD_MAX] = {0};
    int sm2_dec_ok = 0;
    if (!json_object_get(json, "sm2_encrypt", "cipher_hex", ref_cipher, sizeof(ref_cipher))) {
        add_problem(&problems, "missing field: sm2_encrypt.cipher_hex%s", NULL);
    } else if (!decrypt_matches(ref_cipher, msg, msg_len)) {
        add_problem(&problems, "sm2 decrypt did not return the test message%s", NULL);
    } else {
        sm2_dec_ok = 1;
    }

    /* SM2 signature verification of the reference signature */
    char ref_sign[FIELD_MAX] = {0};
    int sm2_ver_ok = 0;
    if (!json_object_get(json, "sm2_sign", "signature_hex", ref_sign, sizeof(ref_sign))) {
        add_problem(&problems, "missing field: sm2_sign.signature_hex%s", NULL);
    } else if (verify_sig_bytes(SIG_PUB, msg, msg_len, ref_sign) != 1) {
        add_problem(&problems, "sm2 signature verification failed%s", NULL);
    } else {
        sm2_ver_ok = 1;
    }

    /* Combined operation: signature over the ciphertext STRING + decrypt */
    char es_cipher[FIELD_MAX] = {0};
    char es_sign[FIELD_MAX] = {0};
    int esvd_ok = 0;
    int have_es_cipher = json_object_get(json, "sm2_encrypt_sign", "cipher_hex",
                                        es_cipher, sizeof(es_cipher));
    int have_es_sign = json_object_get(json, "sm2_encrypt_sign", "signature_hex",
                                      es_sign, sizeof(es_sign));
    if (!have_es_cipher) {
        add_problem(&problems, "missing field: sm2_encrypt_sign.cipher_hex%s", NULL);
    }
    if (!have_es_sign) {
        add_problem(&problems, "missing field: sm2_encrypt_sign.signature_hex%s", NULL);
    }
    if (have_es_cipher && have_es_sign) {
        int sig_ok = verify_sig_bytes(SIG_PUB, (const unsigned char*)es_cipher,
                                      strlen(es_cipher), es_sign) == 1;
        if (!sig_ok) {
            add_problem(&problems, "encrypt_sign signature does not cover the ciphertext string%s", NULL);
        }
        if (!decrypt_matches(es_cipher, msg, msg_len)) {
            add_problem(&problems, "encrypt_sign ciphertext did not decrypt to the test message%s", NULL);
        }
        esvd_ok = sig_ok;
    }

    /* SM4-GCM decrypt of the reference ciphertext */
    char sm4_cipher[FIELD_MAX] = {0};
    char sm4_key_hex[256] = {0};
    int sm4_dec_ok = 0;
    if (!json_object_get(json, "sm4", "cipher_hex", sm4_cipher, sizeof(sm4_cipher))) {
        add_problem(&problems, "missing field: sm4.cipher_hex%s", NULL);
    } else {
        if (json_object_get(json, "sm4", "key_hex", sm4_key_hex, sizeof(sm4_key_hex)) &&
            !hex_equal_nocase(sm4_key_hex, SM4_KEY)) {
            add_problem(&problems, "sm4.key_hex is not the agreed fixed key%s", NULL);
        }
        unsigned char key_bytes[CROSSMOOL_SM4_KEY_SIZE];
        unsigned char* plain = NULL;
        size_t plain_len = 0;
        if (crossmool_sm4_parse_hex_key(SM4_KEY, key_bytes) == CROSSMOOL_SUCCESS &&
            crossmool_sm4_decrypt_gcm_hex(key_bytes, sm4_cipher, &plain, &plain_len) == CROSSMOOL_SUCCESS &&
            bytes_equal(plain, plain_len, msg, msg_len)) {
            sm4_dec_ok = 1;
        } else {
            add_problem(&problems, "sm4-gcm decrypt did not return the test message%s", NULL);
        }
        if (plain != NULL) {
            crossmool_secure_zero(plain, plain_len);
            free(plain);
        }
        crossmool_secure_zero(key_bytes, sizeof(key_bytes));
    }

    /* 1.6.0 deprecated compat modes: a peer's legacy record is the only thing that
     * matters, because otherwise callers would ship unreadable data to the old system. */
    char cbc_cipher[FIELD_MAX] = {0};
    int sm4_cbc_dec_ok = 0;
    if (!json_object_get(json, "sm4_cbc", "cipher_hex", cbc_cipher, sizeof(cbc_cipher))) {
        add_problem(&problems, "missing field: sm4_cbc.cipher_hex%s", NULL);
    } else {
        unsigned char* plain = NULL;
        size_t plain_len = 0;
        if (crossmool_sm4_decrypt_cbc_hex(SM4_KEY, cbc_cipher, &plain, &plain_len) == CROSSMOOL_SUCCESS &&
            bytes_equal(plain, plain_len, msg, msg_len)) {
            sm4_cbc_dec_ok = 1;
        } else {
            add_problem(&problems, "sm4-cbc decrypt did not return the test message%s", NULL);
        }
        if (plain != NULL) {
            crossmool_secure_zero(plain, plain_len);
            free(plain);
        }
    }

    char ecb_cipher[FIELD_MAX] = {0};
    int sm4_ecb_dec_ok = 0;
    if (!json_object_get(json, "sm4_ecb", "cipher_hex", ecb_cipher, sizeof(ecb_cipher))) {
        add_problem(&problems, "missing field: sm4_ecb.cipher_hex%s", NULL);
    } else {
        unsigned char* plain = NULL;
        size_t plain_len = 0;
        if (crossmool_sm4_decrypt_ecb_hex(SM4_KEY, ecb_cipher, &plain, &plain_len) == CROSSMOOL_SUCCESS &&
            bytes_equal(plain, plain_len, msg, msg_len)) {
            sm4_ecb_dec_ok = 1;
        } else {
            add_problem(&problems, "sm4-ecb decrypt did not return the test message%s", NULL);
        }
        if (plain != NULL) {
            crossmool_secure_zero(plain, plain_len);
            free(plain);
        }
    }

    /* 1.7.0 checkpoints */
    int hmac_empty_ok = 0;
    {
        char ref_mac[512] = {0};
        if (!json_object_get(json, "sm3_hmac_empty", "hmac_hex", ref_mac, sizeof(ref_mac))) {
            add_problem(&problems, "missing field: sm3_hmac_empty.hmac_hex%s", NULL);
        } else {
            char* mine = NULL;
            if (crossmool_sm3_hmac_hex(HMAC_KEY, msg, 0, &mine) == CROSSMOOL_SUCCESS && mine != NULL &&
                hex_equal_nocase(ref_mac, mine)) {
                hmac_empty_ok = 1;
            } else {
                add_problem(&problems, "empty-message HMAC-SM3 mismatch against reference%s", NULL);
            }
            free(mine);
        }
    }

    int sm4_b64_ok = 0;
    {
        char ref_b64[FIELD_MAX] = {0};
        char ref_key[256] = {0};
        if (!json_object_get(json, "sm4_base64", "cipher_b64", ref_b64, sizeof(ref_b64))) {
            add_problem(&problems, "missing field: sm4_base64.cipher_b64%s", NULL);
        } else {
            if (json_object_get(json, "sm4_base64", "key_hex", ref_key, sizeof(ref_key)) &&
                !hex_equal_nocase(ref_key, SM4_KEY)) {
                add_problem(&problems, "sm4_base64.key_hex is not the agreed fixed key%s", NULL);
            }
            unsigned char key_bytes[CROSSMOOL_SM4_KEY_SIZE];
            unsigned char* plain = NULL;
            size_t plain_len = 0;
            if (crossmool_sm4_parse_hex_key(SM4_KEY, key_bytes) == CROSSMOOL_SUCCESS &&
                crossmool_sm4_decrypt_gcm_base64(key_bytes, ref_b64, &plain, &plain_len) == CROSSMOOL_SUCCESS &&
                bytes_equal(plain, plain_len, msg, msg_len)) {
                sm4_b64_ok = 1;
            } else {
                add_problem(&problems, "sm4-gcm Base64 decrypt did not return the test message%s", NULL);
            }
            if (plain != NULL) {
                crossmool_secure_zero(plain, plain_len);
                free(plain);
            }
            crossmool_secure_zero(key_bytes, sizeof(key_bytes));
        }
    }

    /* 1.8.0 SM4-GCM AAD checkpoints: decrypt the producer's AAD-bound record with
     * the producer's own AAD, require an explicit empty AAD to be wire-identical to
     * no AAD, and require both a wrong AAD and an empty AAD to fail on that record. */
    int gcm_aad_kv_ok = 0;
    int gcm_aad_empty_eq_ok = 0;
    int gcm_aad_mismatch_ok = 0;
    {
        char aad_cipher[FIELD_MAX] = {0};
        char aad_hex[256] = {0};
        int producer_rejected = 0;
        if (!json_object_get(json, "sm4_aad", "cipher_hex", aad_cipher, sizeof(aad_cipher))) {
            add_problem(&problems, "missing field: sm4_aad.cipher_hex%s", NULL);
        } else if (!json_object_get(json, "sm4_aad", "aad_hex", aad_hex, sizeof(aad_hex))) {
            add_problem(&problems, "missing field: sm4_aad.aad_hex%s", NULL);
        } else {
            unsigned char* aad_bytes = NULL;
            size_t aad_len = 0;
            if (!hex_equal_nocase(aad_hex, SM4_AAD)) {
                add_problem(&problems, "sm4_aad.aad_hex is not the agreed fixed AAD%s", NULL);
            }
            if (crossmool_hex_decode(aad_hex, &aad_bytes, &aad_len) != CROSSMOOL_SUCCESS ||
                aad_bytes == NULL) {
                add_problem(&problems, "sm4_aad.aad_hex is not valid hex%s", NULL);
            } else {
                int status = sm4_aad_decrypt_status(aad_cipher, aad_bytes, aad_len, msg, msg_len);
                if (status == 1) {
                    gcm_aad_kv_ok = 1;
                } else {
                    add_problem(&problems, "sm4_aad.cipher_hex did not decrypt to the test message with its AAD%s",
                                NULL);
                }

                /* Both a mismatched and an empty AAD must be rejected. */
                {
                    unsigned char* wrong_bytes = NULL;
                    size_t wrong_len = 0;
                    int rejected = 1;
                    if (crossmool_hex_decode(SM4_AAD_WRONG, &wrong_bytes, &wrong_len) != CROSSMOOL_SUCCESS ||
                        wrong_bytes == NULL) {
                        add_problem(&problems, "local wrong-aad fixture is invalid%s", NULL);
                        rejected = 0;
                    } else if (sm4_aad_decrypt_status(aad_cipher, wrong_bytes, wrong_len, msg, msg_len) != -1) {
                        add_problem(&problems, "sm4_aad.cipher_hex was accepted under a mismatched AAD%s", NULL);
                        rejected = 0;
                    }
                    if (rejected &&
                        sm4_aad_decrypt_status(aad_cipher, (const unsigned char*)"", 0, msg, msg_len) != -1) {
                        add_problem(&problems, "sm4_aad.cipher_hex was accepted under an empty AAD%s", NULL);
                        rejected = 0;
                    }
                    gcm_aad_mismatch_ok = rejected;
                    crossmool_secure_zero(wrong_bytes, wrong_len);
                    free(wrong_bytes);
                }
            }
            crossmool_secure_zero(aad_bytes, aad_len);
            free(aad_bytes);
        }

        if (!json_object_bool(json, "sm4_aad", "aad_mismatch_rejected", &producer_rejected) ||
            !producer_rejected) {
            add_problem(&problems, "sm4_aad.aad_mismatch_rejected is not true%s", NULL);
            gcm_aad_kv_ok = 0;
        }
    }

    {
        char aad_no_aad[FIELD_MAX] = {0};
        char aad_empty_aad[FIELD_MAX] = {0};
        if (!json_object_get(json, "sm4_aad", "cipher_hex_no_aad", aad_no_aad, sizeof(aad_no_aad))) {
            add_problem(&problems, "missing field: sm4_aad.cipher_hex_no_aad%s", NULL);
        } else if (!json_object_get(json, "sm4_aad", "cipher_hex_empty_aad", aad_empty_aad,
                                    sizeof(aad_empty_aad))) {
            add_problem(&problems, "missing field: sm4_aad.cipher_hex_empty_aad%s", NULL);
        } else {
            int same = hex_equal_nocase(aad_no_aad, aad_empty_aad);
            if (!same) {
                add_problem(&problems,
                            "sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad%s", NULL);
            }
            if (sm4_aad_decrypt_status(aad_no_aad, (const unsigned char*)"", 0, msg, msg_len) == 1) {
                gcm_aad_empty_eq_ok = same;
            } else {
                add_problem(&problems, "empty-AAD decrypt of sm4_aad.cipher_hex_no_aad failed%s", NULL);
            }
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
    int long_payload_det_ok = 0;
    int long_payload_dec_ok = 0;
    int long_payload_b64_ok = 0;
    {
        char ref_payload_hex[2 * PAYLOAD_300_LEN + 1] = {0};
        char ref_cipher[2 * (PAYLOAD_300_LEN + 28) + 1] = {0};
        char ref_cipher_b64[4 * (PAYLOAD_300_LEN + 28) / 3 + 8] = {0};
        unsigned char* payload = NULL;
        size_t payload_len = 0;
        unsigned char key_bytes[CROSSMOOL_SM4_KEY_SIZE];
        unsigned char iv_bytes[CROSSMOOL_SM4_GCM_IV_SIZE];
        unsigned char* iv_dec = NULL;
        size_t iv_dec_len = 0;

        if (!json_object_get(json, "payload_300", "payload_hex", ref_payload_hex,
                             sizeof(ref_payload_hex))) {
            add_problem(&problems, "missing field: payload_300.payload_hex%s", NULL);
        } else if (crossmool_hex_decode(ref_payload_hex, &payload, &payload_len) != CROSSMOOL_SUCCESS ||
                   payload == NULL || payload_len != (size_t)PAYLOAD_300_LEN) {
            add_problem(&problems, "payload_300.payload_hex is not 300 bytes of hex%s", NULL);
        } else if (crossmool_sm4_parse_hex_key(SM4_KEY, key_bytes) != CROSSMOOL_SUCCESS ||
                   crossmool_hex_decode(SM4_IV, &iv_dec, &iv_dec_len) != CROSSMOOL_SUCCESS) {
            add_problem(&problems, "local SM4 key/IV fixture is unusable%s", NULL);
        } else if (iv_dec == NULL || iv_dec_len != sizeof(iv_bytes)) {
            add_problem(&problems, "local SM4-GCM IV fixture is not 12 bytes%s", NULL);
        } else {
            memcpy(iv_bytes, iv_dec, sizeof(iv_bytes));

            if (!json_object_get(json, "payload_300", "cipher_hex", ref_cipher, sizeof(ref_cipher))) {
                add_problem(&problems, "missing field: payload_300.cipher_hex%s", NULL);
            } else {
                char* mine = NULL;
                unsigned char* back = NULL;
                size_t back_len = 0;

                /* (a) deterministic wire format: our own record for the same payload. */
                if (crossmool_sm4_encrypt_gcm_hex_iv(key_bytes, payload, payload_len, iv_bytes,
                                                     &mine) != CROSSMOOL_SUCCESS ||
                    mine == NULL || !hex_equal_nocase(ref_cipher, mine)) {
                    add_problem(&problems,
                                "payload_300.cipher_hex is not the deterministic 300-byte GCM record%s",
                                NULL);
                } else {
                    long_payload_det_ok = 1;
                }
                if (mine != NULL) free(mine);
                mine = NULL;

                /* (b) decrypt the producer's Hex record back to payload_hex. */
                if (crossmool_sm4_decrypt_gcm_hex(key_bytes, ref_cipher, &back, &back_len) ==
                        CROSSMOOL_SUCCESS &&
                    bytes_equal(back, back_len, payload, payload_len)) {
                    long_payload_dec_ok = 1;
                } else {
                    add_problem(&problems, "payload_300.cipher_hex did not decrypt to payload_hex%s", NULL);
                }
                if (back != NULL) {
                    crossmool_secure_zero(back, back_len);
                    free(back);
                }
            }

            /* (c) same bytes through the Base64 transport encoding. */
            if (!json_object_get(json, "payload_300", "cipher_b64", ref_cipher_b64,
                                 sizeof(ref_cipher_b64))) {
                add_problem(&problems, "missing field: payload_300.cipher_b64%s", NULL);
            } else {
                unsigned char* back = NULL;
                size_t back_len = 0;
                if (crossmool_sm4_decrypt_gcm_base64(key_bytes, ref_cipher_b64, &back, &back_len) ==
                        CROSSMOOL_SUCCESS &&
                    bytes_equal(back, back_len, payload, payload_len)) {
                    long_payload_b64_ok = 1;
                } else {
                    add_problem(&problems, "payload_300.cipher_b64 did not decrypt to payload_hex%s", NULL);
                }
                if (back != NULL) {
                    crossmool_secure_zero(back, back_len);
                    free(back);
                }
            }
            crossmool_secure_zero(key_bytes, sizeof(key_bytes));
            crossmool_secure_zero(iv_bytes, sizeof(iv_bytes));
        }
        if (payload != NULL) {
            crossmool_secure_zero(payload, payload_len);
            free(payload);
        }
        free(iv_dec);
    }

    int raw_pub64_dec_ok = 0;
    int raw_pub64_ver_ok = 0;
    {
        char ref_pub[512] = {0};
        char ref_cipher[FIELD_MAX] = {0};
        char ref_sig[FIELD_MAX] = {0};
        if (!json_object_get(json, "raw_pub_64", "pub_hex", ref_pub, sizeof(ref_pub))) {
            add_problem(&problems, "missing field: raw_pub_64.pub_hex%s", NULL);
        } else if (strlen(ref_pub) != 2 * 64) {
            add_problem(&problems, "raw_pub_64.pub_hex is not a bare 64-byte (128 hex) public key%s", NULL);
        } else {
            /* Import the producer's key as X||Y: a 65-byte-only parser fails here. */
            if (!json_object_get(json, "raw_pub_64", "cipher_hex", ref_cipher, sizeof(ref_cipher))) {
                add_problem(&problems, "missing field: raw_pub_64.cipher_hex%s", NULL);
            } else if (!decrypt_matches(ref_cipher, msg, msg_len)) {
                add_problem(&problems,
                            "raw_pub_64.cipher_hex did not decrypt with ENC_PRIV to the test message%s", NULL);
            } else {
                raw_pub64_dec_ok = 1;
            }

            if (!json_object_get(json, "raw_pub_64", "sig_hex", ref_sig, sizeof(ref_sig))) {
                add_problem(&problems, "missing field: raw_pub_64.sig_hex%s", NULL);
            } else if (verify_sig_bytes(ref_pub, msg, msg_len, ref_sig) != 1) {
                add_problem(&problems,
                            "raw_pub_64.sig_hex did not verify under the bare 64-byte public key%s", NULL);
            } else {
                raw_pub64_ver_ok = 1;
            }
        }
    }

    int scalar_bounds_ok = 0;
    {
        char ref_priv[512] = {0};
        int produced_rejected = 0;
        int produced_nm2 = 0;
        if (!json_object_get(json, "scalar_nm1", "priv_hex", ref_priv, sizeof(ref_priv))) {
            add_problem(&problems, "missing field: scalar_nm1.priv_hex%s", NULL);
        } else if (!hex_equal_nocase(ref_priv, PRIV_SCALAR_NM1)) {
            add_problem(&problems, "scalar_nm1.priv_hex is not the agreed d=n-1 fixture%s", NULL);
        }
        if (!json_object_bool(json, "scalar_nm1", "rejected", &produced_rejected)) {
            add_problem(&problems, "missing field: scalar_nm1.rejected%s", NULL);
        } else if (!produced_rejected) {
            add_problem(&problems, "producer accepted d=n-1 (SM2 scalar bound is 1 <= d <= n-2)%s", NULL);
        }
        if (!json_object_bool(json, "scalar_nm1", "nm2_accepted", &produced_nm2)) {
            add_problem(&problems, "missing field: scalar_nm1.nm2_accepted%s", NULL);
        } else if (!produced_nm2) {
            add_problem(&problems, "producer rejected the legal scalar d=n-2%s", NULL);
        }
        if (produced_rejected && produced_nm2) {
            scalar_bounds_ok = 1;
        }
    }

    /* Own-language contract self check */
    int empty_ok = empty_plaintext_rejected();
    if (!empty_ok) {
        add_problem(&problems, "this language accepted an empty SM2 plaintext%s", NULL);
    }

    printf("{\n");
    print_bool("sm3_ref_ok", sm3_ok, 0);
    print_bool("sm3_hmac_ref_ok", sm3_hmac_ok, 0);
    print_bool("sm2_dec_ok", sm2_dec_ok, 0);
    print_bool("sm2_ver_ok", sm2_ver_ok, 0);
    print_bool("sm2_esvd_ok", esvd_ok, 0);
    print_bool("sm4_dec_ok", sm4_dec_ok, 0);
    print_bool("sm4_b64_dec_ok", sm4_b64_ok, 0);
    print_bool("hmac_empty_ok", hmac_empty_ok, 0);
    print_bool("sm4_cbc_dec_ok", sm4_cbc_dec_ok, 0);
    print_bool("sm4_ecb_dec_ok", sm4_ecb_dec_ok, 0);
    print_bool("gcm_aad_kv_ok", gcm_aad_kv_ok, 0);
    print_bool("gcm_aad_empty_eq_ok", gcm_aad_empty_eq_ok, 0);
    print_bool("gcm_aad_mismatch_fail_ok", gcm_aad_mismatch_ok, 0);
    print_bool("empty_reject_ok", empty_ok, 0);
    print_bool("long_payload_det_ok", long_payload_det_ok, 0);
    print_bool("long_payload_dec_ok", long_payload_dec_ok, 0);
    print_bool("long_payload_b64_ok", long_payload_b64_ok, 0);
    print_bool("raw_pub64_dec_ok", raw_pub64_dec_ok, 0);
    print_bool("raw_pub64_ver_ok", raw_pub64_ver_ok, 0);
    print_bool("scalar_bounds_ok", scalar_bounds_ok, 0);
    printf("  \"problems\": [");
    for (int i = 0; i < problems.count; i++) {
        printf("%s\"%s\"", i == 0 ? "" : ", ", problems.items[i]);
    }
    printf("],\n");
    print_bool("ok", problems.count == 0, 1);
    printf("}\n");

    crossmool_secure_zero(msg, msg_len);
    free(msg);
    free(json);
    return problems.count == 0 ? 0 : 1;
}

/* ================================================================
 * Entry point
 * ================================================================ */

static int write_vectors_file(const char* path) {
    vectors_t v;
    if (generate_vectors(&v) != 0) {
        fprintf(stderr, "probe_c: vector generation failed\n");
        return 1;
    }
    FILE* fp = fopen(path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "probe_c: cannot write %s\n", path);
        return 1;
    }
    print_vectors(fp, &v);
    fclose(fp);
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 3 && strcmp(argv[1], "verify") == 0) {
        return verify_reference(argv[2]);
    }
    if (argc >= 2) {
        return write_vectors_file(argv[1]);
    }

    vectors_t v;
    if (generate_vectors(&v) != 0) {
        fprintf(stderr, "probe_c: vector generation failed\n");
        return 1;
    }
    print_vectors(stdout, &v);
    return 0;
}