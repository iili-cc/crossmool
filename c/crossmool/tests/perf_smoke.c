/*
 * crossmool C perf smoke.
 *
 * NOT a benchmark and NOT a ranking input: this binary only produces
 * order-of-magnitude evidence that a release build did not catastrophically
 * regress (10x-100x slowdown, leaked memory, leaked handles). Every measured
 * loop also verifies its own crypto output, so a "fast" run cannot be fast
 * because verification was skipped.
 *
 * Machine-readable output (parser: testcase/perf-smoke/run-perf-smoke.mjs):
 *   PERF case=<name> tag=c ops=<n> ms=<f> ops_per_sec=<f> rss_delta_kb=<n>
 *   PERF-RSS case=<name> ops=<n> rss_kb=<n>          (soak progress)
 *   PERF-HANDLE case=<name> before=<n> after=<n> delta=<n>
 * Exit code 0 = all cases ran and verified, 1 = any case failed.
 */

#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crossmool.h"

#pragma comment(lib, "psapi.lib")

static const char* const TAG = "c";

static size_t env_u(const char* name, size_t dflt) {
    const char* v = getenv(name);
    long long n;
    if (v == NULL || *v == '\0') {
        return dflt;
    }
    n = _strtoi64(v, NULL, 10);
    if (n <= 0) {
        return dflt;
    }
    return (size_t)n;
}

static double qpc_seconds(void) {
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)freq.QuadPart;
}

static size_t rss_kb(void) {
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (size_t)(pmc.WorkingSetSize / 1024);
    }
    return 0;
}

static DWORD handle_count(void) {
    DWORD n = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &n)) {
        return n;
    }
    return 0;
}

static void report(const char* name, size_t ops, double ms, size_t rss_before, size_t rss_after) {
    double ops_per_sec = (ms > 0.0) ? ((double)ops * 1000.0 / ms) : 0.0;
    printf("PERF case=%s tag=%s ops=%zu ms=%.3f ops_per_sec=%.0f rss_delta_kb=%ld\n",
           name, TAG, ops, ms, ops_per_sec,
           (long)rss_after - (long)rss_before);
    fflush(stdout);
}

static void report_handles(const char* name, DWORD before, DWORD after) {
    printf("PERF-HANDLE case=%s before=%lu after=%lu delta=%ld\n",
           name, (unsigned long)before, (unsigned long)after,
           (long)after - (long)before);
    fflush(stdout);
}

static void report_rss(const char* name, size_t ops) {
    printf("PERF-RSS case=%s ops=%zu rss_kb=%zu\n", name, ops, rss_kb());
    fflush(stdout);
}

static int fail(const char* where, int rc) {
    fprintf(stderr, "PERF-FAIL case=%s rc=%d\n", where, rc);
    fflush(stderr);
    return 1;
}

/* Case 1: 1 KiB plaintext, SM4-GCM encrypt + decrypt per iteration. */
static int case_sm4_gcm_1k(size_t ops) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    unsigned char plain[1024];
    size_t i;
    size_t rss0;
    size_t rss1;
    DWORD h0;
    DWORD h1;
    double t0;
    double t1;

    if (crossmool_sm4_generate_key(key) != 0) {
        return fail("sm4_gcm_1k/generate_key", -1);
    }
    if (crossmool_sm4_generate_iv(iv) != 0) {
        return fail("sm4_gcm_1k/generate_iv", -1);
    }
    for (i = 0; i < sizeof(plain); ++i) {
        plain[i] = (unsigned char)((i * 31u + 7u) & 0xFFu);
    }

    rss0 = rss_kb();
    h0 = handle_count();
    t0 = qpc_seconds();
    for (i = 0; i < ops; ++i) {
        char* ct_hex = NULL;
        unsigned char* out = NULL;
        size_t out_len = 0;
        int rc;

        /* Rotate the IV every 64 rounds: keeps the GCM nonce from being stuck
         * on one value without letting RNG cost dominate the measurement. */
        if ((i & 63u) == 0u) {
            if (crossmool_sm4_generate_iv(iv) != 0) {
                return fail("sm4_gcm_1k/generate_iv(loop)", -1);
            }
        }
        rc = crossmool_sm4_encrypt_gcm_hex_iv(key, plain, sizeof(plain), iv, &ct_hex);
        if (rc != 0) {
            return fail("sm4_gcm_1k/encrypt", rc);
        }
        rc = crossmool_sm4_decrypt_gcm_hex(key, ct_hex, &out, &out_len);
        if (rc != 0) {
            crossmool_free(ct_hex);
            return fail("sm4_gcm_1k/decrypt", rc);
        }
        if (out_len != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
            crossmool_free(out);
            crossmool_free(ct_hex);
            return fail("sm4_gcm_1k/roundtrip-mismatch", -1);
        }
        crossmool_free(out);
        crossmool_free(ct_hex);
    }
    t1 = qpc_seconds();
    rss1 = rss_kb();
    h1 = handle_count();
    report("sm4_gcm_1k", ops, (t1 - t0) * 1000.0, rss0, rss1);
    report_handles("sm4_gcm_1k", h0, h1);
    return 0;
}

/* Case 2: 4 KiB input, SM3 digest per iteration. */
static int case_sm3_digest_4k(size_t ops) {
    unsigned char data[4096];
    unsigned char digest[CROSSMOOL_SM3_DIGEST_SIZE];
    unsigned char reference[CROSSMOOL_SM3_DIGEST_SIZE];
    size_t i;
    size_t rss0;
    size_t rss1;
    DWORD h0;
    DWORD h1;
    double t0;
    double t1;

    for (i = 0; i < sizeof(data); ++i) {
        data[i] = (unsigned char)((i * 17u + 11u) & 0xFFu);
    }
    if (crossmool_sm3_digest(data, sizeof(data), reference) != 0) {
        return fail("sm3_digest_4k/reference", -1);
    }

    rss0 = rss_kb();
    h0 = handle_count();
    t0 = qpc_seconds();
    for (i = 0; i < ops; ++i) {
        if (crossmool_sm3_digest(data, sizeof(data), digest) != 0) {
            return fail("sm3_digest_4k/digest", -1);
        }
        if (memcmp(digest, reference, sizeof(reference)) != 0) {
            return fail("sm3_digest_4k/digest-mismatch", -1);
        }
    }
    t1 = qpc_seconds();
    rss1 = rss_kb();
    h1 = handle_count();
    report("sm3_digest_4k", ops, (t1 - t0) * 1000.0, rss0, rss1);
    report_handles("sm3_digest_4k", h0, h1);
    return 0;
}

/* Case 3: one fixed keypair, SM2 sign + verify per iteration. */
static int case_sm2_sign_verify(size_t ops) {
    static const char* const CONTENT =
        "crossmool perf-smoke: sm2 sign/verify payload (fixed, not secret)";
    crossmool_sm2_keypair_t keypair;
    size_t i;
    size_t rss0;
    size_t rss1;
    DWORD h0;
    DWORD h1;
    double t0;
    double t1;
    int rc;
    int status = 0;

    memset(&keypair, 0, sizeof(keypair));
    if (crossmool_sm2_generate_keypair_hex(&keypair) != 0) {
        return fail("sm2_sign_verify/generate_keypair", -1);
    }
    if (keypair.private_key_hex == NULL || keypair.public_key_hex == NULL) {
        crossmool_sm2_keypair_cleanup(&keypair);
        return fail("sm2_sign_verify/keypair-empty", -1);
    }

    rss0 = rss_kb();
    h0 = handle_count();
    t0 = qpc_seconds();
    for (i = 0; i < ops; ++i) {
        char* sig_hex = NULL;
        int valid = 0;

        rc = crossmool_sm2_sign_to_hex(keypair.private_key_hex,
                                       (const unsigned char*)CONTENT,
                                       strlen(CONTENT), "UTF-8", &sig_hex);
        if (rc != 0) {
            status = fail("sm2_sign_verify/sign", rc);
            break;
        }
        rc = crossmool_sm2_verify_ex(keypair.public_key_hex, CONTENT, "UTF-8",
                                     sig_hex, &valid);
        crossmool_free(sig_hex);
        if (rc != 0) {
            status = fail("sm2_sign_verify/verify", rc);
            break;
        }
        if (valid != 1) {
            status = fail("sm2_sign_verify/signature-invalid", -1);
            break;
        }
    }
    t1 = qpc_seconds();
    rss1 = rss_kb();
    h1 = handle_count();
    if (status == 0) {
        report("sm2_sign_verify", ops, (t1 - t0) * 1000.0, rss0, rss1);
        report_handles("sm2_sign_verify", h0, h1);
    }
    crossmool_sm2_keypair_cleanup(&keypair);
    return status;
}

/* Case 4: soak - encrypt/decrypt/free in a tight loop. RSS is sampled every
 * 10000 rounds, or every ops/10 rounds at small PERF_SCALE, so a leak shows up
 * as a climbing curve even in a truncated run. */
static int case_sm4_gcm_soak(size_t ops) {
    unsigned char key[CROSSMOOL_SM4_KEY_SIZE];
    unsigned char iv[CROSSMOOL_SM4_GCM_IV_SIZE];
    unsigned char plain[256];
    size_t interval = ops / 10u;
    size_t i;
    size_t rss0;
    size_t rss1;
    DWORD h0;
    DWORD h1;
    double t0;
    double t1;

    if (interval == 0) {
        interval = 1u;
    }
    if (interval > 10000u) {
        interval = 10000u;
    }
    if (crossmool_sm4_generate_key(key) != 0) {
        return fail("sm4_gcm_soak/generate_key", -1);
    }
    if (crossmool_sm4_generate_iv(iv) != 0) {
        return fail("sm4_gcm_soak/generate_iv", -1);
    }
    for (i = 0; i < sizeof(plain); ++i) {
        plain[i] = (unsigned char)((i * 7u + 3u) & 0xFFu);
    }

    rss0 = rss_kb();
    h0 = handle_count();
    report_rss("sm4_gcm_soak", 0);
    t0 = qpc_seconds();
    for (i = 0; i < ops; ++i) {
        char* ct_hex = NULL;
        unsigned char* out = NULL;
        size_t out_len = 0;
        int rc;

        if (i != 0 && (i % interval) == 0u) {
            report_rss("sm4_gcm_soak", i);
        }
        if ((i & 63u) == 0u) {
            if (crossmool_sm4_generate_iv(iv) != 0) {
                return fail("sm4_gcm_soak/generate_iv(loop)", -1);
            }
        }
        rc = crossmool_sm4_encrypt_gcm_hex_iv(key, plain, sizeof(plain), iv, &ct_hex);
        if (rc != 0) {
            return fail("sm4_gcm_soak/encrypt", rc);
        }
        rc = crossmool_sm4_decrypt_gcm_hex(key, ct_hex, &out, &out_len);
        if (rc != 0) {
            crossmool_free(ct_hex);
            return fail("sm4_gcm_soak/decrypt", rc);
        }
        if (out_len != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
            crossmool_free(out);
            crossmool_free(ct_hex);
            return fail("sm4_gcm_soak/roundtrip-mismatch", -1);
        }
        crossmool_free(out);
        crossmool_free(ct_hex);
    }
    t1 = qpc_seconds();
    rss1 = rss_kb();
    h1 = handle_count();
    report_rss("sm4_gcm_soak", ops);
    report("sm4_gcm_soak", ops, (t1 - t0) * 1000.0, rss0, rss1);
    report_handles("sm4_gcm_soak", h0, h1);
    return 0;
}

int main(void) {
    size_t bulk_ops = env_u("PERF_OPS", 20000);
    size_t sign_ops = env_u("PERF_SIGN_OPS", 200);
    size_t soak_ops = env_u("PERF_SOAK_OPS", 100000);
    int status = 0;

/* Unbuffered: a perf harness that dies mid-run must not lose its last line.
     * (_IOLBF with size 0 trips the UCRT invalid-parameter handler, so do not
     * "upgrade" this back to line buffering.) */
    setvbuf(stdout, NULL, _IONBF, 0);

    if (case_sm4_gcm_1k(bulk_ops) != 0) {
        status = 1;
    }
    if (case_sm3_digest_4k(bulk_ops) != 0) {
        status = 1;
    }
    if (case_sm2_sign_verify(sign_ops) != 0) {
        status = 1;
    }
    if (case_sm4_gcm_soak(soak_ops) != 0) {
        status = 1;
    }

    fflush(stdout);
    return status;
}