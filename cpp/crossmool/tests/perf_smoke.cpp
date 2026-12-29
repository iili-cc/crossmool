/*
 * crossmool C++ perf smoke.
 *
 * Same four cases and the same machine-readable contract as the C side
 * (c/crossmool/tests/perf_smoke.c), but driven through the C++ wrappers
 * SM2Util / SM3Util / SM4Util. Purpose is an order-of-magnitude regression
 * gate, not a benchmark.
 *
 * Output (parser: testcase/perf-smoke/run-perf-smoke.mjs):
 *   PERF case=<name> tag=cpp ops=<n> ms=<f> ops_per_sec=<f> rss_delta_kb=<n>
 *   PERF-RSS case=<name> ops=<n> rss_kb=<n>
 *   PERF-HANDLE case=<name> before=<n> after=<n> delta=<n>
 * Exit code 0 = all cases ran and verified, 1 = any case failed.
 */

#include <windows.h>
#include <psapi.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <random>
#include <string>
#include <vector>

#include "SM2Util.h"
#include "SM3Util.h"
#include "SM4Util.h"

#pragma comment(lib, "psapi.lib")

namespace {

const char* const kTag = "cpp";

std::size_t envU(const char* name, std::size_t dflt) {
    const char* v = std::getenv(name);
    if (v == nullptr || *v == '\0') {
        return dflt;
    }
    long long n = std::strtoll(v, nullptr, 10);
    if (n <= 0) {
        return dflt;
    }
    return static_cast<std::size_t>(n);
}

double nowSeconds() {
    using clock = std::chrono::steady_clock;
    return std::chrono::duration<double>(clock::now().time_since_epoch()).count();
}

std::size_t rssKb() {
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return static_cast<std::size_t>(pmc.WorkingSetSize / 1024);
    }
    return 0;
}

DWORD handleCount() {
    DWORD n = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &n)) {
        return n;
    }
    return 0;
}

void report(const char* name, std::size_t ops, double ms,
            std::size_t rssBefore, std::size_t rssAfter) {
    double opsPerSec = (ms > 0.0) ? (static_cast<double>(ops) * 1000.0 / ms) : 0.0;
    std::printf("PERF case=%s tag=%s ops=%zu ms=%.3f ops_per_sec=%.0f rss_delta_kb=%ld\n",
                name, kTag, ops, ms, opsPerSec,
                static_cast<long>(rssAfter) - static_cast<long>(rssBefore));
    std::fflush(stdout);
}

void reportHandles(const char* name, DWORD before, DWORD after) {
    std::printf("PERF-HANDLE case=%s before=%lu after=%lu delta=%ld\n",
                name, static_cast<unsigned long>(before),
                static_cast<unsigned long>(after),
                static_cast<long>(after) - static_cast<long>(before));
    std::fflush(stdout);
}

void reportRss(const char* name, std::size_t ops) {
    std::printf("PERF-RSS case=%s ops=%zu rss_kb=%zu\n", name, ops, rssKb());
    std::fflush(stdout);
}

int fail(const char* where, const std::string& detail) {
    std::fprintf(stderr, "PERF-FAIL case=%s (%s)\n", where, detail.c_str());
    std::fflush(stderr);
    return 1;
}

std::vector<unsigned char> makeBuffer(std::size_t len, unsigned mul, unsigned add) {
    std::vector<unsigned char> buf(len);
    for (std::size_t i = 0; i < len; ++i) {
        buf[i] = static_cast<unsigned char>((i * mul + add) & 0xFFu);
    }
    return buf;
}

void refillIv(std::vector<unsigned char>& iv, std::mt19937& rng) {
    for (std::size_t i = 0; i < iv.size(); ++i) {
        iv[i] = static_cast<unsigned char>(rng() & 0xFFu);
    }
}

/* Case 1: 1 KiB plaintext, SM4-GCM encrypt + decrypt per iteration. */
int caseSm4Gcm1k(std::size_t ops) {
    std::vector<unsigned char> key = SM4Util::generateKey();
    std::vector<unsigned char> iv(12, 0);
    std::vector<unsigned char> plain = makeBuffer(1024, 31, 7);
    std::mt19937 rng(0xC0FFEEu);

    refillIv(iv, rng);
    std::size_t rss0 = rssKb();
    DWORD h0 = handleCount();
    double t0 = nowSeconds();
    for (std::size_t i = 0; i < ops; ++i) {
        if ((i & 63u) == 0u) {
            refillIv(iv, rng);
        }
        std::string cipherHex = SM4Util::encryptGcmWithIv(key, plain, iv);
        std::vector<unsigned char> out = SM4Util::decryptGcm(key, cipherHex);
        if (out != plain) {
            return fail("sm4_gcm_1k/roundtrip-mismatch", "plaintext differs");
        }
    }
    double t1 = nowSeconds();
    std::size_t rss1 = rssKb();
    DWORD h1 = handleCount();
    report("sm4_gcm_1k", ops, (t1 - t0) * 1000.0, rss0, rss1);
    reportHandles("sm4_gcm_1k", h0, h1);
    return 0;
}

/* Case 2: 4 KiB input, SM3 digest per iteration. */
int caseSm3Digest4k(std::size_t ops) {
    std::vector<unsigned char> data = makeBuffer(4096, 17, 11);
    std::vector<unsigned char> reference = SM3Util::digest(data);

    std::size_t rss0 = rssKb();
    DWORD h0 = handleCount();
    double t0 = nowSeconds();
    for (std::size_t i = 0; i < ops; ++i) {
        std::vector<unsigned char> digest = SM3Util::digest(data);
        if (digest != reference) {
            return fail("sm3_digest_4k/digest-mismatch", "digest differs");
        }
    }
    double t1 = nowSeconds();
    std::size_t rss1 = rssKb();
    DWORD h1 = handleCount();
    report("sm3_digest_4k", ops, (t1 - t0) * 1000.0, rss0, rss1);
    reportHandles("sm3_digest_4k", h0, h1);
    return 0;
}

/* Case 3: one fixed keypair, SM2 sign + verify per iteration. */
int caseSm2SignVerify(std::size_t ops) {
    const std::string content =
        "crossmool perf-smoke: sm2 sign/verify payload (fixed, not secret)";
    SM2Util::KeyPair keypair = SM2Util::generateKeyPairHex();
    if (keypair.privateKey.empty() || keypair.publicKey.empty()) {
        return fail("sm2_sign_verify/keypair-empty", "empty key material");
    }

    std::size_t rss0 = rssKb();
    DWORD h0 = handleCount();
    double t0 = nowSeconds();
    for (std::size_t i = 0; i < ops; ++i) {
        std::string sig = SM2Util::signToHex(keypair.privateKey, content);
        if (!SM2Util::verify(keypair.publicKey, content, sig)) {
            return fail("sm2_sign_verify/signature-invalid", "verify returned false");
        }
    }
    double t1 = nowSeconds();
    std::size_t rss1 = rssKb();
    DWORD h1 = handleCount();
    report("sm2_sign_verify", ops, (t1 - t0) * 1000.0, rss0, rss1);
    reportHandles("sm2_sign_verify", h0, h1);
    return 0;
}

/* Case 4: soak — encrypt/decrypt per iteration, RSS sampled every 10000
 * rounds (or every ops/10 rounds at small PERF_SCALE). */
int caseSm4GcmSoak(std::size_t ops) {
    std::vector<unsigned char> key = SM4Util::generateKey();
    std::vector<unsigned char> iv(12, 0);
    std::vector<unsigned char> plain = makeBuffer(256, 7, 3);
    std::mt19937 rng(0x5EEDu);
    std::size_t interval = ops / 10u;
    if (interval == 0) {
        interval = 1u;
    }
    if (interval > 10000u) {
        interval = 10000u;
    }

    refillIv(iv, rng);
    std::size_t rss0 = rssKb();
    DWORD h0 = handleCount();
    reportRss("sm4_gcm_soak", 0);
    double t0 = nowSeconds();
    for (std::size_t i = 0; i < ops; ++i) {
        if (i != 0 && (i % interval) == 0u) {
            reportRss("sm4_gcm_soak", i);
        }
        if ((i & 63u) == 0u) {
            refillIv(iv, rng);
        }
        std::string cipherHex = SM4Util::encryptGcmWithIv(key, plain, iv);
        std::vector<unsigned char> out = SM4Util::decryptGcm(key, cipherHex);
        if (out != plain) {
            return fail("sm4_gcm_soak/roundtrip-mismatch", "plaintext differs");
        }
    }
    double t1 = nowSeconds();
    std::size_t rss1 = rssKb();
    DWORD h1 = handleCount();
    reportRss("sm4_gcm_soak", ops);
    report("sm4_gcm_soak", ops, (t1 - t0) * 1000.0, rss0, rss1);
    reportHandles("sm4_gcm_soak", h0, h1);
    return 0;
}

}  // namespace

int main() {
    std::size_t bulkOps = envU("PERF_OPS", 20000);
    std::size_t signOps = envU("PERF_SIGN_OPS", 200);
    std::size_t soakOps = envU("PERF_SOAK_OPS", 100000);
    int status = 0;

/* Unbuffered: a perf harness that dies mid-run must not lose its last line.
     * (_IOLBF with size 0 trips the UCRT invalid-parameter handler, so do not
     * "upgrade" this back to line buffering.) */
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    try {
        if (caseSm4Gcm1k(bulkOps) != 0) {
            status = 1;
        }
        if (caseSm3Digest4k(bulkOps) != 0) {
            status = 1;
        }
        if (caseSm2SignVerify(signOps) != 0) {
            status = 1;
        }
        if (caseSm4GcmSoak(soakOps) != 0) {
            status = 1;
        }
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "PERF-FAIL exception: %s\n", ex.what());
        std::fflush(stderr);
        status = 1;
    } catch (...) {
        std::fprintf(stderr, "PERF-FAIL unknown exception\n");
        std::fflush(stderr);
        status = 1;
    }
    std::fflush(stdout);
    return status;
}