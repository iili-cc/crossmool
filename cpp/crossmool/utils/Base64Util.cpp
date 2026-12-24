#include "Base64Util.h"
#include <string>
#include <vector>
#include <array>
#include <stdexcept>

static const std::string CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

namespace {

/* Build the decode table exactly once. The old code rebuilt a mutable
 * `static int pos[256]` on every call, which is a data race as soon as two
 * threads decode concurrently (and wasted 1 KB of writes per call).
 * The function-local static is initialised once, thread-safely, per C++11. */
const signed char* decodeTable() {
    static const std::array<signed char, 256> table = [] {
        std::array<signed char, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 64; ++i) {
            t[static_cast<unsigned char>(CHARACTERS[i])] = static_cast<signed char>(i);
        }
        /* URL-safe alphabet is accepted on input (RFC 4648 §5). */
        t[static_cast<unsigned char>('-')] = 62;
        t[static_cast<unsigned char>('_')] = 63;
        return t;
    }();
    return table.data();
}

}  // namespace

std::string Base64Util::encodeBase64Str(const std::vector<unsigned char>& bytes) {
    std::string result;
    int val = 0, valb = -6;

    for (unsigned char c : bytes) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            result.push_back(CHARACTERS[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) {
        result.push_back(CHARACTERS[((val << 8) >> (valb + 8)) & 0x3F]);
    }
    while (result.size() % 4) {
        result.push_back('=');
    }
    return result;
}

std::vector<unsigned char> Base64Util::decodeBase64Str(const std::string& base64) {
    const signed char* pos = decodeTable();

    std::vector<unsigned char> result;
    result.reserve(base64.size() / 4 * 3 + 3);

    int val = 0, valb = -8;
    size_t data_chars = 0;
    size_t pad = 0;

    for (char ch : base64) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c == '=') {
            ++pad;                      /* padding is only legal at the tail */
            continue;
        }
        if (pos[c] < 0) {
            /* Previously an unknown character caused a silent `break`, so a
             * truncated/garbage input decoded to a short buffer instead of an
             * error. */
            throw std::invalid_argument("Invalid Base64 character in input");
        }
        if (pad != 0) {
            throw std::invalid_argument("Base64 padding before the end of input");
        }
        ++data_chars;
        val = (val << 6) + pos[c];
        valb += 6;
        if (valb >= 0) {
            result.push_back(static_cast<unsigned char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }

    if (data_chars % 4 == 1 || pad > 2) {
        throw std::invalid_argument("Invalid Base64 length");
    }
    return result;
}

bool Base64Util::isBase64String(const std::string& str) {
    if (str.empty()) return false;

    /* Unpadded input is legal (RFC 4648 §3.2 permits omitting the padding),
     * so only `length % 4 == 1` is structurally impossible. */
    if (str.length() % 4 == 1) return false;

    const signed char* pos = decodeTable();
    bool seen_pad = false;
    for (size_t i = 0; i < str.length(); ++i) {
        char c = str[i];
        if (c == '=') {
            if (i < str.length() - 2 || (i == str.length() - 2 && str[i + 1] != '=')) {
                return false;
            }
            seen_pad = true;
            continue;
        }
        if (seen_pad) return false;
        if (pos[static_cast<unsigned char>(c)] < 0) return false;
    }

    return true;
}