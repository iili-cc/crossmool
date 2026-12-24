#include "SecureZero.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace crossmool {

void secureZero(void* ptr, std::size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }

#if defined(_WIN32)
    /* RtlSecureZeroMemory - documented as never optimised away. */
    SecureZeroMemory(ptr, len);
#else
    /* Portable fallback: a volatile write chain cannot be elided. */
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (len > 0) {
        *p++ = 0x00;
        --len;
    }
#endif
}

}  // namespace crossmool
