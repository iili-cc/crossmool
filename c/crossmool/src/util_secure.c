/* Secure zeroization primitive.
 *
 * A plain memset() on a buffer that is dead afterwards is a dead store: the
 * optimiser is allowed to delete it, which leaves private keys, scalars and
 * key schedules readable in freed stack/heap memory. Each platform provides a
 * mechanism with an observable side effect that must survive optimisation.
 */
#include "crossmool_util.h"
#include <stddef.h>

#if defined(_WIN32)
#include <windows.h>
#endif

void crossmool_secure_zero(void* ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }

#if defined(_WIN32)
    /* RtlSecureZeroMemory - documented as never optimised away. */
    SecureZeroMemory(ptr, len);
    return;
#else
    /* Portable fallback: a volatile write chain cannot be elided. */
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len > 0) {
        *p++ = 0x00;
        len--;
    }
#endif
}
