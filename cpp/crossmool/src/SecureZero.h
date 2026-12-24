#ifndef CROSSMOOL_SECURE_ZERO_H
#define CROSSMOOL_SECURE_ZERO_H

#include <cstddef>

#include "crossmool_config.h"

namespace crossmool {

/**
 * Overwrite len bytes at ptr with zeros in a way the compiler may not elide.
 *
 * A plain std::fill / memset on a buffer that is dead afterwards is a dead
 * store; the optimiser is allowed to remove it, which leaves private keys,
 * scalars and key schedules readable in freed stack or heap memory.
 */
CROSSMOOL_API void secureZero(void* ptr, std::size_t len) noexcept;

/**
 * RAII guard: wipes a buffer when it leaves the scope, including on throw.
 * Declare it right after the buffer it protects.
 */
class ScopedZero {
public:
    ScopedZero(void* ptr, std::size_t len) noexcept : ptr_(ptr), len_(len) {}
    ~ScopedZero() noexcept { secureZero(ptr_, len_); }

    ScopedZero(const ScopedZero&) = delete;
    ScopedZero& operator=(const ScopedZero&) = delete;

private:
    void* ptr_;
    std::size_t len_;
};

}  // namespace crossmool

#endif  // CROSSMOOL_SECURE_ZERO_H
