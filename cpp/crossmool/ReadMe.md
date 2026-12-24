# crossmool (C++)

A GM (国密) toolkit for C++: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM), built on GmSSL. Canonical wire formats are
shared with the C, C#, Go, Java, JavaScript, Python and Rust bindings, so data
produced by one language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes) or X.509 SPKI,
  private key a 32-byte scalar or PKCS#8; signatures are DER `(r,s)` over the
  default user ID `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest.

```cpp
#include "SM2Util.h"

auto keyPair = crossmool::SM2Util::generateKeyPairHex();
std::string cipher = crossmool::SM2Util::encryptToHex("hello 国密", keyPair.publicKey);
std::string plain  = crossmool::SM2Util::decryptToCharset(cipher, keyPair.privateKey);
```

## 1.5.0 changes

1. **Empty SM2 plaintext is rejected** with
   `std::invalid_argument("plaintext must not be empty")`. The message is fixed
   on purpose: the interop probe asserts on it across all eight languages. Empty
   messages can still be signed (GB/T 32918.2).
2. **Zeroization**: `crossmool::secureZero()` and the RAII helper
   `crossmool::ScopedZero` were added; every owned private key, signature
   context, KDF buffer and SM4 expanded key is wiped before the function
   returns. `ScopedZero` wipes on scope exit including exception unwinding.
3. **New explicit-IV entry**: `SM4Util::encryptGcmWithIv(key, plaintext, iv,
   toBase64)`, needed for reproducible cross-language vectors.
4. Fixed dead code `std::mt::19937` in a code path that never compiled.

## Interop probe (1.5.0 schema)

`testcase/interop-150/probe_cpp.cpp` is the C++ side of the cross-language check:

```powershell
node testcase/interop-150/run-matrix.mjs --only cpp
```

The probe exits 0 only when all seven checkpoints pass and `problems` is empty;
missing fields are reported, never skipped.

## Security boundary (1.5.0)

What this library guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations (64 interop combinations).
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. Tampering throws, never returns partial plaintext.
- Constant-time tag/digest comparison.
- Explicit zeroization of library-owned key material (see above).
- No fail-open: a missing GmSSL, an unsupported curve or a failed authentication
  is an exception/error, never a silent fallback (the CMake build fails outright
  when GmSSL is absent).

What it does **not** guarantee:

- Residue left by GmSSL internals or by the compiler on the stack. Only
  crossmool's own buffers are wiped; there is no memory page locking.
- Smart-card level side-channel resistance. Comparisons are constant time; SM2
  scalar multiplication and SM4 table lookups are not promised constant time.
- Verified memory safety under dynamic analysis. This release was built with MSVC
  only and has not run under ASan/UBSan (see `report-20261224-150.md` §8).
- Transport security, replay protection or key management.

## Build

Requires GmSSL 3.x and CMake. See `c/crossmool/BUILD_GUIDE.md` for the GmSSL
build; the C++ library uses the same dependency.

## License

GPLv3.