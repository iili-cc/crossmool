# crossmool (Java)

A GM (国密) toolkit for Java: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM), built on BouncyCastle. Canonical wire formats
are shared with the C, C++, C#, Go, JavaScript, Python and Rust bindings, so data
produced by one language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes) or X.509 SPKI,
  private key a 32-byte scalar or PKCS#8; signatures are DER `(r,s)` over the
  default user ID `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest.

```java
String cipher = SM2Util.encrypt("hello 国密", publicKeyHex);
String plain  = SM2Util.decrypt(cipher, privateKeyHex);
```

## 1.5.0 changes (breaking)

1. **SM2 curve OID is enforced.** A DER key whose curve OID is not
   `1.2.156.10197.1.301` is rejected with an `IllegalArgumentException` that
   names the actual OID. Keys on P-256/prime256v1 used to slip through by name
   comparison.
2. **Explicit EC parameters are rejected by default.** Keys encoded with an
   explicit domain (as produced by BouncyCastle's `SubjectPublicKeyInfoFactory`)
   now require the opt-in overload
   `SM2KeyUtil.parsePublicKey(byte[], boolean allowExplicitParams)`. The overload
   re-checks every parameter against the SM2 domain.
3. **Exception contract unified.** Empty plaintext is
   `IllegalArgumentException("plaintext must not be empty")`; `null` input is
   `IllegalArgumentException`; signature failures are `IllegalStateException`
   (previously `RuntimeException`). SM4 input validation errors are
   `IllegalArgumentException`, no longer wrapped.
4. **Empty messages can be signed and verified** (GB/T 32918.2 allows it; 1.4.2
   rejected them).
5. `SM4Util.encryptGcmHex` / `encryptGcmBase64` accept a caller-supplied IV for
   known-answer tests.

## Interop probe (1.5.0 schema)

`testcase/interop-150/interop_java.java` is the Java side of the cross-language
check. It must be compiled against the library classes and BouncyCastle; the
matrix runner does that for you:

```powershell
node testcase/interop-150/run-matrix.mjs --only java
```

## Security boundary (1.5.0)

What this library guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. A tampered ciphertext throws, never returns a
  partial plaintext.
- Constant-time tag/digest comparison (`MessageDigest.isEqual`).
- No fail-open: an unknown curve, a missing BouncyCastle provider or a failed
  authentication is an exception, not a silent downgrade.

What it does **not** guarantee:

- Erasure of key material. `byte[]`/`String` contents stay in the heap until the
  GC decides otherwise, and a heap dump captures them. There is no `mlock` and no
  reliable zeroization. High-assurance deployments must use a KMS/HSM or a
  native implementation with explicit zeroization.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection or key management.

## License

LGPL-v3.