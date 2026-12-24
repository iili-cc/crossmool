# crossmool (Go)

A GM (国密) toolkit for Go: SM2 (encrypt/decrypt, sign/verify, encrypt+sign),
SM3 (digest, HMAC) and SM4 (GCM). Canonical wire formats are shared with the
Java, Python, JavaScript, C#, Rust, PHP and C++ bindings so data produced by one
language can be consumed by another.

- SM2 ciphertext: `C1C3C2`, public key `04||X||Y` (65 bytes), private key a
  32-byte scalar; signatures are DER `(r,s)` over the default user ID
  `1234567812345678`.
- SM4: GCM with a 96-bit IV and a 128-bit tag, wire format `Hex(IV||CT||Tag)`.
- SM3/HMAC-SM3: 32-byte digest.

## Interop probe (1.5.0 schema)

`cmd/interop150` is the Go side of the cross-language interop check.

```sh
# emit the Go vectors (schema: meta, sm3, sm3_hmac, sm2_encrypt, sm2_sign,
# sm2_encrypt_sign, sm4)
go run ./cmd/interop150 ../../testcase/interop-150/ref_go.json

# verify a vector file produced by another language
go run ./cmd/interop150 verify ../../testcase/interop-150/ref_csharp.json
```

The probe exits 0 only when every checkpoint (`sm3_ref_ok`, `sm3_hmac_ref_ok`,
`sm2_dec_ok`, `sm2_ver_ok`, `sm2_esvd_ok`, `sm4_dec_ok`, `empty_reject_ok`)
passes and `problems` is empty; missing fields are always reported, never
skipped.

## Errors

Encryption entry points reject an empty plaintext with `ErrEmptyPlaintext`
(check with `errors.Is`). SM2 decryption failures wrap `ErrDecrypt`; SM4-GCM
authentication failures wrap `ErrGCMAuth`.

## Security boundary (1.5.0)

What this package guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness,
  checked against the published test vectors and against the seven other
  crossmool implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are verified before
  any plaintext is returned. A tampered ciphertext yields an error, never a
  partial plaintext.
- Constant-time comparison for tags and digests (`subtle.ConstantTimeCompare`).
- No fail-open: an unsupported curve or a failed authentication is an error, not
  a silent fallback to another algorithm.

What it does **not** guarantee:

- Erasure of key material. Go gives no control over stack copies or GC-mediated
  moves; there is no `mlock`. A `[]byte` private key may survive in memory after
  it goes out of scope. High-assurance deployments must keep keys in a KMS/HSM.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection or key management. Those belong to the
  protocol built on top of these primitives.