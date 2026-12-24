# crossmool

Cross-language SM2/SM3/SM4 cryptographic utilities. The Python implementation is fully interoperable with the Java/Go/Rust/C/C++/C#/JavaScript implementations in the [crossmool](https://gitee.com/iilic/crossmool) project.

## Features

- **SM2** — asymmetric encryption/decryption and signature (C1C3C2 ciphertext, X.509 / PKCS#8 DER keys, DER signatures).
- **SM3** — hash and HMAC-SM3.
- **SM4** — symmetric GCM encryption/decryption.
- Hex and Base64 encodings supported throughout.
- Guaranteed cross-language interop (simplified Chinese, traditional Chinese and English Unicode input).

## Installation

```bash
pip install crossmool
```

Requires Python 3.8+.

## Quick start

### SM2 — encrypt / decrypt / sign / verify

```python
from crossmool import SM2Util

priv, pub = SM2Util.generate_keypair_raw()

# encrypt then decrypt (Hex)
cipher = SM2Util.encrypt('hello', pub)
assert SM2Util.decrypt(cipher, priv) == 'hello'

# sign then verify
sig = SM2Util.sign(cipher, priv)
assert SM2Util.verify_str(cipher, pub, sig)
```

### SM3 — hash / HMAC

```python
from crossmool import SM3Util

digest = SM3Util.digest_str('hello 国密')
key = SM3Util.generate_hmac_key_to_str()
mac = SM3Util.hmac_str('hello 国密', key)
assert SM3Util.hmac_verify('hello 国密', key, mac)
```

### SM4 — GCM encrypt / decrypt

```python
from crossmool import SM4Util

key = SM4Util.generate_key()
cipher = SM4Util.encrypt_gcm_string(key, 'hello 国密')
plain = SM4Util.decrypt_gcm_to_string(key, cipher)
assert plain == 'hello 国密'
```

Key first, data second — the argument order shared by all eight crossmool
languages. The wire format is `Hex(IV[12] ‖ ciphertext ‖ Tag[16])`.

`encrypt_gcm(..., iv=...)` accepts a caller-supplied 12-byte IV. It exists for
known-answer tests and cross-language fixtures only: reusing an IV under one key
destroys GCM confidentiality and lets an attacker forge tags.

## Security boundary (1.5.0)

What this package guarantees:

- GB/T 32905 (SM3), GB/T 32907 (SM4-GCM) and GB/T 32918 (SM2) correctness, checked
  against the published test vectors and against the seven other crossmool
  implementations in `testcase/interop-150/`.
- Ciphertext integrity: the SM2 C3 digest and the GCM tag are always verified
  before any plaintext is returned. A tampered ciphertext raises `ValueError`.
- Constant-time comparison for tags and digests (`hmac.compare_digest`).
- No fail-open: a missing or broken dependency fails loudly instead of silently
  downgrading the algorithm.

What it does **not** guarantee:

- Key material in Python objects can be copied by the garbage collector, a core
  dump, or any code running in the same interpreter. There is no `mlock` and no
  reliable zeroization. High-assurance deployments must keep private keys in a
  KMS/HSM or in a native implementation with explicit zeroization.
- Side-channel resistance at smart-card level. Comparisons are constant time;
  SM2 scalar multiplication and SM4 are not promised to be constant time or
  constant power.
- Transport security, replay protection, or key management. Those belong to the
  protocol built on top of these primitives.

Empty-plaintext policy: SM2 encryption raises `ValueError("SM2 plaintext must
not be empty")`; SM3 of empty data, SM4-GCM of empty plaintext, and SM2 signing
of an empty message remain valid.

## Development

Editable install for development:

```bash
cd <repo-root>
pip install -e python/crossmool
```

Run the test suite:

```bash
cd python/crossmool
pytest -q
```

## License

LGPL-v3. See the [LICENSE](https://gitee.com/iilic/crossmool) file for details.
