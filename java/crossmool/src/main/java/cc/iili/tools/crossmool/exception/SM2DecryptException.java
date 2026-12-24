package cc.iili.tools.crossmool.exception;

/**
 * Thrown when SM2 decryption fails its integrity check.
 *
 * <p>Typical causes: a tampered ciphertext (modified C2 or C3), or a private key that does not
 * belong to the public key used for encryption. In both cases the recovered SM3 hash does not
 * match C3 and no plaintext must be returned.
 *
 * <p>This type is deliberately distinct from invalid-parameter failures
 * ({@link IllegalArgumentException}): a caller can tell "the call was malformed" from
 * "the ciphertext is not authentic for this key" and react differently (e.g. treat the latter
 * as an attack or a wrong-key condition, not as a programming error).
 */
public class SM2DecryptException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public SM2DecryptException(String message) {
        super(message);
    }

    public SM2DecryptException(String message, Throwable cause) {
        super(message, cause);
    }
}