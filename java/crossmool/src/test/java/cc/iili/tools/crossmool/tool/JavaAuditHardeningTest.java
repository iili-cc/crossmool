package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

import javax.crypto.AEADBadTagException;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;
import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;

/**
 * Regression tests for the Java half of {@code report-20261227-system-audit.md}.
 *
 * <p>Each test below is written so that it <b>fails on the pre-fix code</b>:
 * <ul>
 * <li>P2-4 a GCM record shorter than {@code IV(12) + tag(16)} used to reach the cipher and come
 * back as an authentication failure (or, with the length guard removed, as
 * {@code NegativeArraySizeException}); it must be a format error — {@link IllegalArgumentException};</li>
 * <li>P1-11 the legacy GCM stacks must be marked {@code @Deprecated}, must keep the authentication
 * failure distinguishable through the exception cause, and must offer a byte-oriented outlet so
 * binary plaintext is never forced through UTF-8;</li>
 * <li>P2-1 every CSPRNG use must be the single shared {@code RNG} constant, never a fresh
 * {@code new SecureRandom()} per call;</li>
 * <li>P1-5 {@code verifyDecrypt} must accept upper-case Hex ciphertext (Hex is case-insensitive on
 * the wire) and must never echo ciphertext in the failure message.</li>
 * </ul>
 */
@SuppressWarnings("deprecation")
class JavaAuditHardeningTest {

    private static final byte[] KEY = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
    private static final byte[] IV = new byte[12];
    private static final String TEXT = "crossmool Java hardening 国密加固";

    static {
        for (int i = 0; i < IV.length; i++) {
            IV[i] = (byte) i;
        }
    }

    // ==========================================================
    // P2-4: GCM wire values shorter than IV + tag are format errors
    // ==========================================================

    /**
     * Pre-fix behaviour: a 12-byte record (IV only, no tag) and a 27-byte record (truncated tag)
     * both passed the old {@code length >= 12} guard and were handed to the cipher, so the caller
     * saw {@link SecurityException} ("authentication failed") for what is really a malformed
     * input. With the {@code length - 12} slicing unguarded it degenerates further into
     * {@code NegativeArraySizeException}. Both are implementation details leaking into the API.
     */
    @Test
    void gcmRecordShorterThanIvPlusTagIsRejectedAsFormatError() {
        byte[] ivOnly = new byte[12];
        byte[] truncatedTag = new byte[27];
        for (int i = 0; i < truncatedTag.length; i++) {
            truncatedTag[i] = (byte) i;
        }

        for (byte[] bad : new byte[][] { ivOnly, truncatedTag }) {
            String hex = HexUtil.encodeHexStr(bad);
            String base64 = Base64Util.encodeBase64Str(bad);

            IllegalArgumentException viaHex = assertThrows(IllegalArgumentException.class,
                    () -> SM4Util.decryptToBytes(KEY, hex),
                    "a " + bad.length + "-byte GCM record must be rejected as a format error, not as a crypto failure");
            assertTrue(viaHex.getMessage().contains("at least 28 bytes"),
                    "the message must state the real invariant, was: " + viaHex.getMessage());

            assertThrows(IllegalArgumentException.class, () -> SM4Util.decryptGcm(KEY, base64));
            // The deprecated stacks share the same validation, so they cannot disagree either.
            assertThrows(IllegalArgumentException.class, () -> SM4Util.decryptGcmNative(KEY, hex));
            assertThrows(IllegalArgumentException.class, () -> SM4Util.decryptGcmJcaToBytes(KEY, hex));
        }
    }

    /**
     * Boundary control: exactly {@code IV(12) + tag(16) = 28} bytes is a legal record — it carries
     * an empty plaintext. The stricter check must not over-reject.
     */
    @Test
    void gcmRecordOfExactly28BytesStillCarriesTheEmptyPlaintext() {
        String hex = SM4Util.encryptGcmHex(KEY, new byte[0], IV);
        assertEquals(56, hex.length(), "12B IV + 16B tag must encode to 56 hex chars");
        assertEquals(0, SM4Util.decryptGcm(KEY, hex).length);
        assertEquals(0, SM4Util.decryptToBytes(KEY, hex).length);
    }

    // ==========================================================
    // P1-11: legacy GCM stacks — deprecation + distinguishable auth failure + binary outlet
    // ==========================================================

    /** Pre-fix: none of these carried {@code @Deprecated}, so nothing pointed callers at the Hex API. */
    @Test
    void legacyGcmEntryPointsAreDeprecatedWithReplacementNamed() throws Exception {
        assertTrue(SM4Util.class.getMethod("encryptGcmNative", byte[].class, byte[].class)
                .isAnnotationPresent(Deprecated.class));
        assertTrue(SM4Util.class.getMethod("encryptGcmNative", byte[].class, byte[].class, byte[].class)
                .isAnnotationPresent(Deprecated.class));
        assertTrue(SM4Util.class.getMethod("decryptGcmNative", byte[].class, String.class)
                .isAnnotationPresent(Deprecated.class));
        assertTrue(SM4Util.class.getMethod("encryptGcmJca", byte[].class, String.class)
                .isAnnotationPresent(Deprecated.class));
        assertTrue(SM4Util.class.getMethod("decryptGcmJca", byte[].class, String.class)
                .isAnnotationPresent(Deprecated.class));
        assertTrue(SM4Util.class.getMethod("decryptGcmNativeToString", byte[].class, String.class)
                .isAnnotationPresent(Deprecated.class),
                "a UTF-8 String outlet over binary plaintext is a silent-corruption path and must be deprecated");

        // The documented replacements exist and use the unchanged Hex wire format.
        assertNotNull(SM4Util.class.getMethod("encryptGcmHex", byte[].class, byte[].class, byte[].class));
        assertNotNull(SM4Util.class.getMethod("encryptGcmBase64", byte[].class, byte[].class, byte[].class));
        assertNotNull(SM4Util.class.getMethod("decryptGcm", byte[].class, String.class));
        assertNotNull(SM4Util.class.getMethod("decryptGcmJcaToBytes", byte[].class, String.class));
    }

    /**
     * Authentication failure must stay a security conclusion with its cause preserved — never a
     * generic {@code RuntimeException("SM4 GCM ... failed")} that looks identical to a code bug.
     */
    @Test
    void legacyJcaDecryptKeepsAeadBadTagAsCause() {
        String cipher = SM4Util.encryptGcmJca(KEY, TEXT, IV);
        byte[] raw = Base64Util.decodeBase64Str(cipher);
        raw[raw.length - 1] ^= 0x01;
        String tampered = Base64Util.encodeBase64Str(raw);

        SecurityException error = assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmJca(KEY, tampered),
                "a modified tag must not decrypt and must not be reported as a generic failure");
        assertTrue(error.getCause() instanceof AEADBadTagException,
                "the AEADBadTagException must survive as the cause, was: " + error.getCause());

        SecurityException byteError = assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmJcaToBytes(KEY, tampered));
        assertTrue(byteError.getCause() instanceof AEADBadTagException);

        // Control: the untouched record still decrypts through both outlets.
        assertEquals(TEXT, SM4Util.decryptGcmJca(KEY, cipher));
        assertArrayEquals(TEXT.getBytes(StandardCharsets.UTF_8), SM4Util.decryptGcmJcaToBytes(KEY, cipher));
    }

    /**
     * Binary plaintext must come back byte-for-byte: 0xFF/0xC3/0x28 is not valid UTF-8, so any
     * String outlet would silently corrupt it while reporting success.
     */
    @Test
    void binaryPlaintextRoundTripsThroughByteOrientedGcmApis() {
        byte[] binary = new byte[] { (byte) 0xFF, (byte) 0xC3, 0x28, 0x00, (byte) 0x80, 0x7F, (byte) 0xFE, 0x01 };

        String base64 = SM4Util.encryptGcmBase64(KEY, binary, null);
        assertArrayEquals(binary, SM4Util.decryptGcm(KEY, base64), "decryptGcm must return the exact bytes");
        assertArrayEquals(binary, SM4Util.decryptGcmJcaToBytes(KEY, base64), "JCA byte outlet must be lossless");
        assertArrayEquals(binary, SM4Util.decryptToBytes(KEY, base64));

        String hex = SM4Util.encryptGcmHex(KEY, binary, IV);
        assertArrayEquals(binary, SM4Util.decryptGcm(KEY, hex));
    }

    // ==========================================================
    // P2-1: one process-wide CSPRNG, no per-call instantiation
    // ==========================================================

    /**
     * Pre-fix: each call built its own {@code new SecureRandom()} inline, so no shared instance
     * existed. The constant must be {@code private static final SecureRandom}, and the values it
     * produces must still be distinct (i.e. it is really used, and it is not seeded predictably).
     */
    @Test
    void everyCryptographicRandomSourceIsTheSharedConstant() throws Exception {
        assertSharedRng(SM4Util.class);
        assertSharedRng(SM3Util.class);
        assertSharedRng(SM2Util.class);

        assertNotEquals(SM4Util.generateKeyAsHex(), SM4Util.generateKeyAsHex(), "SM4 keys must be random");
        assertNotEquals(HexUtil.encodeHexStr(SM4Util.generateGcmIv()), HexUtil.encodeHexStr(SM4Util.generateGcmIv()));
        assertNotEquals(HexUtil.encodeHexStr(SM4Util.generateCbcIv()), HexUtil.encodeHexStr(SM4Util.generateCbcIv()));
        assertNotEquals(HexUtil.encodeHexStr(SM3Util.generateHmacKey()),
                HexUtil.encodeHexStr(SM3Util.generateHmacKey()), "SM3 HMAC keys must be random");

        // A zeroed key would betray a predictable seed.
        byte[] key = SM4Util.generateKey();
        assertFalse(java.util.Arrays.equals(key, new byte[key.length]), "RNG output must not be all zero");
    }

    private static void assertSharedRng(Class<?> type) throws Exception {
        Field rng = type.getDeclaredField("RNG");
        int modifiers = rng.getModifiers();
        assertTrue(Modifier.isStatic(modifiers) && Modifier.isFinal(modifiers) && Modifier.isPrivate(modifiers),
                type.getSimpleName() + ".RNG must be a private static final constant");
        assertEquals(SecureRandom.class, rng.getType(), type.getSimpleName() + ".RNG must be a SecureRandom");
        rng.setAccessible(true);
        Object value = rng.get(null);
        assertNotNull(value, type.getSimpleName() + ".RNG must be initialized");
        assertTrue(value instanceof SecureRandom);
    }

    // ==========================================================
    // P1-5: verifyDecrypt — Hex case normalization + no ciphertext echo
    // ==========================================================

    /**
     * Pre-fix: the signature was checked against the caller's spelling of the ciphertext, so an
     * upper-case Hex record (produced by another language implementation) failed verification
     * even though the bytes — and therefore the record — are identical.
     */
    @Test
    void verifyDecryptAcceptsUpperCaseHexCiphertext() {
        SerialKeyPair encPair = SM2Util.generateKeyPairHex();
        SerialKeyPair signPair = SM2Util.generateKeyPairHex();

        CiphertextSignaturePair pair = SM2Util.encryptSign(encPair.getPublicKey(), signPair.getPrivateKey(), TEXT);
        String cipherHex = pair.getCiphertext();
        String signature = pair.getSignature();

        // Control: canonical lower-case Hex verifies.
        assertEquals(TEXT, SM2Util.verifyDecrypt(signPair.getPublicKey(), encPair.getPrivateKey(), cipherHex, signature));

        String upper = cipherHex.toUpperCase(Locale.ROOT);
        assertNotEquals(cipherHex, upper, "the vector must actually differ in letter case");
        assertEquals(TEXT, SM2Util.verifyDecrypt(signPair.getPublicKey(), encPair.getPrivateKey(), upper, signature),
                "Hex is case-insensitive on the wire: an upper-case record must still verify");

        // The pair overload takes the same path.
        assertEquals(TEXT, SM2Util.verifyDecrypt(signPair.getPublicKey(), encPair.getPrivateKey(),
                new CiphertextSignaturePair(upper, signature)));
    }

    /**
     * A failed verification must not echo the ciphertext: messages end up in logs, and the
     * ciphertext is the very data being protected.
     */
    @Test
    void verifyDecryptFailureMessageNeverEchoesTheCiphertext() {
        SerialKeyPair encPair = SM2Util.generateKeyPairHex();
        SerialKeyPair signPair = SM2Util.generateKeyPairHex();

        CiphertextSignaturePair pair = SM2Util.encryptSign(encPair.getPublicKey(), signPair.getPrivateKey(), TEXT);
        String cipherHex = pair.getCiphertext();
        char[] sig = pair.getSignature().toCharArray();
        sig[10] = (sig[10] == 'a') ? 'b' : 'a';
        String tamperedSignature = new String(sig);

        SecurityException error = assertThrows(SecurityException.class,
                () -> SM2Util.verifyDecrypt(signPair.getPublicKey(), encPair.getPrivateKey(), cipherHex,
                        tamperedSignature));

        String message = error.getMessage();
        assertNotNull(message);
        assertFalse(message.contains(cipherHex), "the failure message must not contain the ciphertext");
        assertFalse(message.contains(cipherHex.substring(0, 16)), "no ciphertext prefix may be echoed");
        assertFalse(message.contains(TEXT), "no plaintext may be echoed");
        assertEquals("SM2 verify failed", message, "the message must be a fixed, content-free sentence");
    }

    /** Base64 is case-sensitive: normalization must not touch it. */
    @Test
    void verifyDecryptKeepsBase64RecordsWorking() {
        SerialKeyPair encPair = SM2Util.generateKeyPairBase64();
        SerialKeyPair signPair = SM2Util.generateKeyPairBase64();

        CiphertextSignaturePair pair = SM2Util.encryptSign(encPair.getPublicKey(), signPair.getPrivateKey(), TEXT);
        assertEquals(TEXT, SM2Util.verifyDecrypt(signPair.getPublicKey(), encPair.getPrivateKey(),
                new CiphertextSignaturePair(pair.getCiphertext(), pair.getSignature())));
    }
}