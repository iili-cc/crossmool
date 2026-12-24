package cc.iili.tools.crossmool.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.Test;

/**
 * Base64 input contract: padding is optional on decode (standard and URL-safe alphabets),
 * while encoder output stays canonical and padded.
 */
class Base64UtilTest {

    private static final byte[] SAMPLE = "Crossmool 国密 base64 padding contract".getBytes(StandardCharsets.UTF_8);

    @Test
    void paddedRoundTripStillWorks() {
        String encoded = Base64Util.encodeBase64Str(SAMPLE);
        assertEquals(0, encoded.length() % 4, "encoder output must stay padded");
        assertArrayEquals(SAMPLE, Base64Util.decodeBase64Str(encoded));
    }

    @Test
    void encoderOutputIsPadded() {
        assertEquals("TWFu", Base64Util.encodeBase64Str("Man".getBytes(StandardCharsets.UTF_8)));
        // 3 bytes -> 4 chars, 1 byte -> 4 chars with "==", 16 bytes -> 24 chars with "="
        assertEquals(4, Base64Util.encodeBase64Str(new byte[] { 1 }).length());
        assertEquals(24, Base64Util.encodeBase64Str(new byte[16]).length());
        assertTrue(Base64Util.encodeBase64Str(new byte[] { 1 }).endsWith("=="));
    }

    @Test
    void unpaddedStandardAlphabetAccepted() {
        assertEquals("A", new String(Base64Util.decodeBase64Str("QQ"), StandardCharsets.UTF_8));
        assertEquals("Man", new String(Base64Util.decodeBase64Str("TWFu"), StandardCharsets.UTF_8));
        assertEquals("Hello", new String(Base64Util.decodeBase64Str("SGVsbG8"), StandardCharsets.UTF_8));

        // The same data in padded form must decode identically.
        assertArrayEquals(Base64Util.decodeBase64Str("SGVsbG8="), Base64Util.decodeBase64Str("SGVsbG8"));
        // A longer, genuinely unpadded payload.
        String padded = Base64Util.encodeBase64Str(SAMPLE);
        String unpadded = padded.replaceAll("=+$", "");
        assertArrayEquals(SAMPLE, Base64Util.decodeBase64Str(unpadded));
        assertTrue(Base64Util.isBase64String(unpadded), "unpadded input must be recognized as Base64");
    }

    @Test
    void urlSafeAlphabetAccepted() {
        // URL-safe encoding of bytes that produce '+' and '/' in the standard alphabet.
        String urlSafe = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(new byte[] { (byte) 0xfb, (byte) 0xff, (byte) 0xbf });
        assertTrue(urlSafe.contains("-") || urlSafe.contains("_"), "precondition: URL-safe alphabet in use");

        assertTrue(Base64Util.isBase64String(urlSafe), "URL-safe alphabets must be recognized");
        assertArrayEquals(Base64.getUrlDecoder().decode(urlSafe), Base64Util.decodeBase64Str(urlSafe));

        // Padded URL-safe input is accepted too.
        String paddedUrlSafe = Base64.getUrlEncoder().encodeToString(new byte[] { (byte) 0xfb, (byte) 0xff });
        assertTrue(paddedUrlSafe.contains("_") || paddedUrlSafe.contains("-"));
        assertArrayEquals(new byte[] { (byte) 0xfb, (byte) 0xff }, Base64Util.decodeBase64Str(paddedUrlSafe));
    }

    @Test
    void invalidInputStillRejected() {
        assertFalse(Base64Util.isBase64String("****"));
        assertFalse(Base64Util.isBase64String("A"), "a single char can never be valid Base64");
        assertFalse(Base64Util.isBase64String(null));
        assertFalse(Base64Util.isBase64String(""));

        assertThrows(IllegalArgumentException.class, () -> Base64Util.decodeBase64Str("A"));
        assertThrows(IllegalArgumentException.class, () -> Base64Util.decodeBase64Str("!!!!"));
        assertThrows(IllegalArgumentException.class, () -> Base64Util.decodeBase64Str(null));
    }

}