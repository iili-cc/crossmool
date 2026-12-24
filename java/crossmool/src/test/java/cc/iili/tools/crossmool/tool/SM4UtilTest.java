package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;

class SM4UtilTest {

    private static final String PLAIN_TEXT = "Hello, 這是国密SM4測試數據";
    private static final byte[] FIXED_KEY = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
    private static final byte[] FIXED_IV = new byte[12]; // 00 01 02 ... 0b

    static {
        for (int i = 0; i < FIXED_IV.length; i++) {
            FIXED_IV[i] = (byte) i;
        }
    }

    @Test
    void testGenerateKey() {
        byte[] key = SM4Util.generateKey();
        assertEquals(16, key.length);
        assertEquals(32, SM4Util.generateKeyAsHex().length());
        assertEquals(24, SM4Util.generateKeyAsBase64().length());
    }

    @Test
    void testEncryptDecryptHex() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherHex = SM4Util.encrypt(plainBytes, FIXED_KEY, false);
        byte[] decrypted = SM4Util.decryptToBytes(cipherHex, FIXED_KEY);
        assertArrayEquals(plainBytes, decrypted);
    }

    @Test
    void testEncryptDecryptBase64() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherB64 = SM4Util.encrypt(plainBytes, FIXED_KEY, true);
        String decrypted = SM4Util.decrypt(cipherB64, FIXED_KEY);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testEncryptDecryptStringKey() {
        String hexKey = SM4Util.generateKeyAsHex();
        String cipherHex = SM4Util.encrypt(PLAIN_TEXT, hexKey);
        String decrypted = SM4Util.decrypt(cipherHex, hexKey);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmNativeAndJcaConsistent() {
        String nativeCipher = SM4Util.encryptGcmNative(PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), FIXED_KEY, FIXED_IV);
        String jcaCipher = SM4Util.encryptGcmJca(PLAIN_TEXT, FIXED_KEY, FIXED_IV);
        // With the same key + IV, Native and JCA ciphertexts must be identical
        assertEquals(nativeCipher, jcaCipher);
        String decrypted = SM4Util.decryptGcmNativeToString(nativeCipher, FIXED_KEY);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmDecryptHexInput() {
        // encrypt(..., false) produces Hex; decryptGcmNative should now also be able to decrypt it (issue #7 fix)
        String cipherHex = SM4Util.encrypt(PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), FIXED_KEY, false);
        String decrypted = SM4Util.decryptGcmNativeToString(cipherHex, FIXED_KEY);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmAntiTampering() {
        String cipherHex = SM4Util.encrypt(PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), FIXED_KEY, false);
        // Tamper with one hex character in the middle of the ciphertext (keeping valid hex); GCM auth should fail
        char[] chars = cipherHex.toCharArray();
        chars[20] = (chars[20] == 'a') ? 'b' : 'a';
        String tampered = new String(chars);
        assertThrows(RuntimeException.class, () -> SM4Util.decryptToBytes(tampered, FIXED_KEY));
    }

    /**
     * Explicit authentication-tag tamper: only the last byte (the tail of the 128-bit GCM tag)
     * is flipped. The tag check must reject the message, and the rejection reason must be the
     * GCM MAC failure rather than some incidental parsing error.
     */
    @Test
    void gcmTagTamperIsRejected() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherBase64 = SM4Util.encryptGcmNative(plainBytes, FIXED_KEY, FIXED_IV);
        byte[] raw = Base64Util.decodeBase64Str(cipherBase64);

        byte[] tampered = raw.clone();
        tampered[tampered.length - 1] ^= 0x01;

        RuntimeException error = assertThrows(RuntimeException.class,
                () -> SM4Util.decryptGcmNativeToString(Base64Util.encodeBase64Str(tampered), FIXED_KEY),
                "a modified GCM tag must not decrypt");
        assertTrue(error.getCause() instanceof org.bouncycastle.crypto.InvalidCipherTextException,
                "BC GCM must reject on MAC failure, cause was: " + error.getCause());

        // The JCA path must reject the same tampered input as well.
        String jcaCipher = SM4Util.encryptGcmJca(PLAIN_TEXT, FIXED_KEY, FIXED_IV);
        byte[] jcaRaw = Base64Util.decodeBase64Str(jcaCipher);
        jcaRaw[jcaRaw.length - 1] ^= 0x01;
        assertThrows(RuntimeException.class,
                () -> SM4Util.decryptGcmJca(Base64Util.encodeBase64Str(jcaRaw), FIXED_KEY));

        // Control: the untouched ciphertext still decrypts.
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmNativeToString(cipherBase64, FIXED_KEY));
    }

    /**
     * Deterministic vector entry point: with an explicit IV the Hex output must be reproducible,
     * must start with the IV, and must be interchangeable with the Base64/native API output.
     */
    @Test
    void explicitIvGcmHexIsDeterministicAndPrefixedWithTheIv() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String hex = SM4Util.encryptGcmHex(plainBytes, FIXED_KEY, FIXED_IV);
        assertEquals(hex, SM4Util.encryptGcmHex(plainBytes, FIXED_KEY, FIXED_IV),
                "an explicit IV must make the output deterministic");
        assertTrue(hex.startsWith(HexUtil.encodeHexStr(FIXED_IV)),
                "Hex output must start with the IV so decryption needs no extra state");

        // 12B IV + 16B plaintext + 16B tag = 44 bytes = 88 hex chars.
        assertEquals((FIXED_IV.length + plainBytes.length + 16) * 2, hex.length());
        assertArrayEquals(plainBytes, SM4Util.decryptToBytes(hex, FIXED_KEY));
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(hex, HexUtil.encodeHexStr(FIXED_KEY)));

        // Same wire bytes as the Base64 API for the same key and IV.
        assertEquals(hex,
                HexUtil.encodeHexStr(Base64Util.decodeBase64Str(SM4Util.encryptGcmBase64(plainBytes, FIXED_KEY, FIXED_IV))));
        assertEquals(hex, HexUtil.encodeHexStr(
                Base64Util.decodeBase64Str(SM4Util.encryptGcmNative(plainBytes, FIXED_KEY, FIXED_IV))));

        // A different IV must produce a different ciphertext.
        byte[] otherIv = FIXED_IV.clone();
        otherIv[0] ^= 0x01;
        assertTrue(!hex.equals(SM4Util.encryptGcmHex(plainBytes, FIXED_KEY, otherIv)),
                "the IV must actually be used");
    }

    @Test
    void explicitIvLengthIsValidated() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptGcmHex(plainBytes, FIXED_KEY, new byte[16]));
        assertTrue(error.getMessage().contains("12"), error.getMessage());
    }

}
