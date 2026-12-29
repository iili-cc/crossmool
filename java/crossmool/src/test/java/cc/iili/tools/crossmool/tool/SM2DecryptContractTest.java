package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.exception.SM2DecryptException;
import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;
import cc.iili.tools.crossmool.util.SM2KeyUtil;

/**
 * SM2 decrypt failure taxonomy.
 *
 * <p>An authentication failure (tampered C2/C3 or a private key that does not match the
 * encryption key) must surface as {@link SM2DecryptException}, while a malformed call must
 * surface as {@link IllegalArgumentException}. The two must be distinguishable by type so that
 * callers do not mistake an integrity failure for a programming error, and no garbage plaintext
 * may ever be returned.
 */
class SM2DecryptContractTest {

    private static final String MSG = "SM2 decrypt contract 国密解密契约";
    private static final int C1_LENGTH = 65;
    private static final int C3_LENGTH = 32;

    @Test
    void wrongPrivateKeyThrowsTypedDecryptException() {
        SerialKeyPair encryptionKeyPair = SM2Util.generateKeyPairHex();
        SerialKeyPair otherKeyPair = SM2Util.generateKeyPairHex();
        String cipherText = SM2Util.encrypt(encryptionKeyPair.getPublicKey(), MSG);

        Throwable error = assertThrows(SM2DecryptException.class,
                () -> SM2Util.decrypt(otherKeyPair.getPrivateKey(), cipherText),
                "decrypting with a non-matching private key must fail the C3 check");
        assertFalse(error instanceof IllegalArgumentException,
                "integrity failure must be distinguishable from an invalid-parameter exception");
        assertTrue(error.getCause() instanceof org.bouncycastle.crypto.InvalidCipherTextException,
                "the C3 mismatch from BouncyCastle must be preserved as the cause");
    }

    @Test
    void tamperedC3ThrowsTypedDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] cipherBytes = HexUtil.decodeHexStr(SM2Util.encrypt(keyPair.getPublicKey(), MSG));
        assertTrue(cipherBytes.length > C1_LENGTH + C3_LENGTH, "precondition: C1||C3||C2 layout");

        byte[] tampered = cipherBytes.clone();
        tampered[C1_LENGTH] ^= 0x01; // first byte of C3
        assertThrows(SM2DecryptException.class,
                () -> SM2Util.decryptToBytes(HexUtil.decodeHexStr(keyPair.getPrivateKey()), tampered));
    }

    @Test
    void tamperedC2ThrowsTypedDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] cipherBytes = HexUtil.decodeHexStr(SM2Util.encrypt(keyPair.getPublicKey(), MSG));

        byte[] tampered = cipherBytes.clone();
        tampered[tampered.length - 1] ^= 0x01; // last byte of C2
        assertThrows(SM2DecryptException.class,
                () -> SM2Util.decryptToBytes(HexUtil.decodeHexStr(keyPair.getPrivateKey()), tampered));
    }

    @Test
    void invalidParametersThrowIllegalArgumentAndNotDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();

        Throwable nullContent = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.decrypt(keyPair.getPrivateKey(), (String) null));
        assertFalse(nullContent instanceof SM2DecryptException);

        Throwable nullPrivateKey = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.decrypt((String) null, SM2Util.encrypt(keyPair.getPublicKey(), MSG)));
        assertFalse(nullPrivateKey instanceof SM2DecryptException);

        assertThrows(IllegalArgumentException.class, () -> SM2Util.decryptToBytes(new byte[32], null));
        assertThrows(IllegalArgumentException.class, () -> SM2Util.decryptToBytes(null, new byte[0]));
    }

    @Test
    void genuineCiphertextStillDecryptsAfterTypedExceptionChange() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        String cipherText = SM2Util.encrypt(keyPair.getPublicKey(), MSG);
        assertTrue(MSG.equals(SM2Util.decrypt(keyPair.getPrivateKey(), cipherText)));

        // Base64 round trip as well, including the "auto-detect" decode path.
        String cipherBase64 = SM2Util.encryptToBase64(keyPair.getPublicKey(), MSG);
        assertTrue(MSG.equals(SM2Util.decrypt(keyPair.getPrivateKey(), cipherBase64)));
        assertEquals(MSG, new String(
                SM2Util.decryptToBytes(HexUtil.decodeHexStr(keyPair.getPrivateKey()),
                        Base64Util.decodeBase64Str(cipherBase64)),
                StandardCharsets.UTF_8));
    }

}