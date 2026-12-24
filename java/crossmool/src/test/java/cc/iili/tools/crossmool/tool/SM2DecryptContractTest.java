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
        String cipherText = SM2Util.encrypt(MSG, encryptionKeyPair.getPublicKey());

        Throwable error = assertThrows(SM2DecryptException.class,
                () -> SM2Util.decrypt(cipherText, otherKeyPair.getPrivateKey()),
                "decrypting with a non-matching private key must fail the C3 check");
        assertFalse(error instanceof IllegalArgumentException,
                "integrity failure must be distinguishable from an invalid-parameter exception");
        assertTrue(error.getCause() instanceof org.bouncycastle.crypto.InvalidCipherTextException,
                "the C3 mismatch from BouncyCastle must be preserved as the cause");
    }

    @Test
    void tamperedC3ThrowsTypedDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] cipherBytes = HexUtil.decodeHexStr(SM2Util.encrypt(MSG, keyPair.getPublicKey()));
        assertTrue(cipherBytes.length > C1_LENGTH + C3_LENGTH, "precondition: C1||C3||C2 layout");

        byte[] tampered = cipherBytes.clone();
        tampered[C1_LENGTH] ^= 0x01; // first byte of C3
        assertThrows(SM2DecryptException.class,
                () -> SM2Util.decryptToBytes(tampered, HexUtil.decodeHexStr(keyPair.getPrivateKey())));
    }

    @Test
    void tamperedC2ThrowsTypedDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] cipherBytes = HexUtil.decodeHexStr(SM2Util.encrypt(MSG, keyPair.getPublicKey()));

        byte[] tampered = cipherBytes.clone();
        tampered[tampered.length - 1] ^= 0x01; // last byte of C2
        assertThrows(SM2DecryptException.class,
                () -> SM2Util.decryptToBytes(tampered, HexUtil.decodeHexStr(keyPair.getPrivateKey())));
    }

    @Test
    void invalidParametersThrowIllegalArgumentAndNotDecryptException() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();

        Throwable nullContent = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.decrypt((String) null, keyPair.getPrivateKey()));
        assertFalse(nullContent instanceof SM2DecryptException);

        Throwable nullPrivateKey = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.decrypt(SM2Util.encrypt(MSG, keyPair.getPublicKey()), (String) null));
        assertFalse(nullPrivateKey instanceof SM2DecryptException);

        assertThrows(IllegalArgumentException.class, () -> SM2Util.decryptToBytes(null, new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> SM2Util.decryptToBytes(new byte[0], null));
    }

    @Test
    void genuineCiphertextStillDecryptsAfterTypedExceptionChange() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        String cipherText = SM2Util.encrypt(MSG, keyPair.getPublicKey());
        assertTrue(MSG.equals(SM2Util.decrypt(cipherText, keyPair.getPrivateKey())));

        // Base64 round trip as well, including the "auto-detect" decode path.
        String cipherBase64 = SM2Util.encryptToBase64(MSG, keyPair.getPublicKey());
        assertTrue(MSG.equals(SM2Util.decrypt(cipherBase64, keyPair.getPrivateKey())));
        assertEquals(MSG, new String(
                SM2Util.decryptToBytes(Base64Util.decodeBase64Str(cipherBase64),
                        HexUtil.decodeHexStr(keyPair.getPrivateKey())),
                StandardCharsets.UTF_8));
    }

}