package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.util.HexUtil;

/**
 * 1.5.0 cross-language contract for SM2 message handling:
 * an empty plaintext is rejected by every encrypt entry point with the very same message in all
 * Crossmool languages, while an empty message stays signable and verifiable (SM3 of the empty
 * string is a well-defined hash and signing it is not an error).
 */
class SM2PlaintextContractTest {

    private static final String EMPTY_PLAINTEXT_MESSAGE = "plaintext must not be empty";

    @Test
    void emptyPlaintextIsRejectedWithTheSharedMessage() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] publicKeyBytes = HexUtil.decodeHexStr(keyPair.getPublicKey());

        IllegalArgumentException fromBytes = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encryptToBytes(publicKeyBytes, new byte[0]),
                "empty plaintext must be rejected for the byte[] entry point");
        assertEquals(EMPTY_PLAINTEXT_MESSAGE, fromBytes.getMessage());

        IllegalArgumentException fromString = assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encrypt(keyPair.getPublicKey(), ""),
                "empty plaintext must be rejected for the String entry point");
        assertEquals(EMPTY_PLAINTEXT_MESSAGE, fromString.getMessage());

        // The same rule for an all-whitespace string: it is not empty, so it must encrypt.
        assertNotNull(SM2Util.encrypt(keyPair.getPublicKey(), " "));
    }

    @Test
    void nullPlaintextIsAnIllegalArgument() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] publicKeyBytes = HexUtil.decodeHexStr(keyPair.getPublicKey());

        assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encryptToBytes(publicKeyBytes, (byte[]) null));
        assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encryptToBytes(keyPair.getPublicKey(), (String) null));
    }

    @Test
    void emptyMessageCanBeSignedAndVerified() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        byte[] publicKeyBytes = HexUtil.decodeHexStr(keyPair.getPublicKey());
        byte[] privateKeyBytes = HexUtil.decodeHexStr(keyPair.getPrivateKey());

        byte[] signature = SM2Util.sign(privateKeyBytes, new byte[0]);
        assertTrue(signature.length > 0, "signing an empty message must produce a signature");
        assertTrue(SM2Util.verify(publicKeyBytes, new byte[0], signature),
                "the empty-message signature must verify");

        String signatureHex = SM2Util.signToHex(keyPair.getPrivateKey(), "");
        assertTrue(SM2Util.verify(keyPair.getPublicKey(), "", signatureHex),
                "the empty-message signature must verify through the String API as well");

        // An empty message must not be confused with a non-empty one.
        assertTrue(!SM2Util.verify(keyPair.getPublicKey(), " ", signatureHex),
                "a signature over the empty message must not verify another message");
    }

    @Test
    void emptyPlaintextMessageIsStableAcrossEncryptOverloads() {
        SerialKeyPair keyPair = SM2Util.generateKeyPairHex();
        assertEquals(EMPTY_PLAINTEXT_MESSAGE, assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encryptToBytes(HexUtil.decodeHexStr(keyPair.getPublicKey()), new byte[0]))
                .getMessage());
        // encryptSign encrypts first, so it inherits the very same rejection.
        assertEquals(EMPTY_PLAINTEXT_MESSAGE, assertThrows(IllegalArgumentException.class,
                () -> SM2Util.encryptSign(keyPair.getPublicKey(), keyPair.getPrivateKey(), "")).getMessage());
        // A non-empty message still round-trips.
        String cipherHex = SM2Util.encrypt(keyPair.getPublicKey(), "crossmool");
        assertEquals("crossmool", SM2Util.decrypt(keyPair.getPrivateKey(), cipherHex));
        assertEquals("crossmool", new String(SM2Util.decryptToBytes(
                HexUtil.decodeHexStr(keyPair.getPrivateKey()), HexUtil.decodeHexStr(cipherHex)),
                StandardCharsets.UTF_8));
    }
}
