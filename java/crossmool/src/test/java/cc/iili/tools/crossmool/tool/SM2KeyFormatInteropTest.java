package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;
import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.util.HexUtil;
import cc.iili.tools.crossmool.util.SM2KeyUtil;

/**
 * End-to-end SM2 closed-loop and cross-language key format tests.
 * Canonical interchange format is raw SEC1 (65B 04||X||Y public / 32B scalar private);
 * X.509/PKCS#8 DER keys must also remain fully usable for backward compatibility.
 */
class SM2KeyFormatInteropTest {

    private static final String MSG = "Hello, 这是跨语言国密互通性测试数据";
    // Authoritative Crossmool 8-language interop vectors (raw key format)
    private static final String ENC_PRIV = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03";
    private static final String ENC_PUB = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356";
    private static final String SIGN_PRIV = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
    private static final String SIGN_PUB = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";

    @Test
    void testGenerateKeyPairHexProducesCanonicalRawKeys() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        assertEquals(130, kp.getPublicKey().length(), "raw public key must be 130 hex chars (04||X||Y)");
        assertTrue(kp.getPublicKey().startsWith("04"), "raw public key must be uncompressed SEC1");
        assertEquals(64, kp.getPrivateKey().length(), "raw private key must be 64 hex chars (32-byte scalar)");

        String sig = SM2Util.signToHex(MSG, kp.getPrivateKey());
        assertTrue(SM2Util.verify(MSG, kp.getPublicKey(), sig), "raw keygen -> signToHex -> verify closed loop");
        String ct = SM2Util.encrypt(MSG, kp.getPublicKey());
        assertEquals(MSG, SM2Util.decrypt(ct, kp.getPrivateKey()), "raw keygen -> encrypt -> decrypt closed loop");
    }

    @Test
    void testGenerateKeyPairBase64ProducesCanonicalRawKeys() {
        SerialKeyPair kp = SM2Util.generateKeyPairBase64();
        assertEquals(65, Base64.getDecoder().decode(kp.getPublicKey()).length);
        assertEquals(32, Base64.getDecoder().decode(kp.getPrivateKey()).length);

        String sig = SM2Util.signToBase64(MSG, kp.getPrivateKey());
        assertTrue(SM2Util.verify(MSG, kp.getPublicKey(), sig));
        String ct = SM2Util.encryptToBase64(MSG, kp.getPublicKey());
        assertEquals(MSG, SM2Util.decrypt(ct, kp.getPrivateKey()));
    }

    @Test
    void testDerKeyPairBackwardCompatible() {
        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        assertTrue(der.getPublicKey().startsWith("3059"), "DER X.509 public key prefix");
        assertTrue(der.getPrivateKey().startsWith("30"), "DER PKCS#8 private key prefix");

        String sig = SM2Util.signToHex(MSG, der.getPrivateKey());
        assertTrue(SM2Util.verify(MSG, der.getPublicKey(), sig), "DER keygen -> signToHex -> verify closed loop");
        String ct = SM2Util.encrypt(MSG, der.getPublicKey());
        assertEquals(MSG, SM2Util.decrypt(ct, der.getPrivateKey()), "DER keygen -> encrypt -> decrypt closed loop");

        SerialKeyPair derB64 = SM2Util.generateKeyPairDerBase64();
        assertTrue(SM2Util.verify(MSG, derB64.getPublicKey(), SM2Util.signToBase64(MSG, derB64.getPrivateKey())));
    }

    @Test
    void testMixedRawAndDerKeys() {
        SerialKeyPair raw = SM2Util.generateKeyPairHex();
        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        // Re-derive the raw representation of the DER pair to check key equivalence
        byte[] derPubRaw = SM2KeyUtil.publicKeyToRawBytes(
                SM2KeyUtil.convertX509BytesToECPublicKeyParameters(HexUtil.decodeHexStr(der.getPublicKey())));
        byte[] derPrivRaw = SM2KeyUtil.privateKeyToRawBytes(
                SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(HexUtil.decodeHexStr(der.getPrivateKey())));
        assertEquals(65, derPubRaw.length);
        assertEquals(32, derPrivRaw.length);

        // Sign with DER private key, verify with raw public key of the same pair
        String sigDerPriv = SM2Util.signToHex(MSG, der.getPrivateKey());
        assertTrue(SM2Util.verify(MSG, HexUtil.encodeHexStr(derPubRaw), sigDerPriv));
        // Sign with raw private key, verify with DER public key of the same pair
        String sigRawPriv = SM2Util.signToHex(MSG, HexUtil.encodeHexStr(derPrivRaw));
        assertTrue(SM2Util.verify(MSG, der.getPublicKey(), sigRawPriv));
        // Cross-pair negative check
        assertFalse(SM2Util.verify(MSG, raw.getPublicKey(), sigDerPriv));
    }

    @Test
    void testAuthoritativeInteropRawVectorsFullLoop() {
        String cipher = SM2Util.encrypt(MSG, ENC_PUB);
        assertEquals(MSG, SM2Util.decrypt(cipher, ENC_PRIV), "raw interop vector encrypt/decrypt");

        String sig = SM2Util.signToHex(MSG, SIGN_PRIV);
        assertTrue(SM2Util.verify(MSG, SIGN_PUB, sig), "raw interop vector sign/verify");

        CiphertextSignaturePair pair = SM2Util.encryptSign(MSG, ENC_PUB, SIGN_PRIV);
        assertEquals(MSG, SM2Util.verifyDecrypt(pair, SIGN_PUB, ENC_PRIV), "raw interop vector encryptSign/verifyDecrypt");
    }

    @Test
    void testPemKeyInputAccepted() {
        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        String pubPem = SM2Util.exportPublicKeyPem(HexUtil.decodeHexStr(der.getPublicKey()));
        String privPem = SM2Util.exportPrivateKeyPem(HexUtil.decodeHexStr(der.getPrivateKey()));
        String sig = SM2Util.signToHex(MSG, privPem);
        assertTrue(SM2Util.verify(MSG, pubPem, sig), "PEM private key -> PEM public key closed loop");
    }

    @Test
    void testInvalidKeyFormatsRejected() {
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex(MSG, "0011"));
        assertThrows(RuntimeException.class, () -> SM2Util.verify(MSG, "00", "00"));
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex(MSG,
                "0000000000000000000000000000000000000000000000000000000000000000"), "zero scalar must be rejected");
        assertThrows(RuntimeException.class, () -> SM2Util.encrypt(MSG,
                "04" + "00".repeat(64)), "off-curve point must be rejected");
    }

    @Test
    void testCompressedRawPublicKeyAccepted() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        byte[] rawPub = HexUtil.decodeHexStr(kp.getPublicKey());
        byte[] compressed = SM2KeyUtil.convertX509BytesToECPublicKeyParameters(rawPub)
                .getQ().normalize().getEncoded(true);
        assertEquals(33, compressed.length);
        String sig = SM2Util.signToHex(MSG, kp.getPrivateKey());
        assertTrue(SM2Util.verify(MSG, HexUtil.encodeHexStr(compressed), sig), "compressed SEC1 public key verification");
    }

    @Test
    void testHmacAndGcmClosedLoopForAppUsage() {
        byte[] hmacKey = HexUtil.decodeHexStr("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        byte[] tag = SM3Util.hmac(MSG.getBytes(StandardCharsets.UTF_8), hmacKey);
        assertEquals(32, tag.length);
        assertTrue(SM3Util.hmacVerify(MSG, HexUtil.encodeHexStr(hmacKey), HexUtil.encodeHexStr(tag)));

        byte[] sm4Key = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
        String ct = SM4Util.encryptGcmJca(MSG, sm4Key);
        assertEquals(MSG, SM4Util.decryptGcmJca(ct, sm4Key), "SM4-GCM JCA closed loop");
    }
}
