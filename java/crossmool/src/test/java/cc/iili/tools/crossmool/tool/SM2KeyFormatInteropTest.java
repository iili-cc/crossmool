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

        String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, sig), "raw keygen -> signToHex -> verify closed loop");
        String ct = SM2Util.encrypt(kp.getPublicKey(), MSG);
        assertEquals(MSG, SM2Util.decrypt(kp.getPrivateKey(), ct), "raw keygen -> encrypt -> decrypt closed loop");
    }

    @Test
    void testGenerateKeyPairBase64ProducesCanonicalRawKeys() {
        SerialKeyPair kp = SM2Util.generateKeyPairBase64();
        assertEquals(65, Base64.getDecoder().decode(kp.getPublicKey()).length);
        assertEquals(32, Base64.getDecoder().decode(kp.getPrivateKey()).length);

        String sig = SM2Util.signToBase64(kp.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, sig));
        String ct = SM2Util.encryptToBase64(kp.getPublicKey(), MSG);
        assertEquals(MSG, SM2Util.decrypt(kp.getPrivateKey(), ct));
    }

    @Test
    void testDerKeyPairBackwardCompatible() {
        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        assertTrue(der.getPublicKey().startsWith("3059"), "DER X.509 public key prefix");
        assertTrue(der.getPrivateKey().startsWith("30"), "DER PKCS#8 private key prefix");

        String sig = SM2Util.signToHex(der.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(der.getPublicKey(), MSG, sig), "DER keygen -> signToHex -> verify closed loop");
        String ct = SM2Util.encrypt(der.getPublicKey(), MSG);
        assertEquals(MSG, SM2Util.decrypt(der.getPrivateKey(), ct), "DER keygen -> encrypt -> decrypt closed loop");

        SerialKeyPair derB64 = SM2Util.generateKeyPairDerBase64();
        assertTrue(SM2Util.verify(derB64.getPublicKey(), MSG, SM2Util.signToBase64(derB64.getPrivateKey(), MSG)));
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
        String sigDerPriv = SM2Util.signToHex(der.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(HexUtil.encodeHexStr(derPubRaw), MSG, sigDerPriv));
        // Sign with raw private key, verify with DER public key of the same pair
        String sigRawPriv = SM2Util.signToHex(HexUtil.encodeHexStr(derPrivRaw), MSG);
        assertTrue(SM2Util.verify(der.getPublicKey(), MSG, sigRawPriv));
        // Cross-pair negative check
        assertFalse(SM2Util.verify(raw.getPublicKey(), MSG, sigDerPriv));
    }

    @Test
    void testAuthoritativeInteropRawVectorsFullLoop() {
        String cipher = SM2Util.encrypt(ENC_PUB, MSG);
        assertEquals(MSG, SM2Util.decrypt(ENC_PRIV, cipher), "raw interop vector encrypt/decrypt");

        String sig = SM2Util.signToHex(SIGN_PRIV, MSG);
        assertTrue(SM2Util.verify(SIGN_PUB, MSG, sig), "raw interop vector sign/verify");

        CiphertextSignaturePair pair = SM2Util.encryptSign(ENC_PUB, SIGN_PRIV, MSG);
        assertEquals(MSG, SM2Util.verifyDecrypt(SIGN_PUB, ENC_PRIV, pair), "raw interop vector encryptSign/verifyDecrypt");
    }

    @Test
    void testPemKeyInputAccepted() {
        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        String pubPem = SM2Util.exportPublicKeyPem(HexUtil.decodeHexStr(der.getPublicKey()));
        String privPem = SM2Util.exportPrivateKeyPem(HexUtil.decodeHexStr(der.getPrivateKey()));
        String sig = SM2Util.signToHex(privPem, MSG);
        assertTrue(SM2Util.verify(pubPem, MSG, sig), "PEM private key -> PEM public key closed loop");
    }

    @Test
    void testInvalidKeyFormatsRejected() {
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex("0011", MSG));
        assertThrows(RuntimeException.class, () -> SM2Util.verify("00", MSG, "00"));
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex(
                "0000000000000000000000000000000000000000000000000000000000000000", MSG), "zero scalar must be rejected");
        assertThrows(RuntimeException.class, () -> SM2Util.encrypt(
                "04" + "00".repeat(64), MSG), "off-curve point must be rejected");
    }

    @Test
    void testCompressedRawPublicKeyAccepted() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        byte[] rawPub = HexUtil.decodeHexStr(kp.getPublicKey());
        byte[] compressed = SM2KeyUtil.convertX509BytesToECPublicKeyParameters(rawPub)
                .getQ().normalize().getEncoded(true);
        assertEquals(33, compressed.length);
        String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(HexUtil.encodeHexStr(compressed), MSG, sig), "compressed SEC1 public key verification");
    }

    @Test
    void testHmacAndGcmClosedLoopForAppUsage() {
        byte[] hmacKey = HexUtil.decodeHexStr("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        byte[] tag = SM3Util.hmac(hmacKey, MSG.getBytes(StandardCharsets.UTF_8));
        assertEquals(32, tag.length);
        assertTrue(SM3Util.hmacVerify(HexUtil.encodeHexStr(hmacKey), MSG, HexUtil.encodeHexStr(tag)));

        byte[] sm4Key = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
        String ct = SM4Util.encryptGcmJca(sm4Key, MSG);
        assertEquals(MSG, SM4Util.decryptGcmJca(sm4Key, ct), "SM4-GCM JCA closed loop");
    }
}
