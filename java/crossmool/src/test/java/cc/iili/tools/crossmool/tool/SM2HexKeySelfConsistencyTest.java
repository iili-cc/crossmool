package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.util.HexUtil;
import cc.iili.tools.crossmool.util.SM2KeyUtil;

/**
 * Self-consistency of keys produced by {@link SM2Util#generateKeyPairHex()}.
 *
 * <p>Regression guard for the library-internal defect where a raw 32-byte private scalar whose
 * first byte happens to be 0x30 (the ASN.1 SEQUENCE tag) was misclassified as PKCS#8 DER and
 * rejected by {@code signToHex}/{@code verify}/{@code encrypt}/{@code decrypt}.
 * The defect hit roughly 1 in 256 freshly generated key pairs.
 */
class SM2HexKeySelfConsistencyTest {

    private static final String MSG = "Crossmool SM2 hex key self-consistency 国密互通验证";

    @Test
    void generatedHexKeyPairSignsAndVerifies() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, sig), "generated hex key pair must sign+verify");
    }

    /**
     * Repeated generation covers the probabilistic 1/256 branch of the old defect:
     * with the bug present this test fails within a few hundred rounds.
     */
    @Test
    void repeatedGeneratedKeyPairsStaySelfConsistent() {
        for (int i = 0; i < 300; i++) {
            SerialKeyPair kp = SM2Util.generateKeyPairHex();
            String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);
            assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, sig), "sign/verify failed at round " + i);
            String ct = SM2Util.encrypt(kp.getPublicKey(), MSG);
            assertEquals(MSG, SM2Util.decrypt(kp.getPrivateKey(), ct), "encrypt/decrypt failed at round " + i);
        }
    }

    /**
     * Deterministic reproduction of the leading-0x30 scalar branch. The raw scalar is a valid
     * output shape of generateKeyPairHex(), so it must be accepted by every SM2 operation.
     */
    @Test
    void rawPrivateScalarStartingWithSequenceTagByteIsAccepted() {
        ECDomainParameters domain = SM2KeyUtil.getECDomainParameters();
        SecureRandom random = new SecureRandom();
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        raw[0] = (byte) 0x30;
        BigInteger d = new BigInteger(1, raw);
        assertTrue(d.signum() > 0 && d.compareTo(domain.getN()) < 0);

        ECPrivateKeyParameters priv = new ECPrivateKeyParameters(d, domain);
        ECPoint q = domain.getG().multiply(d).normalize();
        ECPublicKeyParameters pub = new ECPublicKeyParameters(q, domain);
        String privHex = HexUtil.encodeHexStr(SM2KeyUtil.privateKeyToRawBytes(priv));
        String pubHex = HexUtil.encodeHexStr(SM2KeyUtil.publicKeyToRawBytes(pub));
        assertTrue(privHex.startsWith("30"), "precondition: raw scalar starts with 0x30");

        String sig = SM2Util.signToHex(privHex, MSG);
        assertTrue(SM2Util.verify(pubHex, MSG, sig), "0x30-leading raw scalar must sign+verify");
        String ct = SM2Util.encrypt(pubHex, MSG);
        assertEquals(MSG, SM2Util.decrypt(privHex, ct), "0x30-leading raw scalar must decrypt");
    }

    @Test
    void tamperedSignatureOrContentFailsVerification() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, sig));

        byte[] sigBytes = HexUtil.decodeHexStr(sig);
        sigBytes[sigBytes.length / 2] ^= 0x01;
        assertFalse(SM2Util.verify(kp.getPublicKey(), MSG, HexUtil.encodeHexStr(sigBytes)),
                "signature with one flipped byte must not verify");

        assertFalse(SM2Util.verify(kp.getPublicKey(), MSG + "x", sig),
                "tampered content must not verify");
    }

    @Test
    void encryptionRoundTripsAndTamperedCiphertextFails() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        String cipherHex = SM2Util.encrypt(kp.getPublicKey(), MSG);
        assertEquals(MSG, SM2Util.decrypt(kp.getPrivateKey(), cipherHex));

        byte[] cipherBytes = HexUtil.decodeHexStr(cipherHex);
        cipherBytes[cipherBytes.length - 1] ^= 0x01;
        assertThrows(RuntimeException.class,
                () -> SM2Util.decrypt(kp.getPrivateKey(), HexUtil.encodeHexStr(cipherBytes)),
                "tampered ciphertext must fail (C3 integrity check)");
    }

    @Test
    void derAndRawFormsOfTheSameKeyAreInterchangeable() throws Exception {
        SerialKeyPair raw = SM2Util.generateKeyPairHex();
        // Derive DER encodings of the very same key material.
        byte[] derPub = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                SM2KeyUtil.parsePublicKeyParameters(raw.getPublicKey())).getEncoded();
        byte[] derPriv = PrivateKeyInfoFactory.createPrivateKeyInfo(
                SM2KeyUtil.parsePrivateKeyParameters(raw.getPrivateKey())).getEncoded();
        String explicitPubHex = HexUtil.encodeHexStr(derPub);
        String explicitPrivHex = HexUtil.encodeHexStr(derPriv);
        assertTrue(explicitPubHex.startsWith("30"), "X.509 SubjectPublicKeyInfo DER starts with SEQUENCE");
        assertTrue(explicitPrivHex.startsWith("30"), "PKCS#8 PrivateKeyInfo prefix");

        // BouncyCastle's DER factories emit explicit EC parameters (no named-curve OID), which
        // 1.5.0 rejects by default; this test deliberately opts in because the key material is
        // known to come from the SM2 domain parameters above.
        assertThrows(IllegalArgumentException.class, () -> SM2KeyUtil.normalizePublicKeyBytes(derPub),
                "explicit-parameter DER must be rejected by default");
        assertThrows(IllegalArgumentException.class, () -> SM2KeyUtil.normalizePrivateKeyBytes(derPriv),
                "explicit-parameter DER must be rejected by default");

        assertArrayEquals(HexUtil.decodeHexStr(raw.getPublicKey()),
                SM2KeyUtil.normalizePublicKeyBytes(derPub, true),
                "DER public key must normalize to the raw 65-byte point");
        assertArrayEquals(HexUtil.decodeHexStr(raw.getPrivateKey()),
                SM2KeyUtil.normalizePrivateKeyBytes(derPriv, true),
                "PKCS#8 private key must normalize to the raw 32-byte scalar");

        // Public API entry points apply the default policy, so the explicit-parameter DER above
        // must not reach an SM2 operation; a named-curve DER pair is used for the cross-form checks.
        assertThrows(IllegalArgumentException.class, () -> SM2Util.signToHex(explicitPrivHex, MSG),
                "SM2Util must refuse explicit-parameter DER by default");
        assertThrows(IllegalArgumentException.class, () -> SM2Util.encrypt(explicitPubHex, MSG),
                "SM2Util must refuse explicit-parameter DER by default");

        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        String derPubHex = der.getPublicKey();
        String derPrivHex = der.getPrivateKey();

        // Raw private key -> DER public key, and vice versa.
        String sigFromRawPriv = SM2Util.signToHex(der.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(derPubHex, MSG, sigFromRawPriv));
        String sigFromDerPriv = SM2Util.signToHex(derPrivHex, MSG);
        assertTrue(SM2Util.verify(der.getPublicKey(), MSG, sigFromDerPriv));

        // Both key representations drive the same encrypt/decrypt algorithm.
        assertEquals(MSG, SM2Util.decrypt(der.getPrivateKey(), SM2Util.encrypt(derPubHex, MSG)));
        assertEquals(MSG, SM2Util.decrypt(derPrivHex, SM2Util.encrypt(der.getPublicKey(), MSG)));

        // Cross-pair must still fail.
        assertFalse(SM2Util.verify(SM2Util.generateKeyPairHex().getPublicKey(), MSG, sigFromRawPriv));
    }

    @Test
    void unprefixedAndBase64FormsAreAccepted() {
        SerialKeyPair kp = SM2Util.generateKeyPairHex();
        String sig = SM2Util.signToHex(kp.getPrivateKey(), MSG);

        String unprefixedPub = kp.getPublicKey().substring(2); // X||Y, 128 hex chars
        assertEquals(128, unprefixedPub.length());
        assertTrue(SM2Util.verify(unprefixedPub, MSG, sig), "unprefixed 64-byte point must verify");

        SerialKeyPair rawB64 = SM2Util.generateKeyPairBase64();
        String sigB64 = SM2Util.signToBase64(rawB64.getPrivateKey(), MSG);
        assertTrue(SM2Util.verify(rawB64.getPublicKey(), MSG, sigB64), "raw Base64 keys must verify");
        assertEquals(MSG, SM2Util.decrypt(rawB64.getPrivateKey(), SM2Util.encryptToBase64(rawB64.getPublicKey(), MSG)));
        // Raw private key supplied as Base64 while the public key is supplied as Hex.
        assertTrue(SM2Util.verify(kp.getPublicKey(), MSG, SM2Util.signToHex(
                Base64.getEncoder().encodeToString(HexUtil.decodeHexStr(kp.getPrivateKey())), MSG)));

        SerialKeyPair der = SM2Util.generateKeyPairDerHex();
        String pubPem = SM2Util.exportPublicKeyPem(HexUtil.decodeHexStr(der.getPublicKey()));
        String privPem = SM2Util.exportPrivateKeyPem(HexUtil.decodeHexStr(der.getPrivateKey()));
        assertTrue(SM2Util.verify(pubPem, MSG, SM2Util.signToHex(privPem, MSG)), "PEM keys must verify");
    }

    @Test
    void invalidRawKeysAreStillRejected() {
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex(
                "0000000000000000000000000000000000000000000000000000000000000000", MSG));
        assertThrows(RuntimeException.class, () -> SM2Util.encrypt("04" + "00".repeat(64), MSG));
        assertThrows(RuntimeException.class, () -> SM2Util.signToHex("0011", MSG));
        assertThrows(RuntimeException.class, () -> SM2Util.verify("00", MSG, "00"));
        assertThrows(RuntimeException.class, () -> SM2Util.decrypt("00", "0011"));
    }
}