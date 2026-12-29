package cc.iili.tools.crossmool.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.constant.SM2Constant;

/**
 * Negative-path contract of {@link SM2KeyUtil}:
 * a DER key on another EC curve must be rejected instead of silently re-interpreted as SM2,
 * and an over-long private scalar must be rejected instead of silently truncated.
 */
class SM2KeyUtilTest {

    @BeforeAll
    static void registerBc() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static KeyPair generateNonSm2KeyPair(String curveName) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        generator.initialize(new ECGenParameterSpec(curveName));
        return generator.generateKeyPair();
    }

    @Test
    void x509DerPublicKeyWithWrongCurveOidIsRejected() throws Exception {
        for (String curveName : new String[] { "secp256r1", "secp384r1" }) {
            byte[] derPublic = generateNonSm2KeyPair(curveName).getPublic().getEncoded();
            assertEquals(0x30, derPublic[0] & 0xFF, "precondition: X.509 DER SEQUENCE");

            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> SM2KeyUtil.normalizePublicKeyBytes(derPublic),
                    "X.509 DER on curve " + curveName + " must not be accepted as an SM2 key");
            assertTrue(error.getMessage().contains(SM2Constant.CURVE_OID_SM2),
                    "rejection must name the expected SM2 OID, got: " + error.getMessage());

            // The same bytes must also be rejected by the direct DER entry points.
            assertThrows(IllegalArgumentException.class,
                    () -> SM2KeyUtil.convertX509BytesToECPublicKeyParameters(derPublic));
            assertThrows(IllegalArgumentException.class, () -> SM2KeyUtil.parsePublicKeyParameters(derPublic));
        }
    }

    /**
     * The rejection message must report the OID that was actually found, otherwise a caller
     * cannot tell a wrong-curve key from a malformed one.
     */
    @Test
    void wrongCurveRejectionReportsTheActualOid() throws Exception {
        byte[] derPublic = generateNonSm2KeyPair("secp256r1").getPublic().getEncoded();
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.normalizePublicKeyBytes(derPublic));
        assertTrue(error.getMessage().contains("1.2.840.10045.3.1.7"),
                "rejection must report the actual (non-SM2) OID, got: " + error.getMessage());
    }

    /**
     * BouncyCastle's SubjectPublicKeyInfo/PrivateKeyInfo factories emit explicit domain
     * parameters instead of the named-curve OID. Such keys carry a valid SM2 point/scalar but no
     * interoperable curve identifier, so 1.5.0 policy is: rejected by default, accepted only when
     * the caller explicitly vouches for the encoding.
     */
    @Test
    void explicitParameterDerIsRejectedByDefaultAndAcceptedOnOptIn() throws Exception {
        KeyPair keyPair = generateNonSm2KeyPair(SM2Constant.CURVE_NAME_SM2);
        byte[] derPublic = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                SM2KeyUtil.parsePublicKeyParameters(keyPair.getPublic().getEncoded())).getEncoded();
        byte[] derPrivate = PrivateKeyInfoFactory.createPrivateKeyInfo(
                SM2KeyUtil.parsePrivateKeyParameters(keyPair.getPrivate().getEncoded())).getEncoded();

        IllegalArgumentException publicError = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.normalizePublicKeyBytes(derPublic),
                "explicit-parameter DER must be rejected unless the caller opts in");
        assertTrue(publicError.getMessage().contains("allowExplicitParams"),
                "rejection must document the opt-in, got: " + publicError.getMessage());
        assertThrows(IllegalArgumentException.class, () -> SM2KeyUtil.parsePublicKeyParameters(derPublic));
        assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.convertX509BytesToPublicKey(derPublic));
        assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(derPrivate));

        assertEquals(65, SM2KeyUtil.normalizePublicKeyBytes(derPublic, true).length);
        assertEquals(32, SM2KeyUtil.normalizePrivateKeyBytes(derPrivate, true).length);
        assertArrayEquals(SM2KeyUtil.normalizePublicKeyBytes(keyPair.getPublic().getEncoded()),
                SM2KeyUtil.normalizePublicKeyBytes(derPublic, true),
                "the opt-in path must yield the same point as the named-curve encoding");
        assertArrayEquals(SM2KeyUtil.normalizePrivateKeyBytes(keyPair.getPrivate().getEncoded()),
                SM2KeyUtil.normalizePrivateKeyBytes(derPrivate, true));
    }

    @Test
    void pkcs8DerPrivateKeyWithWrongCurveOidIsRejected() throws Exception {
        for (String curveName : new String[] { "secp256r1", "secp384r1" }) {
            byte[] derPrivate = generateNonSm2KeyPair(curveName).getPrivate().getEncoded();
            assertEquals(0x30, derPrivate[0] & 0xFF, "precondition: PKCS#8 DER SEQUENCE");

            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> SM2KeyUtil.normalizePrivateKeyBytes(derPrivate),
                    "PKCS#8 DER on curve " + curveName + " must not be accepted as an SM2 key");
            assertTrue(error.getMessage().contains(SM2Constant.CURVE_OID_SM2),
                    "rejection must name the expected SM2 OID, got: " + error.getMessage());

            assertThrows(IllegalArgumentException.class,
                    () -> SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(derPrivate));
            assertThrows(IllegalArgumentException.class, () -> SM2KeyUtil.parsePrivateKeyParameters(derPrivate));
        }
    }

    @Test
    void sm2DerKeyStillAcceptedAfterCurveValidation() throws Exception {
        // Positive control: a genuine SM2 key pair produced by BouncyCastle must pass the OID check.
        KeyPair keyPair = generateNonSm2KeyPair(SM2Constant.CURVE_NAME_SM2);
        byte[] derPublic = keyPair.getPublic().getEncoded();
        byte[] derPrivate = keyPair.getPrivate().getEncoded();
        assertEquals(65, SM2KeyUtil.normalizePublicKeyBytes(derPublic).length);
        assertEquals(32, SM2KeyUtil.normalizePrivateKeyBytes(derPrivate).length);
    }

    @Test
    void privateScalarLongerThan32BytesIsRejectedInsteadOfTruncated() {
        ECDomainParameters domain = SM2KeyUtil.getECDomainParameters();
        // 33 significant bytes: no truncation may silently turn this into a different key.
        // ECPrivateKeyParameters' own constructor already enforces d in [1, n-1], which is at most
        // 33 bytes including the BigInteger sign byte; the guard in privateKeyToRawBytes is
        // defense in depth, so exercise it through the getD() accessor it actually consumes.
        final byte[] wide = new byte[33];
        wide[0] = 0x01; // 33 significant bytes, no sign byte involved
        final BigInteger tooLong = new BigInteger(1, wide);
        ECPrivateKeyParameters params = new ECPrivateKeyParameters(BigInteger.ONE, domain) {
            @Override
            public BigInteger getD() {
                return tooLong;
            }
        };
        assertEquals(33, params.getD().toByteArray().length, "precondition: scalar longer than 32 bytes");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.privateKeyToRawBytes(params));
        assertTrue(error.getMessage().contains("refusing to truncate"), error.getMessage());
    }

    /**
     * A 32-byte scalar with the top bit set encodes to 33 bytes via BigInteger.toByteArray()
     * (one leading 0x00 sign byte). That leading sign byte is not truncation and must still export.
     */
    @Test
    void thirtyTwoByteScalarWithLeadingSignByteIsExported() {
        byte[] scalar = new byte[32];
        Arrays.fill(scalar, (byte) 0x80);
        BigInteger d = new BigInteger(1, scalar);
        assertEquals(33, d.toByteArray().length, "precondition: BigInteger adds a 0x00 sign byte");

        ECPrivateKeyParameters params = new ECPrivateKeyParameters(d, SM2KeyUtil.getECDomainParameters());
        assertArrayEquals(scalar, SM2KeyUtil.privateKeyToRawBytes(params));
    }

    /**
     * 合法私钥标量范围是 1 <= d <= n-2。上限有密码学原因：SM2 签名要用 (1+d)^-1 mod n，
     * d = n-1 时 1+d ≡ 0 (mod n) 没有逆元，密钥根本签不了名，必须在入口拒绝
     * （而不是在签名计算里抛 ArithmeticException: BigInteger not invertible）。
     */
    @Test
    void privateScalarNMinusOneIsRejected() {
        BigInteger n = SM2KeyUtil.getECDomainParameters().getN();
        byte[] nMinusOne = toFixed32(n.subtract(BigInteger.TWO).add(BigInteger.ONE));

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.convertRawBytesToECPrivateKeyParameters(nMinusOne));
        assertTrue(error.getMessage().contains("[1, n-2]"), error.getMessage());

        IllegalArgumentException nError = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.convertRawBytesToECPrivateKeyParameters(toFixed32(n)));
        assertTrue(nError.getMessage().contains("[1, n-2]"), nError.getMessage());

        IllegalArgumentException zeroError = assertThrows(IllegalArgumentException.class,
                () -> SM2KeyUtil.convertRawBytesToECPrivateKeyParameters(new byte[32]));
        assertTrue(zeroError.getMessage().contains("[1, n-2]"), zeroError.getMessage());
    }

    /** d = 1 与 d = n-2 是合法端点，必须照常接受。 */
    @Test
    void privateScalarEndpointsAreAccepted() {
        BigInteger n = SM2KeyUtil.getECDomainParameters().getN();
        assertEquals(BigInteger.ONE,
                SM2KeyUtil.convertRawBytesToECPrivateKeyParameters(toFixed32(BigInteger.ONE)).getD());
        assertEquals(n.subtract(BigInteger.TWO),
                SM2KeyUtil.convertRawBytesToECPrivateKeyParameters(
                        toFixed32(n.subtract(BigInteger.TWO))).getD());
    }

    private static byte[] toFixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

}