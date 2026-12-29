package cc.iili.tools.crossmool.util;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.jce.interfaces.ECPrivateKey;
import org.bouncycastle.jce.interfaces.ECPublicKey;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

import cc.iili.tools.crossmool.constant.SM2Constant;

/**
 * SM2 key format conversion utilities.
 *
 * <p>Industry best practice for cross-language SM2 keys: accept both raw SEC1 keys
 * (canonical interchange format) and ASN.1 DER keys (X.509 SubjectPublicKeyInfo /
 * PKCS#8 PrivateKeyInfo) on input, and emit canonical raw keys on key generation.
 * This makes keys produced by any Crossmool language usable by every other one.
 */
public class SM2KeyUtil {

    /** Uncompressed SEC1 public key: 0x04 || X(32) || Y(32). */
    public static final int RAW_PUBLIC_KEY_LENGTH = 65;
    /** Unprefixed raw public key coordinates: X(32) || Y(32). */
    public static final int RAW_PUBLIC_KEY_COORDINATE_LENGTH = 64;
    /** Compressed SEC1 public key: 0x02/0x03 || X(32). */
    public static final int RAW_COMPRESSED_PUBLIC_KEY_LENGTH = 33;
    /** Raw private scalar: 32 bytes, big-endian, in [1, n-1]. */
    public static final int RAW_PRIVATE_KEY_LENGTH = 32;

    /**
     * for the SM2 curve, the parameters are fixed.
     * @return
     */
    public static final ECDomainParameters getECDomainParameters() {
        X9ECParameters x9ecParameters = GMNamedCurves.getByName(SM2Constant.CURVE_NAME_SM2);
        return new ECDomainParameters(x9ecParameters);
    }

    public static KeyFactory getKeyFactory() {
        try {
            return KeyFactory.getInstance("EC", "BC");
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            // No console output from library code: the cause travels with the exception.
            throw new IllegalStateException("Get KeyFactory instance failed.", e);
        }
    }

    /**
     * Convert a key string to bytes. Supports PEM, Hex and Base64.
     * PEM takes precedence, then Hex (strict even-length hex digits), then Base64
     * (standard or URL-safe alphabet, padding optional).
     * @param keyStr, PEM / Hex / Base64 encoded key
     * @return decoded bytes
     */
    public static byte[] convertStringToBytes(String keyStr) {
        if (keyStr == null || keyStr.trim().isEmpty()) {
            throw new IllegalArgumentException("The keyStr must not be null.");
        }
        keyStr = keyStr.trim();
        if (keyStr.contains("-----BEGIN")) {
            return decodePemBody(keyStr);
        }
        if (HexUtil.isHexString(keyStr)) {
            return HexUtil.decodeHexStr(keyStr);
        }
        return Base64Util.decodeBase64Str(keyStr);
    }

    private static byte[] decodePemBody(String pem) {
        int begin = pem.indexOf("-----BEGIN");
        int beginEnd = pem.indexOf("-----", begin + 10);
        int end = pem.indexOf("-----END");
        if (beginEnd == -1 || end == -1 || end <= beginEnd) {
            throw new IllegalArgumentException("Invalid PEM key: missing boundaries");
        }
        String body = pem.substring(beginEnd + 5, end).replaceAll("\\s", "");
        return Base64Util.decodeBase64Str(body);
    }

    /**
     * True if the bytes are a raw SM2 public key: uncompressed (65B 0x04||X||Y),
     * compressed (33B 0x02/0x03||X) or unprefixed coordinates (64B X||Y).
     *
     * <p>Length decides the branch on purpose. A raw point coordinate may start with any
     * byte value (including 0x04 or 0x30), so tag/prefix heuristics must never disqualify
     * a 64-byte point.
     */
    public static boolean isRawPublicKey(byte[] bytes) {
        if (bytes == null) {
            return false;
        }
        return (bytes.length == RAW_PUBLIC_KEY_LENGTH && bytes[0] == 0x04)
                || (bytes.length == RAW_COMPRESSED_PUBLIC_KEY_LENGTH && (bytes[0] == 0x02 || bytes[0] == 0x03))
                || bytes.length == RAW_PUBLIC_KEY_COORDINATE_LENGTH;
    }

    /**
     * True if the bytes are a raw 32-byte SM2 private scalar.
     *
     * <p>Length is the only discriminator: a raw scalar is exactly 32 bytes, while a PKCS#8
     * PrivateKeyInfo is far longer. The scalar's first byte may legitimately be 0x30 (the DER
     * SEQUENCE tag), so it must NOT be used to tell raw and DER apart.
     */
    public static boolean isRawPrivateKey(byte[] bytes) {
        return bytes != null && bytes.length == RAW_PRIVATE_KEY_LENGTH;
    }

    /**
     * Convert a raw SM2 public key (65B uncompressed / 33B compressed / 64B X||Y coordinates)
     * to BC parameters. The point is decoded against the SM2 curve and validated to be
     * on-curve and non-infinity.
     */
    public static ECPublicKeyParameters convertRawBytesToECPublicKeyParameters(byte[] rawPublicKey) {
        if (!isRawPublicKey(rawPublicKey)) {
            throw new IllegalArgumentException("Invalid raw SM2 public key: expected 65-byte 0x04||X||Y, 64-byte X||Y or 33-byte compressed point");
        }
        byte[] pointBytes = rawPublicKey;
        if (rawPublicKey.length == RAW_PUBLIC_KEY_COORDINATE_LENGTH) {
            // Unprefixed X||Y: restore the SEC1 uncompressed marker.
            pointBytes = new byte[RAW_PUBLIC_KEY_LENGTH];
            pointBytes[0] = 0x04;
            System.arraycopy(rawPublicKey, 0, pointBytes, 1, RAW_PUBLIC_KEY_COORDINATE_LENGTH);
        }
        ECDomainParameters domainParameters = getECDomainParameters();
        ECPoint point;
        try {
            point = domainParameters.getCurve().decodePoint(pointBytes);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid SM2 public key point encoding", e);
        }
        if (point == null || point.isInfinity() || !point.isValid()) {
            throw new IllegalArgumentException("Invalid SM2 public key point: not on curve");
        }
        return new ECPublicKeyParameters(point.normalize(), domainParameters);
    }

    /**
     * Convert a raw 32-byte SM2 private scalar to BC parameters.
     * Validates that the scalar lies in [1, n-2] (GB/T 32918.1). The upper bound is not
     * cosmetic: SM2 signing needs the inverse of (1 + d) mod n, and d = n-1 gives
     * (1 + d) ≡ 0 mod n, so such a key can never sign. It is rejected here, with a clear
     * message, instead of failing later inside the signature computation.
     */
    public static ECPrivateKeyParameters convertRawBytesToECPrivateKeyParameters(byte[] rawPrivateKey) {
        if (!isRawPrivateKey(rawPrivateKey)) {
            throw new IllegalArgumentException("Invalid raw SM2 private key: expected 32-byte scalar");
        }
        BigInteger d = new BigInteger(1, rawPrivateKey);
        BigInteger n = getECDomainParameters().getN();
        if (d.signum() <= 0 || d.compareTo(n.subtract(java.math.BigInteger.ONE)) >= 0) {
            throw new IllegalArgumentException(
                    "Invalid SM2 private scalar: out of range [1, n-2] (d = n-1 cannot produce the SM2 signature inverse of 1+d)");
        }
        return new ECPrivateKeyParameters(d, getECDomainParameters());
    }

    /**
     * Export canonical raw uncompressed public key bytes (65 bytes, 0x04||X||Y).
     */
    public static byte[] publicKeyToRawBytes(ECPublicKeyParameters params) {
        if (params == null || params.getQ() == null || params.getQ().isInfinity()) {
            throw new IllegalArgumentException("Invalid SM2 public key parameters");
        }
        return params.getQ().normalize().getEncoded(false);
    }

    /**
     * Export canonical raw private scalar bytes (32 bytes, big-endian, zero-padded).
     *
     * <p>A scalar that does not fit in 32 bytes is rejected. Silently truncating the high-order
     * bytes would turn an out-of-range scalar into a different (wrong) private key.
     * A BigInteger 33-byte encoding with a single leading 0x00 sign byte is still accepted,
     * because that is the normal representation of a 32-byte scalar whose top bit is set.
     *
     * @param params SM2 private key parameters
     * @return 32-byte big-endian scalar
     * @throws IllegalArgumentException if the scalar needs more than 32 bytes after sign-byte normalization
     */
    public static byte[] privateKeyToRawBytes(ECPrivateKeyParameters params) {
        if (params == null || params.getD() == null) {
            throw new IllegalArgumentException("Invalid SM2 private key parameters");
        }
        byte[] d = params.getD().toByteArray();
        int offset = 0;
        if (d.length > RAW_PRIVATE_KEY_LENGTH) {
            if (d.length == RAW_PRIVATE_KEY_LENGTH + 1 && d[0] == 0x00) {
                // Drop the sign byte BigInteger.toByteArray() prepends for a set top bit.
                offset = 1;
            } else {
                throw new IllegalArgumentException("SM2 private scalar exceeds " + RAW_PRIVATE_KEY_LENGTH
                        + " bytes (" + d.length + " bytes): refusing to truncate");
            }
        }
        int length = d.length - offset;
        byte[] out = new byte[RAW_PRIVATE_KEY_LENGTH];
        System.arraycopy(d, offset, out, RAW_PRIVATE_KEY_LENGTH - length, length);
        return out;
    }

    /**
     * Require that a DER AlgorithmIdentifier identifies the SM2 curve by its named-curve OID.
     *
     * <p>1.5.0 hardening: the curve must be proven to be SM2 by the named-curve OID
     * {@link SM2Constant#CURVE_OID_SM2}; anything else is rejected. A key generated on
     * prime256v1 / secp256r1, secp384r1, ... would otherwise be silently accepted and
     * afterwards used with SM2 domain parameters.
     *
     * <p>Keys carrying <em>explicit</em> curve parameters (no OID) are rejected by default,
     * because their curve identity cannot be established from the encoding alone. BouncyCastle
     * itself emits that form when a SubjectPublicKeyInfo / PrivateKeyInfo is built from
     * in-memory domain parameters, so an explicit opt-in overload is available: callers that
     * know the key was produced from the SM2 domain parameters may pass
     * {@code allowExplicitParams = true}; the explicit parameters are then still required to be
     * exactly the SM2 domain.
     *
     * @param algorithmIdentifier the algorithm field of an X.509 SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo
     * @param keyKind human readable key kind used in the exception message
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     */
    private static void requireSm2Curve(AlgorithmIdentifier algorithmIdentifier, String keyKind,
            boolean allowExplicitParams) {
        if (algorithmIdentifier == null) {
            throw new IllegalArgumentException("Invalid " + keyKind + " DER: missing algorithm identifier");
        }
        ASN1ObjectIdentifier algorithm = algorithmIdentifier.getAlgorithm();
        if (algorithm == null || !X9ObjectIdentifiers.id_ecPublicKey.equals(algorithm)) {
            throw new IllegalArgumentException("Invalid " + keyKind + " DER: not an EC key, algorithm OID is "
                    + (algorithm == null ? "null" : algorithm.getId()));
        }
        ASN1Encodable parameters = algorithmIdentifier.getParameters();
        if (parameters instanceof ASN1ObjectIdentifier) {
            String curveOid = ((ASN1ObjectIdentifier) parameters).getId();
            if (!SM2Constant.CURVE_OID_SM2_ASN1.equals(parameters)) {
                throw new IllegalArgumentException("Unsupported EC curve in " + keyKind + " DER: expected SM2 OID "
                        + SM2Constant.CURVE_OID_SM2 + " but found " + curveOid);
            }
            return;
        }
        if (parameters == null) {
            throw new IllegalArgumentException("Unsupported EC curve in " + keyKind + " DER: the key has no curve "
                    + "parameters, the SM2 named-curve OID " + SM2Constant.CURVE_OID_SM2 + " is required");
        }
        if (!allowExplicitParams) {
            throw new IllegalArgumentException("Unsupported EC curve in " + keyKind + " DER: the key uses explicit "
                    + "curve parameters instead of the SM2 named-curve OID " + SM2Constant.CURVE_OID_SM2
                    + "; encode the key with the named curve, or use the allowExplicitParams=true overload only "
                    + "after verifying out of band that the parameters are the SM2 domain");
        }
        if (parameters instanceof ASN1Sequence && isSm2Domain(X9ECParameters.getInstance(parameters))) {
            return;
        }
        throw new IllegalArgumentException("Unsupported EC curve in " + keyKind + " DER: the explicit parameters are "
                + "not the SM2 domain and the SM2 named-curve OID " + SM2Constant.CURVE_OID_SM2 + " is required");
    }

    /**
     * True if the given explicit curve definition is the SM2 domain (p, a, b, G, n, h).
     */
    private static boolean isSm2Domain(X9ECParameters candidate) {
        if (candidate == null || candidate.getCurve() == null || candidate.getG() == null) {
            return false;
        }
        X9ECParameters sm2 = GMNamedCurves.getByName(SM2Constant.CURVE_NAME_SM2);
        ECCurve candidateCurve = candidate.getCurve();
        ECCurve sm2Curve = sm2.getCurve();
        if (candidate.getG().isInfinity()) {
            return false;
        }
        return candidateCurve.getField().getCharacteristic().equals(sm2Curve.getField().getCharacteristic())
                && candidateCurve.getA().toBigInteger().equals(sm2Curve.getA().toBigInteger())
                && candidateCurve.getB().toBigInteger().equals(sm2Curve.getB().toBigInteger())
                && candidate.getN().equals(sm2.getN())
                && candidate.getH().equals(sm2.getH())
                && candidate.getG().getAffineXCoord().toBigInteger().equals(sm2.getG().getAffineXCoord().toBigInteger())
                && candidate.getG().getAffineYCoord().toBigInteger().equals(sm2.getG().getAffineYCoord().toBigInteger());
    }

    /**
     * @param publicKeyBytes, X.509 DER or raw SEC1 encoded
     * @return
     * @throws IllegalArgumentException if the key is not on the SM2 named curve
     */
    public static PublicKey convertX509BytesToPublicKey(byte[] publicKeyBytes) {
        return convertX509BytesToPublicKey(publicKeyBytes, false);
    }

    /**
     * Same as {@link #convertX509BytesToPublicKey(byte[])}, with an explicit choice about keys
     * that carry explicit EC parameters instead of the SM2 named-curve OID.
     *
     * <p>WARNING: {@code allowExplicitParams = true} weakens a security check. It is only for
     * keys that are known out of band to have been produced from the SM2 domain parameters
     * (for example DER emitted by BouncyCastle from in-memory EC parameters). The explicit
     * parameters are still compared field by field against the SM2 domain, but no
     * interoperable curve identifier is present in the encoding, so a caller that cannot
     * prove the provenance of the key should keep the default ({@code false}) and re-encode
     * the key with the SM2 named-curve OID instead.
     *
     * @param publicKeyBytes X.509 SubjectPublicKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return the JCA public key
     */
    public static PublicKey convertX509BytesToPublicKey(byte[] publicKeyBytes, boolean allowExplicitParams) {
        if (publicKeyBytes == null || publicKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 public key must not be null or empty");
        }
        // Validate the curve before creating the key: the KeyFactory accepts any named EC curve.
        requireSm2Curve(SubjectPublicKeyInfo.getInstance(publicKeyBytes).getAlgorithm(), "SM2 public key",
                allowExplicitParams);
        // Create the public key from X.509 format
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = getKeyFactory();
        try {
            return keyFactory.generatePublic(keySpec);
        } catch (InvalidKeySpecException e) {
            // No console output from library code: the cause travels with the exception.
            throw new IllegalArgumentException("Convert the publicKeyBytes to java.security.PublicKey failed.", e);
        }
    }

    /**
     * Format-normalization entry for public keys: accepts canonical raw SEC1
     * (65B 0x04||X||Y, 33B compressed, 64B X||Y) and X.509 SubjectPublicKeyInfo DER,
     * and always returns the canonical raw 65-byte uncompressed form.
     *
     * <p>DER keys must carry the SM2 named-curve OID; keys with explicit curve parameters
     * are rejected. See {@link #normalizePublicKeyBytes(byte[], boolean)} to opt in.
     */
    public static byte[] normalizePublicKeyBytes(byte[] publicKeyBytes) {
        return normalizePublicKeyBytes(publicKeyBytes, false);
    }

    /**
     * Same as {@link #normalizePublicKeyBytes(byte[])}, with the explicit-parameter policy
     * described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param publicKeyBytes raw SEC1 or X.509 SubjectPublicKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return canonical raw 65-byte uncompressed point
     */
    public static byte[] normalizePublicKeyBytes(byte[] publicKeyBytes, boolean allowExplicitParams) {
        if (publicKeyBytes == null || publicKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 public key must not be null or empty");
        }
        if (isRawPublicKey(publicKeyBytes)) {
            return publicKeyToRawBytes(convertRawBytesToECPublicKeyParameters(publicKeyBytes));
        }
        if (publicKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 public key format (expected raw 65/64/33 bytes or X.509 DER)");
        }
        return publicKeyToRawBytes(convertX509BytesToECPublicKeyParameters(publicKeyBytes, allowExplicitParams));
    }

    /**
     * Format-normalizing parse of a public key in any accepted representation.
     * All SM2 public-key operations must go through this entry point.
     */
    public static ECPublicKeyParameters parsePublicKeyParameters(byte[] publicKeyBytes) {
        return parsePublicKeyParameters(publicKeyBytes, false);
    }

    /**
     * Same as {@link #parsePublicKeyParameters(byte[])}, with the explicit-parameter policy
     * described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param publicKeyBytes raw SEC1 or X.509 SubjectPublicKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return SM2 public key parameters
     */
    public static ECPublicKeyParameters parsePublicKeyParameters(byte[] publicKeyBytes, boolean allowExplicitParams) {
        return convertRawBytesToECPublicKeyParameters(normalizePublicKeyBytes(publicKeyBytes, allowExplicitParams));
    }

    /**
     * Format-normalizing parse of a public key string (Hex / Base64 / PEM in raw or DER form).
     */
    public static ECPublicKeyParameters parsePublicKeyParameters(String publicKeyStr) {
        return parsePublicKeyParameters(convertStringToBytes(publicKeyStr));
    }

    /**
     * Format-normalization entry for private keys: accepts raw 32-byte scalar and
     * PKCS#8 PrivateKeyInfo DER, and always returns the canonical raw 32-byte scalar.
     *
     * <p>DER keys must carry the SM2 named-curve OID; keys with explicit curve parameters
     * are rejected. See {@link #normalizePrivateKeyBytes(byte[], boolean)} to opt in.
     */
    public static byte[] normalizePrivateKeyBytes(byte[] privateKeyBytes) {
        return normalizePrivateKeyBytes(privateKeyBytes, false);
    }

    /**
     * Same as {@link #normalizePrivateKeyBytes(byte[])}, with the explicit-parameter policy
     * described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param privateKeyBytes raw 32-byte scalar or PKCS#8 PrivateKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return canonical raw 32-byte scalar
     */
    public static byte[] normalizePrivateKeyBytes(byte[] privateKeyBytes, boolean allowExplicitParams) {
        if (privateKeyBytes == null || privateKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 private key must not be null or empty");
        }
        if (isRawPrivateKey(privateKeyBytes)) {
            return privateKeyToRawBytes(convertRawBytesToECPrivateKeyParameters(privateKeyBytes));
        }
        if (privateKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 private key format (expected raw 32 bytes or PKCS#8 DER)");
        }
        return privateKeyToRawBytes(convertPKCS8BytesToECPrivateKeyParameters(privateKeyBytes, allowExplicitParams));
    }

    /**
     * Format-normalizing parse of a private key in any accepted representation.
     * All SM2 private-key operations must go through this entry point.
     */
    public static ECPrivateKeyParameters parsePrivateKeyParameters(byte[] privateKeyBytes) {
        return parsePrivateKeyParameters(privateKeyBytes, false);
    }

    /**
     * Same as {@link #parsePrivateKeyParameters(byte[])}, with the explicit-parameter policy
     * described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param privateKeyBytes raw 32-byte scalar or PKCS#8 PrivateKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return SM2 private key parameters
     */
    public static ECPrivateKeyParameters parsePrivateKeyParameters(byte[] privateKeyBytes, boolean allowExplicitParams) {
        return convertRawBytesToECPrivateKeyParameters(normalizePrivateKeyBytes(privateKeyBytes, allowExplicitParams));
    }

    /**
     * Format-normalizing parse of a private key string (Hex / Base64 / PEM in raw or DER form).
     */
    public static ECPrivateKeyParameters parsePrivateKeyParameters(String privateKeyStr) {
        return parsePrivateKeyParameters(convertStringToBytes(privateKeyStr));
    }

    /**
     * Convert an X.509 DER or raw SM2 public key to ECPublicKeyParameters,
     * using the fixed SM2 domain parameters.
     */
    public static ECPublicKeyParameters convertX509BytesToECPublicKeyParameters(byte[] publicKeyBytes) {
        return convertX509BytesToECPublicKeyParameters(publicKeyBytes, false);
    }

    /**
     * Same as {@link #convertX509BytesToECPublicKeyParameters(byte[])}, with the
     * explicit-parameter policy described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param publicKeyBytes raw SEC1 or X.509 SubjectPublicKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return SM2 public key parameters
     */
    public static ECPublicKeyParameters convertX509BytesToECPublicKeyParameters(byte[] publicKeyBytes,
            boolean allowExplicitParams) {
        if (publicKeyBytes == null || publicKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 public key must not be null or empty");
        }
        if (isRawPublicKey(publicKeyBytes)) {
            return convertRawBytesToECPublicKeyParameters(publicKeyBytes);
        }
        if (publicKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 public key format (expected X.509 DER 0x30 or raw SEC1 0x04)");
        }
        PublicKey publicKey = convertX509BytesToPublicKey(publicKeyBytes, allowExplicitParams);
        if (!(publicKey instanceof ECPublicKey)) {
            throw new IllegalArgumentException("Invalid SM2 public key: DER key is not an EC public key");
        }
        ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
        ECPoint q = ecPublicKey.getQ();
        if (q == null || q.isInfinity() || !q.isValid()) {
            throw new IllegalArgumentException("Invalid SM2 public key point in X.509 DER");
        }
        ECDomainParameters domainParameters = getECDomainParameters();
        // Defense in depth against a mismatched curve: the decoded point must lie on the SM2 curve.
        try {
            domainParameters.getCurve().validatePoint(q.getAffineXCoord().toBigInteger(),
                    q.getAffineYCoord().toBigInteger());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid SM2 public key: point is not on the SM2 curve", e);
        }
        return new ECPublicKeyParameters(q.normalize(), domainParameters);
    }

    /**
     * same with convertX509BytesToECPublicKeyParameters(byte[]), but the input is String format.
     * @param publicKeyStr
     * @return
     */
    public static ECPublicKeyParameters convertX509StrToECPublicKeyParameters(String publicKeyStr) {
        byte[] publicKeyBytes = convertStringToBytes(publicKeyStr);
        return convertX509BytesToECPublicKeyParameters(publicKeyBytes);
    }

    /**
     * @param privateKeyBytes, PKCS#8 DER or raw 32-byte scalar encoded
     * @return
     * @throws IllegalArgumentException if the key is not on the SM2 named curve
     */
    public static PrivateKey convertPKCS8BytesToPrivateKey(byte[] privateKeyBytes) {
        return convertPKCS8BytesToPrivateKey(privateKeyBytes, false);
    }

    /**
     * Same as {@link #convertPKCS8BytesToPrivateKey(byte[])}, with the explicit-parameter
     * policy described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param privateKeyBytes PKCS#8 PrivateKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return the JCA private key
     */
    public static PrivateKey convertPKCS8BytesToPrivateKey(byte[] privateKeyBytes, boolean allowExplicitParams) {
        if (privateKeyBytes == null || privateKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 private key must not be null or empty");
        }
        // Validate the curve before creating the key: the KeyFactory accepts any named EC curve.
        requireSm2Curve(PrivateKeyInfo.getInstance(privateKeyBytes).getPrivateKeyAlgorithm(), "SM2 private key",
                allowExplicitParams);
        // Create the private key from PKCS#8 format
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = getKeyFactory();
        try {
            return keyFactory.generatePrivate(keySpec);
        } catch (InvalidKeySpecException e) {
            // No console output from library code: the cause travels with the exception.
            throw new IllegalArgumentException("Convert the privateKeyBytes to java.security.PrivateKey failed.", e);
        }
    }

    /**
     * Convert a PKCS#8 DER or raw 32-byte scalar private key to ECPrivateKeyParameters,
     * using the fixed SM2 domain parameters.
     */
    public static ECPrivateKeyParameters convertPKCS8BytesToECPrivateKeyParameters(byte[] privateKeyBytes) {
        return convertPKCS8BytesToECPrivateKeyParameters(privateKeyBytes, false);
    }

    /**
     * Same as {@link #convertPKCS8BytesToECPrivateKeyParameters(byte[])}, with the
     * explicit-parameter policy described in {@link #convertX509BytesToPublicKey(byte[], boolean)}.
     *
     * @param privateKeyBytes raw 32-byte scalar or PKCS#8 PrivateKeyInfo DER
     * @param allowExplicitParams true to accept explicit EC parameters that exactly match the SM2 domain
     * @return SM2 private key parameters
     */
    public static ECPrivateKeyParameters convertPKCS8BytesToECPrivateKeyParameters(byte[] privateKeyBytes,
            boolean allowExplicitParams) {
        if (privateKeyBytes == null || privateKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 private key must not be null or empty");
        }
        if (isRawPrivateKey(privateKeyBytes)) {
            return convertRawBytesToECPrivateKeyParameters(privateKeyBytes);
        }
        if (privateKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 private key format (expected PKCS#8 DER 0x30 or raw 32-byte scalar)");
        }
        PrivateKey privateKey = convertPKCS8BytesToPrivateKey(privateKeyBytes, allowExplicitParams);
        ECPrivateKey ecPrivateKey = (ECPrivateKey) privateKey;
        BigInteger d = ecPrivateKey.getD();
        BigInteger n = getECDomainParameters().getN();
        if (d == null || d.signum() <= 0 || d.compareTo(n.subtract(java.math.BigInteger.ONE)) >= 0) {
            throw new IllegalArgumentException(
                    "Invalid SM2 private scalar in PKCS#8 DER: out of range [1, n-2]");
        }
        return new ECPrivateKeyParameters(d, getECDomainParameters());
    }

    /**
     * same with convertPKCS8BytesToECPrivateKeyParameters(byte[]), but the input is String format.
     * @param privateKeyStr
     * @return
     */
    public static ECPrivateKeyParameters convertX509StrToECPrivateKeyParameters(String privateKeyStr) {
        byte[] privateKeyBytes = convertStringToBytes(privateKeyStr);
        return convertPKCS8BytesToECPrivateKeyParameters(privateKeyBytes);
    }

}
