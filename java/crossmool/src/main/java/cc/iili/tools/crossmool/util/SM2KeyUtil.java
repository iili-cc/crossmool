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
import java.util.Arrays;
import java.util.Base64;

import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.jce.interfaces.ECPrivateKey;
import org.bouncycastle.jce.interfaces.ECPublicKey;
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
            System.err.println("KeyFactory error: " + e.getMessage());
            throw new RuntimeException("Get KeyFactory instance failed.", e);
        }
    }

    /**
     * Convert a key string to bytes. Supports PEM, Hex and Base64.
     * PEM takes precedence, then Hex (strict even-length hex digits), then Base64.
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
        return Base64.getDecoder().decode(keyStr);
    }

    private static byte[] decodePemBody(String pem) {
        int begin = pem.indexOf("-----BEGIN");
        int beginEnd = pem.indexOf("-----", begin + 10);
        int end = pem.indexOf("-----END");
        if (beginEnd == -1 || end == -1 || end <= beginEnd) {
            throw new IllegalArgumentException("Invalid PEM key: missing boundaries");
        }
        String body = pem.substring(beginEnd + 5, end).replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }

    /** True if the bytes are a raw SEC1 uncompressed (65B) or compressed (33B) SM2 public key. */
    public static boolean isRawPublicKey(byte[] bytes) {
        if (bytes == null) {
            return false;
        }
        return (bytes.length == RAW_PUBLIC_KEY_LENGTH && bytes[0] == 0x04)
                || (bytes.length == RAW_COMPRESSED_PUBLIC_KEY_LENGTH && (bytes[0] == 0x02 || bytes[0] == 0x03));
    }

    /** True if the bytes are a raw 32-byte SM2 private scalar (ASN.1 SEQUENCE starts with 0x30). */
    public static boolean isRawPrivateKey(byte[] bytes) {
        return bytes != null && bytes.length == RAW_PRIVATE_KEY_LENGTH && bytes[0] != 0x30;
    }

    /**
     * Convert a raw SEC1 SM2 public key (uncompressed or compressed) to BC parameters.
     * The point is decoded against the SM2 curve and validated to be on-curve and non-infinity.
     */
    public static ECPublicKeyParameters convertRawBytesToECPublicKeyParameters(byte[] rawPublicKey) {
        if (!isRawPublicKey(rawPublicKey)) {
            throw new IllegalArgumentException("Invalid raw SM2 public key: expected 65-byte 0x04||X||Y or 33-byte compressed point");
        }
        ECDomainParameters domainParameters = getECDomainParameters();
        ECPoint point;
        try {
            point = domainParameters.getCurve().decodePoint(rawPublicKey);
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
     * Validates that the scalar lies in [1, n-1].
     */
    public static ECPrivateKeyParameters convertRawBytesToECPrivateKeyParameters(byte[] rawPrivateKey) {
        if (!isRawPrivateKey(rawPrivateKey)) {
            throw new IllegalArgumentException("Invalid raw SM2 private key: expected 32-byte scalar");
        }
        BigInteger d = new BigInteger(1, rawPrivateKey);
        BigInteger n = getECDomainParameters().getN();
        if (d.signum() <= 0 || d.compareTo(n) >= 0) {
            throw new IllegalArgumentException("Invalid SM2 private scalar: out of range [1, n-1]");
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
     */
    public static byte[] privateKeyToRawBytes(ECPrivateKeyParameters params) {
        if (params == null || params.getD() == null) {
            throw new IllegalArgumentException("Invalid SM2 private key parameters");
        }
        byte[] d = params.getD().toByteArray();
        if (d.length > RAW_PRIVATE_KEY_LENGTH) {
            d = Arrays.copyOfRange(d, d.length - RAW_PRIVATE_KEY_LENGTH, d.length);
        }
        byte[] out = new byte[RAW_PRIVATE_KEY_LENGTH];
        System.arraycopy(d, 0, out, RAW_PRIVATE_KEY_LENGTH - d.length, d.length);
        return out;
    }

    /**
     * @param publicKeyBytes, X.509 DER or raw SEC1 encoded
     * @return
     */
    public static PublicKey convertX509BytesToPublicKey(byte[] publicKeyBytes) {
        // Create the public key from X.509 format
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = getKeyFactory();
        try {
            return keyFactory.generatePublic(keySpec);
        } catch (InvalidKeySpecException e) {
            System.err.println("create public key error: " + e.getMessage());
            throw new RuntimeException("Convert the publicKeyBytes to java.security.PublicKey failed.", e);
        }
    }

    /**
     * Convert an X.509 DER or raw SEC1 public key to ECPublicKeyParameters,
     * using the fixed SM2 domain parameters.
     */
    public static ECPublicKeyParameters convertX509BytesToECPublicKeyParameters(byte[] publicKeyBytes) {
        if (publicKeyBytes == null || publicKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 public key must not be null or empty");
        }
        if (isRawPublicKey(publicKeyBytes)) {
            return convertRawBytesToECPublicKeyParameters(publicKeyBytes);
        }
        if (publicKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 public key format (expected X.509 DER 0x30 or raw SEC1 0x04)");
        }
        PublicKey publicKey = convertX509BytesToPublicKey(publicKeyBytes);
        ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
        ECPoint q = ecPublicKey.getQ();
        if (q == null || q.isInfinity() || !q.isValid()) {
            throw new IllegalArgumentException("Invalid SM2 public key point in X.509 DER");
        }
        ECDomainParameters domainParameters = getECDomainParameters();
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
     */
    public static PrivateKey convertPKCS8BytesToPrivateKey(byte[] privateKeyBytes) {
        // Create the private key from PKCS#8 format
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = getKeyFactory();
        try {
            return keyFactory.generatePrivate(keySpec);
        } catch (InvalidKeySpecException e) {
            System.err.println("create private key error: " + e.getMessage());
            throw new RuntimeException("Convert the privateKeyBytes to java.security.PrivateKey failed.", e);
        }
    }

    /**
     * Convert a PKCS#8 DER or raw 32-byte scalar private key to ECPrivateKeyParameters,
     * using the fixed SM2 domain parameters.
     */
    public static ECPrivateKeyParameters convertPKCS8BytesToECPrivateKeyParameters(byte[] privateKeyBytes) {
        if (privateKeyBytes == null || privateKeyBytes.length == 0) {
            throw new IllegalArgumentException("SM2 private key must not be null or empty");
        }
        if (isRawPrivateKey(privateKeyBytes)) {
            return convertRawBytesToECPrivateKeyParameters(privateKeyBytes);
        }
        if (privateKeyBytes[0] != 0x30) {
            throw new IllegalArgumentException("Unrecognized SM2 private key format (expected PKCS#8 DER 0x30 or raw 32-byte scalar)");
        }
        PrivateKey privateKey = convertPKCS8BytesToPrivateKey(privateKeyBytes);
        ECPrivateKey ecPrivateKey = (ECPrivateKey) privateKey;
        BigInteger d = ecPrivateKey.getD();
        BigInteger n = getECDomainParameters().getN();
        if (d == null || d.signum() <= 0 || d.compareTo(n) >= 0) {
            throw new IllegalArgumentException("Invalid SM2 private scalar in PKCS#8 DER");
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
