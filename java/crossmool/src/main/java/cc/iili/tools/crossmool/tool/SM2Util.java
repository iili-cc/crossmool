package cc.iili.tools.crossmool.tool;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Locale;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;
import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.constant.SM2Constant;
import cc.iili.tools.crossmool.exception.SM2DecryptException;
import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;
import cc.iili.tools.crossmool.util.SM2KeyUtil;

/**
 * Encrypt only: use encrypt(String, String) to Hex, encrypt(String, String, true) to Base64
 * Decrypt only: use decrypt(String, String) from Hex, decrypt(String, String, true) from Base64
 * 
 * Sign only: use sign(String, String) to Hex, sign(String, String, true) to Base64
 * Verify only: use verify(String, String, String) from Hex, verify(String, String, String, true) from Base64
 * 
 * Encrypt & Sign: use encryptSign(String, String, String) to Hex, encryptSign(String, String, String, true) to Base64
 * Verify & Decrypt: use verifyDecrypt(String, String, String, String) from Hex, verifyDecrypt(String, String, String, String, true) from Base64
 * 
 * Encrypt & Sign with same format keys: encryptSignWithSameFormatKeys(String, String, String): 
 * 											if both keys are Hex string, output Hex string; if both keys are Base64 string, output Base64 string
 * 
 * charset: utf-8
 * encode: Hex / Base64
 * sign & encrypt use different keypairs
 *
 */
public class SM2Util {

    /**
     * Process-wide CSPRNG shared by every random value this class needs (key-pair generation
     * and the per-message ephemeral scalar k used by encryption). {@link SecureRandom} is
     * thread-safe, so one instance serves all callers; a fresh {@code new SecureRandom()} per
     * call only adds seeding overhead and mixes several independent randomness sources into
     * one process. The provider default (OS-seeded) is used on purpose — never a predictable
     * seed, and never a caller-supplied one.
     */
    private static final SecureRandom RNG = new SecureRandom();

    static {
    	// register Bouncy Castle Provider（avoid duplicate）
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
    /**
     * generate a SM2 KeyPair by java.security.KeyPairGenerator
     * Just provide ASN.1/X.509
     * 
     * @return
     */
    public static KeyPair generateKeyPair() {
        ECGenParameterSpec sm2Spec = new ECGenParameterSpec(SM2Constant.CURVE_NAME_SM2);
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(SM2Constant.ALGORITHM, SM2Constant.PROVIDER);
            generator.initialize(sm2Spec);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
            // No console output from library code: the cause travels with the exception.
            throw new IllegalStateException("SM2 key pair generation failed: " + e.getMessage(), e);
        }
    }
    /**
     * Generate an SM2 key pair and return canonical raw keys encoded as Base64.
     * Public key: 65-byte uncompressed SEC1 point (0x04 || X || Y).
     * Private key: 32-byte big-endian scalar.
     * Raw is the cross-language canonical interchange format; all SM2 operations
     * also accept X.509/PKCS#8 DER keys for backward compatibility.
     *
     * @return SerialKeyPair(publicKey, privateKey) in Base64
     */
    public static SerialKeyPair generateKeyPairBase64() {
        KeyPair keyPair = generateKeyPair();
        byte[] publicRaw = SM2KeyUtil.publicKeyToRawBytes(
                SM2KeyUtil.convertX509BytesToECPublicKeyParameters(keyPair.getPublic().getEncoded()));
        byte[] privateRaw = SM2KeyUtil.privateKeyToRawBytes(
                SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(keyPair.getPrivate().getEncoded()));
        return new SerialKeyPair(
                Base64.getEncoder().encodeToString(publicRaw),
                Base64.getEncoder().encodeToString(privateRaw));
    }

    /**
     * Generate an SM2 key pair and return canonical raw keys encoded as Hex.
     * Public key: 130 hex chars (04 || X(32) || Y(32)).
     * Private key: 64 hex chars (32-byte big-endian scalar).
     * Matches the key format used by all other Crossmool language implementations.
     *
     * @return SerialKeyPair(publicKey, privateKey) in Hex
     */
    public static SerialKeyPair generateKeyPairHex() {
        KeyPair keyPair = generateKeyPair();
        byte[] publicRaw = SM2KeyUtil.publicKeyToRawBytes(
                SM2KeyUtil.convertX509BytesToECPublicKeyParameters(keyPair.getPublic().getEncoded()));
        byte[] privateRaw = SM2KeyUtil.privateKeyToRawBytes(
                SM2KeyUtil.convertPKCS8BytesToECPrivateKeyParameters(keyPair.getPrivate().getEncoded()));
        return new SerialKeyPair(Hex.toHexString(publicRaw), Hex.toHexString(privateRaw));
    }

    /**
     * Generate an SM2 key pair and return ASN.1 DER keys encoded as Base64
     * (X.509 SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo).
     * Preserves the pre-1.4.0 Java behavior for callers that require DER export.
     *
     * @return SerialKeyPair(publicKey, privateKey) in Base64 DER
     */
    public static SerialKeyPair generateKeyPairDerBase64() {
        KeyPair keyPair = generateKeyPair();
        return new SerialKeyPair(
                Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()),
                Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded()));
    }

    /**
     * Generate an SM2 key pair and return ASN.1 DER keys encoded as Hex
     * (X.509 SubjectPublicKeyInfo / PKCS#8 PrivateKeyInfo).
     * Preserves the pre-1.4.0 Java behavior for callers that require DER export.
     *
     * @return SerialKeyPair(publicKey, privateKey) in Hex DER
     */
    public static SerialKeyPair generateKeyPairDerHex() {
        KeyPair keyPair = generateKeyPair();
        return new SerialKeyPair(
                Hex.toHexString(keyPair.getPublic().getEncoded()),
                Hex.toHexString(keyPair.getPrivate().getEncoded()));
    }
    /**
     * generate a SM2 KeyPair by BouncyCastle
     * @deprecated suggest using generateKeyPair(), java.security.KeyPairGenerator is better
     * @return
     */
    @Deprecated
    public static AsymmetricCipherKeyPair generateKeyPairBC() {
        ECDomainParameters domainParameters = SM2KeyUtil.getECDomainParameters();
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(domainParameters, RNG));
        return generator.generateKeyPair();
    }
    
    /**
     * 
     * @param forEncryption, true means encrypt; false means decrypt
     * @param cryptoKey, if forEncryption is true, it is publicKey; else it is privateKey
     * @return
     */
    private static SM2Engine getSM2Engine(boolean forEncryption, byte[] cryptoKey) {
        SM2Engine sm2Engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
        // Format normalization entry: raw hex (with/without 04 prefix), DER, Base64 and PEM
        // key material are all accepted here and resolved to canonical raw SEC1 keys.
        if(forEncryption) {
            ECPublicKeyParameters publicKeyParameters = SM2KeyUtil.parsePublicKeyParameters(cryptoKey);
            sm2Engine.init(true, new ParametersWithRandom(publicKeyParameters, RNG));
            return sm2Engine;
        }
        ECPrivateKeyParameters privateKeyParameters = SM2KeyUtil.parsePrivateKeyParameters(cryptoKey);
        sm2Engine.init(false, privateKeyParameters);
        return sm2Engine;
    }
    /************************************************************************************************
     * Basic encrypt method
     * @param publicKey
     * @param content
     * @return
     * **********************************************************************************************
     */
    public static byte[] encryptToBytes(byte[] publicKey, byte[] content) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 encrypt error: the content is null.");
        }
        // 1.5.0: every Crossmool language rejects an empty plaintext with the same message.
        // An empty SM2 ciphertext would be C1||C3 only and is not a useful interchange value.
        if(content.length == 0) {
            throw new IllegalArgumentException("plaintext must not be empty");
        }
        if(publicKey == null) {
            throw new IllegalArgumentException("SM2 encrypt error: the publicKey is null.");
        }
        SM2Engine sm2Engine = getSM2Engine(true, publicKey);
        try {
            return sm2Engine.processBlock(content, 0, content.length);
        } catch (InvalidCipherTextException e) {
            // No console output from library code: the cause travels with the exception.
            throw new IllegalStateException("SM2 encrypt error: " + e.getMessage(), e);
        }
    }
    
    /**
     * 
     * @param publicKey Hex text
     * @param content, the charset is specified by charset param
     * @return Charset default is UTF-8, please input java.nio.charset.StandardCharsets.xxx if necessary
     * @throws IllegalArgumentException if content is null, or if content is empty
     *         ("plaintext must not be empty")
     */
    public static byte[] encryptToBytes(String publicKey, String content, Charset charset) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 encrypt error: the content is null.");
        }
        if(content.isEmpty()) {
            throw new IllegalArgumentException("plaintext must not be empty");
        }
        if(publicKey == null || publicKey.isEmpty() || publicKey.trim().isEmpty()) {
            throw new IllegalArgumentException("SM2 encrypt error: the publicKey is null.");
        }
        if(charset == null) {
            charset = StandardCharsets.UTF_8;
        }
        byte[] contentBytes = content.getBytes(charset);
        byte[] publicKeyBytes = SM2KeyUtil.convertStringToBytes(publicKey);
        return encryptToBytes(publicKeyBytes, contentBytes);
    }
    /**
     * 
     * @param publicKey, Hex text or Base64 text
     * @param content, default charset is UTF-8
     * @return
     */
    public static byte[] encryptToBytes(String publicKey, String content) {
        return encryptToBytes(publicKey, content, StandardCharsets.UTF_8);
    }
    
    public static String encryptToHex(String publicKey, String content) {
        byte[] encryptedBytes = encryptToBytes(publicKey, content);
        return Hex.toHexString(encryptedBytes);
        
    }
    public static String encryptToBase64(String publicKey, String content) {
        byte[] encryptedBytes = encryptToBytes(publicKey, content);
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }
    /**
     * Suggest: if the publicKey is Hex string, and the output is also Hex string
     *          if the publicKey is Base64 string, and the output is also Base64 string
     *          But this rule is not mandatory.
     * @param publicKey
     * @param content
     * @param toBase64, true means output Base64 string; false means output Hex string
     * @return
     */
    public static String encrypt(String publicKey, String content, boolean toBase64) {
        return toBase64 ? encryptToBase64(publicKey, content) : encryptToHex(publicKey, content);
    }
    /**
     * Mainly used encrypt method.
     * @param publicKey
     * @param content
     * @return, Hex is the default output format
     */
    public static String encrypt(String publicKey, String content) {
        return encrypt(publicKey, content, false);
    }
    
    /************************************************************************************************
     * Basic decrypt method
     * @param privateKey
     * @param content
     * @return
     * **********************************************************************************************
     */
    /**
     * SM2 decrypt.
     *
     * <p>Failure modes are typed and mutually distinguishable:
     * <ul>
     * <li>invalid parameter (null / blank / malformed key or ciphertext encoding):
     * {@link IllegalArgumentException};</li>
     * <li>ciphertext integrity failure (tampered C2/C3, or a private key that does not belong
     * to the encryption key): {@link SM2DecryptException}.</li>
     * </ul>
     *
     * @param privateKey raw SEC1, PKCS#8 DER or PEM key material
     * @param content ciphertext bytes (C1C3C2)
     * @return plaintext bytes; no plaintext is ever returned when the C3 check fails
     * @throws IllegalArgumentException invalid parameter
     * @throws SM2DecryptException the ciphertext is not authentic for this private key
     */
    public static byte[] decryptToBytes(byte[] privateKey, byte[] content) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 decrypt error: the content is null.");
        }
        if(privateKey == null) {
            throw new IllegalArgumentException("SM2 decrypt error: the privateKey is null.");
        }
        SM2Engine sm2Engine = getSM2Engine(false, privateKey);
        try {
            return sm2Engine.processBlock(content, 0, content.length);
        } catch (InvalidCipherTextException e) {
            // BouncyCastle raises this when the recomputed SM3 hash does not match C3
            // (tampered ciphertext or wrong private key). Report it as a dedicated type.
            throw new SM2DecryptException("SM2 decrypt failed: invalid ciphertext or wrong key", e);
        }
    }
    
    /**
     * 
     * @param privateKey Hex text
     * @param content  
     * @return Charset default is UTF-8, please input java.nio.charset.StandardCharsets.xxx if necessary
     */
    public static byte[] decryptToBytes(String privateKey, String content) {
        if(content == null || content.isEmpty() || content.trim().isEmpty()) {
            throw new IllegalArgumentException("SM2 decrypt error: the content is null.");
        }
        if(privateKey == null || privateKey.isEmpty() || privateKey.trim().isEmpty()) {
            throw new IllegalArgumentException("SM2 decrypt error: the privateKey is null.");
        }
        boolean isHex = HexUtil.isHexString(content);
        byte[] contentBytes = isHex ? HexUtil.decodeHexStr(content) : Base64Util.decodeBase64Str(content);
        
        byte[] privateKeyBytes = SM2KeyUtil.convertStringToBytes(privateKey);
        return decryptToBytes(privateKeyBytes, contentBytes);
    }
    /**
     * 
     * @param privateKey
     * @param content
     * @param charset, please input java.nio.charset.StandardCharsets.xxx if necessary, if input=null, default is UTF-8
     * @return
     */
    public static String decryptToCharset(String privateKey, String content, Charset charset) {
        byte[] decryptedBytes = decryptToBytes(privateKey, content);
        if(charset == null) {
            charset = StandardCharsets.UTF_8;
        }
        return new String(decryptedBytes, charset);
    }
    /**
     * Mainly used decrypt method.
     * Suggest: if the privateKey is Hex string, and the input is also Hex string
     *          if the privateKey is Base64 string, and the input is also Base64 string
     *          But this rule is not mandatory.
     * @param privateKey
     * @param content
     * @return the output format charset is UTF-8
     */
    public static String decrypt(String privateKey, String content) {
        return decryptToCharset(privateKey, content, StandardCharsets.UTF_8);
    }
    
    /**************************************************************************************************
     * Basic sign method
     * @param privateKey
     * @param original
     * @return
     * **********************************************************************************************
     */
    private static final String DEFAULT_USER_ID = "1234567812345678";
    private static final byte[] DEFAULT_USER_ID_BYTES = DEFAULT_USER_ID.getBytes(StandardCharsets.UTF_8);
    /**
     * 
     * @param forSign
     * @param signKeyBytes, if forSign is true, it is privateKey; else it is publicKey
     * @return
     */
    private static SM2Signer getSM2Signer(boolean forSign, byte[] signKeyBytes) {
        return getSM2Signer(forSign, signKeyBytes, DEFAULT_USER_ID_BYTES);
    }

    /**
     * 
     * @param forSign
     * @param signKeyBytes, if forSign is true, it is privateKey; else it is publicKey
     * @param userIdBytes, custom SM2 user ID; if null or empty, fall back to the default value
     * @return
     */
    private static SM2Signer getSM2Signer(boolean forSign, byte[] signKeyBytes, byte[] userIdBytes) {
        byte[] userId = (userIdBytes == null || userIdBytes.length == 0) ? DEFAULT_USER_ID_BYTES : userIdBytes;
        SM2Signer sm2Signer = new SM2Signer();
        // Format normalization entry: see getSM2Engine(boolean, byte[]).
        if (forSign) {
            ECPrivateKeyParameters privateKeyParameters = SM2KeyUtil.parsePrivateKeyParameters(signKeyBytes);
            ParametersWithID privateParam = new ParametersWithID(privateKeyParameters, userId);
            sm2Signer.init(true, privateParam);
            return sm2Signer;
        }
        ECPublicKeyParameters publicKeyParameters = SM2KeyUtil.parsePublicKeyParameters(signKeyBytes);
        ParametersWithID publicParam = new ParametersWithID(publicKeyParameters, userId);
        sm2Signer.init(false, publicParam);
        return sm2Signer;
    }
    
    public static byte[] sign(byte[] privateKey, byte[] content) {
        return sign(privateKey, content, DEFAULT_USER_ID_BYTES);
    }

    /**
     * Sign with a custom SM2 user ID (e.g. ID card number, phone number, email).
     * @param privateKey
     * @param content
     * @param userId custom SM2 user ID bytes; if null or empty, fall back to the default value
     * @return
     */
    public static byte[] sign(byte[] privateKey, byte[] content, byte[] userId) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 sign error: the content is null.");
        }
        if(privateKey == null) {
            throw new IllegalArgumentException("SM2 sign error: the privateKey is null.");
        }
        SM2Signer sm2Signer = getSM2Signer(true, privateKey, userId);
        // An empty message is a legitimate signing input (SM3 of "") and is deliberately not rejected.
        sm2Signer.update(content, 0, content.length);
        try {
            return sm2Signer.generateSignature();
        } catch (CryptoException e) {
            throw new IllegalStateException("SM2 sign error:" + e.getMessage(), e);
        }
    }

    public static byte[] sign(String privateKey, String content, Charset charset) {
        return sign(privateKey, content, null, charset);
    }

    /**
     * Sign with a custom SM2 user ID (e.g. ID card number, phone number, email).
     * @param privateKey
     * @param content
     * @param userId custom SM2 user ID (UTF-8 encoded); if null or empty, fall back to the default value
     * @param charset content charset; if null, defaults to UTF-8
     * @return
     */
    public static byte[] sign(String privateKey, String content, String userId, Charset charset) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 sign error: the content is null.");
        }
        byte[] privateKeyBytes = SM2KeyUtil.convertStringToBytes(privateKey);
        byte[] userIdBytes = (userId == null || userId.isEmpty()) ? DEFAULT_USER_ID_BYTES : userId.getBytes(StandardCharsets.UTF_8);
        if(charset == null) {
            charset = StandardCharsets.UTF_8;
        }
        byte[] contentBytes = content.getBytes(charset);
        return sign(privateKeyBytes, contentBytes, userIdBytes);
    }
    
    public static String signToHex(String privateKey, String content) {
        byte[] signBytes = sign(privateKey, content, StandardCharsets.UTF_8);
        return Hex.toHexString(signBytes);
    }
    
    public static String signToBase64(String privateKey, String content) {
        byte[] signBytes = sign(privateKey, content, StandardCharsets.UTF_8);
        return Base64.getEncoder().encodeToString(signBytes);
    }
    /**
     * Suggest: if the privateKey is Hex string, and the output is also Hex string
     *          if the privateKey is Base64 string, and the output is also Base64 string
     *          But this rule is not mandatory.
     * @param privateKey
     * @param content
     * @param toBase64, true means output Base64 string; false means output Hex string
     * @return
     */
    public static String sign(String privateKey, String content, boolean toBase64) {
        return toBase64 ? signToBase64(privateKey, content) : signToHex(privateKey, content);
    }
    /**
     * Mainly used sign method.
     * @param privateKey
     * @param content
     * @return, Hex is the default output format
     */
    public static String sign(String privateKey, String content) {
        return sign(privateKey, content, false);
    }
    
    /**************************************************************************************************
     * Basic verify method
     * @param publicKeyBytes
     * @param content
     * @param signature
     * @return
     * **********************************************************************************************
     */
    public static boolean verify(byte[] publicKeyBytes, byte[] content, byte[] signature) {
        return verify(publicKeyBytes, content, signature, DEFAULT_USER_ID_BYTES);
    }

    /**
     * Verify with a custom SM2 user ID (must match the one used at signing time).
     * @param publicKeyBytes
     * @param content
     * @param signature
     * @param userId custom SM2 user ID bytes; if null or empty, fall back to the default value
     * @return
     */
    public static boolean verify(byte[] publicKeyBytes, byte[] content, byte[] signature, byte[] userId) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 verify error: the content is null.");
        }
        if(publicKeyBytes == null) {
            throw new IllegalArgumentException("SM2 verify error: the publicKeyBytes is null.");
        }
        if(signature == null) {
            throw new IllegalArgumentException("SM2 verify error: the signature is null.");
        }
        SM2Signer sm2Signer = getSM2Signer(false, publicKeyBytes, userId);
        // An empty message is a legitimate verification input and is deliberately not rejected.
        sm2Signer.update(content, 0, content.length);
        
        return sm2Signer.verifySignature(signature);
    }
    
    public static boolean verify(String publicKey, String content, String signature, Charset charset) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 verify error: the content is null.");
        }
        if(publicKey == null || publicKey.isEmpty()) {
            throw new IllegalArgumentException("SM2 verify error: the publicKey is null.");
        }
        if(signature == null || signature.isEmpty()) {
            throw new IllegalArgumentException("SM2 verify error: the signature is null.");
        }
        byte[] publicKeyBytes = SM2KeyUtil.convertStringToBytes(publicKey);
        byte[] signatureBytes = SM2KeyUtil.convertStringToBytes(signature);
        if(charset == null) {
            charset = StandardCharsets.UTF_8;
        }
        byte[] contentBytes = content.getBytes(charset);
        
        return verify(publicKeyBytes, contentBytes, signatureBytes);
    }
    
    public static boolean verify(String publicKey, String content, String signature) {
        return verify(publicKey, content, signature, StandardCharsets.UTF_8);
    }

    /**
     * Verify with a custom SM2 user ID (must match the one used at signing time).
     * @param publicKey
     * @param content
     * @param signature
     * @param userId custom SM2 user ID (UTF-8 encoded); if null or empty, fall back to the default value
     * @return
     */
    public static boolean verify(String publicKey, String content, String signature, String userId) {
        if(content == null) {
            throw new IllegalArgumentException("SM2 verify error: the content is null.");
        }
        if(publicKey == null || publicKey.isEmpty()) {
            throw new IllegalArgumentException("SM2 verify error: the publicKey is null.");
        }
        if(signature == null || signature.isEmpty()) {
            throw new IllegalArgumentException("SM2 verify error: the signature is null.");
        }
        byte[] publicKeyBytes = SM2KeyUtil.convertStringToBytes(publicKey);
        byte[] signatureBytes = SM2KeyUtil.convertStringToBytes(signature);
        byte[] userIdBytes = (userId == null || userId.isEmpty()) ? DEFAULT_USER_ID_BYTES : userId.getBytes(StandardCharsets.UTF_8);
        return verify(publicKeyBytes, content.getBytes(StandardCharsets.UTF_8), signatureBytes, userIdBytes);
    }
    
    /**
     * 
     * @param encPublicKey
     * @param signPrivateKey
     * @param content
     * @param toBase64, true means the ciphertext & signature are Base64 string; false means the ciphertext & signature is Hex string
     * @return
     */
    public static CiphertextSignaturePair encryptSign(String encPublicKey, String signPrivateKey, String content, boolean toBase64) {
        String encrypted = encrypt(encPublicKey, content, toBase64);
        String signature = sign(signPrivateKey, encrypted, toBase64);
        return new CiphertextSignaturePair(encrypted, signature);
    }
    /**
     * Mainly used encrypt & sign method.
     * @param encPublicKey, could be Hex string or Base64 string
     * @param signPrivateKey, could be Hex string or Base64 string
     * @param content
     * @return , Hex is the default output format
     */
    public static CiphertextSignaturePair encryptSign(String encPublicKey, String signPrivateKey, String content) {
        return encryptSign(encPublicKey, signPrivateKey, content, false);
    }
    /**
     * 
     * @param encPublicKey, should be Hex string
     * @param signPrivateKey, should be Hex string
     * @param content
     * @return, Hex is the output format
     */
    public static CiphertextSignaturePair encryptSignWithHexKeys(String encPublicKey, String signPrivateKey, String content) {
    	boolean hexEncPublicKey = HexUtil.isHexString(encPublicKey);
    	boolean hexSignPrivateKey = HexUtil.isHexString(signPrivateKey);
    	if(hexEncPublicKey && hexSignPrivateKey) {
			return encryptSign(encPublicKey, signPrivateKey, content, false);
    	}
    	throw new RuntimeException("SM2 encryptSignWithHexKeys error: the encPublicKey and signPrivateKey must be both Hex string.");
    }
    /**
     * 
     * @param encPublicKey, should be Base64 string
     * @param signPrivateKey, should be Base64 string
     * @param content
     * @return, Base64 is the output format
     */
    public static CiphertextSignaturePair encryptSignWithBase64Keys(String encPublicKey, String signPrivateKey, String content) {
    	boolean base64EncPublicKey = Base64Util.isBase64String(encPublicKey);
    	boolean base64SignPrivateKey = Base64Util.isBase64String(signPrivateKey);
    	if(base64EncPublicKey && base64SignPrivateKey) {
    		return encryptSign(encPublicKey, signPrivateKey, content, true);
    	}
    	throw new RuntimeException("SM2 encryptSignWithBase64Keys error: the encPublicKey and signPrivateKey must be both Base64 string.");
    }
    /**
     * 
     * @param encPublicKey, could be Hex string or Base64 string
     * @param signPrivateKey, must be same format as encPublicKey, if encPublicKey is Hex string, signPrivateKey must be Hex string too; if encPublicKey is Base64 string, signPrivateKey must be Base64 string too
     * @param content
     * @return, same format as the input keys
     */
    public static CiphertextSignaturePair encryptSignWithSameFormatKeys(String encPublicKey, String signPrivateKey, String content) {
    	boolean hexEncPublicKey = HexUtil.isHexString(encPublicKey);
    	boolean hexSignPrivateKey = HexUtil.isHexString(signPrivateKey);
    	if(hexEncPublicKey && hexSignPrivateKey) {
    		return encryptSign(encPublicKey, signPrivateKey, content, false);
    	}
    	boolean base64EncPublicKey = Base64Util.isBase64String(encPublicKey);
    	boolean base64SignPrivateKey = Base64Util.isBase64String(signPrivateKey);
    	if(base64EncPublicKey && base64SignPrivateKey) {
    		return encryptSign(encPublicKey, signPrivateKey, content, true);
    	}
    	throw new RuntimeException("SM2 encryptSignWithSameFormatKeys error: the encPublicKey and signPrivateKey must be both Hex string or both Base64 string.");
    }
    
    
    /**************************************************************************************************
     * Mainly used verify & decrypt method.
     *
     * <p>The signature covers the <b>ciphertext string as it was produced at signing time</b>,
     * which for the Hex wire format is always lower case. The eight implementations of this
     * library spell Hex differently (some emit upper case), so the ciphertext is normalized to
     * canonical lower-case Hex before verification — otherwise a perfectly valid
     * {@code encryptSign} record coming from another language fails here. Base64 is
     * case-sensitive and is therefore left untouched.
     *
     * <p>Failure reporting never echoes the ciphertext (or any plaintext): exception messages
     * travel into logs, and ciphertext is sensitive data.
     *
     * @param signPublicKey  signer's public key
     * @param decPrivateKey  recipient's private key
     * @param content        ciphertext, Hex or Base64
     * @param signature      signature over the ciphertext string, Hex or Base64
     * @return the decrypted plaintext when the signature verifies
     * @throws SecurityException if the signature does not verify (message carries no ciphertext)
     * **********************************************************************************************
     */
    public static String verifyDecrypt(String signPublicKey, String decPrivateKey, String content, String signature) {
        if (content == null || content.isEmpty() || content.trim().isEmpty()) {
            throw new IllegalArgumentException("SM2 verifyDecrypt error: the content is null.");
        }
        String canonicalContent = canonicalHexIfHex(content);
        boolean verify = verify(signPublicKey, canonicalContent, signature);
        if(verify) {
            return decrypt(decPrivateKey, canonicalContent);
        }
        // 不回显密文：异常信息可能进日志，密文属于敏感数据。
        throw new SecurityException("SM2 verify failed");
    }

    /**
     * Normalize a signed ciphertext string to the canonical form used at signing time:
     * pure Hex becomes lower case (Hex is case-insensitive on the wire, and this library always
     * emits lower case), Base64 is returned unchanged (its alphabet is case-sensitive).
     *
     * @param content ciphertext string, never null
     * @return the canonical string used for sign / verify
     */
    private static String canonicalHexIfHex(String content) {
        // HexUtil.isHexString 只接受偶数长度的 [0-9a-fA-F]+，因此不会把 Base64 误判为 Hex 后再
        // 破坏其大小写语义（含 a-f 之外的字符或奇数长度时原样返回）。
        return HexUtil.isHexString(content) ? content.toLowerCase(Locale.ROOT) : content;
    }
    
    public static String verifyDecrypt(String signPublicKey, String decPrivateKey, CiphertextSignaturePair cipherSigPair) {
        return verifyDecrypt(signPublicKey, decPrivateKey, cipherSigPair.getCiphertext(), cipherSigPair.getSignature());
    }

    // ========================
    // PEM Export/Import
    // ========================

    /**
     * Export public key DER bytes as PEM string (X.509 SubjectPublicKeyInfo).
     */
    public static String exportPublicKeyPem(byte[] publicKeyDer) {
        return toPem("PUBLIC KEY", publicKeyDer);
    }

    /**
     * Export private key DER bytes as PEM string (PKCS#8 PrivateKeyInfo).
     */
    public static String exportPrivateKeyPem(byte[] privateKeyDer) {
        return toPem("PRIVATE KEY", privateKeyDer);
    }

    /**
     * Import PEM-encoded public key, returning raw DER bytes.
     */
    public static byte[] importPublicKeyPem(String pem) {
        return fromPem(pem, "PUBLIC KEY");
    }

    /**
     * Import PEM-encoded private key, returning raw DER bytes.
     */
    public static byte[] importPrivateKeyPem(String pem) {
        return fromPem(pem, "PRIVATE KEY");
    }

    private static String toPem(String type, byte[] der) {
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN ").append(type).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            int end = Math.min(i + 64, b64.length());
            sb.append(b64, i, end).append('\n');
        }
        sb.append("-----END ").append(type).append("-----\n");
        return sb.toString();
    }

    private static byte[] fromPem(String pem, String type) {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int start = pem.indexOf(begin);
        int finish = pem.indexOf(end);
        if (start == -1 || finish == -1) {
            throw new IllegalArgumentException("Invalid PEM: missing " + type + " boundaries");
        }
        String b64 = pem.substring(start + begin.length(), finish).replaceAll("\\s", "");
        return Base64.getDecoder().decode(b64);
    }

}