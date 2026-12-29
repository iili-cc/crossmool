package cc.iili.tools.crossmool.tool;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;

/**
 * SM4 (Chinese national standard) symmetric encryption utility (GCM mode).
 * Provides two implementations: Bouncy Castle native API and JCA standard API.
 * Depends only on bcprov-jdkXXon, no other third-party libraries.
 * 
 * Supports both Hex and Base64 encoding, Hex is the default and Hex is checked first.
 * 
 * Parameter order convention: the 1st parameter is the key (password), the 2nd parameter is the
 * plaintext (encrypt) / ciphertext (decrypt), remaining parameters follow at 3, 4, 5...
 * 
 * Encrypt: use encrypt(String key, String plaintext) to Hex, encrypt(String key, String plaintext, true) to Base64
 * Decrypt: use decrypt(String key, String ciphertext) auto-detect Hex/Base64
 *
 * <p><b>SM4-GCM AAD (additional authenticated data):</b> every GCM entry point also has an
 * overload taking a trailing {@code byte[] aad}. The AAD is authenticated by the tag but is
 * <b>not</b> part of the wire format {@code Hex|Base64(IV[12] || CT || Tag[16])} — it is a
 * parameter both peers must agree on out of band. Encryptor and decryptor AADs must match
 * exactly; any mismatch (including "no AAD" vs "AAD") fails with
 * {@link SecurityException} and never yields plaintext. {@code null}/empty AAD is byte-for-byte
 * identical to the AAD-less overloads, so existing ciphertexts and callers are unaffected.
 * When no AAD is needed, every AAD-less overload is a thin delegation to its AAD sibling with a
 * {@code null} AAD — {@link #encryptGcmHex(byte[], byte[])} and
 * {@link #encryptGcmBase64(byte[], byte[])} are the shortest such paths (random IV, no AAD).
 * CBC/ECB have no AAD (both are deprecated).
 */
public class SM4Util {

	static {
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	private static final String ALGORITHM_NAME = "SM4";
	private static final int KEY_SIZE_BITS = 128;
	private static final int KEY_SIZE_BYTES = KEY_SIZE_BITS / 8; // 16 bytes

	/**
	 * Process-wide CSPRNG shared by every random value this class produces.
	 *
	 * <p>{@link SecureRandom} is thread-safe, so a single instance is enough for all callers;
	 * recreating it per call only adds provider-seeding cost and mixes several independent
	 * randomness sources into one process. The provider default ({@code SHA1PRNG} seeded from
	 * the OS entropy source) is used on purpose: no predictable seed is ever supplied here.
	 */
	private static final SecureRandom RNG = new SecureRandom();

	// GCM recommended parameters
	private static final int GCM_IV_LENGTH_BYTES = 12;  // 96 bits, recommended
	private static final int GCM_TAG_LENGTH_BITS = 128; // authentication tag length, 128 bits
	private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8; // 16 bytes
	/** Minimum wire size of a GCM value: IV (12) + authentication tag (16). */
	private static final int GCM_MIN_LENGTH_BYTES = GCM_IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES; // 28

	// ========================
	// 1. generate key
	// ========================

	/**
	 * generate 128 bits (16 bytes) random SM4 cryptography key (byte array)
	 */
	public static byte[] generateKey() {
		byte[] key = new byte[KEY_SIZE_BYTES];
		RNG.nextBytes(key);
		return key;
	}

	/**
	 * generate Hex format SM4 key (32 bytes)
	 */
	public static String generateKeyAsHex() {
		return HexUtil.encodeHexStr(generateKey());
	}

	/**
	 * generate Base64 format SM4 key
	 */
	public static String generateKeyAsBase64() {
		return Base64Util.encodeBase64Str(generateKey());
	}

	/**
	 * generate SM4 key with format flag (default Hex)
	 */
	public static String generateKeyAsString(boolean toBase64) {
		if (toBase64) {
			return generateKeyAsBase64();
		}
		return generateKeyAsHex();
	}

	/**
	 * parse SM4 key from Hex string to byte array (case-insensitive)
	 */
	public static byte[] parseHexKey(String hexKey) {
		return HexUtil.decodeHexStr(hexKey);
	}

	/**
	 * parse SM4 key from Base64 string to byte array
	 */
	public static byte[] parseBase64Key(String base64Key) {
		return Base64Util.decodeBase64Str(base64Key);
	}

	/**
	 * parse key from string, auto-detect Hex or Base64 format (Hex first)
	 */
	public static byte[] parseKey(String key) {
		if (key == null || key.isBlank()) {
			throw new IllegalArgumentException("key cannot be null or blank");
		}
		// Hex first
		if (HexUtil.isHexString(key)) {
			return HexUtil.decodeHexStr(key);
		} else if (Base64Util.isBase64String(key)) {
			return Base64Util.decodeBase64Str(key);
		} else {
			throw new IllegalArgumentException("key must be Hex string or Base64 string");
		}
	}

	/**
	 * generate a random GCM IV (initialization vector)
	 */
	public static byte[] generateGcmIv() {
		byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
		RNG.nextBytes(iv);
		return iv;
	}

	/**
	 * Resolve the IV for a GCM operation: a random IV when none is supplied, otherwise a
	 * defensive copy of the caller's array after checking its length.
	 *
	 * <p>{@code null} or {@code new byte[0]} means "no IV supplied" and yields a random 12-byte
	 * IV; any other length that is not 12 bytes throws {@link IllegalArgumentException}. The
	 * permissive empty-array handling matches the library-wide rule of the other language
	 * bindings, and the wire format stays {@code Hex|Base64(IV(12) || CT || Tag(16))}.
	 *
	 * @param iv caller-supplied IV, may be null or empty
	 * @return a 12-byte IV owned by this class
	 * @throws IllegalArgumentException if iv is supplied, non-empty and not 12 bytes long
	 */
	private static byte[] resolveGcmIv(byte[] iv) {
		if (iv == null || iv.length == 0) {
			return generateGcmIv();
		}
		if (iv.length != GCM_IV_LENGTH_BYTES) {
			throw new IllegalArgumentException("GCM IV must be " + GCM_IV_LENGTH_BYTES + " bytes");
		}
		return iv.clone();
	}

	/**
	 * Normalize caller-supplied AAD for a GCM operation.
	 *
	 * <p>{@code null} and a zero-length array both mean "no AAD" and are normalized to
	 * {@code null}, which keeps the MAC input identical to the pre-AAD implementation: an empty
	 * AAD contributes no bytes to the GCM GHASH, so
	 * {@code encryptGcmHex(key, pt, iv)} and {@code encryptGcmHex(key, pt, iv, EMPTY_AAD)}
	 * produce the same string. Non-empty AAD is defensively copied so a caller mutating its array
	 * afterwards cannot silently change the authenticated bytes.
	 *
	 * @param aad caller-supplied AAD, may be null
	 * @return {@code null} for "no AAD", otherwise a private copy of the AAD bytes
	 */
	private static byte[] resolveGcmAad(byte[] aad) {
		if (aad == null || aad.length == 0) {
			return null;
		}
		return aad.clone();
	}

	// ========================
	// 2. Native Bouncy Castle API - GCM mode
	// ========================

	/**
	 * GCM encryption (native API) - returns: Base64(IV + ciphertext (with authentication tag))
	 *
	 * @param key   16-byte secret key
	 * @param input plaintext byte array
	 * @return Base64-encoded IV + ciphertext
	 * @deprecated legacy entry point kept for existing callers. Its wire format is
	 *             <b>Base64 only</b>, which does not match the library's Hex-by-default
	 *             contract. Use {@link #encryptGcmHex(byte[], byte[], byte[])},
	 *             {@link #encryptGcmBase64(byte[], byte[], byte[])} or
	 *             {@link #encrypt(byte[], byte[])} instead.
	 */
	@Deprecated
	public static String encryptGcmNative(byte[] key, byte[] input) {
		return encryptGcmNative(key, input, null);
	}

	/**
	 * GCM encryption (native API)
	 *
	 * @param key 16-byte secret key
	 * @param input plaintext
	 * @param iv    optional; {@code null} or {@code new byte[0]} generates a random 12-byte IV,
	 *              any other non-12-byte length throws {@link IllegalArgumentException}
	 * @return Base64-encoded IV + ciphertext
	 * @deprecated legacy entry point kept for existing callers; output is Base64 only.
	 *             Use {@link #encryptGcmHex(byte[], byte[], byte[])} or
	 *             {@link #encryptGcmBase64(byte[], byte[], byte[])} instead.
	 */
	@Deprecated
	public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv) {
		return encryptGcmNative(key, input, iv, null);
	}

	/**
	 * GCM encryption (native Bouncy Castle API) with additional authenticated data (AAD).
	 *
	 * <p>The AAD enters the authentication tag but <b>not</b> the wire format: the output is still
	 * {@code Base64(IV || ciphertext || tag)}, so the AAD is a contract between the two peers and
	 * must be supplied identically on decryption. Passing {@code null} or an empty array is
	 * byte-for-byte identical to {@link #encryptGcmNative(byte[], byte[], byte[])} (AAD is not
	 * part of the MAC input when it is empty), so existing ciphertexts and callers are unaffected.
	 *
	 * <p><b>Java's "native" path is Bouncy Castle's lightweight API — there is no GmSSL JNI
	 * binding in this library</b>, and BC's {@link AEADParameters} carries the associated text
	 * natively, so AAD is fully supported here (no {@code UnsupportedOperationException}).
	 *
	 * @param key   16-byte secret key
	 * @param input plaintext
	 * @param iv    optional; {@code null} or {@code new byte[0]} generates a random 12-byte IV,
	 *              any other non-12-byte length throws {@link IllegalArgumentException}
	 * @param aad   additional authenticated data; null or empty means "no AAD"
	 * @return Base64-encoded IV + ciphertext + tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmNative(byte[] key, byte[] input, byte[] iv, byte[] aad) {
		validateKey(key);
		// No extra plaintext null check here on purpose: the legacy 3-arg overload wrapped a null
		// input as RuntimeException("SM4 GCM native encryption failed"), and this overload must not
		// change that observable behavior for existing callers.
		byte[] ivBytes = resolveGcmIv(iv);
		byte[] aadBytes = resolveGcmAad(aad);
		try {
			byte[][] sealed = gcmSeal(key, ivBytes, input, aadBytes);
			return Base64.getEncoder().encodeToString(wireGcm(sealed[0], sealed[1]));
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM native encryption failed", e);
		}
	}

	/**
	 * GCM decryption (native API)
	 *
	 * <p>Authentication failure is reported as {@link SecurityException} with the Bouncy Castle
	 * {@link InvalidCipherTextException} kept as the {@code cause}: "the ciphertext (or its tag)
	 * is not authentic" stays distinguishable from a programming error, and no plaintext is ever
	 * returned when the tag does not verify.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @return decrypted plaintext byte array
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 * @deprecated legacy native entry point kept for existing callers. Use
	 *             {@link #decryptGcm(byte[], String)} or {@link #decryptToBytes(byte[], String)}
	 *             instead; the wire format is unchanged (Hex by default, Base64 auto-detected).
	 */
	@Deprecated
	public static byte[] decryptGcmNative(byte[] key, String encodedData) {
		return decryptGcmNative(key, encodedData, null);
	}

	/**
	 * GCM decryption (native Bouncy Castle API) with additional authenticated data (AAD).
	 *
	 * <p>The AAD must be exactly the bytes the encryptor authenticated. A mismatch — including
	 * "the record was encrypted with AAD but the decryptor passes none/empty", or the reverse —
	 * makes the tag check fail and this method throws
	 * {@link SecurityException} with the original {@link InvalidCipherTextException} as
	 * {@code cause}. It never returns unauthenticated plaintext and never silently treats a
	 * missing AAD as an empty one after the fact.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @param aad         additional authenticated data; null or empty means "no AAD"
	 * @return decrypted plaintext byte array
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed (AAD or ciphertext
	 *                                  does not match)
	 */
	public static byte[] decryptGcmNative(byte[] key, String encodedData, byte[] aad) {
		validateKey(key);
		// Decode and validate outside the catch-all: an IllegalArgumentException about the input
		// format must stay an IllegalArgumentException, not become a RuntimeException wrapper.
		byte[] data = decodeGcmData(encodedData);
		byte[] aadBytes = resolveGcmAad(aad);
		byte[][] parts = splitGcmWire(data);
		try {
			return gcmOpen(key, parts[0], parts[1], aadBytes);
		} catch (InvalidCipherTextException e) {
			// 认证标签校验失败：这是"数据被篡改/密钥不对"的安全结论，不能混进通用 RuntimeException。
			throw new SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", e);
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM native decryption failed", e);
		}
	}

	/**
	 * GCM decryption returning string (native API).
	 *
	 * <p><b>Only valid for UTF-8 text.</b> Arbitrary binary plaintext decoded through a
	 * {@code String} becomes "decryption succeeded but the content is corrupted" — the exact
	 * silent-corruption failure mode this library refuses to offer. Use
	 * {@link #decryptGcm(byte[], String)} / {@link #decryptGcmNative(byte[], String)} for bytes.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @return the plaintext interpreted as UTF-8 text
	 * @deprecated use {@link #decryptGcm(byte[], String)} and decode the returned bytes with an
	 *             explicit charset; this String outlet is UTF-8-text-only and lossy for binary
	 *             payloads.
	 */
	@Deprecated
	public static String decryptGcmNativeToString(byte[] key, String encodedData) {
		return decryptGcmNativeToString(key, encodedData, null);
	}

	/**
	 * GCM decryption returning string (native API) with additional authenticated data (AAD).
	 *
	 * <p><b>Only valid for UTF-8 text</b>, same caveat as
	 * {@link #decryptGcmNativeToString(byte[], String)}. Prefer
	 * {@link #decryptGcm(byte[], String, byte[])} for bytes.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @param aad         additional authenticated data; null or empty means "no AAD"
	 * @return the plaintext interpreted as UTF-8 text
	 * @throws SecurityException authentication tag verification failed (AAD mismatch counts)
	 */
	public static String decryptGcmNativeToString(byte[] key, String encodedData, byte[] aad) {
		return new String(decryptGcmNative(key, encodedData, aad), StandardCharsets.UTF_8);
	}

	// ========================
	// 3. JCA standard API - GCM mode
	// ========================

	/**
	 * GCM encryption (JCA API) - returns Base64(IV + ciphertext)
	 *
	 * @param key       16-byte secret key
	 * @param plainText plaintext string
	 * @return Base64-encoded IV + ciphertext
	 * @deprecated legacy JCA entry point kept for existing callers; output is Base64 only and
	 *             the plaintext must be UTF-8 text. Use
	 *             {@link #encryptGcmHex(byte[], byte[], byte[])} or
	 *             {@link #encryptGcmBase64(byte[], byte[], byte[])} instead.
	 */
	@Deprecated
	public static String encryptGcmJca(byte[] key, String plainText) {
		return encryptGcmJca(key, plainText, null);
	}

	/**
	 * GCM encryption (JCA API)
	 *
	 * @param key       16-byte secret key
	 * @param plainText plaintext string
	 * @param iv        optional; {@code null} or {@code new byte[0]} generates a random 12-byte IV,
	 *                  any other non-12-byte length throws {@link IllegalArgumentException}
	 * @return Base64-encoded IV + ciphertext
	 * @deprecated legacy JCA entry point kept for existing callers; output is Base64 only and
	 *             the plaintext must be UTF-8 text. Use
	 *             {@link #encryptGcmHex(byte[], byte[], byte[])} or
	 *             {@link #encryptGcmBase64(byte[], byte[], byte[])} instead.
	 */
	@Deprecated
	public static String encryptGcmJca(byte[] key, String plainText, byte[] iv) {
		return encryptGcmJca(key, plainText, iv, null);
	}

	/**
	 * GCM encryption (JCA API) with additional authenticated data (AAD).
	 *
	 * <p>The AAD is fed to the provider through {@link Cipher#updateAAD(byte[])} so it is covered
	 * by the authentication tag. Wire format is unchanged —
	 * {@code Base64(IV || ciphertext || tag)} — AAD never travels in it. An empty/absent AAD
	 * reproduces the plain {@link #encryptGcmJca(byte[], String, byte[])} output exactly.
	 *
	 * @param key       16-byte secret key
	 * @param plainText plaintext string (UTF-8)
	 * @param iv        optional; {@code null} or {@code new byte[0]} generates a random 12-byte IV,
	 *                  any other non-12-byte length throws {@link IllegalArgumentException}
	 * @param aad       additional authenticated data; null or empty means "no AAD"
	 * @return Base64-encoded IV + ciphertext + tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmJca(byte[] key, String plainText, byte[] iv, byte[] aad) {
		validateKey(key);
		if (plainText == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] ivBytes = resolveGcmIv(iv);
		byte[] aadBytes = resolveGcmAad(aad);
		try {
			Cipher cipher = Cipher.getInstance("SM4/GCM/NoPadding", "BC");
			SecretKeySpec keySpec = new SecretKeySpec(key, ALGORITHM_NAME);
			GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, ivBytes);
			cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
			freezeAad(cipher, aadBytes);

			byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
			return Base64.getEncoder().encodeToString(wireGcm(ivBytes, cipherText));
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM JCA encryption failed", e);
		}
	}

	/**
	 * Authenticate the AAD on an already-initialized GCM {@link Cipher}.
	 *
	 * <p><b>Why {@code updateAAD} and not the 5-argument {@code GCMParameterSpec}:</b> the
	 * constructor {@code GCMParameterSpec(int, byte[], byte[], int, int)} only exists from
	 * <b>JDK 22</b> onward, and this library builds/tests on JDK 21 (release 17). {@code
	 * updateAAD(byte[])} has been part of the JCA AEAD contract since Java 7 and is the
	 * RFC 5116 equivalent: the bytes go into the same GCM GHASH, so the tag binds the AAD exactly
	 * as the spec-based constructor would (and it interoperates with the BC lightweight path,
	 * which is asserted by the tests).
	 *
	 * <p>Called after {@code Cipher.init} and before {@code doFinal}. A normalized {@code null}
	 * AAD (no AAD, or empty AAD) means <b>no</b> {@code updateAAD} call at all, keeping the
	 * AAD-less code path byte-for-byte what it was before AAD support existed.
	 *
	 * @param cipher initialized GCM cipher
	 * @param aad    normalized AAD, may be {@code null}
	 */
	private static void freezeAad(Cipher cipher, byte[] aad) {
		if (aad != null) {
			cipher.updateAAD(aad);
		}
	}

	/**
	 * GCM decryption returning the raw plaintext bytes (JCA API).
	 *
	 * <p>Byte-oriented counterpart of {@link #decryptGcmJca(byte[], String)}: arbitrary binary
	 * plaintext is returned as {@code byte[]} and never forced through a UTF-8 {@code String}.
	 * Authentication failure is reported as {@link SecurityException} whose {@code cause} is the
	 * original {@link AEADBadTagException}, so "the ciphertext was tampered with / wrong key"
	 * remains programmatically distinguishable from any other failure.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @return decrypted plaintext bytes
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 */
	public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData) {
		return decryptGcmJcaToBytes(key, encodedData, null);
	}

	/**
	 * GCM decryption returning the raw plaintext bytes (JCA API) with AAD.
	 *
	 * <p>Same contract as {@link #decryptGcmJcaToBytes(byte[], String)} plus the AAD: the tag is
	 * verified over {@code ciphertext || AAD}, so an AAD mismatch (including "encryptor used AAD,
	 * decryptor passes none") fails with {@link SecurityException} whose {@code cause} is the
	 * original {@link AEADBadTagException}. No plaintext is returned on failure.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @param aad         additional authenticated data; null or empty means "no AAD"
	 * @return decrypted plaintext bytes
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 */
	public static byte[] decryptGcmJcaToBytes(byte[] key, String encodedData, byte[] aad) {
		validateKey(key);
		byte[] data = decodeGcmData(encodedData);
		byte[] aadBytes = resolveGcmAad(aad);
		byte[][] parts = splitGcmWire(data);
		try {
			Cipher cipher = Cipher.getInstance("SM4/GCM/NoPadding", "BC");
			SecretKeySpec keySpec = new SecretKeySpec(key, ALGORITHM_NAME);
			GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, parts[0]);
			cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
			freezeAad(cipher, aadBytes);

			return cipher.doFinal(parts[1]);
		} catch (AEADBadTagException e) {
			// Cause is preserved: callers can tell an authentication failure from a code bug.
			throw new SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", e);
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM JCA decryption failed", e);
		}
	}

	/**
	 * GCM decryption (JCA API).
	 *
	 * <p><b>Only valid for UTF-8 text.</b> The plaintext bytes are decoded with the UTF-8 charset,
	 * so binary payloads would come back corrupted while looking like a successful decryption.
	 * For arbitrary bytes use {@link #decryptGcmJcaToBytes(byte[], String)},
	 * {@link #decryptGcm(byte[], String)} or {@link #decryptToBytes(byte[], String)}.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @return decrypted plaintext as UTF-8 text
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 * @deprecated String outlet is UTF-8-text-only (lossy for binary plaintext). Use
	 *             {@link #decryptGcm(byte[], String)} and decode the bytes yourself, or
	 *             {@link #decryptGcmJcaToBytes(byte[], String)} for the JCA stack.
	 */
	@Deprecated
	public static String decryptGcmJca(byte[] key, String encodedData) {
		return decryptGcmJca(key, encodedData, null);
	}

	/**
	 * GCM decryption (JCA API) with AAD.
	 *
	 * <p><b>Only valid for UTF-8 text</b> — same caveat as {@link #decryptGcmJca(byte[], String)}.
	 * Use {@link #decryptGcmJcaToBytes(byte[], String, byte[])} or
	 * {@link #decryptGcm(byte[], String, byte[])} for arbitrary bytes.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded (IV + ciphertext + tag)
	 * @param aad         additional authenticated data; null or empty means "no AAD"
	 * @return decrypted plaintext as UTF-8 text
	 * @throws SecurityException authentication tag verification failed (AAD mismatch counts)
	 */
	public static String decryptGcmJca(byte[] key, String encodedData, byte[] aad) {
		return new String(decryptGcmJcaToBytes(key, encodedData, aad), StandardCharsets.UTF_8);
	}

	// ========================
	// 4. Encrypt/decrypt methods supporting both Hex and Base64 encoding (refer to SM2Util)
	// ========================

	/**
	 * GCM encryption, returns Hex format (IV + ciphertext + tag)
	 */
	public static String encryptToHex(byte[] key, byte[] plaintext) {
		return encrypt(key, plaintext, false);
	}

	/**
	 * GCM encryption, returns Base64 format (IV + ciphertext + tag)
	 */
	public static String encryptToBase64(byte[] key, byte[] plaintext) {
		return encrypt(key, plaintext, true);
	}

	/**
	 * GCM encryption, supports both Hex and Base64 output
	 * 
	 * @param key       key byte array
	 * @param plaintext plaintext byte array
	 * @param toBase64  true returns Base64, false returns Hex
	 * @return encryption result (Hex or Base64 format)
	 */
	public static String encrypt(byte[] key, byte[] plaintext, boolean toBase64) {
		return encryptGcm(key, plaintext, null, null, toBase64);
	}

	/**
	 * GCM encryption without AAD: random 12-byte IV, output {@code Hex(IV || ciphertext || tag)}.
	 *
	 * <p><b>This is the shortest path for "just encrypt, no AAD"</b>: the IV is generated from the
	 * process CSPRNG ({@link #generateGcmIv()}) and prepended to the wire value, so decryption only
	 * needs the key — {@code decryptGcm(key, encryptGcmHex(key, plaintext))} round-trips.
	 *
	 * <p>Wire format: {@code Hex(IV[12] || CT || Tag[16])}. <b>No AAD is used</b>; this overload is
	 * exactly equivalent to {@code encryptGcmHex(key, plaintext, iv, null)} with a fresh random IV.
	 * If you need AAD, use {@link #encryptGcmHex(byte[], byte[], byte[], byte[])} and pass it
	 * explicitly — AAD is authenticated by the tag but never carried in the wire value.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @return Hex string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length is invalid or plaintext is null
	 */
	public static String encryptGcmHex(byte[] key, byte[] plaintext) {
		return encryptGcmHex(key, plaintext, generateGcmIv());
	}

	/**
	 * GCM encryption without AAD: random 12-byte IV, output {@code Base64(IV || ciphertext || tag)}.
	 *
	 * <p>Base64 twin of {@link #encryptGcmHex(byte[], byte[])}; the IV comes from the process
	 * CSPRNG ({@link #generateGcmIv()}) and is prepended to the wire value. Equivalent to
	 * {@code encryptGcmBase64(key, plaintext, iv, null)} with a fresh random IV, i.e. "no AAD"
	 * spelled the same way as passing {@code null} there.
	 *
	 * <p>Wire format: {@code Base64(IV[12] || CT || Tag[16])}. For AAD use
	 * {@link #encryptGcmBase64(byte[], byte[], byte[], byte[])}.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @return Base64 string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length is invalid or plaintext is null
	 */
	public static String encryptGcmBase64(byte[] key, byte[] plaintext) {
		return encryptGcmBase64(key, plaintext, generateGcmIv());
	}

	/**
	 * GCM encryption with a caller-supplied IV, returned as Hex(IV || ciphertext || tag).
	 *
	 * <p>This entry point exists for deterministic cross-language test vectors and for callers
	 * that manage their own IV (for example a counter or a value negotiated by a protocol).
	 * Reusing an IV with the same key destroys GCM confidentiality and authenticity, so use
	 * {@link #encrypt(byte[], byte[])} unless the IV lifecycle is handled by the caller.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @param iv        12-byte IV; {@code null} or {@code new byte[0]} means a random 12-byte IV
	 *                 is generated, any other non-12-byte length throws
	 *                 {@link IllegalArgumentException}
	 * @return Hex string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv) {
		return encryptGcm(key, plaintext, iv, null, false);
	}

	/**
	 * GCM encryption with a caller-supplied IV and additional authenticated data, returned as
	 * {@code Hex(IV || ciphertext || tag)}.
	 *
	 * <p>Wire format is unchanged: the AAD is authenticated by the tag but never encoded into the
	 * output, so both peers must agree on it out of band. Empty or {@code null} AAD yields exactly
	 * the same string as {@link #encryptGcmHex(byte[], byte[], byte[])} — old ciphertexts and old
	 * callers stay compatible.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @param iv        12-byte IV; {@code null} or {@code new byte[0]} means a random 12-byte IV
	 *                 is generated, any other non-12-byte length throws
	 *                 {@link IllegalArgumentException}
	 * @param aad       additional authenticated data; null or empty means "no AAD"
	 * @return Hex string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmHex(byte[] key, byte[] plaintext, byte[] iv, byte[] aad) {
		return encryptGcm(key, plaintext, iv, aad, false);
	}

	/**
	 * GCM encryption with a caller-supplied IV, returned as Base64(IV || ciphertext || tag).
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @param iv        12-byte IV; {@code null} or {@code new byte[0]} means a random 12-byte IV
	 *                 is generated, any other non-12-byte length throws
	 *                 {@link IllegalArgumentException}
	 * @return Base64 string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv) {
		return encryptGcm(key, plaintext, iv, null, true);
	}

	/**
	 * GCM encryption with a caller-supplied IV and additional authenticated data, returned as
	 * {@code Base64(IV || ciphertext || tag)}.
	 *
	 * <p>Same AAD contract as {@link #encryptGcmHex(byte[], byte[], byte[], byte[])}; empty or
	 * {@code null} AAD reproduces {@link #encryptGcmBase64(byte[], byte[], byte[])} byte for byte.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext plaintext byte array
	 * @param iv        12-byte IV; {@code null} or {@code new byte[0]} means a random 12-byte IV
	 *                 is generated, any other non-12-byte length throws
	 *                 {@link IllegalArgumentException}
	 * @param aad       additional authenticated data; null or empty means "no AAD"
	 * @return Base64 string of IV || ciphertext || tag
	 * @throws IllegalArgumentException if the key length or the IV length is invalid
	 */
	public static String encryptGcmBase64(byte[] key, byte[] plaintext, byte[] iv, byte[] aad) {
		return encryptGcm(key, plaintext, iv, aad, true);
	}

	/**
	 * Single GCM encryption implementation shared by every public entry point.
	 *
	 * @param key       16-byte secret key
	 * @param plaintext the plaintext bytes
	 * @param iv        12-byte IV, or null/empty to generate a random one
	 * @param aad       normalized AAD (null or non-empty); authenticated by the tag, never encoded
	 * @param toBase64  true for Base64 output, false for Hex output
	 * @return the encoded IV || ciphertext || tag
	 */
	private static String encryptGcm(byte[] key, byte[] plaintext, byte[] iv, byte[] aad, boolean toBase64) {
		validateKey(key);
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] ivBytes = resolveGcmIv(iv);
		byte[] aadBytes = resolveGcmAad(aad);
		try {
			byte[][] sealed = gcmSeal(key, ivBytes, plaintext, aadBytes);
			byte[] result = wireGcm(sealed[0], sealed[1]);
			if (toBase64) {
				return Base64.getEncoder().encodeToString(result);
			}
			return HexUtil.encodeHexStr(result);
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM encryption failed", e);
		}
	}

	/**
	 * The one and only Bouncy Castle GCM encryption core.
	 *
	 * <p>Every encrypting entry point ({@code encryptGcm}, {@code encryptGcmNative}, and through
	 * them {@code encryptGcmHex}/{@code encryptGcmBase64}/{@code encrypt}/{@code encryptToHex}/
	 * {@code encryptToBase64}) ends up here, so the tag length, the AEAD parameter wiring and the
	 * output layout exist exactly once. The JCA {@code encryptGcmJca} stack keeps its own cipher
	 * (it is a separate provider path on purpose) but shares {@link #wireGcm(byte[], byte[])}.
	 *
	 * <p>Parameter normalization is the <b>caller's</b> job: {@code iv} must already be a 12-byte
	 * array (see {@link #resolveGcmIv(byte[])}) and {@code aad} must already be normalized
	 * ({@code null} means "no AAD", see {@link #resolveGcmAad(byte[])}). That split keeps
	 * {@link IllegalArgumentException} for a bad IV out of the callers' {@code catch (Exception)}
	 * blocks, where it would be re-wrapped as a {@link RuntimeException}.
	 *
	 * @param key   16-byte secret key
	 * @param iv    normalized 12-byte IV
	 * @param plain plaintext bytes
	 * @param aad   normalized AAD, {@code null} for "no AAD"
	 * @return {@code {iv, ciphertext || tag}} — two freshly allocated arrays
	 * @throws InvalidCipherTextException never in practice for encryption; declared because BC's
	 *                                    {@code doFinal} declares it
	 */
	private static byte[][] gcmSeal(byte[] key, byte[] iv, byte[] plain, byte[] aad)
		throws InvalidCipherTextException {
		GCMModeCipher cipher = GCMBlockCipher.newInstance(new SM4Engine());
		AEADParameters parameters = new AEADParameters(
			new KeyParameter(key),
			GCM_TAG_LENGTH_BITS,
			iv,
			aad
		);
		cipher.init(true, parameters);

		byte[] output = new byte[cipher.getOutputSize(plain.length)];
		int len = cipher.processBytes(plain, 0, plain.length, output, 0);
		len += cipher.doFinal(output, len);

		// Fresh array: ciphertext and tag are copied out, never aliased into a reusable buffer.
		byte[] cipherText = new byte[len];
		System.arraycopy(output, 0, cipherText, 0, len);
		return new byte[][] { iv, cipherText };
	}

	/**
	 * The one and only Bouncy Castle GCM decryption core.
	 *
	 * <p>Shared by {@code decryptToBytes} (the canonical path, plus {@code decryptGcm}/{@code
	 * decrypt}/{@code decryptToBytes}) and by {@code decryptGcmNative}. The tag check happens in
	 * {@code doFinal}: an {@link InvalidCipherTextException} here means "wrong key, tampered
	 * ciphertext, or AAD mismatch" and is mapped by each caller to its own
	 * {@link SecurityException} with the original exception as {@code cause}. No plaintext is ever
	 * returned on failure.
	 *
	 * @param key        16-byte secret key
	 * @param iv         IV recovered from the wire value (12 bytes)
	 * @param cipherText ciphertext including the trailing authentication tag
	 * @param aad        normalized AAD, {@code null} for "no AAD"
	 * @return the authenticated plaintext
	 * @throws InvalidCipherTextException the authentication tag did not verify
	 */
	private static byte[] gcmOpen(byte[] key, byte[] iv, byte[] cipherText, byte[] aad)
		throws InvalidCipherTextException {
		GCMModeCipher cipher = GCMBlockCipher.newInstance(new SM4Engine());
		AEADParameters parameters = new AEADParameters(
			new KeyParameter(key),
			GCM_TAG_LENGTH_BITS,
			iv,
			aad
		);
		cipher.init(false, parameters);

		byte[] output = new byte[cipher.getOutputSize(cipherText.length)];
		int len = cipher.processBytes(cipherText, 0, cipherText.length, output, 0);
		len += cipher.doFinal(output, len);

		byte[] result = new byte[len];
		System.arraycopy(output, 0, result, 0, len);
		return result;
	}

	/**
	 * Build the GCM wire value {@code IV[12] || ciphertext || tag[16]}.
	 *
	 * @param iv         the IV to prepend
	 * @param cipherText ciphertext including the trailing tag
	 * @return a newly allocated array holding both
	 */
	private static byte[] wireGcm(byte[] iv, byte[] cipherText) {
		byte[] result = new byte[iv.length + cipherText.length];
		System.arraycopy(iv, 0, result, 0, iv.length);
		System.arraycopy(cipherText, 0, result, iv.length, cipherText.length);
		return result;
	}

	/**
	 * Split a decoded GCM wire value into {@code {iv, ciphertext || tag}}.
	 *
	 * <p>Only meaningful after {@link #decodeGcmData(String)}, which already rejects anything
	 * shorter than {@code IV(12) + tag(16)}; the split therefore never produces a negative length.
	 *
	 * @param data decoded wire bytes
	 * @return {@code {iv, ciphertext || tag}}
	 */
	private static byte[][] splitGcmWire(byte[] data) {
		byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
		byte[] cipherText = new byte[data.length - GCM_IV_LENGTH_BYTES];
		System.arraycopy(data, 0, iv, 0, GCM_IV_LENGTH_BYTES);
		System.arraycopy(data, GCM_IV_LENGTH_BYTES, cipherText, 0, cipherText.length);
		return new byte[][] { iv, cipherText };
	}

	/**
	 * GCM encryption, supports both Hex and Base64 output (default Hex)
	 * 
	 * @param key       key byte array
	 * @param plaintext plaintext byte array
	 * @return encryption result (Hex format)
	 */
	public static String encrypt(byte[] key, byte[] plaintext) {
		return encrypt(key, plaintext, false);
	}

	/**
	 * GCM encryption, supports both Hex and Base64 output
	 * 
	 * @param key       key string (Hex or Base64 format)
	 * @param plaintext plaintext string (UTF-8 encoded)
	 * @param toBase64  true returns Base64, false returns Hex
	 * @return encryption result (Hex or Base64 format)
	 */
	public static String encrypt(String key, String plaintext, boolean toBase64) {
		// 先解析 key，再取明文：参数顺序与其余 7 种语言一致（key 在前），且 key 非法时立刻报错。
		byte[] keyBytes = parseKey(key);
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
		return encrypt(keyBytes, plaintextBytes, toBase64);
	}

	/**
	 * GCM encryption, supports both Hex and Base64 output (default Hex)
	 * 
	 * @param key       key string (Hex or Base64 format)
	 * @param plaintext plaintext string (UTF-8 encoded)
	 * @return encryption result (Hex format)
	 */
	public static String encrypt(String key, String plaintext) {
		return encrypt(key, plaintext, false);
	}

	/**
	 * GCM decryption, supports both Hex and Base64 input
	 * 
	 * @param key        key byte array
	 * @param ciphertext ciphertext string (Hex or Base64 format, auto-detected)
	 * @return decrypted plaintext byte array
	 */
	public static byte[] decryptToBytes(byte[] key, String ciphertext) {
		return decryptToBytes(key, ciphertext, null);
	}

	/**
	 * GCM decryption (Hex or Base64 in, raw bytes out) with additional authenticated data.
	 *
	 * <p>The AAD is not carried by the wire value; the decryptor must supply exactly the bytes the
	 * encryptor authenticated. Any mismatch — wrong AAD, AAD omitted for an AAD-protected record,
	 * or AAD supplied for a record encrypted without one — fails the tag check and surfaces as
	 * {@link SecurityException}. It is never downgraded to "assume empty AAD".
	 *
	 * @param key       16-byte secret key
	 * @param ciphertext Hex or Base64 encoded {@code IV || ciphertext || tag}
	 * @param aad       additional authenticated data; null or empty means "no AAD"
	 * @return decrypted plaintext bytes
	 * @throws IllegalArgumentException input is not decodable or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 */
	public static byte[] decryptToBytes(byte[] key, String ciphertext, byte[] aad) {
		validateKey(key);
		byte[] data = decodeGcmData(ciphertext);
		byte[] aadBytes = resolveGcmAad(aad);
		byte[][] parts = splitGcmWire(data);

		try {
			return gcmOpen(key, parts[0], parts[1], aadBytes);
		} catch (InvalidCipherTextException e) {
			throw new SecurityException("SM4 GCM authentication failed: ciphertext or AAD has been tampered with", e);
		} catch (Exception e) {
			throw new RuntimeException("SM4 GCM decryption failed", e);
		}
	}

	/**
	 * GCM decryption, supports both Hex and Base64 input
	 * 
	 * @param key        key byte array
	 * @param ciphertext ciphertext string (Hex or Base64 format, auto-detected)
	 * @return decrypted plaintext string (UTF-8 encoded)
	 */
	public static String decrypt(byte[] key, String ciphertext) {
		byte[] decrypted = decryptToBytes(key, ciphertext);
		return new String(decrypted, StandardCharsets.UTF_8);
	}

	/**
	 * GCM decryption, supports both Hex and Base64 input.
	 * 
	 * @param key        key string (Hex or Base64 format)
	 * @param ciphertext ciphertext string (Hex or Base64 format, auto-detected)
	 * @return decrypted plaintext string (UTF-8 encoded)
	 */
	public static String decrypt(String key, String ciphertext) {
		byte[] keyBytes = parseKey(key);
		return decrypt(keyBytes, ciphertext);
	}

	/**
	 * Canonical GCM decryption: Hex or Base64 {@code IV || ciphertext || tag} in, raw
	 * plaintext bytes out.
	 *
	 * <p>This is the recommended replacement for the deprecated
	 * {@code decryptGcmNative}/{@code decryptGcmJca} stack. The wire format is unchanged
	 * (12-byte IV, 16-byte tag, Hex by default, Base64 auto-detected), so records produced by
	 * any of the entry points decrypt here.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded {@code IV || ciphertext || tag}
	 * @return decrypted plaintext bytes (never a charset-decoded String)
	 * @throws IllegalArgumentException input is null/blank/not decodable, or shorter than
	 *                                  {@code IV(12) + tag(16) = 28} bytes
	 * @throws SecurityException        authentication tag verification failed
	 */
	public static byte[] decryptGcm(byte[] key, String encodedData) {
		return decryptToBytes(key, encodedData);
	}

	/**
	 * Canonical GCM decryption with additional authenticated data: Hex or Base64
	 * {@code IV || ciphertext || tag} in, raw plaintext bytes out.
	 *
	 * <p>This is the AAD-enabled sibling of {@link #decryptGcm(byte[], String)}: the wire format
	 * is unchanged and AAD is a shared parameter, authenticated by the tag. AAD mismatch fails with
	 * {@link SecurityException} (same message and cause family as a tag mismatch) and no plaintext
	 * is ever returned. Empty/{@code null} AAD behaves exactly like the AAD-less overload.
	 *
	 * @param key         16-byte secret key
	 * @param encodedData Hex or Base64 encoded {@code IV || ciphertext || tag}
	 * @param aad         additional authenticated data; null or empty means "no AAD"
	 * @return decrypted plaintext bytes
	 * @throws IllegalArgumentException input is null/blank/not decodable, or shorter than 28 bytes
	 * @throws SecurityException        authentication tag verification failed
	 */
	public static byte[] decryptGcm(byte[] key, String encodedData, byte[] aad) {
		return decryptToBytes(key, encodedData, aad);
	}

	// ========================
	// 5. CBC / ECB 兼容模式（已废弃，仅用于与老系统互通）
	//
	// 线格式（见 userdoc/sm4-cbc-ecb-spec.md）：
	//   CBC 输出 Hex(IV[16] || 密文)，默认随机 IV；
	//   ECB 输出 Hex(密文)，无 IV。
	// 填充固定 PKCS#7，块长 16，且始终至少追加一个填充块（明文长度为块整数倍时追加整块 0x10，
	// 空明文也产生一个填充块）。解密必须校验填充，校验失败直接抛异常，绝不返回未去填充的数据。
	// ========================

	/** CBC / ECB 的块长（字节），SM4 固定 16 */
	private static final int BLOCK_SIZE_BYTES = 16;

	/**
	 * 生成 16 字节随机 CBC IV。
	 *
	 * <p>与另外 7 种语言的 {@code generateCbcIv*} 对等：随机数生成本身是中性的，
	 * 因此**不标 {@code @Deprecated}**——哪怕调用方最终用 GCM，也可以拿它当通用随机源。
	 * 注意与 GCM 的 12 字节 IV 区分：CBC 只接受 16 字节。
	 *
	 * @return 16 字节随机 IV
	 */
	public static byte[] generateCbcIv() {
		return resolveCbcIv(null);
	}

	/**
	 * CBC 加密（随机 IV），输出 Hex(IV || 密文)。
	 *
	 * @param key       16 字节密钥
	 * @param plaintext 明文
	 * @return Hex(IV || 密文)
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM（{@link #encrypt(byte[], byte[])}）。
	 */
	@Deprecated
	public static String encryptCbc(byte[] key, byte[] plaintext) {
		return encryptCbc(key, plaintext, null);
	}

	/**
	 * CBC 加密（可显式指定 IV），输出 Hex(IV || 密文)。
	 *
	 * <p>显式 IV 只用于可复现的跨语言测试向量或调用方自行管理 IV 生命周期的场景。
	 * 用同一密钥重复使用同一 IV 会破坏 CBC 的语义安全性。
	 *
	 * @param key       16 字节密钥
	 * @param plaintext 明文
	 * @param iv        16 字节 IV；null 表示生成随机 IV
	 * @return Hex(IV || 密文)
	 * @throws IllegalArgumentException 密钥长度非法、IV 长度非法或明文为 null
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM（{@link #encryptGcmHex(byte[], byte[], byte[])}）。
	 */
	@Deprecated
	public static String encryptCbc(byte[] key, byte[] plaintext, byte[] iv) {
		validateKey(key);
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] ivBytes = resolveCbcIv(iv);
		byte[] padded = pkcs7Pad(plaintext);
		byte[] cipherText = sm4BlockCipher(padded, key, ivBytes, true);

		byte[] result = new byte[ivBytes.length + cipherText.length];
		System.arraycopy(ivBytes, 0, result, 0, ivBytes.length);
		System.arraycopy(cipherText, 0, result, ivBytes.length, cipherText.length);
		return HexUtil.encodeHexStr(result);
	}

	/**
	 * CBC 加密（可显式指定 IV），输出 Hex(IV || 密文)，与 {@link #encryptCbc(byte[], byte[], byte[])} 等价。
	 *
	 * @param key       16 字节密钥
	 * @param plaintext 明文
	 * @param iv        16 字节 IV；null 表示生成随机 IV
	 * @return Hex(IV || 密文)
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String encryptCbcHex(byte[] key, byte[] plaintext, byte[] iv) {
		return encryptCbc(key, plaintext, iv);
	}

	/**
	 * CBC 加密最短路径：明文按 UTF-8 编码，密钥为 32 个 Hex 字符，输出 Hex(IV || 密文)（随机 IV）。
	 *
	 * @param keyHex    32 个十六进制字符的密钥
	 * @param plaintext 明文（UTF-8）
	 * @return Hex(IV || 密文)
	 * @throws IllegalArgumentException 密钥不是合法 Hex 或长度不是 16 字节
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String encryptCbcHex(String keyHex, String plaintext) {
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] keyBytes = parseHexKeyStrict(keyHex);
		return encryptCbc(keyBytes, plaintext.getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * CBC 解密，输入 Hex(IV || 密文)，返回明文字节。
	 *
	 * @param key           16 字节密钥
	 * @param ciphertextHex Hex(IV || 密文)
	 * @return 明文字节
	 * @throws IllegalArgumentException 密文格式 / 长度非法，或 PKCS#7 填充非法
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static byte[] decryptCbcToBytes(byte[] key, String ciphertextHex) {
		validateKey(key);
		byte[] data = decodeHexWire(ciphertextHex, "CBC");
		// 至少一个 IV 块 + 一个密文块，且去掉 IV 后仍是整数个块
		if (data.length < BLOCK_SIZE_BYTES * 2 || (data.length - BLOCK_SIZE_BYTES) % BLOCK_SIZE_BYTES != 0) {
			throw new IllegalArgumentException(
				"invalid CBC ciphertext length: expected 16-byte IV followed by whole 16-byte blocks");
		}
		byte[] iv = new byte[BLOCK_SIZE_BYTES];
		byte[] cipherText = new byte[data.length - BLOCK_SIZE_BYTES];
		System.arraycopy(data, 0, iv, 0, BLOCK_SIZE_BYTES);
		System.arraycopy(data, BLOCK_SIZE_BYTES, cipherText, 0, cipherText.length);

		byte[] padded = sm4BlockCipher(cipherText, key, iv, false);
		return pkcs7Unpad(padded);
	}

	/**
	 * CBC 解密，输入 Hex(IV || 密文)，返回 UTF-8 明文字符串。
	 *
	 * @param key           16 字节密钥
	 * @param ciphertextHex Hex(IV || 密文)
	 * @return 明文（UTF-8）
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String decryptCbc(byte[] key, String ciphertextHex) {
		return new String(decryptCbcToBytes(key, ciphertextHex), StandardCharsets.UTF_8);
	}

	/**
	 * CBC 解密，输入 Hex(IV || 密文) 与 32 个十六进制字符的密钥，返回明文（UTF-8）。
	 *
	 * <p>与 {@link #encryptCbcHex(String, String)} 成对：加密和解密都不需要调用方自己做
	 * Hex 编解码。1.6.0 补上这个重载，避免"加密能传 hex key、解密却要 byte[]"的不对称。</p>
	 *
	 * @param keyHex        32 个十六进制字符的密钥
	 * @param ciphertextHex Hex(IV || 密文)
	 * @return 明文（UTF-8）
	 * @throws IllegalArgumentException 密钥 / 密文非法，或 PKCS#7 填充非法
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），只用于与既有老系统互通；
	 *             新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String decryptCbcHex(String keyHex, String ciphertextHex) {
		return decryptCbc(parseHexKeyStrict(keyHex), ciphertextHex);
	}

	/**
	 * ECB 解密，输入 Hex(密文) 与 32 个十六进制字符的密钥，返回明文（UTF-8）。
	 *
	 * <p>与 {@link #encryptEcbHex(byte[], byte[])} 的 hex key 形态成对，见
	 * {@link #decryptCbcHex(String, String)}。</p>
	 *
	 * @param keyHex        32 个十六进制字符的密钥
	 * @param ciphertextHex Hex(密文)
	 * @return 明文（UTF-8）
	 * @throws IllegalArgumentException 密钥 / 密文非法，或 PKCS#7 填充非法
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构，
	 *             只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String decryptEcbHex(String keyHex, String ciphertextHex) {
		return decryptEcb(parseHexKeyStrict(keyHex), ciphertextHex);
	}

	/**
	 * ECB 加密，输出 Hex(密文)。相同密钥 + 明文永远得到相同密文（会暴露明文结构）。
	 *
	 * @param key       16 字节密钥
	 * @param plaintext 明文
	 * @return Hex(密文)
	 * @throws IllegalArgumentException 密钥长度非法或明文为 null
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构（相同明文块
	 *             → 相同密文块），只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String encryptEcb(byte[] key, byte[] plaintext) {
		validateKey(key);
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] padded = pkcs7Pad(plaintext);
		return HexUtil.encodeHexStr(sm4BlockCipher(padded, key, null, true));
	}

	/**
	 * ECB 加密，输出 Hex(密文)，与 {@link #encryptEcb(byte[], byte[])} 等价。
	 *
	 * @param key       16 字节密钥
	 * @param plaintext 明文
	 * @return Hex(密文)
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构，
	 *             只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String encryptEcbHex(byte[] key, byte[] plaintext) {
		return encryptEcb(key, plaintext);
	}

	/**
	 * ECB 加密最短路径：明文按 UTF-8 编码，密钥为 32 个 Hex 字符，输出 Hex(密文)。
	 *
	 * @param keyHex    32 个十六进制字符的密钥
	 * @param plaintext 明文（UTF-8）
	 * @return Hex(密文)
	 * @throws IllegalArgumentException 密钥不是合法 Hex 或长度不是 16 字节
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构，
	 *             只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String encryptEcbHex(String keyHex, String plaintext) {
		if (plaintext == null) {
			throw new IllegalArgumentException("plaintext must not be null");
		}
		byte[] keyBytes = parseHexKeyStrict(keyHex);
		return encryptEcb(keyBytes, plaintext.getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * ECB 解密，输入 Hex(密文)，返回明文字节。
	 *
	 * @param key           16 字节密钥
	 * @param ciphertextHex Hex(密文)
	 * @return 明文字节
	 * @throws IllegalArgumentException 密文格式 / 长度非法，或 PKCS#7 填充非法
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构，
	 *             只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static byte[] decryptEcbToBytes(byte[] key, String ciphertextHex) {
		validateKey(key);
		byte[] data = decodeHexWire(ciphertextHex, "ECB");
		if (data.length == 0 || data.length % BLOCK_SIZE_BYTES != 0) {
			throw new IllegalArgumentException(
				"invalid ECB ciphertext length: expected a non-empty multiple of 16 bytes");
		}
		byte[] padded = sm4BlockCipher(data, key, null, false);
		return pkcs7Unpad(padded);
	}

	/**
	 * ECB 解密，输入 Hex(密文)，返回 UTF-8 明文字符串。
	 *
	 * @param key           16 字节密钥
	 * @param ciphertextHex Hex(密文)
	 * @return 明文（UTF-8）
	 * @deprecated 没有完整性保护（无 MAC / 认证标签），且 ECB 会暴露明文结构，
	 *             只用于与既有老系统互通；新建项目必须使用 SM4-GCM。
	 */
	@Deprecated
	public static String decryptEcb(byte[] key, String ciphertextHex) {
		return new String(decryptEcbToBytes(key, ciphertextHex), StandardCharsets.UTF_8);
	}

	/**
	 * 解析 CBC / ECB 最短路径用的 Hex 密钥：必须是合法 Hex，且解码后正好 16 字节。
	 * 复用 {@link #parseHexKey(String)}，不静默截断或补零。
	 */
	private static byte[] parseHexKeyStrict(String keyHex) {
		if (keyHex == null || keyHex.isBlank()) {
			throw new IllegalArgumentException("invalid SM4 hex key: key cannot be null or blank");
		}
		if (!HexUtil.isHexString(keyHex)) {
			throw new IllegalArgumentException("invalid SM4 hex key: not a Hex string");
		}
		byte[] key = parseHexKey(keyHex);
		validateKey(key);
		return key;
	}

	/**
	 * 解析 CBC / ECB 的线格式（只接受 Hex，不做 Base64 自动识别：两种模式的密文没有魔数，
	 * 自动识别只会把错误藏起来）。
	 */
	private static byte[] decodeHexWire(String ciphertextHex, String mode) {
		if (ciphertextHex == null || ciphertextHex.isBlank()) {
			throw new IllegalArgumentException(mode + " ciphertext cannot be null or blank");
		}
		if (!HexUtil.isHexString(ciphertextHex)) {
			throw new IllegalArgumentException(mode + " ciphertext must be a Hex string");
		}
		return HexUtil.decodeHexStr(ciphertextHex);
	}

	/**
	 * 解析 CBC 的 IV：未指定则生成随机 16 字节，指定则校验长度并复制（不持有调用方数组）。
	 */
	private static byte[] resolveCbcIv(byte[] iv) {
		if (iv == null) {
			byte[] randomIv = new byte[BLOCK_SIZE_BYTES];
			RNG.nextBytes(randomIv);
			return randomIv;
		}
		if (iv.length != BLOCK_SIZE_BYTES) {
			throw new IllegalArgumentException("CBC IV must be " + BLOCK_SIZE_BYTES + " bytes");
		}
		return iv.clone();
	}

	/**
	 * PKCS#7 填充（块长 16）：长度已对齐时追加整块 0x10；空明文也得到一个填充块。
	 */
	private static byte[] pkcs7Pad(byte[] data) {
		int pad = BLOCK_SIZE_BYTES - (data.length % BLOCK_SIZE_BYTES);
		byte[] out = new byte[data.length + pad];
		System.arraycopy(data, 0, out, 0, data.length);
		java.util.Arrays.fill(out, data.length, out.length, (byte) pad);
		return out;
	}

	/**
	 * PKCS#7 去填充，并做全量校验：末字节 p 必须满足 1 ≤ p ≤ 16，且末尾 p 个字节都等于 p。
	 * 校验过程不提前返回，避免把填充检查变成可计时的预言。任何不满足都抛异常，
	 * 绝不返回未去填充（或部分去填充）的数据。
	 */
	private static byte[] pkcs7Unpad(byte[] padded) {
		int len = padded.length;
		if (len == 0 || len % BLOCK_SIZE_BYTES != 0) {
			throw new IllegalArgumentException("invalid PKCS#7 padding: length " + len + " is not a positive multiple of 16");
		}
		int pad = padded[len - 1] & 0xFF;
		if (pad < 1 || pad > BLOCK_SIZE_BYTES) {
			throw new IllegalArgumentException("invalid PKCS#7 padding: last byte " + pad + " is outside 1..16");
		}
		// 整块比较：i < pad 的末字节必须等于 pad，其余位置用掩码屏蔽，全程不跳出不提前返回。
		int diff = 0;
		for (int i = 0; i < BLOCK_SIZE_BYTES; i++) {
			int mask = (i < pad) ? 0xFF : 0x00;
			diff |= ((padded[len - 1 - i] & 0xFF) ^ pad) & mask;
		}
		if (diff != 0) {
			throw new IllegalArgumentException("invalid PKCS#7 padding: padding bytes do not match");
		}
		byte[] out = new byte[len - pad];
		System.arraycopy(padded, 0, out, 0, out.length);
		return out;
	}

	/**
	 * CBC / ECB 原始分组运算（NoPadding，输入长度必须是 16 的整数倍）。
	 *
	 * @param data    已填充的数据（加密）或密文（解密）
	 * @param key     16 字节密钥
	 * @param iv      16 字节 IV；null 表示 ECB
	 * @param encrypt true 加密，false 解密
	 * @return 与输入等长的输出
	 */
	private static byte[] sm4BlockCipher(byte[] data, byte[] key, byte[] iv, boolean encrypt) {
		try {
			Cipher cipher = Cipher.getInstance(
				iv == null ? "SM4/ECB/NoPadding" : "SM4/CBC/NoPadding", "BC");
			SecretKeySpec keySpec = new SecretKeySpec(key, ALGORITHM_NAME);
			int cipherMode = encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE;
			if (iv == null) {
				cipher.init(cipherMode, keySpec);
			} else {
				cipher.init(cipherMode, keySpec, new javax.crypto.spec.IvParameterSpec(iv));
			}
			return cipher.doFinal(data);
		} catch (java.security.GeneralSecurityException e) {
			throw new RuntimeException("SM4 " + (iv == null ? "ECB" : "CBC")
				+ (encrypt ? " encryption" : " decryption") + " failed", e);
		}
	}

	// ========================
	// helper method
	// ========================

	private static void validateKey(byte[] key) {
		if (key == null || key.length != KEY_SIZE_BYTES) {
			throw new IllegalArgumentException("SM4 key must be 16 bytes (128 bits)");
		}
	}

	/**
	 * Auto-detect and decode Hex or Base64 encoded ciphertext data (Hex first).
	 * Note: a Base64 string that happens to consist entirely of hexadecimal characters
	 * with an even length will be misjudged as Hex.
	 */
	private static byte[] decodeCipherData(String encodedData) {
		if (encodedData == null || encodedData.isBlank()) {
			throw new IllegalArgumentException("ciphertext cannot be null or blank");
		}
		if (HexUtil.isHexString(encodedData)) {
			return HexUtil.decodeHexStr(encodedData);
		} else if (Base64Util.isBase64String(encodedData)) {
			return Base64Util.decodeBase64Str(encodedData);
		} else {
			throw new IllegalArgumentException("ciphertext must be Hex string or Base64 string");
		}
	}

	/**
	 * Decode a GCM wire value (IV || ciphertext || tag) and reject inputs too short to hold
	 * both the IV and the authentication tag.
	 *
	 * <p>The length check is deliberate and complete: a value shorter than
	 * {@code IV(12) + tag(16) = 28} bytes can never be a valid GCM record, and slicing it into
	 * "IV" plus "ciphertext" would otherwise yield a negative array length
	 * ({@code NegativeArraySizeException}) — an implementation detail leaking out as the
	 * error surface. A too-short input is a *format* error and is reported as
	 * {@link IllegalArgumentException} before any crypto is attempted.
	 * Kept outside the crypto try/catch so it never becomes a "decryption failed" wrapper.
	 *
	 * @param encodedData Hex or Base64 encoded IV || ciphertext || tag
	 * @return the decoded bytes, guaranteed at least 28 bytes long
	 * @throws IllegalArgumentException null/blank/undecodable input, or fewer than 28 bytes
	 */
	private static byte[] decodeGcmData(String encodedData) {
		byte[] data = decodeCipherData(encodedData);
		if (data.length < GCM_MIN_LENGTH_BYTES) {
			throw new IllegalArgumentException(
				"SM4 GCM ciphertext must be at least " + GCM_MIN_LENGTH_BYTES
					+ " bytes (IV " + GCM_IV_LENGTH_BYTES + " + tag " + GCM_TAG_LENGTH_BYTES
					+ "), but got " + data.length + " bytes");
		}
		return data;
	}
}
