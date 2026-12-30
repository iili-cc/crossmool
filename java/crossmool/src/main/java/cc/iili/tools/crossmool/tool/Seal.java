package cc.iili.tools.crossmool.tool;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

import cc.iili.tools.crossmool.util.HexUtil;

/**
 * Seal：傻瓜门面（1.10.0）。
 *
 * <p><b>目标</b>：调用方不需要知道"模式 / 编码 / IV / AAD / 填充"这些词，也能写对 7 行代码；
 * 换一门语言时函数名、参数顺序、默认值、返回物、错误行为完全一致。权威口径见
 * {@code userdoc/1.10.0-seal-facade-contract.md}。</p>
 *
 * <p><b>默认行为唯一</b>：SM4-GCM + 随机 12 字节 IV + Hex 输出，线格式
 * {@code Hex(IV(12) || CT || Tag(16))}；AAD 只进认证标签、不进线格式；
 * {@link #decrypt(String, String, String)} 自动识别 Hex 与 Base64。</p>
 *
 * <p><b>这是纯门面</b>：不引入任何新的算法实现，全部复用
 * {@link SM4Util}（native / Bouncy Castle 轻量级 API 那一套）、{@link SM3Util} 与
 * {@link SM2Util}，因此与其他 7 种语言的线格式保持逐字节一致。</p>
 *
 * <p><b>错误语义</b>：入参格式非法（空、非 Hex、长度不符）抛
 * {@link IllegalArgumentException}；运算失败（认证失败、编码解不开等）抛
 * {@link IllegalStateException}。{@link #verify(String, String, String)} 的"签名无效"
 * 属于正常结果，返回 {@code false}，不抛异常。</p>
 *
 * <p>典型用法：</p>
 * <pre>{@code
 * String key = Seal.keygen();
 * String sealed = Seal.encrypt("hello", key);
 * String plain  = Seal.decrypt(sealed, key);
 * }</pre>
 */
public final class Seal {

	/** SM4 / HMAC 密钥：16 字节 = 32 位 Hex。 */
	private static final int KEY_HEX_LENGTH = 32;

	/** GCM IV：12 字节 = 24 位 Hex。 */
	private static final int IV_HEX_LENGTH = 24;

	/** SM2 原始私钥：32 字节 = 64 位 Hex。 */
	private static final int PRIVATE_KEY_HEX_LENGTH = 64;

	/** SM2 原始公钥：{@code 04 || X || Y}，65 字节 = 130 位 Hex。 */
	private static final int PUBLIC_KEY_HEX_LENGTH = 130;

	/** 严格 Hex 判定：偶数长度、只允许 [0-9a-fA-F]，不接受空白、前缀与分隔符。 */
	private static final Pattern HEX_PATTERN = Pattern.compile("[0-9a-fA-F]+");

	private Seal() {
		// 工具门面：不允许实例化。
	}

	// ========================
	// 1. keygen
	// ========================

	/**
	 * 生成一把可直接使用的 SM4 随机密钥。
	 *
	 * @return 32 位小写 Hex 字符串（16 字节），可直接喂给
	 *         {@link #encrypt(String, String)}、{@link #decrypt(String, String)} 与
	 *         {@link #hmac(String, String)}
	 */
	public static String keygen() {
		return SM4Util.generateKeyAsHex();
	}

	// ========================
	// 2. encrypt
	// ========================

	/**
	 * 加密（最省事形态）：随机 12 字节 IV、无 AAD、输出 Hex。
	 *
	 * @param plain  明文（UTF-8），允许空字符串
	 * @param keyHex 32 位 Hex 密钥（{@link #keygen()} 的输出可直接使用）
	 * @return {@code Hex(IV(12) || CT || Tag(16))}，小写、无分隔、无前缀
	 * @throws IllegalArgumentException 明文为 null，或密钥不是 32 位 Hex
	 * @throws IllegalStateException    加密运算失败
	 */
	public static String encrypt(String plain, String keyHex) {
		return encrypt(plain, keyHex, null, null);
	}

	/**
	 * 加密（完整形态）：可指定 AAD 与 IV。
	 *
	 * <p>AAD 只进认证标签、不进线格式，解密时必须提供完全相同的字节；
	 * {@code ivHex} 省略（{@code null} 或空串）时使用随机 12 字节 IV。
	 * 显式指定 IV 只应为可复现的测试向量或调用方自行管理 IV 生命周期而使用——
	 * 同一密钥重复使用同一 IV 会彻底破坏 GCM 的安全性质。</p>
	 *
	 * @param plain  明文（UTF-8），允许空字符串
	 * @param keyHex 32 位 Hex 密钥
	 * @param aad    附加认证数据（UTF-8），{@code null} 或空串表示不使用 AAD
	 * @param ivHex  24 位 Hex IV（12 字节），{@code null} 或空串表示随机生成
	 * @return {@code Hex(IV(12) || CT || Tag(16))}，小写、无分隔、无前缀
	 * @throws IllegalArgumentException 明文为 null，密钥不是 32 位 Hex，或 IV 不是 24 位 Hex
	 * @throws IllegalStateException    加密运算失败
	 */
	public static String encrypt(String plain, String keyHex, String aad, String ivHex) {
		if (plain == null) {
			throw new IllegalArgumentException("Seal.encrypt: plain must not be null");
		}
		byte[] key = requireHex("key", keyHex, KEY_HEX_LENGTH);
		byte[] iv = isBlank(ivHex) ? null : requireHex("iv", ivHex, IV_HEX_LENGTH);
		byte[] aadBytes = toAadBytes(aad);
		try {
			return SM4Util.encryptGcmHex(key, plain.getBytes(StandardCharsets.UTF_8), iv, aadBytes);
		} catch (IllegalArgumentException e) {
			// 入参错误必须原样保留，不能降级成"运算失败"。
			throw e;
		} catch (RuntimeException e) {
			throw new IllegalStateException("Seal.encrypt failed: " + e.getMessage(), e);
		}
	}

	// ========================
	// 3. decrypt
	// ========================

	/**
	 * 解密（最省事形态）：无 AAD，输入自动识别 Hex / Base64。
	 *
	 * @param sealedText {@code Hex|Base64(IV(12) || CT || Tag(16))}
	 * @param keyHex     32 位 Hex 密钥
	 * @return 明文字符串（UTF-8）
	 * @throws IllegalArgumentException 密钥不是 32 位 Hex，或密文不是可识别的 Hex / Base64
	 * @throws IllegalStateException    认证失败（密钥/AAD/密文不匹配），或明文不是合法 UTF-8
	 */
	public static String decrypt(String sealedText, String keyHex) {
		return decrypt(sealedText, keyHex, null);
	}

	/**
	 * 解密（完整形态）：可指定 AAD，输入自动识别 Hex / Base64。
	 *
	 * <p>AAD 必须与加密时逐字节相同；不一致会让认证失败（抛 {@link IllegalStateException}），
	 * 绝不会返回"看起来像明文"的乱码。明文不是合法 UTF-8 时同样报错，
	 * 不做静默替换字符。</p>
	 *
	 * @param sealedText {@code Hex|Base64(IV(12) || CT || Tag(16))}
	 * @param keyHex     32 位 Hex 密钥
	 * @param aad        附加认证数据（UTF-8），{@code null} 或空串表示不使用 AAD
	 * @return 明文字符串（UTF-8）
	 * @throws IllegalArgumentException 密钥不是 32 位 Hex，或密文不是可识别的 Hex / Base64
	 * @throws IllegalStateException    认证失败，或明文不是合法 UTF-8
	 */
	public static String decrypt(String sealedText, String keyHex, String aad) {
		if (sealedText == null || sealedText.isBlank()) {
			throw new IllegalArgumentException("Seal.decrypt: sealedText must not be null or blank");
		}
		byte[] key = requireHex("key", keyHex, KEY_HEX_LENGTH);
		byte[] aadBytes = toAadBytes(aad);
		byte[] plain;
		try {
			plain = SM4Util.decryptToBytes(key, sealedText, aadBytes);
		} catch (IllegalArgumentException e) {
			// 线格式非法（不是 Hex / Base64、或短于 IV + Tag）属于入参错误。
			throw e;
		} catch (RuntimeException e) {
			// 认证标签校验失败等运算结论，按门面契约统一为 IllegalStateException。
			throw new IllegalStateException("Seal.decrypt failed: " + e.getMessage(), e);
		}
		try {
			return strictUtf8(plain);
		} catch (CharacterCodingException e) {
			throw new IllegalStateException("Seal.decrypt failed: plaintext is not valid UTF-8", e);
		}
	}

	// ========================
	// 4. digest
	// ========================

	/**
	 * SM3 摘要。
	 *
	 * @param data 待摘要数据（UTF-8），允许空字符串
	 * @return 64 位小写 Hex 字符串
	 * @throws IllegalArgumentException 数据为 null
	 * @throws IllegalStateException    运算失败
	 */
	public static String digest(String data) {
		if (data == null) {
			throw new IllegalArgumentException("Seal.digest: data must not be null");
		}
		try {
			return SM3Util.digestToStr(data);
		} catch (IllegalArgumentException e) {
			throw e;
		} catch (RuntimeException e) {
			throw new IllegalStateException("Seal.digest failed: " + e.getMessage(), e);
		}
	}

	// ========================
	// 5. hmac
	// ========================

	/**
	 * HMAC-SM3。
	 *
	 * <p>密钥口径与 {@link #keygen()} 对齐：32 位 Hex（16 字节），因此
	 * {@code Seal.hmac(data, Seal.keygen())} 可以直接写。数据一律按 UTF-8 取字节，
	 * 不做 Hex/Base64 探测，空字符串合法。</p>
	 *
	 * @param data   待认证数据（UTF-8），允许空字符串
	 * @param keyHex 32 位 Hex 密钥
	 * @return 64 位小写 Hex 字符串
	 * @throws IllegalArgumentException 数据为 null，或密钥不是 32 位 Hex
	 * @throws IllegalStateException    运算失败
	 */
	public static String hmac(String data, String keyHex) {
		if (data == null) {
			throw new IllegalArgumentException("Seal.hmac: data must not be null");
		}
		requireHex("key", keyHex, KEY_HEX_LENGTH);
		try {
			return SM3Util.hmacToStr(keyHex, data);
		} catch (IllegalArgumentException e) {
			throw e;
		} catch (RuntimeException e) {
			throw new IllegalStateException("Seal.hmac failed: " + e.getMessage(), e);
		}
	}

	// ========================
	// 6. sign
	// ========================

	/**
	 * SM2 签名。
	 *
	 * @param data           待签名数据（UTF-8），允许空字符串
	 * @param privateKeyHex  64 位 Hex 原始私钥（32 字节标量）
	 * @return DER 编码的签名 Hex 字符串（140~144 位）
	 * @throws IllegalArgumentException 数据为 null，或私钥不是 64 位 Hex / 标量超出范围
	 * @throws IllegalStateException    运算失败
	 */
	public static String sign(String data, String privateKeyHex) {
		if (data == null) {
			throw new IllegalArgumentException("Seal.sign: data must not be null");
		}
		requireHex("privateKey", privateKeyHex, PRIVATE_KEY_HEX_LENGTH);
		try {
			return SM2Util.signToHex(privateKeyHex, data);
		} catch (IllegalArgumentException e) {
			throw e;
		} catch (RuntimeException e) {
			throw new IllegalStateException("Seal.sign failed: " + e.getMessage(), e);
		}
	}

	// ========================
	// 7. verify
	// ========================

	/**
	 * 验签。
	 *
	 * <p>"签名无效"是正常业务结果，返回 {@code false}；只有入参格式非法
	 * （数据为 null、签名/公钥不是 Hex、长度不符）才抛 {@link IllegalArgumentException}，
	 * 以免把"校验不通过"和"参数写错了"混为一谈。</p>
	 *
	 * @param data          原始数据（UTF-8）
	 * @param signatureHex  DER 编码的签名 Hex 字符串
	 * @param publicKeyHex  130 位 Hex 原始公钥（{@code 04 || X || Y}）
	 * @return 签名有效返回 {@code true}，无效返回 {@code false}
	 * @throws IllegalArgumentException 入参格式非法
	 * @throws IllegalStateException    运算失败
	 */
	public static boolean verify(String data, String signatureHex, String publicKeyHex) {
		if (data == null) {
			throw new IllegalArgumentException("Seal.verify: data must not be null");
		}
		byte[] publicKey = requireHex("publicKey", publicKeyHex, PUBLIC_KEY_HEX_LENGTH);
		requireHex("signature", signatureHex);
		try {
			return SM2Util.verify(HexUtil.encodeHexStr(publicKey), data, signatureHex);
		} catch (IllegalArgumentException e) {
			throw e;
		} catch (RuntimeException e) {
			throw new IllegalStateException("Seal.verify failed: " + e.getMessage(), e);
		}
	}

	// ========================
	// helper method
	// ========================

	/**
	 * 校验并解码定长 Hex 入参。
	 *
	 * @param name     出错时出现在消息里的参数名
	 * @param value    待校验的 Hex 字符串
	 * @param expected 期望的字符数（两倍字节数）
	 * @return 解码后的字节
	 * @throws IllegalArgumentException 为空、非 Hex 或长度不符
	 */
	private static byte[] requireHex(String name, String value, int expected) {
		if (value == null || value.isEmpty()) {
			throw new IllegalArgumentException("Seal: " + name + " must not be null or empty");
		}
		if (value.length() != expected || !HEX_PATTERN.matcher(value).matches()) {
			throw new IllegalArgumentException(
				"Seal: " + name + " must be " + expected + " hex characters (got \""
					+ (value.length() <= 16 ? value : value.substring(0, 16) + "...") + "\", length "
					+ value.length() + ")");
		}
		return HexUtil.decodeHexStr(value);
	}

	/**
	 * 校验任意长度的非空 Hex 入参（用于变长签名）。
	 *
	 * @param name  出错时出现在消息里的参数名
	 * @param value 待校验的 Hex 字符串
	 * @throws IllegalArgumentException 为空、奇数长度或非 Hex
	 */
	private static void requireHex(String name, String value) {
		if (value == null || value.isEmpty()) {
			throw new IllegalArgumentException("Seal: " + name + " must not be null or empty");
		}
		if (value.length() % 2 != 0 || !HEX_PATTERN.matcher(value).matches()) {
			throw new IllegalArgumentException("Seal: " + name + " must be an even-length hex string");
		}
	}

	/**
	 * AAD 归一化：{@code null} 与空串都表示"不使用 AAD"，其余按 UTF-8 取字节。
	 *
	 * @param aad 调用方提供的 AAD
	 * @return AAD 字节，或 {@code null}
	 */
	private static byte[] toAadBytes(String aad) {
		if (isBlank(aad)) {
			return null;
		}
		return aad.getBytes(StandardCharsets.UTF_8);
	}

	private static boolean isBlank(String value) {
		return value == null || value.isEmpty();
	}

	/**
	 * 严格 UTF-8 解码：遇到畸形字节或不可映射字符立即报错，绝不静默替换成 {@code '?'}。
	 *
	 * @param bytes 明文字节
	 * @return 明文
	 * @throws CharacterCodingException 不是合法 UTF-8
	 */
	private static String strictUtf8(byte[] bytes) throws CharacterCodingException {
		CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
			.onMalformedInput(CodingErrorAction.REPORT)
			.onUnmappableCharacter(CodingErrorAction.REPORT);
		CharBuffer decoded = decoder.decode(ByteBuffer.wrap(bytes));
		return decoded.toString();
	}

}