package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.bean.SerialKeyPair;
import cc.iili.tools.crossmool.util.HexUtil;

/**
 * {@link Seal} 门面测试：逐条覆盖
 * {@code userdoc/1.10.0-seal-facade-contract.md} §6 的 12 条测试清单，
 * 并覆盖 §4 的行为细则 B-1..B-10。
 *
 * <p>§5 的固定向量在这里逐字断言——这是 8 种语言互通的唯一证据：
 * 同一组 key / IV / plain / AAD 必须得到完全相同的密文字符串。</p>
 */
class SealTest {

	// ===== §5 固定向量 =====

	private static final String KEY = "00112233445566778899aabbccddeeff";
	private static final String IV = "000102030405060708090a0b";
	private static final String PLAIN = "crossmool facade 1.10";
	private static final String AAD = "orderId=123";
	private static final String HMAC_KEY = "00112233445566778899aabbccddeeff";

	private static final String VEC_CIPHER = "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d";
	private static final String VEC_CIPHER_AAD = "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd";
	private static final String VEC_DIGEST = "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb";
	private static final String VEC_HMAC = "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360";

	// ===== 1) 固定向量：无 AAD 的 encrypt =====

	@Test
	@DisplayName("1. 固定向量：encrypt(无 AAD) 逐字节相等")
	void vectorEncryptWithoutAad() {
		assertEquals(VEC_CIPHER, Seal.encrypt(PLAIN, KEY, null, IV));
		assertEquals(VEC_CIPHER, Seal.encrypt(PLAIN, KEY, "", IV));
	}

	// ===== 2) 固定向量：带 AAD 的 encrypt =====

	@Test
	@DisplayName("2. 固定向量：encrypt(带 AAD) 逐字节相等")
	void vectorEncryptWithAad() {
		assertEquals(VEC_CIPHER_AAD, Seal.encrypt(PLAIN, KEY, AAD, IV));
	}

	// ===== 3) 固定向量：digest =====

	@Test
	@DisplayName("3. 固定向量：digest 相等")
	void vectorDigest() {
		assertEquals(VEC_DIGEST, Seal.digest(PLAIN));
	}

	// ===== 4) 固定向量：hmac =====

	@Test
	@DisplayName("4. 固定向量：hmac 相等")
	void vectorHmac() {
		assertEquals(VEC_HMAC, Seal.hmac(PLAIN, HMAC_KEY));
	}

	// ===== 5) 省略 IV → 随机，两次不同，且都能解回原文 =====

	@Test
	@DisplayName("5. 省略 iv：两次密文不同，且都能 decrypt 回原文")
	void randomIvIsRandomAndRoundTrips() {
		String first = Seal.encrypt(PLAIN, KEY);
		String second = Seal.encrypt(PLAIN, KEY);

		assertNotEquals(first, second, "省略 iv 时必须每次使用新的随机 IV");
		assertEquals(PLAIN, Seal.decrypt(first, KEY));
		assertEquals(PLAIN, Seal.decrypt(second, KEY));
	}

	// ===== 6) decrypt 自动识别 Base64 =====

	@Test
	@DisplayName("6. decrypt 自动识别 Base64 输入")
	void decryptAutoDetectsBase64() {
		String base64 = Base64.getEncoder().encodeToString(HexUtil.decodeHexStr(VEC_CIPHER_AAD));
		assertEquals(PLAIN, Seal.decrypt(base64, KEY, AAD));
	}

	// ===== 7) AAD 不匹配 → 报错（B-8） =====

	@Test
	@DisplayName("7. AAD 不匹配 → 认证失败报错（B-8）")
	void aadMismatchFails() {
		String sealed = Seal.encrypt(PLAIN, KEY, AAD, IV);

		assertThrows(IllegalStateException.class, () -> Seal.decrypt(sealed, KEY, "orderId=999"));
		assertThrows(IllegalStateException.class, () -> Seal.decrypt(sealed, KEY));
		// 反向：无 AAD 加密，却按有 AAD 解密，同样必须失败。
		assertThrows(IllegalStateException.class, () -> Seal.decrypt(VEC_CIPHER, KEY, AAD));
	}

	// ===== 8) key 非法 → 入参错误（B-1） =====

	@Test
	@DisplayName("8. key 非法（空/非 Hex/长度错）→ IllegalArgumentException（B-1）")
	void invalidKeyThrows() {
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, "", null, IV));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, null, null, IV));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, "zz" + KEY.substring(2), null, IV));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, KEY + "00", null, IV));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, KEY.substring(2), null, IV));
		assertThrows(IllegalArgumentException.class, () -> Seal.decrypt(VEC_CIPHER, "not-a-hex-key"));
	}

	// ===== 9) iv 长度错 → 入参错误（B-2） =====

	@Test
	@DisplayName("9. iv 长度错 → IllegalArgumentException（B-2）")
	void invalidIvThrows() {
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, KEY, null, IV + "00"));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, KEY, null, IV.substring(2)));
		assertThrows(IllegalArgumentException.class, () -> Seal.encrypt(PLAIN, KEY, null, "z" + IV.substring(1)));
	}

	// ===== 10) 空明文往返（B-3） =====

	@Test
	@DisplayName("10. 空明文往返（B-3）")
	void emptyPlainRoundTrips() {
		String sealed = Seal.encrypt("", KEY, null, IV);
		assertEquals("", Seal.decrypt(sealed, KEY));
		// 空 AAD 与无 AAD 等价，带 AAD 的空明文也能往返。
		assertEquals("", Seal.decrypt(Seal.encrypt("", KEY, AAD, IV), KEY, AAD));
	}

	// ===== 11) verify 篡改签名 → false（B-7 / §5） =====

	@Test
	@DisplayName("11. 篡改签名 → verify 返回 false（B-7）")
	void tamperedSignatureReturnsFalse() {
		SerialKeyPair pair = SM2Util.generateKeyPairHex();
		String signature = Seal.sign(PLAIN, pair.getPrivateKey());
		assertTrue(Seal.verify(PLAIN, signature, pair.getPublicKey()));

		char tamperedFirst = signature.charAt(0) == '0' ? '1' : '0';
		String tamperedHead = tamperedFirst + signature.substring(1);
		assertFalse(Seal.verify(PLAIN, tamperedHead, pair.getPublicKey()));

		char tamperedLast = signature.charAt(signature.length() - 1) == '0' ? '1' : '0';
		String tamperedTail = signature.substring(0, signature.length() - 1) + tamperedLast;
		assertFalse(Seal.verify(PLAIN, tamperedTail, pair.getPublicKey()));

		// 换一份数据也要 false
		assertFalse(Seal.verify("crossmool facade 1.11", signature, pair.getPublicKey()));
	}

	// ===== 12) keygen 输出格式与随机性 =====

	@Test
	@DisplayName("12. keygen：32 位小写 Hex，两次调用不相同（B-10）")
	void keygenFormatAndUniqueness() {
		String first = Seal.keygen();
		String second = Seal.keygen();

		assertEquals(32, first.length());
		assertTrue(first.matches("[0-9a-f]{32}"), "keygen 必须输出小写 Hex：" + first);
		assertEquals(32, second.length());
		assertTrue(second.matches("[0-9a-f]{32}"), "keygen 必须输出小写 Hex：" + second);
		assertNotEquals(first, second, "两次 keygen 不允许相同");
	}

	// ===== 额外的 §4 行为细则补充 =====

	@Test
	@DisplayName("13. sign/verify 往返 + 错误公钥 → false（§5）")
	void signVerifyRoundTripAndWrongPublicKey() {
		SerialKeyPair pair = SM2Util.generateKeyPairHex();
		SerialKeyPair other = SM2Util.generateKeyPairHex();

		assertEquals(64, pair.getPrivateKey().length(), "私钥应为 64 位 Hex（B-6）");
		assertEquals(130, pair.getPublicKey().length(), "公钥应为 130 位 Hex（B-6）");

		String signature = Seal.sign(PLAIN, pair.getPrivateKey());
		assertEquals(0, signature.length() % 2);
		assertTrue(signature.length() >= 140 && signature.length() <= 144,
			"SM2 签名应为 DER 编码的 140~144 位 Hex，实际 " + signature.length());
		assertTrue(signature.matches("[0-9a-f]+"), "签名必须是小写 Hex");
		assertTrue(Seal.verify(PLAIN, signature, pair.getPublicKey()));
		assertFalse(Seal.verify(PLAIN, signature, other.getPublicKey()));
	}

	@Test
	@DisplayName("14. digest/hmac/sign 空字符串合法（B-4）")
	void emptyDataIsLegitimate() {
		assertEquals("1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b", Seal.digest(""));
		assertEquals(64, Seal.digest("").length());
		assertEquals(64, Seal.hmac("", HMAC_KEY).length());

		SerialKeyPair pair = SM2Util.generateKeyPairHex();
		String signature = Seal.sign("", pair.getPrivateKey());
		assertTrue(Seal.verify("", signature, pair.getPublicKey()));
	}

	@Test
	@DisplayName("15. hmac 的 key 必须是 32 位 Hex（B-5）")
	void hmacKeyMustBe32Hex() {
		assertThrows(IllegalArgumentException.class, () -> Seal.hmac(PLAIN, ""));
		assertThrows(IllegalArgumentException.class, () -> Seal.hmac(PLAIN, null));
		assertThrows(IllegalArgumentException.class, () -> Seal.hmac(PLAIN, KEY.substring(2)));
		assertThrows(IllegalArgumentException.class, () -> Seal.hmac(PLAIN, KEY + "00"));
		assertThrows(IllegalArgumentException.class, () -> Seal.hmac(PLAIN, "not-a-hex-key-at-all-0000000000"));
	}

	@Test
	@DisplayName("16. 输出统一小写 Hex、无前缀（B-10）")
	void outputIsLowercaseHex() {
		String cipher = Seal.encrypt(PLAIN, KEY);
		assertTrue(cipher.matches("[0-9a-f]+"), "密文必须是小写 Hex：" + cipher);
		assertFalse(cipher.startsWith("0x"));

		assertTrue(Seal.digest(PLAIN).matches("[0-9a-f]{64}"));
		assertTrue(Seal.hmac(PLAIN, HMAC_KEY).matches("[0-9a-f]{64}"));
	}

	@Test
	@DisplayName("17. 任意 UTF-8 明文往返（含中文与 emoji）")
	void unicodeRoundTrip() {
		String text = "国密 SM4-GCM 门面 😀 round trip";
		assertEquals(text, Seal.decrypt(Seal.encrypt(text, KEY), KEY));
		assertEquals(text, Seal.decrypt(Seal.encrypt(text, KEY, "订单=123", IV), KEY, "订单=123"));
	}

	@Test
	@DisplayName("18. 明文不是合法 UTF-8 → decrypt 报错（B-9）")
	void invalidUtf8PlaintextFails() {
		// 直接构造非法 UTF-8 明文的合法密文：门面只接受 String 明文，这里走底层 native 路径。
		byte[] key = HexUtil.decodeHexStr(KEY);
		byte[] iv = HexUtil.decodeHexStr(IV);
		byte[] invalidUtf8 = new byte[] { (byte) 0xff, (byte) 0xfe, 0x41 };
		String sealed = SM4Util.encryptGcmHex(key, invalidUtf8, iv, null);

		IllegalStateException error = assertThrows(IllegalStateException.class, () -> Seal.decrypt(sealed, KEY));
		assertTrue(error.getMessage().contains("UTF-8"), "错误信息应指明 UTF-8：" + error.getMessage());
	}

	@Test
	@DisplayName("19. verify 入参格式非法 → IllegalArgumentException（B-7）")
	void verifyInvalidInputThrows() {
		SerialKeyPair pair = SM2Util.generateKeyPairHex();
		String signature = Seal.sign(PLAIN, pair.getPrivateKey());

		assertThrows(IllegalArgumentException.class, () -> Seal.verify(PLAIN, "", pair.getPublicKey()));
		assertThrows(IllegalArgumentException.class, () -> Seal.verify(PLAIN, null, pair.getPublicKey()));
		assertThrows(IllegalArgumentException.class, () -> Seal.verify(PLAIN, "zzzz", pair.getPublicKey()));
		assertThrows(IllegalArgumentException.class, () -> Seal.verify(PLAIN, signature, pair.getPublicKey().substring(2)));
		assertThrows(IllegalArgumentException.class, () -> Seal.verify(PLAIN, signature, "not-hex"));
		assertThrows(IllegalArgumentException.class, () -> Seal.verify(null, signature, pair.getPublicKey()));
	}

	@Test
	@DisplayName("20. sign 私钥非法 → IllegalArgumentException（B-6）")
	void signInvalidPrivateKeyThrows() {
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, ""));
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, null));
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, "00".repeat(31)));
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, "00".repeat(33)));
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, "zz".repeat(32)));
		// 64 位 Hex 但标量为 0：格式合法、范围非法，同样属于入参错误。
		assertThrows(IllegalArgumentException.class, () -> Seal.sign(PLAIN, "00".repeat(32)));
	}

	@Test
	@DisplayName("21. decrypt 输入不是 Hex/Base64 → IllegalArgumentException")
	void decryptInvalidSealedTextThrows() {
		assertThrows(IllegalArgumentException.class, () -> Seal.decrypt("", KEY));
		assertThrows(IllegalArgumentException.class, () -> Seal.decrypt(null, KEY));
		assertThrows(IllegalArgumentException.class, () -> Seal.decrypt("not*hex*or*base64!", KEY));
	}

	@Test
	@DisplayName("22. encrypt/decrypt 便捷重载与完整重载等价")
	void convenienceOverloadsMatchFullForm() {
		String sealed = Seal.encrypt(PLAIN, KEY, null, IV);
		assertEquals(PLAIN, Seal.decrypt(sealed, KEY));
		assertEquals(Seal.encrypt(PLAIN, KEY, null, IV), Seal.encrypt(PLAIN, KEY, "", IV));
		assertEquals(PLAIN, Seal.decrypt(VEC_CIPHER, KEY));
	}

}