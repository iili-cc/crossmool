package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.constant.SM3Constant;
import cc.iili.tools.crossmool.util.HexUtil;

@SuppressWarnings("deprecation")
class SM3UtilTest {

	/** GM/T 0004-2012 known-answer vector for the empty message. */
	private static final String SM3_EMPTY_KAT = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b";
	/** GM/T 0004-2012 known-answer vector for "abc". */
	private static final String SM3_ABC_KAT = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";
	private static final String HMAC_KEY_HEX = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

	@Test
	void testGenerateHmacKeyToStr() {
		String hmacKeyHex = SM3Util.generateHmacKeyToStr();
		String hmacKeyBase64 = SM3Util.generateHmacKeyToStr(32, true);
		assertNotNull(hmacKeyHex);
		assertNotNull(hmacKeyBase64);
		// 32-byte key -> 64 Hex characters
		assertEquals(64, hmacKeyHex.length());
	}

	@Test
	void testDigest() {
		String sm3TestString = SM3Constant.SM3_TEST_STRING;
		String hmacKeyBase64 = SM3Constant.HMAC_KEY_BASE64;

		String digestToStr = SM3Util.digestToStr(sm3TestString);
		// SM3 digest is fixed 32 bytes -> 64 Hex characters
		assertEquals(64, digestToStr.length());

		String hmacToStr = SM3Util.hmacToStr(hmacKeyBase64, sm3TestString);
		assertEquals(64, hmacToStr.length());

		boolean hmacVerify = SM3Util.hmacVerify(hmacKeyBase64, sm3TestString, hmacToStr);
		assertTrue(hmacVerify);

		// Verification should fail after tampering
		String tampered = hmacToStr.substring(0, 62) + "ff";
		assertFalse(SM3Util.hmacVerify(hmacKeyBase64, sm3TestString, tampered));
	}

	/**
	 * SM3("") is a legitimate value: the empty message must hash, not be rejected.
	 * Both the BouncyCastle class API and the JCA path must produce the KAT.
	 */
	@Test
	void emptyMessageMatchesKnownAnswerVector() {
		assertEquals(SM3_EMPTY_KAT, SM3Util.digestToStr(""));
		assertEquals(SM3_EMPTY_KAT, SM3Util.digestToStr("", false));
		assertEquals(SM3_EMPTY_KAT, SM3Util.digestToStr("", StandardCharsets.UTF_8, false));
		assertEquals(SM3_EMPTY_KAT, HexUtil.encodeHexStr(SM3Util.digest(new byte[0])));
		assertEquals(SM3_EMPTY_KAT, SM3Util.messageDigestToStr(""));
		assertEquals(SM3_EMPTY_KAT, HexUtil.encodeHexStr(SM3Util.messageDigest(new byte[0])));
	}

	@Test
	void abcMessageMatchesKnownAnswerVector() {
		assertEquals(SM3_ABC_KAT, SM3Util.digestToStr("abc"));
		assertEquals(SM3_ABC_KAT, HexUtil.encodeHexStr(SM3Util.digest("abc".getBytes(StandardCharsets.UTF_8))));
		assertEquals(SM3_ABC_KAT, SM3Util.messageDigestToStr("abc"));
		assertEquals(SM3_ABC_KAT, HexUtil.encodeHexStr(SM3Util.messageDigest("abc".getBytes(StandardCharsets.UTF_8))));
	}

	/** A blank string is data too; only null is a programming error and must stay rejected. */
	@Test
	void blankMessageHashesAndNullIsRejectedWithTypedException() {
		assertEquals(64, SM3Util.digestToStr("   ").length(), "blank string must hash, not be rejected");
		assertEquals(SM3Util.digestToStr("   "), SM3Util.messageDigestToStr("   "));

		assertThrows(IllegalArgumentException.class, () -> SM3Util.digestToStr((String) null));
		assertThrows(IllegalArgumentException.class, () -> SM3Util.digestToStr(null, StandardCharsets.UTF_8, false));
		assertThrows(IllegalArgumentException.class, () -> SM3Util.digest((byte[]) null));
		assertThrows(IllegalArgumentException.class, () -> SM3Util.messageDigestToStr((String) null));
		assertThrows(IllegalArgumentException.class, () -> SM3Util.messageDigest((byte[]) null));
	}

	/** Correct HMAC verifies; a wrong tag, wrong key, wrong data or wrong length must not. */
	@Test
	void hmacVerifyAcceptsOnlyTheCorrectTag() {
		String data = "HMAC-SM3 verification contract 国密校验";
		String tag = SM3Util.hmacToStr(HMAC_KEY_HEX, data);
		assertTrue(SM3Util.hmacVerify(HMAC_KEY_HEX, data, tag), "matching tag must verify");

		assertFalse(SM3Util.hmacVerify(HMAC_KEY_HEX, data + "x", tag), "tampered data must not verify");
		assertFalse(SM3Util.hmacVerify(
				"1111111111111111111111111111111111111111111111111111111111111111", data, tag),
				"wrong key must not verify");

		// Flip the last byte of the tag (C3-style integrity check on the MAC itself).
		byte[] tagBytes = HexUtil.decodeHexStr(tag);
		tagBytes[tagBytes.length - 1] ^= 0x01;
		assertFalse(SM3Util.hmacVerify(HMAC_KEY_HEX, data, HexUtil.encodeHexStr(tagBytes)),
				"single flipped tag byte must not verify");

		// Truncated tag has a different length and must not verify.
		assertFalse(SM3Util.hmacVerify(HMAC_KEY_HEX, data, tag.substring(0, 62)),
				"truncated tag must not verify");

		// Base64 tag form is accepted as well.
		String tagBase64 = SM3Util.hmacToStr(HMAC_KEY_HEX, data, true);
		assertTrue(SM3Util.hmacVerify(HMAC_KEY_HEX, data, tagBase64));
	}


	/**
	 * 1.7.0 跨语言 HMAC-SM3 契约：8 种语言共用同一组期望值的向量；
	 * data 按 UTF-8 原样取字节（"deadbeef" 是 8 个字符），空消息合法；
	 * key 既不是 Hex 也不是 Base64 时必须报错，不得退化为 UTF-8。
	 */
	@Test
	void hmacMatchesCrossLanguageContractVectors() {
		String key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
		String[][] kat = {
				{ "跨语言 HMAC-SM3 一致性向量 v1.7.0",
						"fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b" },
				{ "", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52" },
				{ "deadbeef", "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30" },
		};
		for (String[] c : kat) {
			assertEquals(c[1], SM3Util.hmacToStr(key, c[0]), "KAT for data=" + c[0]);
		}

		String hexLookalike = SM3Util.hmacToStr(
				HexUtil.decodeHexStr(key), HexUtil.decodeHexStr("deadbeef"));
		assertFalse(SM3Util.hmacToStr(key, "deadbeef").equals(hexLookalike),
				"string data must be taken as UTF-8, not decoded as Hex");

		assertThrows(IllegalArgumentException.class, () -> SM3Util.hmacToStr("not-a-key", "data"),
				"key must not fall back to UTF-8");
	}

	/**
	 * 回归：hmacToStrWithSameFormatParams 必须把 key 当 key、data 当 data。
	 * 1.8.0 前该实现内部写成 hmac(data, key)，与 hmacVerify / 其余 7 语言的
	 * HMAC key-first 语义相反，且两者参数同为解码后的字节，编译与运行都不报错。
	 */
	@Test
	void testHmacToStrWithSameFormatParamsKeepsKeyAndDataApart() {
		String keyHex = HMAC_KEY_HEX;
		String dataHex = "deadbeef";
		byte[] keyBytes = HexUtil.decodeHexStr(keyHex);
		byte[] dataBytes = HexUtil.decodeHexStr(dataHex);
		String expected = HexUtil.encodeHexStr(SM3Util.hmac(keyBytes, dataBytes));
		String swapped = HexUtil.encodeHexStr(SM3Util.hmac(dataBytes, keyBytes));

		assertFalse(expected.equals(swapped), "KAT prerequisite: swapped roles must differ");
		assertEquals(expected, SM3Util.hmacToStrWithSameFormatParams(keyHex, dataHex),
				"key must stay key, data must stay data");
		assertEquals(SM3Util.hmacToStrWithSameFormatParams(keyHex, dataHex),
				SM3Util.hmacToStrWithSameFormatParams(keyHex, dataHex, false),
				"two-arg overload must delegate with toBase64 = false");
	}
}
