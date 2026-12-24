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

		String hmacToStr = SM3Util.hmacToStr(sm3TestString, hmacKeyBase64);
		assertEquals(64, hmacToStr.length());

		boolean hmacVerify = SM3Util.hmacVerify(sm3TestString, hmacKeyBase64, hmacToStr);
		assertTrue(hmacVerify);

		// Verification should fail after tampering
		String tampered = hmacToStr.substring(0, 62) + "ff";
		assertFalse(SM3Util.hmacVerify(sm3TestString, hmacKeyBase64, tampered));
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
		String tag = SM3Util.hmacToStr(data, HMAC_KEY_HEX);
		assertTrue(SM3Util.hmacVerify(data, HMAC_KEY_HEX, tag), "matching tag must verify");

		assertFalse(SM3Util.hmacVerify(data + "x", HMAC_KEY_HEX, tag), "tampered data must not verify");
		assertFalse(SM3Util.hmacVerify(data,
				"1111111111111111111111111111111111111111111111111111111111111111", tag),
				"wrong key must not verify");

		// Flip the last byte of the tag (C3-style integrity check on the MAC itself).
		byte[] tagBytes = HexUtil.decodeHexStr(tag);
		tagBytes[tagBytes.length - 1] ^= 0x01;
		assertFalse(SM3Util.hmacVerify(data, HMAC_KEY_HEX, HexUtil.encodeHexStr(tagBytes)),
				"single flipped tag byte must not verify");

		// Truncated tag has a different length and must not verify.
		assertFalse(SM3Util.hmacVerify(data, HMAC_KEY_HEX, tag.substring(0, 62)),
				"truncated tag must not verify");

		// Base64 tag form is accepted as well.
		String tagBase64 = SM3Util.hmacToStr(data, HMAC_KEY_HEX, true);
		assertTrue(SM3Util.hmacVerify(data, HMAC_KEY_HEX, tagBase64));
	}

}
