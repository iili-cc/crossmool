package cc.iili.tools.crossmool.util;

import java.util.Base64;

public class Base64Util {

	/**
	 * Check whether the string is a valid Base64 representation.
	 *
	 * <p>Both the standard alphabet (with '+' and '/') and the URL-safe alphabet (with '-' and '_')
	 * are accepted. Padding is optional on input: unpadded Base64 ("QQ", "QUJD") is valid Base64
	 * as well, so a length that is not a multiple of 4 is no longer rejected outright — the input
	 * is handed to the decoder, which accepts it when the data is otherwise well formed.
	 *
	 * <p>Note: under Hex/Base64 auto-detection (Hex first), a Base64 string that consists
	 * entirely of hexadecimal characters will be judged as Hex first. This is an inherent
	 * ambiguity of auto-detection; callers should be aware of it.
	 */
	public static final boolean isBase64String(String str) {
		if (str == null || str.length() == 0) {
			return false;
		}
		try {
			decodeBase64Str(str);
			return true;
		} catch (IllegalArgumentException e) {
			return false;
		}
	}

	/**
	 * Encode bytes to padded standard-alphabet Base64.
	 * The encoder output is always canonical and padded.
	 */
	public static String encodeBase64Str(byte[] data) {
		if (data == null) {
			throw new IllegalArgumentException("data must not be null");
		}
		return Base64.getEncoder().encodeToString(data);
	}

	/**
	 * Decode a Base64 string.
	 *
	 * <p>Accepts the standard alphabet and the URL-safe alphabet, and accepts input whose
	 * padding has been stripped. Input that is not Base64 at all still fails with
	 * IllegalArgumentException.
	 */
	public static byte[] decodeBase64Str(String base64) {
		if (base64 == null) {
			throw new IllegalArgumentException("Base64 input must not be null");
		}
		String normalized = base64.trim();
		if (normalized.isEmpty()) {
			return new byte[0];
		}
		// A remainder of 1 (mod 4) can never be produced by Base64 encoding, with or without padding.
		int remainder = normalized.length() % 4;
		if (remainder == 1) {
			throw new IllegalArgumentException("Invalid Base64 input: impossible length " + normalized.length());
		}
		// Standard alphabet first, URL-safe alphabet second; both tolerate missing padding.
		try {
			return Base64.getDecoder().decode(normalized);
		} catch (IllegalArgumentException standardFailure) {
			try {
				return Base64.getUrlDecoder().decode(normalized);
			} catch (IllegalArgumentException urlSafeFailure) {
				throw new IllegalArgumentException("Invalid Base64 input", standardFailure);
			}
		}
	}

}
