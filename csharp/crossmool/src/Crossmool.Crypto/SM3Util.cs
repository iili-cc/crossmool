using System;
using System.Security.Cryptography;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Crossmool.Crypto
{
    public static class SM3Util
    {
        private static readonly SecureRandom Rng = new SecureRandom();

        #region Digest

        public static byte[] digest(byte[] input)
        {
            if (input == null) throw new ArgumentNullException(nameof(input));
            var d = new SM3Digest();
            d.BlockUpdate(input, 0, input.Length);
            var output = new byte[d.GetDigestSize()];
            d.DoFinal(output, 0);
            return output;
        }

        public static string digestToStr(byte[] input, bool toBase64 = false)
        {
            var hash = digest(input);
            return toBase64 ? EncodingUtils.ToBase64(hash) : EncodingUtils.ToHex(hash);
        }

        public static string digest(string input, bool toBase64 = false)
        {
            var bytes = EncodingUtils.Utf8GetBytes(input ?? string.Empty);
            var hash = digest(bytes);
            return toBase64 ? EncodingUtils.ToBase64(hash) : EncodingUtils.ToHex(hash);
        }

        public static string digestBase64(string input)
        {
            return digest(input, true);
        }

        #endregion

        #region HMAC

        public static byte[] hmac(byte[] key, byte[] data)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (data == null) throw new ArgumentNullException(nameof(data));

            var mac = new HMac(new SM3Digest());
            mac.Init(new KeyParameter(key));
            mac.BlockUpdate(data, 0, data.Length);
            var output = new byte[mac.GetMacSize()];
            mac.DoFinal(output, 0);
            return output;
        }

        /// <summary>
        /// HMAC-SM3（字符串重载）。跨语言契约（1.7.0 起，8 种语言一致）：
        /// data 一律按 UTF-8 原样取字节，不做 Hex/Base64 探测（"deadbeef"
        /// 就是 8 个字符，不是 4 个字节）；空字符串合法。
        /// key 先按 Hex 解码，不是合法 Hex 时按标准 Base64 解码，
        /// 两者都不是则抛 ArgumentException，绝不退化为 UTF-8。
        /// </summary>
        public static byte[] hmac(string key, string data)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            if (string.IsNullOrEmpty(key)) throw new ArgumentException("Key cannot be empty", nameof(key));

            byte[] keyBytes;
            try
            {
                keyBytes = EncodingUtils.ParseBase64OrHex(key);
            }
            catch (FormatException)
            {
                // 契约：key 既不是 Hex 也不是 Base64 时报错，绝不退化为 UTF-8。
                throw new ArgumentException("Key for HMAC-SM3 must be Hex string or Base64 string", nameof(key));
            }
            byte[] dataBytes = EncodingUtils.Utf8GetBytes(data);
            return hmac(keyBytes, dataBytes);
        }

        public static string hmacToStr(byte[] key, byte[] data, bool toBase64 = false)
        {
            var result = hmac(key, data);
            return toBase64 ? EncodingUtils.ToBase64(result) : EncodingUtils.ToHex(result);
        }

        public static string hmacToStr(string key, string data, bool toBase64 = false)
        {
            var result = hmac(key, data);
            return toBase64 ? EncodingUtils.ToBase64(result) : EncodingUtils.ToHex(result);
        }

        #endregion

        #region HMAC Key Generation

        public static byte[] generateHmacKey(int keyLengthInBytes = 32)
        {
            if (keyLengthInBytes < 32)
                throw new ArgumentException("keyLengthInBytes must be >= 32", nameof(keyLengthInBytes));
            var key = new byte[keyLengthInBytes];
            Rng.NextBytes(key);
            return key;
        }

        public static string generateHmacKeyToStr(int keyLengthInBytes = 32, bool toBase64 = false)
        {
            var key = generateHmacKey(keyLengthInBytes);
            return toBase64 ? EncodingUtils.ToBase64(key) : EncodingUtils.ToHex(key);
        }

        public static string generateHmacKeyToStr(bool toBase64)
        {
            return generateHmacKeyToStr(32, toBase64);
        }

        /// <summary>
        /// Constant-time HMAC verification. The received MAC may be Hex (any case) or Base64;
        /// both are decoded to bytes and compared with <see cref="CryptographicOperations.FixedTimeEquals"/>,
        /// so the comparison does not leak timing information about the MAC.
        /// </summary>
        public static bool hmacVerify(string key, string data, string receivedHmac)
        {
            if (receivedHmac == null) return false;

            var expected = hmac(key, data);
            if (!TryDecodeMac(receivedHmac, out var provided)) return false;

            // FixedTimeEquals returns false for length mismatches without early-exiting
            // on content; the MAC length itself is not secret.
            return CryptographicOperations.FixedTimeEquals(expected, provided);
        }

        private static bool TryDecodeMac(string encodedMac, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (string.IsNullOrWhiteSpace(encodedMac)) return false;

            var text = encodedMac.Trim();
            if (EncodingUtils.LooksLikeHex(text))
            {
                // FromHex is case-insensitive, so upper/lower-case hex yields the same bytes.
                try
                {
                    bytes = EncodingUtils.FromHex(text);
                    return true;
                }
                catch (FormatException)
                {
                    return false;
                }
            }

            try
            {
                bytes = Convert.FromBase64String(text);
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        #endregion
    }
}