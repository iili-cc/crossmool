#nullable enable
using System;
using System.Text;
using Crossmool.Crypto;

namespace Crossmool.Crypto.Utils
{
    public static class EncodingUtils
    {
        public static readonly Encoding Utf8 = new UTF8Encoding(false);

        public static byte[] Utf8GetBytes(string s)
        {
            return s == null ? Array.Empty<byte>() : Utf8.GetBytes(s);
        }

        public static string Utf8GetString(byte[] bytes)
        {
            return bytes == null ? string.Empty : Utf8.GetString(bytes);
        }

        public static string ToBase64(byte[] bytes)
        {
            return bytes == null ? string.Empty : Convert.ToBase64String(bytes);
        }

        public static byte[] FromBase64(string base64)
        {
            return string.IsNullOrWhiteSpace(base64) ? Array.Empty<byte>() : Convert.FromBase64String(base64);
        }

        public static string ToHex(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return string.Empty;
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (var b in bytes)
                sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            if (string.IsNullOrWhiteSpace(hex)) return Array.Empty<byte>();
            hex = hex.Trim();
            if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) hex = hex.Substring(2);
            if (hex.Length % 2 != 0) throw new FormatException("Hex string must have even length");
            var result = new byte[hex.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                var pair = hex.Substring(i * 2, 2);
                if (!byte.TryParse(pair, System.Globalization.NumberStyles.HexNumber, null, out result[i]))
                    throw new FormatException("Hex string contains a non-hex character");
            }
            return result;
        }

        public static bool LooksLikeHex(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return false;
            s = s.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s.Substring(2);
            if (s.Length % 2 != 0) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool isHexChar = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!isHexChar) return false;
            }
            return true;
        }

        /// <summary>
        /// Legacy key/signature decoder kept for API compatibility: Hex is tried first, then
        /// Base64. A record that is neither is reported as <see cref="FormatException"/>
        /// (there is no silent round-trip through another codec).
        /// </summary>
        public static byte[] ParseBase64OrHex(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return Array.Empty<byte>();
            var text = s.Trim();

            if (TryFromHex(text, out var hexBytes)) return hexBytes;
            if (TryFromBase64(text, out var base64Bytes)) return base64Bytes;
            throw new FormatException("Record is neither valid Hex nor valid Base64 text");
        }

        /// <summary>Strict Hex decode: trims, accepts an optional <c>0x</c> prefix, requires an
        /// even number of hex digits.</summary>
        public static bool TryFromHex(string text, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (string.IsNullOrWhiteSpace(text)) return false;

            var value = text.Trim();
            if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) value = value.Substring(2);
            if (value.Length == 0 || value.Length % 2 != 0) return false;

            var result = new byte[value.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                if (!byte.TryParse(value.Substring(i * 2, 2),
                        System.Globalization.NumberStyles.HexNumber, null, out result[i]))
                {
                    return false;
                }
            }

            bytes = result;
            return true;
        }

        /// <summary>Base64 decode (standard alphabet). Per the 1.5.0 wire contract, missing
        /// padding is accepted, so <c>"SGVsbG8"</c> and <c>"SGVsbG8="</c> are equivalent.</summary>
        public static bool TryFromBase64(string text, out byte[] bytes)
        {
            bytes = Array.Empty<byte>();
            if (string.IsNullOrWhiteSpace(text)) return false;

            var value = text.Trim();
            int remainder = value.Length % 4;
            if (remainder == 1) return false; // impossible Base64 length
            if (remainder != 0) value += new string('=', 4 - remainder);

            try
            {
                bytes = Convert.FromBase64String(value);
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        /// <summary>
        /// Decode a ciphertext record honouring an explicit <see cref="TextFormat"/>.
        /// <paramref name="structurallyValid"/> is the ciphertext structure check used only by
        /// <see cref="TextFormat.Auto"/> to pick between two decodable candidates; an explicit
        /// format bypasses detection completely.
        /// </summary>
        public static byte[] DecodeCiphertext(string text, TextFormat format)
        {
            return DecodeCiphertext(text, format, out _, null);
        }

        public static byte[] DecodeCiphertext(string text, TextFormat format, Func<byte[], bool>? structurallyValid)
        {
            return DecodeCiphertext(text, format, out _, structurallyValid);
        }

        /// <summary>
        /// Decode a ciphertext record and report the format actually used
        /// (<paramref name="resolved"/>). For <see cref="TextFormat.Auto"/> the resolution is:
        /// decode both candidates, keep the ones whose bytes pass
        /// <paramref name="structurallyValid"/>, and only then fall back to character-set
        /// probing (Hex first, Base64 second). An explicit format never falls back.
        /// </summary>
        public static byte[] DecodeCiphertext(string text, TextFormat format, out TextFormat resolved,
            Func<byte[], bool>? structurallyValid = null)
        {
            if (string.IsNullOrWhiteSpace(text))
                throw new ArgumentException("Ciphertext text cannot be empty", nameof(text));

            var value = text.Trim();

            switch (format)
            {
                case TextFormat.Hex:
                    resolved = TextFormat.Hex;
                    if (!TryFromHex(value, out var hexBytes))
                        throw new FormatException(
                            $"Ciphertext was declared as Hex but is not valid Hex text (length={value.Length})");
                    return hexBytes;

                case TextFormat.Base64:
                    resolved = TextFormat.Base64;
                    if (!TryFromBase64(value, out var base64Bytes))
                        throw new FormatException(
                            $"Ciphertext was declared as Base64 but is not valid Base64 text (length={value.Length})");
                    return base64Bytes;

                case TextFormat.Auto:
                    return AutoDetect(value, structurallyValid, out resolved);

                default:
                    throw new ArgumentOutOfRangeException(nameof(format), format,
                        "Unsupported TextFormat value");
            }
        }

        private static byte[] AutoDetect(string value, Func<byte[], bool>? structurallyValid, out TextFormat resolved)
        {
            bool hexParsed = TryFromHex(value, out var hexBytes);
            bool base64Parsed = TryFromBase64(value, out var base64Bytes);

            bool hexStructural = hexParsed && (structurallyValid == null || structurallyValid(hexBytes));
            bool base64Structural = base64Parsed && (structurallyValid == null || structurallyValid(base64Bytes));

            if (hexStructural && !base64Structural)
            {
                resolved = TextFormat.Hex;
                return hexBytes;
            }

            if (base64Structural && !hexStructural)
            {
                resolved = TextFormat.Base64;
                return base64Bytes;
            }

            if (hexStructural && base64Structural)
            {
                // Both decode into a plausible ciphertext: the record whose text is the
                // canonical encoding of its own bytes is the better candidate, and Hex keeps
                // the historical 1.4.2 precedence when that is still a tie.
                bool hexCanonical = string.Equals(ToHex(hexBytes), value, StringComparison.OrdinalIgnoreCase);
                bool base64Canonical = string.Equals(ToBase64(base64Bytes), value, StringComparison.Ordinal);

                if (base64Canonical && !hexCanonical)
                {
                    resolved = TextFormat.Base64;
                    return base64Bytes;
                }

                resolved = TextFormat.Hex;
                return hexBytes;
            }

            // Neither candidate is structurally a ciphertext. Keep the 1.4.2 behaviour so the
            // decrypt/verify layer raises the authoritative error instead of a format error.
            if (hexParsed)
            {
                resolved = TextFormat.Hex;
                return hexBytes;
            }

            if (base64Parsed)
            {
                resolved = TextFormat.Base64;
                return base64Bytes;
            }

            throw new FormatException("Ciphertext must be a Hex or Base64 string");
        }
    }
}