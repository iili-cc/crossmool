namespace Crossmool.Crypto
{
    /// <summary>
    /// Text encoding of a ciphertext record (or key record) accepted by this library.
    /// Used to make the Hex/Base64 choice explicit instead of guessing it from the input.
    /// </summary>
    public enum TextFormat
    {
        /// <summary>
        /// Detect the encoding from the record itself. This is the default used by the
        /// backwards compatible overloads and keeps the 1.4.2 semantics, but the detection
        /// itself is structure driven rather than "all characters happen to be hex":
        /// <list type="number">
        /// <item><description>The record is trimmed first (surrounding whitespace is ignored).</description></item>
        /// <item><description>Both candidates are decoded independently: Hex (even length,
        /// <c>[0-9a-fA-F]</c>, optional <c>0x</c> prefix) and Base64 (standard alphabet with
        /// valid padding).</description></item>
        /// <item><description>A candidate is structural only when its decoded bytes can be a
        /// well formed record: for an SM2 C1C3C2 ciphertext that means at least 97 bytes
        /// (65-byte C1 + 32-byte C3) with a leading <c>0x04</c> uncompressed point; for an
        /// SM4-GCM record it means at least 28 bytes (12-byte IV + 16-byte tag).</description></item>
        /// <item><description>Exactly one structural candidate wins. When both are structural,
        /// the record that is the canonical encoding of its own bytes wins, and Hex keeps the
        /// documented 1.4.2 precedence.</description></item>
        /// <item><description>When neither candidate is structural, the Hex character set is
        /// tried first and Base64 decodability second, so the caller still receives the
        /// authoritative decrypt/verify failure instead of a silent misread.</description></item>
        /// </list>
        /// Use <see cref="Hex"/> or <see cref="Base64"/> when the wire format is known: an
        /// explicit format never falls back to the other encoding.
        /// </summary>
        Auto = 0,

        /// <summary>Lower/upper case hexadecimal text, optional <c>0x</c> prefix.</summary>
        Hex = 1,

        /// <summary>Standard Base64 text (RFC 4648 alphabet, padding required).</summary>
        Base64 = 2,
    }
}