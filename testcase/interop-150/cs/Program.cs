// crossmool 1.8.0 cross-language interop probe (C# side).
//
// Produce mode:  dotnet run -- <out.json>          -> writes the reference vector file
// Verify mode:   dotnet run -- verify <ref.json>
// No argument:   prints the vector to stdout
//
// Exit code 0 means every checkpoint passed.
//
// Wire conventions shared by all Crossmool languages (1.8.0):
//   * SM2 public key: uncompressed SEC1 point, 65 bytes, 04||X||Y
//     (the bare 64-byte X||Y form without the 04 marker is accepted on input too)
//   * SM2 private key: raw scalar, 32 bytes
//   * SM2 signature: DER SEQUENCE of (r, s), user ID 1234567812345678
//   * SM2 ciphertext: C1C3C2, C1 uncompressed 65 bytes
//   * SM4-GCM: 12-byte IV, 128-bit tag, wire format Hex(IV||ciphertext||tag)
//   * empty plaintext is rejected with the message "plaintext must not be empty"
//
// The source file stays pure ASCII on purpose: the shared UTF-8 message is written
// with \u escapes, so no editor/console codepage can corrupt it.

using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;

namespace InteropProbe;

internal static class Program
{
    /// <summary>Same UTF-8 message in every language: "Hello, " + the Chinese interop sentence.</summary>
    private const string Msg = "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e";

    private const string Lang = "csharp";
    private const string FallbackVersion = "1.10.0";

    /// <summary>Fixed constants of the interop contract; never regenerate them per run.</summary>
    private const string Sm2EncPriv = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03";
    private const string Sm2EncPub = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356";
    private const string Sm2SigPriv = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3";
    private const string Sm2SigPub = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226";
    private const string Sm4KeyHex = "0123456789abcdeffedcba9876543210";
    // Fixed IV: the interop vectors must be byte-identical everywhere, so no random IV here.
    private const string Sm4IvHex = "000102030405060708090a0b";
    private const string HmacKeyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    /// <summary>16-byte IV for the deprecated SM4-CBC compatibility vectors.</summary>
    private const string CbcIvHex = "000102030405060708090a0b0c0d0e0f";

    private const string EmptyPlaintextMessage = "plaintext must not be empty";

    // 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", plus the same AAD with its
    // last hex digit bumped ("order-id:1002") for the mismatch checkpoints.
    private const string AadHex = "6f726465722d69643a31303031";
    private const string AadWrongHex = "6f726465722d69643a31303032";

    // 1.8.0 residual checkpoint fixtures (NEW-CHECKPOINTS.md, section 1). The long payload is the
    // ordered 0x00..0xFF byte ramp followed by a fixed 44-byte ASCII tail: 256 + 44 = 300
    // bytes, i.e. the 600 hex characters printed by the contract.
    private const string Payload300Ascii = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
    private const int Payload300Length = 300;

    // Private-scalar bounds: d = n-1 and d = n-2 of the SM2 group order
    //   n = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123
    // as full 32-byte big-endian scalars. d = n-1 must be refused, d = n-2 is the
    // largest legal private key and must still sign.
    private const string PrivScalarNm1 = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122";
    private const string PrivScalarNm2 = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121";

    private static string Version()
    {
        var version = typeof(SM2Util).Assembly.GetName().Version;
        return version == null ? FallbackVersion : $"{version.Major}.{version.Minor}.{version.Build}";
    }

    private static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    public static int Main(string[] args)
    {
        if (args.Length >= 2 && args[0] == "verify")
        {
            return Verify(args[1]);
        }

        string payload = Produce();
        if (args.Length >= 1)
        {
            // Always UTF-8 without BOM: the reference files are consumed by other languages.
            File.WriteAllText(args[0], payload, new UTF8Encoding(false));
            Console.WriteLine($"wrote {args[0]}");
        }
        else
        {
            Console.WriteLine(payload);
        }

        return 0;
    }

    private static string Q(string value) => "\"" + value + "\"";

    /// <summary>
    /// Quotes a free-form diagnostic string for JSON. Error messages can carry quotes and
    /// backslashes, and a broken export must stay parseable by every peer.
    /// </summary>
    private static string JQ(string value)
    {
        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '"':
                    sb.Append("\\\"");
                    break;
                case '\\':
                    sb.Append("\\\\");
                    break;
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                default:
                    if (c < ' ')
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4"));
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }

    /// <summary>
    /// Builds the 300-byte interop payload: the ascending 0x00..0xFF ramp (which is the
    /// whole point of the checkpoint - every byte value, NUL and 0x80..0xFF included)
    /// followed by the fixed ASCII tail. The length is pinned as a literal so an
    /// accidental edit re-keys the shared ciphertext loudly instead of silently.
    /// </summary>
    private static byte[] Payload300Bytes()
    {
        byte[] tail = Encoding.ASCII.GetBytes(Payload300Ascii);
        if (256 + tail.Length != Payload300Length)
        {
            throw new InvalidOperationException(
                "payload_300 fixture is " + (256 + tail.Length) + " bytes, want " + Payload300Length);
        }

        var payload = new byte[Payload300Length];
        for (int i = 0; i < 256; i++)
        {
            payload[i] = (byte)i;
        }
        Buffer.BlockCopy(tail, 0, payload, 256, tail.Length);
        return payload;
    }

    /// <summary>
    /// Real call: importing d = n-1 must be refused, because SM2 signing needs the inverse
    /// of (1 + d) and that inverse does not exist for d = n-1. The verdict is recorded,
    /// never assumed, so a library that accepts it shows up as rejected = false.
    /// </summary>
    private static bool ScalarNm1Rejected(out string error)
    {
        try
        {
            SM2Util.signToHex(PrivScalarNm1, Msg);
            error = string.Empty;
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return true;
        }
    }

    /// <summary>Positive control: d = n-2 is the largest legal scalar and must sign.</summary>
    private static bool ScalarNm2Accepted(out string error)
    {
        try
        {
            string sigHex = SM2Util.signToHex(PrivScalarNm2, Msg);
            if (string.IsNullOrEmpty(sigHex))
            {
                error = "d = n-2 produced an empty signature";
                return false;
            }
            error = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            error = "d = n-2 was rejected: " + ex.Message;
            return false;
        }
    }


    private static string Produce()
    {
        string digestHex = SM3Util.digestToStr(Utf8(Msg), false);
        string hmacHex = SM3Util.hmacToStr(HmacKeyHex, Msg, false);
        string cipherHex = SM2Util.encryptToHex(Sm2EncPub, Msg);
        string sigHex = SM2Util.signToHex(Sm2SigPriv, Msg);

        byte[] key = SM4Util.ParseHexKey(Sm4KeyHex);
        byte[] iv = SM4Util.ParseHexKey(Sm4IvHex);
        byte[] msgBytes = Utf8(Msg);

        string sm4Hex = SM4Util.EncryptGcmWithIV(key, msgBytes, iv);

        // encrypt_sign: the signature covers the ciphertext rendered as a lowercase hex string,
        // which is exactly what EncryptSign does; verify mode re-checks that convention by
        // verifying the reference signature against the reference ciphertext string.
        var pair = SM2Util.encryptSign(Sm2EncPub, Sm2SigPriv, Msg, false);

        var parts = new List<string>
        {
            "  \"meta\": {\"lang\": " + Q(Lang) + ", \"version\": " + Q(Version()) + "}",
            "  \"sm3\": {\"digest_hex\": " + Q(digestHex) + "}",
            "  \"sm3_hmac\": {\"hmac_hex\": " + Q(hmacHex) + "}",
            "  \"sm2_encrypt\": {\"cipher_hex\": " + Q(cipherHex) + "}",
            "  \"sm2_sign\": {\"signature_hex\": " + Q(sigHex) + "}",
            "  \"sm2_encrypt_sign\": {\"cipher_hex\": " + Q(pair.ciphertext)
                + ", \"signature_hex\": " + Q(pair.signature) + "}",
            "  \"sm4\": {\"key_hex\": " + Q(Sm4KeyHex) + ", \"cipher_hex\": " + Q(sm4Hex) + "}",
        };

        // 1.7.0: Base64 transport encoding of the same GCM ciphertext, and the
        // HMAC-SM3 of the empty message (compared, not merely round-tripped).
        string sm4B64 = SM4Util.EncryptGcmWithIV(key, msgBytes, iv, true);
        parts.Add("  \"sm4_base64\": {\"key_hex\": " + Q(Sm4KeyHex) + ", \"cipher_b64\": " + Q(sm4B64) + "}");
        parts.Add("  \"sm3_hmac_empty\": {\"hmac_hex\": " + Q(SM3Util.hmacToStr(HmacKeyHex, "", false)) + "}");

        // 1.6.0 deprecated compat modes. Fixed 16-byte IV so the emitted record is
        // reproducible; both encrypt calls are followed by a local decrypt below
        // so a broken build fails here instead of poisoning the matrix.
        byte[] cbcIv = SM4Util.ParseHexKey(CbcIvHex);
        string cbcHex = SM4Util.EncryptCbcHex(key, msgBytes, cbcIv);
        string ecbHex = SM4Util.EncryptEcbHex(key, msgBytes);
        if (!Msg.Equals(Encoding.UTF8.GetString(SM4Util.DecryptCbc(key, cbcHex))))
        {
            throw new InvalidOperationException("SM4-CBC round-trip mismatch");
        }
        if (!Msg.Equals(Encoding.UTF8.GetString(SM4Util.DecryptEcb(key, ecbHex))))
        {
            throw new InvalidOperationException("SM4-ECB round-trip mismatch");
        }
        parts.Add("  \"sm4_cbc\": {\"key_hex\": " + Q(Sm4KeyHex) + ", \"iv_hex\": " + Q(CbcIvHex)
            + ", \"cipher_hex\": " + Q(cbcHex) + "}");
        parts.Add("  \"sm4_ecb\": {\"key_hex\": " + Q(Sm4KeyHex) + ", \"cipher_hex\": " + Q(ecbHex) + "}");

        // 1.8.0 SM4-GCM with optional AAD. AAD is authenticated by the tag and never
        // carried on the wire, so it is echoed as a shared parameter. The empty-AAD
        // record must be byte-identical to the pre-AAD one.
        byte[] aad = SM4Util.ParseHexKey(AadHex);
        // Fixed IV here as well: the AAD record must be byte-identical across all languages.
        string aadCipher = SM4Util.EncryptGcmWithIV(key, msgBytes, iv, aad, false);
        string aadCipherNoAad = SM4Util.EncryptGcmWithIV(key, msgBytes, iv);
        string aadCipherEmptyAad = SM4Util.EncryptGcmWithIV(key, msgBytes, iv, Array.Empty<byte>(), false);
        bool aadMismatchRejected = true;
        foreach (byte[] badAad in new[] { SM4Util.ParseHexKey(AadWrongHex), Array.Empty<byte>() })
        {
            try
            {
                SM4Util.DecryptGcm(key, aadCipher, badAad);
                aadMismatchRejected = false;
            }
            catch (Exception)
            {
                // Expected: authentication failure, plaintext is never returned.
            }
        }
        parts.Add("  \"sm4_aad\": {\"key_hex\": " + Q(Sm4KeyHex)
            + ", \"iv_hex\": " + Q(Sm4IvHex)
            + ", \"aad_hex\": " + Q(AadHex)
            + ", \"cipher_hex\": " + Q(aadCipher)
            + ", \"cipher_hex_no_aad\": " + Q(aadCipherNoAad)
            + ", \"cipher_hex_empty_aad\": " + Q(aadCipherEmptyAad)
            + ", \"aad_mismatch_rejected\": " + (aadMismatchRejected ? "true" : "false") + "}");

        // 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md): the 300-byte payload, the bare
        // 64-byte SM2 public key and the private-scalar bounds. The long payload uses the
        // same fixed key and fixed IV as every other SM4 line, so its ciphertext must be
        // byte-identical in all eight languages.
        byte[] longPayload = Payload300Bytes();
        string payloadCipherHex = SM4Util.EncryptGcmWithIV(key, longPayload, iv);
        string payloadCipherB64 = SM4Util.EncryptGcmWithIV(key, longPayload, iv, true);
        byte[] payloadBackHex = SM4Util.DecryptGcm(key, payloadCipherHex);
        if (!payloadBackHex.SequenceEqual(longPayload))
        {
            throw new InvalidOperationException("payload_300 cipher_hex round-trip mismatch");
        }
        byte[] payloadBackB64 = SM4Util.DecryptGcm(key, payloadCipherB64);
        if (!payloadBackB64.SequenceEqual(longPayload))
        {
            throw new InvalidOperationException("payload_300 cipher_b64 round-trip mismatch");
        }
        parts.Add("  \"payload_300\": {\"payload_hex\": " + Q(EncodingUtils.ToHex(longPayload))
            + ", \"cipher_hex\": " + Q(payloadCipherHex)
            + ", \"cipher_b64\": " + Q(payloadCipherB64)
            + ", \"decrypt_hex\": " + Q(EncodingUtils.ToHex(payloadBackHex)) + "}");

        // Bare 64-byte public key: X||Y without the SEC1 0x04 marker. One key is exported,
        // so both the ciphertext and the signature must belong to it; self_ok is this
        // language's own verdict and is never forced.
        string pubRaw64 = Sm2EncPub.Substring(2);
        string pubRawCipherHex = string.Empty;
        string pubRawSigHex = string.Empty;
        bool pubRawSelfOk = false;
        try
        {
            pubRawCipherHex = SM2Util.encryptToHex(pubRaw64, Msg);
            pubRawSigHex = SM2Util.signToHex(Sm2EncPriv, Msg);
            pubRawSelfOk = Msg == SM2Util.decrypt(Sm2EncPriv, pubRawCipherHex)
                && SM2Util.verify(pubRaw64, Msg, pubRawSigHex);
        }
        catch (Exception)
        {
            // A library that refuses a bare 64-byte key must report self_ok = false
            // instead of crashing the probe.
            pubRawSelfOk = false;
        }
        parts.Add("  \"raw_pub_64\": {\"pub_hex\": " + Q(pubRaw64)
            + ", \"cipher_hex\": " + Q(pubRawCipherHex)
            + ", \"sig_hex\": " + Q(pubRawSigHex)
            + ", \"self_ok\": " + (pubRawSelfOk ? "true" : "false") + "}");

        bool nm1Rejected = ScalarNm1Rejected(out string scalarError);
        bool nm2Accepted = ScalarNm2Accepted(out string nm2Error);
        if (!nm2Accepted)
        {
            scalarError = scalarError.Length == 0 ? nm2Error : scalarError + "; " + nm2Error;
        }
        parts.Add("  \"scalar_nm1\": {\"priv_hex\": " + Q(PrivScalarNm1)
            + ", \"rejected\": " + (nm1Rejected ? "true" : "false")
            + ", \"error\": " + JQ(scalarError)
            + ", \"nm2_accepted\": " + (nm2Accepted ? "true" : "false") + "}");

        return "{\n" + string.Join(",\n", parts) + "\n}";
    }

    /// <summary>Extracts "obj": { ... } and then "key": "value" from a flat reference document.</summary>
    private static string? Field(string json, string obj, string key)
    {
        // Match the full "obj": token so "sm2_encrypt" never matches the "sm2_encrypt_sign" object.
        int at = json.IndexOf(Q(obj) + ":", StringComparison.Ordinal);
        if (at < 0)
        {
            at = json.IndexOf(Q(obj), StringComparison.Ordinal);
        }
        if (at < 0)
        {
            return null;
        }
        int open = json.IndexOf('{', at);
        int end = open < 0 ? -1 : json.IndexOf('}', open);
        if (open < 0 || end < 0)
        {
            return null;
        }
        string body = json.Substring(open + 1, end - open - 1);
        int kat = body.IndexOf(Q(key), StringComparison.Ordinal);
        if (kat < 0)
        {
            return null;
        }
        int colon = body.IndexOf(':', kat);
        int vopen = colon < 0 ? -1 : body.IndexOf('"', colon);
        int vclose = vopen < 0 ? -1 : body.IndexOf('"', vopen + 1);
        if (colon < 0 || vopen < 0 || vclose < 0)
        {
            return null;
        }
        return body.Substring(vopen + 1, vclose - vopen - 1);
    }

    /// <summary>
    /// Extracts a non-string JSON token (boolean/number) from "obj": { ... } as raw text.
    /// The string-only <see cref="Field"/> helper cannot read aad_mismatch_rejected.
    /// </summary>
    private static string? RawField(string json, string obj, string key)
    {
        int at = json.IndexOf(Q(obj) + ":", StringComparison.Ordinal);
        if (at < 0)
        {
            at = json.IndexOf(Q(obj), StringComparison.Ordinal);
        }
        if (at < 0)
        {
            return null;
        }
        int open = json.IndexOf('{', at);
        int end = open < 0 ? -1 : json.IndexOf('}', open);
        if (open < 0 || end < 0)
        {
            return null;
        }
        string body = json.Substring(open + 1, end - open - 1);
        int kat = body.IndexOf(Q(key), StringComparison.Ordinal);
        if (kat < 0)
        {
            return null;
        }
        int colon = body.IndexOf(':', kat);
        if (colon < 0)
        {
            return null;
        }
        int start = colon + 1;
        while (start < body.Length && char.IsWhiteSpace(body[start]))
        {
            start++;
        }
        int stop = start;
        while (stop < body.Length && body[stop] != ',' && body[stop] != '}')
        {
            stop++;
        }
        string token = body.Substring(start, stop - start).Trim();
        return token.Length == 0 ? null : token;
    }

    /// <summary>
    /// Self-check of the empty-plaintext contract: this side must reject an empty plaintext
    /// with the shared message. This is language-independent evidence, not a comparison
    /// against the reference file.
    /// </summary>
    private static bool EmptyPlaintextRejected(List<string> problems)
    {
        try
        {
            SM2Util.encrypt(Sm2EncPub, "");
            problems.Add("encrypting an empty plaintext did not throw");
            return false;
        }
        catch (ArgumentException ex)
        {
            // .NET appends " (Parameter 'originalText')" to Message, so compare the prefix.
            if (!ex.Message.StartsWith(EmptyPlaintextMessage, StringComparison.Ordinal))
            {
                problems.Add("empty plaintext rejected with an unexpected message: " + ex.Message);
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            problems.Add("empty plaintext rejected with a non-ArgumentException: " + ex);
            return false;
        }
    }

    private static int Verify(string path)
    {
        string json = File.ReadAllText(path, Encoding.UTF8);
        var problems = new List<string>();
        var results = new List<(string Key, bool Value)>();

        // meta is informational: a 1.4.x reference file has none, which is tolerated.
        string? refLang = Field(json, "meta", "lang");
        string? refVersion = Field(json, "meta", "version");
        _ = refLang;
        _ = refVersion;

        string? digest = Field(json, "sm3", "digest_hex");
        if (string.IsNullOrEmpty(digest))
        {
            problems.Add("reference field sm3.digest_hex is missing or empty");
        }
        else
        {
            results.Add(("sm3_ref_ok", digest == SM3Util.digestToStr(Utf8(Msg), false)));
        }

        string? mac = Field(json, "sm3_hmac", "hmac_hex");
        if (string.IsNullOrEmpty(mac))
        {
            problems.Add("reference field sm3_hmac.hmac_hex is missing or empty");
        }
        else
        {
            results.Add(("sm3_hmac_ref_ok", mac == SM3Util.hmacToStr(HmacKeyHex, Msg, false)));
        }

        string? encCt = Field(json, "sm2_encrypt", "cipher_hex");
        if (string.IsNullOrEmpty(encCt))
        {
            problems.Add("reference field sm2_encrypt.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                results.Add(("sm2_dec_ok", Msg == SM2Util.decrypt(Sm2EncPriv, encCt)));
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm2_encrypt ciphertext failed: " + ex.Message);
            }
        }

        string? sig = Field(json, "sm2_sign", "signature_hex");
        if (string.IsNullOrEmpty(sig))
        {
            problems.Add("reference field sm2_sign.signature_hex is missing or empty");
        }
        else
        {
            results.Add(("sm2_ver_ok", SM2Util.verify(Sm2SigPub, Msg, sig)));
        }

        // encrypt_sign: verify the signature over the ciphertext hex string, then decrypt it.
        string? esCt = Field(json, "sm2_encrypt_sign", "cipher_hex");
        string? esSig = Field(json, "sm2_encrypt_sign", "signature_hex");
        if (!string.IsNullOrEmpty(esCt) && !string.IsNullOrEmpty(esSig))
        {
            try
            {
                bool verified = SM2Util.verify(Sm2SigPub, esCt!, esSig!);
                string plain = SM2Util.verifyDecrypt(Sm2SigPub, Sm2EncPriv, esCt!, esSig!);
                results.Add(("sm2_esvd_ok", verified && Msg == plain));
            }
            catch (Exception ex)
            {
                problems.Add("verify_decrypt on reference sm2_encrypt_sign failed: " + ex.Message);
            }
        }
        else
        {
            problems.Add("reference field sm2_encrypt_sign is missing or empty");
        }

        byte[] key = SM4Util.ParseHexKey(Sm4KeyHex);

        string? sm4Ct = Field(json, "sm4", "cipher_hex");
        if (string.IsNullOrEmpty(sm4Ct))
        {
            problems.Add("reference field sm4.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                byte[] plain = SM4Util.DecryptGcm(key, sm4Ct!);
                results.Add(("sm4_dec_ok", Msg == Encoding.UTF8.GetString(plain)));
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4 ciphertext failed: " + ex.Message);
            }
        }

        // 1.6.0: the deprecated compat modes must read a peer's legacy ciphertext.
        string? cbcCt = Field(json, "sm4_cbc", "cipher_hex");
        if (string.IsNullOrEmpty(cbcCt))
        {
            problems.Add("reference field sm4_cbc.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                results.Add(("sm4_cbc_dec_ok",
                    Msg == Encoding.UTF8.GetString(SM4Util.DecryptCbc(key, cbcCt!))));
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4_cbc ciphertext failed: " + ex.Message);
            }
        }

        string? ecbCt = Field(json, "sm4_ecb", "cipher_hex");
        if (string.IsNullOrEmpty(ecbCt))
        {
            problems.Add("reference field sm4_ecb.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                results.Add(("sm4_ecb_dec_ok",
                    Msg == Encoding.UTF8.GetString(SM4Util.DecryptEcb(key, ecbCt!))));
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4_ecb ciphertext failed: " + ex.Message);
            }
        }

        results.Add(("empty_reject_ok", EmptyPlaintextRejected(problems)));

        // 1.8.0 SM4-GCM AAD checkpoints: decrypt the producer's AAD-bound record with the
        // producer's own AAD, require an explicit empty AAD to be wire-identical to no AAD,
        // and require both a wrong AAD and an empty AAD to fail on that record.
        string? aadCipher = Field(json, "sm4_aad", "cipher_hex");
        string? aadHex = Field(json, "sm4_aad", "aad_hex");
        if (string.IsNullOrEmpty(aadCipher) || string.IsNullOrEmpty(aadHex))
        {
            problems.Add("reference field sm4_aad.cipher_hex/aad_hex is missing or empty");
        }
        else
        {
            if (!string.Equals(AadHex, aadHex, StringComparison.OrdinalIgnoreCase))
            {
                problems.Add("reference sm4_aad.aad_hex mismatch: got " + aadHex + " want " + AadHex);
            }
            bool kvOk = false;
            try
            {
                byte[] plain = SM4Util.DecryptGcm(key, aadCipher!, SM4Util.ParseHexKey(aadHex!));
                kvOk = Msg == Encoding.UTF8.GetString(plain);
                if (!kvOk)
                {
                    problems.Add("GCM AAD round-trip gave a different plaintext");
                }
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4_aad.cipher_hex with its AAD failed: " + ex.Message);
            }
            if (!string.Equals("true", RawField(json, "sm4_aad", "aad_mismatch_rejected"), StringComparison.Ordinal))
            {
                problems.Add("reference sm4_aad.aad_mismatch_rejected is not true");
                kvOk = false;
            }
            results.Add(("gcm_aad_kv_ok", kvOk));

            bool mismatchOk = true;
            foreach (byte[] badAad in new[] { SM4Util.ParseHexKey(AadWrongHex), Array.Empty<byte>() })
            {
                try
                {
                    SM4Util.DecryptGcm(key, aadCipher!, badAad);
                    problems.Add("reference sm4_aad.cipher_hex decrypted under a mismatched AAD");
                    mismatchOk = false;
                }
                catch (Exception)
                {
                    // Expected: authentication failure, plaintext is never returned.
                }
            }
            results.Add(("gcm_aad_mismatch_fail_ok", mismatchOk));
        }

        string? aadNoAad = Field(json, "sm4_aad", "cipher_hex_no_aad");
        string? aadEmptyAad = Field(json, "sm4_aad", "cipher_hex_empty_aad");
        if (string.IsNullOrEmpty(aadNoAad) || string.IsNullOrEmpty(aadEmptyAad))
        {
            problems.Add("reference field sm4_aad.cipher_hex_empty_aad/no_aad is missing or empty");
        }
        else
        {
            bool same = string.Equals(aadNoAad, aadEmptyAad, StringComparison.OrdinalIgnoreCase);
            if (!same)
            {
                problems.Add("reference sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad");
            }
            bool emptyOk = false;
            try
            {
                byte[] plain = SM4Util.DecryptGcm(key, aadNoAad!, Array.Empty<byte>());
                emptyOk = same && Msg == Encoding.UTF8.GetString(plain);
                if (!emptyOk && same)
                {
                    problems.Add("empty-AAD decrypt of cipher_hex_no_aad did not return the message");
                }
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4_aad.cipher_hex_no_aad with an empty AAD failed: " + ex.Message);
            }
            results.Add(("gcm_aad_empty_eq_ok", emptyOk));
        }

        // 1.7.0 checkpoints
        string? emptyMac = Field(json, "sm3_hmac_empty", "hmac_hex");
        if (string.IsNullOrEmpty(emptyMac))
        {
            problems.Add("reference field sm3_hmac_empty.hmac_hex is missing or empty");
        }
        else
        {
            bool macOk = string.Equals(emptyMac, SM3Util.hmacToStr(HmacKeyHex, "", false), StringComparison.OrdinalIgnoreCase);
            results.Add(("hmac_empty_ok", macOk));
            if (!macOk)
            {
                problems.Add("empty-message HMAC-SM3 mismatch");
            }
        }

        string? b64Ct = Field(json, "sm4_base64", "cipher_b64");
        if (string.IsNullOrEmpty(b64Ct))
        {
            problems.Add("reference field sm4_base64.cipher_b64 is missing or empty");
        }
        else
        {
            try
            {
                byte[] plain = SM4Util.DecryptGcm(key, b64Ct!);
                bool b64Ok = Msg == Encoding.UTF8.GetString(plain);
                results.Add(("sm4_b64_dec_ok", b64Ok));
                if (!b64Ok)
                {
                    problems.Add("Base64 GCM ciphertext decrypted to a different plaintext");
                }
            }
            catch (Exception ex)
            {
                problems.Add("decrypt reference sm4_base64.cipher_b64 failed: " + ex.Message);
            }
        }

        // 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md, section 3). Every verdict is computed
        // here from the producer's data; a failure is a false checkpoint plus one problem
        // line, never a crash.
        //
        // Long payload: the ciphertext is deterministic (fixed key + fixed IV), so the
        // consumer re-encrypts the producer's payload_hex locally and compares bytes, then
        // decodes both the Hex and the Base64 record.
        byte[] verifyIv = SM4Util.ParseHexKey(Sm4IvHex);
        string? p300Hex = Field(json, "payload_300", "payload_hex");
        string? p300Cipher = Field(json, "payload_300", "cipher_hex");
        string? p300B64 = Field(json, "payload_300", "cipher_b64");

        byte[]? p300Payload = null;
        if (string.IsNullOrEmpty(p300Hex))
        {
            problems.Add("reference field payload_300.payload_hex is missing or empty");
        }
        else
        {
            try
            {
                byte[] decoded = EncodingUtils.FromHex(p300Hex!);
                if (decoded.Length != Payload300Length)
                {
                    problems.Add("reference payload_300.payload_hex is " + decoded.Length
                        + " bytes, want " + Payload300Length);
                }
                else
                {
                    p300Payload = decoded;
                }
            }
            catch (Exception ex)
            {
                problems.Add("reference payload_300.payload_hex is not valid hex: " + ex.Message);
            }
        }

        bool p300DetOk = false;
        bool p300DecOk = false;
        bool p300B64Ok = false;
        if (p300Payload != null)
        {
            if (string.IsNullOrEmpty(p300Cipher))
            {
                problems.Add("reference field payload_300.cipher_hex is missing or empty");
            }
            else
            {
                p300DetOk = string.Equals(SM4Util.EncryptGcmWithIV(key, p300Payload, verifyIv),
                    p300Cipher, StringComparison.OrdinalIgnoreCase);
                if (!p300DetOk)
                {
                    problems.Add("reference payload_300.cipher_hex is not the deterministic fixed-key/fixed-IV ciphertext");
                }
                try
                {
                    p300DecOk = SM4Util.DecryptGcm(key, p300Cipher!).SequenceEqual(p300Payload);
                    if (!p300DecOk)
                    {
                        problems.Add("reference payload_300.cipher_hex plaintext mismatch");
                    }
                }
                catch (Exception ex)
                {
                    problems.Add("decrypt reference payload_300.cipher_hex failed: " + ex.Message);
                }
            }

            if (string.IsNullOrEmpty(p300B64))
            {
                problems.Add("reference field payload_300.cipher_b64 is missing or empty");
            }
            else
            {
                try
                {
                    p300B64Ok = SM4Util.DecryptGcm(key, p300B64!).SequenceEqual(p300Payload);
                    if (!p300B64Ok)
                    {
                        problems.Add("reference payload_300.cipher_b64 plaintext mismatch");
                    }
                }
                catch (Exception ex)
                {
                    problems.Add("decrypt reference payload_300.cipher_b64 failed: " + ex.Message);
                }
            }
        }
        results.Add(("long_payload_det_ok", p300DetOk));
        results.Add(("long_payload_dec_ok", p300DecOk));
        results.Add(("long_payload_b64_ok", p300B64Ok));

        // Bare 64-byte SM2 public key: the producer's pub_hex must be imported as-is
        // (X||Y, no 0x04 marker) and used to decrypt and to verify.
        string? pub64Hex = Field(json, "raw_pub_64", "pub_hex");
        string? pub64Cipher = Field(json, "raw_pub_64", "cipher_hex");
        string? pub64Sig = Field(json, "raw_pub_64", "sig_hex");
        bool pub64DecOk = false;
        bool pub64VerOk = false;
        int pub64Len = -1;
        if (string.IsNullOrEmpty(pub64Hex))
        {
            problems.Add("reference field raw_pub_64.pub_hex is missing or empty");
        }
        else
        {
            try
            {
                pub64Len = EncodingUtils.FromHex(pub64Hex!).Length;
            }
            catch (Exception ex)
            {
                problems.Add("reference raw_pub_64.pub_hex is not valid hex: " + ex.Message);
            }
            if (pub64Len >= 0 && pub64Len != 64)
            {
                problems.Add("reference raw_pub_64.pub_hex is " + pub64Len
                    + " bytes, want a bare 64-byte X||Y key");
                pub64Len = -1;
            }
        }
        if (pub64Len == 64)
        {
            if (string.IsNullOrEmpty(pub64Cipher))
            {
                problems.Add("reference field raw_pub_64.cipher_hex is missing or empty");
            }
            else
            {
                try
                {
                    pub64DecOk = Msg == SM2Util.decrypt(Sm2EncPriv, pub64Cipher!);
                    if (!pub64DecOk)
                    {
                        problems.Add("reference raw_pub_64.cipher_hex plaintext mismatch");
                    }
                }
                catch (Exception ex)
                {
                    problems.Add("decrypt reference raw_pub_64.cipher_hex failed: " + ex.Message);
                }
            }

            if (string.IsNullOrEmpty(pub64Sig))
            {
                problems.Add("reference field raw_pub_64.sig_hex is missing or empty");
            }
            else
            {
                try
                {
                    pub64VerOk = SM2Util.verify(pub64Hex!, Msg, pub64Sig!);
                    if (!pub64VerOk)
                    {
                        problems.Add("reference raw_pub_64.sig_hex does not verify under its bare public key");
                    }
                }
                catch (Exception ex)
                {
                    problems.Add("verify reference raw_pub_64.sig_hex failed: " + ex.Message);
                }
            }
        }
        results.Add(("raw_pub64_dec_ok", pub64DecOk));
        results.Add(("raw_pub64_ver_ok", pub64VerOk));

        // Private-scalar bounds: the producer's own verdicts must both hold.
        string? nm1Rejected = RawField(json, "scalar_nm1", "rejected");
        string? nm2AcceptedRef = RawField(json, "scalar_nm1", "nm2_accepted");
        bool scalarOk = false;
        if (nm1Rejected == null || nm2AcceptedRef == null)
        {
            problems.Add("reference field scalar_nm1.rejected/nm2_accepted is missing");
        }
        else if (!string.Equals("true", nm1Rejected, StringComparison.Ordinal))
        {
            problems.Add("reference scalar_nm1.rejected is not true (d = n-1 was accepted)");
        }
        else if (!string.Equals("true", nm2AcceptedRef, StringComparison.Ordinal))
        {
            problems.Add("reference scalar_nm1.nm2_accepted is not true (d = n-2 was rejected)");
        }
        else
        {
            scalarOk = true;
        }
        results.Add(("scalar_bounds_ok", scalarOk));

        bool ok = problems.Count == 0;
        foreach ((string _, bool value) in results)
        {
            if (!value)
            {
                ok = false;
            }
        }

        var outText = new StringBuilder("{\n");
        outText.Append("  \"meta\": {\"lang\": ").Append(Q(Lang)).Append(", \"version\": ").Append(Q(Version()));
        if (refLang != null || refVersion != null)
        {
            outText.Append(", \"ref_lang\": ").Append(refLang == null ? "null" : Q(refLang));
            outText.Append(", \"ref_version\": ").Append(refVersion == null ? "null" : Q(refVersion));
        }
        outText.Append("},\n");
        foreach ((string k, bool value) in results)
        {
            outText.Append("  ").Append(Q(k)).Append(": ").Append(value ? "true" : "false").Append(",\n");
        }
        outText.Append("  \"problems\": ").Append(problems.Count == 0 ? "[]" : "[\"" + string.Join("\", \"", problems) + "\"]");
        outText.Append(",\n  \"ok\": ").Append(ok ? "true" : "false").Append("\n}");
        Console.WriteLine(outText.ToString());
        return ok ? 0 : 1;
    }
}