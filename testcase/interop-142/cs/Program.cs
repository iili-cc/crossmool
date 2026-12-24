// crossmool 1.4.2 cross-language interop probe (C# side).
// Emits a reference vector file in the schema used by golang/cmd/interop_data,
// and optionally verifies a reference file produced by another language.
using System.Text;
using System.Text.Json;
using Crossmool.Crypto;

internal static class Program
{
    private const string Msg = "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e";

    private static readonly Dictionary<string, string> K = new()
    {
        ["sm2_enc_priv"] = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03",
        ["sm2_enc_pub"] = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356",
        ["sm2_sig_priv"] = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3",
        ["sm2_sig_pub"] = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226",
        ["sm4_key"] = "0123456789abcdeffedcba9876543210",
        ["hmac_key"] = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    };

    private static int Main(string[] args)
    {
        if (args.Length >= 2 && args[0] == "verify")
        {
            return Verify(args[1]);
        }

        var payload = Produce();
        if (args.Length >= 1)
        {
            File.WriteAllText(args[0], payload, new UTF8Encoding(false));
            Console.WriteLine($"wrote {args[0]}");
        }
        else
        {
            Console.WriteLine(payload);
        }
        return 0;
    }

    private static string Produce()
    {
        var (cipherHex, signatureHex) = SM2Util.encryptSign(Msg, K["sm2_enc_pub"], K["sm2_sig_priv"], false);
        var sm4Key = SM4Util.ParseHexKey(K["sm4_key"]);
        var vectors = new Dictionary<string, object>
        {
            ["sm3"] = new { digest_hex = SM3Util.digestToStr(Encoding.UTF8.GetBytes(Msg)) },
            ["sm3_hmac"] = new { hmac_hex = SM3Util.hmacToStr(Msg, K["hmac_key"]) },
            ["sm2_encrypt"] = new { cipher_hex = SM2Util.encryptToHex(Msg, K["sm2_enc_pub"]) },
            ["sm2_sign"] = new { signature_hex = SM2Util.signToHex(Msg, K["sm2_sig_priv"]) },
            ["sm2_encrypt_sign"] = new { cipher_hex = cipherHex, signature_hex = signatureHex },
            ["sm4"] = new
            {
                key_hex = K["sm4_key"],
                cipher_hex = SM4Util.EncryptGcmHex(sm4Key, Encoding.UTF8.GetBytes(Msg)),
            },
        };
        return JsonSerializer.Serialize(vectors, new JsonSerializerOptions { WriteIndented = true });
    }

    private static string? Field(string json, string obj, string key)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty(obj, out var section))
        {
            return null;
        }
        return section.TryGetProperty(key, out var value) ? value.GetString() : null;
    }

    private static int Verify(string path)
    {
        var json = File.ReadAllText(path);
        var problems = new List<string>();
        var results = new Dictionary<string, bool>();

        var digest = Field(json, "sm3", "digest_hex");
        if (string.IsNullOrEmpty(digest))
        {
            problems.Add("reference field sm3.digest_hex is missing or empty");
        }
        else
        {
            results["sm3_ref_ok"] = digest == SM3Util.digestToStr(Encoding.UTF8.GetBytes(Msg));
        }

        var mac = Field(json, "sm3_hmac", "hmac_hex");
        if (string.IsNullOrEmpty(mac))
        {
            problems.Add("reference field sm3_hmac.hmac_hex is missing or empty");
        }
        else
        {
            results["sm3_hmac_ref_ok"] = mac == SM3Util.hmacToStr(Msg, K["hmac_key"]);
        }

        var encCt = Field(json, "sm2_encrypt", "cipher_hex");
        if (string.IsNullOrEmpty(encCt))
        {
            problems.Add("reference field sm2_encrypt.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                results["sm2_dec_ok"] = SM2Util.decryptFromHex(encCt, K["sm2_enc_priv"]) == Msg;
            }
            catch (Exception ex)
            {
                problems.Add($"decrypt reference sm2_encrypt ciphertext failed: {ex.Message}");
            }
        }

        var sig = Field(json, "sm2_sign", "signature_hex");
        if (string.IsNullOrEmpty(sig))
        {
            problems.Add("reference field sm2_sign.signature_hex is missing or empty");
        }
        else
        {
            results["sm2_ver_ok"] = SM2Util.verify(Msg, sig, K["sm2_sig_pub"]);
        }

        var esCt = Field(json, "sm2_encrypt_sign", "cipher_hex");
        var esSig = Field(json, "sm2_encrypt_sign", "signature_hex");
        if (!string.IsNullOrEmpty(esCt) && !string.IsNullOrEmpty(esSig))
        {
            try
            {
                results["sm2_esvd_ok"] =
                    SM2Util.verifyDecrypt(esCt, esSig, K["sm2_sig_pub"], K["sm2_enc_priv"]) == Msg;
            }
            catch (Exception ex)
            {
                problems.Add($"verify_decrypt on reference sm2_encrypt_sign failed: {ex.Message}");
            }
        }

        var sm4Ct = Field(json, "sm4", "cipher_hex");
        if (string.IsNullOrEmpty(sm4Ct))
        {
            problems.Add("reference field sm4.cipher_hex is missing or empty");
        }
        else
        {
            try
            {
                var plain = SM4Util.DecryptGcmFromHex(SM4Util.ParseHexKey(K["sm4_key"]), sm4Ct);
                results["sm4_dec_ok"] = Encoding.UTF8.GetString(plain) == Msg;
            }
            catch (Exception ex)
            {
                problems.Add($"decrypt reference sm4 ciphertext failed: {ex.Message}");
            }
        }

        var ok = problems.Count == 0 && results.Values.All(v => v);
        var output = new Dictionary<string, object>();
        foreach (var (name, passed) in results)
        {
            output[name] = passed;
        }
        output["problems"] = problems;
        output["ok"] = ok;
        Console.WriteLine(JsonSerializer.Serialize(output, new JsonSerializerOptions { WriteIndented = true }));
        return ok ? 0 : 1;
    }
}
