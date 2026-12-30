using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Xunit;

namespace Crossmool.Crypto.Tests
{
    /// <summary>
    /// Seal 傻瓜门面（1.10.0）契约测试。
    ///
    /// 权威口径：<c>userdoc/1.10.0-seal-facade-contract.md</c>。
    /// 覆盖 §6 的 12 条必测项，并逐字断言 §5 的 4 条固定向量（均为小写 Hex，
    /// <see cref="Assert.Equal(string,string)"/> 区分大小写，正好验证 B-10）。
    /// </summary>
    public class SealTests
    {
        // ---------------- §5 固定向量 ----------------

        /// <summary>SM4 密钥：16 字节（32 位 Hex）。</summary>
        private const string Key = "00112233445566778899aabbccddeeff";

        /// <summary>GCM IV：12 字节（24 位 Hex）。</summary>
        private const string Iv = "000102030405060708090a0b";

        /// <summary>固定明文。</summary>
        private const string Plain = "crossmool facade 1.10";

        /// <summary>固定 AAD。</summary>
        private const string Aad = "orderId=123";

        /// <summary>HMAC 固定密钥（与 <see cref="Key"/> 相同，验证可直接互喂）。</summary>
        private const string HmacKey = "00112233445566778899aabbccddeeff";

        /// <summary>encrypt(PLAIN, KEY, iv=IV)：无 AAD。</summary>
        private const string VectorCipherNoAad =
            "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce5850a4679a9ee274dc0e412c2e27f2131d";

        /// <summary>encrypt(PLAIN, KEY, iv=IV, aad=AAD)。</summary>
        private const string VectorCipherWithAad =
            "000102030405060708090a0bafb187d8e6fa9e144a6c75d0b5df0974e77783ce583e375b326b49b08736984db63f465bfd";

        /// <summary>digest(PLAIN)。</summary>
        private const string VectorDigest =
            "add3295d34b885ca5a3050483ea6988b36a50cc39751c2b7ce6bee81150298cb";

        /// <summary>hmac(PLAIN, SM4KEY_HMAC)。</summary>
        private const string VectorHmac =
            "2dd4e12811c16c24e8e730429f62a9931278d1bbe2a6e647170b60d73f45f360";

        // ---------------- §6.1 / §6.2 固定向量 1、2：encrypt ----------------

        [Fact]
        public void Vector1_Encrypt_WithoutAad_MatchesContractByteForByte()
        {
            var actual = Seal.Encrypt(Plain, Key, ivHex: Iv);
            Assert.Equal(VectorCipherNoAad, actual);

            // B-10：小写 Hex、无分隔、无前缀，长度 = IV 12 + 明文 21 + Tag 16 = 49 字节 = 98 位 Hex。
            Assert.Equal((12 + Plain.Length + 16) * 2, actual.Length);
            Assert.Equal(actual.ToLowerInvariant(), actual);
            Assert.DoesNotContain(" ", actual);
            Assert.DoesNotContain("-", actual);
            Assert.False(actual.StartsWith("0x", StringComparison.Ordinal));

            // 固定向量必须能解回原文。
            Assert.Equal(Plain, Seal.Decrypt(actual, Key));
        }

        [Fact]
        public void Vector2_Encrypt_WithAad_MatchesContractByteForByte()
        {
            var actual = Seal.Encrypt(Plain, Key, Aad, Iv);
            Assert.Equal(VectorCipherWithAad, actual);

            // 同一 key/IV/明文，AAD 改变只改 Tag 段：前缀（IV + 密文）应完全相同。
            var sharedPrefixLength = (12 + Plain.Length) * 2;
            Assert.Equal(VectorCipherNoAad.Substring(0, sharedPrefixLength), actual.Substring(0, sharedPrefixLength));

            // AAD 不进入线格式，长度与无 AAD 密文一致。
            Assert.Equal(VectorCipherNoAad.Length, actual.Length);

            // 带上同一 AAD 才能解开。
            Assert.Equal(Plain, Seal.Decrypt(actual, Key, Aad));
        }

        // ---------------- §6.3 / §6.4 固定向量 3、4：digest / hmac ----------------

        [Fact]
        public void Vector3_Digest_MatchesContract()
        {
            Assert.Equal(VectorDigest, Seal.Digest(Plain));
            Assert.Equal(64, Seal.Digest(Plain).Length);
        }

        [Fact]
        public void Vector4_Hmac_MatchesContract()
        {
            Assert.Equal(VectorHmac, Seal.Hmac(Plain, HmacKey));
            Assert.Equal(64, Seal.Hmac(Plain, HmacKey).Length);
        }

        // ---------------- §6.5 省略 iv → 随机，且都可解回原文 ----------------

        [Fact]
        public void Encrypt_WithoutIv_IsRandomAndRoundTrips()
        {
            var first = Seal.Encrypt(Plain, Key);
            var second = Seal.Encrypt(Plain, Key);

            Assert.NotEqual(first, second);
            Assert.Equal(first.ToLowerInvariant(), first);
            Assert.Equal(second.ToLowerInvariant(), second);

            // 随机 IV 仍然前置在线格式里，两个密文都能自行解回。
            Assert.NotEqual(first.Substring(0, 24), second.Substring(0, 24));
            Assert.Equal(Plain, Seal.Decrypt(first, Key));
            Assert.Equal(Plain, Seal.Decrypt(second, Key));
        }

        // ---------------- §6.6 decrypt 自动识别 Base64 ----------------

        [Fact]
        public void Decrypt_AutoDetectsBase64Input()
        {
            var base64 = Convert.ToBase64String(Convert.FromHexString(VectorCipherNoAad));
            Assert.Equal(Plain, Seal.Decrypt(base64, Key));

            var base64WithAad = Convert.ToBase64String(Convert.FromHexString(VectorCipherWithAad));
            Assert.Equal(Plain, Seal.Decrypt(base64WithAad, Key, Aad));

            // 自动识别是双向的：Hex 与 Base64 都走同一个入口，调用方不声明编码。
            Assert.Equal(Plain, Seal.Decrypt(VectorCipherNoAad.ToUpperInvariant(), Key));
        }

        // ---------------- §6.7 AAD 不匹配 → 报错（B-8） ----------------

        [Fact]
        public void Decrypt_WithMismatchedAad_ThrowsCryptographicException()
        {
            var sealedText = Seal.Encrypt(Plain, Key, Aad, Iv);

            Assert.Throws<CryptographicException>(() => Seal.Decrypt(sealedText, Key, "orderId=124"));
            // 加密时给了 AAD、解密时不给，同样是认证失败（不得返回乱码）。
            Assert.Throws<CryptographicException>(() => Seal.Decrypt(sealedText, Key));
            // 反过来：无 AAD 的密文配上 AAD 也失败。
            Assert.Throws<CryptographicException>(() => Seal.Decrypt(VectorCipherNoAad, Key, Aad));
        }

        // ---------------- §6.8 key 非法 → 入参错误（B-1） ----------------

        [Theory]
        [InlineData("")]                                      // 空
        [InlineData("   ")]                                   // 空白
        [InlineData("00112233445566778899aabbccddeef")]       // 31 位（长度不符）
        [InlineData("00112233445566778899aabbccddeeff00")]    // 34 位（长度不符）
        [InlineData("00112233445566778899aabbccddeezz")]      // 非 Hex
        public void Encrypt_WithInvalidKey_ThrowsArgumentException(string badKey)
        {
            var ex = Assert.Throws<ArgumentException>(() => Seal.Encrypt(Plain, badKey));
            Assert.Equal("keyHex", ex.ParamName);

            Assert.Equal("keyHex",
                Assert.Throws<ArgumentException>(() => Seal.Decrypt(VectorCipherNoAad, badKey)).ParamName);
            Assert.Equal("keyHex",
                Assert.Throws<ArgumentException>(() => Seal.Hmac(Plain, badKey)).ParamName);
        }

        [Fact]
        public void Encrypt_WithNullKey_ThrowsArgumentException()
        {
            var ex = Assert.Throws<ArgumentException>(() => Seal.Encrypt(Plain, null!));
            Assert.Equal("keyHex", ex.ParamName);
        }

        // ---------------- §6.9 iv 长度错 → 入参错误（B-2） ----------------

        [Theory]
        [InlineData("000102030405060708090a0b00")]  // 26 位（13 字节）
        [InlineData("000102030405060708090a")]      // 22 位（11 字节）
        [InlineData("00112233445566778899aabbccddeeff")] // 32 位（16 字节，CBC IV 不是 GCM IV）
        [InlineData("zz0102030405060708090a0b")]    // 非 Hex
        public void Encrypt_WithInvalidIv_ThrowsArgumentException(string badIv)
        {
            var ex = Assert.Throws<ArgumentException>(() => Seal.Encrypt(Plain, Key, null, badIv));
            Assert.Equal("ivHex", ex.ParamName);
        }

        // ---------------- §6.10 空明文往返（B-3） ----------------

        [Fact]
        public void EmptyPlaintext_RoundTrips()
        {
            var withRandomIv = Seal.Encrypt(string.Empty, Key);
            Assert.Equal(string.Empty, Seal.Decrypt(withRandomIv, Key));

            var withFixedIv = Seal.Encrypt(string.Empty, Key, ivHex: Iv);
            Assert.Equal(string.Empty, Seal.Decrypt(withFixedIv, Key));

            // 固定 IV 下空明文也是确定性的：IV(12) + Tag(16) = 28 字节 = 56 位 Hex。
            Assert.Equal(56, withFixedIv.Length);
            Assert.Equal(withFixedIv, Seal.Encrypt(string.Empty, Key, ivHex: Iv));
        }

        // ---------------- §6.11 verify 篡改签名 → false（B-7） ----------------

        [Fact]
        public void Verify_WithTamperedSignature_ReturnsFalse()
        {
            var (publicKey, privateKey) = SM2Util.generateKeyPairHex();
            var signature = Seal.Sign(Plain, privateKey);
            Assert.True(Seal.Verify(Plain, signature, publicKey));

            // 只翻转最后一个 hex 字符：DER 结构仍然合法（改的是 S 的末位），
            // 因此这是「签名无效」而不是「入参非法」——必须返回 false 而不是抛异常。
            char last = signature[signature.Length - 1];
            char flipped = last == '0' ? '1' : '0';
            var tampered = signature.Substring(0, signature.Length - 1) + flipped;

            Assert.False(Seal.Verify(Plain, tampered, publicKey));

            // 数据被篡改同样返回 false。
            Assert.False(Seal.Verify(Plain + "!", signature, publicKey));

            // 换一对公钥也是 false。
            var (otherPublicKey, _) = SM2Util.generateKeyPairHex();
            Assert.False(Seal.Verify(Plain, signature, otherPublicKey));
        }

        [Fact]
        public void Verify_WithMalformedSignature_ThrowsArgumentException()
        {
            var (publicKey, privateKey) = SM2Util.generateKeyPairHex();
            var signature = Seal.Sign(Plain, privateKey);
            Assert.True(Seal.Verify(Plain, signature, publicKey));

            foreach (var bad in new[] { "", "   ", "zz", "abc" })
            {
                var ex = Assert.Throws<ArgumentException>(() => Seal.Verify(Plain, bad, publicKey));
                Assert.Equal("signatureHex", ex.ParamName);
            }
        }

        [Fact]
        public void Verify_WithMalformedPublicKey_ThrowsArgumentException()
        {
            var (publicKey, privateKey) = SM2Util.generateKeyPairHex();
            var signature = Seal.Sign(Plain, privateKey);

            // 64 位（私钥长度）不是公钥形态。
            var privShaped = Assert.Throws<ArgumentException>(
                () => Seal.Verify(Plain, signature, privateKey));
            Assert.Equal("publicKeyHex", privShaped.ParamName);

            // 首字节不是 04 的 130 位 Hex 也不是合法 SEC1 未压缩点。
            var notUncompressed = "02" + publicKey.Substring(2);
            var wrongPrefix = Assert.Throws<ArgumentException>(
                () => Seal.Verify(Plain, signature, notUncompressed));
            Assert.Equal("publicKeyHex", wrongPrefix.ParamName);
        }

        // ---------------- §6.12 keygen 格式与随机性 ----------------

        [Fact]
        public void Keygen_Returns32LowercaseHexChars_AndTwoCallsDiffer()
        {
            var first = Seal.Keygen();
            var second = Seal.Keygen();

            Assert.Equal(32, first.Length);
            Assert.Matches("^[0-9a-f]{32}$", first);
            Assert.Matches("^[0-9a-f]{32}$", second);
            Assert.NotEqual(first, second);

            // keygen 的输出可以直接喂给 encrypt / hmac（B-5 的「互喂」要求）。
            var sealedText = Seal.Encrypt(Plain, first, Aad);
            Assert.Equal(Plain, Seal.Decrypt(sealedText, first, Aad));
            Assert.Equal(64, Seal.Hmac(Plain, second).Length);
        }

        // ---------------- 签名往返与空数据（B-4 / B-6） ----------------

        [Fact]
        public void SignAndVerify_RoundTrip_WithEmptyData()
        {
            var (publicKey, privateKey) = SM2Util.generateKeyPairHex();
            Assert.Equal(130, publicKey.Length);
            Assert.Equal(64, privateKey.Length);

            var signature = Seal.Sign(string.Empty, privateKey);
            Assert.Matches("^[0-9a-f]+$", signature);
            Assert.InRange(signature.Length, 140, 144);
            Assert.True(Seal.Verify(string.Empty, signature, publicKey));
        }

        [Fact]
        public void Sign_WithInvalidPrivateKey_ThrowsArgumentException()
        {
            foreach (var bad in new[] { "", "   ", "0011", Key })  // Key 是 32 位（密钥）不是 64 位私钥
            {
                var ex = Assert.Throws<ArgumentException>(() => Seal.Sign(Plain, bad));
                Assert.Equal("privateKeyHex", ex.ParamName);
            }
        }

        [Fact]
        public void DigestAndHmac_AcceptEmptyData()
        {
            // B-4：空字符串合法，输出仍是 64 位小写 Hex。
            Assert.Matches("^[0-9a-f]{64}$", Seal.Digest(string.Empty));
            Assert.Matches("^[0-9a-f]{64}$", Seal.Hmac(string.Empty, Key));

            // 与底层既有入口的字节口径一致（不重复实现，只验证门面转发）。
            Assert.Equal(SM3Util.digest(string.Empty), Seal.Digest(string.Empty));
            Assert.Equal(
                SM3Util.hmacToStr(EncodingUtils.FromHex(Key), EncodingUtils.Utf8GetBytes(string.Empty), false),
                Seal.Hmac(string.Empty, Key));
        }

        // ---------------- B-9：非法 UTF-8 明文 → 报错，不静默替换 ----------------

        [Fact]
        public void Decrypt_WithInvalidUtf8Plaintext_ThrowsCryptographicException()
        {
            var key = EncodingUtils.FromHex(Key);
            var iv = EncodingUtils.FromHex(Iv);

            // 通过底层字节入口造出「密文合法、明文不是合法 UTF-8」的样本：
            // 0xff 0xfe 不是任何 UTF-8 序列。
            var sealedHex = SM4Util.EncryptGcmWithIV(key, new byte[] { 0xff, 0xfe }, iv, null, false);

            var ex = Assert.Throws<CryptographicException>(() => Seal.Decrypt(sealedHex, Key));
            Assert.IsType<DecoderFallbackException>(ex.InnerException);

            // 反证：宽容解码会得到替换字符，门面绝不能这样返回。
            Assert.Contains('\uFFFD', EncodingUtils.Utf8GetString(new byte[] { 0xff, 0xfe }));
        }

        // ---------------- 入参为 null 的统一口径 ----------------

        [Fact]
        public void NullInputs_ThrowArgumentExceptionWithParameterNames()
        {
            Assert.Equal("plain",
                Assert.Throws<ArgumentException>(() => Seal.Encrypt(null!, Key)).ParamName);
            Assert.Equal("sealedText",
                Assert.Throws<ArgumentException>(() => Seal.Decrypt(null!, Key)).ParamName);
            Assert.Equal("data",
                Assert.Throws<ArgumentException>(() => Seal.Digest(null!)).ParamName);
            Assert.Equal("data",
                Assert.Throws<ArgumentException>(() => Seal.Hmac(null!, Key)).ParamName);
            Assert.Equal("data",
                Assert.Throws<ArgumentException>(() => Seal.Sign(null!, new string('0', 64))).ParamName);
            Assert.Equal("data",
                Assert.Throws<ArgumentException>(() => Seal.Verify(null!, "00", new string('0', 130))).ParamName);
        }
    }
}