using System;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Xunit;

// 1.9.3 新增的 CBC/ECB「Hex 字符串密钥」入口与既有 byte[] 入口一样带
// [Obsolete(CbcEcbObsoleteMessage)]：本文件专门验证它们与 byte[] 路径逐字节等价，
// 因此必须屏蔽 CS0618，否则编译期会把「刻意使用弃用 API」当成噪音（与 SM4CbcEcbTests.cs 同口径）。
#pragma warning disable CS0618

namespace Crossmool.Crypto.Tests
{
    /// <summary>
    /// 1.9.3 契约测试：<b>Hex 字符串密钥（keyHex）入口</b>。
    ///
    /// 契约（8 语言一致）：
    /// <list type="number">
    /// <item><description>keyHex 必须是 32 个十六进制字符（16 字节），ivHex 必须是 32 个十六进制字符（16 字节）。</description></item>
    /// <item><description>参数错（null/空/非 Hex/长度不符）统一抛带形参名的 <see cref="ArgumentException"/>。</description></item>
    /// <item><description>字符串入口<b>只做解析</b>：同一 key/IV/明文下，与 byte[] 入口产出<b>逐字节相同</b>的密文
    /// （唯一实现仍是 <c>EncryptGcmRaw</c> / <c>CbcEncryptCore</c> / <c>EcbEncryptCore</c>）。</description></item>
    /// <item><description>CBC/ECB 的字符串入口与既有 byte[] 入口同为 <c>[Obsolete]</c>（无完整性保护，仅兼容老系统）。</description></item>
    /// </list>
    /// </summary>
    public class SM4StringKeyTests
    {
        /// <summary>16 字节 SM4 密钥的 Hex（32 个十六进制字符）。</summary>
        private const string KeyHex = "0123456789abcdeffedcba9876543210";

        /// <summary>16 字节 CBC IV 的 Hex（32 个十六进制字符）。</summary>
        private const string CbcIvHex = "000102030405060708090a0b0c0d0e0f";

        /// <summary>12 字节 GCM IV 的 Hex（24 个十六进制字符）。</summary>
        private const string GcmIvHex = "000102030405060708090a0b";

        private static byte[] Key => SM4Util.ParseHexKey(KeyHex);
        private static byte[] CbcIv => SM4Util.ParseHexKey(CbcIvHex);
        private static byte[] GcmIv => SM4Util.ParseHexKey(GcmIvHex);

        // ==================================================================
        // 1. round-trip：字符串密钥入口自洽
        // ==================================================================

        [Fact]
        public void GcmString_RoundTrip_NoAadAndWithAad()
        {
            const string plain = "字符串密钥往返 gcm";

            // 无 AAD
            var ct = SM4Util.EncryptGcmString(KeyHex, plain);
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, ct));

            // 带 AAD（UTF-8 文本 AAD）
            var ctAad = SM4Util.EncryptGcmString(KeyHex, plain, "tenant=42;op=transfer");
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, ctAad, "tenant=42;op=transfer"));
            // AAD 不一致必须失败，绝不返回明文
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmToString(KeyHex, ctAad, "tenant=43"));

            // Base64 出口
            var ct64 = SM4Util.EncryptGcmString(KeyHex, plain, toBase64: true);
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, ct64));

            // 线格式：IV(12) + 明文等长密文 + Tag(16)
            Assert.Equal(12 + Encoding.UTF8.GetByteCount(plain) + 16, ct.Length / 2);
        }

        [Fact]
        public void CbcString_RoundTrip_RandomIvAndFixedIv()
        {
            const string plain = "字符串密钥往返 cbc";

            // 随机 IV
            var ct = SM4Util.EncryptCbcString(KeyHex, plain);
            Assert.Equal(plain, SM4Util.DecryptCbcToString(KeyHex, ct));
            Assert.NotEqual(ct, SM4Util.EncryptCbcString(KeyHex, plain)); // 随机 IV → 密文不同

            // 指定 IV：确定性输出，重复调用逐字节相同
            var fixedCt = SM4Util.EncryptCbcString(KeyHex, plain, CbcIvHex);
            Assert.Equal(fixedCt, SM4Util.EncryptCbcString(KeyHex, plain, CbcIvHex));
            Assert.Equal(plain, SM4Util.DecryptCbcToString(KeyHex, fixedCt));
            // IV 前置在线格式里
            Assert.StartsWith(CbcIvHex, fixedCt);
        }

        [Fact]
        public void EcbString_RoundTrip_Deterministic()
        {
            const string plain = "字符串密钥往返 ecb";

            var ct = SM4Util.EncryptEcbString(KeyHex, plain);
            Assert.Equal(plain, SM4Util.DecryptEcbToString(KeyHex, ct));
            Assert.Equal(ct, SM4Util.EncryptEcbString(KeyHex, plain)); // ECB 确定性
            Assert.Equal(0, ct.Length % 32);                          // Hex(16 字节块的整数倍)
        }

        // ==================================================================
        // 2. 互通等价性：字符串入口 ≡ byte[] 入口（逐字节）
        // ==================================================================

        [Fact]
        public void CbcString_FixedIv_IsByteIdenticalToByteArrayEntry()
        {
            const string plain = "cbc equivalence 互通";

            var byKeyHex = SM4Util.EncryptCbcString(KeyHex, plain, CbcIvHex);
            var byBytes = SM4Util.EncryptCbc(Key, Encoding.UTF8.GetBytes(plain), CbcIv);

            Assert.Equal(byBytes, byKeyHex);
            Assert.Equal(EncodingUtils.FromHex(byBytes), EncodingUtils.FromHex(byKeyHex)); // 逐字节比较

            // 解密侧同样等价：byte[] 入口能读字符串入口产出的 Hex(IV‖CT)
            Assert.Equal(byBytes, SM4Util.EncryptCbcHex(Key, Encoding.UTF8.GetBytes(plain), CbcIv));
            Assert.Equal(Encoding.UTF8.GetBytes(plain), SM4Util.DecryptCbc(Key, byKeyHex));
        }

        /// <summary>
        /// GCM 等价性：<c>EncryptGcmRaw</c> 的原始字节 <c>IV[12] ‖ CT ‖ Tag[16]</c>
        /// 与 <c>EncryptGcmWithIV</c> 的 Hex 文本逐字节相同。
        /// </summary>
        /// <remarks>
        /// 用 <see cref="SM4Util.EncryptGcmWithIV(byte[], byte[], byte[], bool)"/> 而不是
        /// <see cref="SM4Util.EncryptGcmHex(byte[], byte[], byte[])"/>：后者的第三参是 <b>AAD</b>，
        /// 且内部用随机 IV（<c>EncryptGcm</c> 路径），无法固定 IV 做逐字节对比；
        /// <c>EncryptGcmWithIV</c> 与 <c>EncryptGcmRaw</c> 共享同一条 <c>EncryptGcmRaw</c> 路径，
        /// 差别只有结尾的 <c>EncodeGcmRecord</c>（Hex 编码），因此是唯一能固定 IV 的对照入口。
        /// </remarks>
        [Fact]
        public void GcmRaw_IsByteIdenticalToEncryptGcmWithIV()
        {
            var plain = Encoding.UTF8.GetBytes("gcm raw equivalence 互通");
            var aad = Encoding.UTF8.GetBytes("metadata-utf8");

            var raw = SM4Util.EncryptGcmRaw(Key, plain, GcmIv, aad);
            var hex = SM4Util.EncryptGcmWithIV(Key, plain, GcmIv, aad, false);

            Assert.Equal(Convert.ToHexString(raw).ToLowerInvariant(), hex);
            Assert.Equal(EncodingUtils.FromHex(hex), raw);
            Assert.Equal(12 + plain.Length + 16, raw.Length);
            Assert.Equal(GcmIv, raw[..12]);                       // 实际 IV 一定前置
            Assert.Equal(plain, SM4Util.DecryptGcm(Key, hex, aad));

            // 无 AAD 路径同样等价
            Assert.Equal(
                Convert.ToHexString(SM4Util.EncryptGcmRaw(Key, plain, GcmIv)).ToLowerInvariant(),
                SM4Util.EncryptGcmWithIV(Key, plain, GcmIv, (byte[]?)null, false));

            // EncryptGcmHex（随机 IV）抽出的 IV 复算，进一步证明三者是同一条路径
            var randomHex = SM4Util.EncryptGcmHex(Key, plain, aad);
            var extractedIv = EncodingUtils.FromHex(randomHex)[..12];
            Assert.Equal(randomHex, Convert.ToHexString(SM4Util.EncryptGcmRaw(Key, plain, extractedIv, aad)).ToLowerInvariant());
        }

        [Fact]
        public void EcbString_IsByteIdenticalToByteArrayEntry()
        {
            const string plain = "ecb equivalence 互通";

            var byKeyHex = SM4Util.EncryptEcbString(KeyHex, plain);
            var byBytes = SM4Util.EncryptEcb(Key, Encoding.UTF8.GetBytes(plain));

            Assert.Equal(byBytes, byKeyHex);
            Assert.Equal(byBytes, SM4Util.EncryptEcbString(SM4Util.ParseHexKey(KeyHex), plain));
        }

        // ==================================================================
        // 3. string AAD ≡ UTF-8 byte[] AAD
        // ==================================================================

        [Fact]
        public void GcmString_StringAad_EqualsUtf8ByteArrayAad()
        {
            const string plain = "payload";
            const string aadText = "订单-20261229";   // 含非 ASCII，验证 UTF-8 约定
            var aadBytes = Encoding.UTF8.GetBytes(aadText);

            var byStringKey = SM4Util.EncryptGcmString(KeyHex, plain, aadText);

            // 抽出的 IV 相同才能比密文：字符串入口 ≡「同一 IV + UTF-8 AAD 的 byte[] 路径」
            var iv = EncodingUtils.FromHex(byStringKey)[..12];
            Assert.Equal(byStringKey, SM4Util.EncryptGcmWithIV(Key, Encoding.UTF8.GetBytes(plain), iv, aadBytes, false));
            Assert.Equal(byStringKey,
                Convert.ToHexString(SM4Util.EncryptGcmRaw(Key, Encoding.UTF8.GetBytes(plain), iv, aadBytes)).ToLowerInvariant());

            // 解密侧：string AAD 与 byte[] AAD 都能解回明文
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, byStringKey, aadText));
            Assert.Equal(plain, SM4Util.DecryptGcmToString(Key, byStringKey, aadBytes));
            Assert.Equal(plain, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(Key, byStringKey, aadBytes)));

            // 空字符串 AAD ≡ 无 AAD（线格式不携带 AAD）
            var withEmptyText = SM4Util.EncryptGcmString(KeyHex, plain, string.Empty);
            var emptyIv = EncodingUtils.FromHex(withEmptyText)[..12];
            Assert.Equal(withEmptyText, SM4Util.EncryptGcmWithIV(Key, Encoding.UTF8.GetBytes(plain), emptyIv, Array.Empty<byte>(), false));
        }

        // ==================================================================
        // 4. 参数校验：统一 ArgumentException + 形参名
        // ==================================================================

        [Fact]
        public void KeyHex_Invalid_ThrowsArgumentExceptionWithParamName()
        {
            const string plain = "x";

            // 长度错（15 字节 / 17 字节）
            AssertKeyError(() => SM4Util.EncryptGcmString("00112233445566778899aabbccddee", plain));
            AssertKeyError(() => SM4Util.EncryptGcmString("00112233445566778899aabbccddeeff00", plain));
            // 非 Hex
            AssertKeyError(() => SM4Util.EncryptGcmString("zz112233445566778899aabbccddeeff", plain));
            // null / 空 / 全空白
            AssertKeyError(() => SM4Util.EncryptGcmString((string)null!, plain));
            AssertKeyError(() => SM4Util.EncryptGcmString(string.Empty, plain));
            AssertKeyError(() => SM4Util.EncryptGcmString("   ", plain));

            // 解析口径与 ParseHexKey 一致：首尾空白与 0x 前缀被接受（随机 IV，故只断言可往返）
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, SM4Util.EncryptGcmString("  " + KeyHex + "  ", plain)));
            Assert.Equal(plain, SM4Util.DecryptGcmToString(KeyHex, SM4Util.EncryptGcmString("0x" + KeyHex, plain)));
        }

        [Fact]
        public void KeyHex_Invalid_AllEntryPointsThrow()
        {
            const string plain = "x";
            var ct = SM4Util.EncryptCbcString(KeyHex, plain, CbcIvHex);
            var ecbCt = SM4Util.EncryptEcbString(KeyHex, plain);
            var gcmCt = SM4Util.EncryptGcmString(KeyHex, plain);

            // 解密入口同样在解析阶段失败（不会走到密文校验）
            AssertKeyError(() => SM4Util.DecryptGcmToString("00", gcmCt));
            AssertKeyError(() => SM4Util.DecryptCbcToString("00", ct));
            AssertKeyError(() => SM4Util.DecryptEcbToString("00", ecbCt));
            AssertKeyError(() => SM4Util.EncryptCbcString("00", plain));
            AssertKeyError(() => SM4Util.EncryptCbcString("00", plain, CbcIvHex));
            AssertKeyError(() => SM4Util.EncryptEcbString("00", plain));
        }

        [Fact]
        public void IvHex_Invalid_ThrowsArgumentExceptionWithParamName()
        {
            const string plain = "x";

            AssertIvError(() => SM4Util.EncryptCbcString(KeyHex, plain, "000102030405060708090a0b0c0d0e"));      // 15 字节
            AssertIvError(() => SM4Util.EncryptCbcString(KeyHex, plain, "000102030405060708090a0b0c0d0e0f00"));  // 17 字节
            AssertIvError(() => SM4Util.EncryptCbcString(KeyHex, plain, "zz0102030405060708090a0b0c0d0e0f"));    // 非 Hex
            AssertIvError(() => SM4Util.EncryptCbcString(KeyHex, plain, null!));
            AssertIvError(() => SM4Util.EncryptCbcString(KeyHex, plain, string.Empty));

            // 合法写法：首尾空白与 0x 前缀（与 ParseHexKey 同口径）
            Assert.Equal(
                SM4Util.EncryptCbcString(KeyHex, plain, CbcIvHex),
                SM4Util.EncryptCbcString(KeyHex, plain, " 0x" + CbcIvHex + " "));
        }

        /// <summary>断言 keyHex 参数错：<see cref="ArgumentException"/> 且 <c>ParamName == "keyHex"</c>。</summary>
        private static void AssertKeyError(Action act)
        {
            var ex = Assert.Throws<ArgumentException>(act);
            Assert.Equal("keyHex", ex.ParamName);
            Assert.Contains("32 个十六进制字符", ex.Message);
        }

        /// <summary>断言 ivHex 参数错：<see cref="ArgumentException"/> 且 <c>ParamName == "ivHex"</c>。</summary>
        private static void AssertIvError(Action act)
        {
            var ex = Assert.Throws<ArgumentException>(act);
            Assert.Equal("ivHex", ex.ParamName);
            Assert.Contains("32 个十六进制字符", ex.Message);
        }
    }
}