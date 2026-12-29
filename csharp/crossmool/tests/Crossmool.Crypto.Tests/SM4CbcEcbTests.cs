using System;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Crypto;
using Xunit;

// SM4-CBC / SM4-ECB 是刻意弃用的兼容 API（无完整性保护），此文件专门验证它的线格式，
// 因此必须屏蔽 CS0618，否则编译期会把"使用弃用 API"当成噪音。
#pragma warning disable CS0618

namespace Crossmool.Crypto.Tests
{
    /// <summary>
    /// 冻结向量：testcase/sm4-modes/vectors.json，8 个语言必须逐字节复现。
    /// </summary>
    public class SM4CbcEcbVectorTests
    {
        private const string KeyHex = "0123456789abcdeffedcba9876543210";
        private const string IvHex = "000102030405060708090a0b0c0d0e0f";

        private static byte[] Key => EncodingUtils.FromHex(KeyHex);
        private static byte[] Iv => EncodingUtils.FromHex(IvHex);

        [Fact]
        public void Ecb_StandardVector_FirstBlock_MatchesGbt32907()
        {
            // GB/T 32907-2016 附录 A：不依赖任何实现产物，优先断言。
            var plain = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
            var cipherHex = SM4Util.EncryptEcbHex(Key, plain);

            Assert.Equal("681edf34d206965e86b3e94f536e4246", cipherHex.Substring(0, 32));
        }

        [Fact]
        public void Ecb_16ByteVector_MatchesFrozenVector()
        {
            // 16 字节明文 -> PKCS#7 追加整块 0x10*16 -> 两个块 = 32 字节密文。
            var plain = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
            var cipherHex = SM4Util.EncryptEcbHex(Key, plain);

            Assert.Equal("681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2", cipherHex);
            Assert.Equal(32, cipherHex.Length / 2);
        }

        [Fact]
        public void Cbc_16ByteVector_MatchesFrozenVector()
        {
            var plain = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
            var cipherHex = SM4Util.EncryptCbcHex(Key, plain, Iv);

            Assert.Equal(
                "000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae",
                cipherHex);
        }

        [Fact]
        public void Cbc_Utf8Vector_MatchesFrozenVector()
        {
            // 17 字节 UTF-8 明文 -> 一个整块 + 一个 15 字节填充块。
            var plain = EncodingUtils.FromHex("68656c6c6f20e59bbde5af8620434243");
            Assert.Equal("hello 国密 CBC", Encoding.UTF8.GetString(plain));

            var cipherHex = SM4Util.EncryptCbc(Key, plain, Iv);

            Assert.Equal(
                "000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299",
                cipherHex);
        }

        [Fact]
        public void Ecb_EmptyPlaintextVector_MatchesFrozenVector()
        {
            // 空明文合法 -> 恰好一个填充块。
            var cipherHex = SM4Util.EncryptEcbHex(Key, Array.Empty<byte>());

            Assert.Equal("002a8a4efa863ccad024ac0300bb40d2", cipherHex);
            Assert.Equal(16, cipherHex.Length / 2);
        }

        [Fact]
        public void Cbc_EmptyPlaintextVector_MatchesFrozenVector()
        {
            // 空明文 -> 一个填充块；密文 = IV(16) + 一个块(16)。
            var cipherHex = SM4Util.EncryptCbcHex(Key, Array.Empty<byte>(), Iv);

            Assert.Equal(
                "000102030405060708090a0b0c0d0e0f4b910651754b5553f10cfa0c8a09e9e5",
                cipherHex);
        }
    }

    /// <summary>
    /// 往返：CBC/ECB 的 Hex / 字符串 / 空明文都要能还原原始字节。
    /// CBC/ECB 只有 Hex 一条编码路径（Base64 只存在于 SM4-GCM）。
    /// </summary>
    public class SM4CbcEcbRoundtripTests
    {
        private static byte[] Key => SM4Util.GenerateKey();

        [Fact]
        public void Cbc_Hex_Roundtrip_Bytes()
        {
            var key = Key;
            var plain = Encoding.UTF8.GetBytes("SM4 CBC payload");
            var cipherHex = SM4Util.EncryptCbc(key, plain);

            Assert.Equal(plain, SM4Util.DecryptCbc(key, cipherHex));
        }

        [Fact]
        public void Cbc_ExplicitIv_Roundtrip()
        {
            var key = Key;
            var iv = EncodingUtils.FromHex("000102030405060708090a0b0c0d0e0f");
            var plain = Encoding.UTF8.GetBytes("explicit iv");
            var cipherHex = SM4Util.EncryptCbc(key, plain, iv);

            Assert.StartsWith("000102030405060708090a0b0c0d0e0f", cipherHex);
            Assert.Equal(plain, SM4Util.DecryptCbc(key, cipherHex));
        }

        [Fact]
        public void Cbc_String_Roundtrip_Chinese()
        {
            var key = Key;
            const string text = "国密 CBC 往返测试 with ASCII";
            var cipherHex = SM4Util.EncryptCbcString(key, text);

            Assert.Equal(text, SM4Util.DecryptCbcToString(key, cipherHex));
        }

        [Fact]
        public void Cbc_EmptyPlaintext_Roundtrip()
        {
            var key = Key;
            var cipherHex = SM4Util.EncryptCbc(key, Array.Empty<byte>());

            // IV(16) + 一个填充块(16) = 32 字节。
            Assert.Equal(64, cipherHex.Length);
            Assert.Empty(SM4Util.DecryptCbc(key, cipherHex));
        }

        [Fact]
        public void Cbc_FullPaddingBlock_IsAppended()
        {
            var key = Key;
            var plain = new byte[16]; // 16 的整数倍仍要追加整块 0x10*16
            var cipherHex = SM4Util.EncryptCbc(key, plain);

            Assert.Equal((16 + 16 + 16) * 2, cipherHex.Length);
            Assert.Equal(plain, SM4Util.DecryptCbc(key, cipherHex));
        }

        [Fact]
        public void Ecb_Hex_Roundtrip_Bytes()
        {
            var key = Key;
            var plain = Encoding.UTF8.GetBytes("SM4 ECB payload");
            var cipherHex = SM4Util.EncryptEcb(key, plain);

            Assert.Equal(plain, SM4Util.DecryptEcb(key, cipherHex));
        }

        [Fact]
        public void Ecb_String_Roundtrip_Chinese()
        {
            var key = Key;
            const string text = "国密 ECB 往返测试 with ASCII";
            var cipherHex = SM4Util.EncryptEcbString(key, text);

            Assert.Equal(text, SM4Util.DecryptEcbToString(key, cipherHex));
        }

        [Fact]
        public void Ecb_EmptyPlaintext_Roundtrip()
        {
            var key = Key;
            var cipherHex = SM4Util.EncryptEcb(key, Array.Empty<byte>());

            Assert.Equal(32, cipherHex.Length);
            Assert.Empty(SM4Util.DecryptEcb(key, cipherHex));
        }

        [Fact]
        public void Ecb_FullPaddingBlock_IsAppended()
        {
            var key = Key;
            var plain = EncodingUtils.FromHex("0123456789abcdeffedcba9876543210");
            var cipherHex = SM4Util.EncryptEcb(key, plain);

            Assert.Equal(64, cipherHex.Length);
            Assert.Equal(plain, SM4Util.DecryptEcb(key, cipherHex));
        }

        [Fact]
        public void Ecb_IsDeterministic()
        {
            var key = Key;
            var plain = Encoding.UTF8.GetBytes("deterministic");
            Assert.Equal(SM4Util.EncryptEcbHex(key, plain), SM4Util.EncryptEcbHex(key, plain));
        }
    }

    /// <summary>
    /// 负例：vectors.json 的 4 条 + 长度/IV/编码的边界。
    /// </summary>
    public class SM4CbcEcbNegativeTests
    {
        private const string KeyHex = "0123456789abcdeffedcba9876543210";

        private static byte[] Key => EncodingUtils.FromHex(KeyHex);

        [Fact]
        public void Ecb_BadPadding_Throws_CryptographicException()
        {
            // 1 字节 key 长度没问题但填充被破坏：末块填充字节被改成 0xd3，
            // 第三方异常不得泄漏——对外必须是 CryptographicException，inner 保留 BC 异常。
            var cipherHex = "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3";

            var ex = Assert.Throws<CryptographicException>(() => SM4Util.DecryptEcb(Key, cipherHex));
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);
        }

        [Fact]
        public void Cbc_BadPadding_Throws_CryptographicException()
        {
            // 合法 CBC 记录（IV + 一个块）但最后一个块被篡改，去填充必然失败。
            var iv = EncodingUtils.FromHex("000102030405060708090a0b0c0d0e0f");
            var cipherHex = EncodingUtils.ToHex(iv) + "4b910651754b5553f10cfa0c8a09e9e6";

            var ex = Assert.Throws<CryptographicException>(() => SM4Util.DecryptCbc(Key, cipherHex));
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);
        }

        [Fact]
        public void Cbc_ShortCiphertext_Throws()
        {
            // 只有 4 字节：小于"一个 IV + 一个块"。
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptCbc(Key, "00112233"));
        }

        [Fact]
        public void Cbc_UnalignedCiphertext_Throws()
        {
            // 16(IV) + 15 字节：去掉 IV 后不是 16 的整数倍。
            var cipherHex = EncodingUtils.ToHex(new byte[31]);
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptCbc(Key, cipherHex));
        }

        [Fact]
        public void Cbc_NonHexCiphertext_Throws_ArgumentException()
        {
            // Base64 不再是 CBC/ECB 的合法输入：不是严格 Hex 就必须报 ArgumentException，
            // 不允许静默走 Base64 兜底。
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptCbc(Key, "AAECAwQFBgcICQoLDA0ODw=="));
        }

        [Fact]
        public void Cbc_OddLengthHex_Throws_ArgumentException()
        {
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptCbc(Key, "001122334"));
        }

        [Fact]
        public void Ecb_EmptyCiphertext_Throws()
        {
            Assert.Throws<ArgumentNullException>(() => SM4Util.DecryptEcb(Key, string.Empty));
        }

        [Fact]
        public void Ecb_NonHexCiphertext_Throws_ArgumentException()
        {
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptEcb(Key, "q29vIG5vdCBoZXE="));
        }

        [Fact]
        public void Ecb_UnalignedCiphertext_Throws()
        {
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptEcb(Key, EncodingUtils.ToHex(new byte[17])));
        }

        [Fact]
        public void Key_BadHex_Throws()
        {
            Assert.Throws<FormatException>(() => SM4Util.ParseHexKey("zz"));
        }

        [Fact]
        public void Key_Short_Throws()
        {
            // 4 字节 key 必须报错，不得静默补齐；
            var shortKey = SM4Util.ParseHexKey("00112233");
            Assert.Equal(4, shortKey.Length);

            Assert.Throws<ArgumentException>(
                () => SM4Util.EncryptEcb(shortKey, EncodingUtils.FromHex("0123456789abcdeffedcba9876543210")));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptCbc(shortKey, EncodingUtils.FromHex("00")));
            Assert.Throws<ArgumentException>(
                () => SM4Util.DecryptEcb(shortKey, "002a8a4efa863ccad024ac0300bb40d2"));
        }

        [Fact]
        public void Key_Long_Throws()
        {
            // 32 字节 key 必须报错，不得静默截断。
            var longKey = new byte[32];
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptEcb(longKey, new byte[16]));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptCbc(longKey, new byte[16]));
        }

        [Fact]
        public void Cbc_WrongIvLength_Throws()
        {
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptCbc(Key, new byte[16], new byte[12]));
        }

        [Fact]
        public void Cbc_NullIv_Throws()
        {
            // 指定 IV 的重载不接受 null：随机 IV 只能用不接受 iv 的那个重载。
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptCbc(Key, new byte[16], null!));
        }

        [Fact]
        public void GenerateCbcIv_Returns16RandomBytes()
        {
            var iv1 = SM4Util.GenerateCbcIv();
            var iv2 = SM4Util.GenerateCbcIv();
            Assert.Equal(16, iv1.Length);
            Assert.NotEqual(EncodingUtils.ToHex(iv1), EncodingUtils.ToHex(iv2));
        }

        [Fact]
        public void GenerateCbcIv_FeedsEncryptCbc_AsPrefix()
        {
            var plain = System.Text.Encoding.UTF8.GetBytes("generateCbcIv 走通 CBC");
            var iv = SM4Util.GenerateCbcIv();
            var cipher = SM4Util.EncryptCbc(Key, plain, iv);
            Assert.StartsWith(EncodingUtils.ToHex(iv), cipher);
            Assert.Equal(plain, SM4Util.DecryptCbc(Key, cipher));
        }
    }

    /// <summary>
    /// 随机 IV：两次加密结果必须不同（IV 随机），且都能解回原文。
    /// </summary>
    public class SM4CbcEcbRandomIvTests
    {
        [Fact]
        public void RandomIv_DifferentCiphertexts_BothDecrypt()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("same plaintext, different IV");

            var ct1 = SM4Util.EncryptCbc(key, plain);
            var ct2 = SM4Util.EncryptCbc(key, plain);

            Assert.NotEqual(ct1, ct2);
            // 前 32 个 hex 字符是 IV，IV 也必须不同。
            Assert.NotEqual(ct1.Substring(0, 32), ct2.Substring(0, 32));
            Assert.Equal(plain, SM4Util.DecryptCbc(key, ct1));
            Assert.Equal(plain, SM4Util.DecryptCbc(key, ct2));
        }
    }
}