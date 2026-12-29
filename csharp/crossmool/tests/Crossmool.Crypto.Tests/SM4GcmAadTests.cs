using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace Crossmool.Crypto.Tests
{
    /// <summary>
    /// SM4-GCM AAD（附加认证数据）契约测试。
    ///
    /// 统一契约（8 语言一致）：
    /// <list type="number">
    /// <item><description>线格式不变：Hex|Base64(IV[12] ‖ 密文 ‖ Tag[16])，AAD 不进线格式。</description></item>
    /// <item><description>AAD 参与 Tag 计算；两端 AAD 不一致必须解密失败（抛异常），绝不返回明文。</description></item>
    /// <item><description>空 AAD（null / 空数组 / 空串）的密文与不带 AAD 的旧接口逐字节相同。</description></item>
    /// <item><description>旧 API 不删除、不改参数位置与语义；AAD 只作为末尾参数或独立重载出现。</description></item>
    /// </list>
    ///
    /// 其中的已知答案（KAT）由 Python 参考实现 <c>crossmool.sm4_util.SM4Util.encrypt_gcm</c>
    /// 独立算出（纯 Python GHASH，与本库的 BouncyCastle 路径实现无关），因此这组断言同时验证
    /// “AAD 语义正确”与“跨语言线格式一致”。
    /// </summary>
    public class SM4GcmAadTests
    {
        // ---- 跨语言 KAT 固定输入 ----
        private static readonly byte[] KatKey = FromHex("0123456789abcdeffedcba9876543210");
        private static readonly byte[] KatIv = FromHex("000102030405060708090a0b");
        private static readonly byte[] KatPlain = Encoding.UTF8.GetBytes("crossmool-gcm-aad");

        /// <summary>AAD = UTF-8 "metadata-utf8"（13 字节）时的 Hex(IV‖CT‖Tag)。</summary>
        private const string KatWithAadHex =
            "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734ecf163272f9edd2629414a88016e5faa05";

        /// <summary>同一 key/IV/明文、AAD 为空时的 Hex(IV‖CT‖Tag)（= 1.5.x 旧接口输出）。</summary>
        private const string KatNoAadHex =
            "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734eccd98eceec2c43381489c1308c95d8719";

        /// <summary>AAD = 17 字节 'X'（非 16 的整数倍，验证 AAD 补齐规则）时的 Hex(IV‖CT‖Tag)。</summary>
        private const string KatWithOddAadHex =
            "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734ec29055f27e38c09f6de0db02f65027441";

        // ---------- 已知答案：AAD 正确性与跨语言一致性 ----------

        [Fact]
        public void Aad_KnownAnswer_MatchesCrossLanguageVector()
        {
            var ct = SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, Encoding.UTF8.GetBytes("metadata-utf8"), false);
            Assert.Equal(KatWithAadHex, ct);

            var oddAad = new byte[17];
            for (int i = 0; i < oddAad.Length; i++) oddAad[i] = (byte)'X';
            Assert.Equal(KatWithOddAadHex, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, oddAad, false));

            // 反向：用同一 AAD 解回明文
            Assert.Equal(KatPlain, SM4Util.DecryptGcmFromHex(KatKey, KatWithAadHex, Encoding.UTF8.GetBytes("metadata-utf8")));
        }

        [Fact]
        public void Aad_DoesNotChangeWireFormat_LengthIsLegacyLength()
        {
            var noAad = SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv);
            var withAad = SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, Encoding.UTF8.GetBytes("metadata-utf8"), false);

            // AAD 不进线格式：长度只由 IV + 明文 + Tag 决定
            Assert.Equal(noAad.Length, withAad.Length);
            Assert.Equal(12 + KatPlain.Length + 16, withAad.Length / 2);
            // 同一 IV、同一明文下密文部分相同，只有 Tag 不同（这正是 AAD 的作用域）
            Assert.Equal(noAad.Substring(0, (12 + KatPlain.Length) * 2), withAad.Substring(0, (12 + KatPlain.Length) * 2));
            Assert.NotEqual(noAad, withAad);
        }

        // ---------- 往返 ----------

        [Fact]
        public void Aad_RoundTrip_AllEntryPoints()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("aad round trip 往返");
            var aad = Encoding.UTF8.GetBytes("tenant=42;op=transfer");

            // 随机 IV：EncryptGcm(key, plain, aad, toBase64)
            var hexCt = SM4Util.EncryptGcm(key, plain, aad, false);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, hexCt, aad));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, hexCt, aad));
            Assert.Equal("aad round trip 往返", SM4Util.DecryptGcmToString(key, hexCt, aad));

            var b64Ct = SM4Util.EncryptGcm(key, plain, aad, true);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, b64Ct, aad));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, b64Ct, aad, TextFormat.Base64));
            Assert.Equal("aad round trip 往返", SM4Util.DecryptGcmToString(key, b64Ct, aad, TextFormat.Base64));

            // 指定 IV：EncryptGcmWithIV(key, plain, iv, aad, toBase64)
            var iv = new byte[12];
            Array.Copy(SM4Util.GenerateKey(), iv, iv.Length);
            var fixedCt = SM4Util.EncryptGcmWithIV(key, plain, iv, aad, false);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, fixedCt, aad));

            // 便捷重载：EncryptGcmHex(key, plain, aad)
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, SM4Util.EncryptGcmHex(key, plain, aad), aad));
        }

        [Fact]
        public void Aad_StringOverload_UsesUtf8Literal()
        {
            var key = SM4Util.GenerateKey();
            const string aadText = "订单-20261228";           // 含非 ASCII，验证 UTF-8 约定
            var aadBytes = Encoding.UTF8.GetBytes(aadText);

            var byText = SM4Util.EncryptGcmString(key, "payload", aadText, false);
            var byBytes = SM4Util.EncryptGcmString(key, "payload", Encoding.UTF8.GetBytes(aadText), false);

            // 随机 IV：分别抽 IV 复算，证明 string AAD 确实按 UTF-8 转字节（两条路径等价）
            var textIv = EncodingUtils.FromHex(byText)[..12];
            var bytesIv = EncodingUtils.FromHex(byBytes)[..12];
            Assert.Equal(SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("payload"), textIv, aadBytes, false),
                byText);
            Assert.Equal(SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("payload"), bytesIv, aadBytes, false),
                byBytes);

            Assert.Equal("payload", SM4Util.DecryptGcmToString(key, byText, aadText));
            Assert.Equal("payload", SM4Util.DecryptGcmToString(key, byText, aadBytes));
            Assert.Equal("payload", EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, byText, aadBytes)));
        }

        // ---------- AAD 不一致必须失败 ----------

        [Fact]
        public void Aad_Mismatch_ThrowsCryptographicException()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("secret");
            var ct = SM4Util.EncryptGcm(key, plain, Encoding.UTF8.GetBytes("aad-A"), false);

            var other = Assert.Throws<CryptographicException>(
                () => SM4Util.DecryptGcm(key, ct, Encoding.UTF8.GetBytes("aad-B")));
            Assert.NotNull(other.InnerException);

            // 非空 AAD 不能被静默当成空 AAD
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ct));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ct, Array.Empty<byte>()));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmFromHex(key, ct, Encoding.UTF8.GetBytes("aad-B")));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmToString(key, ct, "aad-B"));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ct, null, TextFormat.Hex));
        }

        [Fact]
        public void Aad_EmptySealed_RejectsNonEmptyAad()
        {
            var key = SM4Util.GenerateKey();
            var ct = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("secret"), false);
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ct, Encoding.UTF8.GetBytes("unexpected")));
        }

        [Fact]
        public void Aad_SameAadDifferentCiphertext_StillVerified()
        {
            var key = SM4Util.GenerateKey();
            var aad = Encoding.UTF8.GetBytes("ctx");
            var ct = EncodingUtils.FromHex(SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("msg"), aad, false));
            ct[^1] ^= 0x01; // 篡改 Tag
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, EncodingUtils.ToHex(ct), aad));
        }

        // ---------- 空 AAD ≡ 旧接口（向后兼容硬要求） ----------

        [Fact]
        public void EmptyAad_FixedIv_IsByteIdenticalToLegacy()
        {
            var legacy = SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv);
            Assert.Equal(KatNoAadHex, legacy);

            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, false));
            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, null, false));
            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, Array.Empty<byte>(), false));
            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, new byte[0], false));

            var legacy64 = SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, true);
            Assert.Equal(legacy64, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, null, true));
            Assert.Equal(legacy64, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, Array.Empty<byte>(), true));
        }

        [Fact]
        public void EmptyAad_RandomIvOverloads_EqualLegacyWithSameIv()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("random iv equivalence");

            // 旧接口：随机 IV
            var legacyHex = SM4Util.EncryptGcm(key, plain, false);
            var iv = EncodingUtils.FromHex(legacyHex)[..12];

            // 用抽出来的同一 IV 重新加密：空 AAD 的各种写法必须复现逐字节相同的密文
            Assert.Equal(legacyHex, SM4Util.EncryptGcmWithIV(key, plain, iv, null, false));
            Assert.Equal(legacyHex, SM4Util.EncryptGcmWithIV(key, plain, iv, Array.Empty<byte>(), false));

            // AAD 重载（随机 IV）：抽出 IV 后同样必须与旧接口算法逐字节一致
            var aadHex = SM4Util.EncryptGcm(key, plain, Array.Empty<byte>(), false);
            var aadIv = EncodingUtils.FromHex(aadHex)[..12];
            Assert.Equal(aadHex, SM4Util.EncryptGcmWithIV(key, plain, aadIv, null, false));

            var hexViaAadOverload = SM4Util.EncryptGcmHex(key, plain, null);
            Assert.Equal(hexViaAadOverload, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(hexViaAadOverload)[..12], false));
        }

        [Fact]
        public void EmptyAad_StringOverload_EqualLegacy()
        {
            var key = SM4Util.GenerateKey();
            var legacy = SM4Util.EncryptGcmString(key, "字符串等价", false);
            var iv = EncodingUtils.FromHex(legacy)[..12];

            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("字符串等价"), iv, null, false));
            Assert.Equal(legacy, SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("字符串等价"), iv, Encoding.UTF8.GetBytes(string.Empty), false));

            var withEmptyText = SM4Util.EncryptGcmString(key, "字符串等价", string.Empty, false);
            var withNullText = SM4Util.EncryptGcmString(key, "字符串等价", null, false); // 1.9.0: 裸 null 唯一解析（= 无 AAD）
            // 随机 IV，两次输出必然不同；用各自抽出的 IV 复算，证明二者走的是同一条“无 AAD”路径
            Assert.Equal(withEmptyText,
                SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("字符串等价"), EncodingUtils.FromHex(withEmptyText)[..12]));
            Assert.Equal(withNullText,
                SM4Util.EncryptGcmWithIV(key, Encoding.UTF8.GetBytes("字符串等价"), EncodingUtils.FromHex(withNullText)[..12]));
        }

        [Fact]
        public void EmptyAad_DecryptOverloads_AcceptLegacyCiphertext()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("legacy ct readable through aad overloads");
            var legacy = SM4Util.EncryptGcm(key, plain, false);

            Assert.Equal(plain, SM4Util.DecryptGcm(key, legacy, (byte[]?)null));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, legacy, Array.Empty<byte>()));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, legacy, null));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, legacy, Array.Empty<byte>()));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, legacy, Array.Empty<byte>(), TextFormat.Hex));
            Assert.Equal("legacy ct readable through aad overloads", SM4Util.DecryptGcmToString(key, legacy, null)); // 1.9.0: 裸 null 不再 CS0121
            Assert.Equal("legacy ct readable through aad overloads", SM4Util.DecryptGcmToString(key, legacy, Array.Empty<byte>(), TextFormat.Hex));
        }

        // ---------- 旧 API 回归（签名、位置、语义不变） ----------

        [Fact]
        public void LegacyApi_Unchanged_Regression()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("legacy api");
            var iv = new byte[12];
            Array.Copy(SM4Util.GenerateKey(), iv, iv.Length);

            // 旧签名仍然可编译、可往返
            var ct = SM4Util.EncryptGcm(key, plain);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct));
            var ct64 = SM4Util.EncryptGcm(key, plain, true);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct64, TextFormat.Base64));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, SM4Util.EncryptGcmHex(key, plain)));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, SM4Util.EncryptGcmHex(key, plain)));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, SM4Util.EncryptGcmWithIV(key, plain, iv)));
            Assert.Equal("legacy api", SM4Util.DecryptGcmToString(key, SM4Util.EncryptGcmString(key, "legacy api")));
        }

        // ---------- 参数校验 ----------

        [Fact]
        public void AadOverloads_KeepArgumentValidation()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("x");
            var aad = Encoding.UTF8.GetBytes("a");

            Assert.Throws<ArgumentNullException>(() => SM4Util.EncryptGcm(null!, plain, aad, false));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcm(new byte[15], plain, aad, false));
            Assert.Throws<ArgumentNullException>(() => SM4Util.EncryptGcm(key, null!, aad, false));
            // 1.9.2 统一规则 R1：null IV 不再抛 ArgumentNullException，退化为随机 12 字节 IV
            // （随机性与往返见下方 GcmIv_NullOrEmptyArray_* 用例）；16 字节等非法长度仍必须抛。
            var nullIvCt = SM4Util.EncryptGcmWithIV(key, plain, null!, aad, false);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, nullIvCt, aad));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcmWithIV(key, plain, new byte[16], aad, false));
            Assert.Throws<ArgumentNullException>(() => SM4Util.DecryptGcm(key, null!, aad));
            Assert.Throws<ArgumentException>(() => SM4Util.DecryptGcm(key, "00112233", aad)); // 过短
        }

        // ==================================================================
        // 1.9.2 统一规则 R1：未提供 IV（null / 空数组）→ 随机 12 字节 IV
        // ------------------------------------------------------------------
        // 「未提供 IV」和「不提供 IV」必须是同一件事：IV 随密文输出
        // （Hex|Base64(IV[12] ‖ 密文 ‖ Tag[16])），所以随机 IV 是安全默认。
        // 只有「提供了 IV 但不是 12 字节」才算参数错误。
        // ==================================================================

        [Fact]
        public void GcmIv_NullOrEmptyArray_UsesRandom12ByteIv()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("null or empty iv");
            var aad = Encoding.UTF8.GetBytes("ctx-r1");

            var nullIv1 = SM4Util.EncryptGcmWithIV(key, plain, null!, aad, false);
            var nullIv2 = SM4Util.EncryptGcmWithIV(key, plain, null!, aad, false);
            var emptyIv1 = SM4Util.EncryptGcmWithIV(key, plain, Array.Empty<byte>(), aad, false);
            var emptyIv2 = SM4Util.EncryptGcmWithIV(key, plain, new byte[0], aad, false);

            // 线格式不变：IV(12) + 密文（与明文等长）+ Tag(16)
            foreach (var ct in new[] { nullIv1, nullIv2, emptyIv1, emptyIv2 })
            {
                Assert.Equal(12 + plain.Length + 16, ct.Length / 2);
                Assert.Equal(plain, SM4Util.DecryptGcm(key, ct, aad));
                Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, ct, aad));
            }

            // 12 字节 IV = 前 24 个 hex 字符：两次调用抽出的 IV 必须不同（确实是随机，不是全零/复用）
            Assert.NotEqual(nullIv1[..24], nullIv2[..24]);
            Assert.NotEqual(emptyIv1[..24], emptyIv2[..24]);
            Assert.NotEqual(nullIv1[..24], emptyIv1[..24]);
            Assert.NotEqual(nullIv1, nullIv2);

            // 抽出的 IV 复算必须逐字节复现：证明「空 IV」走的就是「随机 IV + 正常加密」，
            // 与 EncryptGcm / EncryptGcmWithIV(iv) 是同一条路径，没有第二套实现
            Assert.Equal(nullIv1, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(nullIv1)[..12], aad, false));
            Assert.Equal(emptyIv1, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(emptyIv1)[..12], aad, false));

            // Base64 分支同样支持 null / 空数组 IV
            var b64 = SM4Util.EncryptGcmWithIV(key, plain, Array.Empty<byte>(), aad, true);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, b64, aad, TextFormat.Base64));
            Assert.NotEqual(b64, SM4Util.EncryptGcmWithIV(key, plain, Array.Empty<byte>(), aad, true));

            // 无 AAD 单项重载（3 参）同样按 R1 处理，并与「随机 IV + 空 AAD」等价
            var noAadNullIv = SM4Util.EncryptGcmWithIV(key, plain, null!);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, noAadNullIv));
            Assert.Equal(noAadNullIv, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(noAadNullIv)[..12], false));

            // 非法长度在两条重载上仍然抛 ArgumentException（R1 只放宽 null / 零长度）
            var lengthEx = Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcmWithIV(key, plain, new byte[16], aad, false));
            Assert.Contains("GCM IV must be 12 bytes", lengthEx.Message);
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcmWithIV(key, plain, new byte[1]));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcmWithIV(key, plain, new byte[11], aad, false));
            Assert.Throws<ArgumentException>(() => SM4Util.EncryptGcmWithIV(key, plain, new byte[13], aad, false));
        }

        [Fact]
        public void GcmIv_EmptyWithAad_StillBindsAad()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("empty iv with aad");
            var aad = Encoding.UTF8.GetBytes("metadata-utf8");

            var ctNull = SM4Util.EncryptGcmWithIV(key, plain, null!, aad, false);
            var ctEmpty = SM4Util.EncryptGcmWithIV(key, plain, Array.Empty<byte>(), aad, false);

            // null 与空数组同语义（都退化成随机 IV），所以两次 IV 不同
            Assert.NotEqual(ctNull[..24], ctEmpty[..24]);

            // 同一 AAD 能解回明文（多种入口）
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ctNull, aad));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ctEmpty, aad));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, ctEmpty, aad));
            Assert.Equal("empty iv with aad", SM4Util.DecryptGcmToString(key, ctEmpty, "metadata-utf8"));

            // AAD 仍然参与 Tag：AAD 缺失或改掉必须失败，绝不返回明文
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ctEmpty));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(key, ctEmpty, Encoding.UTF8.GetBytes("metadata-other")));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmFromHex(key, ctNull, Array.Empty<byte>()));

            // 抽出的 IV 复算：空 IV + AAD 与「固定 IV + AAD」逐字节一致（同一算法、同一 AAD 语义）
            var iv = EncodingUtils.FromHex(ctEmpty)[..12];
            Assert.Equal(ctEmpty, SM4Util.EncryptGcmWithIV(key, plain, iv, aad, false));
            Assert.NotEqual(ctEmpty, SM4Util.EncryptGcmWithIV(key, plain, iv, Encoding.UTF8.GetBytes("metadata-other"), false));

            // 与随机 IV 的 AAD 契约入口（EncryptGcm(key, plain, aad)）同语义
            var randomIvAad = SM4Util.EncryptGcm(key, plain, aad, false);
            Assert.Equal(randomIvAad, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(randomIvAad)[..12], aad, false));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, randomIvAad, aad));
        }

        // ==================================================================
        // 1.8.0：无 AAD 重载 = 委托带 AAD 重载并传 null（实现方向固化）
        // ------------------------------------------------------------------
        // 契约：每个带 aad 入参的公开函数都必须有一条「不传 aad」的调用路径，
        // 该路径的实现就是调用带 aad 的版本、把 aad 传 null —— 不复制任何
        // 加密/解密逻辑，唯一实现在 EncryptGcmRaw / GcmProcessCore。
        // 下面的断言把「委托」这件事变成可执行的证据：无 AAD 路径与
        // 显式传 null 的 AAD 路径必须逐字节相同（固定 IV）或同一 IV 下逐字节相同。
        // ==================================================================

        [Fact]
        public void NoAad_FixedIv_IsByteIdenticalToExplicitNullAad()
        {
            var key = FromHex("0123456789abcdeffedcba9876543210");
            var iv = FromHex("000102030405060708090a0b");
            var plain = Encoding.UTF8.GetBytes("no-aad delegation");

            var withoutAad = SM4Util.EncryptGcmWithIV(key, plain, iv);
            var withNullAad = SM4Util.EncryptGcmWithIV(key, plain, iv, (byte[]?)null, false);
            Assert.Equal(withoutAad, withNullAad);

            // 逐字节比较（不只看 Hex 字符串相等）
            var left = EncodingUtils.FromHex(withoutAad);
            var right = EncodingUtils.FromHex(withNullAad);
            Assert.Equal(left.Length, right.Length);
            for (int i = 0; i < left.Length; i++) Assert.Equal(left[i], right[i]);

            // Base64 分支同样逐字节相同
            Assert.Equal(
                SM4Util.EncryptGcmWithIV(key, plain, iv, true),
                SM4Util.EncryptGcmWithIV(key, plain, iv, (byte[]?)null, true));

            // KAT 交叉印证：无 AAD 路径必须仍等于 1.5.x 历史输出
            Assert.Equal(KatNoAadHex, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv));
            Assert.Equal(KatNoAadHex, SM4Util.EncryptGcmWithIV(KatKey, KatPlain, KatIv, (byte[]?)null, false));
        }

        [Fact]
        public void NoAad_EncryptGcmHex_IsByteIdenticalToNullAadOverload()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("hex no-aad");

            // 随机 IV：抽出各自 IV 复算，证明两条路径走的是同一算法、同一（空）AAD 语义
            var noAad = SM4Util.EncryptGcmHex(key, plain);
            var nullAad = SM4Util.EncryptGcmHex(key, plain, (byte[]?)null);
            Assert.Equal(noAad, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(noAad)[..12]));
            Assert.Equal(nullAad, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(nullAad)[..12]));

            // null 字面量解析到 (byte[], byte[], byte[]?) 重载：空 AAD 可解回明文
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, noAad, null));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, nullAad, Array.Empty<byte>()));
        }

        [Fact]
        public void NoAad_DecryptPaths_RejectAadSealedCiphertext()
        {
            // 固定 IV + 非空 AAD 的 KAT 密文，改用「不传 aad」的入口解密必须失败
            var ex = Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcm(KatKey, KatWithAadHex));
            Assert.Equal("Invalid SM4-GCM authentication tag", ex.Message);
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);

            // 其余三条无 AAD 入口保持同样的异常类型/消息
            var byFormat = Assert.Throws<CryptographicException>(
                () => SM4Util.DecryptGcm(KatKey, KatWithAadHex, TextFormat.Hex));
            Assert.Equal(ex.Message, byFormat.Message);
            var byHex = Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmFromHex(KatKey, KatWithAadHex));
            Assert.Equal(ex.Message, byHex.Message);
            var byString = Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmToString(KatKey, KatWithAadHex));
            Assert.Equal(ex.Message, byString.Message);
        }

        [Fact]
        public void NoAad_Encrypt_ThenEmptyAadDecrypt_RoundTrips()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("empty aad reads no-aad ciphertext");

            // 无 AAD 加密 → 空 AAD（null / 空数组）解密成功，明文一致
            var noAadCt = SM4Util.EncryptGcm(key, plain);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, noAadCt, (byte[]?)null));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, noAadCt, Array.Empty<byte>()));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, noAadCt, Array.Empty<byte>()));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, noAadCt));

            // 反向：空 AAD 加密 → 无 AAD 入口解密，同样成功
            var emptyAadCt = SM4Util.EncryptGcm(key, plain, Array.Empty<byte>(), false);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, emptyAadCt));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, emptyAadCt, null));
        }

        [Fact]
        public void NoAad_StringOverload_DelegatesAndIsDecryptEquivalent()
        {
            var key = SM4Util.GenerateKey();

            // 无 AAD 字符串入口 vs 显式空 AAD 字符串入口
            var noAad = SM4Util.EncryptGcmString(key, "abc");
            var nullAad = SM4Util.EncryptGcmString(key, "abc", null, false); // 1.9.0: 裸 null 唯一解析到 byte[]? 重载

            // 随机 IV 下密文不同，但解密侧完全等价（任一 aad 写法都能解回 "abc"）
            Assert.Equal("abc", SM4Util.DecryptGcmToString(key, noAad));
            Assert.Equal("abc", SM4Util.DecryptGcmToString(key, nullAad));
            Assert.Equal("abc", SM4Util.DecryptGcmToString(key, noAad, null)); // 1.9.0: 裸 null 不再 CS0121
            Assert.Equal("abc", SM4Util.DecryptGcmToString(key, nullAad, Array.Empty<byte>()));
            Assert.Equal("abc", SM4Util.DecryptGcmToString(key, noAad, Array.Empty<byte>(), TextFormat.Hex));

            // 抽出 IV 复算：字符串入口确实等价于「明文 UTF-8 + 空 AAD」的字节路径
            var expected = Encoding.UTF8.GetBytes("abc");
            Assert.Equal(noAad, SM4Util.EncryptGcmWithIV(key, expected, EncodingUtils.FromHex(noAad)[..12], (byte[]?)null, false));
            Assert.Equal(nullAad, SM4Util.EncryptGcmWithIV(key, expected, EncodingUtils.FromHex(nullAad)[..12], (byte[]?)null, false));
        }

        /// <summary>
        /// 重载解析核查：1.8.0 的调用摩擦在 1.9.0 已闭环（实测编译期诊断，非推测）。
        /// <list type="bullet">
        /// <item><description><c>EncryptGcm(key, plain, false, null)</c> → 仍是 <b>CS1503</b>，且这是<b>正确的拒绝</b>：
        /// 4 参只有 <c>(key, plain, aad, to_base64)</c> 一个候选，第三参给 <c>false</c> 永远不匹配。
        /// 正确写法是 <c>EncryptGcm(key, plain, null, false)</c>；本条按设计不改。</description></item>
        /// <item><description><c>EncryptGcm(key, plain, null)</c>、<c>EncryptGcmWithIV(key, plain, iv, null)</c>、
        /// <c>EncryptGcmString(key, "abc", null)</c>：1.8.0 是 <b>CS1503</b>（带 aad 的重载 <c>toBase64</c> 无默认值，参数个数对不上）；
        /// 1.9.0 给全部带 AAD 的加密重载末位 <c>toBase64</c> 补默认值 <c>false</c> 后<b>编译通过</b>，
        /// 唯一解析到 aad 形参为 <c>byte[]?</c> 的重载，语义 = 无 AAD。</description></item>
        /// <item><description><c>DecryptGcmToString(key, ct, null)</c>：1.8.0 是 <b>CS0121 二义</b>（同时匹配
        /// <c>(byte[], string, byte[]?)</c> 与 <c>(byte[], string, string?)</c> 两个引用类型候选，编译器无法择一）；
        /// 1.9.0 把 UTF-8 AAD 重载的形参改为 <c>in string?</c>——<c>in</c> 形参不接收字面量，
        /// 于是裸 <c>null</c> 只匹配 <c>byte[]?</c> 重载（= 无 AAD），<b>唯一解析</b>；
        /// 既有 <c>"aad"</c>、<c>string</c> 变量、字符串表达式、<c>(string?)null</c> 调用全部照旧可用（按值传入，不必写 <c>in</c>）。
        /// 之所以不用「新增 <c>ReadOnlySpan&lt;char&gt;</c> 重载」，是因为实测 <c>null</c> 经 <c>string</c> 的隐式转换仍可到达
        /// span 形参，二义照旧；<c>[OverloadResolutionPriority]</c> 在 C# 12 下直接 CS9202 编译失败，
        /// 会连累只用 net8.0 默认语言版本的调用方。<c>in</c> 方案不依赖语言版本、不改调用点、不改编码语义。</description></item>
        /// <item><description><c>DecryptGcm(key, ct, null)</c> / <c>DecryptGcmFromHex(key, ct, null)</c> /
        /// <c>DecryptGcm(key, ct, null, TextFormat.Hex)</c> → 编译通过，解析到 aad 形参为 <c>byte[]?</c> 的重载
        /// （<see cref="TextFormat"/> 是值类型，<c>null</c> 不能匹配，故不构成二义）。</description></item>
        /// </list>
        /// 本测试把上述结论中可执行的部分固化下来：裸 <c>null</c> 调用能编译，就是编译期证据本身。
        /// </summary>
        [Fact]
        public void OverloadResolution_NoAadForms_Verified()
        {
            var key = SM4Util.GenerateKey();
            var plain = Encoding.UTF8.GetBytes("resolve");
            var iv = new byte[12];
            Array.Copy(SM4Util.GenerateKey(), iv, iv.Length);

            // 1) 无 AAD 入口正常解析并往返
            var ct = SM4Util.EncryptGcm(key, plain, false);
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct, TextFormat.Auto));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct, (byte[]?)null));
            Assert.Equal(plain, SM4Util.DecryptGcmFromHex(key, ct, (byte[]?)null));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, ct, (byte[]?)null, TextFormat.Hex));

            // 2) 正确的“显式 null = 无 AAD”四参写法：解析到带 aad 重载，且与无 aad 路径等价
            var viaAad = SM4Util.EncryptGcm(key, plain, (byte[]?)null, false);
            Assert.Equal(viaAad, SM4Util.EncryptGcmWithIV(key, plain, EncodingUtils.FromHex(viaAad)[..12], (byte[]?)null, false));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, viaAad));

            // 3) 1.9.0 摩擦闭环：下面这些行在 1.8.0 全部编译不过，能编译即为证据
            //    a. 带 AAD 的重载补上默认 toBase64 后，裸 null 唯一解析（1.8.0 CS1503）
            var fromNullAad = SM4Util.EncryptGcm(key, plain, null);
            var fromNullAadIv = SM4Util.EncryptGcmWithIV(key, plain, iv, null);
            var fromNullAadText = SM4Util.EncryptGcmString(key, "resolve", null);
            //    b. 只想给 AAD，不再被迫写 toBase64
            var fromAadOnly = SM4Util.EncryptGcm(key, plain, Encoding.UTF8.GetBytes("k1"));
            var fromTextAadOnly = SM4Util.EncryptGcmString(key, "resolve", "k1");
            //    c. 裸 null 的 DecryptGcmToString（1.8.0 CS0121）
            Assert.Equal("resolve", SM4Util.DecryptGcmToString(key, SM4Util.EncryptGcmString(key, "resolve"), null));
            Assert.Equal("resolve", SM4Util.DecryptGcmToString(key, fromNullAadText, null));
            Assert.Equal("resolve", SM4Util.DecryptGcmToString(key, fromTextAadOnly, "k1"));
            Assert.Throws<CryptographicException>(() => SM4Util.DecryptGcmToString(key, fromTextAadOnly, "wrong-aad"));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, fromNullAad, null));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, fromAadOnly, Encoding.UTF8.GetBytes("k1")));
            Assert.Equal(plain, SM4Util.DecryptGcm(key, fromNullAadIv, null));
            // 裸 null AAD 与「显式 byte[]? null」逐字节等价（同一 IV 才能比密文）
            Assert.Equal(
                SM4Util.EncryptGcmWithIV(key, plain, iv, (byte[]?)null, false),
                SM4Util.EncryptGcmWithIV(key, plain, iv, null));

            // 4) 3 参 DecryptGcmToString 候选：裸 null 的唯一目标是 (byte[], string, byte[]?)，
            //    UTF-8 文本重载靠 in 修饰退出字面量匹配（不是靠改名或砍能力）
            //    1.9.3 的 keyHex 重载 DecryptGcmToString(string, string, string?) 也落在
            //    「3 个形参」这个筛子上，但它的首形参是 string 而非 byte[]，裸 null 永远不会与
            //    byte[] 候选争抢（CS0121 只可能发生在首形参同为引用类型的调用上）。因此这里只
            //    取首形参为 byte[] 的重载来验证「byte[] 组内不存在按值 string 的 AAD 候选」。
            var thirdParams = typeof(SM4Util).GetMethods()
                .Where(m => m.Name == nameof(SM4Util.DecryptGcmToString)
                            && m.GetParameters().Length == 3
                            && m.GetParameters()[0].ParameterType == typeof(byte[]))
                .Select(m => m.GetParameters()[2])
                .ToList();
            Assert.Contains(thirdParams, p => p.ParameterType == typeof(byte[]));
            Assert.Contains(thirdParams, p => p.ParameterType == typeof(TextFormat));
            var textAadParam = Assert.Single(thirdParams.Where(p => p.ParameterType == typeof(string).MakeByRefType()));
            Assert.True(textAadParam.IsIn, "UTF-8 AAD 形参应为 in string?，否则裸 null 仍会 CS0121");
            Assert.DoesNotContain(thirdParams, p => p.ParameterType == typeof(string)); // 按值 string 候选已不存在

            // 5) 两个候选的显式转型写法仍可用且解密结果一致
            var textCt = SM4Util.EncryptGcmString(key, "resolve", false);
            Assert.Equal("resolve", SM4Util.DecryptGcmToString(key, textCt, (byte[]?)null));
            var textNullAad = (string?)null;
            Assert.Equal("resolve", SM4Util.DecryptGcmToString(key, textCt, textNullAad));

            // 6) 带 AAD 的加密重载末位 toBase64 必须有默认值 false（否则三参裸 null 写法回到 CS1503）
            Assert.False((bool)DefaultOfLastBool(nameof(SM4Util.EncryptGcm), 4, typeof(byte[]))!);
            Assert.False((bool)DefaultOfLastBool(nameof(SM4Util.EncryptGcmWithIV), 5, typeof(byte[]))!);
            Assert.False((bool)DefaultOfLastBool(nameof(SM4Util.EncryptGcmString), 4, typeof(byte[]))!);
            Assert.False((bool)DefaultOfLastBool(nameof(SM4Util.EncryptGcmString), 4, typeof(string).MakeByRefType())!);
        }

        /// <summary>
        /// 取「名字 + 形参个数 + AAD 形参类型」唯一定位的重载的末位 <c>bool</c> 形参默认值，
        /// 并断言默认值存在；找不到或多于一个都让测试失败。
        /// </summary>
        private static object? DefaultOfLastBool(string methodName, int arity, Type aadType)
        {
            var parameters = typeof(SM4Util).GetMethods()
                .Where(m => m.Name == methodName && m.GetParameters().Length == arity)
                .Select(m => m.GetParameters())
                .Where(ps => ps[^1].ParameterType == typeof(bool) && ps[^2].ParameterType == aadType)
                .Single();
            var last = parameters[^1];
            Assert.True(last.HasDefaultValue, $"{methodName}/{arity} 的末位 toBase64 缺少默认值");
            return last.DefaultValue;
        }

        private static byte[] FromHex(string hex) => EncodingUtils.FromHex(hex);
    }
}