using System;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto.Utils;

namespace Crossmool.Crypto
{
    /// <summary>
    /// Seal —— 1.10.0 的「傻瓜门面」（8 语言同构）。
    ///
    /// 契约见 <c>userdoc/1.10.0-seal-facade-contract.md</c>，本类逐条遵守：
    /// <list type="number">
    /// <item><description>7 个入口的名字、参数顺序、默认值与另外七种语言完全一致（I-1）。</description></item>
    /// <item><description>默认行为唯一：SM4-GCM + 随机 12 字节 IV + Hex 输出，线格式
    /// <c>Hex(IV(12) ‖ CT ‖ Tag(16))</c>（I-2）。</description></item>
    /// <item><description>给定固定 key/IV/plain/AAD，输出与其它语言逐字节相等（I-3）。</description></item>
    /// </list>
    ///
    /// <para><b>只做门面，不做算法</b>：密钥生成委托 <see cref="SM4Util.GenerateKeyAsHex"/>，
    /// 加解密委托 <see cref="SM4Util.EncryptGcmWithIV(byte[],byte[],byte[]?,byte[]?,bool)"/> /
    /// <see cref="SM4Util.DecryptGcm(byte[],string,byte[])"/>，摘要委托
    /// <see cref="SM3Util.digest(string,bool)"/>，HMAC 委托 <see cref="SM3Util.hmac(byte[],byte[])"/>，
    /// 签名/验签委托 <see cref="SM2Util.sign(byte[],byte[])"/> / <see cref="SM2Util.verify(byte[],byte[],byte[])"/>。
    /// 本类只负责「Hex 文本 ⇄ 字节」与参数校验，不复制任何密码学逻辑，也不改动任何既有公开 API。</para>
    ///
    /// <para><b>错误口径</b>：入参格式非法（空、非 Hex、长度不符、公钥不是
    /// <c>04‖X‖Y</c>）抛带形参名的 <see cref="ArgumentException"/>；运算失败（GCM Tag 校验失败、
    /// 明文不是合法 UTF-8）抛 <see cref="CryptographicException"/>；
    /// <see cref="Verify"/> 遇「签名无效」返回 <c>false</c>，只有入参格式非法才抛异常（B-7）。</para>
    /// </summary>
    public static class Seal
    {
        /// <summary>SM4 密钥的 Hex 文本长度：16 字节 = 32 位十六进制（B-1）。</summary>
        private const int KeyHexLength = 32;

        /// <summary>GCM IV 的 Hex 文本长度：12 字节 = 24 位十六进制（B-2）。</summary>
        private const int IvHexLength = 24;

        /// <summary>SM2 原始私钥的 Hex 文本长度：32 字节 = 64 位十六进制（B-6）。</summary>
        private const int PrivateKeyHexLength = 64;

        /// <summary>SM2 公钥的 Hex 文本长度：<c>04‖X(32)‖Y(32)</c> = 65 字节 = 130 位十六进制（B-6）。</summary>
        private const int PublicKeyHexLength = 130;

        /// <summary>SEC1 未压缩点标志：公钥首字节必须是 <c>0x04</c>。</summary>
        private const byte UncompressedPointPrefix = 0x04;

        /// <summary>
        /// 严格 UTF-8 解码器（<c>throwOnInvalidBytes = true</c>）。
        /// B-9 要求明文不是合法 UTF-8 时报错，绝不静默替换成 U+FFFD；
        /// 因此这里不能复用宽容的 <see cref="EncodingUtils.Utf8"/>。
        /// </summary>
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        // ------------------------------------------------------------------
        // 1. keygen —— SM4 随机密钥，32 位小写 Hex（16 字节）
        // ------------------------------------------------------------------

        /// <summary>
        /// 生成 SM4 随机密钥，返回 <b>32 位小写 Hex</b>（16 字节），可直接喂给
        /// <see cref="Encrypt"/> / <see cref="Decrypt"/> / <see cref="Hmac"/>。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="SM4Util.GenerateKeyAsHex"/>：随机源为库内 <c>SecureRandom</c>，
        /// 每次调用独立取数（连续两次调用结果必然不同）。本方法不引入第二套随机逻辑。
        /// </remarks>
        public static string Keygen()
        {
            return SM4Util.GenerateKeyAsHex();
        }

        // ------------------------------------------------------------------
        // 2. encrypt —— 密文 Hex(IV(12) ‖ CT ‖ Tag(16))
        // ------------------------------------------------------------------

        /// <summary>
        /// 加密：默认 SM4-GCM + 随机 12 字节 IV + 小写 Hex 输出，
        /// 线格式 <c>Hex(IV(12) ‖ CT ‖ Tag(16))</c>。
        /// </summary>
        /// <param name="plain">明文，按 UTF-8 取字节；允许空字符串（B-3），<c>null</c> 视为入参错误。</param>
        /// <param name="keyHex">
        /// SM4 密钥的十六进制文本：必须是 32 位十六进制（16 字节）。
        /// 空、非 Hex 或长度不符 → <see cref="ArgumentException"/>（B-1）。
        /// </param>
        /// <param name="aad">
        /// 附加认证数据（可选），按 <b>UTF-8</b> 取字节后只参与 Tag 计算、<b>不进入线格式</b>；
        /// <c>null</c>／空串等价于「不参与」。默认 <c>null</c>。
        /// </param>
        /// <param name="ivHex">
        /// IV 的十六进制文本（可选），必须是 24 位十六进制（12 字节）；长度不符 →
        /// <see cref="ArgumentException"/>（B-2）。省略／空 → 随机 12 字节 IV。默认 <c>null</c>。
        /// IV 始终前置在密文里，调用方不需要另存。
        /// </param>
        /// <returns>小写 Hex 密文，无分隔、无前缀（B-10）。</returns>
        /// <remarks>
        /// 委托 <see cref="SM4Util.EncryptGcmWithIV(byte[],byte[],byte[]?,byte[]?,bool)"/>：
        /// 传入 <c>null</c> IV 时由底层按 1.9.2 统一规则 R1 生成随机 12 字节 IV，
        /// 与 <see cref="SM4Util.EncryptGcm(byte[],byte[],byte[]?,bool)"/> 逐字节等价。
        /// AAD 的字节语义完全由底层决定（空 AAD 与无 AAD 同密文）。
        /// </remarks>
        public static string Encrypt(string plain, string keyHex, string? aad = null, string? ivHex = null)
        {
            if (plain == null)
                throw new ArgumentException("plain 不能为 null（空串合法）", nameof(plain));

            var key = ParseHexExact(keyHex, KeyHexLength, "SM4 密钥", nameof(keyHex));
            var iv = string.IsNullOrEmpty(ivHex)
                ? null
                : ParseHexExact(ivHex, IvHexLength, "GCM IV", nameof(ivHex));

            return SM4Util.EncryptGcmWithIV(key, Utf8GetBytes(plain), iv, AadBytes(aad), false);
        }

        // ------------------------------------------------------------------
        // 3. decrypt —— 自动识别 Hex / Base64
        // ------------------------------------------------------------------

        /// <summary>
        /// 解密：输入自动识别 <b>Hex 与 Base64</b>（调用方不需要声明编码），
        /// 返回 UTF-8 明文字符串。
        /// </summary>
        /// <param name="sealedText">密文文本，Hex 或 Base64，线格式 <c>IV(12) ‖ CT ‖ Tag(16)</c>。</param>
        /// <param name="keyHex">
        /// SM4 密钥的十六进制文本：必须是 32 位十六进制（16 字节）；
        /// 空、非 Hex 或长度不符 → <see cref="ArgumentException"/>（B-1）。
        /// </param>
        /// <param name="aad">
        /// 附加认证数据（可选），必须与加密时给的完全一致；
        /// 不一致 → <see cref="CryptographicException"/>（Tag 校验失败，绝不返回乱码，B-8）。
        /// </param>
        /// <returns>明文字符串（UTF-8）。</returns>
        /// <remarks>
        /// 委托 <see cref="SM4Util.DecryptGcm(byte[],string,byte[])"/>（编码自动识别、Tag 校验、
        /// 异常包装全部复用），随后用严格 UTF-8 解码：非法 UTF-8 字节抛
        /// <see cref="CryptographicException"/>（B-9），不会静默替换成 U+FFFD。
        /// </remarks>
        /// <exception cref="ArgumentException">密文文本无法按 Hex/Base64 解析或结构过短，或 keyHex 非法。</exception>
        /// <exception cref="CryptographicException">Tag 校验失败、AAD 不匹配或明文不是合法 UTF-8。</exception>
        public static string Decrypt(string sealedText, string keyHex, string? aad = null)
        {
            if (sealedText == null)
                throw new ArgumentException("sealedText 不能为 null", nameof(sealedText));

            var key = ParseHexExact(keyHex, KeyHexLength, "SM4 密钥", nameof(keyHex));

            byte[] plain;
            try
            {
                plain = SM4Util.DecryptGcm(key, sealedText, AadBytes(aad));
            }
            catch (FormatException ex)
            {
                // 密文文本既不是 Hex 也不是 Base64：属于入参错误，不把 FormatException 泄漏出去。
                throw new ArgumentException(
                    "sealedText 既不是合法的 Hex 也不是合法的 Base64 文本", nameof(sealedText), ex);
            }

            return DecodeStrictUtf8(plain);
        }

        // ------------------------------------------------------------------
        // 4. digest —— SM3，64 位小写 Hex
        // ------------------------------------------------------------------

        /// <summary>
        /// 计算 SM3 摘要，返回 <b>64 位小写 Hex</b>。
        /// </summary>
        /// <param name="data">数据，按 UTF-8 取字节；空字符串合法（B-4）。</param>
        /// <remarks>
        /// 委托 <see cref="SM3Util.digest(string,bool)"/>（<c>toBase64 = false</c>），
        /// 不做任何 Hex/Base64 探测：<c>"deadbeef"</c> 就是 8 个字符而不是 4 个字节。
        /// </remarks>
        public static string Digest(string data)
        {
            if (data == null)
                throw new ArgumentException("data 不能为 null（空串合法）", nameof(data));

            return SM3Util.digest(data, false);
        }

        // ------------------------------------------------------------------
        // 5. hmac —— HMAC-SM3，64 位小写 Hex
        // ------------------------------------------------------------------

        /// <summary>
        /// 计算 HMAC-SM3，返回 <b>64 位小写 Hex</b>。
        /// </summary>
        /// <param name="data">数据，按 UTF-8 取字节；空字符串合法（B-4）。</param>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：必须是 <b>32 位十六进制</b>（16 字节），与 <see cref="Keygen"/>
        /// 的输出可直接互喂；非 Hex 或长度≠32 → <see cref="ArgumentException"/>（B-5）。
        /// </param>
        /// <remarks>
        /// 本类先按 B-5 把 <paramref name="keyHex"/> 严格校验并解码成字节，再委托
        /// <see cref="SM3Util.hmac(byte[],byte[])"/>：底层 1.9.2「key ≥ 32 字节」规则在字节路径继续生效，
        /// 而「必须是 32 位 Hex」的门面约束只在本层表达，不改变既有入口语义。
        /// </remarks>
        public static string Hmac(string data, string keyHex)
        {
            if (data == null)
                throw new ArgumentException("data 不能为 null（空串合法）", nameof(data));

            var key = ParseHexExact(keyHex, KeyHexLength, "HMAC 密钥", nameof(keyHex));
            return EncodingUtils.ToHex(SM3Util.hmac(key, Utf8GetBytes(data)));
        }

        // ------------------------------------------------------------------
        // 6. sign —— SM2 签名，DER 编码的小写 Hex
        // ------------------------------------------------------------------

        /// <summary>
        /// SM2 签名，返回 <b>DER 编码的小写 Hex</b>（长度 140~144，与 1.9.3 <c>signToHex</c> 一致）。
        /// </summary>
        /// <param name="data">待签数据，按 UTF-8 取字节；空字符串合法（B-4）。</param>
        /// <param name="privateKeyHex">
        /// SM2 原始私钥的十六进制文本：必须是 <b>64 位十六进制</b>（32 字节）；
        /// 非法或长度不符 → <see cref="ArgumentException"/>（B-6）。
        /// </param>
        /// <remarks>
        /// 委托 <see cref="SM2Util.sign(byte[],byte[])"/>：签名是随机化的（同一 data/私钥两次签名不同），
        /// 因此契约不设固定向量，只要求 <c>Verify(data, Sign(data, priv), pub) == true</c>。
        /// </remarks>
        public static string Sign(string data, string privateKeyHex)
        {
            if (data == null)
                throw new ArgumentException("data 不能为 null（空串合法）", nameof(data));

            var privateKey = ParseHexExact(privateKeyHex, PrivateKeyHexLength, "SM2 私钥", nameof(privateKeyHex));
            return EncodingUtils.ToHex(SM2Util.sign(privateKey, Utf8GetBytes(data)));
        }

        // ------------------------------------------------------------------
        // 7. verify —— 布尔
        // ------------------------------------------------------------------

        /// <summary>
        /// 验证 SM2 签名，返回 <see cref="bool"/>。
        /// </summary>
        /// <param name="data">原始数据，按 UTF-8 取字节。</param>
        /// <param name="signatureHex">
        /// 签名的十六进制文本（DER，通常是 <see cref="Sign"/> 的输出）。
        /// 空、非 Hex 或奇数长度 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="publicKeyHex">
        /// SM2 公钥的十六进制文本：必须是 <b>130 位</b> 且以 <c>04</c> 开头（<c>04‖X‖Y</c>）；
        /// 非法 → <see cref="ArgumentException"/>（B-6）。
        /// </param>
        /// <returns>
        /// 签名有效返回 <c>true</c>；<b>签名无效返回 <c>false</c></b>（不抛异常，B-7）；
        /// 只有入参格式非法才抛 <see cref="ArgumentException"/>。
        /// </returns>
        public static bool Verify(string data, string signatureHex, string publicKeyHex)
        {
            if (data == null)
                throw new ArgumentException("data 不能为 null（空串合法）", nameof(data));

            var signature = ParseHexLoose(signatureHex, "SM2 签名", nameof(signatureHex));
            var publicKey = ParsePublicKey(publicKeyHex);
            return SM2Util.verify(publicKey, Utf8GetBytes(data), signature);
        }

        // ------------------- 内部辅助（只做文本 ⇄ 字节与校验） -------------------

        /// <summary>UTF-8 取字节（编码器与全库一致，不引入 BOM、不做任何探测）。</summary>
        private static byte[] Utf8GetBytes(string s)
        {
            return EncodingUtils.Utf8GetBytes(s);
        }

        /// <summary>AAD 归一化：<c>null</c>／空串 → <c>null</c>（不参与 Tag），其它按 UTF-8 取字节。</summary>
        private static byte[]? AadBytes(string? aad)
        {
            return string.IsNullOrEmpty(aad) ? null : EncodingUtils.Utf8GetBytes(aad);
        }

        /// <summary>
        /// 严格解析「固定长度」的 Hex 文本（密钥 / IV / 私钥）。
        /// 空、非 Hex、奇数长度、长度不符统一抛带形参名的 <see cref="ArgumentException"/>，
        /// 不把底层 <see cref="FormatException"/> 泄漏给调用方。
        /// </summary>
        /// <param name="hex">Hex 文本（允许首尾空白）。</param>
        /// <param name="expectedHexLength">期望的十六进制字符数（32 / 24 / 64）。</param>
        /// <param name="what">人类可读的对象名（"SM4 密钥" 等），用于错误消息。</param>
        /// <param name="paramName">出错的形参名（<c>nameof(...)</c>）。</param>
        private static byte[] ParseHexExact(string? hex, int expectedHexLength, string what, string paramName)
        {
            var value = hex?.Trim();
            if (string.IsNullOrEmpty(value))
            {
                throw new ArgumentException(
                    what + "不能为空；必须是 " + expectedHexLength + " 位十六进制字符（"
                    + (expectedHexLength / 2) + " 字节）",
                    paramName);
            }

            if (value.Length != expectedHexLength
                || !EncodingUtils.TryFromHex(value, out var bytes)
                || bytes.Length != expectedHexLength / 2)
            {
                throw new ArgumentException(
                    what + "必须是 " + expectedHexLength + " 位十六进制字符（"
                    + (expectedHexLength / 2) + " 字节）；实际收到 " + value.Length + " 个字符",
                    paramName);
            }

            return bytes;
        }

        /// <summary>
        /// 解析「长度可变但必须合法」的 Hex 文本（签名）。
        /// 空、非 Hex、奇数长度、零长度统一抛 <see cref="ArgumentException"/>。
        /// </summary>
        private static byte[] ParseHexLoose(string? hex, string what, string paramName)
        {
            var value = hex?.Trim();
            if (string.IsNullOrEmpty(value)
                || !EncodingUtils.TryFromHex(value, out var bytes)
                || bytes.Length == 0)
            {
                throw new ArgumentException(what + "必须是非空的偶数位十六进制文本", paramName);
            }

            return bytes;
        }

        /// <summary>
        /// 解析 SM2 公钥 Hex：必须是 130 位十六进制、65 字节、首字节 <c>0x04</c>（<c>04‖X‖Y</c>）。
        /// </summary>
        private static byte[] ParsePublicKey(string? publicKeyHex)
        {
            var bytes = ParseHexExact(publicKeyHex, PublicKeyHexLength, "SM2 公钥", nameof(publicKeyHex));
            if (bytes[0] != UncompressedPointPrefix)
            {
                throw new ArgumentException(
                    "SM2 公钥必须是 130 位十六进制且以 04 开头（04‖X(32)‖Y(32)）",
                    nameof(publicKeyHex));
            }

            return bytes;
        }

        /// <summary>
        /// 严格 UTF-8 解码（B-9）：非法字节序列抛 <see cref="CryptographicException"/>，
        /// 绝不静默替换成 U+FFFD。
        /// </summary>
        private static string DecodeStrictUtf8(byte[] bytes)
        {
            try
            {
                return bytes.Length == 0 ? string.Empty : StrictUtf8.GetString(bytes);
            }
            catch (DecoderFallbackException ex)
            {
                throw new CryptographicException("解密得到的明文不是合法的 UTF-8 文本", ex);
            }
        }
    }
}