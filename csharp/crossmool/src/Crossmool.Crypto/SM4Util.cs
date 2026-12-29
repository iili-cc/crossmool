using System;
using System.Security.Cryptography;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Security;

namespace Crossmool.Crypto
{
    public static class SM4Util
    {
        private static readonly SecureRandom Rng = new SecureRandom();
        private const int GcmIvSize = 12;   // 96 bits
        private const int GcmTagSize = 16;   // 128 bits
        private const int GcmTagSizeBits = 128;

        public static byte[] GenerateKey()
        {
            var key = new byte[16];
            Rng.NextBytes(key);
            return key;
        }

        public static string GenerateKeyAsHex()
        {
            return EncodingUtils.ToHex(GenerateKey());
        }

        public static string GenerateKeyAsBase64()
        {
            return EncodingUtils.ToBase64(GenerateKey());
        }

        /// <summary>
        /// Generates a random 16-byte SM4-CBC IV.
        /// </summary>
        /// <remarks>
        /// Parity with the other seven languages' <c>generateCbcIv*</c> helpers. Random-number
        /// generation is neutral, so this member is intentionally <b>not</b>
        /// <see cref="ObsoleteAttribute"/>-marked even though CBC itself is deprecated; do not
        /// confuse it with the 12-byte SM4-GCM IV, which CBC rejects because of the length.
        /// </remarks>
        public static byte[] GenerateCbcIv()
        {
            var iv = new byte[16];
            Rng.NextBytes(iv);
            return iv;
        }

        public static byte[] ParseHexKey(string hexKey)
        {
            return EncodingUtils.FromHex(hexKey);
        }

        /// <summary>
        /// SM4 GCM 加密（无 AAD），默认返回 Hex(IV[12] + 密文 + Tag[16])。
        /// </summary>
        /// <remarks>
        /// 无 AAD 路径的唯一实现方式是委托带 AAD 的重载并传 <c>null</c>
        /// （<c>(key, plaintext, aad, to_base64)</c>），不复制任何加密逻辑；
        /// 随机 IV 由被委托的重载生成。
        /// </remarks>
        public static string EncryptGcm(byte[] key, byte[] plaintext, bool toBase64 = false)
        {
            return EncryptGcm(key, plaintext, (byte[]?)null, toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（随机 IV，带 AAD），返回 Hex(IV[12] + 密文 + Tag[16]) 或 Base64。
        /// </summary>
        /// <param name="aad">
        /// 附加认证数据（GCM Additional Authenticated Data），<b>原始字节</b>，不是 Hex/Base64
        /// 文本；UTF-8 字面量请用 <see cref="EncryptGcmString(byte[], string, string, bool)"/>。
        /// AAD 只参与 Tag 计算，<b>不进入线格式</b>：解密侧必须提供完全相同的字节，
        /// 否则 Tag 校验失败并抛 <see cref="CryptographicException"/>，绝不返回明文。
        /// <c>null</c> 或零长度数组等价于“无 AAD”，密文与
        /// <see cref="EncryptGcm(byte[], byte[], bool)"/> 逐字节相同（向后兼容硬约束）。
        /// 参数位置在编码开关之前（即 <c>(key, plaintext, aad, to_base64)</c>），与另外七种语言
        /// <c>(key, plaintext, iv, aad, to_base64)</c> 的组顺序一致：密钥 → 数据 → IV → AAD → 编码开关；
        /// 本重载的 IV 由库内随机生成，故没有 iv 形参。
        /// </param>
        /// <remarks>
        /// 1.9.0 起 <paramref name="toBase64"/> 有默认值 <c>false</c>（它始终是本重载最后一个形参，
        /// 默认值不会破坏参数顺序）：只想给 AAD 时写 <c>EncryptGcm(key, plain, aad)</c> 即可。
        /// 又因为第三参是 <c>byte[]?</c>，<c>EncryptGcm(key, plain, null)</c> 唯一解析到本重载
        /// （<c>bool toBase64</c> 不接受 <c>null</c>），语义 = 无 AAD。
        /// </remarks>
        public static string EncryptGcm(byte[] key, byte[] plaintext, byte[]? aad, bool toBase64 = false)
        {
            return EncodeGcmRecord(EncryptGcmRaw(key, plaintext, NewRandomGcmIv(), aad), toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（指定 IV，无 AAD），默认返回 Hex(IV[12] + 密文 + Tag[16])。
        /// </summary>
        /// <param name="iv">
        /// 12 字节 GCM IV。1.9.2 统一规则 R1：<c>null</c> 或空数组 → 随机 12 字节 IV；
        /// 其它长度抛 <see cref="ArgumentException"/>（消息 "GCM IV must be 12 bytes"）。
        /// IV 始终随密文输出，因此「不提供 IV」等价于 <see cref="EncryptGcm(byte[], byte[], bool)"/>。
        /// </param>
        /// <remarks>
        /// 无 AAD 路径委托 <see cref="EncryptGcmWithIV(byte[], byte[], byte[], byte[], bool)"/>
        /// 并传 <c>null</c>，不复制加密逻辑。
        /// </remarks>
        public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[]? iv, bool toBase64 = false)
        {
            return EncryptGcmWithIV(key, plaintext, iv, (byte[]?)null, toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（指定 IV，带 AAD），返回 Hex(IV[12] + 密文 + Tag[16]) 或 Base64。
        /// </summary>
        /// <param name="iv">
        /// 12 字节 GCM IV。1.9.2 统一规则 R1：<c>null</c> 或空数组 → 随机 12 字节 IV；
        /// 其它长度抛 <see cref="ArgumentException"/>（消息 "GCM IV must be 12 bytes"）。
        /// IV 始终随密文输出，故「不提供 IV」与 <see cref="EncryptGcm(byte[], byte[], byte[], bool)"/>
        /// 行为一致（同样随机 IV）。
        /// </param>
        /// <param name="aad">
        /// 附加认证数据的<b>原始字节</b>（非 Hex/Base64 文本），语义见
        /// <see cref="EncryptGcm(byte[], byte[], byte[], bool)"/>：不进入线格式，
        /// <c>null</c>/空数组与 <see cref="EncryptGcmWithIV(byte[], byte[], byte[], bool)"/>
        /// 的密文逐字节相同。参数位置遵守 <c>(key, plaintext, iv, aad, to_base64)</c>：
        /// AAD 在编码开关之前，编码开关始终垫底。
        /// </param>
        /// <remarks>
        /// 1.9.0 起 <paramref name="toBase64"/> 有默认值 <c>false</c>：只想传 AAD 时写
        /// <c>EncryptGcmWithIV(key, plain, iv, aad)</c>；<c>EncryptGcmWithIV(key, plain, iv, null)</c>
        /// 唯一解析到本重载（= 无 AAD）。
        /// </remarks>
        public static string EncryptGcmWithIV(byte[] key, byte[] plaintext, byte[]? iv, byte[]? aad, bool toBase64 = false)
        {
            return EncodeGcmRecord(EncryptGcmRaw(key, plaintext, iv, aad), toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（无 AAD），返回 Hex(IV[12] + 密文 + Tag[16])。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="EncryptGcmHex(byte[], byte[], byte[])"/> 并传 <c>null</c>。
        /// </remarks>
        public static string EncryptGcmHex(byte[] key, byte[] plaintext)
        {
            return EncryptGcmHex(key, plaintext, (byte[]?)null);
        }

        /// <summary>
        /// SM4 GCM 加密（带 AAD），返回 Hex(IV[12] + 密文 + Tag[16])。
        /// </summary>
        /// <param name="aad">
        /// 附加认证数据的<b>原始字节</b>（非 Hex/Base64 文本），语义见
        /// <see cref="EncryptGcm(byte[], byte[], byte[], bool)"/>；
        /// <c>null</c>/空数组与 <see cref="EncryptGcmHex(byte[], byte[])"/> 的密文逐字节相同。
        /// </param>
        public static string EncryptGcmHex(byte[] key, byte[] plaintext, byte[]? aad)
        {
            return EncryptGcm(key, plaintext, aad, false);
        }

        /// <summary>
        /// SM4 GCM 解密（无 AAD），输入自动检测 Hex/Base64 格式。
        /// </summary>
        /// <remarks>
        /// 无 AAD 路径委托 <see cref="DecryptGcm(byte[], string, byte[])"/> 并传 <c>null</c>；
        /// 参数校验、编码判定与 Tag 校验全部复用带 AAD 的实现，不复制解密逻辑。
        /// </remarks>
        public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded)
        {
            return DecryptGcm(key, ciphertextEncoded, (byte[]?)null);
        }

        /// <summary>
        /// SM4 GCM 解密（无 AAD，显式指定密文编码）。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="DecryptGcm(byte[], string, byte[], TextFormat)"/> 并传 <c>null</c>。
        /// <paramref name="ciphertextFormat"/> 为 <see cref="TextFormat.Auto"/> 时按 GCM 记录结构
        /// （至少 12 字节 IV + 16 字节 Tag）先判定，再以可解码性兜底；显式指定 Hex/Base64 时
        /// 不做启发式，编码不符直接抛 <see cref="FormatException"/>。
        /// </remarks>
        public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)
        {
            return DecryptGcm(key, ciphertextEncoded, (byte[]?)null, ciphertextFormat);
        }

        /// <summary>
        /// SM4 GCM 解密（自动检测 Hex/Base64，带 AAD）。
        /// </summary>
        /// <param name="aad">
        /// 附加认证数据的<b>原始字节</b>（非 Hex/Base64 文本）；UTF-8 字面量请用
        /// <see cref="DecryptGcmToString(byte[], string, string)"/>。
        /// 必须与加密侧提供的字节完全相同，否则抛
        /// <see cref="CryptographicException"/>（Tag 校验失败），绝不返回明文；
        /// <c>null</c>／空数组等价于无 AAD，与 <see cref="DecryptGcm(byte[], string)"/> 行为一致。
        /// </param>
        public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad)
        {
            return DecryptGcm(key, ciphertextEncoded, aad, TextFormat.Auto);
        }

        /// <summary>
        /// SM4 GCM 解密（显式指定密文编码，带 AAD）；编码判定语义同
        /// <see cref="DecryptGcm(byte[], string, TextFormat)"/>，AAD 语义同
        /// <see cref="DecryptGcm(byte[], string, byte[])"/>。
        /// 参数顺序为 <c>(key, ciphertext, aad, format)</c>：AAD 在编码枚举之前，
        /// 编码开关属于 flags 组，始终垫底。
        /// </summary>
        public static byte[] DecryptGcm(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (key.Length != 16) throw new ArgumentException("SM4 key must be 16 bytes (128-bit)", nameof(key));
            if (string.IsNullOrEmpty(ciphertextEncoded)) throw new ArgumentNullException(nameof(ciphertextEncoded));

            var data = EncodingUtils.DecodeCiphertext(ciphertextEncoded, ciphertextFormat, IsWellFormedGcmRecord);
            return DecryptGcmBytes(key, data, aad);
        }

        /// <summary>
        /// SM4 GCM 解密（从 Hex 格式输入，无 AAD）。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="DecryptGcmFromHex(byte[], string, byte[])"/> 并传 <c>null</c>。
        /// </remarks>
        public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex)
        {
            return DecryptGcmFromHex(key, ciphertextHex, (byte[]?)null);
        }

        /// <summary>
        /// SM4 GCM 解密（从Hex格式输入，带 AAD）。AAD 语义同
        /// <see cref="DecryptGcm(byte[], string, byte[])" />。
        /// </summary>
        public static byte[] DecryptGcmFromHex(byte[] key, string ciphertextHex, byte[]? aad)
        {
            return DecryptGcm(key, ciphertextHex, aad, TextFormat.Hex);
        }

        /// <summary>
        /// GCM 线格式结构检查：IV(12) + 密文 + Tag(16)。
        /// </summary>
        private static bool IsWellFormedGcmRecord(byte[] data)
        {
            return data.Length >= GcmIvSize + GcmTagSize;
        }

        private static byte[] DecryptGcmBytes(byte[] key, byte[] data, byte[]? aad)
        {
            if (data.Length < GcmIvSize + GcmTagSize)
                throw new ArgumentException("Invalid GCM ciphertext: too short");

            var iv = new byte[GcmIvSize];
            var cipherText = new byte[data.Length - GcmIvSize];
            Buffer.BlockCopy(data, 0, iv, 0, GcmIvSize);
            Buffer.BlockCopy(data, GcmIvSize, cipherText, 0, cipherText.Length);

            // GCM 标签校验失败时 BouncyCastle 抛 InvalidCipherTextException，对外统一包装成
            // CryptographicException（保留 innerException），不泄漏第三方异常类型。
            return WrapCryptoFailure(
                () => GcmProcessCore(false, key, cipherText, iv, aad), GcmAuthFailureMessage);
        }

        /// <summary>
        /// 1.9.2 统一规则 R1：归一化 GCM IV。
        /// 未提供 IV（<c>null</c> 或长度 0）→ 随机 12 字节 IV（<see cref="NewRandomGcmIv"/>）；
        /// 其它非 12 字节长度 → <see cref="ArgumentException"/>。
        /// </summary>
        /// <remarks>
        /// 因为 IV 始终随密文输出（线格式 <c>Hex|Base64(IV[12] ‖ 密文 ‖ Tag[16])</c>），
        /// 「不提供 IV」可以安全地退化为随机 IV；随机 IV 是安全默认，且八种语言对同一入参
        /// 必须给出同一结论。解密侧不经过本方法：IV 从密文前 12 字节解析，恒为 12 字节。
        /// </remarks>
        private static byte[] ResolveGcmIv(byte[]? iv)
        {
            if (iv == null || iv.Length == 0) return NewRandomGcmIv();
            if (iv.Length != GcmIvSize) throw new ArgumentException("GCM IV must be 12 bytes", nameof(iv));
            return iv;
        }

        /// <summary>
        /// 随机生成 12 字节 GCM IV（每次调用独立缓冲区，调用方拥有所有权）。
        /// </summary>
        private static byte[] NewRandomGcmIv()
        {
            var iv = new byte[GcmIvSize];
            Rng.NextBytes(iv);
            return iv;
        }

        /// <summary>
        /// SM4-GCM 加密并返回<b>原始密文字节</b> <c>IV[12] ‖ 密文 ‖ Tag[16]</c>（<b>不编码</b>：
        /// 既不拼 Hex 也不拼 Base64）。
        /// </summary>
        /// <param name="key">16 字节（128 位）SM4 密钥；长度不符抛 <see cref="ArgumentException"/>。</param>
        /// <param name="plaintext">原始明文字节（UTF-8 文本请用 <see cref="EncryptGcmString(byte[], string, bool)"/>）。</param>
        /// <param name="iv">
        /// 12 字节 GCM IV。1.9.2 统一规则 R1：<c>null</c> 或空数组 → 随机 12 字节 IV；
        /// 其它长度抛 <see cref="ArgumentException"/>（消息 "GCM IV must be 12 bytes"）。
        /// 实际使用的 IV 一定是返回值的前 12 字节，因此调用方无需另存 IV。
        /// </param>
        /// <param name="aad">
        /// 附加认证数据的<b>原始字节</b>（非 Hex/Base64 文本）；只参与 Tag 计算，
        /// <b>不进入返回值</b>。<c>null</c>／零长度数组等价于“无 AAD”，语义同
        /// <see cref="EncryptGcm(byte[], byte[], byte[]?, bool)"/>。
        /// </param>
        /// <remarks>
        /// 与 <see cref="EncryptGcm(byte[], byte[], bool)"/> / <see cref="EncryptGcmWithIV(byte[], byte[], byte[], bool)"/>
        /// 的唯一差别是<b>编码</b>：本方法返回字节，它们返回 <c>ToHex</c>/<c>ToBase64</c> 后的文本；
        /// 相同 key/明文/IV/AAD 下，字节完全相同（同一 <see cref="GcmProcessCore"/>，无第二套实现：
        /// 公开的加密入口全部经由本方法再编码）。对齐另外七种语言
        /// <c>encrypt_gcm(key, plaintext, iv=None, ...) -&gt; bytes</c> 的入口形态，
        /// 适合需要把密文当二进制承载（Kafka/Protobuf/文件）而不做文本编码的场景。
        /// </remarks>
        public static byte[] EncryptGcmRaw(byte[] key, byte[] plaintext, byte[]? iv = null, byte[]? aad = null)
        {
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));

            // 1.9.2 统一规则 R1：null / 空数组 → 随机 12 字节 IV，其它长度抛 ArgumentException。
            // 必须在这里归一化：线格式要求「随密文输出的 IV」就是实际参与运算的那个 IV。
            var gcmIv = ResolveGcmIv(iv);

            var sealedBytes = GcmProcessCore(true, key, plaintext, gcmIv, aad);

            // 组合: IV(12) + 密文(含Tag)
            var combined = new byte[gcmIv.Length + sealedBytes.Length];
            Buffer.BlockCopy(gcmIv, 0, combined, 0, gcmIv.Length);
            Buffer.BlockCopy(sealedBytes, 0, combined, gcmIv.Length, sealedBytes.Length);

            return combined;
        }

        /// <summary>
        /// 把 <see cref="EncryptGcmRaw"/> 的原始记录 <c>IV(12) ‖ 密文 ‖ Tag(16)</c> 编码成
        /// Hex 或 Base64。<b>全库唯一的 GCM 编码点</b>：所有公开的 GCM 加密入口都经由它，
        /// 保证「字节路径」与「文本路径」在相同参数下只差编码。
        /// </summary>
        private static string EncodeGcmRecord(byte[] record, bool toBase64)
        {
            return toBase64 ? EncodingUtils.ToBase64(record) : EncodingUtils.ToHex(record);
        }

        /// <summary>
        /// SM4-GCM 单次处理：<paramref name="forEncryption"/> 为 true 时返回 密文‖Tag，
        /// 否则校验 Tag 并把 密文 解成明文。Tag 校验失败抛 BouncyCastle 的
        /// <see cref="InvalidCipherTextException"/>，由调用方按公开契约包装。
        /// </summary>
        /// <remarks>
        /// AAD 为空（<c>null</c> 或零长度）时走不带 associated text 的
        /// <see cref="AeadParameters"/> 构造，与 1.5.x 的历史实现完全一致，
        /// 因此空 AAD 与不带 AAD 的密文逐字节相同。
        /// </remarks>
        private static byte[] GcmProcessCore(bool forEncryption, byte[] key, byte[] input, byte[]? iv, byte[]? aad)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (key.Length != 16) throw new ArgumentException("SM4 key must be 16 bytes (128-bit)", nameof(key));
            if (input == null) throw new ArgumentNullException(nameof(input));

            // 1.9.2 统一规则 R1（全库一致）：未提供 IV（null 或长度 0）→ 随机 12 字节 IV；
            // 其它非 12 字节长度 → ArgumentException。IV 始终随密文输出，线格式不变。
            iv = ResolveGcmIv(iv);

            var cipher = new GcmBlockCipher(new SM4Engine());
            var keyParameter = new KeyParameter(key);
            var parameters = aad == null || aad.Length == 0
                ? new AeadParameters(keyParameter, GcmTagSizeBits, iv)
                : new AeadParameters(keyParameter, GcmTagSizeBits, iv, aad);
            cipher.Init(forEncryption, parameters);

            var output = new byte[cipher.GetOutputSize(input.Length)];
            int len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            len += cipher.DoFinal(output, len);

            var result = new byte[len];
            Buffer.BlockCopy(output, 0, result, 0, len);
            return result;
        }

        /// <summary>
        /// SM4 GCM 加密（字符串输入，无 AAD），默认返回 Hex。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="EncryptGcmString(byte[], string, string, bool)"/> 并传 <c>null</c>。
        /// </remarks>
        public static string EncryptGcmString(byte[] key, string plainText, bool toBase64 = false)
        {
            return EncryptGcmString(key, plainText, (string?)null, toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（字符串输入，UTF-8 AAD），返回 Hex 或 Base64。
        /// </summary>
        /// <param name="aad">
        /// 附加认证数据，按 <b>UTF-8</b> 编码成字节参与 Tag 计算（不是 Hex/Base64 文本）。
        /// 需要原始字节时用 <see cref="EncryptGcmString(byte[], string, byte[], bool)"/>。
        /// <c>null</c>／空串等价于无 AAD，密文与
        /// <see cref="EncryptGcmString(byte[], string, bool)"/> 逐字节相同。
        /// 1.9.0 起形参带 <c>in</c> 修饰（<c>in string?</c>）。重载决议对同参数类型、一按值一
        /// <c>in</c> 的候选优先「按值」那个，于是 <c>EncryptGcmString(key, "abc", null)</c>
        /// 唯一解析到 <see cref="EncryptGcmString(byte[], string, byte[], bool)"/>（= 无 AAD），
        /// 不再 CS0121；<c>string</c> 变量/字面量/表达式仍照旧按值传入，调用点不用写 <c>in</c>，
        /// 编码与 Tag 语义和 1.8.0 完全一致。
        /// </param>
        public static string EncryptGcmString(byte[] key, string plainText, in string? aad, bool toBase64 = false)
        {
            return EncryptGcm(
                key,
                EncodingUtils.Utf8GetBytes(plainText ?? string.Empty),
                aad == null ? null : EncodingUtils.Utf8GetBytes(aad),
                toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（字符串输入 + 原始字节 AAD），返回 Hex 或 Base64。
        /// 用于 AAD 不是 UTF-8 文本（例如二进制上下文）的场景；语义见
        /// <see cref="EncryptGcm(byte[], byte[], byte[]?, bool)"/>。
        /// 1.9.0 起 <paramref name="toBase64"/> 有默认值 <c>false</c>；且第三参是 <c>byte[]?</c>，
        /// 所以 <c>EncryptGcmString(key, "abc", null)</c> 唯一解析到本重载（= 无 AAD）。
        /// </summary>
        public static string EncryptGcmString(byte[] key, string plainText, byte[]? aad, bool toBase64 = false)
        {
            return EncryptGcm(key, EncodingUtils.Utf8GetBytes(plainText ?? string.Empty), aad, toBase64);
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（原始字节 AAD），输入自动检测 Hex/Base64。
        /// </summary>
        public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad)
        {
            return EncodingUtils.Utf8GetString(DecryptGcm(key, ciphertextEncoded, aad));
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（无 AAD），输入自动检测 Hex/Base64。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="DecryptGcmToString(byte[], string, byte[])"/> 并传 <c>null</c>。
        /// </remarks>
        public static string DecryptGcmToString(byte[] key, string ciphertextEncoded)
        {
            return DecryptGcmToString(key, ciphertextEncoded, (byte[]?)null);
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（UTF-8 AAD），输入自动检测 Hex/Base64。
        /// </summary>
        /// <param name="aad">
        /// 附加认证数据，按 <b>UTF-8</b> 编码成字节参与 Tag 校验；与加密侧不一致时抛
        /// <see cref="CryptographicException"/>，绝不返回明文。<c>null</c>／空串等价于无 AAD，
        /// 即 <c>DecryptGcmToString(key, ct, "")</c> 与两参调用等价。
        /// </param>
        /// <remarks>
        /// 1.9.0 的破二义手段：形参带 <c>in</c> 修饰（<c>in string?</c>）。重载决议对同参数类型、
        /// 一按值一 <c>in</c> 的两个候选优先「按值」那个，因此
        /// <c>DecryptGcmToString(key, ct, null)</c> 不再同时匹配两个重载，而是唯一解析到
        /// <see cref="DecryptGcmToString(byte[], string, byte[])"/>（<c>null</c> AAD = 无 AAD）。
        /// 既有调用（<c>"aad"</c> 字面量、<c>string</c> 变量、字符串表达式、<c>(string?)null</c>）
        /// 照旧按值传入，调用点不用写 <c>in</c>，从 1.8.0 的 CS0121 二义变为唯一解析，
        /// 且 UTF-8 编码与 Tag 语义完全不变。
        /// </remarks>
        public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, in string? aad)
        {
            return EncodingUtils.Utf8GetString(
                DecryptGcm(key, ciphertextEncoded, aad == null ? null : EncodingUtils.Utf8GetBytes(aad)));
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（显式密文编码 + 原始字节 AAD）。
        /// </summary>
        public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, byte[]? aad, TextFormat ciphertextFormat)
        {
            return EncodingUtils.Utf8GetString(DecryptGcm(key, ciphertextEncoded, aad, ciphertextFormat));
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（无 AAD，显式指定密文编码）。
        /// </summary>
        /// <remarks>
        /// 委托 <see cref="DecryptGcmToString(byte[], string, byte[], TextFormat)"/> 并传 <c>null</c>；
        /// 编码语义同 <see cref="DecryptGcm(byte[], string, TextFormat)"/>。
        /// </remarks>
        public static string DecryptGcmToString(byte[] key, string ciphertextEncoded, TextFormat ciphertextFormat)
        {
            return DecryptGcmToString(key, ciphertextEncoded, (byte[]?)null, ciphertextFormat);
        }

        // ------------------------------------------------------------------
        // 1.9.3：Hex 字符串密钥（keyHex）一步到位入口
        // ------------------------------------------------------------------
        // 与另外七种语言同名同义：Go EncryptGcmString(keyHex string, plain string) /
        // DecryptGcmString(keyHex, cipherHex)，Java encrypt(String key, String plaintext) /
        // decrypt(String key, String ciphertext)。调用方直接给 32 位十六进制密钥，
        // 不必先 ParseHexKey 自己转 byte[]。
        // 实现一律「解析 keyHex → 委托既有 byte[] 重载」，不复制任何加密/解密逻辑；
        // 既有 byte[] 重载的签名与行为保持不变（1.9.3 不引入行为变更）。
        // 重载二义性：本组首形参是 string，既有重载首形参是 byte[]，两者不可能同时适用，
        // 因此裸 null 写法（EncryptGcmString(keyHex, plain, null)）不会 CS0121，
        // 第三参也没有 byte[]? 与 string? 并存的候选，直接按值匹配 string? 即可。

        private const int Sm4KeyByteLength = 16;

        /// <summary>密钥 Hex 期望文案（<see cref="ArgumentException"/> 消息里必须能一眼看出长度）。</summary>
        private const string KeyHexExpectation = "密钥必须是 32 个十六进制字符（16 字节）";

        /// <summary>CBC IV Hex 期望文案。</summary>
        private const string IvHexExpectation = "IV 必须是 32 个十六进制字符（16 字节）";

        /// <summary>
        /// 解析固定长度的 Hex 文本（16 字节密钥 / 16 字节 CBC IV）。
        /// </summary>
        /// <param name="hex">Hex 文本；允许首尾空白与 <c>0x</c> 前缀（与 <see cref="ParseHexKey"/> 的解析口径一致）。</param>
        /// <param name="expectedBytes">期望字节数（16）。</param>
        /// <param name="expectation">人类可读的期望，即 <see cref="KeyHexExpectation"/> 或 <see cref="IvHexExpectation"/>。</param>
        /// <param name="paramName">出错的形参名。</param>
        /// <remarks>
        /// 空值、非法 Hex、奇数长度、长度不符<b>统一</b>抛带形参名的 <see cref="ArgumentException"/>，
        /// 不把底层 <see cref="FormatException"/> 泄漏给调用方：本组便利入口的参数契约只有一条
        /// 「参数错 → <see cref="ArgumentException"/>」。
        /// </remarks>
        private static byte[] ParseFixedHex(string? hex, int expectedBytes, string expectation, string paramName)
        {
            if (string.IsNullOrWhiteSpace(hex))
                throw new ArgumentException(expectation + "；" + paramName + " 不能为空", paramName);

            if (!EncodingUtils.TryFromHex(hex, out var bytes) || bytes.Length != expectedBytes)
                throw new ArgumentException(
                    expectation + "；" + paramName + " 不是合法的 " + (expectedBytes * 2) + " 位十六进制文本",
                    paramName);

            return bytes;
        }

        /// <summary>
        /// SM4 GCM 加密（<b>Hex 字符串密钥</b> + 字符串明文，无 AAD），默认返回 Hex。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>。
        /// <c>null</c>／空串、非 Hex 文本或长度不是 16 字节 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="plainText">明文，按 UTF-8 编码后加密。</param>
        /// <param name="toBase64"><c>true</c> 返回 Base64，<c>false</c>（默认）返回 Hex。</param>
        /// <remarks>
        /// 委托 <see cref="EncryptGcmString(byte[], string, bool)"/>：本方法只做
        /// <c>keyHex → byte[16]</c> 的解析，不含任何加密逻辑。
        /// </remarks>
        public static string EncryptGcmString(string keyHex, string plainText, bool toBase64 = false)
        {
            return EncryptGcmString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), plainText, toBase64);
        }

        /// <summary>
        /// SM4 GCM 加密（<b>Hex 字符串密钥</b> + 字符串明文 + UTF-8 AAD），默认返回 Hex。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="plainText">明文，按 UTF-8 编码后加密。</param>
        /// <param name="aad">
        /// 附加认证数据，按 <b>UTF-8</b> 编码成字节参与 Tag 计算（不是 Hex/Base64 文本）；
        /// <c>null</c>／空串等价于无 AAD。语义同 <see cref="EncryptGcmString(byte[], string, in string?, bool)"/>。
        /// </param>
        /// <param name="toBase64"><c>true</c> 返回 Base64，<c>false</c>（默认）返回 Hex。</param>
        /// <remarks>
        /// 委托 <see cref="EncryptGcmString(byte[], string, in string?, bool)"/>：只解析 keyHex。
        /// 首形参是 <c>string</c>，与首形参为 <c>byte[]</c> 的同名重载不可能同时适用，
        /// 故 <c>EncryptGcmString(keyHex, plain, null)</c> 唯一解析到本重载（= 无 AAD）。
        /// </remarks>
        public static string EncryptGcmString(string keyHex, string plainText, string? aad, bool toBase64 = false)
        {
            return EncryptGcmString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), plainText, aad, toBase64);
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（<b>Hex 字符串密钥</b>，无 AAD），输入自动检测 Hex/Base64。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="ciphertextEncoded">密文文本，自动检测 Hex/Base64（线格式 IV[12] ‖ 密文 ‖ Tag[16]）。</param>
        /// <remarks>
        /// 委托 <see cref="DecryptGcmToString(byte[], string)"/>：只解析 keyHex，Tag 校验等逻辑全部复用。
        /// </remarks>
        public static string DecryptGcmToString(string keyHex, string ciphertextEncoded)
        {
            return DecryptGcmToString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), ciphertextEncoded);
        }

        /// <summary>
        /// SM4 GCM 解密返回字符串（<b>Hex 字符串密钥</b> + UTF-8 AAD），输入自动检测 Hex/Base64。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="ciphertextEncoded">密文文本，自动检测 Hex/Base64。</param>
        /// <param name="aad">
        /// 附加认证数据，按 <b>UTF-8</b> 编码成字节参与 Tag 校验；与加密侧不一致时抛
        /// <see cref="CryptographicException"/>，绝不返回明文。<c>null</c>／空串等价于无 AAD。
        /// </param>
        /// <remarks>
        /// 委托 <see cref="DecryptGcmToString(byte[], string, in string?)"/>：只解析 keyHex。
        /// 首形参是 <c>string</c>，不会与首形参为 <c>byte[]</c> 的重载争抢裸 <c>null</c>，无 CS0121 风险。
        /// </remarks>
        public static string DecryptGcmToString(string keyHex, string ciphertextEncoded, string? aad)
        {
            return DecryptGcmToString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), ciphertextEncoded, aad);
        }

        // ------------------------------------------------------------------
        // SM4-CBC / SM4-ECB（已弃用，仅兼容老系统；新项目必须使用 SM4-GCM）
        // 线格式见 userdoc/sm4-cbc-ecb-spec.md：
        //   CBC -> Hex(IV[16] || 密文)
        //   ECB -> Hex(密文)
        // 填充固定 PKCS#7，块长 16；明文长度为 16 的整数倍时追加整块 0x10*16，
        // 空明文产生恰好一个填充块。
        // 编码路径只有 Hex 一条（与另外 7 种语言一致）；Base64 只存在于 SM4-GCM。
        // ------------------------------------------------------------------

        private const int BlockSize = 16;
        private const int IvSize = 16;

        private const string CbcEcbObsoleteMessage =
            "SM4-CBC/ECB 无完整性保护（无 MAC/认证标签），CBC 还存在填充预言与块重排风险，仅用于兼容已固化该报文格式的老系统；" +
            "新项目必须使用 SM4-GCM（EncryptGcm*）。" +
            "No integrity protection; legacy interop only; new projects must use SM4-GCM (EncryptGcm*).";

        /// <summary>
        /// SM4-CBC 加密（随机 16 字节 IV），返回 Hex(IV[16] + 密文)。
        /// 编码路径只有 Hex 一条（与另外 7 种语言一致）；Base64 只存在于 SM4-GCM。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbc(byte[] key, byte[] plaintext)
        {
            ValidateSm4Key(key);
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));

            var iv = new byte[IvSize];
            Rng.NextBytes(iv);

            return EncodingUtils.ToHex(CbcEncryptCore(key, iv, plaintext));
        }

        /// <summary>
        /// SM4-CBC 加密（指定 IV），返回 Hex(IV[16] + 密文)。
        /// <paramref name="iv"/> 必须非 null 且恰好 16 字节，否则抛 <see cref="ArgumentException"/>。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbc(byte[] key, byte[] plaintext, byte[] iv)
        {
            ValidateSm4Key(key);
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            if (iv == null || iv.Length != IvSize)
                throw new ArgumentException("SM4-CBC IV must be 16 bytes", nameof(iv));

            var actualIv = new byte[IvSize];
            Buffer.BlockCopy(iv, 0, actualIv, 0, IvSize);

            return EncodingUtils.ToHex(CbcEncryptCore(key, actualIv, plaintext));
        }

        /// <summary>
        /// SM4-CBC 加密（指定 IV），返回 Hex(IV[16] + 密文)；与
        /// <see cref="EncryptCbc(byte[], byte[], byte[])"/> 等价。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbcHex(byte[] key, byte[] plaintext, byte[] iv)
        {
            return EncryptCbc(key, plaintext, iv);
        }

        /// <summary>
        /// SM4-CBC 加密（UTF-8 字符串明文，随机 IV），返回 Hex(IV[16] + 密文)。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbcString(byte[] key, string plainText)
        {
            return EncryptCbc(key, EncodingUtils.Utf8GetBytes(plainText ?? string.Empty));
        }

        /// <summary>
        /// SM4-CBC 解密，输入为 Hex(IV[16] + 密文)。非法/奇数长度 Hex 或结构不符抛
        /// <see cref="ArgumentException"/>；填充非法时抛
        /// <see cref="System.Security.Cryptography.CryptographicException"/>（inner 为
        /// BouncyCastle 的 <see cref="InvalidCipherTextException"/>），绝不返回未去填充的数据。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static byte[] DecryptCbc(byte[] key, string ciphertextHex)
        {
            ValidateSm4Key(key);

            var data = DecodeHexRecord(ciphertextHex, nameof(ciphertextHex));
            if (data.Length < IvSize + BlockSize || (data.Length - IvSize) % BlockSize != 0)
                throw new ArgumentException(
                    "Invalid SM4-CBC ciphertext: expected a 16-byte IV followed by a non-empty multiple of 16 bytes",
                    nameof(ciphertextHex));

            var iv = new byte[IvSize];
            var cipherText = new byte[data.Length - IvSize];
            Buffer.BlockCopy(data, 0, iv, 0, IvSize);
            Buffer.BlockCopy(data, IvSize, cipherText, 0, cipherText.Length);

            return WrapCryptoFailure(() => CbcDecryptCore(key, iv, cipherText), PaddingFailureMessage);
        }

        /// <summary>
        /// SM4-CBC 解密并返回 UTF-8 字符串，输入为 Hex(IV[16] + 密文)。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string DecryptCbcToString(byte[] key, string ciphertextHex)
        {
            return EncodingUtils.Utf8GetString(DecryptCbc(key, ciphertextHex));
        }

        /// <summary>
        /// SM4-ECB 加密，返回 Hex(密文)；确定性输出（同一 key+明文 → 同一密文）。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptEcb(byte[] key, byte[] plaintext)
        {
            ValidateSm4Key(key);
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));

            return EncodingUtils.ToHex(EcbEncryptCore(key, plaintext));
        }

        /// <summary>
        /// SM4-ECB 加密，返回 Hex(密文)；与 <see cref="EncryptEcb(byte[], byte[])"/> 等价。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptEcbHex(byte[] key, byte[] plaintext)
        {
            return EncryptEcb(key, plaintext);
        }

        /// <summary>
        /// SM4-ECB 加密（UTF-8 字符串明文），返回 Hex(密文)。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptEcbString(byte[] key, string plainText)
        {
            return EncryptEcb(key, EncodingUtils.Utf8GetBytes(plainText ?? string.Empty));
        }

        /// <summary>
        /// SM4-ECB 解密，输入为 Hex(密文)。非法/奇数长度 Hex 或长度不是 16 的非零倍数抛
        /// <see cref="ArgumentException"/>；填充非法时抛
        /// <see cref="System.Security.Cryptography.CryptographicException"/>（inner 为
        /// BouncyCastle 的 <see cref="InvalidCipherTextException"/>），绝不返回未去填充的数据。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static byte[] DecryptEcb(byte[] key, string ciphertextHex)
        {
            ValidateSm4Key(key);

            var cipherText = DecodeHexRecord(ciphertextHex, nameof(ciphertextHex));
            if (cipherText.Length == 0 || cipherText.Length % BlockSize != 0)
                throw new ArgumentException(
                    "Invalid SM4-ECB ciphertext: length must be a non-zero multiple of 16 bytes",
                    nameof(ciphertextHex));

            return WrapCryptoFailure(() => EcbDecryptCore(key, cipherText), PaddingFailureMessage);
        }

        /// <summary>
        /// SM4-ECB 解密并返回 UTF-8 字符串，输入为 Hex(密文)。
        /// </summary>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string DecryptEcbToString(byte[] key, string ciphertextHex)
        {
            return EncodingUtils.Utf8GetString(DecryptEcb(key, ciphertextHex));
        }

        // ------------------------------------------------------------------
        // 1.9.3：CBC / ECB 的 Hex 字符串密钥（keyHex）入口
        // ------------------------------------------------------------------
        // 与上面的 SM4-GCM 字符串密钥组同一手法：只把 keyHex（CBC 还需要 ivHex）解析成
        // byte[16]，随后委托既有 byte[] 重载；不复制任何加密/解密逻辑，也不碰线格式
        // （CBC -> Hex(IV[16] ‖ 密文)，ECB -> Hex(密文)）。
        // 弃用口径与既有 byte[] 入口完全一致：本组每个成员都带 [Obsolete(CbcEcbObsoleteMessage)]，
        // 否则调用方会误以为「新入口」=「推荐用法」。
        // 重载二义性：本组首形参是 string，既有重载首形参是 byte[]，两者不可能同时适用。

        /// <summary>
        /// SM4-CBC 加密（<b>Hex 字符串密钥</b> + 字符串明文，随机 IV），返回 Hex(IV[16] + 密文)。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>。
        /// <c>null</c>／空串、非 Hex 文本或长度不是 16 字节 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="plainText">明文，按 UTF-8 编码后加密；<c>null</c> 等价于空串（与既有 byte[] 入口一致）。</param>
        /// <remarks>
        /// 委托 <see cref="EncryptCbcString(byte[], string)"/>：本方法只做
        /// <c>keyHex → byte[16]</c> 的解析，不含任何加密逻辑；随机 IV 由被委托的重载生成并前置到线格式。
        /// 与既有 CBC 入口一样<b>无完整性保护</b>（见 <see cref="ObsoleteAttribute"/>），仅用于兼容老系统。
        /// </remarks>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbcString(string keyHex, string plainText)
        {
            return EncryptCbcString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), plainText);
        }

        /// <summary>
        /// SM4-CBC 加密（<b>Hex 字符串密钥</b> + 字符串明文 + <b>Hex 字符串 IV</b>），
        /// 返回 Hex(IV[16] + 密文)。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="plainText">明文，按 UTF-8 编码后加密；<c>null</c> 等价于空串。</param>
        /// <param name="ivHex">
        /// CBC IV 的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 IV）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// 显式固定 IV 只适用于复现旧报文/测试向量，生产侧随机 IV 请用
        /// <see cref="EncryptCbcString(string, string)"/>。
        /// </param>
        /// <remarks>
        /// 委托 <see cref="EncryptCbc(byte[], byte[], byte[])"/>：只解析 keyHex 与 ivHex，
        /// 线格式（IV 前置）与 PKCS#7 填充全部由被委托的重载决定，本方法不拼任何 Hex。
        /// 与既有 CBC 入口一样<b>无完整性保护</b>，仅用于兼容老系统。
        /// </remarks>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptCbcString(string keyHex, string plainText, string ivHex)
        {
            return EncryptCbc(
                ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)),
                EncodingUtils.Utf8GetBytes(plainText ?? string.Empty),
                ParseFixedHex(ivHex, IvSize, IvHexExpectation, nameof(ivHex)));
        }

        /// <summary>
        /// SM4-CBC 解密返回字符串（<b>Hex 字符串密钥</b>），输入为 Hex(IV[16] + 密文)。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="ciphertextHex">密文文本，Hex(IV[16] ‖ 密文)；不接受 Base64（CBC/ECB 只有 Hex 一条路径）。</param>
        /// <remarks>
        /// 委托 <see cref="DecryptCbcToString(byte[], string)"/>：只解析 keyHex，
        /// 记录结构校验、PKCS#7 去填充与异常包装全部复用既有实现。
        /// </remarks>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string DecryptCbcToString(string keyHex, string ciphertextHex)
        {
            return DecryptCbcToString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), ciphertextHex);
        }

        /// <summary>
        /// SM4-ECB 加密（<b>Hex 字符串密钥</b> + 字符串明文），返回 Hex(密文)。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="plainText">明文，按 UTF-8 编码后加密；<c>null</c> 等价于空串。</param>
        /// <remarks>
        /// 委托 <see cref="EncryptEcbString(byte[], string)"/>：只解析 keyHex，不含加密逻辑。
        /// ECB 是确定性输出且<b>无完整性保护</b>、同明文同密文，仅用于兼容老系统。
        /// </remarks>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string EncryptEcbString(string keyHex, string plainText)
        {
            return EncryptEcbString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), plainText);
        }

        /// <summary>
        /// SM4-ECB 解密返回字符串（<b>Hex 字符串密钥</b>），输入为 Hex(密文)。
        /// </summary>
        /// <param name="keyHex">
        /// 密钥的十六进制文本：<b>必须是 32 个十六进制字符（16 字节 SM4 密钥）</b>；
        /// <c>null</c>／空串、非 Hex 或长度不符 → <see cref="ArgumentException"/>。
        /// </param>
        /// <param name="ciphertextHex">密文文本，Hex(密文)；不接受 Base64（CBC/ECB 只有 Hex 一条路径）。</param>
        /// <remarks>
        /// 委托 <see cref="DecryptEcbToString(byte[], string)"/>：只解析 keyHex，
        /// 长度校验、PKCS#7 去填充与异常包装全部复用既有实现。
        /// </remarks>
        [Obsolete(CbcEcbObsoleteMessage)]
        public static string DecryptEcbToString(string keyHex, string ciphertextHex)
        {
            return DecryptEcbToString(ParseFixedHex(keyHex, Sm4KeyByteLength, KeyHexExpectation, nameof(keyHex)), ciphertextHex);
        }

        // ------------------- 内部实现（CBC/ECB） -------------------

        private static void ValidateSm4Key(byte[] key)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            if (key.Length != 16)
                throw new ArgumentException("SM4 key must be 16 bytes (128-bit)", nameof(key));
        }

        private const string PaddingFailureMessage = "Invalid SM4 PKCS#7 padding";
        private const string GcmAuthFailureMessage = "Invalid SM4-GCM authentication tag";

        /// <summary>
        /// 严格 Hex 解码（CBC/ECB 只认 Hex，不做 Base64 兜底）：空输入抛
        /// <see cref="ArgumentNullException"/>，非法 Hex、奇数长度或空记录抛
        /// <see cref="ArgumentException"/>。
        /// </summary>
        private static byte[] DecodeHexRecord(string ciphertextHex, string paramName)
        {
            if (string.IsNullOrEmpty(ciphertextHex))
                throw new ArgumentNullException(paramName);

            if (!EncodingUtils.TryFromHex(ciphertextHex, out var data) || data.Length == 0)
                throw new ArgumentException(
                    "Ciphertext must be a non-empty, even-length Hex string (Base64 is not accepted for SM4-CBC/ECB)",
                    paramName);

            return data;
        }

        /// <summary>
        /// 把 BouncyCastle 的 <see cref="InvalidCipherTextException"/> 包装成
        /// <see cref="System.Security.Cryptography.CryptographicException"/>（保留 innerException）。
        /// 1.5.0 契约规定 C# 只暴露 ArgumentException / CryptographicException /
        /// SM2AuthenticationException，第三方异常不得泄漏给调用方。
        /// </summary>
        private static T WrapCryptoFailure<T>(Func<T> operation, string message)
        {
            try
            {
                return operation();
            }
            catch (InvalidCipherTextException ex)
            {
                throw new CryptographicException(message, ex);
            }
        }

        /// <summary>
        /// PKCS#7 填充：块长 16，明文长度为 16 的整数倍时追加整块 0x10*16，空明文产生一个填充块。
        /// </summary>
        private static byte[] AddPkcs7Padding(byte[] data)
        {
            int pad = BlockSize - (data.Length % BlockSize);
            var padded = new byte[data.Length + pad];
            Buffer.BlockCopy(data, 0, padded, 0, data.Length);
            for (int i = data.Length; i < padded.Length; i++)
                padded[i] = (byte)pad;
            return padded;
        }

        /// <summary>
        /// PKCS#7 去填充：末字节 p 必须满足 1 ≤ p ≤ 16 且末尾 p 个字节全为 p；
        /// 按固定 16 字节全量比较（不做提前返回），避免把填充检查变成可计时的预言。
        /// 校验失败抛 <see cref="InvalidCipherTextException"/>（内部异常），由公开 API 通过
        /// <see cref="WrapCryptoFailure{T}"/> 包装成
        /// <see cref="System.Security.Cryptography.CryptographicException"/>，不返回任何数据。
        /// </summary>
        private static byte[] RemovePkcs7Padding(byte[] padded)
        {
            if (padded.Length == 0 || padded.Length % BlockSize != 0)
                throw new InvalidCipherTextException(
                    "Invalid SM4-CBC/ECB plaintext: length is not a multiple of 16 bytes");

            int last = padded.Length - 1;
            int pad = padded[last];

            // 负数表示 p 越界（p<1 或 p>16）；循环中的正数/非零表示填充字节不一致。
            int bad = ((pad - 1) | (BlockSize - pad)) >> 31;

            for (int i = 0; i < BlockSize; i++)
            {
                // i < pad 时 mask = -1，否则 mask = 0；不产生数据相关的分支。
                int mask = (i - pad) >> 31;
                bad |= (padded[last - i] ^ pad) & mask;
            }

            if (bad != 0)
                throw new InvalidCipherTextException("Invalid PKCS#7 padding");

            var result = new byte[padded.Length - pad];
            Buffer.BlockCopy(padded, 0, result, 0, result.Length);
            return result;
        }

        private static byte[] EcbEncryptCore(byte[] key, byte[] plaintext)
        {
            var padded = AddPkcs7Padding(plaintext);
            var engine = new SM4Engine();
            engine.Init(true, new KeyParameter(key));

            var output = new byte[padded.Length];
            for (int offset = 0; offset < padded.Length; offset += BlockSize)
                engine.ProcessBlock(padded, offset, output, offset);
            return output;
        }

        private static byte[] EcbDecryptCore(byte[] key, byte[] cipherText)
        {
            var engine = new SM4Engine();
            engine.Init(false, new KeyParameter(key));

            var output = new byte[cipherText.Length];
            for (int offset = 0; offset < cipherText.Length; offset += BlockSize)
                engine.ProcessBlock(cipherText, offset, output, offset);

            return RemovePkcs7Padding(output);
        }

        /// <summary>
        /// CBC 加密，返回 IV(16) 前置的完整字节串。
        /// </summary>
        private static byte[] CbcEncryptCore(byte[] key, byte[] iv, byte[] plaintext)
        {
            var padded = AddPkcs7Padding(plaintext);
            var engine = new SM4Engine();
            engine.Init(true, new KeyParameter(key));

            var cipherText = new byte[padded.Length];
            var previous = new byte[BlockSize];
            Buffer.BlockCopy(iv, 0, previous, 0, BlockSize);
            var block = new byte[BlockSize];

            for (int offset = 0; offset < padded.Length; offset += BlockSize)
            {
                for (int i = 0; i < BlockSize; i++)
                    block[i] = (byte)(padded[offset + i] ^ previous[i]);

                engine.ProcessBlock(block, 0, cipherText, offset);
                Buffer.BlockCopy(cipherText, offset, previous, 0, BlockSize);
            }

            var combined = new byte[IvSize + cipherText.Length];
            Buffer.BlockCopy(iv, 0, combined, 0, IvSize);
            Buffer.BlockCopy(cipherText, 0, combined, IvSize, cipherText.Length);
            return combined;
        }

        private static byte[] CbcDecryptCore(byte[] key, byte[] iv, byte[] cipherText)
        {
            var engine = new SM4Engine();
            engine.Init(false, new KeyParameter(key));

            var output = new byte[cipherText.Length];
            var previous = new byte[BlockSize];
            Buffer.BlockCopy(iv, 0, previous, 0, BlockSize);
            var block = new byte[BlockSize];

            for (int offset = 0; offset < cipherText.Length; offset += BlockSize)
            {
                engine.ProcessBlock(cipherText, offset, output, offset);
                for (int i = 0; i < BlockSize; i++)
                    output[offset + i] = (byte)(output[offset + i] ^ previous[i]);
                Buffer.BlockCopy(cipherText, offset, block, 0, BlockSize);
                Buffer.BlockCopy(block, 0, previous, 0, BlockSize);
            }

            return RemovePkcs7Padding(output);
        }
    }
}