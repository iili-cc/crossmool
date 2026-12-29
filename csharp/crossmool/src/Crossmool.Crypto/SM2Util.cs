using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Crossmool.Crypto
{
    public static class SM2Util
    {
        private static readonly ECDomainParameters Sm2Domain;
        private static readonly SecureRandom Rng = new SecureRandom();
        private static readonly byte[] UserId = Encoding.UTF8.GetBytes("1234567812345678");

        /// <summary>
        /// Largest private scalar accepted on import: 1 &lt;= d &lt;= n-2. The bound is not
        /// cosmetic — SM2 signing needs the inverse of (1 + d) mod n, and d = n-1 makes
        /// (1 + d) ≡ 0 mod n, so a key with d = n-1 can never sign. It is refused here with a
        /// typed error instead of surfacing later as "BigInteger not invertible" from the signer.
        /// </summary>
        private static readonly BigInteger MaxPrivateScalar;

        static SM2Util()
        {
            var curve = GMNamedCurves.GetByName("sm2p256v1");
            Sm2Domain = new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());
            MaxPrivateScalar = Sm2Domain.N.Subtract(BigInteger.Two);
        }

        #region Key Conversion Helpers

        private static ECPublicKeyParameters ParsePublicKey(byte[] keyBytes)
        {
            if (keyBytes == null || keyBytes.Length == 0)
                throw new InvalidSM2PublicKeyException("SM2 public key bytes cannot be empty");

            // DER / X.509 SubjectPublicKeyInfo. Dispatch is by structure (0x30 SEQUENCE tag),
            // never by a heuristic on the payload bytes.
            if (keyBytes[0] == 0x30)
            {
                try
                {
                    var info = SubjectPublicKeyInfo.GetInstance(keyBytes);
                    if (PublicKeyFactory.CreateKey(info) is not ECPublicKeyParameters key)
                    {
                        throw new InvalidSM2PublicKeyException(
                            $"SM2 public key DER does not contain an EC public key (length={keyBytes.Length} bytes)");
                    }
                    return key;
                }
                catch (InvalidSM2PublicKeyException)
                {
                    throw;
                }
                catch (Exception ex) when (IsKeyEncodingFailure(ex))
                {
                    throw new InvalidSM2PublicKeyException(
                        $"Cannot parse DER/X.509 SM2 public key (length={keyBytes.Length} bytes): {ex.Message}", ex);
                }
            }

            // Raw SEC1 point: 65-byte uncompressed (0x04 || X || Y) or 33-byte compressed.
            // A bare 64-byte X || Y record (no 0x04 prefix) is also accepted: it is the format
            // other crossmool languages emit for a "raw" public key, and rejecting it here would
            // turn a pure encoding difference into an interop failure.
            if (keyBytes.Length == 64)
            {
                var prefixed = new byte[65];
                prefixed[0] = 0x04;
                Buffer.BlockCopy(keyBytes, 0, prefixed, 1, 64);
                keyBytes = prefixed;
            }

            try
            {
                var pubPoint = Sm2Domain.Curve.DecodePoint(keyBytes);
                return new ECPublicKeyParameters(pubPoint, Sm2Domain);
            }
            catch (Exception ex) when (IsKeyEncodingFailure(ex) || ex is InvalidOperationException)
            {
                throw new InvalidSM2PublicKeyException(
                    $"Cannot parse raw SM2 public key (length={keyBytes.Length} bytes, first byte=0x{keyBytes[0]:x2}): {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Encoding-level failures that mean "this input is not a key we can read". Fatal
        /// runtime failures (OutOfMemoryException, StackOverflowException, ...) are never
        /// swallowed by this predicate.
        /// </summary>
        private static bool IsKeyEncodingFailure(Exception ex)
        {
            return ex is ArgumentException
                || ex is FormatException
                || ex is InvalidCastException
                || ex is DecoderFallbackException
                || ex is CryptographicException
                || ex is IOException
                || ex is Org.BouncyCastle.Security.SecurityUtilityException;
        }

        private static ECPrivateKeyParameters ParsePrivateKey(byte[] keyBytes)
        {
            if (keyBytes == null || keyBytes.Length == 0)
                throw new ArgumentException("Private key bytes cannot be empty");

            // Raw 32-byte scalar. Length wins over the first byte so that a valid scalar
            // whose leading byte happens to be 0x30 is still accepted.
            if (keyBytes.Length == 32)
            {
                return CreatePrivateKey(new BigInteger(1, keyBytes), keyBytes.Length);
            }

            // DER / PKCS#8 encoded private key.
            if (keyBytes[0] == 0x30)
            {
                try
                {
                    var info = PrivateKeyInfo.GetInstance(keyBytes);
                    if (PrivateKeyFactory.CreateKey(info) is not ECPrivateKeyParameters key)
                    {
                        throw new InvalidSM2PrivateKeyException(
                            $"SM2 private key DER does not contain an EC private key (length={keyBytes.Length} bytes)");
                    }
                    return CreatePrivateKey(key.D, keyBytes.Length);
                }
                catch (InvalidSM2PrivateKeyException)
                {
                    throw;
                }
                catch (Exception ex) when (IsKeyEncodingFailure(ex))
                {
                    throw new InvalidSM2PrivateKeyException(
                        $"Cannot parse DER/PKCS#8 SM2 private key (length={keyBytes.Length} bytes): {ex.Message}", ex);
                }
            }

            // Anything else (e.g. a truncated scalar) is rejected instead of being
            // silently left-padded to 32 bytes: padding hides malformed key material.
            throw new InvalidSM2PrivateKeyException(
                $"Invalid SM2 private key encoding: expected a 32-byte scalar or a DER/PKCS#8 structure, got {keyBytes.Length} bytes");
        }

        /// <summary>
        /// Validates the private scalar range (1 &lt;= d &lt;= n-2) and builds the key.
        /// Never includes key material in the exception message.
        /// </summary>
        private static ECPrivateKeyParameters CreatePrivateKey(BigInteger d, int encodedLength)
        {
            if (d.SignValue <= 0 || d.CompareTo(MaxPrivateScalar) > 0)
            {
                throw new InvalidSM2PrivateKeyException(
                    $"Invalid SM2 private key scalar: must satisfy 1 <= d <= n-2 (encoded length={encodedLength} bytes)");
            }

            return new ECPrivateKeyParameters(d, Sm2Domain);
        }

        #endregion

        #region Encrypt

        public static byte[] encrypt(byte[] publicKeyBytes, byte[] originalTextBytes)
        {
            if (originalTextBytes == null) throw new ArgumentNullException(nameof(originalTextBytes));
            if (publicKeyBytes == null) throw new ArgumentNullException(nameof(publicKeyBytes));
            // 1.5.0 contract shared by every language: SM2 never encrypts an empty plaintext
            // (an empty message produces no authenticated payload, only overhead).
            if (originalTextBytes.Length == 0)
                throw new ArgumentException("plaintext must not be empty", nameof(originalTextBytes));

            var pubKey = ParsePublicKey(publicKeyBytes);
            var engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            engine.Init(true, new ParametersWithRandom(pubKey, Rng));
            return engine.ProcessBlock(originalTextBytes, 0, originalTextBytes.Length);
        }

        public static string encrypt(string publicKeyString, string originalText, bool toBase64 = false)
        {
            if (string.IsNullOrEmpty(originalText))
                throw new ArgumentException("plaintext must not be empty", nameof(originalText));
            var input = EncodingUtils.Utf8GetBytes(originalText);
            var pubBytes = EncodingUtils.ParseBase64OrHex(publicKeyString);
            var output = encrypt(pubBytes, input);
            return toBase64 ? EncodingUtils.ToBase64(output) : EncodingUtils.ToHex(output);
        }

        public static string encryptToHex(string publicKeyString, string originalText)
        {
            return encrypt(publicKeyString, originalText, false);
        }

        public static string encryptToBase64(string publicKeyString, string originalText)
        {
            return encrypt(publicKeyString, originalText, true);
        }

        #endregion

        #region Decrypt

        public static byte[] decrypt(byte[] privateKeyBytes, byte[] encryptedTextBytes)
        {
            if (encryptedTextBytes == null) throw new ArgumentNullException(nameof(encryptedTextBytes));
            if (privateKeyBytes == null) throw new ArgumentNullException(nameof(privateKeyBytes));

            var privKey = ParsePrivateKey(privateKeyBytes);
            var engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            engine.Init(false, privKey);

            // The engine signals every tamper/integrity failure (bad point, C3 mismatch, wrong
            // length) with BouncyCastle's InvalidCipherTextException. That type must not reach
            // the caller: it exposes our dependency and callers cannot catch it without taking
            // a BouncyCastle reference. Same rule as SM4 CBC/ECB padding and GCM tag failures.
            try
            {
                return engine.ProcessBlock(encryptedTextBytes, 0, encryptedTextBytes.Length);
            }
            catch (InvalidCipherTextException ex)
            {
                throw new SM2AuthenticationException(
                    "SM2 decrypt failed: invalid ciphertext or wrong key", ex);
            }
            catch (CryptoException ex)
            {
                throw new SM2AuthenticationException(
                    "SM2 decrypt failed: invalid ciphertext or wrong key", ex);
            }
        }

        public static string decrypt(string privateKeyString, string encryptedText)
        {
            return decrypt(privateKeyString, encryptedText, TextFormat.Auto);
        }

        /// <summary>
        /// Decrypt an SM2 C1C3C2 ciphertext held in a text record.
        /// </summary>
        /// <param name="privateKeyString">Private key as Hex or Base64.</param>
        /// <param name="encryptedText">Ciphertext text: Hex or Base64.</param>
        /// <param name="ciphertextFormat">
        /// Encoding of <paramref name="encryptedText"/>. <see cref="TextFormat.Auto"/> detects it
        /// from the record structure (see <see cref="TextFormat"/> for the exact rules); an
        /// explicit <see cref="TextFormat.Hex"/> / <see cref="TextFormat.Base64"/> never falls
        /// back to the other encoding and fails with <see cref="FormatException"/> on a mismatch.
        /// </param>
        public static string decrypt(string privateKeyString, string encryptedText, TextFormat ciphertextFormat)
        {
            var cipherBytes = EncodingUtils.DecodeCiphertext(encryptedText, ciphertextFormat, IsWellFormedCiphertext);
            var privBytes = EncodingUtils.ParseBase64OrHex(privateKeyString);
            var plain = decrypt(privBytes, cipherBytes);
            return EncodingUtils.Utf8GetString(plain);
        }

        public static string decryptFromHex(string privateKeyString, string encryptedTextHex)
        {
            var cipherBytes = EncodingUtils.DecodeCiphertext(encryptedTextHex, TextFormat.Hex);
            var privBytes = EncodingUtils.ParseBase64OrHex(privateKeyString);
            var plain = decrypt(privBytes, cipherBytes);
            return EncodingUtils.Utf8GetString(plain);
        }

        #endregion

        #region Sign

        public static byte[] sign(byte[] privateKeyBytes, byte[] messageBytes)
        {
            if (messageBytes == null) throw new ArgumentNullException(nameof(messageBytes));
            if (privateKeyBytes == null) throw new ArgumentNullException(nameof(privateKeyBytes));

            var privKey = ParsePrivateKey(privateKeyBytes);
            var signer = new SM2Signer();
            var parameters = new ParametersWithID(privKey, UserId);
            signer.Init(true, parameters);
            signer.BlockUpdate(messageBytes, 0, messageBytes.Length);
            return signer.GenerateSignature();
        }

        public static string sign(string privateKeyString, string message, bool toBase64 = false)
        {
            var messageBytes = EncodingUtils.Utf8GetBytes(message ?? string.Empty);
            var privBytes = EncodingUtils.ParseBase64OrHex(privateKeyString);
            var signature = sign(privBytes, messageBytes);
            return toBase64 ? EncodingUtils.ToBase64(signature) : EncodingUtils.ToHex(signature);
        }

        public static string signToHex(string privateKeyString, string message)
        {
            return sign(privateKeyString, message, false);
        }

        public static string signToBase64(string privateKeyString, string message)
        {
            return sign(privateKeyString, message, true);
        }

        #endregion

        #region Verify

        public static bool verify(byte[] publicKeyBytes, byte[] messageBytes, byte[] signatureBytes)
        {
            if (messageBytes == null) throw new ArgumentNullException(nameof(messageBytes));
            if (signatureBytes == null) throw new ArgumentNullException(nameof(signatureBytes));
            if (publicKeyBytes == null) throw new ArgumentNullException(nameof(publicKeyBytes));

            var pubKey = ParsePublicKey(publicKeyBytes);
            var signer = new SM2Signer();
            var parameters = new ParametersWithID(pubKey, UserId);
            signer.Init(false, parameters);
            signer.BlockUpdate(messageBytes, 0, messageBytes.Length);

            // Try raw signature first (DER or 64-byte RS)
            if (signer.VerifySignature(signatureBytes))
                return true;

            // If DER format, convert to 64-byte RS and try again
            if (signatureBytes.Length != 64 && signatureBytes.Length > 0 && signatureBytes[0] == 0x30)
            {
                try
                {
                    var rs = FromDerSignature(signatureBytes);
                    var rBytes = PadToLength(rs[0].ToByteArrayUnsigned(), 32);
                    var sBytes = PadToLength(rs[1].ToByteArrayUnsigned(), 32);
                    var sigBytes = new byte[64];
                    Array.Copy(rBytes, 0, sigBytes, 0, 32);
                    Array.Copy(sBytes, 0, sigBytes, 32, 32);

                    var signer2 = new SM2Signer();
                    signer2.Init(false, parameters);
                    signer2.BlockUpdate(messageBytes, 0, messageBytes.Length);
                    return signer2.VerifySignature(sigBytes);
                }
                catch (FormatException)
                {
                    // Malformed DER signature is an expected "verification failed" outcome,
                    // not a programming error. Everything else (NullReference, OutOfMemory,
                    // etc.) must propagate.
                    return false;
                }
            }

            return false;
        }

        public static bool verify(string publicKeyString, string message, string signatureString)
        {
            var messageBytes = EncodingUtils.Utf8GetBytes(message ?? string.Empty);
            var signatureBytes = EncodingUtils.ParseBase64OrHex(signatureString);
            var pubBytes = EncodingUtils.ParseBase64OrHex(publicKeyString);
            return verify(pubBytes, messageBytes, signatureBytes);
        }

        #endregion

        #region EncryptSign

        public static (byte[] ciphertext, byte[] signature) encryptSign(byte[] publicKeyBytes, byte[] privateKeyBytes, byte[] messageBytes)
        {
            if (messageBytes == null) throw new ArgumentNullException(nameof(messageBytes));
            if (messageBytes.Length == 0)
                throw new ArgumentException("plaintext must not be empty", nameof(messageBytes));

            var ciphertext = encrypt(publicKeyBytes, messageBytes);
            // Interop contract: the signature covers the ciphertext TEXT record that the
            // caller receives, not the raw ciphertext bytes. This overload has no encoding
            // parameter, so it signs the default (lower-case Hex) text form.
            var signature = sign(privateKeyBytes, EncodingUtils.Utf8GetBytes(EncodingUtils.ToHex(ciphertext)));
            return (ciphertext, signature);
        }

        public static (string ciphertext, string signature) encryptSign(string publicKeyString, string privateKeyString, string message, bool toBase64 = false)
        {
            if (string.IsNullOrEmpty(message))
                throw new ArgumentException("plaintext must not be empty", nameof(message));

            var messageBytes = EncodingUtils.Utf8GetBytes(message);
            var pubBytes = EncodingUtils.ParseBase64OrHex(publicKeyString);
            var privBytes = EncodingUtils.ParseBase64OrHex(privateKeyString);

            var cipherBytes = encrypt(pubBytes, messageBytes);
            // Sign the exact text record that is returned below (Hex or Base64), so the
            // emitted ciphertext and the signed domain can never drift apart.
            var cipherText = toBase64 ? EncodingUtils.ToBase64(cipherBytes) : EncodingUtils.ToHex(cipherBytes);
            var sigBytes = sign(privBytes, EncodingUtils.Utf8GetBytes(cipherText));

            return (
                cipherText,
                toBase64 ? EncodingUtils.ToBase64(sigBytes) : EncodingUtils.ToHex(sigBytes)
            );
        }

        #endregion

        #region VerifyDecrypt

        public static string verifyDecrypt(string signPublicKeyString, string decPrivateKeyString, string ciphertextString, string signatureString)
        {
            return verifyDecrypt(signPublicKeyString, decPrivateKeyString, ciphertextString, signatureString, TextFormat.Auto);
        }

        /// <summary>
        /// Verify that <paramref name="signatureString"/> authenticates the ciphertext TEXT record,
        /// then decrypt it.
        /// </summary>
        /// <param name="signPublicKeyString">Signer public key.</param>
        /// <param name="decPrivateKeyString">Recipient private key.</param>
        /// <param name="ciphertextString">Ciphertext text: Hex or Base64.</param>
        /// <param name="signatureString">SM2 signature (DER Hex/Base64) over the ciphertext text.</param>
        /// <param name="ciphertextFormat">
        /// Encoding of <paramref name="ciphertextString"/>.
        /// <see cref="TextFormat.Auto"/> keeps the 1.4.2 result for every well formed record but
        /// decides by ciphertext structure first (C1C3C2 length and 0x04 leading byte) and only
        /// then by Base64 decodability, instead of "all characters look like hex".
        /// An explicit <see cref="TextFormat.Hex"/> normalises the signed text to lower-case Hex;
        /// an explicit <see cref="TextFormat.Base64"/> signs/verifies the received text as-is.
        /// An explicit format never falls back to the other encoding: a mismatch raises
        /// <see cref="FormatException"/> (wrong text) or <see cref="SM2AuthenticationException"/>
        /// (text decodes but does not authenticate) rather than returning a wrong plaintext.
        /// </param>
        public static string verifyDecrypt(string signPublicKeyString, string decPrivateKeyString, string ciphertextString,
            string signatureString, TextFormat ciphertextFormat)
        {
            if (ciphertextString == null) throw new ArgumentNullException(nameof(ciphertextString));

            // Decode the ciphertext once, then reconstruct the text record that was signed:
            // - Hex input: normalised to lower-case Hex, so upper/lower-case Hex both verify.
            // - Base64 input: the received text is used as-is (it has already been validated
            //   by decoding it).
            // This is the cross-language interop contract shared with Java/Rust/Go/JS: the
            // signature covers the emitted ciphertext STRING, not the raw ciphertext bytes.
            var text = ciphertextString.Trim();
            var cipherBytes = EncodingUtils.DecodeCiphertext(text, ciphertextFormat, out var resolvedFormat,
                IsWellFormedCiphertext);

            if (cipherBytes.Length == 0)
                throw new ArgumentException("Ciphertext cannot be empty", nameof(ciphertextString));

            var signedText = resolvedFormat == TextFormat.Hex ? EncodingUtils.ToHex(cipherBytes) : text;

            bool verified = verify(signPublicKeyString, signedText, signatureString);
            if (!verified)
            {
                // Never echo ciphertext bodies (or key material) in exception messages.
                throw new SM2AuthenticationException(
                    $"SM2 verify failed: signature does not match the ciphertext (ciphertext length={cipherBytes.Length} bytes)");
            }

            return EncodingUtils.Utf8GetString(decrypt(EncodingUtils.ParseBase64OrHex(decPrivateKeyString), cipherBytes));
        }

        /// <summary>
        /// Structural check for an SM2 C1C3C2 record: <c>C1 (65 bytes, 0x04 || X || Y) ||
        /// C3 (32-byte SM3 digest) || C2 (plaintext)</c>, so at least 97 bytes starting with an
        /// uncompressed point marker.
        /// </summary>
        private static bool IsWellFormedCiphertext(byte[] bytes)
        {
            const int c1Length = 65;
            const int c3Length = 32;
            return bytes.Length >= c1Length + c3Length && bytes[0] == 0x04;
        }

        #endregion

        #region Key Generation

        public static string generateKeyPair()
        {
            var (pubHex, privHex) = generateKeyPairRaw();
            return $"{{\"privateKeyHex\":\"{privHex}\",\"publicKeyHex\":\"{pubHex}\"}}";
        }

        /// <summary>
        /// Generate SM2 key pair, return as hex strings.
        /// Public key: 130 chars (04+X+Y), Private key: 64 chars.
        /// </summary>
        public static (string publicKey, string privateKey) generateKeyPairHex()
        {
            return generateKeyPairRaw();
        }

        /// <summary>
        /// Generate SM2 key pair, return as base64 strings.
        /// </summary>
        public static (string publicKey, string privateKey) generateKeyPairBase64()
        {
            var (pubHex, privHex) = generateKeyPairRaw();
            return (EncodingUtils.ToBase64(EncodingUtils.FromHex(pubHex)),
                    EncodingUtils.ToBase64(EncodingUtils.FromHex(privHex)));
        }

        /// <summary>
        /// Generate SM2 key pair, return as (publicKeyHex, privateKeyHex) tuple.
        /// Public key: 130 chars (04+X+Y), Private key: 64 chars.
        /// </summary>
        internal static (string publicKey, string privateKey) generateKeyPairRaw()
        {
            var gen = new ECKeyPairGenerator();
            var keyGenParams = new ECKeyGenerationParameters(Sm2Domain, Rng);
            gen.Init(keyGenParams);
            var pair = gen.GenerateKeyPair();

            var priv = (ECPrivateKeyParameters)pair.Private;
            var pub = (ECPublicKeyParameters)pair.Public;

            // Pad private key to 32 bytes (BouncyCastle's ToByteArrayUnsigned may truncate leading zeros)
            var privBytes = PadPrivateKeyTo32(priv.D.ToByteArrayUnsigned());
            var pubBytes = pub.Q.GetEncoded(false);

            var privHex = EncodingUtils.ToHex(privBytes);
            var pubHex = EncodingUtils.ToHex(pubBytes);
            return (pubHex, privHex);
        }

        /// <summary>
        /// Pad private key bytes to 32 bytes (256 bits).
        /// BouncyCastle's ToByteArrayUnsigned() strips leading zeros.
        /// </summary>
        internal static byte[] PadPrivateKeyTo32(byte[] key)
        {
            if (key.Length == 32) return key;
            if (key.Length > 32) throw new ArgumentException($"Private key too long: {key.Length} bytes");
            var padded = new byte[32];
            Array.Copy(key, 0, padded, 32 - key.Length, key.Length);
            return padded;
        }

        #endregion

        #region PEM Import/Export

        public static string exportPrivateKeyPem(byte[] privateKeyBytes)
        {
            if (privateKeyBytes == null) throw new ArgumentNullException(nameof(privateKeyBytes));
            var privKey = ParsePrivateKey(privateKeyBytes);
            var info = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privKey);
            return ToPem("PRIVATE KEY", info.GetEncoded());
        }

        public static string exportPublicKeyPem(byte[] publicKeyBytes)
        {
            if (publicKeyBytes == null) throw new ArgumentNullException(nameof(publicKeyBytes));
            var pubKey = ParsePublicKey(publicKeyBytes);
            var info = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey);
            return ToPem("PUBLIC KEY", info.GetEncoded());
        }

        public static byte[] importPrivateKeyPem(string pem)
        {
            if (string.IsNullOrWhiteSpace(pem)) throw new ArgumentNullException(nameof(pem));
            var der = FromPem(pem, "PRIVATE KEY");
            var info = PrivateKeyInfo.GetInstance(der);
            var key = (ECPrivateKeyParameters)PrivateKeyFactory.CreateKey(info);
            // Canonicalize to a fixed 32-byte scalar: ToByteArrayUnsigned() strips leading
            // zeros, and a short buffer is no longer accepted by parsePrivateKey.
            return PadPrivateKeyTo32(key.D.ToByteArrayUnsigned());
        }

        public static byte[] importPublicKeyPem(string pem)
        {
            if (string.IsNullOrWhiteSpace(pem)) throw new ArgumentNullException(nameof(pem));
            var der = FromPem(pem, "PUBLIC KEY");
            var info = SubjectPublicKeyInfo.GetInstance(der);
            var key = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(info);
            return key.Q.GetEncoded(false);
        }

        #endregion

        #region Private Helpers

        private static BigInteger[] FromDerSignature(byte[] der)
        {
            if (der == null || der.Length < 8) throw new FormatException("Invalid DER signature: too short");
            int pos = 0;
            if (der[pos++] != 0x30) throw new FormatException("Invalid DER signature");
            int seqLen = ReadDerLength(der, ref pos);
            if (seqLen <= 0 || pos + seqLen > der.Length) throw new FormatException("Invalid DER signature: bad sequence length");
            if (pos >= der.Length || der[pos++] != 0x02) throw new FormatException("Invalid DER signature");
            int rLen = ReadDerLength(der, ref pos);
            if (rLen <= 0 || pos + rLen > der.Length) throw new FormatException("Invalid DER signature: bad R length");
            var rBytes = new byte[rLen];
            Array.Copy(der, pos, rBytes, 0, rLen);
            pos += rLen;
            if (pos >= der.Length || der[pos++] != 0x02) throw new FormatException("Invalid DER signature");
            int sLen = ReadDerLength(der, ref pos);
            if (sLen <= 0 || pos + sLen > der.Length) throw new FormatException("Invalid DER signature: bad S length");
            var sBytes = new byte[sLen];
            Array.Copy(der, pos, sBytes, 0, sLen);
            return new BigInteger[] { new BigInteger(1, rBytes), new BigInteger(1, sBytes) };
        }

        private static int ReadDerLength(byte[] buf, ref int pos)
        {
            if (pos >= buf.Length) throw new FormatException("Invalid DER signature: truncated length");
            int b = buf[pos++];
            if (b < 0x80) return b;
            int numBytes = b & 0x7f;
            if (numBytes == 0 || numBytes > 3 || pos + numBytes > buf.Length)
                throw new FormatException("Invalid DER signature: bad length encoding");
            int len = 0;
            for (int i = 0; i < numBytes; i++)
                len = (len << 8) | buf[pos++];
            return len;
        }

        private static byte[] PadToLength(byte[] data, int targetLength)
        {
            if (data.Length >= targetLength) return data;
            var result = new byte[targetLength];
            Array.Copy(data, 0, result, targetLength - data.Length, data.Length);
            return result;
        }

        private static string ToPem(string type, byte[] der)
        {
            var b64 = Convert.ToBase64String(der);
            var sb = new StringBuilder();
            sb.Append("-----BEGIN ").Append(type).AppendLine("-----");
            for (int i = 0; i < b64.Length; i += 64)
            {
                int len = Math.Min(64, b64.Length - i);
                sb.AppendLine(b64.Substring(i, len));
            }
            sb.Append("-----END ").Append(type).AppendLine("-----");
            return sb.ToString();
        }

        private static byte[] FromPem(string pem, string type)
        {
            var header = $"-----BEGIN {type}-----";
            var footer = $"-----END {type}-----";
            int start = pem.IndexOf(header, StringComparison.Ordinal);
            int end = pem.IndexOf(footer, StringComparison.Ordinal);
            if (start < 0 || end < 0 || end <= start)
                throw new FormatException($"PEM with {type} not found");
            start += header.Length;
            var base64 = pem.Substring(start, end - start);
            base64 = base64.Replace("\r", string.Empty).Replace("\n", string.Empty).Trim();
            return Convert.FromBase64String(base64);
        }

        #endregion
    }

    /// <summary>
    /// Generic runtime failure raised by this library. Kept for backwards compatibility.
    /// </summary>
    public class RuntimeException : Exception
    {
        public RuntimeException(string message) : base(message) { }
        public RuntimeException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>
    /// Authentication failure: the SM2 signature does not authenticate the ciphertext.
    /// Derives from <see cref="RuntimeException"/> so existing callers keep working, and is
    /// deliberately distinguishable from <see cref="ArgumentException"/> (invalid input).
    /// </summary>
    public class SM2AuthenticationException : RuntimeException
    {
        public SM2AuthenticationException(string message) : base(message) { }
        public SM2AuthenticationException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>
    /// The supplied SM2 private key is not a valid scalar (wrong encoding/length, or outside
    /// the accepted range 1 &lt;= d &lt;= n-2). Derives from <see cref="ArgumentException"/> so
    /// existing catch blocks still apply.
    /// </summary>
    public class InvalidSM2PrivateKeyException : ArgumentException
    {
        public InvalidSM2PrivateKeyException(string message) : base(message) { }
        public InvalidSM2PrivateKeyException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>
    /// The supplied SM2 public key bytes are not a readable SEC1 point or X.509 DER key.
    /// Derives from <see cref="ArgumentException"/> (bad input, not an authentication failure)
    /// and never wraps fatal runtime exceptions such as <see cref="OutOfMemoryException"/>.
    /// </summary>
    public class InvalidSM2PublicKeyException : ArgumentException
    {
        public InvalidSM2PublicKeyException(string message) : base(message) { }
        public InvalidSM2PublicKeyException(string message, Exception inner) : base(message, inner) { }
    }
}
