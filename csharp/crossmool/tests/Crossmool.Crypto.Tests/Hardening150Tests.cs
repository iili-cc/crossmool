using System;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Xunit;

namespace Crossmool.Crypto.Tests
{
    // 1.5.0 hardening: typed key-parse failures, explicit text format, empty plaintext rejection.
public class SM2PublicKeyValidationTests
    {
        [Fact]
        public void PublicKey_WrongLength_ThrowsTypedArgumentError()
        {
            var shortKey = EncodingUtils.ToHex(new byte[] { 0x01, 0x02, 0x03 });

            var ex = Assert.Throws<InvalidSM2PublicKeyException>(() => SM2Util.encrypt("data", shortKey));
            Assert.IsAssignableFrom<ArgumentException>(ex);
            Assert.IsNotAssignableFrom<RuntimeException>(ex);
            Assert.Contains("SM2 public key", ex.Message);
        }

        [Fact]
        public void PublicKey_DerGarbage_ThrowsTypedArgumentError()
        {
            // 0x30 selects the DER branch but the body is not a SubjectPublicKeyInfo.
            var derLike = EncodingUtils.ToHex(new byte[] { 0x30, 0x03, 0x01, 0x02, 0x03 });

            var ex = Assert.Throws<InvalidSM2PublicKeyException>(() => SM2Util.encrypt("data", derLike));
            Assert.IsAssignableFrom<ArgumentException>(ex);
        }

        [Fact]
        public void PublicKey_BadPointPrefix_ThrowsTypedArgumentError()
        {
            var raw = new byte[65];
            raw[0] = 0x05; // not 0x04/0x02/0x03: not a SEC1 point encoding

            var ex = Assert.Throws<InvalidSM2PublicKeyException>(
                () => SM2Util.encrypt("data", EncodingUtils.ToHex(raw)));
            Assert.IsAssignableFrom<ArgumentException>(ex);
            Assert.Contains("raw SM2 public key", ex.Message);
        }

        [Fact]
        public void PublicKey_OffCurvePoint_ThrowsTypedArgumentError()
        {
            var raw = new byte[65];
            raw[0] = 0x04;
            for (int i = 1; i < raw.Length; i++) raw[i] = 0xFF; // coordinates not on sm2p256v1

            Assert.Throws<InvalidSM2PublicKeyException>(() => SM2Util.encrypt("data", EncodingUtils.ToHex(raw)));
        }

        [Fact]
        public void PrivateKey_DerGarbage_ThrowsTypedArgumentError()
        {
            var derLike = EncodingUtils.ToHex(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x00 });

            var ex = Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign("msg", derLike));
            Assert.IsAssignableFrom<ArgumentException>(ex);
            Assert.IsNotAssignableFrom<RuntimeException>(ex);
        }
    }

public class SM2EmptyPlaintextTests
    {
        [Fact]
        public void Encrypt_EmptyString_Rejected()
        {
            var (_, pub) = TestHelper.GenerateKeyPair();

            var ex = Assert.Throws<ArgumentException>(() => SM2Util.encrypt("", pub));
            Assert.StartsWith("plaintext must not be empty", ex.Message);
            Assert.Equal("originalText", ex.ParamName);
            Assert.IsNotAssignableFrom<InvalidSM2PublicKeyException>(ex);
        }

        [Fact]
        public void Encrypt_EmptyBytes_Rejected()
        {
            var (_, pubHex) = TestHelper.GenerateKeyPair();

            var ex = Assert.Throws<ArgumentException>(
                () => SM2Util.encrypt(Array.Empty<byte>(), EncodingUtils.FromHex(pubHex)));
            Assert.StartsWith("plaintext must not be empty", ex.Message);
            Assert.Equal("originalTextBytes", ex.ParamName);
        }

        [Fact]
        public void EncryptSign_EmptyString_Rejected()
        {
            var (_, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, _) = TestHelper.GenerateKeyPair();

            var ex = Assert.Throws<ArgumentException>(() => SM2Util.encryptSign("", encPub, signPriv));
            Assert.StartsWith("plaintext must not be empty", ex.Message);
            Assert.Equal("message", ex.ParamName);
        }

        [Fact]
        public void EncryptSign_EmptyBytes_Rejected()
        {
            var (_, encPubHex) = TestHelper.GenerateKeyPair();
            var (signPrivHex, _) = TestHelper.GenerateKeyPair();
            var encPub = EncodingUtils.FromHex(encPubHex);
            var signPriv = EncodingUtils.FromHex(signPrivHex);

            var ex = Assert.Throws<ArgumentException>(
                () => SM2Util.encryptSign(Array.Empty<byte>(), encPub, signPriv));
            Assert.StartsWith("plaintext must not be empty", ex.Message);
            Assert.Equal("messageBytes", ex.ParamName);
        }

        [Fact]
        public void Sign_EmptyMessage_StillAllowed()
        {
            // Rejecting empty plaintexts for encryption must not block signing empty messages.
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var sig = SM2Util.sign("", signPriv);
            Assert.True(SM2Util.verify("", sig, signPub));
        }
    }

public class SM2TextFormatTests
    {
        private const string Message = "explicit text format";

        [Fact]
        public void Decrypt_ExplicitHexAndBase64_BothSucceed()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var ctHex = SM2Util.encryptToHex(Message, encPub);
            var ctBase64 = SM2Util.encryptToBase64(Message, encPub);

            Assert.Equal(Message, SM2Util.decrypt(ctHex, encPriv, TextFormat.Hex));
            Assert.Equal(Message, SM2Util.decrypt(ctHex.ToUpperInvariant(), encPriv, TextFormat.Hex));
            Assert.Equal(Message, SM2Util.decrypt(ctBase64, encPriv, TextFormat.Base64));
            Assert.Equal(Message, SM2Util.decrypt(ctHex, encPriv, TextFormat.Auto));
            Assert.Equal(Message, SM2Util.decrypt(ctBase64, encPriv, TextFormat.Auto));
            Assert.Equal(Message, SM2Util.decrypt(ctHex, encPriv));
            Assert.Equal(Message, SM2Util.decrypt(ctBase64, encPriv));
        }

        [Fact]
        public void Decrypt_WrongExplicitFormat_ThrowsInsteadOfReturningPlaintext()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var ctHex = SM2Util.encryptToHex(Message, encPub);
            var ctBase64 = SM2Util.encryptToBase64(Message, encPub);

            // Base64 text declared as Hex: not hex text at all -> FormatException.
            Assert.Throws<FormatException>(() => SM2Util.decrypt(ctBase64, encPriv, TextFormat.Hex));
            // Hex text declared as Base64: decodes into the wrong bytes -> authentication error,
            // never a plaintext.
            var ex = Record.Exception(() => SM2Util.decrypt(ctHex, encPriv, TextFormat.Base64));
            Assert.NotNull(ex);
            Assert.IsNotAssignableFrom<InvalidSM2PublicKeyException>(ex);
        }

        [Fact]
        public void VerifyDecrypt_ExplicitFormat_MatchesAuto()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ctHex, sigHex) = SM2Util.encryptSign(Message, encPub, signPriv, false);
            var (ctBase64, sigBase64) = SM2Util.encryptSign(Message, encPub, signPriv, true);

            Assert.Equal(Message, SM2Util.verifyDecrypt(ctHex, sigHex, signPub, encPriv, TextFormat.Hex));
            Assert.Equal(Message, SM2Util.verifyDecrypt(ctHex, sigHex, signPub, encPriv, TextFormat.Auto));
            Assert.Equal(Message, SM2Util.verifyDecrypt(ctHex, sigHex, signPub, encPriv));
            Assert.Equal(Message, SM2Util.verifyDecrypt(ctHex.ToUpperInvariant(), sigHex, signPub, encPriv, TextFormat.Hex));

            Assert.Equal(Message, SM2Util.verifyDecrypt(ctBase64, sigBase64, signPub, encPriv, TextFormat.Base64));
            Assert.Equal(Message, SM2Util.verifyDecrypt(ctBase64, sigBase64, signPub, encPriv, TextFormat.Auto));
            Assert.Equal(Message, SM2Util.verifyDecrypt(ctBase64, sigBase64, signPub, encPriv));
        }

        [Fact]
        public void VerifyDecrypt_WrongExplicitFormat_Throws()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ctHex, sigHex) = SM2Util.encryptSign(Message, encPub, signPriv, false);
            var (ctBase64, sigBase64) = SM2Util.encryptSign(Message, encPub, signPriv, true);

            // Base64 ciphertext declared as Hex: the text itself is invalid Hex.
            Assert.Throws<FormatException>(
                () => SM2Util.verifyDecrypt(ctBase64, sigBase64, signPub, encPriv, TextFormat.Hex));
            // Hex ciphertext declared as Base64: wrong signed text -> authentication failure.
            var ex = Record.Exception(() => SM2Util.verifyDecrypt(ctHex, sigHex, signPub, encPriv, TextFormat.Base64));
            Assert.NotNull(ex);
        }

        [Fact]
        public void DecodeCiphertext_AutoPrefersStructuralCandidate()
        {
            // A canonical SM2 record: 0x04 || 64 bytes C1 rest, 32 bytes C3, payload.
            var record = new byte[97 + 12];
            record[0] = 0x04;
            for (int i = 1; i < record.Length; i++) record[i] = (byte)(i % 251);

            var hexText = EncodingUtils.ToHex(record);
            var base64Text = EncodingUtils.ToBase64(record);

            Func<byte[], bool> structural = bytes => bytes.Length >= 97 && bytes[0] == 0x04;

            Assert.Equal(record, EncodingUtils.DecodeCiphertext(hexText, TextFormat.Auto, out var hexResolved, structural));
            Assert.Equal(TextFormat.Hex, hexResolved);
            Assert.Equal(record, EncodingUtils.DecodeCiphertext(base64Text, TextFormat.Auto, out var b64Resolved, structural));
            Assert.Equal(TextFormat.Base64, b64Resolved);
        }

        [Fact]
        public void DecodeCiphertext_ExplicitFormat_NeverFallsBack()
        {
            var record = new byte[112];
            record[0] = 0x04;
            var hexText = EncodingUtils.ToHex(record);

            Assert.Equal(record, EncodingUtils.DecodeCiphertext(hexText, TextFormat.Hex));

            // Declaring hex text as Base64 decodes it as Base64 (different bytes); it must never
            // silently fall back to the Hex interpretation. Odd-length hex is rejected outright.
            var asBase64 = EncodingUtils.DecodeCiphertext(hexText, TextFormat.Base64);
            Assert.NotEqual(record, asBase64);
            Assert.Throws<FormatException>(() => EncodingUtils.DecodeCiphertext("abc", TextFormat.Hex));
            Assert.Throws<FormatException>(() => EncodingUtils.DecodeCiphertext("not hex or base64!", TextFormat.Auto));
        }

        [Fact]
        public void Base64_WithoutPadding_IsAccepted()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var message = new string('a', 21); // ciphertext length yields Base64 padding
            var ctBase64 = SM2Util.encryptToBase64(message, encPub);
            var unpadded = ctBase64.TrimEnd('=');

            Assert.NotEqual(ctBase64, unpadded);
            Assert.Equal(message, SM2Util.decrypt(unpadded, encPriv, TextFormat.Base64));
            Assert.Equal(message, SM2Util.decrypt(unpadded, encPriv, TextFormat.Auto));
        }

        [Fact]
        public void VerifyDecrypt_TamperedCiphertext_ThrowsAuthenticationException()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ctHex, sigHex) = SM2Util.encryptSign(Message, encPub, signPriv, false);

            // Flip one hex digit in the middle of C2: still valid Hex, but no longer the signed text.
            var chars = ctHex.ToCharArray();
            int index = chars.Length / 2;
            chars[index] = chars[index] == '0' ? '1' : '0';

            Assert.Throws<SM2AuthenticationException>(
                () => SM2Util.verifyDecrypt(new string(chars), sigHex, signPub, encPriv));
        }
    }

    public class SM2DecryptNegativeTests
    {
        [Fact]
        public void Decrypt_TamperedC3_Throws()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var ct = EncodingUtils.FromHex(SM2Util.encryptToHex("tamper c3", encPub));

            // C1 is 65 bytes (0x04 || X || Y); C3 is the following 32 bytes.
            ct[65 + 5] ^= 0xFF;

            var ex = Record.Exception(() => SM2Util.decrypt(EncodingUtils.ToHex(ct), encPriv, TextFormat.Hex));
            Assert.NotNull(ex);
        }

        [Fact]
        public void Decrypt_WithWrongPrivateKey_Throws()
        {
            var (_, encPub) = TestHelper.GenerateKeyPair();
            var (otherPriv, _) = TestHelper.GenerateKeyPair();
            var ct = SM2Util.encryptToHex("wrong key", encPub);

            var ex = Record.Exception(() => SM2Util.decrypt(ct, otherPriv, TextFormat.Hex));
            Assert.NotNull(ex);
        }
    }

public class SM4TextFormatAndIvTests
    {
        private const string Message = "sm4 interop";

        [Fact]
        public void EncryptGcmWithIV_IsDeterministic()
        {
            var key = SM4Util.ParseHexKey("0123456789abcdeffedcba9876543210");
            var iv = EncodingUtils.FromHex("000102030405060708090a0b");
            var plaintext = EncodingUtils.Utf8GetBytes(Message);

            var first = SM4Util.EncryptGcmWithIV(key, plaintext, iv);
            var second = SM4Util.EncryptGcmWithIV(key, plaintext, iv);

            Assert.Equal(first, second);
            Assert.Equal(Message, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, first)));
            // 12-byte IV + plaintext + 16-byte tag.
            Assert.Equal((12 + plaintext.Length + 16) * 2, first.Length);
        }

        [Fact]
        public void DecryptGcm_ExplicitFormat_MatchesAuto()
        {
            var key = SM4Util.GenerateKey();
            var ctHex = SM4Util.EncryptGcm(key, EncodingUtils.Utf8GetBytes(Message), false);
            var ctBase64 = SM4Util.EncryptGcm(key, EncodingUtils.Utf8GetBytes(Message), true);

            Assert.Equal(Message, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, ctHex, TextFormat.Hex)));
            Assert.Equal(Message, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, ctBase64, TextFormat.Base64)));
            Assert.Equal(Message, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, ctHex, TextFormat.Auto)));
            Assert.Equal(Message, EncodingUtils.Utf8GetString(SM4Util.DecryptGcm(key, ctBase64, TextFormat.Auto)));
            Assert.Equal(Message, SM4Util.DecryptGcmToString(key, ctBase64, TextFormat.Base64));
        }

        [Fact]
        public void DecryptGcm_WrongExplicitFormat_Throws()
        {
            var key = SM4Util.GenerateKey();
            var ctBase64 = SM4Util.EncryptGcm(key, EncodingUtils.Utf8GetBytes(Message), true);

            Assert.Throws<FormatException>(() => SM4Util.DecryptGcm(key, ctBase64, TextFormat.Hex));
        }

        [Fact]
        public void DecryptGcm_TamperedTag_Throws()
        {
            var key = SM4Util.GenerateKey();
            var ct = EncodingUtils.FromHex(SM4Util.EncryptGcm(key, EncodingUtils.Utf8GetBytes(Message), false));
            ct[^1] ^= 0xFF; // last tag byte

            var ex = Record.Exception(() => SM4Util.DecryptGcm(key, EncodingUtils.ToHex(ct), TextFormat.Hex));
            Assert.NotNull(ex);
        }
    }
}