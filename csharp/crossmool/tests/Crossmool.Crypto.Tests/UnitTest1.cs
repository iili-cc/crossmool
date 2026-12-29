 
using System;
using System.Text;
using Crossmool.Crypto;
using Crossmool.Crypto.Utils;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Xunit;

namespace Crossmool.Crypto.Tests
{
    internal static class TestHelper
    {
        public static (string privateKeyHex, string publicKeyHex) GenerateKeyPair()
        {
            var kp = SM2Util.generateKeyPair();
            System.Diagnostics.Debug.WriteLine($"FULL JSON length={kp.Length}");
            System.Diagnostics.Debug.WriteLine($"JSON: {kp}");
            // Find the private key hex between the quotes after "privateKeyHex":
            var privTag = "\"privateKeyHex\":\"";
            var idx = kp.IndexOf(privTag);
            System.Diagnostics.Debug.WriteLine($"privTag idx={idx}");
            var pi = idx + privTag.Length;
            // Find closing quote — search for the pattern "," after which is "publicKeyHex"
            var pe = kp.IndexOf("\",\"publicKeyHex", pi);
            System.Diagnostics.Debug.WriteLine($"pi={pi}, pe={pe}, length={pe-pi}");
            var priv = kp[pi..pe];
            System.Diagnostics.Debug.WriteLine($"PRIV HEX: len={priv.Length}, val={priv}");
            // Public key
            var pubTag = "\"publicKeyHex\":\"";
            var ui = kp.IndexOf(pubTag) + pubTag.Length;
            var ue = kp.IndexOf("\"}", ui);
            var pub = kp[ui..ue];
            System.Diagnostics.Debug.WriteLine($"PUB HEX: len={pub.Length}, val={pub}");
            return (priv, pub);
        }

        /// <summary>Left-pads a BouncyCastle BigInteger to a canonical 32-byte scalar.</summary>
        public static byte[] ScalarBytes(BigInteger value)
        {
            var raw = value.ToByteArrayUnsigned();
            var padded = new byte[32];
            Array.Copy(raw, 0, padded, 32 - raw.Length, raw.Length);
            return padded;
        }

        public static BigInteger CurveN()
        {
            return GMNamedCurves.GetByName("sm2p256v1").N;
        }
    }

    public class UtilsTests
    {
        [Fact] public void Hex_Roundtrip() { var b = new byte[] { 0xde, 0xad, 0xbe, 0xef }; var h = EncodingUtils.ToHex(b); Assert.Equal("deadbeef", h); Assert.Equal(b, EncodingUtils.FromHex(h)); }
        [Fact] public void Base64_Roundtrip() { var b = Encoding.UTF8.GetBytes("Hello"); var s = EncodingUtils.ToBase64(b); Assert.Equal("SGVsbG8=", s); Assert.Equal(b, EncodingUtils.FromBase64(s)); }
        [Fact] public void ParseBase64OrHex_Hex() { var b = EncodingUtils.ParseBase64OrHex("dead"); Assert.Equal(2, b.Length); Assert.Equal(0xde, b[0]); Assert.Equal(0xad, b[1]); }
        [Fact] public void ParseBase64OrHex_Base64() { var b = EncodingUtils.ParseBase64OrHex("SGVsbG8="); Assert.Equal("Hello", Encoding.UTF8.GetString(b)); }
        [Fact] public void LooksLikeHex_True() { Assert.True(EncodingUtils.LooksLikeHex("abcd1234")); }
        [Fact] public void LooksLikeHex_False() { Assert.False(EncodingUtils.LooksLikeHex("xyz")); }
        [Fact] public void Utf8_Roundtrip() { var b = EncodingUtils.Utf8GetBytes("测试"); Assert.Equal("测试", EncodingUtils.Utf8GetString(b)); }
    }

    public class SM2KeyGenTests
    {
        [Fact] public void GenerateKeyPair_ReturnsValidJson() { var kp = SM2Util.generateKeyPair(); Assert.Contains("privateKeyHex", kp); Assert.Contains("publicKeyHex", kp); }
        [Fact] public void GenerateKeyPair_KeysLookValid() { var (priv, pub) = TestHelper.GenerateKeyPair(); var msg = $"PRIVKEY(len={priv.Length}): {priv[..Math.Min(64, priv.Length)]}"; System.Diagnostics.Debug.WriteLine(msg); Console.WriteLine(msg); Assert.Equal(64, priv.Length); Assert.Equal(130, pub.Length); Assert.StartsWith("04", pub); }
    }

    public class SM2EncryptDecryptTests
    {
        [Fact] public void EncryptDecrypt_Roundtrip() { var (priv, pub) = TestHelper.GenerateKeyPair(); var ct = SM2Util.encrypt(pub, "Hello SM2!"); var pt = SM2Util.decrypt(priv, ct); Assert.Equal("Hello SM2!", pt); }
        [Fact] public void EncryptToHex_Roundtrip() { var (priv, pub) = TestHelper.GenerateKeyPair(); var ct = SM2Util.encryptToHex(pub, "Hello"); var pt = SM2Util.decrypt(priv, ct); Assert.Equal("Hello", pt); }
        [Fact] public void EncryptToBase64_Roundtrip() { var (priv, pub) = TestHelper.GenerateKeyPair(); var ct = SM2Util.encryptToBase64(pub, "World"); var pt = SM2Util.decrypt(priv, ct); Assert.Equal("World", pt); }
        [Fact] public void DecryptFromHex_Roundtrip() { var (priv, pub) = TestHelper.GenerateKeyPair(); var ct = SM2Util.encryptToHex(pub, "Hi"); var pt = SM2Util.decryptFromHex(priv, ct); Assert.Equal("Hi", pt); }
        [Fact] public void EncryptDecrypt_Bytes() { var (privHex, pubHex) = TestHelper.GenerateKeyPair(); var priv = EncodingUtils.FromHex(privHex); var pub = EncodingUtils.FromHex(pubHex); var ct = SM2Util.encrypt(pub, Encoding.UTF8.GetBytes("Bytes")); var pt = SM2Util.decrypt(priv, ct); Assert.Equal("Bytes", Encoding.UTF8.GetString(pt)); }
    }

    public class SM2SignVerifyTests
    {
        [Fact] public void SignVerify_Pass() { var (priv, pub) = TestHelper.GenerateKeyPair(); var sig = SM2Util.sign(priv, "Hello"); Assert.True(SM2Util.verify(pub, "Hello", sig)); }
        [Fact] public void SignVerify_WrongMessage() { var (priv, pub) = TestHelper.GenerateKeyPair(); var sig = SM2Util.sign(priv, "Hello"); Assert.False(SM2Util.verify(pub, "World", sig)); }
        [Fact] public void SignToHex_Verify() { var (priv, pub) = TestHelper.GenerateKeyPair(); var sig = SM2Util.signToHex(priv, "Test"); Assert.True(SM2Util.verify(pub, "Test", sig)); }
        [Fact] public void SignToBase64_Verify() { var (priv, pub) = TestHelper.GenerateKeyPair(); var sig = SM2Util.signToBase64(priv, "Test"); Assert.True(SM2Util.verify(pub, "Test", sig)); }
        [Fact] public void SignVerify_Bytes() { var (privHex, pubHex) = TestHelper.GenerateKeyPair(); var priv = EncodingUtils.FromHex(privHex); var pub = EncodingUtils.FromHex(pubHex); var sig = SM2Util.sign(priv, Encoding.UTF8.GetBytes("Bytes")); Assert.True(SM2Util.verify(pub, Encoding.UTF8.GetBytes("Bytes"), sig)); }
    }

    public class SM2EncryptSignTests
    {
        [Fact] public void EncryptSign_Combo() { var (encPriv, encPub) = TestHelper.GenerateKeyPair(); var (signPriv, signPub) = TestHelper.GenerateKeyPair(); var (ct, sig) = SM2Util.encryptSign(encPub, signPriv, "Combo"); var pt = SM2Util.verifyDecrypt(signPub, encPriv, ct, sig); Assert.Equal("Combo", pt); }

        [Fact]
        public void EncryptSign_VerifyDecrypt_Hex_Roundtrip()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ct, sig) = SM2Util.encryptSign(encPub, signPriv, "Hex path", false);
            Assert.True(EncodingUtils.LooksLikeHex(ct));
            Assert.True(EncodingUtils.LooksLikeHex(sig));
            Assert.Equal("Hex path", SM2Util.verifyDecrypt(signPub, encPriv, ct, sig));
        }

        [Fact]
        public void EncryptSign_VerifyDecrypt_Base64_Roundtrip()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ct, sig) = SM2Util.encryptSign(encPub, signPriv, "Base64 path", true);
            Assert.False(EncodingUtils.LooksLikeHex(ct));
            Assert.Equal("Base64 path", SM2Util.verifyDecrypt(signPub, encPriv, ct, sig));
        }

        [Fact]
        public void EncryptSign_HexPath_VerifiesUnderStringDomainVerifier()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var msg = "string-domain contract";
            var (ctHex, sigHex) = SM2Util.encryptSign(encPub, signPriv, msg, false);

            // Interop contract (Java/Rust/Go/JS shape): the signature covers the emitted
            // ciphertext TEXT, so a plain string verifier accepts it.
            Assert.True(SM2Util.verify(signPub, ctHex, sigHex));
            Assert.False(SM2Util.verify(signPub, ctHex.ToUpperInvariant() + "00", sigHex));
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, ctHex, sigHex));
        }

        [Fact]
        public void EncryptSign_Base64Path_VerifiesUnderStringDomainVerifier()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var msg = "string-domain contract b64";
            var (ctB64, sigB64) = SM2Util.encryptSign(encPub, signPriv, msg, true);

            Assert.True(SM2Util.verify(signPub, ctB64, sigB64));
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, ctB64, sigB64));
        }

        [Fact]
        public void EncryptSign_SignatureIsOverEmittedText_CrossEncodingFails()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var msg = "encoding bound";
            var (ctHex, sigHex) = SM2Util.encryptSign(encPub, signPriv, msg, false);
            var (ctB64, sigB64) = SM2Util.encryptSign(encPub, signPriv, msg, true);

            // The signed domain is the emitted record, so mixing encodings must not verify.
            Assert.Throws<SM2AuthenticationException>(() => SM2Util.verifyDecrypt(signPub, encPriv, ctB64, sigHex));
            Assert.Throws<SM2AuthenticationException>(() => SM2Util.verifyDecrypt(signPub, encPriv, ctHex, sigB64));
        }

        [Fact]
        public void VerifyDecrypt_HexCiphertext_UpperCaseAccepted()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var msg = "hex case";
            var (ctHex, sigHex) = SM2Util.encryptSign(encPub, signPriv, msg, false);

            // Hex is normalised to lower-case before verification, so case never matters.
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, ctHex.ToUpperInvariant(), sigHex));
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, ctHex, sigHex.ToUpperInvariant()));
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, ctHex.ToUpperInvariant(), sigHex.ToUpperInvariant()));
            Assert.Equal(msg, SM2Util.verifyDecrypt(signPub, encPriv, "  " + ctHex + "\n", sigHex));
        }

        [Fact]
        public void VerifyDecrypt_NonEncodedCiphertext_ThrowsFormatException()
        {
            var (_, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (_, sig) = SM2Util.encryptSign(encPub, signPriv, "x", false);
            Assert.Throws<FormatException>(() => SM2Util.verifyDecrypt(signPub, TestHelper.GenerateKeyPair().privateKeyHex, "!!!not-hex-or-base64!!!", sig));
        }

        [Fact]
        public void VerifyDecrypt_TamperedSignature_ThrowsAuthenticationFailure()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ct, sig) = SM2Util.encryptSign(encPub, signPriv, "tamper", false);
            var sigBytes = EncodingUtils.FromHex(sig);
            sigBytes[^1] ^= 0x01;
            var badSig = EncodingUtils.ToHex(sigBytes);

            var ex = Assert.Throws<SM2AuthenticationException>(() => SM2Util.verifyDecrypt(signPub, encPriv, ct, badSig));
            Assert.IsAssignableFrom<RuntimeException>(ex);
            Assert.IsNotAssignableFrom<ArgumentException>(ex);
        }

        [Fact]
        public void VerifyDecrypt_FailureMessage_DoesNotContainCiphertext()
        {
            var (encPriv, encPub) = TestHelper.GenerateKeyPair();
            var (signPriv, signPub) = TestHelper.GenerateKeyPair();
            var (ct, sig) = SM2Util.encryptSign(encPub, signPriv, "secret payload", true);
            var sigBytes = Convert.FromBase64String(sig);
            sigBytes[^1] ^= 0x01;
            var badSig = Convert.ToBase64String(sigBytes);

            var ex = Assert.Throws<SM2AuthenticationException>(() => SM2Util.verifyDecrypt(signPub, encPriv, ct, badSig));
            Assert.DoesNotContain(ct, ex.Message);
            Assert.DoesNotContain(ct.Substring(0, 16), ex.Message);
            Assert.DoesNotContain(encPriv, ex.Message);
        }
    }

    public class SM2PrivateKeyValidationTests
    {
        [Fact]
        public void ShortPrivateKey_Rejected()
        {
            // 20-byte scalar: previously left-padded to 32 bytes and silently accepted.
            var shortKey = EncodingUtils.ToHex(new byte[20]);

            var ex = Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign(shortKey, "msg"));
            Assert.IsAssignableFrom<ArgumentException>(ex);
            Assert.IsNotAssignableFrom<RuntimeException>(ex);

            var shortKey2 = EncodingUtils.ToHex(new byte[] { 0x01, 0x02, 0x03 });
            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign(shortKey2, "msg"));
        }

        [Fact]
        public void PrivateScalar_Zero_Rejected()
        {
            var zeroKey = EncodingUtils.ToHex(new byte[32]);
            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign(zeroKey, "msg"));
        }

        [Fact]
        public void PrivateScalar_NMinusOne_Rejected()
        {
            var nMinusOne = TestHelper.CurveN().Subtract(BigInteger.One);
            var keyBytes = TestHelper.ScalarBytes(nMinusOne);
            var keyHex = EncodingUtils.ToHex(keyBytes);

            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign(keyHex, "msg"));
            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.exportPrivateKeyPem(keyBytes));
        }

        [Fact]
        public void PrivateScalar_N_Rejected()
        {
            var keyBytes = TestHelper.ScalarBytes(TestHelper.CurveN());
            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.sign(EncodingUtils.ToHex(keyBytes), "msg"));
        }

        [Fact]
        public void PrivateScalar_NMinusTwo_Accepted()
        {
            // Boundary: d == n-2 is still a valid scalar and must produce a verifiable signature.
            var curve = GMNamedCurves.GetByName("sm2p256v1");
            var d = curve.N.Subtract(BigInteger.Two);
            var pubHex = EncodingUtils.ToHex(curve.G.Multiply(d).Normalize().GetEncoded(false));

            var sig = SM2Util.sign(EncodingUtils.ToHex(TestHelper.ScalarBytes(d)), "boundary");
            Assert.True(SM2Util.verify(pubHex, "boundary", sig));
        }

        [Fact]
        public void ValidKey_StillAccepted()
        {
            var (priv, pub) = TestHelper.GenerateKeyPair();
            var sig = SM2Util.sign(priv, "msg");
            Assert.True(SM2Util.verify(pub, "msg", sig));
        }
    }

    public class SM2AuthenticationFailureTests
    {
        [Fact]
        public void TamperedC3_ThrowsTypedAuthenticationFailure()
        {
            var (priv, pub) = TestHelper.GenerateKeyPair();
            var ct = EncodingUtils.FromHex(SM2Util.encryptToHex(pub, "authenticated payload"));
            // C1 = 64 bytes (X||Y), C3 = 32-byte SM3 digest, C2 = payload.
            ct[64 + 5] ^= 0x01;

            var ex = Assert.Throws<SM2AuthenticationException>(() => SM2Util.decrypt(EncodingUtils.FromHex(priv), ct));
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);
            Assert.IsNotAssignableFrom<ArgumentException>(ex);
            Assert.DoesNotContain(EncodingUtils.ToHex(ct), ex.Message);
        }

        [Fact]
        public void TamperedC2_ThrowsTypedAuthenticationFailure()
        {
            var (priv, pub) = TestHelper.GenerateKeyPair();
            var ct = EncodingUtils.FromHex(SM2Util.encryptToHex(pub, "payload"));
            ct[^1] ^= 0x01;
            var ex = Assert.Throws<SM2AuthenticationException>(() => SM2Util.decrypt(EncodingUtils.FromHex(priv), ct));
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);
        }

        [Fact]
        public void WrongPrivateKey_ThrowsTypedAuthenticationFailure()
        {
            var (privA, pubA) = TestHelper.GenerateKeyPair();
            var (privB, _) = TestHelper.GenerateKeyPair();
            var ct = EncodingUtils.FromHex(SM2Util.encryptToHex(pubA, "wrong key"));

            var ex = Assert.Throws<SM2AuthenticationException>(() => SM2Util.decrypt(EncodingUtils.FromHex(privB), ct));
            Assert.IsType<InvalidCipherTextException>(ex.InnerException);
            Assert.IsNotAssignableFrom<ArgumentException>(ex);
            Assert.IsNotAssignableFrom<InvalidSM2PrivateKeyException>(ex);
        }

        [Fact]
        public void InvalidArgument_IsDistinctFromAuthenticationFailure()
        {
            var (priv, pub) = TestHelper.GenerateKeyPair();
            // Empty ciphertext input is an argument error, not an auth error.
            Assert.Throws<ArgumentNullException>(() => SM2Util.decrypt(EncodingUtils.FromHex(priv), (byte[])null!));
            // Invalid {d} range is an argument error, not an auth error.
            Assert.Throws<InvalidSM2PrivateKeyException>(() => SM2Util.decrypt(new byte[32], new byte[97]));
        }
    }

    public class SM2VerifyErrorHandlingTests
    {
        [Fact]
        public void Verify_MalformedDerSignature_ReturnsFalse()
        {
            var (_, pub) = TestHelper.GenerateKeyPair();
            Assert.False(SM2Util.verify(pub, "msg", "30030201"));
        }

        [Fact]
        public void Verify_GenuineArgumentError_Propagates()
        {
            var (_, pub) = TestHelper.GenerateKeyPair();
            var sig = SM2Util.signToHex(TestHelper.GenerateKeyPair().privateKeyHex, "msg");
            // Not a verification result: a programming error must not be swallowed as false.
            Assert.Throws<ArgumentNullException>(() => SM2Util.verify(EncodingUtils.FromHex(pub), (byte[])null!, EncodingUtils.FromHex(sig)));
        }
    }

    public class SM2RawPublicKeyFormatTests
    {
        /// <summary>
        /// A bare 64-byte X||Y record (no 0x04 prefix) is what several crossmool languages
        /// emit for a "raw" public key; accepting it here is a pure encoding tolerance, not a
        /// security relaxation, and it must produce the same verification result.
        /// </summary>
        [Fact]
        public void Verify_Raw64BytePublicKeyWithoutPrefix_Accepted()
        {
            var (privHex, pubHex) = TestHelper.GenerateKeyPair();
            var pub65 = EncodingUtils.FromHex(pubHex);
            Assert.Equal(65, pub65.Length);
            var raw64 = pub65.Skip(1).ToArray();
            var sig = SM2Util.signToHex(privHex, "raw64-pubkey");

            Assert.True(SM2Util.verify(EncodingUtils.ToHex(raw64), "raw64-pubkey", sig));
            Assert.True(SM2Util.verify(EncodingUtils.ToHex(pub65), "raw64-pubkey", sig));
        }

        /// <summary>A 64-byte record that is not on the curve must still be rejected.</summary>
        [Fact]
        public void Verify_Raw64BytePublicKeyOffCurve_Rejected()
        {
            var bad = EncodingUtils.ToHex(new byte[64]);
            Assert.ThrowsAny<Exception>(() => SM2Util.verify(bad, "msg", "3003020100"));
        }
    }

    public class SM2PemTests
    {
        [Fact] public void Pem_ExportImport_Roundtrip() { var (privHex, pubHex) = TestHelper.GenerateKeyPair(); var privPem = SM2Util.exportPrivateKeyPem(EncodingUtils.FromHex(privHex)); var pubPem = SM2Util.exportPublicKeyPem(EncodingUtils.FromHex(pubHex)); var privBack = SM2Util.importPrivateKeyPem(privPem); var pubBack = SM2Util.importPublicKeyPem(pubPem); Assert.Equal(privHex.ToLowerInvariant(), EncodingUtils.ToHex(privBack)); Assert.Equal(pubHex.ToLowerInvariant(), EncodingUtils.ToHex(pubBack)); }
    }

    public class SM3DigestTests
    {
        [Fact] public void Digest_KnownVector_abc() { var h = SM3Util.digest("abc").ToLowerInvariant(); Assert.Equal("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", h); }
        [Fact] public void Digest_Length() { var h = SM3Util.digest("hello"); Assert.Equal(64, h.Length); }
        [Fact] public void DigestBase64_Length() { var h = SM3Util.digestBase64("hello"); Assert.True(h.Length > 0); }
        [Fact] public void Digest_Deterministic() { var h1 = SM3Util.digest("same"); var h2 = SM3Util.digest("same"); Assert.Equal(h1, h2); }
        [Fact] public void Digest_Bytes() { var hash = SM3Util.digest(Encoding.UTF8.GetBytes("test")); Assert.Equal(32, hash.Length); }
    }

    public class SM3HmacTests
    {
        [Fact] public void Hmac_Roundtrip() { var key = SM3Util.generateHmacKeyToStr(false); var h = SM3Util.hmacToStr(key, "data"); Assert.Equal(64, h.Length); }
        [Fact] public void Hmac_Base64() { var key = SM3Util.generateHmacKeyToStr(true); var h = SM3Util.hmacToStr(key, "data", true); Assert.True(h.Length > 0); }
        [Fact] public void GenerateHmacKey() { var key = SM3Util.generateHmacKey(32); Assert.Equal(32, key.Length); }
        [Fact] public void Hmac_Bytes() { var key = SM3Util.generateHmacKey(32); var data = Encoding.UTF8.GetBytes("test"); var mac = SM3Util.hmac(key, data); Assert.Equal(32, mac.Length); }
        [Fact] public void HmacToStr_Bytes() { var key = SM3Util.generateHmacKey(32); var data = Encoding.UTF8.GetBytes("test"); var h = SM3Util.hmacToStr(key, data); Assert.Equal(64, h.Length); }
        [Fact] public void Hmac_Contract_Vectors() {
            const string key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
            var cases = new (string data, string expected)[] {
                ("跨语言 HMAC-SM3 一致性向量 v1.7.0", "fa87e619cf2727b371cd147ed31b3972757ed61e53a1a441a476d37a70ce289b"),
                ("", "83dadf1641abcec1b8a7bf570af4d34a74f27ec4f7e7a5594c9e4c4cbeb1ca52"),
                ("deadbeef", "1b0eee3df49552f262f0391d95735ce07bb34c74f284a37440f483fc5f72ff30"),
            };
            foreach (var c in cases) {
                Assert.Equal(c.expected, SM3Util.hmacToStr(key, c.data));
            }
        }

        [Fact] public void Hmac_DataIsUtf8Verbatim() {
            const string key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
            var hexLookalike = EncodingUtils.FromHex("deadbeef");
            var keyBytes = EncodingUtils.FromHex(key);
            Assert.NotEqual(SM3Util.hmacToStr(key, "deadbeef"), SM3Util.hmacToStr(keyBytes, hexLookalike));
        }

        [Fact] public void Hmac_KeyWithoutHexOrBase64_Throws() {
            Assert.ThrowsAny<ArgumentException>(() => SM3Util.hmacToStr("not-a-key", "data"));
        }

        [Fact] public void Hmac_CrossLanguage_Vector() { var msg = "Hello, 这是跨语言国密互通性测试数据"; var key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"; Assert.Equal("3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6", SM3Util.hmacToStr(key, msg)); }
    }

    public class SM3HmacVerifyTests
    {
        private const string Key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        private const string Data = "Hello, 这是跨语言国密互通性测试数据";

        [Fact] public void HmacVerify_CorrectHex_True() { var mac = SM3Util.hmacToStr(Key, Data); Assert.True(SM3Util.hmacVerify(Key, Data, mac)); }

        [Fact]
        public void HmacVerify_WrongMac_False()
        {
            var mac = SM3Util.hmacToStr(Key, Data);
            var tampered = mac.Substring(0, mac.Length - 1) + (mac[^1] == '0' ? "1" : "0");
            Assert.NotEqual(mac, tampered);
            Assert.False(SM3Util.hmacVerify(Key, Data, tampered));
        }

        [Fact]
        public void HmacVerify_WrongKey_False()
        {
            var mac = SM3Util.hmacToStr(Key, Data);
            const string otherKey = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
            Assert.False(SM3Util.hmacVerify(otherKey, Data, mac));
        }

        [Fact]
        public void HmacVerify_HexUpperLowerCaseEquivalent()
        {
            var lower = SM3Util.hmacToStr(Key, Data);
            Assert.True(SM3Util.hmacVerify(Key, Data, lower));
            Assert.True(SM3Util.hmacVerify(Key, Data, lower.ToUpperInvariant()));
            Assert.True(SM3Util.hmacVerify(Key, Data, "  " + lower.ToUpperInvariant() + "  "));
        }

        [Fact]
        public void HmacVerify_Base64_True()
        {
            var macBase64 = SM3Util.hmacToStr(Key, Data, true);
            Assert.True(SM3Util.hmacVerify(Key, Data, macBase64));
        }

        [Fact]
        public void HmacVerify_Base64_Wrong_False()
        {
            var macBase64 = SM3Util.hmacToStr(Key, Data, true);
            var bytes = Convert.FromBase64String(macBase64);
            bytes[^1] ^= 0x01;
            Assert.False(SM3Util.hmacVerify(Key, Data, Convert.ToBase64String(bytes)));
        }

        [Fact] public void HmacVerify_EmptyOrMalformed_False() { Assert.False(SM3Util.hmacVerify(Key, Data, "")); Assert.False(SM3Util.hmacVerify(Key, Data, "not-a-mac")); Assert.False(SM3Util.hmacVerify(Key, Data, null!)); }
    }

    public class SM4GcmTests
    {
        [Fact] public void Gcm_Hex_Roundtrip() { var key = SM4Util.GenerateKey(); var ct = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello SM4")); var pt = SM4Util.DecryptGcm(key, ct); Assert.Equal("Hello SM4", Encoding.UTF8.GetString(pt)); }
        [Fact] public void Gcm_Base64_Roundtrip() { var key = SM4Util.GenerateKey(); var ct = SM4Util.EncryptGcm(key, Encoding.UTF8.GetBytes("Hello"), true); var pt = SM4Util.DecryptGcm(key, ct); Assert.Equal("Hello", Encoding.UTF8.GetString(pt)); }
        [Fact] public void Gcm_String_Roundtrip() { var key = SM4Util.GenerateKey(); var ct = SM4Util.EncryptGcmString(key, "String test"); var pt = SM4Util.DecryptGcmToString(key, ct); Assert.Equal("String test", pt); }
        [Fact] public void Gcm_EncryptGcmHex() { var key = SM4Util.GenerateKey(); var ct = SM4Util.EncryptGcmHex(key, Encoding.UTF8.GetBytes("Hex")); var pt = SM4Util.DecryptGcm(key, ct); Assert.Equal("Hex", Encoding.UTF8.GetString(pt)); }
        [Fact] public void Gcm_RandomIV() { var key = SM4Util.GenerateKey(); var b = Encoding.UTF8.GetBytes("test"); var ct1 = SM4Util.EncryptGcm(key, b); var ct2 = SM4Util.EncryptGcm(key, b); Assert.NotEqual(ct1, ct2); }
        [Fact] public void GenerateKeyAsHex() { var h = SM4Util.GenerateKeyAsHex(); Assert.Equal(32, h.Length); }
        [Fact] public void Gcm_Tamper_Throws() { var key = SM4Util.GenerateKey(); var ct = SM4Util.EncryptGcmString(key, "msg", true); var bytes = Convert.FromBase64String(ct); bytes[^1] ^= 0x01; var ex = Assert.Throws<System.Security.Cryptography.CryptographicException>(() => SM4Util.DecryptGcmToString(key, Convert.ToBase64String(bytes))); Assert.IsType<InvalidCipherTextException>(ex.InnerException); }
    }
}
