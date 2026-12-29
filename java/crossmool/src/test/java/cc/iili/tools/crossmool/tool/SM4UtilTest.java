package cc.iili.tools.crossmool.tool;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import cc.iili.tools.crossmool.util.Base64Util;
import cc.iili.tools.crossmool.util.HexUtil;

@SuppressWarnings("deprecation")
class SM4UtilTest {

    private static final String PLAIN_TEXT = "Hello, 這是国密SM4測試數據";
    private static final byte[] FIXED_KEY = HexUtil.decodeHexStr("0123456789abcdeffedcba9876543210");
    private static final byte[] FIXED_IV = new byte[12]; // 00 01 02 ... 0b

    static {
        for (int i = 0; i < FIXED_IV.length; i++) {
            FIXED_IV[i] = (byte) i;
        }
    }

    @Test
    void testGenerateKey() {
        byte[] key = SM4Util.generateKey();
        assertEquals(16, key.length);
        assertEquals(32, SM4Util.generateKeyAsHex().length());
        assertEquals(24, SM4Util.generateKeyAsBase64().length());
    }

    @Test
    void testEncryptDecryptHex() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherHex = SM4Util.encrypt(FIXED_KEY, plainBytes, false);
        byte[] decrypted = SM4Util.decryptToBytes(FIXED_KEY, cipherHex);
        assertArrayEquals(plainBytes, decrypted);
    }

    @Test
    void testEncryptDecryptBase64() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherB64 = SM4Util.encrypt(FIXED_KEY, plainBytes, true);
        String decrypted = SM4Util.decrypt(FIXED_KEY, cipherB64);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testEncryptDecryptStringKey() {
        String hexKey = SM4Util.generateKeyAsHex();
        String cipherHex = SM4Util.encrypt(hexKey, PLAIN_TEXT);
        String decrypted = SM4Util.decrypt(hexKey, cipherHex);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmNativeAndJcaConsistent() {
        String nativeCipher = SM4Util.encryptGcmNative(FIXED_KEY, PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), FIXED_IV);
        String jcaCipher = SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV);
        // With the same key + IV, Native and JCA ciphertexts must be identical
        assertEquals(nativeCipher, jcaCipher);
        String decrypted = SM4Util.decryptGcmNativeToString(FIXED_KEY, nativeCipher);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmDecryptHexInput() {
        // encrypt(..., false) produces Hex; decryptGcmNative should now also be able to decrypt it (issue #7 fix)
        String cipherHex = SM4Util.encrypt(FIXED_KEY, PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), false);
        String decrypted = SM4Util.decryptGcmNativeToString(FIXED_KEY, cipherHex);
        assertEquals(PLAIN_TEXT, decrypted);
    }

    @Test
    void testGcmAntiTampering() {
        String cipherHex = SM4Util.encrypt(FIXED_KEY, PLAIN_TEXT.getBytes(StandardCharsets.UTF_8), false);
        // Tamper with one hex character in the middle of the ciphertext (keeping valid hex); GCM auth should fail
        char[] chars = cipherHex.toCharArray();
        chars[20] = (chars[20] == 'a') ? 'b' : 'a';
        String tampered = new String(chars);
        assertThrows(SecurityException.class, () -> SM4Util.decryptToBytes(FIXED_KEY, tampered),
				"tag mismatch must surface as SecurityException, not a generic RuntimeException");
    }

    /**
     * Explicit authentication-tag tamper: only the last byte (the tail of the 128-bit GCM tag)
     * is flipped. The tag check must reject the message, and the rejection reason must be the
     * GCM MAC failure rather than some incidental parsing error.
     */
    @Test
    void gcmTagTamperIsRejected() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherBase64 = SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV);
        byte[] raw = Base64Util.decodeBase64Str(cipherBase64);

        byte[] tampered = raw.clone();
        tampered[tampered.length - 1] ^= 0x01;

        SecurityException error = assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmNativeToString(FIXED_KEY, Base64Util.encodeBase64Str(tampered)),
                "a modified GCM tag must not decrypt");
        assertTrue(error.getCause() instanceof org.bouncycastle.crypto.InvalidCipherTextException,
                "BC GCM must reject on MAC failure, cause was: " + error.getCause());

        // The JCA path must reject the same tampered input as well.
        String jcaCipher = SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV);
        byte[] jcaRaw = Base64Util.decodeBase64Str(jcaCipher);
        jcaRaw[jcaRaw.length - 1] ^= 0x01;
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmJca(FIXED_KEY, Base64Util.encodeBase64Str(jcaRaw)));

        // Control: the untouched ciphertext still decrypts.
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmNativeToString(FIXED_KEY, cipherBase64));
    }

    /**
     * Deterministic vector entry point: with an explicit IV the Hex output must be reproducible,
     * must start with the IV, and must be interchangeable with the Base64/native API output.
     */
    @Test
    void explicitIvGcmHexIsDeterministicAndPrefixedWithTheIv() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String hex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV);
        assertEquals(hex, SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV),
                "an explicit IV must make the output deterministic");
        assertTrue(hex.startsWith(HexUtil.encodeHexStr(FIXED_IV)),
                "Hex output must start with the IV so decryption needs no extra state");

        // 12B IV + 16B plaintext + 16B tag = 44 bytes = 88 hex chars.
        assertEquals((FIXED_IV.length + plainBytes.length + 16) * 2, hex.length());
        assertArrayEquals(plainBytes, SM4Util.decryptToBytes(FIXED_KEY, hex));
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(HexUtil.encodeHexStr(FIXED_KEY), hex));

        // Same wire bytes as the Base64 API for the same key and IV.
        assertEquals(hex,
                HexUtil.encodeHexStr(Base64Util.decodeBase64Str(SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV))));
        assertEquals(hex, HexUtil.encodeHexStr(
                Base64Util.decodeBase64Str(SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV))));

        // A different IV must produce a different ciphertext.
        byte[] otherIv = FIXED_IV.clone();
        otherIv[0] ^= 0x01;
        assertTrue(!hex.equals(SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, otherIv)),
                "the IV must actually be used");
    }

    @Test
    void explicitIvLengthIsValidated() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, new byte[16]));
        assertTrue(error.getMessage().contains("12"), error.getMessage());
    }

    /**
     * Library-wide rule: an "absent" IV is {@code null} <b>or</b> {@code new byte[0]}; both must
     * yield a random 12-byte IV, while any other length is rejected. The zero-length case must
     * therefore succeed, produce a fresh random IV per call (visible as a distinct first 24 hex
     * chars = 12 IV bytes) and still decrypt back to the plaintext.
     */
    @Test
    void emptyIvFallsBackToRandomTwelveByteIv() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String first = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, new byte[0]);
        String second = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, new byte[0]);

        // The IV is always emitted in front of the ciphertext: 12 bytes = 24 hex chars.
        assertTrue(first.length() > 24, "ciphertext must carry the IV prefix");
        assertEquals((12 + plainBytes.length + 16) * 2, first.length());
        assertTrue(!first.substring(0, 24).equals(second.substring(0, 24)),
                "an empty IV must be replaced by a fresh random IV on every call");
        assertTrue(!first.equals(second), "two random-IV ciphertexts must differ");

        assertArrayEquals(plainBytes, SM4Util.decryptToBytes(FIXED_KEY, first));
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(HexUtil.encodeHexStr(FIXED_KEY), first));

        // The Base64 / native entry points inherit the same rule.
        assertArrayEquals(plainBytes, SM4Util.decryptGcmNative(FIXED_KEY,
                SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, new byte[0])));
        assertArrayEquals(plainBytes, SM4Util.decryptGcmNative(FIXED_KEY,
                SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, new byte[0])));
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmJca(FIXED_KEY,
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, new byte[0])));
    }

    /** AAD variant of the empty-IV rule: random IV plus the AAD still bound by the tag. */
    @Test
    void emptyIvWithAadFallsBackToRandomTwelveByteIv() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        byte[] aad = "tenant-42".getBytes(StandardCharsets.UTF_8);
        String first = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, new byte[0], aad);
        String second = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, new byte[0], aad);

        assertEquals((12 + plainBytes.length + 16) * 2, first.length());
        assertTrue(!first.substring(0, 24).equals(second.substring(0, 24)),
                "an empty IV must be replaced by a fresh random IV on every call");
        assertArrayEquals(plainBytes, SM4Util.decryptToBytes(FIXED_KEY, first, aad));

        // Empty IV does not weaken the AAD: the tag still rejects a wrong/absent AAD.
        assertThrows(SecurityException.class, () -> SM4Util.decryptToBytes(FIXED_KEY, first),
                "a ciphertext sealed with AAD must not decrypt without it");

        // Base64 twin behaves identically.
        String base64 = SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, new byte[0], aad);
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, base64, aad));
    }

    // ========================
    // SM4-CBC / SM4-ECB（已废弃，仅兼容老系统）——向量见 testcase/sm4-modes/vectors.json
    // ========================

    /** vectors.json 里的固定 key（32 个 Hex 字符） */
    private static final String VECTOR_KEY_HEX = "0123456789abcdeffedcba9876543210";
    /** vectors.json 里 CBC 用例的固定 IV：00 01 02 ... 0f */
    private static final byte[] VECTOR_CBC_IV = HexUtil.decodeHexStr("000102030405060708090a0b0c0d0e0f");

    private static final String VECTOR_ECB_16B_PLAIN_HEX = "0123456789abcdeffedcba9876543210";
    private static final String VECTOR_ECB_16B_CIPHER_HEX =
            "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d2";

    private static final String VECTOR_CBC_16B_PLAIN_HEX = "0123456789abcdeffedcba9876543210";
    private static final String VECTOR_CBC_16B_CIPHER_HEX =
            "000102030405060708090a0b0c0d0e0fa9a268883a336315bac0c9c9ff350ab1e004a8baddb756f693cbc3f96c4baeae";

    private static final String VECTOR_CBC_UTF8_PLAIN_TEXT = "hello 国密 CBC";
    private static final String VECTOR_CBC_UTF8_PLAIN_HEX = "68656c6c6f20e59bbde5af8620434243";
    private static final String VECTOR_CBC_UTF8_CIPHER_HEX =
            "000102030405060708090a0b0c0d0e0f76ecdde6f43afff08cc19ea34c72aa1d97af151bba0fbf619d2b7f09a20b6299";

    private static final String VECTOR_ECB_EMPTY_CIPHER_HEX = "002a8a4efa863ccad024ac0300bb40d2";

    /** GB/T 32907-2016 附录 A 的单块标准向量（不依赖任何实现产物，优先断言） */
    private static final String GB_T_SINGLE_BLOCK_CIPHER_HEX = "681edf34d206965e86b3e94f536e4246";

    @Test
    void cbcEcbStandardSingleBlockVector() {
        // 先用标准向量把「SM4 分组加密本身」钉死，其余向量才有意义。
        byte[] plainBlock = HexUtil.decodeHexStr(VECTOR_ECB_16B_PLAIN_HEX);
        String ecbHex = SM4Util.encryptEcbHex(FIXED_KEY, plainBlock);
        assertTrue(ecbHex.startsWith(GB_T_SINGLE_BLOCK_CIPHER_HEX),
                "ECB 第一个分组必须是 GB/T 32907 标准向量，实际：" + ecbHex);
    }

    @Test
    void ecb16ByteVectorMatchesVectorsJson() {
        byte[] plain = HexUtil.decodeHexStr(VECTOR_ECB_16B_PLAIN_HEX);
        String cipherHex = SM4Util.encryptEcb(FIXED_KEY, plain);
        // 16 字节明文 -> PKCS#7 追加整块 0x10，所以是 32 字节密文
        assertEquals(VECTOR_ECB_16B_CIPHER_HEX, cipherHex);
        assertEquals(64, cipherHex.length());
        assertEquals(VECTOR_ECB_16B_CIPHER_HEX, SM4Util.encryptEcbHex(FIXED_KEY, plain));
        assertArrayEquals(plain, SM4Util.decryptEcbToBytes(FIXED_KEY, cipherHex));
    }

    @Test
    void cbc16ByteVectorMatchesVectorsJson() {
        byte[] plain = HexUtil.decodeHexStr(VECTOR_CBC_16B_PLAIN_HEX);
        String cipherHex = SM4Util.encryptCbc(FIXED_KEY, plain, VECTOR_CBC_IV);
        assertEquals(VECTOR_CBC_16B_CIPHER_HEX, cipherHex);
        // Hex(IV || C)：IV 16 字节前置 + 两个密文块 32 字节 = 48 字节 = 96 hex 字符
        assertEquals(96, cipherHex.length());
        assertTrue(cipherHex.startsWith(HexUtil.encodeHexStr(VECTOR_CBC_IV)),
                "CBC 密文必须以 IV 开头");
        assertEquals(VECTOR_CBC_16B_CIPHER_HEX, SM4Util.encryptCbcHex(FIXED_KEY, plain, VECTOR_CBC_IV));
        assertArrayEquals(plain, SM4Util.decryptCbcToBytes(FIXED_KEY, cipherHex));
    }

    @Test
    void cbcUtf8VectorMatchesVectorsJson() {
        byte[] plain = VECTOR_CBC_UTF8_PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        assertEquals(VECTOR_CBC_UTF8_PLAIN_HEX, HexUtil.encodeHexStr(plain), "UTF-8 编码必须与向量一致");
        String cipherHex = SM4Util.encryptCbc(FIXED_KEY, plain, VECTOR_CBC_IV);
        assertEquals(VECTOR_CBC_UTF8_CIPHER_HEX, cipherHex);
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT, SM4Util.decryptCbc(FIXED_KEY, cipherHex));
    }

    @Test
    void ecbEmptyVectorMatchesVectorsJson() {
        // 空明文合法：PKCS#7 产生恰好一个填充块，密文 16 字节
        String cipherHex = SM4Util.encryptEcb(FIXED_KEY, new byte[0]);
        assertEquals(VECTOR_ECB_EMPTY_CIPHER_HEX, cipherHex);
        assertEquals(16, HexUtil.decodeHexStr(cipherHex).length);
        assertArrayEquals(new byte[0], SM4Util.decryptEcbToBytes(FIXED_KEY, cipherHex));
        assertEquals("", SM4Util.decryptEcb(FIXED_KEY, cipherHex));
    }

    @Test
    void cbcAndEcbRoundTrip() {
        byte[] plain = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(plain, SM4Util.decryptCbcToBytes(FIXED_KEY,
                SM4Util.encryptCbc(FIXED_KEY, plain, VECTOR_CBC_IV)));
        assertEquals(PLAIN_TEXT, SM4Util.decryptCbc(FIXED_KEY,
                SM4Util.encryptCbc(FIXED_KEY, plain, VECTOR_CBC_IV)));

        assertArrayEquals(plain, SM4Util.decryptEcbToBytes(FIXED_KEY,
                SM4Util.encryptEcb(FIXED_KEY, plain)));
        assertEquals(PLAIN_TEXT, SM4Util.decryptEcb(FIXED_KEY, SM4Util.encryptEcb(FIXED_KEY, plain)));

        // 最短路径（UTF-8 + Hex key）也要能解回来
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT,
                SM4Util.decryptCbcHex(VECTOR_KEY_HEX, SM4Util.encryptCbcHex(VECTOR_KEY_HEX,
                        VECTOR_CBC_UTF8_PLAIN_TEXT)));
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT,
                SM4Util.decryptEcbHex(VECTOR_KEY_HEX, SM4Util.encryptEcbHex(VECTOR_KEY_HEX,
                        VECTOR_CBC_UTF8_PLAIN_TEXT)));
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT,
                SM4Util.decryptCbc(FIXED_KEY, SM4Util.encryptCbcHex(VECTOR_KEY_HEX, VECTOR_CBC_UTF8_PLAIN_TEXT)));
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT,
                SM4Util.decryptEcb(FIXED_KEY, SM4Util.encryptEcbHex(VECTOR_KEY_HEX, VECTOR_CBC_UTF8_PLAIN_TEXT)));
        // hex key 版解密必须能直接吃固定向量（跨语言 vectors.json 的 cbc_utf8）
        assertEquals(VECTOR_CBC_UTF8_PLAIN_TEXT,
                SM4Util.decryptCbcHex(VECTOR_KEY_HEX, VECTOR_CBC_UTF8_CIPHER_HEX));

        // ECB 是确定性的：同一 key + 明文 -> 同一密文
        assertEquals(SM4Util.encryptEcb(FIXED_KEY, plain), SM4Util.encryptEcb(FIXED_KEY, plain));
    }

    @Test
    void ecbBadPaddingIsRejected() {
        // 末字节从 ...d2 改成 ...d3：填充字节与长度不符，必须报错且不返回明文
        String badCipherHex = "681edf34d206965e86b3e94f536e4246002a8a4efa863ccad024ac0300bb40d3";
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptEcbToBytes(FIXED_KEY, badCipherHex));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptEcb(FIXED_KEY, badCipherHex));
    }

    @Test
    void cbcShortCiphertextIsRejected() {
        // 比「一个 IV + 一个密文块」短，不许猜测补齐
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptCbcToBytes(FIXED_KEY, "00112233"));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptCbc(FIXED_KEY, "00112233"));
        // 长度正确但填充非法时同样报错：用一个「末字节 0x00」的块构造成 CBC 密文。
        // 思路：ECB 加密 P 的第一个分组就是 E(P)，取它作 CBC 密文块、IV 全 0，解密即得 P。
        byte[] invalidPadBlock = new byte[16]; // 末字节 0x00，p = 0 不合法
        String invalidBlockCipher =
                SM4Util.encryptEcb(FIXED_KEY, invalidPadBlock).substring(0, 32);
        String craftedCbcHex = HexUtil.encodeHexStr(new byte[16]) + invalidBlockCipher;
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptCbcToBytes(FIXED_KEY, craftedCbcHex));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptCbc(FIXED_KEY, craftedCbcHex));
    }

    @Test
    void badHexKeyIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptEcbHex("zz", VECTOR_ECB_16B_PLAIN_HEX));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptCbcHex("zz", VECTOR_CBC_UTF8_PLAIN_TEXT));
    }

    @Test
    void shortKeyIsRejectedAndNotPadded() {
        byte[] plain = HexUtil.decodeHexStr(VECTOR_ECB_16B_PLAIN_HEX);
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptEcb(HexUtil.decodeHexStr("00112233"), plain));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptEcbHex("00112233", VECTOR_ECB_16B_PLAIN_HEX));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptCbc(HexUtil.decodeHexStr("00112233"), plain));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptEcbToBytes(HexUtil.decodeHexStr("00112233"), VECTOR_ECB_16B_CIPHER_HEX));
        assertThrows(IllegalArgumentException.class,
                () -> SM4Util.decryptCbcToBytes(HexUtil.decodeHexStr("00112233"), VECTOR_CBC_16B_CIPHER_HEX));
    }

    @Test
    void cbcExplicitIvLengthIsValidated() {
        byte[] plain = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SM4Util.encryptCbc(FIXED_KEY, plain, new byte[12]));
        assertTrue(error.getMessage().contains("16"), error.getMessage());
    }

    @Test
    void randomIvMakesCbcCiphertextsDifferButBothDecrypt() {
        byte[] plain = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String first = SM4Util.encryptCbc(FIXED_KEY, plain);
        String second = SM4Util.encryptCbc(FIXED_KEY, plain);

        assertTrue(!first.equals(second), "默认随机 IV：两次加密的密文必须不同");
        // 两段密文都以各自的 16 字节 IV 开头：Hex 长度 = 32(IV) + 16 的整数倍个密文字节
        assertEquals(first.length(), second.length());
        assertEquals(0, (first.length() - 32) % 32, "去掉 IV 后必须是整数个密文块");
        assertArrayEquals(plain, SM4Util.decryptCbcToBytes(FIXED_KEY, first));
        assertArrayEquals(plain, SM4Util.decryptCbcToBytes(FIXED_KEY, second));
        assertTrue(!first.substring(0, 32).equals(second.substring(0, 32)),
                "两次加密的随机 IV 必须不同");
    }

    @Test
    void generateCbcIvIsNeutralAndUsable() {
        byte[] iv1 = SM4Util.generateCbcIv();
        byte[] iv2 = SM4Util.generateCbcIv();
        assertEquals(16, iv1.length, "CBC IV 必须是 16 字节");
        assertTrue(!java.util.Arrays.equals(iv1, iv2), "两次生成的 IV 必须不同");

        byte[] plain = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipher = SM4Util.encryptCbc(FIXED_KEY, plain, iv1);
        assertEquals(HexUtil.encodeHexStr(iv1), cipher.substring(0, 32),
                "显式 IV 必须原样作为密文前缀");
        assertArrayEquals(plain, SM4Util.decryptCbcToBytes(FIXED_KEY, cipher));
    }

    // ========================
    // SM4-GCM AAD（附加认证数据）——8 种语言统一契约
    //
    // 契约要点：
    //   1. 线格式不变：Hex|Base64( IV[12] || CT || Tag[16] )，AAD 不进线格式；
    //   2. AAD 参与 Tag 计算，两端不一致必须抛异常，绝不返回明文；
    //   3. 空 AAD / 不传 AAD 的密文必须与旧接口逐字节相同（老密文零影响）。
    // ========================

    /** 非空 AAD：故意用带结构的文本，模拟"协议头/租户标识"这类真实用法 */
    private static final byte[] AAD_BYTES = "header-v1|tenant=acme|seq=7".getBytes(StandardCharsets.UTF_8);
    /** 空 AAD：语义等同"不传 AAD" */
    private static final byte[] EMPTY_AAD = new byte[0];

    @Test
    void gcmAadRoundTripHex() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        String cipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES);
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, cipherHex, AAD_BYTES));
        assertArrayEquals(plainBytes, SM4Util.decryptToBytes(FIXED_KEY, cipherHex, AAD_BYTES));
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmNativeToString(FIXED_KEY, cipherHex, AAD_BYTES));
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmJca(FIXED_KEY, cipherHex, AAD_BYTES));

        // 线格式不变：仍然是 IV(12) + 密文(16) + Tag(16) = 44 字节 = 88 hex 字符
        assertEquals((FIXED_IV.length + plainBytes.length + 16) * 2, cipherHex.length());
        assertTrue(cipherHex.startsWith(HexUtil.encodeHexStr(FIXED_IV)), "密文仍以 IV 开头");

        // Native(BC lightweight) 与 JCA 两条路径在相同 key/IV/AAD 下必须逐字节一致
        byte[] jcaRaw = Base64Util.decodeBase64Str(
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV, AAD_BYTES));
        assertEquals(cipherHex, HexUtil.encodeHexStr(jcaRaw), "Native 与 JCA 的 AAD 密文必须一致");
        byte[] nativeRaw = Base64Util.decodeBase64Str(
                SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES));
        assertEquals(cipherHex, HexUtil.encodeHexStr(nativeRaw), "Native 的 AAD 密文必须与 Hex API 一致");
    }

    @Test
    void gcmAadRoundTripBase64() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        String cipherBase64 = SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES);
        assertTrue(Base64Util.isBase64String(cipherBase64), "Base64 输出必须是合法 Base64");
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, cipherBase64, AAD_BYTES));
        assertArrayEquals(plainBytes, SM4Util.decryptGcmJcaToBytes(FIXED_KEY, cipherBase64, AAD_BYTES));
        assertArrayEquals(plainBytes, SM4Util.decryptGcmNative(FIXED_KEY, cipherBase64, AAD_BYTES));

        // 同一个 IV 下，Base64 与 Hex 表示的必须是同一段字节
        String cipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES);
        assertEquals(cipherHex,
                HexUtil.encodeHexStr(Base64Util.decodeBase64Str(cipherBase64)),
                "Base64 与 Hex 的 AAD 密文必须是同一段字节");
        // JCA 加密(PUT 字符串版)同样能被 AAD 解密端读回
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY,
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV, AAD_BYTES), AAD_BYTES));
    }

    /**
     * AAD 不一致必须失败：错的 AAD、不传 AAD、换成另一串 AAD，全部抛 SecurityException，
     * 而且异常类型与 Tag 篡改完全同类（同一句 message），绝不返回明文。
     */
    @Test
    void gcmAadMismatchIsRejectedAndNeverReturnsPlaintext() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        String cipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES);
        byte[] wrongAad = "header-v1|tenant=acme|seq=8".getBytes(StandardCharsets.UTF_8);

        // 1) 解密端传了另一串 AAD
        SecurityException wrongAadError = assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcm(FIXED_KEY, cipherHex, wrongAad),
                "AAD 不一致必须失败");
        assertTrue(wrongAadError.getMessage().contains("AAD"), wrongAadError.getMessage());

        // 2) 解密端完全不传 AAD（旧调用方拿 AAD 密文来解的典型误用）
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcm(FIXED_KEY, cipherHex),
                "带 AAD 的密文不允许在无 AAD 的情况下解出明文");
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptToBytes(FIXED_KEY, cipherHex),
                "带 AAD 的密文不允许在无 AAD 的情况下解出明文");
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmNative(FIXED_KEY, cipherHex),
                "Native 路径同样必须拒绝");
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcmJcaToBytes(FIXED_KEY, cipherHex),
                "JCA 路径同样必须拒绝");

        // 3) 传空数组也不能被当成"等价于不传"而放行
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcm(FIXED_KEY, cipherHex, EMPTY_AAD));

        // 4) 反向：无 AAD 的密文 + 传了 AAD，同样必须失败（不能静默忽略 AAD）
        String noAadCipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV);
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcm(FIXED_KEY, noAadCipherHex, AAD_BYTES));

        // 对照组：正确的 AAD 才能解出来，说明上面的失败确实来自 AAD 不匹配而不是接口坏了
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, cipherHex, AAD_BYTES));
    }

    /**
     * 硬要求：空 AAD（不传 / null / 空数组）的密文必须与旧接口逐字节相同。
     * 也即 AAD 为空时完全不参与 GHASH，老密文、老调用方零影响。
     */
    @Test
    void emptyAadIsByteIdenticalToNoAad() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        String legacyHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV);
        String emptyAadHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, EMPTY_AAD);
        String nullAadHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, null);

        assertEquals(legacyHex, emptyAadHex, "空 AAD 的 Hex 密文必须与旧接口逐字节相同");
        assertEquals(legacyHex, nullAadHex, "null AAD 的 Hex 密文必须与旧接口逐字节相同");

        String legacyBase64 = SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV);
        assertEquals(legacyBase64, SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV, EMPTY_AAD),
                "空 AAD 的 Base64 密文必须与旧接口逐字节相同");
        assertEquals(legacyBase64, SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV, null));

        // Native / JCA 两条旧路径也必须与 AAD 版（空 AAD）完全同字节
        assertEquals(legacyHex, HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV, EMPTY_AAD))));
        assertEquals(legacyHex, HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV, EMPTY_AAD))));

        // 空 AAD 与旧接口可互相解密（双向兼容）
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, emptyAadHex, EMPTY_AAD));
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, legacyHex, EMPTY_AAD));
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, emptyAadHex));
    }

    /**
     * AAD 只进 Tag、不进线格式：相同 key/IV 下，带 AAD 与不带 AAD 的密文体（IV+CT）完全一样，
     * 只有末尾 16 字节 Tag 不同。这条断言把"线格式不变"钉死。
     */
    @Test
    void aadChangesOnlyTheTagNotTheWireLayout() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        byte[] noAad = HexUtil.decodeHexStr(SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV));
        byte[] withAad = HexUtil.decodeHexStr(SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES));

        assertEquals(noAad.length, withAad.length, "AAD 不得改变密文长度（不进线格式）");
        int tagStart = withAad.length - 16;
        assertArrayEquals(java.util.Arrays.copyOfRange(noAad, 0, tagStart),
                java.util.Arrays.copyOfRange(withAad, 0, tagStart),
                "IV 与密文体必须与无 AAD 版本完全相同，差异只在 Tag");
        assertTrue(!java.util.Arrays.equals(
                        java.util.Arrays.copyOfRange(noAad, tagStart, noAad.length),
                        java.util.Arrays.copyOfRange(withAad, tagStart, withAad.length)),
                "AAD 必须真正参与 Tag 计算");
    }

    /**
     * 统一实现方向（1.8.0）：每个带 AAD 入参的函数都必须有一条"不传 AAD"的调用路径，
     * 实现就是委托带 AAD 的版本并传 null。这里把"委托"钉死成可观测行为：
     * 固定 key + 固定 12 字节 IV 下，无 AAD 重载与显式传 null 的重载必须逐字节相同。
     */
    @Test
    void noAadOverloadsArePureDelegationToAadVersion() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        // a) 固定 key + 固定 12 字节 IV：encryptGcmHex(key,plain,iv) == encryptGcmHex(key,plain,iv,null)
        String noAadHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV);
        String explicitNullHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, null);
        assertEquals(explicitNullHex, noAadHex, "无 AAD 重载必须等价于 aad=null");
        assertArrayEquals(HexUtil.decodeHexStr(explicitNullHex), HexUtil.decodeHexStr(noAadHex),
                "无 AAD 重载与 aad=null 必须逐字节相同");

        // Base64 侧同理
        assertEquals(SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV, null),
                SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV),
                "Base64 无 AAD 重载必须等价于 aad=null");

        // 旧 Native / JCA 的 3 参 / 2 参重载同样是纯委托（逐字节同一密文）
        assertEquals(HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                        SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV, null))),
                HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                        SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV))),
                "native 无 AAD 重载必须等价于 aad=null");
        assertEquals(HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                        SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV, null))),
                HexUtil.encodeHexStr(Base64Util.decodeBase64Str(
                        SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV))),
                "JCA 无 AAD 重载必须等价于 aad=null");
    }

    /**
     * 无 AAD 调用路径必须真的可用：无 AAD 加密 → decryptGcm(key,ct,null) 成功且明文一致；
     * 反过来，带非空 AAD 的密文用无 AAD 的 decryptGcm(key,ct) 必须抛 SecurityException。
     */
    @Test
    void noAadPathDecryptsWithExplicitNullAadAndRejectsAadCiphertext() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        // c) 无 AAD 加密 → decryptGcm(key, ct, null) 成功、明文一致
        String noAadCipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV);
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, noAadCipherHex, null),
                "显式 aad=null 必须能解无 AAD 密文");

        // b) 非空 AAD 加密的密文，用无 AAD 的 decryptGcm(key, ct) 必须抛异常
        String aadCipherHex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV, AAD_BYTES);
        assertThrows(SecurityException.class,
                () -> SM4Util.decryptGcm(FIXED_KEY, aadCipherHex),
                "带 AAD 的密文用无 AAD 路径解密必须失败");
    }

    /**
     * 新增的"随机 IV + 无 AAD"便捷重载：不需要 AAD 的调用方不必自己生成 IV。
     * 输出长度必须是 12 + len(CT) + 16 字节的 Hex，且能被 decryptGcm(key, ct) 解回。
     */
    @Test
    void randomIvNoAadConvenienceOverloads() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);

        // d) Hex 版：长度 = (12 + len(CT) + 16) * 2 个 hex 字符
        String hex = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes);
        assertEquals((12 + plainBytes.length + 16) * 2, hex.length(),
                "输出必须是 Hex(IV[12] || CT || Tag[16])");
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, hex),
                "随机 IV 无 AAD 密文必须能被无 AAD 解密路径解回");
        // 明文为空也要成立：只剩 IV + Tag
        String emptyHex = SM4Util.encryptGcmHex(FIXED_KEY, new byte[0]);
        assertEquals((12 + 16) * 2, emptyHex.length());
        assertArrayEquals(new byte[0], SM4Util.decryptGcm(FIXED_KEY, emptyHex));

        // Base64 版：同一段字节，长度 = 12 + len(CT) + 16，且可解回
        String base64 = SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes);
        assertEquals(12 + plainBytes.length + 16, Base64Util.decodeBase64Str(base64).length,
                "Base64 输出长度必须是 IV(12)+CT+Tag(16) 字节");
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, base64));

        // IV 确实随机：两次调用前缀不同（12 字节随机前缀，碰撞概率可忽略）
        String again = SM4Util.encryptGcmHex(FIXED_KEY, plainBytes);
        assertTrue(!hex.substring(0, 24).equals(again.substring(0, 24)),
                "两次便捷调用的随机 IV 不应相同");
    }

    /** 旧公开签名回归：不传 AAD 的老方法全部仍然可用且互相兼容。 */
    @Test
    void legacyGcmSignaturesStillWork() {
        byte[] plainBytes = PLAIN_TEXT.getBytes(StandardCharsets.UTF_8);
        byte[] iv = SM4Util.generateGcmIv();
        assertEquals(12, iv.length);

        // 旧的 Native（BC lightweight，Base64 输出）
        String nativeCipher = SM4Util.encryptGcmNative(FIXED_KEY, plainBytes, FIXED_IV);
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmNativeToString(FIXED_KEY, nativeCipher));
        assertArrayEquals(plainBytes, SM4Util.decryptGcmNative(FIXED_KEY,
                SM4Util.encryptGcmNative(FIXED_KEY, plainBytes)));

        // 旧的 JCA（Base64 输出）
        String jcaCipher = SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV);
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmJca(FIXED_KEY, jcaCipher));
        assertEquals(PLAIN_TEXT, SM4Util.decryptGcmJca(FIXED_KEY,
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT)));
        assertArrayEquals(plainBytes, SM4Util.decryptGcmJcaToBytes(FIXED_KEY,
                SM4Util.encryptGcmJca(FIXED_KEY, PLAIN_TEXT, FIXED_IV)));

        // 规范入口
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(FIXED_KEY, SM4Util.encryptGcmHex(FIXED_KEY, plainBytes, FIXED_IV)));
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(FIXED_KEY, SM4Util.encryptGcmBase64(FIXED_KEY, plainBytes, FIXED_IV)));
        assertArrayEquals(plainBytes, SM4Util.decryptGcm(FIXED_KEY, SM4Util.encrypt(FIXED_KEY, plainBytes)));
        assertEquals(PLAIN_TEXT, SM4Util.decrypt(HexUtil.encodeHexStr(FIXED_KEY),
                SM4Util.encrypt(HexUtil.encodeHexStr(FIXED_KEY), PLAIN_TEXT)));
    }

}
