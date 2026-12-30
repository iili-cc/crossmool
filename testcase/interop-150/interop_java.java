// crossmool 1.5.0 cross-language interop probe (Java side).
//
// Produce mode:  java interop_java <out.json>   -> writes the reference vector file
// Verify mode:   java interop_java verify <ref.json>
// No argument:   prints the vector to stdout
//
// Exit code 0 means every checkpoint passed.
//
// Runtime classpath (Windows):
//   <dir with interop_java.class>;<java/crossmool/target/classes>;<bcprov-jdk18on-1.84.jar>
//
// Wire conventions shared by all Crossmool languages (1.5.0):
//   * SM2 public key: uncompressed SEC1 point, 65 bytes, 04||X||Y
//   * SM2 private key: raw scalar, 32 bytes
//   * SM2 signature: DER SEQUENCE of (r, s), user ID 1234567812345678
//   * SM2 ciphertext: C1C3C2 (BC default for SM2Engine.Mode.C1C3C2), C1 uncompressed 65 bytes
//   * SM4-GCM: 12-byte IV, 128-bit tag, wire format Hex(IV||ciphertext||tag)
//   * empty plaintext is rejected with the message "plaintext must not be empty"
import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;
import cc.iili.tools.crossmool.tool.SM2Util;
import cc.iili.tools.crossmool.tool.SM3Util;
import cc.iili.tools.crossmool.tool.SM4Util;
import cc.iili.tools.crossmool.util.HexUtil;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class interop_java {

    /** Same UTF-8 message in every language: "Hello, <chinese interop test data>". */
    private static final String MSG = "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e";

    private static final String LANG = "java";
    private static final String VERSION = "1.10.0";

    /** Fixed constants of the interop contract; never regenerate them per run. */
    private static final Map<String, String> K = new LinkedHashMap<>();

    static {
        K.put("sm2_enc_priv", "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03");
        K.put("sm2_enc_pub", "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356");
        K.put("sm2_sig_priv", "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3");
        K.put("sm2_sig_pub", "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226");
        K.put("sm4_key", "0123456789abcdeffedcba9876543210");
        // Fixed IV: the interop vectors must be byte-identical everywhere, so no random IV here.
        K.put("sm4_iv", "000102030405060708090a0b");
        // 1.6.0 deprecated compat modes need a 16-byte IV; fixed so the record reproduces.
        K.put("hmac_key", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    }

    /** 16-byte IV for the deprecated SM4-CBC compatibility vectors. */
    private static final String CBC_IV = "000102030405060708090a0b0c0d0e0f";

    private static final String EMPTY_PLAINTEXT_MESSAGE = "plaintext must not be empty";

    // 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", plus the same AAD with its
    // last hex digit bumped ("order-id:1002") for the mismatch checkpoints.
    private static final String AAD_HEX = "6f726465722d69643a31303031";
    private static final String AAD_WRONG_HEX = "6f726465722d69643a31303032";

    // 1.8.0 residual fixtures (NEW-CHECKPOINTS.md §1/§2): the long payload is the
    // rising range 0x00..0xFF (256 bytes) plus a 44-byte ASCII run, so exactly 300
    // bytes / 600 hex chars under a fixed SM4-GCM key and IV.
    private static final byte[] PAYLOAD_300_ASCII =
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PAYLOAD_300 = buildPayload300();
    // Raw private scalars for the upper-bound contract: n-1 can never sign (1+d is
    // not invertible mod n), n-2 is the positive control.
    private static final String PRIV_SCALAR_NM1 = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
    private static final String PRIV_SCALAR_NM2 = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121";

    private static byte[] buildPayload300() {
        byte[] out = new byte[256 + PAYLOAD_300_ASCII.length];
        for (int i = 0; i < 256; i++) {
            out[i] = (byte) i;
        }
        System.arraycopy(PAYLOAD_300_ASCII, 0, out, 256, PAYLOAD_300_ASCII.length);
        if (out.length != 300) {
            throw new IllegalStateException(
                    "payload_300 construction is " + out.length + " bytes, expected 300");
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 2 && "verify".equals(args[0])) {
            System.exit(verify(args[1]));
        }
        String payload = produce();
        if (args.length >= 1) {
            Files.writeString(Path.of(args[0]), payload, StandardCharsets.UTF_8);
            System.out.println("wrote " + args[0]);
        } else {
            System.out.println(payload);
        }
    }

    private static String q(String value) {
        return "\"" + value + "\"";
    }

    private static String produce() {
        String digestHex = SM3Util.digestToStr(MSG, false);
        String hmacHex = SM3Util.hmacToStr(K.get("hmac_key"), MSG, false);
        String cipherHex = SM2Util.encryptToHex(K.get("sm2_enc_pub"), MSG);
        String sigHex = SM2Util.signToHex(K.get("sm2_sig_priv"), MSG);
        String sm4Hex = SM4Util.encryptGcmHex(SM4Util.parseHexKey(K.get("sm4_key")),
                MSG.getBytes(StandardCharsets.UTF_8), SM4Util.parseHexKey(K.get("sm4_iv")));

        // encrypt_sign: the signature covers the ciphertext rendered as a lowercase hex string,
        // which is exactly what encryptSign does; verify mode re-checks that convention by
        // verifying the reference signature against the reference ciphertext string.
        CiphertextSignaturePair pair =
                SM2Util.encryptSign(K.get("sm2_enc_pub"), K.get("sm2_sig_priv"), MSG, false);

        List<String> parts = new ArrayList<>();
        parts.add("  \"meta\": {\"lang\": " + q(LANG) + ", \"version\": " + q(VERSION) + "}");
        parts.add("  \"sm3\": {\"digest_hex\": " + q(digestHex) + "}");
        parts.add("  \"sm3_hmac\": {\"hmac_hex\": " + q(hmacHex) + "}");
        parts.add("  \"sm2_encrypt\": {\"cipher_hex\": " + q(cipherHex) + "}");
        parts.add("  \"sm2_sign\": {\"signature_hex\": " + q(sigHex) + "}");
        parts.add("  \"sm2_encrypt_sign\": {\"cipher_hex\": " + q(pair.getCiphertext())
                + ", \"signature_hex\": " + q(pair.getSignature()) + "}");
        parts.add("  \"sm4\": {\"key_hex\": " + q(K.get("sm4_key")) + ", \"cipher_hex\": " + q(sm4Hex) + "}");
        // 1.7.0: Base64 transport encoding of the same GCM ciphertext, and the
        // HMAC-SM3 of the empty message (compared, not merely round-tripped).
        String sm4B64 = SM4Util.encryptGcmBase64(SM4Util.parseHexKey(K.get("sm4_key")),
                MSG.getBytes(StandardCharsets.UTF_8), SM4Util.parseHexKey(K.get("sm4_iv")));
        parts.add("  \"sm4_base64\": {\"key_hex\": " + q(K.get("sm4_key"))
                + ", \"cipher_b64\": " + q(sm4B64) + "}");
        parts.add("  \"sm3_hmac_empty\": {\"hmac_hex\": " + q(SM3Util.hmacToStr(K.get("hmac_key"), "", false)) + "}");

        // 1.6.0 deprecated compat modes. Fixed 16-byte IV so the emitted record is
        // reproducible; the two encrypt calls are followed by a local decrypt below
        // so a broken build fails here instead of poisoning the matrix.
        String cbcHex = SM4Util.encryptCbcHex(SM4Util.parseHexKey(K.get("sm4_key")),
                MSG.getBytes(StandardCharsets.UTF_8), SM4Util.parseHexKey(CBC_IV));
        String ecbHex = SM4Util.encryptEcbHex(SM4Util.parseHexKey(K.get("sm4_key")),
                MSG.getBytes(StandardCharsets.UTF_8));
        if (!MSG.equals(SM4Util.decryptCbc(SM4Util.parseHexKey(K.get("sm4_key")), cbcHex))) {
            throw new IllegalStateException("SM4-CBC round-trip mismatch");
        }
        if (!MSG.equals(SM4Util.decryptEcb(SM4Util.parseHexKey(K.get("sm4_key")), ecbHex))) {
            throw new IllegalStateException("SM4-ECB round-trip mismatch");
        }
        parts.add("  \"sm4_cbc\": {\"key_hex\": " + q(K.get("sm4_key")) + ", \"iv_hex\": " + q(CBC_IV)
                + ", \"cipher_hex\": " + q(cbcHex) + "}");
        parts.add("  \"sm4_ecb\": {\"key_hex\": " + q(K.get("sm4_key")) + ", \"cipher_hex\": " + q(ecbHex) + "}");

        // 1.8.0 SM4-GCM with optional AAD. AAD is authenticated by the tag and never
        // carried on the wire, so it is echoed as a shared parameter. The empty-AAD
        // record must be byte-identical to the pre-AAD one.
        byte[] key = SM4Util.parseHexKey(K.get("sm4_key"));
        byte[] iv = SM4Util.parseHexKey(K.get("sm4_iv"));
        byte[] msgBytes = MSG.getBytes(StandardCharsets.UTF_8);
        byte[] aad = HexUtil.decodeHexStr(AAD_HEX);
        String aadCipher = SM4Util.encryptGcmHex(key, msgBytes, iv, aad);
        String aadCipherNoAad = SM4Util.encryptGcmHex(key, msgBytes, iv);
        String aadCipherEmptyAad = SM4Util.encryptGcmHex(key, msgBytes, iv, new byte[0]);
        boolean aadMismatchRejected = true;
        for (byte[] badAad : new byte[][] {HexUtil.decodeHexStr(AAD_WRONG_HEX), new byte[0]}) {
            try {
                SM4Util.decryptToBytes(key, aadCipher, badAad);
                aadMismatchRejected = false;
            } catch (RuntimeException ex) {
                // Expected: authentication failure, plaintext is never returned.
            }
        }
        parts.add("  \"sm4_aad\": {\"key_hex\": " + q(K.get("sm4_key"))
                + ", \"iv_hex\": " + q(K.get("sm4_iv"))
                + ", \"aad_hex\": " + q(AAD_HEX)
                + ", \"cipher_hex\": " + q(aadCipher)
                + ", \"cipher_hex_no_aad\": " + q(aadCipherNoAad)
                + ", \"cipher_hex_empty_aad\": " + q(aadCipherEmptyAad)
                + ", \"aad_mismatch_rejected\": " + aadMismatchRejected + "}");

        // 1.8.0 residual sections (NEW-CHECKPOINTS.md §1/§2): the long payload under a
        // fixed key/IV (deterministic GCM), a bare 64-byte SM2 public key, and the raw
        // private-scalar upper bound. Every value comes from a real call.
        String payloadHex = HexUtil.encodeHexStr(PAYLOAD_300);
        String payloadCipherHex = SM4Util.encryptGcmHex(key, PAYLOAD_300, iv);
        String payloadCipherB64 = SM4Util.encryptGcmBase64(key, PAYLOAD_300, iv);
        String payloadDecryptHex = HexUtil.encodeHexStr(SM4Util.decryptToBytes(key, payloadCipherHex));
        if (!payloadDecryptHex.equalsIgnoreCase(payloadHex)) {
            throw new IllegalStateException("payload_300 self-check: decrypted plaintext mismatch");
        }
        parts.add("  \"payload_300\": {\"payload_hex\": " + q(payloadHex)
                + ", \"cipher_hex\": " + q(payloadCipherHex)
                + ", \"cipher_b64\": " + q(payloadCipherB64)
                + ", \"decrypt_hex\": " + q(payloadDecryptHex) + "}");

        // The 128-hex-char X||Y form (no 0x04 prefix) must encrypt, sign and self-verify.
        String rawPubHex = K.get("sm2_enc_pub").substring(2);
        String rawPubCipherHex = SM2Util.encryptToHex(rawPubHex, MSG);
        String rawPubSigHex = SM2Util.signToHex(K.get("sm2_enc_priv"), MSG);
        boolean rawPubSelfOk;
        try {
            rawPubSelfOk = MSG.equals(SM2Util.decrypt(K.get("sm2_enc_priv"), rawPubCipherHex))
                    && SM2Util.verify(rawPubHex, MSG, rawPubSigHex);
        } catch (RuntimeException ex) {
            System.err.println("raw_pub_64 self-check threw: " + ex);
            rawPubSelfOk = false;
        }
        parts.add("  \"raw_pub_64\": {\"pub_hex\": " + q(rawPubHex)
                + ", \"cipher_hex\": " + q(rawPubCipherHex)
                + ", \"sig_hex\": " + q(rawPubSigHex)
                + ", \"self_ok\": " + rawPubSelfOk + "}");

        String nm1Error = signWithRawScalarError(PRIV_SCALAR_NM1);
        String nm2Error = signWithRawScalarError(PRIV_SCALAR_NM2);
        parts.add("  \"scalar_nm1\": {\"priv_hex\": " + q(PRIV_SCALAR_NM1)
                + ", \"rejected\": " + (nm1Error != null)
                + ", \"error\": " + qs(nm1Error)
                + ", \"nm2_accepted\": " + (nm2Error == null) + "}");
        return "{\n" + String.join(",\n", parts) + "\n}";
    }

    /**
     * Signs with a raw private scalar. Returns null when the scalar is accepted, otherwise the
     * exception type and message, so the emitter can report the real rejection reason.
     */
    private static String signWithRawScalarError(String privHex) {
        try {
            SM2Util.signToHex(privHex, MSG);
            return null;
        } catch (RuntimeException ex) {
            return ex.getClass().getSimpleName() + ": " + ex.getMessage();
        }
    }

    /** JSON string literal with minimal escaping, for messages taken from exceptions. */
    private static String qs(String value) {
        if (value == null) {
            return "\"\"";
        }
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    /** Extracts "obj": { ... } and then "key": "value" from a flat reference document. */
    private static String field(String json, String obj, String key) {
        // Match the full "obj": token so "sm2_encrypt" never matches the "sm2_encrypt_sign" object.
        int at = json.indexOf(q(obj) + ":");
        if (at < 0) {
            at = json.indexOf(q(obj));
        }
        if (at < 0) {
            return null;
        }
        int open = json.indexOf('{', at);
        int end = json.indexOf('}', open);
        if (open < 0 || end < 0) {
            return null;
        }
        String body = json.substring(open + 1, end);
        int kat = body.indexOf(q(key));
        if (kat < 0) {
            return null;
        }
        int colon = body.indexOf(':', kat);
        int vopen = body.indexOf('"', colon);
        int vclose = body.indexOf('"', vopen + 1);
        if (colon < 0 || vopen < 0 || vclose < 0) {
            return null;
        }
        return body.substring(vopen + 1, vclose);
    }

    /**
     * Self-check of the empty-plaintext contract: the Java side must reject an empty plaintext
     * with the shared message. This is language-independent evidence, not a comparison against
     * the reference file.
     */
    private static boolean emptyPlaintextRejected(List<String> problems) {
        try {
            SM2Util.encrypt(K.get("sm2_enc_pub"), "");
            problems.add("encrypting an empty plaintext did not throw");
            return false;
        } catch (IllegalArgumentException ex) {
            if (!EMPTY_PLAINTEXT_MESSAGE.equals(ex.getMessage())) {
                problems.add("empty plaintext rejected with an unexpected message: " + ex.getMessage());
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("empty plaintext rejected with a non-IllegalArgumentException: " + ex);
            return false;
        }
    }

    /**
     * Extracts a non-string JSON token (boolean/number) from "obj": { ... } as raw text.
     * The string-only {@link #field} helper cannot read {@code aad_mismatch_rejected}.
     */
    private static String rawField(String json, String obj, String key) {
        int at = json.indexOf(q(obj) + ":");
        if (at < 0) {
            at = json.indexOf(q(obj));
        }
        if (at < 0) {
            return null;
        }
        int open = json.indexOf('{', at);
        int end = json.indexOf('}', open);
        if (open < 0 || end < 0) {
            return null;
        }
        String body = json.substring(open + 1, end);
        int kat = body.indexOf(q(key));
        if (kat < 0) {
            return null;
        }
        int colon = body.indexOf(':', kat);
        if (colon < 0) {
            return null;
        }
        int start = colon + 1;
        while (start < body.length() && Character.isWhitespace(body.charAt(start))) {
            start++;
        }
        int stop = start;
        while (stop < body.length() && body.charAt(stop) != ',' && body.charAt(stop) != '}') {
            stop++;
        }
        String token = body.substring(start, stop).trim();
        return token.isEmpty() ? null : token;
    }

    // ---- 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3) -------------------------

    /** payload_hex must re-encrypt, under the fixed key/IV, to the producer's ciphertext. */
    private static boolean longPayloadDetOk(String json, List<String> problems) {
        String payloadHex = field(json, "payload_300", "payload_hex");
        String cipherHex = field(json, "payload_300", "cipher_hex");
        if (payloadHex == null || payloadHex.isEmpty() || cipherHex == null || cipherHex.isEmpty()) {
            problems.add("reference field payload_300.payload_hex / cipher_hex is missing or empty");
            return false;
        }
        try {
            String mine = SM4Util.encryptGcmHex(SM4Util.parseHexKey(K.get("sm4_key")),
                    HexUtil.decodeHexStr(payloadHex), SM4Util.parseHexKey(K.get("sm4_iv")));
            if (!mine.equalsIgnoreCase(cipherHex)) {
                problems.add("reference payload_300.cipher_hex is not the deterministic SM4-GCM output of payload_hex");
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("re-encrypting reference payload_300.payload_hex failed: " + ex);
            return false;
        }
    }

    /** Decrypting the producer's hex ciphertext must reproduce payload_hex. */
    private static boolean longPayloadDecOk(String json, List<String> problems) {
        String payloadHex = field(json, "payload_300", "payload_hex");
        String cipherHex = field(json, "payload_300", "cipher_hex");
        if (payloadHex == null || payloadHex.isEmpty() || cipherHex == null || cipherHex.isEmpty()) {
            problems.add("reference field payload_300.payload_hex / cipher_hex is missing or empty");
            return false;
        }
        try {
            String plainHex = HexUtil.encodeHexStr(
                    SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), cipherHex));
            if (!plainHex.equalsIgnoreCase(payloadHex)) {
                problems.add("decrypted reference payload_300.cipher_hex does not match payload_hex");
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("decrypt reference payload_300.cipher_hex failed: " + ex);
            return false;
        }
    }

    /** Decrypting the producer's Base64 ciphertext must reproduce payload_hex. */
    private static boolean longPayloadB64Ok(String json, List<String> problems) {
        String payloadHex = field(json, "payload_300", "payload_hex");
        String cipherB64 = field(json, "payload_300", "cipher_b64");
        if (payloadHex == null || payloadHex.isEmpty() || cipherB64 == null || cipherB64.isEmpty()) {
            problems.add("reference field payload_300.payload_hex / cipher_b64 is missing or empty");
            return false;
        }
        try {
            String plainHex = HexUtil.encodeHexStr(
                    SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), cipherB64));
            if (!plainHex.equalsIgnoreCase(payloadHex)) {
                problems.add("decrypted reference payload_300.cipher_b64 does not match payload_hex");
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("decrypt reference payload_300.cipher_b64 failed: " + ex);
            return false;
        }
    }

    /** The producer's bare 64-byte public key record must decrypt with our own ENC_PRIV. */
    private static boolean rawPub64DecOk(String json, List<String> problems) {
        String pubHex = field(json, "raw_pub_64", "pub_hex");
        String cipherHex = field(json, "raw_pub_64", "cipher_hex");
        if (pubHex == null || pubHex.length() != 128) {
            problems.add("reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key");
            return false;
        }
        if (cipherHex == null || cipherHex.isEmpty()) {
            problems.add("reference field raw_pub_64.cipher_hex is missing or empty");
            return false;
        }
        try {
            if (!MSG.equals(SM2Util.decrypt(K.get("sm2_enc_priv"), cipherHex))) {
                problems.add("decrypted reference raw_pub_64.cipher_hex does not match the fixed message");
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("decrypt reference raw_pub_64.cipher_hex failed: " + ex);
            return false;
        }
    }

    /** The producer's signature must verify after importing the bare 64-byte public key. */
    private static boolean rawPub64VerOk(String json, List<String> problems) {
        String pubHex = field(json, "raw_pub_64", "pub_hex");
        String sigHex = field(json, "raw_pub_64", "sig_hex");
        if (pubHex == null || pubHex.length() != 128) {
            problems.add("reference raw_pub_64.pub_hex is not a bare 64-byte SM2 public key");
            return false;
        }
        if (sigHex == null || sigHex.isEmpty()) {
            problems.add("reference field raw_pub_64.sig_hex is missing or empty");
            return false;
        }
        try {
            if (!SM2Util.verify(pubHex, MSG, sigHex)) {
                problems.add("reference raw_pub_64.sig_hex did not verify against the bare 64-byte public key");
                return false;
            }
            return true;
        } catch (RuntimeException ex) {
            problems.add("verify reference raw_pub_64.sig_hex failed: " + ex);
            return false;
        }
    }

    /** Data checkpoint: the producer must report n-1 rejected and n-2 accepted. */
    private static boolean scalarBoundsOk(String json, List<String> problems) {
        String rejected = rawField(json, "scalar_nm1", "rejected");
        String nm2 = rawField(json, "scalar_nm1", "nm2_accepted");
        if (rejected == null || nm2 == null) {
            problems.add("reference section scalar_nm1 is missing rejected / nm2_accepted");
            return false;
        }
        boolean rejectedOk = "true".equalsIgnoreCase(rejected);
        boolean nm2Ok = "true".equalsIgnoreCase(nm2);
        if (!rejectedOk) {
            problems.add("reference scalar_nm1.rejected is not true: d = n-1 was not rejected");
        }
        if (!nm2Ok) {
            problems.add("reference scalar_nm1.nm2_accepted is not true: d = n-2 was rejected");
        }
        return rejectedOk && nm2Ok;
    }

    private static int verify(String path) throws Exception {
        String json = Files.readString(Path.of(path), StandardCharsets.UTF_8);
        List<String> problems = new ArrayList<>();
        Map<String, Boolean> results = new LinkedHashMap<>();

        // meta is informational: a 1.4.x reference file has none, which is tolerated.
        String refLang = field(json, "meta", "lang");
        String refVersion = field(json, "meta", "version");

        String digest = field(json, "sm3", "digest_hex");
        if (digest == null || digest.isEmpty()) {
            problems.add("reference field sm3.digest_hex is missing or empty");
        } else {
            results.put("sm3_ref_ok", digest.equals(SM3Util.digestToStr(MSG, false)));
        }

        String mac = field(json, "sm3_hmac", "hmac_hex");
        if (mac == null || mac.isEmpty()) {
            problems.add("reference field sm3_hmac.hmac_hex is missing or empty");
        } else {
            results.put("sm3_hmac_ref_ok", mac.equals(SM3Util.hmacToStr(K.get("hmac_key"), MSG, false)));
        }

        String encCt = field(json, "sm2_encrypt", "cipher_hex");
        if (encCt == null || encCt.isEmpty()) {
            problems.add("reference field sm2_encrypt.cipher_hex is missing or empty");
        } else {
            try {
                results.put("sm2_dec_ok", MSG.equals(SM2Util.decrypt(K.get("sm2_enc_priv"), encCt)));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm2_encrypt ciphertext failed: " + ex.getMessage());
            }
        }

        String sig = field(json, "sm2_sign", "signature_hex");
        if (sig == null || sig.isEmpty()) {
            problems.add("reference field sm2_sign.signature_hex is missing or empty");
        } else {
            results.put("sm2_ver_ok", SM2Util.verify(K.get("sm2_sig_pub"), MSG, sig));
        }

        // encrypt_sign: verify the signature over the ciphertext hex string, then decrypt it.
        String esCt = field(json, "sm2_encrypt_sign", "cipher_hex");
        String esSig = field(json, "sm2_encrypt_sign", "signature_hex");
        if (esCt != null && esSig != null && !esCt.isEmpty() && !esSig.isEmpty()) {
            try {
                boolean verified = SM2Util.verify(K.get("sm2_sig_pub"), esCt, esSig);
                String plain = SM2Util.verifyDecrypt(K.get("sm2_sig_pub"), K.get("sm2_enc_priv"), esCt, esSig);
                results.put("sm2_esvd_ok", verified && MSG.equals(plain));
            } catch (RuntimeException ex) {
                problems.add("verify_decrypt on reference sm2_encrypt_sign failed: " + ex.getMessage());
            }
        } else {
            problems.add("reference field sm2_encrypt_sign is missing or empty");
        }

        String sm4Ct = field(json, "sm4", "cipher_hex");
        if (sm4Ct == null || sm4Ct.isEmpty()) {
            problems.add("reference field sm4.cipher_hex is missing or empty");
        } else {
            try {
                byte[] plain = SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), sm4Ct);
                results.put("sm4_dec_ok", MSG.equals(new String(plain, StandardCharsets.UTF_8)));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4 ciphertext failed: " + ex.getMessage());
            }
        }

        // 1.6.0: the deprecated compat modes must read a peer's legacy ciphertext.
        String cbcCt = field(json, "sm4_cbc", "cipher_hex");
        if (cbcCt == null || cbcCt.isEmpty()) {
            problems.add("reference field sm4_cbc.cipher_hex is missing or empty");
        } else {
            try {
                results.put("sm4_cbc_dec_ok",
                        MSG.equals(SM4Util.decryptCbc(SM4Util.parseHexKey(K.get("sm4_key")), cbcCt)));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4_cbc ciphertext failed: " + ex.getMessage());
            }
        }

        String ecbCt = field(json, "sm4_ecb", "cipher_hex");
        if (ecbCt == null || ecbCt.isEmpty()) {
            problems.add("reference field sm4_ecb.cipher_hex is missing or empty");
        } else {
            try {
                results.put("sm4_ecb_dec_ok",
                        MSG.equals(SM4Util.decryptEcb(SM4Util.parseHexKey(K.get("sm4_key")), ecbCt)));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4_ecb ciphertext failed: " + ex.getMessage());
            }
        }

        results.put("empty_reject_ok", emptyPlaintextRejected(problems));

        // 1.8.0 SM4-GCM AAD checkpoints: decrypt the producer's AAD-bound record with the
        // producer's own AAD, require an explicit empty AAD to be wire-identical to no AAD,
        // and require both a wrong AAD and an empty AAD to fail on that record.
        String aadCipher = field(json, "sm4_aad", "cipher_hex");
        String aadHex = field(json, "sm4_aad", "aad_hex");
        if (aadCipher == null || aadCipher.isEmpty() || aadHex == null || aadHex.isEmpty()) {
            problems.add("reference field sm4_aad.cipher_hex/aad_hex is missing or empty");
        } else {
            if (!AAD_HEX.equalsIgnoreCase(aadHex)) {
                problems.add("reference sm4_aad.aad_hex mismatch: got " + aadHex + " want " + AAD_HEX);
            }
            boolean kvOk = false;
            try {
                byte[] plain = SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), aadCipher,
                        HexUtil.decodeHexStr(aadHex));
                kvOk = MSG.equals(new String(plain, StandardCharsets.UTF_8));
                if (!kvOk) {
                    problems.add("GCM AAD round-trip gave a different plaintext");
                }
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4_aad.cipher_hex with its AAD failed: " + ex.getMessage());
            }
            if (!"true".equals(rawField(json, "sm4_aad", "aad_mismatch_rejected"))) {
                problems.add("reference sm4_aad.aad_mismatch_rejected is not true");
                kvOk = false;
            }
            results.put("gcm_aad_kv_ok", kvOk);

            boolean mismatchOk = true;
            for (byte[] badAad : new byte[][] {HexUtil.decodeHexStr(AAD_WRONG_HEX), new byte[0]}) {
                try {
                    SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), aadCipher, badAad);
                    problems.add("reference sm4_aad.cipher_hex decrypted under a mismatched AAD");
                    mismatchOk = false;
                } catch (RuntimeException ex) {
                    // Expected: authentication failure, plaintext is never returned.
                }
            }
            results.put("gcm_aad_mismatch_fail_ok", mismatchOk);
        }

        String aadNoAad = field(json, "sm4_aad", "cipher_hex_no_aad");
        String aadEmptyAad = field(json, "sm4_aad", "cipher_hex_empty_aad");
        if (aadNoAad == null || aadNoAad.isEmpty() || aadEmptyAad == null || aadEmptyAad.isEmpty()) {
            problems.add("reference field sm4_aad.cipher_hex_empty_aad/no_aad is missing or empty");
        } else {
            boolean same = aadNoAad.equalsIgnoreCase(aadEmptyAad);
            if (!same) {
                problems.add("reference sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad");
            }
            boolean emptyOk = false;
            try {
                byte[] plain = SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), aadNoAad, new byte[0]);
                emptyOk = same && MSG.equals(new String(plain, StandardCharsets.UTF_8));
                if (!emptyOk && same) {
                    problems.add("empty-AAD decrypt of cipher_hex_no_aad did not return the message");
                }
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4_aad.cipher_hex_no_aad with an empty AAD failed: " + ex.getMessage());
            }
            results.put("gcm_aad_empty_eq_ok", emptyOk);
        }

        // 1.7.0 checkpoints
        String emptyMac = field(json, "sm3_hmac_empty", "hmac_hex");
        if (emptyMac.isEmpty()) {
            problems.add("reference field sm3_hmac_empty.hmac_hex is missing or empty");
        } else {
            boolean macOk = emptyMac.equalsIgnoreCase(SM3Util.hmacToStr(K.get("hmac_key"), "", false));
            results.put("hmac_empty_ok", macOk);
            if (!macOk) {
                problems.add("empty-message HMAC-SM3 mismatch");
            }
        }
        String b64Ct = field(json, "sm4_base64", "cipher_b64");
        if (b64Ct.isEmpty()) {
            problems.add("reference field sm4_base64.cipher_b64 is missing or empty");
        } else {
            try {
                byte[] plain = SM4Util.decryptToBytes(SM4Util.parseHexKey(K.get("sm4_key")), b64Ct);
                boolean b64Ok = MSG.equals(new String(plain, StandardCharsets.UTF_8));
                results.put("sm4_b64_dec_ok", b64Ok);
                if (!b64Ok) {
                    problems.add("Base64 GCM ciphertext decrypted to a different plaintext");
                }
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4_base64.cipher_b64 failed: " + ex.getMessage());
            }
        }

        // 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3): each is computed here,
        // recorded as its own boolean and accompanied by a problem line on failure.
        results.put("long_payload_det_ok", longPayloadDetOk(json, problems));
        results.put("long_payload_dec_ok", longPayloadDecOk(json, problems));
        results.put("long_payload_b64_ok", longPayloadB64Ok(json, problems));
        results.put("raw_pub64_dec_ok", rawPub64DecOk(json, problems));
        results.put("raw_pub64_ver_ok", rawPub64VerOk(json, problems));
        results.put("scalar_bounds_ok", scalarBoundsOk(json, problems));

        boolean ok = problems.isEmpty();
        for (Map.Entry<String, Boolean> entry : results.entrySet()) {
            if (!Boolean.TRUE.equals(entry.getValue())) {
                ok = false;
            }
        }
        StringBuilder out = new StringBuilder("{\n");
        out.append("  \"meta\": {\"lang\": ").append(q(LANG)).append(", \"version\": ").append(q(VERSION));
        if (refLang != null || refVersion != null) {
            out.append(", \"ref_lang\": ").append(refLang == null ? "null" : q(refLang));
            out.append(", \"ref_version\": ").append(refVersion == null ? "null" : q(refVersion));
        }
        out.append("},\n");
        for (Map.Entry<String, Boolean> entry : results.entrySet()) {
            out.append("  ").append(q(entry.getKey())).append(": ").append(entry.getValue()).append(",\n");
        }
        out.append("  \"problems\": ").append(problems.isEmpty() ? "[]" : "[\"" + String.join("\", \"", problems) + "\"]");
        out.append(",\n  \"ok\": ").append(ok).append("\n}");
        System.out.println(out);
        return ok ? 0 : 1;
    }
}