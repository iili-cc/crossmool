// crossmool 1.4.2 cross-language interop probe (Java side).
// Emits a reference vector file in the schema used by golang/cmd/interop_data,
// and optionally verifies a reference file produced by another language.
import cc.iili.tools.crossmool.bean.CiphertextSignaturePair;
import cc.iili.tools.crossmool.tool.SM2Util;
import cc.iili.tools.crossmool.tool.SM3Util;
import cc.iili.tools.crossmool.tool.SM4Util;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class interop_java {

    private static final String MSG = "Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e";
    private static final Map<String, String> K = new LinkedHashMap<>();

    static {
        K.put("sm2_enc_priv", "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03");
        K.put("sm2_enc_pub", "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356");
        K.put("sm2_sig_priv", "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3");
        K.put("sm2_sig_pub", "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226");
        K.put("sm4_key", "0123456789abcdeffedcba9876543210");
        K.put("hmac_key", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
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
        String hmacHex = SM3Util.hmacToStr(MSG, K.get("hmac_key"), false);
        String cipherHex = SM2Util.encryptToHex(MSG, K.get("sm2_enc_pub"));
        String sigHex = SM2Util.signToHex(MSG, K.get("sm2_sig_priv"));
        CiphertextSignaturePair pair =
                SM2Util.encryptSign(MSG, K.get("sm2_enc_pub"), K.get("sm2_sig_priv"), false);
        String sm4Hex = SM4Util.encryptToHex(
                MSG.getBytes(StandardCharsets.UTF_8), SM4Util.parseHexKey(K.get("sm4_key")));

        List<String> parts = new ArrayList<>();
        parts.add("  \"sm3\": {\"digest_hex\": " + q(digestHex) + "}");
        parts.add("  \"sm3_hmac\": {\"hmac_hex\": " + q(hmacHex) + "}");
        parts.add("  \"sm2_encrypt\": {\"cipher_hex\": " + q(cipherHex) + "}");
        parts.add("  \"sm2_sign\": {\"signature_hex\": " + q(sigHex) + "}");
        parts.add("  \"sm2_encrypt_sign\": {\"cipher_hex\": " + q(pair.getCiphertext())
                + ", \"signature_hex\": " + q(pair.getSignature()) + "}");
        parts.add("  \"sm4\": {\"key_hex\": " + q(K.get("sm4_key")) + ", \"cipher_hex\": " + q(sm4Hex) + "}");
        return "{\n" + String.join(",\n", parts) + "\n}";
    }

    /** Extracts "obj": { ... } and then "key": "value" from a flat reference document. */
    private static String field(String json, String obj, String key) {
        int at = json.indexOf(q(obj));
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

    private static int verify(String path) throws Exception {
        String json = Files.readString(Path.of(path), StandardCharsets.UTF_8);
        List<String> problems = new ArrayList<>();
        Map<String, Boolean> results = new LinkedHashMap<>();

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
            results.put("sm3_hmac_ref_ok", mac.equals(SM3Util.hmacToStr(MSG, K.get("hmac_key"), false)));
        }

        String encCt = field(json, "sm2_encrypt", "cipher_hex");
        if (encCt == null || encCt.isEmpty()) {
            problems.add("reference field sm2_encrypt.cipher_hex is missing or empty");
        } else {
            try {
                results.put("sm2_dec_ok", MSG.equals(SM2Util.decrypt(encCt, K.get("sm2_enc_priv"))));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm2_encrypt ciphertext failed: " + ex.getMessage());
            }
        }

        String sig = field(json, "sm2_sign", "signature_hex");
        if (sig == null || sig.isEmpty()) {
            problems.add("reference field sm2_sign.signature_hex is missing or empty");
        } else {
            results.put("sm2_ver_ok", SM2Util.verify(MSG, K.get("sm2_sig_pub"), sig));
        }

        String esCt = field(json, "sm2_encrypt_sign", "cipher_hex");
        String esSig = field(json, "sm2_encrypt_sign", "signature_hex");
        if (esCt != null && esSig != null && !esCt.isEmpty() && !esSig.isEmpty()) {
            try {
                boolean verified = SM2Util.verify(esCt, K.get("sm2_sig_pub"), esSig);
                String plain = SM2Util.verifyDecrypt(esCt, esSig, K.get("sm2_sig_pub"), K.get("sm2_enc_priv"));
                results.put("sm2_esvd_ok", verified && MSG.equals(plain));
            } catch (RuntimeException ex) {
                problems.add("verify_decrypt on reference sm2_encrypt_sign failed: " + ex.getMessage());
            }
        }

        String sm4Ct = field(json, "sm4", "cipher_hex");
        if (sm4Ct == null || sm4Ct.isEmpty()) {
            problems.add("reference field sm4.cipher_hex is missing or empty");
        } else {
            try {
                byte[] plain = SM4Util.decryptToBytes(sm4Ct, SM4Util.parseHexKey(K.get("sm4_key")));
                results.put("sm4_dec_ok", MSG.equals(new String(plain, StandardCharsets.UTF_8)));
            } catch (RuntimeException ex) {
                problems.add("decrypt reference sm4 ciphertext failed: " + ex.getMessage());
            }
        }

        boolean ok = problems.isEmpty();
        for (Map.Entry<String, Boolean> entry : results.entrySet()) {
            if (!Boolean.TRUE.equals(entry.getValue())) {
                ok = false;
            }
        }
        StringBuilder out = new StringBuilder("{\n");
        for (Map.Entry<String, Boolean> entry : results.entrySet()) {
            out.append("  ").append(q(entry.getKey())).append(": ").append(entry.getValue()).append(",\n");
        }
        out.append("  \"problems\": ").append(problems.isEmpty() ? "[]" : "[\"" + String.join("\", \"", problems) + "\"]");
        out.append(",\n  \"ok\": ").append(ok).append("\n}");
        System.out.println(out);
        return ok ? 0 : 1;
    }
}