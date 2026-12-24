// crossmool 1.4.2 cross-language interop probe (JavaScript side).
// Emits a reference vector file in the schema used by golang/cmd/interop_data,
// and optionally verifies a reference file produced by another language.
import { readFileSync, writeFileSync } from 'node:fs';
import crossmool from '../../javascript/crossmool/dist/index.js';

const { SM2Util, SM3Util, SM4Util, utf8ToBytes, bytesToUtf8 } = crossmool;

const MSG = 'Hello, \u8fd9\u662f\u8de8\u8bed\u8a00\u56fd\u5bc6\u4e92\u901a\u6027\u6d4b\u8bd5\u6570\u636e';
const K = {
  sm2_enc_priv: 'b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03',
  sm2_enc_pub:
    '04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356',
  sm2_sig_priv: 'f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3',
  sm2_sig_pub:
    '04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226',
  sm4_key: '0123456789abcdeffedcba9876543210',
  hmac_key: '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
};

function produce() {
  const ref = {
    sm3: { digest_hex: SM3Util.digestToHex(MSG) },
    sm3_hmac: { hmac_hex: SM3Util.hmacToHex(MSG, K.hmac_key) },
    sm2_encrypt: { cipher_hex: SM2Util.encryptToHex(MSG, K.sm2_enc_pub) },
    sm2_sign: { signature_hex: SM2Util.signToHex(MSG, K.sm2_sig_priv) },
  };
  const es = SM2Util.encryptSign(MSG, K.sm2_enc_pub, K.sm2_sig_priv, false);
  ref.sm2_encrypt_sign = {
    cipher_hex: es.ciphertext ?? es.cipherHex ?? es.cipher,
    signature_hex: es.signature ?? es.signatureHex,
  };
  ref.sm4 = { key_hex: K.sm4_key, cipher_hex: SM4Util.encryptGcmHex(utf8ToBytes(MSG), K.sm4_key) };
  return ref;
}

function verify(path) {
  const ref = JSON.parse(readFileSync(path, 'utf8'));
  const problems = [];
  const results = {};
  const get = (obj, key) => {
    const val = ref?.[obj]?.[key];
    if (!val) problems.push(`reference field ${obj}.${key} is missing or empty`);
    return val;
  };

  const digest = get('sm3', 'digest_hex');
  if (digest) results.sm3_ref_ok = digest === SM3Util.digestToHex(MSG);

  const mac = get('sm3_hmac', 'hmac_hex');
  if (mac) results.sm3_hmac_ref_ok = mac === SM3Util.hmacToHex(MSG, K.hmac_key);

  const encCt = get('sm2_encrypt', 'cipher_hex');
  if (encCt) {
    try {
      results.sm2_dec_ok = bytesToUtf8(SM2Util.decryptToBytesFromString(encCt, K.sm2_enc_priv)) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm2_encrypt ciphertext failed: ${err.message}`);
    }
  }

  const sig = get('sm2_sign', 'signature_hex');
  if (sig) results.sm2_ver_ok = SM2Util.verify(MSG, K.sm2_sig_pub, sig);

  const esCt = ref?.sm2_encrypt_sign?.cipher_hex;
  const esSig = ref?.sm2_encrypt_sign?.signature_hex;
  if (esCt && esSig) {
    const verified = SM2Util.verify(esCt, K.sm2_sig_pub, esSig);
    try {
      results.sm2_esvd_ok =
        verified && SM2Util.verifyDecrypt(esCt, esSig, K.sm2_sig_pub, K.sm2_enc_priv) === MSG;
    } catch (err) {
      problems.push(`verify_decrypt on reference sm2_encrypt_sign failed: ${err.message}`);
    }
  }

  const sm4Ct = get('sm4', 'cipher_hex');
  if (sm4Ct) {
    try {
      results.sm4_dec_ok = bytesToUtf8(SM4Util.decryptGcmFromHex(sm4Ct, K.sm4_key)) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm4 ciphertext failed: ${err.message}`);
    }
  }

  results.problems = problems;
  results.ok =
    problems.length === 0 &&
    Object.entries(results).every(([k, v]) => !k.endsWith('_ok') || v === true);
  console.log(JSON.stringify(results, null, 2));
  return results.ok ? 0 : 1;
}

const [, , mode, path] = process.argv;
if (mode === 'verify') {
  process.exit(verify(path));
}
const payload = JSON.stringify(produce(), null, 2);
if (mode) {
  writeFileSync(mode, payload);
  console.log(`wrote ${mode}`);
} else {
  console.log(payload);
}