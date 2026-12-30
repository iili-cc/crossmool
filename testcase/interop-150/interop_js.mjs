// crossmool 1.5.0 cross-language interop probe (JavaScript/TypeScript side).
//
// Usage:
//   node interop_js.mjs                 # print the vector JSON to stdout
//   node interop_js.mjs <out.json>      # write the vector JSON to a file
//   node interop_js.mjs verify <ref>    # verify a reference vector file, print JSON
//
// Exit code 0 means the produced file was written, or every verification
// checkpoint passed. Exit code 1 means verification failed.
//
// The local build is loaded from javascript/crossmool/dist/index.js. That build
// is CommonJS, so the classes live on the interop namespace's `default` export.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as crossmoolNs from '../../javascript/crossmool/dist/index.js';

const crossmool = crossmoolNs.default ?? crossmoolNs;
const { SM2Util, SM3Util, SM4Util, bytesToHex, hexToBytes, utf8ToBytes, bytesToUtf8 } = crossmool;

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST_ENTRY = resolve(HERE, '../../javascript/crossmool/dist/index.js');

const MSG = 'Hello, 这是跨语言国密互通性测试数据';

const KEYS = {
  sm2_enc_priv: 'b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03',
  sm2_enc_pub:
    '04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356',
  sm2_sig_priv: 'f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3',
  sm2_sig_pub:
    '04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226',
  sm4_key: '0123456789abcdeffedcba9876543210',
  sm4_iv: '000102030405060708090a0b',
  // 1.6.0 deprecated compat modes: CBC needs a 16-byte IV
  sm4_cbc_iv: '000102030405060708090a0b0c0d0e0f',
  hmac_key: '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
};

// 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", and the same AAD with its
// last hex digit bumped ("order-id:1002") for the mismatch checkpoints.
const AAD_HEX = '6f726465722d69643a31303031';
const AAD_WRONG_HEX = '6f726465722d69643a31303032';

const EMPTY_REJECT_MESSAGE = 'SM2 plaintext must not be empty';

// 1.8.0 residual fixtures (NEW-CHECKPOINTS.md §1/§2): the long payload is the
// rising range 0x00..0xFF (256 bytes) plus a 44-byte ASCII run, so exactly 300
// bytes / 600 hex chars under a fixed SM4-GCM key and IV.
const PAYLOAD_300_ASCII = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH';
// Raw private scalars for the upper-bound contract: n-1 can never sign (1+d is
// not invertible mod n), n-2 is the positive control.
const PRIV_SCALAR_NM1 = 'fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122';
const PRIV_SCALAR_NM2 = 'fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121';

function payload300Bytes() {
  const ascii = utf8ToBytes(PAYLOAD_300_ASCII);
  const out = new Uint8Array(256 + ascii.length);
  for (let i = 0; i < 256; i += 1) out[i] = i;
  out.set(ascii, 256);
  if (out.length !== 300) throw new Error(`payload_300 construction is ${out.length} bytes, expected 300`);
  return out;
}


function produce() {
  const sm2Enc = SM2Util.encryptToHex(KEYS.sm2_enc_pub, MSG);
  const sm2Sig = SM2Util.signToHex(KEYS.sm2_sig_priv, MSG);
  const pair = SM2Util.encryptSign(KEYS.sm2_enc_pub, KEYS.sm2_sig_priv, MSG, false);

  // SM4-GCM with the fixed test IV: wire format is Hex(IV[12] || CT || Tag[16]).
  const sm4Cipher = SM4Util.encryptGcmWithIv(KEYS.sm4_key, utf8ToBytes(MSG), hexToBytes(KEYS.sm4_iv));

  // 1.6.0 deprecated compat modes (legacy interop only): CBC carries its IV as a
  // Hex prefix, ECB has no IV. PKCS#7 padding, both authenticated by nothing.
  // 1.7.0: the same GCM ciphertext in the Base64 transport encoding.
  const sm4CipherB64 = SM4Util.encryptGcmWithIv(
    KEYS.sm4_key,
    utf8ToBytes(MSG),
    hexToBytes(KEYS.sm4_iv),
    undefined,
    true
  );

  const sm4Cbc = SM4Util.encryptCbcHex(KEYS.sm4_key, MSG, KEYS.sm4_cbc_iv);
  const sm4Ecb = SM4Util.encryptEcbHex(KEYS.sm4_key, MSG);

  return {
    meta: { lang: 'js', version: '1.10.0' },
    sm3: { digest_hex: SM3Util.digestToHex(MSG) },
    sm3_hmac: { hmac_hex: SM3Util.hmacToHex(KEYS.hmac_key, MSG) },
    sm2_encrypt: { cipher_hex: sm2Enc },
    sm2_sign: { signature_hex: sm2Sig },
    sm2_encrypt_sign: { cipher_hex: pair.ciphertext, signature_hex: pair.signature },
    sm3_hmac_empty: { hmac_hex: SM3Util.hmacToHex(KEYS.hmac_key, '') },
    sm4: { key_hex: KEYS.sm4_key, cipher_hex: sm4Cipher },
    sm4_base64: { key_hex: KEYS.sm4_key, cipher_b64: sm4CipherB64 },
    sm4_cbc: { key_hex: KEYS.sm4_key, iv_hex: KEYS.sm4_cbc_iv, cipher_hex: sm4Cbc },
    sm4_ecb: { key_hex: KEYS.sm4_key, cipher_hex: sm4Ecb },
    sm4_aad: aadVector(),
    // 1.8.0 residual sections: long deterministic payload, bare 64-byte public
    // key, raw private-scalar upper bound.
    payload_300: payload300Vector(),
    raw_pub_64: rawPub64Vector(),
    scalar_nm1: scalarNm1Vector(),
  };
}

/**
 * 1.8.0: the 300-byte payload under a fixed key/IV, so SM4-GCM is deterministic
 * and every language has to emit byte-identical cipher_hex / cipher_b64.
 */
function payload300Vector() {
  const payload = payload300Bytes();
  const iv = hexToBytes(KEYS.sm4_iv);
  const cipherHex = SM4Util.encryptGcmWithIv(KEYS.sm4_key, payload, iv);
  const cipherB64 = SM4Util.encryptGcmWithIv(KEYS.sm4_key, payload, iv, undefined, true);
  const decryptHex = bytesToHex(SM4Util.decryptGcm(KEYS.sm4_key, cipherHex));
  if (decryptHex !== bytesToHex(payload)) {
    throw new Error('payload_300 self-check: decrypted plaintext mismatch');
  }
  return {
    payload_hex: bytesToHex(payload),
    cipher_hex: cipherHex,
    cipher_b64: cipherB64,
    decrypt_hex: decryptHex,
  };
}

/**
 * 1.8.0: the SM2 encryption key imported without its leading 0x04 byte. The
 * 128-hex-char X||Y form must encrypt, sign (with the matching raw scalar) and
 * self-verify.
 */
function rawPub64Vector() {
  const pubHex = KEYS.sm2_enc_pub.slice(2);
  const cipherHex = SM2Util.encryptToHex(pubHex, MSG);
  const sigHex = SM2Util.signToHex(KEYS.sm2_enc_priv, MSG);
  const selfOk =
    SM2Util.decrypt(KEYS.sm2_enc_priv, cipherHex) === MSG && SM2Util.verify(pubHex, MSG, sigHex);
  return { pub_hex: pubHex, cipher_hex: cipherHex, sig_hex: sigHex, self_ok: Boolean(selfOk) };
}

/**
 * 1.8.0: the raw scalar contract 1 <= d <= n-2, proven by real signing calls.
 */
function scalarNm1Vector() {
  let rejected = false;
  let error = '';
  try {
    SM2Util.signToHex(PRIV_SCALAR_NM1, MSG);
  } catch (err) {
    rejected = true;
    error = `${err?.name ?? 'Error'}: ${err?.message ?? String(err)}`;
  }
  let nm2Accepted = true;
  try {
    SM2Util.signToHex(PRIV_SCALAR_NM2, MSG);
  } catch {
    // A broken positive control is data, not a crash.
    nm2Accepted = false;
  }
  return { priv_hex: PRIV_SCALAR_NM1, rejected, error, nm2_accepted: nm2Accepted };
}

/**
 * 1.8.0 SM4-GCM with optional AAD. Three ciphertexts of the same message with
 * the same key/IV: AAD-bound, no AAD (pre-AAD API) and explicit empty AAD.
 * Empty AAD must be wire-identical to no AAD; a wrong (or empty) AAD on an
 * AAD-bound ciphertext must fail rather than yield plaintext.
 */
function aadVector() {
  const data = utf8ToBytes(MSG);
  const iv = hexToBytes(KEYS.sm4_iv);
  const aad = hexToBytes(AAD_HEX);
  const cipher = SM4Util.encryptGcmWithAadHex(KEYS.sm4_key, data, iv, aad);
  const cipherNoAad = SM4Util.encryptGcmWithIv(KEYS.sm4_key, data, iv);
  const cipherEmptyAad = SM4Util.encryptGcmWithAad(KEYS.sm4_key, data, iv, new Uint8Array(0));

  let rejected = true;
  for (const badAad of [hexToBytes(AAD_WRONG_HEX), new Uint8Array(0)]) {
    try {
      SM4Util.decryptGcmWithAadFromHex(KEYS.sm4_key, cipher, badAad);
      rejected = false;
    } catch {
      // Expected: authentication failure, plaintext never returned.
    }
  }

  return {
    key_hex: KEYS.sm4_key,
    iv_hex: KEYS.sm4_iv,
    aad_hex: AAD_HEX,
    cipher_hex: cipher,
    cipher_hex_no_aad: cipherNoAad,
    cipher_hex_empty_aad: cipherEmptyAad,
    aad_mismatch_rejected: rejected,
  };
}

function verify(refPath) {
  const ref = JSON.parse(readFileSync(refPath, 'utf8'));
  const problems = [];
  const results = {
    sm3_ref_ok: false,
    sm3_hmac_ref_ok: false,
    sm2_dec_ok: false,
    sm2_ver_ok: false,
    sm2_esvd_ok: false,
    sm4_dec_ok: false,
    sm4_b64_dec_ok: false,
    hmac_empty_ok: false,
    sm4_cbc_dec_ok: false,
    sm4_ecb_dec_ok: false,
    gcm_aad_kv_ok: false,
    gcm_aad_empty_eq_ok: false,
    gcm_aad_mismatch_fail_ok: false,
    empty_reject_ok: false,
    long_payload_det_ok: false,
    long_payload_dec_ok: false,
    long_payload_b64_ok: false,
    raw_pub64_dec_ok: false,
    raw_pub64_ver_ok: false,
    scalar_bounds_ok: false,
    problems,
    ok: false,
  };

  const get = (section, field) => {
    const value = ref?.[section]?.[field];
    if (typeof value !== 'string' || value.length === 0) {
      problems.push(`reference field ${section}.${field} is missing or empty`);
      return undefined;
    }
    return value;
  };

  const digest = get('sm3', 'digest_hex');
  if (digest) results.sm3_ref_ok = digest.toLowerCase() === SM3Util.digestToHex(MSG);

  const mac = get('sm3_hmac', 'hmac_hex');
  if (mac) results.sm3_hmac_ref_ok = mac.toLowerCase() === SM3Util.hmacToHex(KEYS.hmac_key, MSG);

  const encCipher = get('sm2_encrypt', 'cipher_hex');
  if (encCipher) {
    try {
      results.sm2_dec_ok = bytesToUtf8(SM2Util.decryptToBytesFromString(KEYS.sm2_enc_priv, encCipher)) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm2_encrypt.cipher_hex failed: ${err.message}`);
    }
  }

  const signature = get('sm2_sign', 'signature_hex');
  if (signature) results.sm2_ver_ok = SM2Util.verify(KEYS.sm2_sig_pub, MSG, signature);

  const esCipher = get('sm2_encrypt_sign', 'cipher_hex');
  const esSignature = get('sm2_encrypt_sign', 'signature_hex');
  if (esCipher && esSignature) {
    try {
      // The signature covers the ciphertext string (lowercase hex text), not raw bytes.
      const verified = SM2Util.verify(KEYS.sm2_sig_pub, esCipher, esSignature);
      const decrypted = SM2Util.decrypt(KEYS.sm2_enc_priv, esCipher);
      results.sm2_esvd_ok = verified && decrypted === MSG;
    } catch (err) {
      problems.push(`verify/decrypt on reference sm2_encrypt_sign failed: ${err.message}`);
    }
  }

  const sm4Cipher = get('sm4', 'cipher_hex');
  if (sm4Cipher) {
    try {
      results.sm4_dec_ok = bytesToUtf8(SM4Util.decryptGcmFromHex(KEYS.sm4_key, sm4Cipher)) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm4.cipher_hex failed: ${err.message}`);
    }
  }

  // 1.7.0 contract: an empty HMAC message is legal (RFC 2104) and must agree
  // across all eight languages, so the reference value is compared directly.
  const emptyMac = get('sm3_hmac_empty', 'hmac_hex');
  if (emptyMac) {
    results.hmac_empty_ok = emptyMac.toLowerCase() === SM3Util.hmacToHex(KEYS.hmac_key, '');
    if (!results.hmac_empty_ok) problems.push('empty-message HMAC-SM3 mismatch');
  }

  // 1.7.0 contract: a Base64 GCM ciphertext must decrypt to the same plaintext.
  const sm4CipherB64 = get('sm4_base64', 'cipher_b64');
  if (sm4CipherB64) {
    try {
      results.sm4_b64_dec_ok = bytesToUtf8(SM4Util.decryptGcm(KEYS.sm4_key, sm4CipherB64)) === MSG;
      if (!results.sm4_b64_dec_ok) problems.push('Base64 GCM ciphertext decrypted to a different plaintext');
    } catch (err) {
      problems.push(`decrypt reference sm4_base64.cipher_b64 failed: ${err.message}`);
    }
  }

  const sm4KeyInRef = get('sm4', 'key_hex');
  if (sm4KeyInRef && sm4KeyInRef.toLowerCase() !== KEYS.sm4_key) {
    problems.push('reference sm4.key_hex does not match the fixed interop key');
  }

  // 1.6.0: deprecated compat modes must interoperate too, otherwise the feature
  // is worse than useless — a legacy peer would get garbage with no error.
  const cbcCipher = get('sm4_cbc', 'cipher_hex');
  if (cbcCipher) {
    try {
      results.sm4_cbc_dec_ok = SM4Util.decryptCbc(KEYS.sm4_key, cbcCipher) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm4_cbc.cipher_hex failed: ${err.message}`);
    }
  }

  const ecbCipher = get('sm4_ecb', 'cipher_hex');
  if (ecbCipher) {
    try {
      results.sm4_ecb_dec_ok = SM4Util.decryptEcb(KEYS.sm4_key, ecbCipher) === MSG;
    } catch (err) {
      problems.push(`decrypt reference sm4_ecb.cipher_hex failed: ${err.message}`);
    }
  }

  // Local self-check: 1.5.0 must refuse to encrypt empty SM2 plaintext.
  try {
    SM2Util.encryptToHex(KEYS.sm2_enc_pub, '');
    problems.push('SM2 encryption accepted an empty plaintext (expected a rejection)');
  } catch (err) {
    results.empty_reject_ok = err.message.includes(EMPTY_REJECT_MESSAGE);
    if (!results.empty_reject_ok) problems.push(`empty plaintext rejection message mismatch: ${err.message}`);
  }

  // 1.8.0: SM4-GCM AAD interop. The consumer decrypts the producer's AAD-bound
  // ciphertext with the producer's own aad_hex, and must reject both a wrong
  // AAD and an empty AAD on that same ciphertext.
  const aadRef = ref?.sm4_aad ?? {};
  const aadCipher = get('sm4_aad', 'cipher_hex');
  const aadProducerAad = get('sm4_aad', 'aad_hex');
  if (aadCipher && aadProducerAad) {
    if (aadProducerAad.toLowerCase() !== AAD_HEX) {
      problems.push(`sm4_aad.aad_hex is ${aadProducerAad}, want ${AAD_HEX}`);
    }
    try {
      results.gcm_aad_kv_ok =
        bytesToUtf8(SM4Util.decryptGcmWithAadFromHex(KEYS.sm4_key, aadCipher, hexToBytes(aadProducerAad))) === MSG;
      if (!results.gcm_aad_kv_ok) problems.push('GCM AAD round-trip gave a different plaintext');
    } catch (err) {
      problems.push(`decrypt reference sm4_aad.cipher_hex with its AAD failed: ${err.message}`);
    }
    if (aadRef.aad_mismatch_rejected !== true) {
      problems.push('sm4_aad.aad_mismatch_rejected is not true');
      results.gcm_aad_kv_ok = false;
    }
  }

  const noAadCipher = get('sm4_aad', 'cipher_hex_no_aad');
  const emptyAadCipher = get('sm4_aad', 'cipher_hex_empty_aad');
  if (noAadCipher && emptyAadCipher) {
    const same = noAadCipher.toLowerCase() === emptyAadCipher.toLowerCase();
    if (!same) problems.push('cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad');
    try {
      results.gcm_aad_empty_eq_ok =
        same && bytesToUtf8(SM4Util.decryptGcmWithAadFromHex(KEYS.sm4_key, noAadCipher, new Uint8Array(0))) === MSG;
      if (!results.gcm_aad_empty_eq_ok) problems.push('empty-AAD decrypt of cipher_hex_no_aad did not return the message');
    } catch (err) {
      problems.push(`decrypt reference sm4_aad.cipher_hex_no_aad with empty AAD failed: ${err.message}`);
    }
  }

  if (aadCipher) {
    let rejected = true;
    for (const badAad of [hexToBytes(AAD_WRONG_HEX), new Uint8Array(0)]) {
      try {
        SM4Util.decryptGcmWithAadFromHex(KEYS.sm4_key, aadCipher, badAad);
        rejected = false;
      } catch {
        // Expected: authentication failure, plaintext never returned.
      }
    }
    results.gcm_aad_mismatch_fail_ok = rejected;
    if (!rejected) problems.push('GCM AAD mismatch (wrong or empty AAD) decrypted an AAD-bound ciphertext');
  }

  // 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3): computed here, each one
  // recorded as its own boolean and appended to problems on failure.
  const payloadSection = ref?.payload_300 ?? {};
  const payloadHex = payloadSection.payload_hex;
  if (typeof payloadHex !== 'string' || payloadHex.length === 0) {
    problems.push('reference field payload_300.payload_hex is missing or empty');
  } else {
    // Determinism: the payload must re-encrypt to the producer's ciphertext.
    if (typeof payloadSection.cipher_hex !== 'string' || payloadSection.cipher_hex.length === 0) {
      problems.push('reference field payload_300.cipher_hex is missing or empty');
    } else {
      try {
        const mine = SM4Util.encryptGcmWithIv(KEYS.sm4_key, hexToBytes(payloadHex), hexToBytes(KEYS.sm4_iv));
        results.long_payload_det_ok = mine.toLowerCase() === payloadSection.cipher_hex.toLowerCase();
        if (!results.long_payload_det_ok) {
          problems.push(
            'reference payload_300.cipher_hex is not the deterministic SM4-GCM output of payload_hex'
          );
        }
      } catch (err) {
        problems.push(`re-encrypting reference payload_300.payload_hex failed: ${err.message}`);
      }
    }

    if (typeof payloadSection.cipher_hex !== 'string' || payloadSection.cipher_hex.length === 0) {
      // Already reported above.
    } else {
      try {
        results.long_payload_dec_ok =
          bytesToHex(SM4Util.decryptGcm(KEYS.sm4_key, payloadSection.cipher_hex)) === payloadHex.toLowerCase();
        if (!results.long_payload_dec_ok) {
          problems.push('decrypted reference payload_300.cipher_hex does not match payload_hex');
        }
      } catch (err) {
        problems.push(`decrypt reference payload_300.cipher_hex failed: ${err.message}`);
      }
    }

    if (typeof payloadSection.cipher_b64 !== 'string' || payloadSection.cipher_b64.length === 0) {
      problems.push('reference field payload_300.cipher_b64 is missing or empty');
    } else {
      try {
        results.long_payload_b64_ok =
          bytesToHex(SM4Util.decryptGcm(KEYS.sm4_key, payloadSection.cipher_b64)) === payloadHex.toLowerCase();
        if (!results.long_payload_b64_ok) {
          problems.push('decrypted reference payload_300.cipher_b64 does not match payload_hex');
        }
      } catch (err) {
        problems.push(`decrypt reference payload_300.cipher_b64 failed: ${err.message}`);
      }
    }
  }

  const rawPub = ref?.raw_pub_64 ?? {};
  const rawPubHex = rawPub.pub_hex;
  if (typeof rawPubHex !== 'string' || rawPubHex.length !== 128) {
    problems.push(
      `reference field raw_pub_64.pub_hex is not a bare 64-byte SM2 public key (${rawPubHex?.length ?? 0} hex chars)`
    );
  } else {
    if (typeof rawPub.cipher_hex !== 'string' || rawPub.cipher_hex.length === 0) {
      problems.push('reference field raw_pub_64.cipher_hex is missing or empty');
    } else {
      try {
        results.raw_pub64_dec_ok = SM2Util.decrypt(KEYS.sm2_enc_priv, rawPub.cipher_hex) === MSG;
        if (!results.raw_pub64_dec_ok) {
          problems.push('decrypted reference raw_pub_64.cipher_hex does not match the fixed message');
        }
      } catch (err) {
        problems.push(`decrypt reference raw_pub_64.cipher_hex failed: ${err.message}`);
      }
    }
    if (typeof rawPub.sig_hex !== 'string' || rawPub.sig_hex.length === 0) {
      problems.push('reference field raw_pub_64.sig_hex is missing or empty');
    } else {
      try {
        results.raw_pub64_ver_ok = SM2Util.verify(rawPubHex, MSG, rawPub.sig_hex) === true;
        if (!results.raw_pub64_ver_ok) {
          problems.push(
            'reference raw_pub_64.sig_hex did not verify against the bare 64-byte public key'
          );
        }
      } catch (err) {
        problems.push(`verify reference raw_pub_64.sig_hex failed: ${err.message}`);
      }
    }
  }

  const scalarSection = ref?.scalar_nm1;
  if (!scalarSection || typeof scalarSection !== 'object') {
    problems.push('reference section scalar_nm1 is missing');
  } else {
    if (scalarSection.rejected !== true) {
      problems.push('reference scalar_nm1.rejected is not true: d = n-1 was not rejected');
    }
    if (scalarSection.nm2_accepted !== true) {
      problems.push('reference scalar_nm1.nm2_accepted is not true: d = n-2 was rejected');
    }
    results.scalar_bounds_ok = scalarSection.rejected === true && scalarSection.nm2_accepted === true;
  }

  results.ok =
    results.sm3_ref_ok &&
    results.sm3_hmac_ref_ok &&
    results.sm2_dec_ok &&
    results.sm2_ver_ok &&
    results.sm2_esvd_ok &&
    results.sm4_dec_ok &&
    results.sm4_b64_dec_ok &&
    results.hmac_empty_ok &&
    results.sm4_cbc_dec_ok &&
    results.sm4_ecb_dec_ok &&
    results.gcm_aad_kv_ok &&
    results.gcm_aad_empty_eq_ok &&
    results.gcm_aad_mismatch_fail_ok &&
    results.empty_reject_ok &&
    results.long_payload_det_ok &&
    results.long_payload_dec_ok &&
    results.long_payload_b64_ok &&
    results.raw_pub64_dec_ok &&
    results.raw_pub64_ver_ok &&
    results.scalar_bounds_ok &&
    problems.length === 0;

  process.stdout.write(JSON.stringify(results, null, 2) + '\n');
  return results.ok ? 0 : 1;
}

const argv = process.argv.slice(2);
if (argv[0] === 'verify') {
  const refPath = argv[1];
  if (!refPath) {
    process.stderr.write('usage: node interop_js.mjs verify <ref.json>\n');
    process.exit(1);
  }
  process.exit(verify(refPath));
}

const outPath = argv[0];
const payload = JSON.stringify(produce(), null, 2) + '\n';
if (outPath) {
  writeFileSync(outPath, payload, 'utf8');
  process.stderr.write(`wrote ${outPath} (loaded ${DIST_ENTRY})\n`);
} else {
  process.stdout.write(payload);
}
process.exit(0);
