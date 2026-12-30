// Command interop150 is the Go side of the 1.5.0 cross-language
// interoperability probe.
//
// It replaces the 1.4.2 cmd/interop_test / cmd/interop_data tools. The vector
// document it emits is byte-for-byte schema compatible with the seven sibling
// language probes (Java, Python, JavaScript, C#, Rust, PHP, C++):
//
//	{
//	  "meta": {"lang": "go", "version": "1.5.0"},
//	  "sm3": {"digest_hex": "..."},
//	  "sm3_hmac": {"hmac_hex": "..."},
//	  "sm2_encrypt": {"cipher_hex": "..."},          // C1C3C2
//	  "sm2_sign": {"signature_hex": "..."},          // DER (r,s)
//	  "sm2_encrypt_sign": {"cipher_hex": "...", "signature_hex": "..."},
//	  "sm4": {"key_hex": "...", "cipher_hex": "..."} // Hex(IV||CT||Tag)
//	}
//
// Usage:
//
//	go run ./cmd/interop150                 # emit vectors as JSON on stdout
//	go run ./cmd/interop150 out.json        # emit vectors into out.json
//	go run ./cmd/interop150 verify ref.json # verify a peer vector file
//
// In verify mode the probe decrypts/verifies the peer vectors with the shared
// canonical keys, prints a JSON checkpoint report and exits 0 only when every
// checkpoint passed and no problem was recorded. A missing field is always
// reported in "problems": it can never silently pass.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	crossmool "cc.iili.tools/crossmool"
)

// Shared cross-language fixtures. Every value here is part of the 1.5.0
// interop contract and must stay literally identical across the eight
// language probes.
const (
	msg = "Hello, 这是跨语言国密互通性测试数据"

	sm2EncPrivHex = "b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03"
	sm2EncPubHex  = "04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356"
	sm2SigPrivHex = "f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3"
	sm2SigPubHex  = "04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226"

	sm4KeyHex = "0123456789abcdeffedcba9876543210"
	sm4IVHex  = "000102030405060708090a0b"
	// 1.6.0 deprecated compat modes: CBC needs a 16-byte IV. Fixed here so the
	// emitted ciphertext is reproducible across the eight probes.
	sm4CBCIVHex = "000102030405060708090a0b0c0d0e0f"

	hmacKeyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

	// 1.8.0 SM4-GCM AAD fixtures: ASCII "order-id:1001", plus the same AAD with
	// its last hex digit bumped ("order-id:1002") for the mismatch checkpoints.
	sm4AADHex      = "6f726465722d69643a31303031"
	sm4AADWrongHex = "6f726465722d69643a31303032"

	// 1.8.0 residual checkpoint fixtures (NEW-CHECKPOINTS.md §1). PRIV_SCALAR_NM1
	// is d = n-1 and PRIV_SCALAR_NM2 is d = n-2 of the SM2 group order
	//   n = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123
	// spelled out as the full 32-byte big-endian scalar, because a private key is
	// imported as 32 raw bytes (a shorter literal is not a scalar, it is a DER
	// parse attempt).
	privScalarNM1Hex = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122"
	privScalarNM2Hex = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121"

	probeLang    = "go"
	probeVersion = "1.10.0"
)

// Pinned local expectations for the deterministic primitives. These are the
// authoritative 1.4.2 interop vectors and are unchanged in 1.5.0.
const (
	wantSM3Hex  = "0880efb46176002c6cd1d94bcc3d9d9161488e099317d34a4d6b28b7becef36b"
	wantHMACHex = "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6"
)

// vectors is the emitted document. Field order and names are the wire contract.
type vectors struct {
	Meta           meta             `json:"meta"`
	SM3            sm3Vector        `json:"sm3"`
	SM3HMAC        hmacVector       `json:"sm3_hmac"`
	SM2Encrypt     cipherVector     `json:"sm2_encrypt"`
	SM2Sign        sigVector        `json:"sm2_sign"`
	SM2EncryptSign encSignVector    `json:"sm2_encrypt_sign"`
	SM4            sm4Vector        `json:"sm4"`
	SM4Base64      sm4Base64Vector  `json:"sm4_base64"`
	SM3HMACEmpty   hmacVector       `json:"sm3_hmac_empty"`
	SM4CBC         sm4CBCVector     `json:"sm4_cbc"`
	SM4ECB         sm4Vector        `json:"sm4_ecb"`
	SM4AAD         sm4AADVector     `json:"sm4_aad"`
	Payload300     payload300Vector `json:"payload_300"`
	RawPub64       rawPub64Vector   `json:"raw_pub_64"`
	ScalarNM1      scalarNM1Vector  `json:"scalar_nm1"`
}

// payload300Vector is the 1.8.0 long-payload record: a 0x00..0xFF byte ramp plus a
// fixed ASCII tail, encrypted with the contract key and the fixed contract IV, so
// the ciphertext is deterministic and must be byte-identical in every language.
type payload300Vector struct {
	PayloadHex string `json:"payload_hex"`
	CipherHex  string `json:"cipher_hex"`
	CipherB64  string `json:"cipher_b64"`
	DecryptHex string `json:"decrypt_hex"`
}

// rawPub64Vector exercises a bare 64-byte X||Y SM2 public key (no 0x04 prefix):
// cipher_hex is a random-ciphertext encryption with that key, sig_hex is signed
// with the contract signing key and self_ok is this language's own
// decrypt+verify verdict (never faked).
type rawPub64Vector struct {
	PubHex    string `json:"pub_hex"`
	CipherHex string `json:"cipher_hex"`
	SigHex    string `json:"sig_hex"`
	SelfOK    bool   `json:"self_ok"`
}

// scalarNM1Vector records the private-scalar upper bound: d = n-1 must be
// refused and d = n-2 must be accepted. Both values are real call results.
type scalarNM1Vector struct {
	PrivHex     string `json:"priv_hex"`
	Rejected    bool   `json:"rejected"`
	Error       string `json:"error"`
	NM2Accepted bool   `json:"nm2_accepted"`
}

// sm4AADVector is the 1.8.0 SM4-GCM AAD record. The AAD is authenticated by the
// tag and never carried on the wire, so it is echoed here as a shared parameter.
// cipher_hex_no_aad comes from the pre-AAD entry point and cipher_hex_empty_aad
// from the AAD entry point with an explicit empty AAD: both must be byte-identical.
type sm4AADVector struct {
	KeyHex              string `json:"key_hex"`
	IVHex               string `json:"iv_hex"`
	AADHex              string `json:"aad_hex"`
	CipherHex           string `json:"cipher_hex"`
	CipherHexNoAAD      string `json:"cipher_hex_no_aad"`
	CipherHexEmptyAAD   string `json:"cipher_hex_empty_aad"`
	AADMismatchRejected bool   `json:"aad_mismatch_rejected"`
}

type meta struct {
	Lang    string `json:"lang"`
	Version string `json:"version"`
}

type sm3Vector struct {
	DigestHex string `json:"digest_hex"`
}

type hmacVector struct {
	HMACHex string `json:"hmac_hex"`
}

type cipherVector struct {
	CipherHex string `json:"cipher_hex"`
}

type sigVector struct {
	SignatureHex string `json:"signature_hex"`
}

type encSignVector struct {
	CipherHex    string `json:"cipher_hex"`
	SignatureHex string `json:"signature_hex"`
}

type sm4Vector struct {
	KeyHex    string `json:"key_hex"`
	CipherHex string `json:"cipher_hex"`
}

// sm4CBCVector is the 1.6.0 deprecated compat CBC record: the IV is part of
// the wire format (Hex(IV||CT)) but is also echoed here so a consumer can
// re-encrypt and compare without parsing the prefix.
type sm4CBCVector struct {
	KeyHex    string `json:"key_hex"`
	IVHex     string `json:"iv_hex"`
	CipherHex string `json:"cipher_hex"`
}

// sm4Base64Vector is the 1.7.0 Base64 transport encoding of the same record.
type sm4Base64Vector struct {
	KeyHex    string `json:"key_hex"`
	CipherB64 string `json:"cipher_b64"`
}

// verifyReport is the verify-mode output. Checkpoint fields are always
// emitted (no omitempty) so a consumer can tell "failed" from "not reported".
type verifyReport struct {
	RefLang      string `json:"ref_lang,omitempty"`
	RefVersion   string `json:"ref_version,omitempty"`
	SM3RefOK     bool   `json:"sm3_ref_ok"`
	SM3HMACRefOK bool   `json:"sm3_hmac_ref_ok"`
	SM2DecOK     bool   `json:"sm2_dec_ok"`
	SM2VerOK     bool   `json:"sm2_ver_ok"`
	SM2ESVDOk    bool   `json:"sm2_esvd_ok"`
	SM4DecOK     bool   `json:"sm4_dec_ok"`
	SM4B64DecOK  bool   `json:"sm4_b64_dec_ok"` // 1.7.0
	HMACEmptyOK  bool   `json:"hmac_empty_ok"`  // 1.7.0
	SM4CBCDecOK  bool   `json:"sm4_cbc_dec_ok"`
	SM4ECBDecOK  bool   `json:"sm4_ecb_dec_ok"`
	// 1.8.0 SM4-GCM AAD checkpoints.
	SM4AADKVOK       bool `json:"gcm_aad_kv_ok"`
	SM4AADEmptyEqOK  bool `json:"gcm_aad_empty_eq_ok"`
	SM4AADMismatchOK bool `json:"gcm_aad_mismatch_fail_ok"`
	EmptyRejectOK    bool `json:"empty_reject_ok"`
	// 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3): long payload, bare
	// 64-byte SM2 public key and the private-scalar bounds.
	LongPayloadDetOK bool     `json:"long_payload_det_ok"`
	LongPayloadDecOK bool     `json:"long_payload_dec_ok"`
	LongPayloadB64OK bool     `json:"long_payload_b64_ok"`
	RawPub64DecOK    bool     `json:"raw_pub64_dec_ok"`
	RawPub64VerOK    bool     `json:"raw_pub64_ver_ok"`
	ScalarBoundsOK   bool     `json:"scalar_bounds_ok"`
	Problems         []string `json:"problems"`
	OK               bool     `json:"ok"`
}

func main() {
	args := os.Args[1:]

	switch {
	case len(args) == 0:
		v, err := buildVectors()
		if err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot build vectors: %v\n", err)
			os.Exit(1)
		}
		if err := printJSON(os.Stdout, v); err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot encode vectors: %v\n", err)
			os.Exit(2)
		}

	case args[0] == "verify":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: interop150 verify <reference.json>")
			os.Exit(2)
		}
		report := verify(args[1])
		if err := printJSON(os.Stdout, report); err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot encode report: %v\n", err)
			os.Exit(2)
		}
		if !report.OK {
			for _, p := range report.Problems {
				fmt.Fprintf(os.Stderr, "interop problem: %s\n", p)
			}
			os.Exit(1)
		}

	default:
		v, err := buildVectors()
		if err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot build vectors: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot encode vectors: %v\n", err)
			os.Exit(2)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(args[0], raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "interop150: cannot write %q: %v\n", args[0], err)
			os.Exit(1)
		}
	}
}

func printJSON(w *os.File, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// buildVectors produces the local vector document.
//
// The deterministic primitives (SM3, HMAC-SM3) are compared against the pinned
// cross-language expectations so a broken build fails here instead of being
// shipped to a peer. SM4-GCM uses the fixed IV from the contract, which makes
// the whole SM4 line reproducible; SM2 encryption/signing stay randomized and
// are therefore validated by round-trip, not by fixed output.
func buildVectors() (*vectors, error) {
	if err := selfCheckDeterministic(); err != nil {
		return nil, err
	}

	mac, err := crossmool.HMACToStr(hmacKeyHex, msg, false)
	if err != nil {
		return nil, fmt.Errorf("SM3-HMAC: %w", err)
	}

	ct, err := crossmool.Encrypt(sm2EncPubHex, msg, false)
	if err != nil {
		return nil, fmt.Errorf("SM2 encrypt: %w", err)
	}
	if pt, err := crossmool.Decrypt(sm2EncPrivHex, ct); err != nil {
		return nil, fmt.Errorf("SM2 encrypt round-trip decrypt: %w", err)
	} else if pt != msg {
		return nil, errors.New("SM2 encrypt round-trip mismatch")
	}

	sig, err := crossmool.Sign(sm2SigPrivHex, msg, false)
	if err != nil {
		return nil, fmt.Errorf("SM2 sign: %w", err)
	}
	if ok, err := crossmool.Verify(sm2SigPubHex, msg, sig); err != nil {
		return nil, fmt.Errorf("SM2 sign round-trip verify: %w", err)
	} else if !ok {
		return nil, errors.New("SM2 sign round-trip verification failed")
	}

	pair, err := crossmool.EncryptSignDefault(sm2EncPubHex, sm2SigPrivHex, msg)
	if err != nil {
		return nil, fmt.Errorf("SM2 encrypt+sign: %w", err)
	}
	if _, err := crossmool.VerifyDecryptPair(sm2SigPubHex, sm2EncPrivHex, pair); err != nil {
		return nil, fmt.Errorf("SM2 encrypt+sign round-trip: %w", err)
	}

	sm4Line, err := sm4EncryptFixedIV(msg)
	if err != nil {
		return nil, err
	}

	// 1.6.0 deprecated compat modes. Both are produced with the shared fixed key
	// and the shared fixed 16-byte IV, then decoded again before emission: a
	// probe that cannot read back its own legacy ciphertext would poison the
	// whole matrix with false "peer broken" reports.
	sm4CBCLine, err := crossmool.EncryptCbcStringWithIV(sm4KeyHex, msg, sm4CBCIVHex)
	if err != nil {
		return nil, fmt.Errorf("SM4-CBC encrypt: %w", err)
	}
	if back, err := crossmool.DecryptCbcString(sm4KeyHex, sm4CBCLine); err != nil {
		return nil, fmt.Errorf("SM4-CBC round-trip decrypt: %w", err)
	} else if back != msg {
		return nil, errors.New("SM4-CBC round-trip mismatch")
	}

	sm4ECBLine, err := crossmool.EncryptEcbString(sm4KeyHex, msg)
	if err != nil {
		return nil, fmt.Errorf("SM4-ECB encrypt: %w", err)
	}
	if back, err := crossmool.DecryptEcbString(sm4KeyHex, sm4ECBLine); err != nil {
		return nil, fmt.Errorf("SM4-ECB round-trip decrypt: %w", err)
	} else if back != msg {
		return nil, errors.New("SM4-ECB round-trip mismatch")
	}

	sm4B64Line, err := sm4EncryptFixedIVBase64(msg)
	if err != nil {
		return nil, err
	}
	emptyMac, err := crossmool.HMACToStr(hmacKeyHex, "", false)
	if err != nil {
		return nil, fmt.Errorf("empty-message HMAC-SM3: %w", err)
	}

	// 1.8.0 SM4-GCM with optional AAD: same message, key and IV as `sm4`.
	sm4AAD, err := buildSM4AADVector()
	if err != nil {
		return nil, err
	}

	// 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md): the long 0x00..0xFF payload
	// is fully deterministic, so a broken encode/decode fails here instead of
	// shipping a wrong vector line to every peer.
	payload300, err := buildPayload300Vector()
	if err != nil {
		return nil, err
	}
	rawPub64 := buildRawPub64Vector()
	scalarNM1 := buildScalarNM1Vector()

	return &vectors{
		Meta:           meta{Lang: probeLang, Version: probeVersion},
		SM3:            sm3Vector{DigestHex: crossmool.DigestToStr(msg, false)},
		SM3HMAC:        hmacVector{HMACHex: mac},
		SM2Encrypt:     cipherVector{CipherHex: ct},
		SM2Sign:        sigVector{SignatureHex: sig},
		SM2EncryptSign: encSignVector{CipherHex: pair.Ciphertext, SignatureHex: pair.Signature},
		SM4:            sm4Vector{KeyHex: sm4KeyHex, CipherHex: sm4Line},
		SM4Base64:      sm4Base64Vector{KeyHex: sm4KeyHex, CipherB64: sm4B64Line},
		SM3HMACEmpty:   hmacVector{HMACHex: emptyMac},
		SM4CBC:         sm4CBCVector{KeyHex: sm4KeyHex, IVHex: sm4CBCIVHex, CipherHex: sm4CBCLine},
		SM4ECB:         sm4Vector{KeyHex: sm4KeyHex, CipherHex: sm4ECBLine},
		SM4AAD:         sm4AAD,
		Payload300:     payload300,
		RawPub64:       rawPub64,
		ScalarNM1:      scalarNM1,
	}, nil
}

// buildSM4AADVector produces the 1.8.0 AAD record together with the contract
// self-check: an AAD-bound ciphertext must not decrypt under a wrong AAD nor
// under an empty AAD, and an explicit empty AAD must reproduce the pre-AAD
// ciphertext byte for byte.
func buildSM4AADVector() (sm4AADVector, error) {
	key, err := crossmool.DecodeHexString(sm4KeyHex)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("sm4 key fixture: %w", err)
	}
	iv, err := crossmool.DecodeHexString(sm4IVHex)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("sm4 iv fixture: %w", err)
	}
	aad, err := crossmool.DecodeHexString(sm4AADHex)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("sm4 aad fixture: %w", err)
	}

	cipher, err := crossmool.EncryptGcmWithAAD(key, []byte(msg), iv, aad, false)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("SM4-GCM encrypt with AAD: %w", err)
	}
	if back, err := crossmool.DecryptGcmHexWithAAD(key, cipher, aad); err != nil {
		return sm4AADVector{}, fmt.Errorf("SM4-GCM AAD round-trip decrypt: %w", err)
	} else if string(back) != msg {
		return sm4AADVector{}, errors.New("SM4-GCM AAD round-trip mismatch")
	}

	noAAD, err := crossmool.EncryptGcmWithIV(key, []byte(msg), iv, false)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("SM4-GCM encrypt without AAD: %w", err)
	}
	emptyAAD, err := crossmool.EncryptGcmWithAAD(key, []byte(msg), iv, []byte{}, false)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("SM4-GCM encrypt with empty AAD: %w", err)
	}
	if noAAD != emptyAAD {
		return sm4AADVector{}, errors.New("empty AAD changed the ciphertext")
	}

	wrongAAD, err := crossmool.DecodeHexString(sm4AADWrongHex)
	if err != nil {
		return sm4AADVector{}, fmt.Errorf("sm4 wrong aad fixture: %w", err)
	}
	for _, bad := range [][]byte{wrongAAD, {}} {
		if _, err := crossmool.DecryptGcmHexWithAAD(key, cipher, bad); err == nil {
			return sm4AADVector{}, errors.New("AAD mismatch was accepted on an AAD-bound ciphertext")
		}
	}

	return sm4AADVector{
		KeyHex:              sm4KeyHex,
		IVHex:               sm4IVHex,
		AADHex:              sm4AADHex,
		CipherHex:           cipher,
		CipherHexNoAAD:      noAAD,
		CipherHexEmptyAAD:   emptyAAD,
		AADMismatchRejected: true,
	}, nil
}

// payload300Ascii is the fixed ASCII tail of the long interop payload, written
// exactly as NEW-CHECKPOINTS.md §1 prints it (44 bytes: 10 digits + 26 lower +
// 8 upper, "IJ" is not part of it).
const payload300Ascii = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH"

// payload300Length pins the fixture length as a literal instead of recomputing
// it from the parts: an accidental edit of the ASCII tail must fail loudly
// rather than silently re-key the shared cross-language ciphertext. The contract
// payload is 256 (0x00..0xFF ramp) + 44 (ASCII tail) = 300 bytes.
const payload300Length = 300

// payload300Bytes builds the long payload: the ascending 0x00..0xFF ramp
// (256 bytes) followed by payload300Ascii. The ordered ramp is the whole point
// of the checkpoint — it carries every byte value, including NUL, 0x80..0xFF and
// long "\0-terminated" runs — so it must never be replaced by random data.
func payload300Bytes() []byte {
	payload := make([]byte, 0, 256+len(payload300Ascii))
	for i := 0; i < 256; i++ {
		payload = append(payload, byte(i))
	}
	return append(payload, payload300Ascii...)
}

// buildPayload300Vector encrypts the long payload with the contract key and the
// fixed contract IV, then decodes both encodings again before emission. The
// ciphertext is deterministic, so this self-check also pins the wire layout
// Hex(IV[12] || CT || Tag[16]) at a length (>255) that has no SM4 block padding
// slack.
func buildPayload300Vector() (payload300Vector, error) {
	payload := payload300Bytes()
	if len(payload) != payload300Length {
		return payload300Vector{}, fmt.Errorf(
			"payload_300 fixture is %d bytes, want %d", len(payload), payload300Length)
	}
	if payload[0] != 0x00 || payload[255] != 0xff || !bytes.Equal(payload[256:], []byte(payload300Ascii)) {
		return payload300Vector{}, errors.New(
			"payload_300 fixture is not the 0x00..0xFF ramp followed by the fixed ASCII tail")
	}

	key, err := crossmool.DecodeHexString(sm4KeyHex)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("sm4 key fixture: %w", err)
	}
	iv, err := crossmool.DecodeHexString(sm4IVHex)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("sm4 iv fixture: %w", err)
	}

	cipherHex, err := crossmool.EncryptGcmWithIV(key, payload, iv, false)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("SM4-GCM encrypt of payload_300: %w", err)
	}
	cipherB64, err := crossmool.EncryptGcmWithIV(key, payload, iv, true)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("SM4-GCM encrypt of payload_300 (Base64): %w", err)
	}

	// Both encodings must describe the same record, and the record must keep the
	// contract layout at this length.
	hexBytes, err := crossmool.DecodeHexString(cipherHex)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("payload_300 cipher_hex: %w", err)
	}
	b64Bytes, err := crossmool.DecodeBase64String(cipherB64)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("payload_300 cipher_b64: %w", err)
	}
	if !bytes.Equal(hexBytes, b64Bytes) {
		return payload300Vector{}, errors.New("payload_300 Hex and Base64 records differ")
	}
	if want := 12 + len(payload) + 16; len(hexBytes) != want {
		return payload300Vector{}, fmt.Errorf(
			"payload_300 record is %d bytes, want %d (IV 12 + CT %d + Tag 16)", len(hexBytes), want, len(payload))
	}

	decHex, err := crossmool.DecryptGcm(key, cipherHex)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("SM4-GCM decrypt of payload_300 cipher_hex: %w", err)
	}
	if !bytes.Equal(decHex, payload) {
		return payload300Vector{}, errors.New("payload_300 cipher_hex round-trip mismatch")
	}
	decB64, err := crossmool.DecryptGcm(key, cipherB64)
	if err != nil {
		return payload300Vector{}, fmt.Errorf("SM4-GCM decrypt of payload_300 cipher_b64: %w", err)
	}
	if !bytes.Equal(decB64, payload) {
		return payload300Vector{}, errors.New("payload_300 cipher_b64 round-trip mismatch")
	}

	return payload300Vector{
		PayloadHex: crossmool.EncodeHex(payload),
		CipherHex:  cipherHex,
		CipherB64:  cipherB64,
		DecryptHex: crossmool.EncodeHex(decHex),
	}, nil
}

// buildRawPub64Vector drives SM2 through a BARE 64-byte X||Y public key (no SEC1
// 0x04 marker): encrypt, decrypt with the contract encryption key, sign with the
// same contract encryption key and verify under the bare public key. The record
// carries one public key only, so both operations must belong to it — signing
// with the separate signature key would make sig_hex unverifiable here.
//
// self_ok is this language's own verdict and is never forced: if the library
// refuses a 64-byte public key the field stays false and the report says so.
func buildRawPub64Vector() rawPub64Vector {
	v := rawPub64Vector{}

	pub65, err := crossmool.DecodeHexString(sm2EncPubHex)
	if err != nil || len(pub65) != 65 || pub65[0] != 0x04 {
		return v
	}
	pub64 := pub65[1:]
	v.PubHex = crossmool.EncodeHex(pub64)

	privRaw, err := crossmool.DecodeHexString(sm2EncPrivHex)
	if err != nil {
		return v
	}
	cipher, err := crossmool.EncryptBytes(pub64, []byte(msg))
	if err != nil {
		return v
	}
	v.CipherHex = crossmool.EncodeHex(cipher)
	plain, err := crossmool.DecryptBytes(privRaw, cipher)
	decOK := err == nil && string(plain) == msg

	sig, err := crossmool.SignBytes(privRaw, []byte(msg))
	if err != nil {
		return v
	}
	v.SigHex = crossmool.EncodeHex(sig)
	verOK, verErr := crossmool.VerifyBytes(pub64, []byte(msg), sig)

	v.SelfOK = decOK && verErr == nil && verOK
	return v
}

// buildScalarNM1Vector probes the private-scalar upper bound with real calls:
// d = n-1 must be refused (it makes the SM2 signature inverse of 1+d
// non-existent) and d = n-2, the largest legal scalar, must still sign.
//
// The verdicts are recorded, never assumed: a library that accepts n-1 shows up
// as rejected=false, and the matrix checkpoint scalar_bounds_ok then fails.
func buildScalarNM1Vector() scalarNM1Vector {
	v := scalarNM1Vector{PrivHex: privScalarNM1Hex}

	nm1, err := crossmool.DecodeHexString(privScalarNM1Hex)
	if err != nil {
		v.Error = "d=n-1 fixture: " + err.Error()
		return v
	}
	if _, signErr := crossmool.SignBytes(nm1, []byte(msg)); signErr != nil {
		v.Rejected = true
		v.Error = signErr.Error()
	}

	nm2, err := crossmool.DecodeHexString(privScalarNM2Hex)
	if err != nil {
		v.Error = appendNote(v.Error, "d=n-2 fixture: "+err.Error())
		return v
	}
	if sig, signErr := crossmool.SignBytes(nm2, []byte(msg)); signErr != nil {
		v.Error = appendNote(v.Error, "d=n-2 rejected: "+signErr.Error())
	} else if len(sig) == 0 {
		v.Error = appendNote(v.Error, "d=n-2 produced an empty signature")
	} else {
		v.NM2Accepted = true
	}
	return v
}

// appendNote appends a diagnostic note to a possibly empty scalar error text.
func appendNote(existing, note string) string {
	if existing == "" {
		return note
	}
	return existing + "; " + note
}

// sm4EncryptFixedIVBase64 emits the same record as the Base64 transport form
// (1.7.0): the bytes are identical, only the encoding differs.
func sm4EncryptFixedIVBase64(plain string) (string, error) {
	key, err := crossmool.DecodeHexString(sm4KeyHex)
	if err != nil {
		return "", fmt.Errorf("sm4 key fixture: %w", err)
	}
	iv, err := crossmool.DecodeHexString(sm4IVHex)
	if err != nil {
		return "", fmt.Errorf("sm4 iv fixture: %w", err)
	}
	line, err := crossmool.EncryptGcmWithIV(key, []byte(plain), iv, true)
	if err != nil {
		return "", fmt.Errorf("SM4-GCM encrypt (Base64): %w", err)
	}
	return line, nil
}

// sm4EncryptFixedIV encrypts the shared message with the contract key and the
// contract IV and returns the Hex(IV||CT||Tag) wire form.
func sm4EncryptFixedIV(plain string) (string, error) {
	key, err := crossmool.DecodeHexString(sm4KeyHex)
	if err != nil {
		return "", fmt.Errorf("sm4 key fixture: %w", err)
	}
	iv, err := crossmool.DecodeHexString(sm4IVHex)
	if err != nil {
		return "", fmt.Errorf("sm4 iv fixture: %w", err)
	}
	// EncryptGcmWithIV(key, plain, iv, toBase64): explicit IV is the third
	// argument, so the emitted line is reproducible across the eight probes.
	line, err := crossmool.EncryptGcmWithIV(key, []byte(plain), iv, false)
	if err != nil {
		return "", fmt.Errorf("SM4-GCM encrypt: %w", err)
	}
	back, err := crossmool.DecryptGcmToString(key, line)
	if err != nil {
		return "", fmt.Errorf("SM4-GCM round-trip decrypt: %w", err)
	}
	if back != plain {
		return "", errors.New("SM4-GCM round-trip mismatch")
	}
	return line, nil
}

// selfCheckDeterministic re-computes the pinned vectors and fails the probe run
// when the library drifts from the published cross-language values.
func selfCheckDeterministic() error {
	if got := crossmool.DigestToStr(msg, false); got != wantSM3Hex {
		return fmt.Errorf("SM3 digest drifted: got %s want %s", got, wantSM3Hex)
	}
	mac, err := crossmool.HMACToStr(hmacKeyHex, msg, false)
	if err != nil {
		return fmt.Errorf("SM3-HMAC: %w", err)
	}
	if mac != wantHMACHex {
		return fmt.Errorf("HMAC-SM3 drifted: got %s want %s", mac, wantHMACHex)
	}
	return nil
}

// verify checks a peer vector document and returns the checkpoint report.
//
// "meta" is read when present but is not required: that keeps the 1.4.2
// reference files (which predate the meta block) usable for cross-checks while
// still validating every cryptographic section strictly.
func verify(path string) *verifyReport {
	rep := &verifyReport{Problems: []string{}}
	fail := func(format string, args ...interface{}) {
		rep.Problems = append(rep.Problems, fmt.Sprintf(format, args...))
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		fail("cannot read reference file %q: %v", path, err)
		return finish(rep)
	}
	var ref map[string]interface{}
	if err := json.Unmarshal(raw, &ref); err != nil {
		fail("cannot parse reference file %q: %v", path, err)
		return finish(rep)
	}

	// object returns a required top-level object of the reference document.
	object := func(name string) (map[string]interface{}, bool) {
		obj, ok := ref[name].(map[string]interface{})
		if !ok {
			fail("reference section %q is missing or not an object", name)
			return nil, false
		}
		return obj, true
	}
	// field returns a required non-empty string field of a reference object.
	field := func(obj map[string]interface{}, section, key string) (string, bool) {
		v, ok := obj[key].(string)
		if !ok || v == "" {
			fail("reference field %s.%s is missing or empty", section, key)
			return "", false
		}
		return v, true
	}

	// meta (optional, informational)
	if obj, ok := ref["meta"].(map[string]interface{}); ok {
		if s, ok := obj["lang"].(string); ok {
			rep.RefLang = s
		}
		if s, ok := obj["version"].(string); ok {
			rep.RefVersion = s
		}
		if rep.RefLang == "" {
			fail("reference meta.lang is missing or empty")
		}
		if rep.RefVersion == "" {
			fail("reference meta.version is missing or empty")
		}
	} else if _, present := ref["meta"]; present {
		fail("reference meta is present but not an object")
	}

	// SM3 digest: deterministic, compared against the pinned expectation.
	if obj, ok := object("sm3"); ok {
		if v, ok := field(obj, "sm3", "digest_hex"); ok {
			switch {
			case len(v) != 64:
				fail("reference sm3.digest_hex has length %d, want 64", len(v))
			case !crossmool.IsHexString(v):
				fail("reference sm3.digest_hex is not a hex string")
			case lower(v) != wantSM3Hex:
				fail("reference sm3.digest_hex mismatch: got %s want %s", lower(v), wantSM3Hex)
			default:
				rep.SM3RefOK = true
			}
		}
	}

	// HMAC-SM3: deterministic.
	if obj, ok := object("sm3_hmac"); ok {
		if v, ok := field(obj, "sm3_hmac", "hmac_hex"); ok {
			mac, err := crossmool.HMACToStr(hmacKeyHex, msg, false)
			switch {
			case err != nil:
				fail("local HMAC-SM3 failed: %v", err)
			case len(v) != 64 || !crossmool.IsHexString(v):
				fail("reference sm3_hmac.hmac_hex is not a 64-char hex string")
			case lower(v) != mac:
				fail("reference sm3_hmac.hmac_hex mismatch: got %s want %s", lower(v), mac)
			default:
				rep.SM3HMACRefOK = true
			}
		}
	}

	// SM2 encryption: decrypt with the canonical encryption private key.
	if obj, ok := object("sm2_encrypt"); ok {
		if v, ok := field(obj, "sm2_encrypt", "cipher_hex"); ok {
			pt, err := crossmool.Decrypt(sm2EncPrivHex, v)
			switch {
			case err != nil:
				fail("cannot decrypt reference sm2_encrypt.cipher_hex: %v", err)
			case pt != msg:
				fail("reference sm2_encrypt plaintext mismatch: got %q", pt)
			default:
				rep.SM2DecOK = true
			}
		}
	}

	// SM2 signature: verify over the shared message.
	if obj, ok := object("sm2_sign"); ok {
		if v, ok := field(obj, "sm2_sign", "signature_hex"); ok {
			ok, err := crossmool.Verify(sm2SigPubHex, msg, v)
			switch {
			case err != nil:
				fail("cannot verify reference sm2_sign.signature_hex: %v", err)
			case !ok:
				fail("reference sm2_sign.signature_hex does not verify")
			default:
				rep.SM2VerOK = true
			}
		}
	}

	// SM2 encrypt+sign: the signature covers the ciphertext Hex TEXT (lower
	// case), not the raw ciphertext bytes; then decrypt with the enc key.
	if obj, ok := object("sm2_encrypt_sign"); ok {
		ct, ctOK := field(obj, "sm2_encrypt_sign", "cipher_hex")
		sig, sigOK := field(obj, "sm2_encrypt_sign", "signature_hex")
		if ctOK && sigOK {
			verified, err := crossmool.Verify(sm2SigPubHex, ct, sig)
			switch {
			case err != nil:
				fail("cannot verify reference sm2_encrypt_sign.signature_hex: %v", err)
			case !verified:
				fail("reference sm2_encrypt_sign.signature_hex does not authenticate the ciphertext text")
			default:
				pt, decErr := crossmool.Decrypt(sm2EncPrivHex, ct)
				switch {
				case decErr != nil:
					fail("cannot decrypt reference sm2_encrypt_sign.cipher_hex: %v", decErr)
				case pt != msg:
					fail("reference sm2_encrypt_sign plaintext mismatch: got %q", pt)
				default:
					rep.SM2ESVDOk = true
				}
			}
		}
	}

	// SM4-GCM: key must be the contract key; the IV travels inside the wire
	// form, so a peer using a random IV still decrypts correctly.
	if obj, ok := object("sm4"); ok {
		if k, ok := field(obj, "sm4", "key_hex"); ok && lower(k) != sm4KeyHex {
			fail("reference sm4.key_hex mismatch: got %s want %s", lower(k), sm4KeyHex)
		}
		if v, ok := field(obj, "sm4", "cipher_hex"); ok {
			key, err := crossmool.DecodeHexString(sm4KeyHex)
			if err != nil {
				fail("local sm4 key fixture is invalid: %v", err)
			} else if pt, err := crossmool.DecryptGcmToString(key, v); err != nil {
				fail("cannot decrypt reference sm4.cipher_hex: %v", err)
			} else if pt != msg {
				fail("reference sm4 plaintext mismatch: got %q", pt)
			} else {
				rep.SM4DecOK = true
			}
		}
	}

	// 1.7.0 checkpoints: the empty-message HMAC value must agree with the peer,
	// and a Base64 GCM record must decrypt to the same plaintext.
	if obj, ok := object("sm3_hmac_empty"); ok {
		if v, ok := field(obj, "sm3_hmac_empty", "hmac_hex"); ok {
			if want, err := crossmool.HMACToStr(hmacKeyHex, "", false); err != nil {
				fail("local empty-message HMAC fixture failed: %v", err)
			} else if lower(v) != lower(want) {
				fail("reference sm3_hmac_empty.hmac_hex mismatch: got %s want %s", lower(v), lower(want))
			} else {
				rep.HMACEmptyOK = true
			}
		}
	}

	if obj, ok := object("sm4_base64"); ok {
		if k, ok := field(obj, "sm4_base64", "key_hex"); ok && lower(k) != sm4KeyHex {
			fail("reference sm4_base64.key_hex mismatch: got %s want %s", lower(k), sm4KeyHex)
		}
		if v, ok := field(obj, "sm4_base64", "cipher_b64"); ok {
			key, err := crossmool.DecodeHexString(sm4KeyHex)
			if err != nil {
				fail("local sm4 key fixture is invalid: %v", err)
			} else if pt, err := crossmool.DecryptGcmToString(key, v); err != nil {
				fail("cannot decrypt reference sm4_base64.cipher_b64: %v", err)
			} else if pt != msg {
				fail("reference sm4_base64 plaintext mismatch: got %q", pt)
			} else {
				rep.SM4B64DecOK = true
			}
		}
	}

	// 1.6.0 deprecated compat modes. A legacy peer's ciphertext is the only
	// thing that matters here: if we cannot read it, the compatibility feature
	// is worse than absent (callers would ship garbage to the old system).
	if obj, ok := object("sm4_cbc"); ok {
		if k, ok := field(obj, "sm4_cbc", "key_hex"); ok && lower(k) != sm4KeyHex {
			fail("reference sm4_cbc.key_hex mismatch: got %s want %s", lower(k), sm4KeyHex)
		}
		if v, ok := field(obj, "sm4_cbc", "cipher_hex"); ok {
			if pt, err := crossmool.DecryptCbcString(sm4KeyHex, v); err != nil {
				fail("cannot decrypt reference sm4_cbc.cipher_hex: %v", err)
			} else if pt != msg {
				fail("reference sm4_cbc plaintext mismatch: got %q", pt)
			} else {
				rep.SM4CBCDecOK = true
			}
		}
	}

	if obj, ok := object("sm4_ecb"); ok {
		if k, ok := field(obj, "sm4_ecb", "key_hex"); ok && lower(k) != sm4KeyHex {
			fail("reference sm4_ecb.key_hex mismatch: got %s want %s", lower(k), sm4KeyHex)
		}
		if v, ok := field(obj, "sm4_ecb", "cipher_hex"); ok {
			if pt, err := crossmool.DecryptEcbString(sm4KeyHex, v); err != nil {
				fail("cannot decrypt reference sm4_ecb.cipher_hex: %v", err)
			} else if pt != msg {
				fail("reference sm4_ecb plaintext mismatch: got %q", pt)
			} else {
				rep.SM4ECBDecOK = true
			}
		}
	}

	// 1.8.0 SM4-GCM AAD interop. The consumer decrypts the producer's AAD-bound
	// record with the producer's own aad_hex, then requires the producer to have
	// rejected a wrong AAD, an explicit empty AAD to be wire-identical to no AAD,
	// and both a wrong AAD and an empty AAD to fail on the AAD-bound record.
	if obj, ok := object("sm4_aad"); ok {
		if k, ok := field(obj, "sm4_aad", "key_hex"); ok && lower(k) != sm4KeyHex {
			fail("reference sm4_aad.key_hex mismatch: got %s want %s", lower(k), sm4KeyHex)
		}
		cipher, cipherOK := field(obj, "sm4_aad", "cipher_hex")
		aadHex, aadOK := field(obj, "sm4_aad", "aad_hex")
		key, keyErr := crossmool.DecodeHexString(sm4KeyHex)
		if keyErr != nil {
			fail("local sm4 key fixture is invalid: %v", keyErr)
		} else if cipherOK && aadOK {
			if lower(aadHex) != sm4AADHex {
				fail("reference sm4_aad.aad_hex mismatch: got %s want %s", lower(aadHex), sm4AADHex)
			}
			aad, aadErr := crossmool.DecodeHexString(aadHex)
			switch {
			case aadErr != nil:
				fail("reference sm4_aad.aad_hex is not valid hex: %v", aadErr)
			default:
				if pt, decErr := crossmool.DecryptGcmHexWithAAD(key, cipher, aad); decErr != nil {
					fail("cannot decrypt reference sm4_aad.cipher_hex with its AAD: %v", decErr)
				} else if string(pt) != msg {
					fail("reference sm4_aad plaintext mismatch: got %q", string(pt))
				} else {
					rep.SM4AADKVOK = true
				}
			}
			rejected, ok := obj["aad_mismatch_rejected"].(bool)
			if !ok || !rejected {
				fail("reference sm4_aad.aad_mismatch_rejected is not true")
				rep.SM4AADKVOK = false
			}
		}

		noAAD, noAADOK := field(obj, "sm4_aad", "cipher_hex_no_aad")
		emptyAAD, emptyAADOK := field(obj, "sm4_aad", "cipher_hex_empty_aad")
		if !noAADOK || !emptyAADOK {
			fail("reference sm4_aad.cipher_hex_empty_aad/no_aad is missing or empty")
		} else if keyErr == nil {
			same := lower(noAAD) == lower(emptyAAD)
			if !same {
				fail("reference sm4_aad.cipher_hex_empty_aad is not byte-identical to cipher_hex_no_aad")
			}
			if pt, decErr := crossmool.DecryptGcmHexWithAAD(key, noAAD, []byte{}); decErr != nil {
				fail("cannot decrypt reference sm4_aad.cipher_hex_no_aad with an empty AAD: %v", decErr)
			} else if string(pt) != msg {
				fail("empty-AAD decrypt of cipher_hex_no_aad plaintext mismatch: got %q", string(pt))
			} else if same {
				rep.SM4AADEmptyEqOK = true
			}
		}

		if cipherOK && keyErr == nil {
			badAADs := []string{sm4AADWrongHex, ""}
			mismatchOK := true
			for _, badHex := range badAADs {
				bad, err := crossmool.DecodeHexString(badHex)
				if err != nil {
					fail("local sm4 wrong-aad fixture is invalid: %v", err)
					mismatchOK = false
					continue
				}
				if _, err := crossmool.DecryptGcmHexWithAAD(key, cipher, bad); err == nil {
					fail("reference sm4_aad.cipher_hex decrypted under AAD %q", badHex)
					mismatchOK = false
				}
			}
			rep.SM4AADMismatchOK = mismatchOK
		}
	}

	// 1.8.0 residual checkpoints (NEW-CHECKPOINTS.md §3). Every verdict below is
	// computed here from the producer's data; a failure is a false checkpoint plus
	// one problem line, never a crash.
	//
	// Long payload: the ciphertext is deterministic (fixed key + fixed IV), so the
	// consumer re-encrypts the producer's payload_hex locally and compares bytes,
	// then decodes both the Hex and the Base64 record.
	if obj, ok := object("payload_300"); ok {
		payloadHex, payloadOK := field(obj, "payload_300", "payload_hex")
		cipherHex, cipherOK := field(obj, "payload_300", "cipher_hex")
		cipherB64, cipherB64OK := field(obj, "payload_300", "cipher_b64")

		key, keyErr := crossmool.DecodeHexString(sm4KeyHex)
		iv, ivErr := crossmool.DecodeHexString(sm4IVHex)

		var payload []byte
		payloadErr := error(nil)
		if payloadOK {
			payload, payloadErr = crossmool.DecodeHexString(payloadHex)
			switch {
			case payloadErr != nil:
				fail("reference payload_300.payload_hex is not valid hex: %v", payloadErr)
			case len(payload) != payload300Length:
				fail("reference payload_300.payload_hex is %d bytes, want %d", len(payload), payload300Length)
				payload = nil
			}
		}

		switch {
		case keyErr != nil || ivErr != nil:
			fail("local SM4 fixtures are invalid: %v / %v", keyErr, ivErr)
		case payload == nil:
			// Already reported above; the checkpoints stay false.
		default:
			if cipherOK {
				wantCipher, err := crossmool.EncryptGcmWithIV(key, payload, iv, false)
				switch {
				case err != nil:
					fail("cannot re-encrypt reference payload_300.payload_hex: %v", err)
				case lower(wantCipher) != lower(cipherHex):
					fail("reference payload_300.cipher_hex is not the deterministic fixed-key/fixed-IV ciphertext")
				default:
					rep.LongPayloadDetOK = true
				}
				if pt, err := crossmool.DecryptGcm(key, cipherHex); err != nil {
					fail("cannot decrypt reference payload_300.cipher_hex: %v", err)
				} else if crossmool.EncodeHex(pt) != lower(payloadHex) {
					fail("reference payload_300.cipher_hex plaintext mismatch: got %s", crossmool.EncodeHex(pt))
				} else {
					rep.LongPayloadDecOK = true
				}
			}
			if cipherB64OK {
				if pt, err := crossmool.DecryptGcm(key, cipherB64); err != nil {
					fail("cannot decrypt reference payload_300.cipher_b64: %v", err)
				} else if crossmool.EncodeHex(pt) != lower(payloadHex) {
					fail("reference payload_300.cipher_b64 plaintext mismatch: got %s", crossmool.EncodeHex(pt))
				} else {
					rep.LongPayloadB64OK = true
				}
			}
		}
	}

	// Bare 64-byte SM2 public key: the producer's pub_hex must be imported as-is
	// (X||Y, no 0x04 marker) and used to decrypt and to verify.
	if obj, ok := object("raw_pub_64"); ok {
		pubHex, pubOK := field(obj, "raw_pub_64", "pub_hex")
		cipherHex, cipherOK := field(obj, "raw_pub_64", "cipher_hex")
		sigHex, sigOK := field(obj, "raw_pub_64", "sig_hex")

		pubRaw, pubErr := crossmool.DecodeHexString(pubHex)
		switch {
		case !pubOK:
			// field() already reported the problem.
		case pubErr != nil:
			fail("reference raw_pub_64.pub_hex is not valid hex: %v", pubErr)
		case len(pubRaw) != 64:
			fail("reference raw_pub_64.pub_hex is %d bytes, want a bare 64-byte X||Y key", len(pubRaw))
		default:
			if cipherOK {
				if pt, err := crossmool.Decrypt(sm2EncPrivHex, cipherHex); err != nil {
					fail("cannot decrypt reference raw_pub_64.cipher_hex with the contract private key: %v", err)
				} else if pt != msg {
					fail("reference raw_pub_64 plaintext mismatch: got %q", pt)
				} else {
					rep.RawPub64DecOK = true
				}
			}
			if sigOK {
				verified, err := crossmool.Verify(pubHex, msg, sigHex)
				switch {
				case err != nil:
					fail("cannot verify reference raw_pub_64.sig_hex with its bare public key: %v", err)
				case !verified:
					fail("reference raw_pub_64.sig_hex does not verify under its bare public key")
				default:
					rep.RawPub64VerOK = true
				}
			}
		}
	}

	// Private-scalar bounds: the producer's own verdicts must both hold. A
	// producer that accepted d = n-1 reports rejected=false here.
	if obj, ok := object("scalar_nm1"); ok {
		rejected, rejectedOK := obj["rejected"].(bool)
		nm2Accepted, nm2OK := obj["nm2_accepted"].(bool)
		switch {
		case !rejectedOK || !nm2OK:
			fail("reference scalar_nm1.rejected/nm2_accepted is missing or not a boolean")
		case !rejected:
			fail("reference scalar_nm1.rejected is not true (d = n-1 was accepted)")
		case !nm2Accepted:
			fail("reference scalar_nm1.nm2_accepted is not true (d = n-2 was rejected)")
		default:
			rep.ScalarBoundsOK = true
		}
	}

	// Local self-check: empty plaintext must be rejected with the typed error.
	if ok, problems := emptyRejectOK(); ok {
		rep.EmptyRejectOK = true
	} else {
		for _, p := range problems {
			fail("empty-plaintext rejection: %s", p)
		}
	}

	return finish(rep)
}

// finish computes the aggregate verdict.
func finish(rep *verifyReport) *verifyReport {
	rep.OK = len(rep.Problems) == 0 &&
		rep.SM3RefOK && rep.SM3HMACRefOK &&
		rep.SM2DecOK && rep.SM2VerOK && rep.SM2ESVDOk &&
		rep.SM4DecOK && rep.SM4B64DecOK && rep.HMACEmptyOK &&
		rep.SM4CBCDecOK && rep.SM4ECBDecOK &&
		rep.SM4AADKVOK && rep.SM4AADEmptyEqOK && rep.SM4AADMismatchOK &&
		rep.EmptyRejectOK &&
		rep.LongPayloadDetOK && rep.LongPayloadDecOK && rep.LongPayloadB64OK &&
		rep.RawPub64DecOK && rep.RawPub64VerOK && rep.ScalarBoundsOK
	return rep
}

// emptyRejectOK asserts that every encryption entry point of this library
// rejects an empty plaintext with ErrEmptyPlaintext, so a peer never receives
// an unusable empty ciphertext.
func emptyRejectOK() (bool, []string) {
	pubRaw, err := crossmool.ConvertStringToBytes(sm2EncPubHex)
	if err != nil {
		return false, []string{"cannot decode the public key fixture: " + err.Error()}
	}
	privRaw, err := crossmool.ConvertStringToBytes(sm2SigPrivHex)
	if err != nil {
		return false, []string{"cannot decode the private key fixture: " + err.Error()}
	}
	pubB64 := crossmool.EncodeBase64(pubRaw)
	privB64 := crossmool.EncodeBase64(privRaw)

	checks := []struct {
		name string
		call func() error
	}{
		{"EncryptBytes", func() error {
			_, err := crossmool.EncryptBytes(pubRaw, []byte{})
			return err
		}},
		{"Encrypt", func() error {
			_, err := crossmool.Encrypt(sm2EncPubHex, "", false)
			return err
		}},
		{"EncryptDefault", func() error {
			_, err := crossmool.EncryptDefault(sm2EncPubHex, "")
			return err
		}},
		{"EncryptSign", func() error {
			_, err := crossmool.EncryptSign(sm2EncPubHex, sm2SigPrivHex, "", false)
			return err
		}},
		{"EncryptSignDefault", func() error {
			_, err := crossmool.EncryptSignDefault(sm2EncPubHex, sm2SigPrivHex, "")
			return err
		}},
		{"EncryptSignWithHexKeys", func() error {
			_, err := crossmool.EncryptSignWithHexKeys(sm2EncPubHex, sm2SigPrivHex, "")
			return err
		}},
		{"EncryptSignWithBase64Keys", func() error {
			_, err := crossmool.EncryptSignWithBase64Keys(pubB64, privB64, "")
			return err
		}},
		{"EncryptSignWithSameFormatKeys", func() error {
			_, err := crossmool.EncryptSignWithSameFormatKeys(sm2EncPubHex, sm2SigPrivHex, "")
			return err
		}},
	}

	var problems []string
	ok := true
	for _, c := range checks {
		err := c.call()
		if err == nil {
			ok = false
			problems = append(problems, c.name+" accepted an empty plaintext")
			continue
		}
		if !errors.Is(err, crossmool.ErrEmptyPlaintext) {
			ok = false
			problems = append(problems, fmt.Sprintf("%s returned %v, want ErrEmptyPlaintext", c.name, err))
		}
	}
	return ok, problems
}

// lower lowercases an ASCII hex string without allocating for already-lower
// input.
func lower(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c + ('a' - 'A')
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}
