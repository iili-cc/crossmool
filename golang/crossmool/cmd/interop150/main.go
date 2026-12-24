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

	hmacKeyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

	probeLang    = "go"
	probeVersion = "1.5.0"
)

// Pinned local expectations for the deterministic primitives. These are the
// authoritative 1.4.2 interop vectors and are unchanged in 1.5.0.
const (
	wantSM3Hex  = "0880efb46176002c6cd1d94bcc3d9d9161488e099317d34a4d6b28b7becef36b"
	wantHMACHex = "3e0c629ac18e2ad27415a549707565b0063872d65384e88ee2d1f88735b280f6"
)

// vectors is the emitted document. Field order and names are the wire contract.
type vectors struct {
	Meta           meta          `json:"meta"`
	SM3            sm3Vector     `json:"sm3"`
	SM3HMAC        hmacVector    `json:"sm3_hmac"`
	SM2Encrypt     cipherVector  `json:"sm2_encrypt"`
	SM2Sign        sigVector     `json:"sm2_sign"`
	SM2EncryptSign encSignVector `json:"sm2_encrypt_sign"`
	SM4            sm4Vector     `json:"sm4"`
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

// verifyReport is the verify-mode output. Checkpoint fields are always
// emitted (no omitempty) so a consumer can tell "failed" from "not reported".
type verifyReport struct {
	RefLang       string   `json:"ref_lang,omitempty"`
	RefVersion    string   `json:"ref_version,omitempty"`
	SM3RefOK      bool     `json:"sm3_ref_ok"`
	SM3HMACRefOK  bool     `json:"sm3_hmac_ref_ok"`
	SM2DecOK      bool     `json:"sm2_dec_ok"`
	SM2VerOK      bool     `json:"sm2_ver_ok"`
	SM2ESVDOk     bool     `json:"sm2_esvd_ok"`
	SM4DecOK      bool     `json:"sm4_dec_ok"`
	EmptyRejectOK bool     `json:"empty_reject_ok"`
	Problems      []string `json:"problems"`
	OK            bool     `json:"ok"`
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

	mac, err := crossmool.HMACToStr(msg, hmacKeyHex, false)
	if err != nil {
		return nil, fmt.Errorf("HMAC-SM3: %w", err)
	}

	ct, err := crossmool.Encrypt(msg, sm2EncPubHex, false)
	if err != nil {
		return nil, fmt.Errorf("SM2 encrypt: %w", err)
	}
	if pt, err := crossmool.Decrypt(ct, sm2EncPrivHex); err != nil {
		return nil, fmt.Errorf("SM2 encrypt round-trip decrypt: %w", err)
	} else if pt != msg {
		return nil, errors.New("SM2 encrypt round-trip mismatch")
	}

	sig, err := crossmool.Sign(msg, sm2SigPrivHex, false)
	if err != nil {
		return nil, fmt.Errorf("SM2 sign: %w", err)
	}
	if ok, err := crossmool.Verify(msg, sm2SigPubHex, sig); err != nil {
		return nil, fmt.Errorf("SM2 sign round-trip verify: %w", err)
	} else if !ok {
		return nil, errors.New("SM2 sign round-trip verification failed")
	}

	pair, err := crossmool.EncryptSignDefault(msg, sm2EncPubHex, sm2SigPrivHex)
	if err != nil {
		return nil, fmt.Errorf("SM2 encrypt+sign: %w", err)
	}
	if _, err := crossmool.VerifyDecryptPair(pair, sm2SigPubHex, sm2EncPrivHex); err != nil {
		return nil, fmt.Errorf("SM2 encrypt+sign round-trip: %w", err)
	}

	sm4Line, err := sm4EncryptFixedIV(msg)
	if err != nil {
		return nil, err
	}

	return &vectors{
		Meta:           meta{Lang: probeLang, Version: probeVersion},
		SM3:            sm3Vector{DigestHex: crossmool.DigestToStr(msg, false)},
		SM3HMAC:        hmacVector{HMACHex: mac},
		SM2Encrypt:     cipherVector{CipherHex: ct},
		SM2Sign:        sigVector{SignatureHex: sig},
		SM2EncryptSign: encSignVector{CipherHex: pair.Ciphertext, SignatureHex: pair.Signature},
		SM4:            sm4Vector{KeyHex: sm4KeyHex, CipherHex: sm4Line},
	}, nil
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
	mac, err := crossmool.HMACToStr(msg, hmacKeyHex, false)
	if err != nil {
		return fmt.Errorf("HMAC-SM3: %w", err)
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
			mac, err := crossmool.HMACToStr(msg, hmacKeyHex, false)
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
			pt, err := crossmool.Decrypt(v, sm2EncPrivHex)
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
			ok, err := crossmool.Verify(msg, sm2SigPubHex, v)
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
			verified, err := crossmool.Verify(ct, sm2SigPubHex, sig)
			switch {
			case err != nil:
				fail("cannot verify reference sm2_encrypt_sign.signature_hex: %v", err)
			case !verified:
				fail("reference sm2_encrypt_sign.signature_hex does not authenticate the ciphertext text")
			default:
				pt, decErr := crossmool.Decrypt(ct, sm2EncPrivHex)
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
		rep.SM4DecOK && rep.EmptyRejectOK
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
			_, err := crossmool.EncryptBytes([]byte{}, pubRaw)
			return err
		}},
		{"Encrypt", func() error {
			_, err := crossmool.Encrypt("", sm2EncPubHex, false)
			return err
		}},
		{"EncryptDefault", func() error {
			_, err := crossmool.EncryptDefault("", sm2EncPubHex)
			return err
		}},
		{"EncryptSign", func() error {
			_, err := crossmool.EncryptSign("", sm2EncPubHex, sm2SigPrivHex, false)
			return err
		}},
		{"EncryptSignDefault", func() error {
			_, err := crossmool.EncryptSignDefault("", sm2EncPubHex, sm2SigPrivHex)
			return err
		}},
		{"EncryptSignWithHexKeys", func() error {
			_, err := crossmool.EncryptSignWithHexKeys("", sm2EncPubHex, sm2SigPrivHex)
			return err
		}},
		{"EncryptSignWithBase64Keys", func() error {
			_, err := crossmool.EncryptSignWithBase64Keys("", pubB64, privB64)
			return err
		}},
		{"EncryptSignWithSameFormatKeys", func() error {
			_, err := crossmool.EncryptSignWithSameFormatKeys("", sm2EncPubHex, sm2SigPrivHex)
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
