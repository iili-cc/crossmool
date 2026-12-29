package crossmool

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// SM4-GCM IV 形参语义一致性测试（1.9.0 行为变更）。
//
// 统一契约（所有 EncryptGcm* 入口共用同一条规则）：
//  1. iv == nil 或 len(iv) == 0 → 自动生成随机 12 字节 IV；
//  2. len(iv) == 12 → 原样使用；
//  3. 非空且 len(iv) != 12 → 返回明确错误，且不返回密文。
//
// 变更前的行为（1.8.0 及更早）：EncryptGcmWithAAD 已把 nil/空 IV 当作“随机”，
// 但 EncryptGcmWithIV / EncryptGcmWithIVAndAAD 对 nil 直接报错。也就是说
// “传 nil 究竟是什么意思”取决于函数名，调用方无法从签名推断。本文件把这
// 种不对称固定成测试：同一组 IV 变体必须在四个入口上给出同一结论。

// ivEntry 描述一个待验证的 EncryptGcm* 入口。
type ivEntry struct {
	name    string
	encrypt func(iv []byte, toBase64 bool) (string, error)
	aad     []byte // 该入口实际参与认证的 AAD（nil 表示无 AAD）
}

func ivSemanticsEntries(t *testing.T) (key, plain []byte, aad []byte, entries []ivEntry) {
	t.Helper()
	key = aadMustHex(t, "0123456789abcdeffedcba9876543210")
	plain = []byte("iv-semantics 语义")
	aad = []byte("tenant=42;op=transfer")

	entries = []ivEntry{
		{
			name:    "EncryptGcmWithIV",
			encrypt: func(iv []byte, b bool) (string, error) { return EncryptGcmWithIV(key, plain, iv, b) },
			aad:     nil,
		},
		{
			name:    "EncryptGcmWithIVAndAAD(nil aad)",
			encrypt: func(iv []byte, b bool) (string, error) { return EncryptGcmWithIVAndAAD(key, plain, iv, nil, b) },
			aad:     nil,
		},
		{
			name:    "EncryptGcmWithIVAndAAD(aad)",
			encrypt: func(iv []byte, b bool) (string, error) { return EncryptGcmWithIVAndAAD(key, plain, iv, aad, b) },
			aad:     aad,
		},
		{
			name:    "EncryptGcmWithAAD(aad)",
			encrypt: func(iv []byte, b bool) (string, error) { return EncryptGcmWithAAD(key, plain, iv, aad, b) },
			aad:     aad,
		},
	}
	return
}

// TestSM4_Gcm_IVSemantics_EmptyMeansRandomAcrossEntries 验证 nil / 空切片 /
// len=0 cap=12 在四个入口上都等价于“随机 IV”，并且产出的 IV 确实被当作文档
// 定义的 12 字节 IV 使用（可从密文前缀抽出、可用显式 IV 复现、可解回明文）。
func TestSM4_Gcm_IVSemantics_EmptyMeansRandomAcrossEntries(t *testing.T) {
	key, plain, _, entries := ivSemanticsEntries(t)

	emptyIVs := map[string][]byte{
		"nil":          nil,
		"empty slice":  {},
		"len-0 cap-12": make([]byte, 0, gcmIVLength),
	}

	for _, entry := range entries {
		for ivName, iv := range emptyIVs {
			for _, toBase64 := range []bool{false, true} {
				ct, err := entry.encrypt(iv, toBase64)
				if err != nil {
					t.Fatalf("%s/%s (base64=%v): empty IV must be accepted and randomised, got %v",
						entry.name, ivName, toBase64, err)
				}

				// 线格式仍然是 IV(12) ‖ CT ‖ Tag(16)
				raw := aadWireBytes(t, ct)
				wantLen := gcmIVLength + len(plain) + gcmTagSize
				if len(raw) != wantLen {
					t.Fatalf("%s/%s (base64=%v): wire length = %d, want %d",
						entry.name, ivName, toBase64, len(raw), wantLen)
				}

				ivOfWire := raw[:gcmIVLength]
				if bytes.Equal(ivOfWire, make([]byte, gcmIVLength)) {
					t.Fatalf("%s/%s (base64=%v): generated IV is all zero, looks uninitialised",
						entry.name, ivName, toBase64)
				}

				// 显式传回抽出的 12 字节 IV，必须逐字节复现同一密文：
				// 证明随机值确实作为 IV 参与 GCM，而不是被忽略。
				recomputed, err := entry.encrypt(ivOfWire, toBase64)
				if err != nil {
					t.Fatalf("%s/%s (base64=%v): replay with extracted IV failed: %v",
						entry.name, ivName, toBase64, err)
				}
				if recomputed != ct {
					t.Fatalf("%s/%s (base64=%v): extracted IV does not reproduce the ciphertext\n got %s\nwant %s",
						entry.name, ivName, toBase64, recomputed, ct)
				}

				got, err := DecryptGcmWithAAD(key, ct, entry.aad)
				if err != nil {
					t.Fatalf("%s/%s (base64=%v): decrypt of random-IV ciphertext failed: %v",
						entry.name, ivName, toBase64, err)
				}
				if !bytes.Equal(got, plain) {
					t.Fatalf("%s/%s (base64=%v): plaintext mismatch", entry.name, ivName, toBase64)
				}
			}

			// 两次空 IV 调用必须得到不同的 IV（也就是不同的密文）
			first, err := entry.encrypt(iv, false)
			if err != nil {
				t.Fatalf("%s/%s: first encrypt failed: %v", entry.name, ivName, err)
			}
			second, err := entry.encrypt(iv, false)
			if err != nil {
				t.Fatalf("%s/%s: second encrypt failed: %v", entry.name, ivName, err)
			}
			if first == second {
				t.Fatalf("%s/%s: empty IV must generate a fresh random IV on every call",
					entry.name, ivName)
			}
			if bytes.Equal(aadWireBytes(t, first)[:gcmIVLength], aadWireBytes(t, second)[:gcmIVLength]) {
				t.Fatalf("%s/%s: back-to-back encryptions reused the same IV", entry.name, ivName)
			}
		}
	}
}

// TestSM4_Gcm_IVSemantics_NilIVNoLongerAnError 固定 1.9.0 的行为变更：
// 1.8.0 及更早，EncryptGcmWithIV / EncryptGcmWithIVAndAAD 传 nil 会报错
// "GCM IV must be 12 bytes"；1.9.0 起 nil 等价于“随机 12 字节”。
// 这里显式断言新语义，避免将来被悄悄改回旧语义。
func TestSM4_Gcm_IVSemantics_NilIVNoLongerAnError(t *testing.T) {
	key, plain, aad, _ := ivSemanticsEntries(t)

	ct, err := EncryptGcmWithIV(key, plain, nil, false)
	if err != nil || ct == "" {
		t.Fatalf("EncryptGcmWithIV(nil iv): 1.9.0 must randomise, got ct=%q err=%v", ct, err)
	}
	ctAndAAD, err := EncryptGcmWithIVAndAAD(key, plain, nil, aad, false)
	if err != nil || ctAndAAD == "" {
		t.Fatalf("EncryptGcmWithIVAndAAD(nil iv): 1.9.0 must randomise, got ct=%q err=%v", ctAndAAD, err)
	}
	if got, err := DecryptGcm(key, ct); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("nil-IV ciphertext must decrypt on the no-AAD path: %v", err)
	}
	if got, err := DecryptGcmWithAAD(key, ctAndAAD, aad); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("nil-IV AAD ciphertext must decrypt with its AAD: %v", err)
	}
}

// TestSM4_Gcm_IVSemantics_TwelveBytesUsedVerbatim 显式 12 字节 IV 仍然原样使用，
// 且能复现既有 KAT —— 语义统一不能改变已发布的密文。
func TestSM4_Gcm_IVSemantics_TwelveBytesUsedVerbatim(t *testing.T) {
	key, iv, plain, _, _ := aadKatInputs(t)

	for _, toBase64 := range []bool{false, true} {
		for name, encrypt := range map[string]func(iv []byte, b bool) (string, error){
			"EncryptGcmWithIV": func(iv []byte, b bool) (string, error) {
				return EncryptGcmWithIV(key, plain, iv, b)
			},
			"EncryptGcmWithIVAndAAD(nil aad)": func(iv []byte, b bool) (string, error) {
				return EncryptGcmWithIVAndAAD(key, plain, iv, nil, b)
			},
			"EncryptGcmWithAAD(nil aad)": func(iv []byte, b bool) (string, error) {
				return EncryptGcmWithAAD(key, plain, iv, nil, b)
			},
		} {
			ct, err := encrypt(iv, toBase64)
			if err != nil {
				t.Fatalf("%s (base64=%v): explicit 12-byte IV must be accepted: %v", name, toBase64, err)
			}
			// 传入 IV 在前 12 字节里原样出现
			if !bytes.Equal(aadWireBytes(t, ct)[:gcmIVLength], iv) {
				t.Fatalf("%s (base64=%v): supplied IV is not the wire IV", name, toBase64)
			}
			if !toBase64 && ct != aadKatNoAAD {
				t.Fatalf("%s: explicit-IV KAT drift\n got %s\nwant %s", name, ct, aadKatNoAAD)
			}
		}
	}
}

// TestSM4_Gcm_IVSemantics_NonTwelveRejected 非空且非 12 字节的 IV（含 CBC 的
// 16 字节）在四个入口上都必须报错、返回空密文，且错误文案说明期望长度。
func TestSM4_Gcm_IVSemantics_NonTwelveRejected(t *testing.T) {
	_, _, _, entries := ivSemanticsEntries(t)

	badIVs := map[string][]byte{
		"1 byte":   bytes.Repeat([]byte{0x01}, 1),
		"11 bytes": bytes.Repeat([]byte{0x02}, 11),
		"13 bytes": bytes.Repeat([]byte{0x03}, 13),
		"16 bytes": bytes.Repeat([]byte{0x04}, sm4BlockSize), // CBC IV 长度，不得被 GCM 静默接受
		"32 bytes": bytes.Repeat([]byte{0x05}, 32),
	}

	for _, entry := range entries {
		for ivName, iv := range badIVs {
			for _, toBase64 := range []bool{false, true} {
				ct, err := entry.encrypt(iv, toBase64)
				if err == nil {
					t.Fatalf("%s/%s (base64=%v): non-12-byte IV must be rejected, got ciphertext",
						entry.name, ivName, toBase64)
				}
				if ct != "" {
					t.Fatalf("%s/%s (base64=%v): must not return a ciphertext on IV error, got %q",
						entry.name, ivName, toBase64, ct)
				}
				if !strings.Contains(err.Error(), fmt.Sprintf("%d", gcmIVLength)) {
					t.Fatalf("%s/%s: error must state the expected %d-byte length, got %v",
						entry.name, ivName, gcmIVLength, err)
				}
			}
		}
	}
}
