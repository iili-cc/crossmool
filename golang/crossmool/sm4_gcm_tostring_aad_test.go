package crossmool

import (
	"bytes"
	"errors"
	"testing"
)

// DecryptGcmToStringWithAAD（1.9.0 新增入口）契约测试。
//
// 该入口存在的理由：字符串明文 + AAD + 返回 string 的组合此前只能走
// DecryptGcmStringWithAAD（HEX key 字符串、不做 Hex/Base64 自动探测），
// 而自动探测的 []byte key 家族止步于 DecryptGcmWithAAD（返回 []byte）。
// 新入口 = DecryptGcmToString 的形状 + DecryptGcmWithAAD 的 aad 实参位置，
// 实现上必须只是转调 AAD 路径，不得复制密码逻辑。

// TestSM4_Gcm_ToStringWithAAD_RoundTrip 覆盖 AAD 非空时的往返（Hex 与 Base64
// 两种线格式），并逐字节核对与 []byte 版本一致。
func TestSM4_Gcm_ToStringWithAAD_RoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := "订单 payload 往返"
	aad := []byte("tenant=42;op=transfer")

	for _, toBase64 := range []bool{false, true} {
		ct, err := EncryptGcmWithAAD(key, []byte(plain), nil, aad, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithAAD(base64=%v) failed: %v", toBase64, err)
		}

		got, err := DecryptGcmToStringWithAAD(key, ct, aad)
		if err != nil {
			t.Fatalf("DecryptGcmToStringWithAAD(base64=%v) failed: %v", toBase64, err)
		}
		if got != plain {
			t.Fatalf("base64=%v: string mismatch: got %q want %q", toBase64, got, plain)
		}

		// 与 []byte 版本必须给出同一明文（同一条 AAD 路径）
		raw, err := DecryptGcmWithAAD(key, ct, aad)
		if err != nil {
			t.Fatalf("DecryptGcmWithAAD(base64=%v) failed: %v", toBase64, err)
		}
		if string(raw) != got {
			t.Fatalf("base64=%v: string entry diverges from the []byte AAD path", toBase64)
		}
	}
}

// TestSM4_Gcm_ToStringWithAAD_EmptyAADEqualsToString 固定“nil / 空切片与
// DecryptGcmToString 逐字节等价”，包括错误语义。
func TestSM4_Gcm_ToStringWithAAD_EmptyAADEqualsToString(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("no aad 明文")
	ct, err := EncryptGcm(key, plain, false)
	if err != nil {
		t.Fatalf("EncryptGcm failed: %v", err)
	}

	emptyAADs := map[string][]byte{
		"nil":          nil,
		"empty slice":  {},
		"len-0 cap-16": make([]byte, 0, 16),
	}
	want, err := DecryptGcmToString(key, ct)
	if err != nil {
		t.Fatalf("DecryptGcmToString failed: %v", err)
	}
	if want != string(plain) {
		t.Fatalf("DecryptGcmToString plaintext mismatch: %q", want)
	}

	for name, aad := range emptyAADs {
		got, err := DecryptGcmToStringWithAAD(key, ct, aad)
		if err != nil {
			t.Fatalf("%s: empty AAD must behave like DecryptGcmToString, got %v", name, err)
		}
		if got != want {
			t.Fatalf("%s: empty AAD changed the plaintext: got %q want %q", name, got, want)
		}
	}

	// 反向：新入口同样要能读 AAD 版以 nil AAD 产出的密文
	ctNil, err := EncryptGcmWithAAD(key, plain, nil, nil, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD(nil aad) failed: %v", err)
	}
	if got, err := DecryptGcmToStringWithAAD(key, ctNil, nil); err != nil || got != want {
		t.Fatalf("nil-AAD ciphertext must decrypt through the new entry: %q / %v", got, err)
	}

	// 错误语义同样等价：格式错误的输入在两条入口上都是错误且返回空串
	bad := "not-hex-not-base64!!"
	_, baseErr := DecryptGcmToString(key, bad)
	gotBad, aadErr := DecryptGcmToStringWithAAD(key, bad, nil)
	if (baseErr == nil) != (aadErr == nil) {
		t.Fatalf("malformed input: error divergence between the two entries: %v vs %v", baseErr, aadErr)
	}
	if gotBad != "" {
		t.Fatalf("malformed input must return an empty string, got %q", gotBad)
	}
}

// TestSM4_Gcm_ToStringWithAAD_MismatchRejected 非空 AAD 绝不能被静默当成空，
// 且失败时不返回部分明文。
func TestSM4_Gcm_ToStringWithAAD_MismatchRejected(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("sealed with aad")
	aad := []byte("tenant=42;op=transfer")

	ct, err := EncryptGcmWithAAD(key, plain, nil, aad, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD failed: %v", err)
	}

	cases := map[string][]byte{
		"absent aad (nil)":         nil,
		"absent aad (empty slice)": {},
		"different aad":            []byte("tenant=42;op=refund"),
		"prefixed aad":             []byte("tenant=42;op=transfer "),
	}
	for name, wrong := range cases {
		got, err := DecryptGcmToStringWithAAD(key, ct, wrong)
		if err == nil {
			t.Fatalf("%s: expected error, got plaintext %q", name, got)
		}
		if !errors.Is(err, ErrGCMAuth) {
			t.Fatalf("%s: expected ErrGCMAuth, got %v", name, err)
		}
		if got != "" {
			t.Fatalf("%s: must not return partial plaintext, got %q", name, got)
		}
	}

	// 反向：AAD 封装的密文用不带 AAD 的同族入口同样必须失败
	if got, err := DecryptGcmToString(key, ct); err == nil || got != "" {
		t.Fatalf("DecryptGcmToString on AAD-sealed ciphertext must fail, got %q / %v", got, err)
	}
}

// TestSM4_Gcm_ToStringWithAAD_KeyLengthValidated 新入口沿用 AAD 路径的密钥校验，
// 不能因为只是薄包装就跳过校验。
func TestSM4_Gcm_ToStringWithAAD_KeyLengthValidated(t *testing.T) {
	aad := []byte("aad")
	ct, err := EncryptGcmWithAAD(bytes.Repeat([]byte{0x11}, sm4KeySize), []byte("x"), nil, aad, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD failed: %v", err)
	}

	for name, key := range map[string][]byte{
		"short key (8)": bytes.Repeat([]byte{0x11}, 8),
		"long key (24)": bytes.Repeat([]byte{0x11}, 24),
		"nil key":       nil,
	} {
		got, err := DecryptGcmToStringWithAAD(key, ct, aad)
		if err == nil {
			t.Fatalf("%s: expected key-length error, got plaintext %q", name, got)
		}
		if got != "" {
			t.Fatalf("%s: must not return plaintext, got %q", name, got)
		}
		if errors.Is(err, ErrGCMAuth) {
			t.Fatalf("%s: a key-length error must not be reported as ErrGCMAuth", name)
		}
	}
}
