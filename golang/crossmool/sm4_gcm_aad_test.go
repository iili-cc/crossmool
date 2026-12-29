package crossmool

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// SM4-GCM AAD（附加认证数据）契约测试。
//
// 统一契约（8 语言一致）：
//  1. 线格式不变：Hex|Base64(IV[12] ‖ 密文 ‖ Tag[16])，AAD 不进线格式；
//  2. AAD 参与 Tag 计算，两端不一致必须返回 error，绝不返回明文，也绝不把非空 AAD 当空；
//  3. 空 AAD（nil / 空切片）的密文与旧函数逐字节相同（向后兼容硬要求）；
//  4. 旧函数（EncryptGcm / EncryptGcmWithIV / EncryptGcmWithIVAndAAD / DecryptGcm ...）
//     的参数位置与语义不变，AAD 只以新函数形式出现（Go 无重载）。
//  5. 「不传 AAD」只有一条实现路径：无 AAD 的同族函数委托 AAD 版并把 AAD 传 nil，
//     因此两条路径的密文与错误语义逐字节一致。
//
// 其中的已知答案（KAT）由 Python 参考实现 crossmool.sm4_util.SM4Util.encrypt_gcm
// 独立算出（纯 Python GHASH，与 Go 的 crypto/cipher GCM 实现无关），因此同时验证
// “AAD 语义正确”与“跨语言线格式一致”。

const (
	// AAD = UTF-8 "metadata-utf8"（13 字节）时的 Hex(IV ‖ CT ‖ Tag)。
	aadKatWithAAD = "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734ecf163272f9edd2629414a88016e5faa05"
	// 同一 key/IV/明文、AAD 为空时的 Hex(IV ‖ CT ‖ Tag)（= 旧函数输出）。
	aadKatNoAAD = "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734eccd98eceec2c43381489c1308c95d8719"
	// AAD = 17 字节 'X'（非 16 的整数倍，验证 AAD 补齐规则）时的 Hex(IV ‖ CT ‖ Tag)。
	aadKatOddAAD = "000102030405060708090a0b365377e2c2dcc67008ade4c8b6710734ec29055f27e38c09f6de0db02f65027441"
)

func aadKatInputs(t *testing.T) (key, iv, plain, aad, oddAAD []byte) {
	t.Helper()
	key = aadMustHex(t, "0123456789abcdeffedcba9876543210")
	iv = aadMustHex(t, "000102030405060708090a0b")
	plain = []byte("crossmool-gcm-aad")
	aad = []byte("metadata-utf8")
	oddAAD = bytes.Repeat([]byte("X"), 17)
	return
}

func aadMustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture %q: %v", s, err)
	}
	return b
}

// wireBytes 解码 Hex/Base64 记录的原始字节。
func aadWireBytes(t *testing.T, encoded string) []byte {
	t.Helper()
	b, err := ConvertStringToBytes(encoded)
	if err != nil {
		t.Fatalf("decode wire record failed: %v", err)
	}
	return b
}

// ---------- 已知答案：AAD 正确性与跨语言一致性 ----------

func TestSM4_Gcm_AAD_KnownAnswer(t *testing.T) {
	key, iv, plain, aad, oddAAD := aadKatInputs(t)

	ct, err := EncryptGcmWithAAD(key, plain, iv, aad, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD failed: %v", err)
	}
	if ct != aadKatWithAAD {
		t.Fatalf("AAD KAT mismatch:\n got %s\nwant %s", ct, aadKatWithAAD)
	}

	oddCT, err := EncryptGcmWithAAD(key, plain, iv, oddAAD, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD(17-byte aad) failed: %v", err)
	}
	if oddCT != aadKatOddAAD {
		t.Fatalf("odd-length AAD KAT mismatch:\n got %s\nwant %s", oddCT, aadKatOddAAD)
	}

	// 反向：同一 AAD 解回明文
	got, err := DecryptGcmWithAAD(key, aadKatWithAAD, aad)
	if err != nil {
		t.Fatalf("DecryptGcmWithAAD failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("AAD KAT plaintext mismatch: got %q want %q", got, plain)
	}

	// 同一 AAD 也可以用 Hex 强制解码入口解回
	got, err = DecryptGcmHexWithAAD(key, aadKatWithAAD, aad)
	if err != nil {
		t.Fatalf("DecryptGcmHexWithAAD failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGcmHexWithAAD plaintext mismatch: got %q want %q", got, plain)
	}
}

func TestSM4_Gcm_AAD_WireFormatUnchanged(t *testing.T) {
	key, iv, plain, aad, _ := aadKatInputs(t)

	noAAD, err := EncryptGcmWithAAD(key, plain, iv, nil, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD(nil aad) failed: %v", err)
	}
	withAAD, err := EncryptGcmWithAAD(key, plain, iv, aad, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD failed: %v", err)
	}

	// AAD 不进线格式：长度只由 IV + 明文 + Tag 决定
	if len(noAAD) != len(withAAD) {
		t.Fatalf("AAD changed wire length: %d vs %d", len(noAAD), len(withAAD))
	}
	if want := 2 * (gcmIVLength + len(plain) + gcmTagSize); len(withAAD) != want {
		t.Fatalf("wire length %d, want %d", len(withAAD), want)
	}
	// 同一 IV/明文下密文部分相同，只有 Tag 不同（这正是 AAD 的作用域）
	ctPrefix := 2 * (gcmIVLength + len(plain))
	if noAAD[:ctPrefix] != withAAD[:ctPrefix] {
		t.Fatalf("ciphertext prefix changed by AAD")
	}
	if noAAD[ctPrefix:] == withAAD[ctPrefix:] {
		t.Fatalf("AAD did not change the tag")
	}
}

// ---------- 往返 ----------

func TestSM4_Gcm_AAD_RoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("aad round trip 往返")
	aad := []byte("tenant=42;op=transfer")
	iv := bytes.Repeat([]byte{0x2a}, gcmIVLength)

	for _, toBase64 := range []bool{false, true} {
		ct, err := EncryptGcmWithAAD(key, plain, iv, aad, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithAAD(base64=%v) failed: %v", toBase64, err)
		}
		got, err := DecryptGcmWithAAD(key, ct, aad)
		if err != nil {
			t.Fatalf("DecryptGcmWithAAD(base64=%v) failed: %v", toBase64, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("round trip mismatch (base64=%v)", toBase64)
		}
	}

	// 随机 IV（iv = nil）也要能解回
	ct, err := EncryptGcmWithAAD(key, plain, nil, aad, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD(nil iv) failed: %v", err)
	}
	if got, err := DecryptGcmWithAAD(key, ct, aad); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("random-IV AAD round trip failed: %v", err)
	}

	// 便捷重载
	ct, err = EncryptGcmHexWithAAD(key, plain, aad)
	if err != nil {
		t.Fatalf("EncryptGcmHexWithAAD failed: %v", err)
	}
	if got, err := DecryptGcmHexWithAAD(key, ct, aad); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("EncryptGcmHexWithAAD round trip failed: %v", err)
	}
}

func TestSM4_Gcm_AAD_RandomIVIsFresh(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("same plaintext")
	aad := []byte("same aad")

	first, err := EncryptGcmWithAAD(key, plain, nil, aad, false)
	if err != nil {
		t.Fatalf("first encrypt failed: %v", err)
	}
	second, err := EncryptGcmWithAAD(key, plain, []byte{}, aad, false)
	if err != nil {
		t.Fatalf("second encrypt failed: %v", err)
	}
	if first == second {
		t.Fatalf("nil/empty IV must generate a fresh random IV")
	}
	for _, ct := range []string{first, second} {
		iv := aadWireBytes(t, ct)[:gcmIVLength]
		if bytes.Equal(iv, make([]byte, gcmIVLength)) {
			t.Fatalf("IV is all zero, looks uninitialised")
		}
	}
}

func TestSM4_Gcm_AAD_StringAPI(t *testing.T) {
	keyHex, err := GenerateKeyHex()
	if err != nil {
		t.Fatalf("GenerateKeyHex failed: %v", err)
	}
	key, err := DecodeHexString(keyHex)
	if err != nil {
		t.Fatalf("DecodeHexString failed: %v", err)
	}
	aad := []byte("订单-20261228") // 非 ASCII，确认 AAD 按原始字节处理

	ct, err := EncryptGcmStringWithAAD(keyHex, "payload", aad)
	if err != nil {
		t.Fatalf("EncryptGcmStringWithAAD failed: %v", err)
	}
	got, err := DecryptGcmStringWithAAD(keyHex, ct, aad)
	if err != nil {
		t.Fatalf("DecryptGcmStringWithAAD failed: %v", err)
	}
	if got != "payload" {
		t.Fatalf("string AAD round trip mismatch: %q", got)
	}

	// 非空 AAD 不能被静默当成空 AAD
	if _, err := DecryptGcmStringWithAAD(keyHex, ct, nil); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("decrypt without aad should fail with ErrGCMAuth, got %v", err)
	}
	if _, err := DecryptGcmStringWithAAD(keyHex, ct, []byte("订单-20261229")); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("decrypt with wrong aad should fail with ErrGCMAuth, got %v", err)
	}

	// 空 AAD 与旧字符串 API 等价（在抽出 IV 后用固定 IV 复算）
	legacy, err := EncryptGcmString(keyHex, "payload")
	if err != nil {
		t.Fatalf("EncryptGcmString failed: %v", err)
	}
	iv := aadWireBytes(t, legacy)[:gcmIVLength]
	recomputed, err := EncryptGcmWithAAD(key, []byte("payload"), iv, []byte{}, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithAAD(empty aad) failed: %v", err)
	}
	if recomputed != legacy {
		t.Fatalf("empty AAD must reproduce the legacy ciphertext:\n got %s\nwant %s", recomputed, legacy)
	}
}

// ---------- AAD 不一致必须失败 ----------

func TestSM4_Gcm_AAD_MismatchRejected(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("secret")
	ct, err := EncryptGcmWithAAD(key, plain, nil, []byte("aad-A"), false)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	cases := []struct {
		name string
		aad  []byte
	}{
		{"different aad", []byte("aad-B")},
		{"absent aad (nil)", nil},
		{"absent aad (empty slice)", []byte{}},
	}
	for _, tc := range cases {
		got, err := DecryptGcmWithAAD(key, ct, tc.aad)
		if err == nil {
			t.Fatalf("%s: expected error, got plaintext %q", tc.name, got)
		}
		if !errors.Is(err, ErrGCMAuth) {
			t.Fatalf("%s: expected ErrGCMAuth, got %v", tc.name, err)
		}
		if got != nil {
			t.Fatalf("%s: must not return plaintext on failure", tc.name)
		}
	}

	// Hex 强制入口同样必须拒绝
	if _, err := DecryptGcmHexWithAAD(key, ct, []byte("aad-B")); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("DecryptGcmHexWithAAD wrong aad: expected ErrGCMAuth, got %v", err)
	}

	// 反向：空 AAD 封装的密文，带非空 AAD 解密也必须失败
	legacy, err := EncryptGcm(key, plain, false)
	if err != nil {
		t.Fatalf("EncryptGcm failed: %v", err)
	}
	if _, err := DecryptGcmWithAAD(key, legacy, []byte("unexpected")); !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("non-empty aad on no-AAD ciphertext: expected ErrGCMAuth, got %v", err)
	}
}

// ---------- 空 AAD ≡ 旧函数（向后兼容硬要求） ----------

func TestSM4_Gcm_AAD_EmptyEqualsLegacy(t *testing.T) {
	key, iv, plain, _, _ := aadKatInputs(t)

	legacy, err := EncryptGcmWithIV(key, plain, iv, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV failed: %v", err)
	}
	if legacy != aadKatNoAAD {
		t.Fatalf("legacy KAT mismatch:\n got %s\nwant %s", legacy, aadKatNoAAD)
	}

	emptyVariants := map[string][]byte{
		"nil":          nil,
		"empty slice":  []byte{},
		"len-0 cap-16": make([]byte, 0, 16),
	}
	for name, aad := range emptyVariants {
		got, err := EncryptGcmWithAAD(key, plain, iv, aad, false)
		if err != nil {
			t.Fatalf("%s: EncryptGcmWithAAD failed: %v", name, err)
		}
		if got != legacy {
			t.Fatalf("%s: empty AAD must be byte-identical to EncryptGcmWithIV:\n got %s\nwant %s", name, got, legacy)
		}
		got, err = EncryptGcmWithIVAndAAD(key, plain, iv, aad, false)
		if err != nil {
			t.Fatalf("%s: EncryptGcmWithIVAndAAD failed: %v", name, err)
		}
		if got != legacy {
			t.Fatalf("%s: EncryptGcmWithIVAndAAD(empty aad) drift:\n got %s\nwant %s", name, got, legacy)
		}
	}

	// Base64 分支同样必须一致
	legacy64, err := EncryptGcmWithIV(key, plain, iv, true)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV(base64) failed: %v", err)
	}
	if got, err := EncryptGcmWithAAD(key, plain, iv, nil, true); err != nil || got != legacy64 {
		t.Fatalf("base64 empty-AAD drift: got %q err %v, want %q", got, err, legacy64)
	}

	// 随机 IV 入口：抽出 IV 后必须与旧函数逐字节一致
	for _, toBase64 := range []bool{false, true} {
		legacyRandom, err := EncryptGcm(key, plain, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcm failed: %v", err)
		}
		randomIV := aadWireBytes(t, legacyRandom)[:gcmIVLength]
		viaAAD, err := EncryptGcmWithAAD(key, plain, randomIV, nil, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithAAD(random iv) failed: %v", err)
		}
		if viaAAD != legacyRandom {
			t.Fatalf("random-IV empty-AAD drift (base64=%v):\n got %s\nwant %s", toBase64, viaAAD, legacyRandom)
		}

		// 反过来：AAD 入口随机生成的 IV 也必须能用旧函数复现
		viaAADRandom, err := EncryptGcmWithAAD(key, plain, nil, []byte{}, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithAAD(nil iv) failed: %v", err)
		}
		ivOfAAD := aadWireBytes(t, viaAADRandom)[:gcmIVLength]
		recomputed, err := EncryptGcmWithIV(key, plain, ivOfAAD, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithIV failed: %v", err)
		}
		if recomputed != viaAADRandom {
			t.Fatalf("AAD entry point with empty AAD differs from legacy algorithm (base64=%v)", toBase64)
		}
	}

	// 空 AAD 的解密入口必须能读旧密文
	legacyCT, err := EncryptGcmHex(key, plain)
	if err != nil {
		t.Fatalf("EncryptGcmHex failed: %v", err)
	}
	for name, aad := range emptyVariants {
		got, err := DecryptGcmWithAAD(key, legacyCT, aad)
		if err != nil {
			t.Fatalf("%s: decrypt legacy ciphertext failed: %v", name, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("%s: legacy ciphertext plaintext mismatch", name)
		}
		if _, err := DecryptGcmHexWithAAD(key, legacyCT, aad); err != nil {
			t.Fatalf("%s: DecryptGcmHexWithAAD(legacy ct) failed: %v", name, err)
		}
	}
}

// ---------- 「不传 AAD」调用路径：无 AAD 版必须是 AAD 版 + nil ----------

// TestSM4_Gcm_AAD_NoAADPath_WithIVEqualsAADNil 固定 key / 12 字节 IV：
// EncryptGcmWithIV 与 EncryptGcmWithIVAndAAD(..., nil) 必须逐字节相同，
// 证明无 IV 参数之外的无 AAD 入口就是 AAD 入口传 nil。
func TestSM4_Gcm_AAD_NoAADPath_WithIVEqualsAADNil(t *testing.T) {
	key, iv, plain, _, _ := aadKatInputs(t)

	for _, toBase64 := range []bool{false, true} {
		noAAD, err := EncryptGcmWithIV(key, plain, iv, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithIV(base64=%v) failed: %v", toBase64, err)
		}
		viaAAD, err := EncryptGcmWithIVAndAAD(key, plain, iv, nil, toBase64)
		if err != nil {
			t.Fatalf("EncryptGcmWithIVAndAAD(nil aad, base64=%v) failed: %v", toBase64, err)
		}
		if noAAD != viaAAD {
			t.Fatalf("base64=%v: EncryptGcmWithIV must equal EncryptGcmWithIVAndAAD(nil)\n got %s\nwant %s", toBase64, viaAAD, noAAD)
		}
		// 解到原始字节再比一次，确认不是编码层巧合
		if !bytes.Equal(aadWireBytes(t, noAAD), aadWireBytes(t, viaAAD)) {
			t.Fatalf("base64=%v: wire bytes differ between the no-AAD and nil-AAD entries", toBase64)
		}
	}
}

// TestSM4_Gcm_AAD_NoAADPath_HexEntryDelegation 覆盖随机 IV 入口：
// EncryptGcmHex(key, plain) 与 EncryptGcmHexWithAAD(key, plain, nil) 都是同一个
// 实现。两者各自生成随机 IV，两次调用的 IV 必然不同，因此不能直接比较密文
// 字符串；这里用“各自密文里的 IV 复算”来判定等价，再做交叉解密。
// EncryptGcm 也做同样的归一化校验，确认它走的是 AAD 核心。
func TestSM4_Gcm_AAD_NoAADPath_HexEntryDelegation(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("no-aad hex delegation")

	noAAD, err := EncryptGcmHex(key, plain)
	if err != nil {
		t.Fatalf("EncryptGcmHex failed: %v", err)
	}
	viaAADNil, err := EncryptGcmHexWithAAD(key, plain, nil)
	if err != nil {
		t.Fatalf("EncryptGcmHexWithAAD(nil) failed: %v", err)
	}

	// 各自密文按同一 AAD 核心用其 IV 复算，必须逐字节重现
	for name, ct := range map[string]string{"EncryptGcmHex": noAAD, "EncryptGcmHexWithAAD(nil)": viaAADNil} {
		randomIV := aadWireBytes(t, ct)[:gcmIVLength]
		recomputed, err := EncryptGcmWithAAD(key, plain, randomIV, nil, false)
		if err != nil {
			t.Fatalf("%s: recompute failed: %v", name, err)
		}
		if recomputed != ct {
			t.Fatalf("%s: not reproducible from the AAD entry point:\n got %s\nwant %s", name, recomputed, ct)
		}
	}

	// 交叉解密：任一入口的密文都能被另一条解密路径读取
	if got, err := DecryptGcmHexWithAAD(key, noAAD, nil); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGcmHexWithAAD(nil) on EncryptGcmHex output failed: %v", err)
	}
	if got, err := DecryptGcmHex(key, viaAADNil); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGcmHex on EncryptGcmHexWithAAD(nil) output failed: %v", err)
	}

	// EncryptGcm 的随机 IV 同样要能从 AAD 核心复现
	randomCT, err := EncryptGcm(key, plain, false)
	if err != nil {
		t.Fatalf("EncryptGcm failed: %v", err)
	}
	randomIV := aadWireBytes(t, randomCT)[:gcmIVLength]
	recomputedRandom, err := EncryptGcmWithIVAndAAD(key, plain, randomIV, nil, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIVAndAAD failed: %v", err)
	}
	if recomputedRandom != randomCT {
		t.Fatalf("EncryptGcm is not reproducible through the AAD core")
	}
}

// TestSM4_Gcm_AAD_NoAADPath_NonEmptyAADRejectedByNoAADDecrypt 非空 AAD 加密的密文，
// 用不传 AAD 的旧名字解密必须返回 error（ErrGCMAuth）且不返回明文，不能 panic。
func TestSM4_Gcm_AAD_NoAADPath_NonEmptyAADRejectedByNoAADDecrypt(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("sealed with aad")

	ct, err := EncryptGcmHexWithAAD(key, plain, []byte("tenant=42;op=transfer"))
	if err != nil {
		t.Fatalf("EncryptGcmHexWithAAD failed: %v", err)
	}

	got, err := DecryptGcm(key, ct)
	if err == nil {
		t.Fatalf("DecryptGcm must fail on AAD-sealed ciphertext, got plaintext %q", got)
	}
	if !errors.Is(err, ErrGCMAuth) {
		t.Fatalf("DecryptGcm: expected ErrGCMAuth, got %v", err)
	}
	if got != nil {
		t.Fatalf("DecryptGcm: must not return plaintext on failure")
	}

	if got, err := DecryptGcmHex(key, ct); err == nil || !errors.Is(err, ErrGCMAuth) || got != nil {
		t.Fatalf("DecryptGcmHex: expected ErrGCMAuth and nil plaintext, got %q / %v", got, err)
	}
	if got, err := DecryptGcmToString(key, ct); err == nil || got != "" {
		t.Fatalf("DecryptGcmToString: expected error and empty string, got %q / %v", got, err)
	}

	// 字符串薄封装同样不得把非空 AAD 当成空
	keyHex := EncodeHex(key)
	ctStr, err := EncryptGcmStringWithAAD(keyHex, "payload", []byte("订单-20261228"))
	if err != nil {
		t.Fatalf("EncryptGcmStringWithAAD failed: %v", err)
	}
	if got, err := DecryptGcmString(keyHex, ctStr); err == nil || !errors.Is(err, ErrGCMAuth) || got != "" {
		t.Fatalf("DecryptGcmString: expected ErrGCMAuth and empty string, got %q / %v", got, err)
	}
}

// TestSM4_Gcm_AAD_NoAADPath_EmptyAADDecryptsNoAADCiphertext 无 AAD 加密的密文，
// 用 AAD 版的 nil 解密必须成功且明文一致（反向兼容）。
func TestSM4_Gcm_AAD_NoAADPath_EmptyAADDecryptsNoAADCiphertext(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("no-aad ciphertext 明文")

	ct, err := EncryptGcm(key, plain, false)
	if err != nil {
		t.Fatalf("EncryptGcm failed: %v", err)
	}
	if got, err := DecryptGcmWithAAD(key, ct, nil); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGcmWithAAD(nil) on no-AAD ciphertext failed: %v", err)
	}

	ctHex, err := EncryptGcmHex(key, plain)
	if err != nil {
		t.Fatalf("EncryptGcmHex failed: %v", err)
	}
	if got, err := DecryptGcmWithAAD(key, ctHex, []byte{}); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGcmWithAAD(empty slice) on no-AAD ciphertext failed: %v", err)
	}

	// 字符串 API：无 AAD 版加密 → AAD 版 nil 解密；AAD 版 nil 加密 → 无 AAD 版解密
	keyHex := EncodeHex(key)
	ascii := "payload"
	ctStr, err := EncryptGcmString(keyHex, ascii)
	if err != nil {
		t.Fatalf("EncryptGcmString failed: %v", err)
	}
	if got, err := DecryptGcmStringWithAAD(keyHex, ctStr, nil); err != nil || got != ascii {
		t.Fatalf("DecryptGcmStringWithAAD(nil) on EncryptGcmString output failed: %q / %v", got, err)
	}
	ctViaAAD, err := EncryptGcmStringWithAAD(keyHex, ascii, nil)
	if err != nil {
		t.Fatalf("EncryptGcmStringWithAAD(nil) failed: %v", err)
	}
	if got, err := DecryptGcmString(keyHex, ctViaAAD); err != nil || got != ascii {
		t.Fatalf("DecryptGcmString on nil-AAD ciphertext failed: %q / %v", got, err)
	}
}

// ---------- 旧 API 回归（签名、位置、语义不变） ----------

func TestSM4_Gcm_AAD_LegacyAPIUnchanged(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	plain := []byte("legacy api")
	iv := bytes.Repeat([]byte{0x5a}, gcmIVLength)

	ct, err := EncryptGcm(key, plain, false)
	if err != nil {
		t.Fatalf("EncryptGcm failed: %v", err)
	}
	if got, err := DecryptGcm(key, ct); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("EncryptGcm/DecryptGcm round trip failed: %v", err)
	}

	ct64, err := EncryptGcm(key, plain, true)
	if err != nil {
		t.Fatalf("EncryptGcm(base64) failed: %v", err)
	}
	if got, err := DecryptGcm(key, ct64); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("base64 round trip failed: %v", err)
	}

	ctHex, err := EncryptGcmHex(key, plain)
	if err != nil {
		t.Fatalf("EncryptGcmHex failed: %v", err)
	}
	if got, err := DecryptGcmHex(key, ctHex); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("hex round trip failed: %v", err)
	}

	ctIV, err := EncryptGcmWithIV(key, plain, iv, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIV failed: %v", err)
	}
	if got, err := DecryptGcm(key, ctIV); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("with-IV round trip failed: %v", err)
	}

	ctIVAndAAD, err := EncryptGcmWithIVAndAAD(key, plain, iv, nil, false)
	if err != nil {
		t.Fatalf("EncryptGcmWithIVAndAAD failed: %v", err)
	}
	if ctIVAndAAD != ctIV {
		t.Fatalf("EncryptGcmWithIVAndAAD(nil aad) must equal EncryptGcmWithIV")
	}

	if got, err := DecryptGcmToString(key, ctHex); err != nil || got != "legacy api" {
		t.Fatalf("DecryptGcmToString failed: %v", err)
	}
}
