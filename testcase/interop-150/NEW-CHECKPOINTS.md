# interop-150 新增三类检查点（1.8.0 残留清单 ③）—— 契约定义

本文件是**唯一口径**。所有语言探针按此实现，`run-matrix.mjs` 按此校验。字段名、常量、检查点名必须逐字一致。

## 0. 三条新检查点要覆盖的东西

| 类别 | 暴露的风险 |
|---|---|
| `payload_300`（300 字节载荷，含 0x00–0xFF 全字节） | `uint8_t`/`len` 被当 `char`/截断、`>255` 长度字段假设、\0 结尾字符串处理、Base64/Hex 编码缓冲长度 |
| `raw_pub_64`（裸 64 字节公钥，无 `04` 前缀） | 只接受 65 字节 `04‖X‖Y` 的实现会拒收、或把 64 字节误当 65 字节解析 |
| `scalar_nm1`（私钥标量边界 `d = n-1` 必须拒绝、`d = n-2` 必须接受） | 标量上界写成 `<= n-1` 或 `<= n` 会漏判，导致非法私钥可用 |

## 1. 固定常量

```
SM4_KEY      = 0123456789abcdeffedcba9876543210
SM4_GCM_IV   = 000102030405060708090a0b   （12 字节）
MSG          = "Hello, 这是跨语言国密互通性测试数据"（UTF-8，现有各探针同名常量，勿改）

PAYLOAD_300  由两段拼接，恰好 300 字节（自检：构造后长度必须 == 300）：
  (a) 0x00,0x01,...,0xFF                  → 256 字节（顺序递增，不是随机）
  (b) ASCII "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH" → 44 字节
      （10 数字 + 26 小写 + 8 大写 "ABCDEFGH"；注意没有 "IJ"）
  → payload_300_hex（600 个 hex 字符，逐字照抄，不要自己重算）=
    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
    404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
    606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
    808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
    a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
    c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf
    e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
    303132333435363738396162636465666768696a6b6c6d6e6f70717273747576
    7778797a4142434445464748
  （探针里请按"0x00..0xFF 递增 + 该 ASCII 串"在代码中构造，不要手抄长常量；
    构造后请自检长度 == 300。注意 (b) 是 44 字节，不是 46 字节。）

PRIV_SCALAR_NM1 = FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122
PRIV_SCALAR_NM2 = FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121
```

`raw_pub_64` 使用现有探针里的加密公钥（`ENC_PUB`，Hex 65 字节 `04‖X‖Y`），**去掉开头 `04` 字节后的 64 字节** 即裸公钥；对应私钥仍是现有 `ENC_PRIV`。

## 2. JSON 输出（produce 模式新增三个顶层键）

```jsonc
"payload_300": {
  "payload_hex": "<600 个 hex 字符，固定>",
  "cipher_hex":  "<SM4-GCM(key=SM4_KEY, iv=SM4_GCM_IV, 300 字节明文) 的 Hex(IV‖CT‖Tag)>",
  "cipher_b64":  "<同一记录的 Base64 形式>",
  "decrypt_hex": "<用本语言解 cipher_hex 得到的明文 hex，应与 payload_hex 相同>"
},
"raw_pub_64": {
  "pub_hex":     "<64 字节裸公钥 hex>",
  "cipher_hex":  "<用裸公钥做 SM2 加密 MSG 的密文 hex（随机，无需跨语言相等）>",
  "sig_hex":     "<用 ENC_PRIV 对 MSG 的 SM2 签名 hex>",
  "self_ok":     true            // 本语言自己解密+验签是否成功
},
"scalar_nm1": {
  "priv_hex":    "<PRIV_SCALAR_NM1>",
  "rejected":    true,           // 本语言是否拒绝 d = n-1
  "error":       "<错误文案或错误码，可为空字符串>",
  "nm2_accepted": true           // 本语言是否接受 d = n-2（正对照）
}
```

实现要求：

- `payload_300` 的三组密文必须是**确定性**的（固定 key + 固定 IV），8 种语言必须逐字节相同。
- `raw_pub_64`：语言必须支持"裸 64 字节公钥"作为 SM2 公钥输入（接受 `X‖Y` 无 `04`）。若某语言确实只能接受 65 字节，请在报告里写明，**不要伪造 `self_ok`**。
- `scalar_nm1`：`rejected` / `nm2_accepted` 必须是真实调用结果（导入私钥或直接 sign），不允许硬编码 true。
- 各语言探针的 `meta.version` 必须为 `1.8.0`。

## 3. `run-matrix.mjs` 校验口径（新增 6 个检查点，总 20）

**重要实现口径**：矩阵的检查点来自**消费者 `verify <ref>` 输出里的同名布尔字段**（`run-matrix.mjs:463` `CHECKPOINTS.map(key => report[key] === true)`）。因此下面 6 个检查点必须由**每个语言探针的 verify 模式**自己计算并输出（连同 `problems` / `ok`），不是由 runner 单独算。runner 只负责把 6 个名字加进 `CHECKPOINTS` 列表。

| 检查点 | 消费者侧判定（`verify <ref>` 内实现） |
|---|---|
| `long_payload_det_ok` | 消费者用同一 key/iv 自己算 300 字节明文（用 `payload_hex` 作输入）的确定性密文，与生产者 `payload_300.cipher_hex` **逐字节相等** |
| `long_payload_dec_ok` | 解生产者的 `payload_300.cipher_hex`，明文 hex == `payload_hex`（300 字节） |
| `long_payload_b64_ok` | 解生产者的 `payload_300.cipher_b64`，明文 hex == `payload_hex` |
| `raw_pub64_dec_ok` | 用生产者 `raw_pub_64.pub_hex`（裸 64 字节导入）+ 本机 `ENC_PRIV` 解密 `raw_pub_64.cipher_hex`，得到 `MSG` |
| `raw_pub64_ver_ok` | 用生产者 `raw_pub_64.pub_hex`（裸 64 字节导入）验 `raw_pub_64.sig_hex` 对 `MSG` 的签名，结果 true |
| `scalar_bounds_ok` | 读生产者 `scalar_nm1`：`rejected == true` 且 `nm2_accepted == true`（纯数据检查，反映生产者真实调用结果） |

任一检查点失败或抛异常时：把该检查点置 false，并在 `problems` 里追加一行动作描述（沿用现有 `problems` 风格），使矩阵如实失败而不是崩掉。

> `raw_pub64_*` 需要消费者支持"外部公钥"与"外部私钥"输入。现有探针的 4 组 SM2 密钥是各语言内置的同一套 key（同 `ENC_PUB`/`ENC_PRIV`），因此消费者可以直接用自己内置的 `ENC_PRIV`；但仍必须**从 JSON 读 `pub_hex`** 再导入，才能真正验证裸 64 字节解析。

## 4. 硬约束

- 只新增三类检查点相关的代码与 JSON 键；**不要改动已有 14 个检查点的语义、常量、字段**。
- 每个探针的 `VERSION`/`meta.version` = `1.8.0`；文件保持 UTF-8 无 BOM、LF。
- **禁止用 PowerShell `Set-Content` / `>` / `Out-File` 写源文件**（会把 UTF-8 当 GBK 并可能加 BOM，已造成过两次事故）。只用 `edit` 工具或 .NET `File.WriteAllText(path, text, new UTF8Encoding(false))`。
- 探针必须真实可执行：改完要跑一次 produce，把 `ref_<lang>.json` 重新产出并人工核对新增三键存在且 `payload_300.cipher_hex` 与本语言其它实现一致（可与 `ref_py.json` 比对）。
- 不 git commit/push，不改库源码（除非确有必要且报告里点名），不改 `userdoc/**`。
