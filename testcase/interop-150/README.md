# 跨语言互通性验证（interop-150）

本目录是 crossmool 1.5.0 的**唯一**跨语言互通性验证入口。8 个语言实现各提供一个探针程序，遵循同一份 CLI 与同一份向量 schema，通过"8 个生产者 × 7 个消费者"的全矩阵互验来证明互通性，而不是各语言自说自话。

## 1. 冻结契约（改动需同步 8 个语言）

### 1.1 固定向量

| 名称 | 值 |
|---|---|
| `MSG` | `Hello, 这是跨语言国密互通性测试数据`（UTF-8 字节参与运算） |
| `sm2_enc_priv` | `b273ef43c6866dd2c8b8a0303748e45dd135573ddb001a47141ff8f20f2a9b03` |
| `sm2_enc_pub` | `04c7e07058fb62e2da4c053da10c37af4547650d9092f260ea4304b18dc0845856c539b313de0b676c208a99e21c78dbee410e3805adbb42b42fed8b57446f7356` |
| `sm2_sig_priv` | `f819b994f4c99bf5bbd47a94b1c23cfee6d67fb21c4ec25c162a2f9a9424c7e3` |
| `sm2_sig_pub` | `04192c000fadd3d2d40be8d4734b91bbfe1316f439077014ffd85959e02daeec3ccbec8c3786dbc431aab82e636a09e0bf752e760fd34e512aba94c5203d617226` |
| `sm4_key` | `0123456789abcdeffedcba9876543210` |
| `sm4_iv` | `000102030405060708090a0b`（12 字节，**必须显式使用**，否则无法跨语言比对） |
| `hmac_key` | `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`（32 字节） |
| `sm4_aad` | `6f726465722d69643a31303031`（ASCII `order-id:1001`，8 字节） |
| `sm4_aad_wrong` | `6f726465722d69643a31303032`（`sm4_aad` 末位 +1，仅用于校验"必须失败"） |
| `USER_ID` | `1234567812345678`（GM/T 0003.4 默认值） |

### 1.2 线格式

- SM2 公钥：SEC1 未压缩 `04||X||Y`（65 字节 / 130 hex）
- SM2 私钥：raw 32 字节 / 64 hex
- SM2 密文：`C1C3C2`（C1 65 字节未压缩点）
- SM2 签名：DER（`SEQUENCE{r,s}`）
- SM4-GCM：12 字节 IV + 128-bit tag，线格式 `Hex(IV||CT||Tag)`
- SM4-GCM + AAD：AAD 参与 Tag 计算但**不进线格式**，由双方另行约定；空 AAD（不传或显式 0 字节）必须与"无 AAD"密文逐字节相同
- 文本：UTF-8

### 1.3 向量文件 schema

```json
{
  "meta": {"lang": "<c|cpp|csharp|go|java|js|python|rust>", "version": "1.5.0"},
  "sm3": {"digest_hex": "<64 hex>"},
  "sm3_hmac": {"hmac_hex": "<64 hex>"},
  "sm2_encrypt": {"cipher_hex": "<hex>"},
  "sm2_sign": {"signature_hex": "<hex>"},
  "sm2_encrypt_sign": {"cipher_hex": "<hex>", "signature_hex": "<hex>"},
  "sm4": {"key_hex": "<32 hex>", "cipher_hex": "<hex>"},
  "sm4_aad": {
    "key_hex": "<32 hex>",
    "iv_hex": "<24 hex>",
    "aad_hex": "<16 hex>",
    "cipher_hex": "<hex>",
    "cipher_hex_no_aad": "<hex>",
    "cipher_hex_empty_aad": "<hex>",
    "aad_mismatch_rejected": true
  }
}
```

`sm4_aad` 是 1.8.0 的必需段：`cipher_hex` 用 `sm4_aad` 加密同一 `MSG`，`cipher_hex_no_aad` 用旧的（无 AAD）API，
`cipher_hex_empty_aad` 显式传 0 字节 AAD，必须与 `cipher_hex_no_aad` 逐字节相同；
`aad_mismatch_rejected` 由**生产者自检**：用自己的 `cipher_hex` 分别配 `sm4_aad_wrong` 与空 AAD 解密，两者都必须失败且不返回明文。

`sm2_encrypt_sign.signature_hex` 的签名域是**密文的编码字符串**（小写 hex 文本），不是原始密文字节。

### 1.4 CLI

```text
probe <out.json>          # 产出向量文件，退出码 0
probe verify <ref.json>   # 消费他人的向量文件，打印 JSON 结果，ok 则退出码 0
probe                     # 打印向量 JSON 到 stdout
```

`verify` 输出（缺字段必须进 `problems`，不得静默通过）：

```json
{
  "sm3_ref_ok": true,
  "sm3_hmac_ref_ok": true,
  "sm2_dec_ok": true,
  "sm2_ver_ok": true,
  "sm2_esvd_ok": true,
  "sm4_dec_ok": true,
  "sm4_b64_dec_ok": true,
  "hmac_empty_ok": true,
  "sm4_cbc_dec_ok": true,
  "sm4_ecb_dec_ok": true,
  "gcm_aad_kv_ok": true,
  "gcm_aad_empty_eq_ok": true,
  "gcm_aad_mismatch_fail_ok": true,
  "empty_reject_ok": true,
  "problems": [],
  "ok": true
}
```

- `sm2_esvd_ok`：对 ref 的 `sm2_encrypt_sign.cipher_hex` 用 `sm2_sig_pub` 验签，并把 `cipher_hex` 用 `sm2_enc_priv` 解出 `MSG`
- `sm4_dec_ok`：解 ref 的 `sm4.cipher_hex` 得 `MSG`（IV 从密文前 12 字节取）
- `sm4_b64_dec_ok`：解 ref 的 `sm4_base64.cipher_b64`（key 取 `sm4_base64.key_hex`）得 `MSG` —— 证明 Base64 传输形态也能被对端解开
- `hmac_empty_ok`：用 `HMAC_KEY` 对**空报文**算 HMAC-SM3，与 ref 的 `sm3_hmac_empty.hmac_hex` 逐字节比对
- `empty_reject_ok`：**本语言自检**——SM2 加密空明文必须被拒绝（1.5.0 契约）
- `gcm_aad_kv_ok`：用 ref 的 `sm4_aad.aad_hex` 解 ref 的 `sm4_aad.cipher_hex` 得 `MSG`，且 ref 的 `aad_mismatch_rejected === true`
- `gcm_aad_empty_eq_ok`：ref 的 `cipher_hex_empty_aad` 与 `cipher_hex_no_aad` 逐字节相同，且消费者用**空 AAD** 能解出 `MSG`
- `gcm_aad_mismatch_fail_ok`：消费者用 `sm4_aad_wrong` 与空 AAD 解 ref 的 `sm4_aad.cipher_hex` 都必须失败，不得返回明文

## 2. 探针清单与运行方式

| 语言 | 探针 | 产出 | 运行 |
|---|---|---|---|
| Python | `interop_py.py` | `ref_py.json` | `python interop_py.py ref_py.json` |
| Go | `golang/crossmool/cmd/interop150` | `ref_go.json` | `go run ./cmd/interop150 <abs>/ref_go.json` |
| JavaScript | `interop_js.mjs` | `ref_js.json` | `node interop_js.mjs ref_js.json` |
| Java | `interop_java.java` | `ref_java.json` | 见 §3 |
| C# | `cs/InteropProbe.csproj` | `ref_csharp.json` | `dotnet run --project cs\InteropProbe.csproj -- ref_csharp.json` |
| C | `probe_c.c` | `ref_c.json` | 见 §3 |
| C++ | `probe_cpp.cpp` | `ref_cpp.json` | 见 §3 |
| Rust | `probe_rust/` | `ref_rust.json` | `cargo run --ref_rust.json`（在 `probe_rust` 内） |

## 3. 一键跑全矩阵

```powershell
node testcase/interop-150/run-matrix.mjs           # 全矩阵，自动跳过未构建的探针
node testcase/interop-150/run-matrix.mjs --list    # 查看哪些探针可用
node testcase/interop-150/run-matrix.mjs --only py,go,js
# 探针不在默认目录时（逗号或分号分隔多个目录，相对路径按调用者 cwd 解析）
node testcase/interop-150/run-matrix.mjs --probes-dir testcase/interop-150/build,testcase/interop-150/bin
```

脚本会：逐个产出 ref 文件 → 每份 ref 交给其余消费者 verify → 写 `matrix.md` 与失败明细；任一组合失败则退出码非 0。

> **为什么要支持多个探针目录**：C 与 C++ 库都叫 `crossmool`（`libcrossmool.so` / `crossmool.dll`），两个探针不能共处一个目录，否则会加载到对方的库。本地约定 C 在 `build/`、C++ 在 `bin/`；CI 里各自 stage 到 `bin/c`、`bin/cpp`。

前置条件：

| 语言 | 前置 |
|---|---|
| Java | `mvn -B test` 先生成 `java/crossmool/target/classes`；探针由脚本用 `javac` 编译到 `testcase/interop-150/.build/java`，classpath 自动串上 `~/.m2` 里的 `bcprov-jdk18on`（可用 `BC_JAR` 覆盖） |
| C# | 无需预先构建，`dotnet run --project cs/InteropProbe.csproj` 就地还原 |
| Rust | 无需预先构建，`cargo run --manifest-path probe_rust/Cargo.toml` |
| C / C++ | 需先产出 `probe_c` / `probe_cpp`：`cmake --build c\crossmool\build131 --config Release` 与 `cmake --build cpp\crossmool\build131 --config Release`，再把两个 exe 分别放到 `testcase/interop-150/build/`、`testcase/interop-150/bin/`（或走 `--probes-dir`） |

## 4. 判定标准

- 全部有序组合（producer ≠ consumer）`ok: true`，且 14 个检查点均为 `true`；当前全量为 8 语言 = 56 个有序组合 + 8 个自检 = 64
- 任一语言缺 `empty_reject_ok` 视为契约违约（构建失败），因为空明文策略是 1.5.0 的统一动作
- 任一语言缺 `sm4_aad` 段或三个 `gcm_aad_*_ok` 检查点同样视为契约违约
- `sm4_aad` 的密文一致性只是**附加事实**（脚本会在输出与 `matrix.md` 中记录 8 个实现的 `cipher_hex` 是否全等），不作门禁：门禁只要求能互通解开与正确拒绝
- 探针失败必须定位到具体语言的具体 API，不接受"这是已知差异"作为通过理由