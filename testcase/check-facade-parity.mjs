// crossmool 1.10.0 — Seal facade parity gate.
//
// 目的：把「8 种语言的傻瓜入口必须同构」从口号变成 CI 可验证的事实。
// 依据：userdoc/1.10.0-seal-facade-contract.md §2 / §3。
//
// 检查两件事：
//   1) 存在性：8 种语言各自都有契约 §2 的 7 个入口。
//   2) 形状：入口名里不得出现 模式/编码/形态 词（gcm|cbc|ecb|hex|base64|str|bytes|iv|aad），
//      且 encrypt 的参数顺序必须是「明文在前、密钥在后」。
//
// 零依赖，直接 `node testcase/check-facade-parity.mjs`。

import { readFileSync, existsSync } from "node:fs";

const ROOT = new URL("../", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

/** 契约 §2 的 7 个入口：语义名 + 各语言写法 */
const ENTRIES = [
  { key: "keygen", c: "crossmool_seal_keygen", cpp: "keygen", cs: "Keygen", java: "keygen", go: "SealKeygen", js: "keygen", py: "keygen", rust: "keygen" },
  { key: "encrypt", c: "crossmool_seal_encrypt", cpp: "encrypt", cs: "Encrypt", java: "encrypt", go: "SealEncrypt", js: "encrypt", py: "encrypt", rust: "encrypt" },
  { key: "decrypt", c: "crossmool_seal_decrypt", cpp: "decrypt", cs: "Decrypt", java: "decrypt", go: "SealDecrypt", js: "decrypt", py: "decrypt", rust: "decrypt" },
  { key: "digest", c: "crossmool_seal_digest", cpp: "digest", cs: "Digest", java: "digest", go: "SealDigest", js: "digest", py: "digest", rust: "digest" },
  { key: "hmac", c: "crossmool_seal_hmac", cpp: "hmac", cs: "Hmac", java: "hmac", go: "SealHmac", js: "hmac", py: "hmac", rust: "hmac" },
  { key: "sign", c: "crossmool_seal_sign", cpp: "sign", cs: "Sign", java: "sign", go: "SealSign", js: "sign", py: "sign", rust: "sign" },
  { key: "verify", c: "crossmool_seal_verify", cpp: "verify", cs: "Verify", java: "verify", go: "SealVerify", js: "verify", py: "verify", rust: "verify" },
];

/** 入口名里禁止出现的词（契约 §1「不出现原则」） */
const FORBIDDEN_IN_NAME = ["gcm", "cbc", "ecb", "hex", "base64", "str", "bytes", "iv", "aad"];

const LANGS = [
  { id: "c", label: "C", file: "c/crossmool/include/crossmool_seal.h", sym: (e) => e.c },
  { id: "cpp", label: "C++", file: "cpp/crossmool/include/seal.h", sym: (e) => e.cpp },
  { id: "cs", label: "C#", file: "csharp/crossmool/src/Crossmool.Crypto/Seal.cs", sym: (e) => e.cs },
  { id: "java", label: "Java", file: "java/crossmool/src/main/java/cc/iili/tools/crossmool/tool/Seal.java", sym: (e) => e.java },
  { id: "go", label: "Go", file: "golang/crossmool/seal.go", sym: (e) => e.go },
  { id: "js", label: "JS/TS", file: "javascript/crossmool/src/seal.ts", sym: (e) => e.js },
  { id: "py", label: "Python", file: "python/crossmool/src/crossmool/seal.py", sym: (e) => e.py },
  { id: "rust", label: "Rust", file: "rust/crossmool/src/seal.rs", sym: (e) => e.rust },
];

/** encrypt 的参数列表正则（按语言） */
const ENCRYPT_PARAMS = {
  c: /crossmool_seal_encrypt\s*\(([^)]*)\)/s,
  cpp: /\bencrypt\s*\(([^)]*)\)/s,
  cs: /static\s+string\s+Encrypt\s*\(([^)]*)\)/s,
  java: /static\s+String\s+encrypt\s*\(([^)]*)\)/s,
  go: /func\s+SealEncrypt\s*\(([^)]*)\)/s,
  js: /export\s+function\s+encrypt\s*\(([^)]*)\)/s,
  py: /def\s+encrypt\s*\(([^)]*)\)/s,
  rust: /pub\s+fn\s+encrypt\s*\(([^)]*)\)/s,
};

const problems = [];
const rows = [];

function readRel(rel) {
  const p = ROOT + rel;
  return existsSync(p) ? readFileSync(p, "utf8") : null;
}

for (const lang of LANGS) {
  const src = readRel(lang.file);
  if (src === null) {
    problems.push(`${lang.label}: 缺少文件 ${lang.file}`);
    rows.push([lang.label, "MISSING", ""]);
    continue;
  }

  const missing = [];
  const badName = [];
  for (const e of ENTRIES) {
    const name = lang.sym(e);
    // 名字里禁止出现模式/编码词：先拆成词再比，避免 "privateKey" 里的 "iv" 之类误判
    const words = name
      .replace(/crossmool_seal_/, "")
      .replace(/Seal/, "")
      .split(/[_\s]+|(?<=[a-z])(?=[A-Z])/)
      .map((w) => w.toLowerCase());
    for (const bad of FORBIDDEN_IN_NAME) {
      if (words.includes(bad)) badName.push(`${name} 含禁用词 "${bad}"`);
    }
    // 存在性：语言各自的声明/定义形态
    const decl = {
      c: new RegExp(`\\b${name}\\s*\\(`),
      cpp: new RegExp(`\\b${name}\\s*\\(`),
      cs: new RegExp(`\\b${name}\\s*\\(`),
      java: new RegExp(`\\b${name}\\s*\\(`),
      go: new RegExp(`func\\s+${name}\\s*\\(`),
      js: new RegExp(`(?:export\\s+function\\s+${name}\\s*\\(|\\b${name}\\s*[,:}])`),
      py: new RegExp(`def\\s+${name}\\s*\\(`),
      rust: new RegExp(`pub\\s+fn\\s+${name}\\s*\\(`),
    }[lang.id];
    if (!decl.test(src)) missing.push(name);
  }

  // encrypt 参数顺序：明文在前、密钥在后
  const m = ENCRYPT_PARAMS[lang.id].exec(src);
  let orderNote = "ok";
  if (!m) {
    orderNote = "encrypt 未找到，跳过顺序检查";
    problems.push(`${lang.label}: 找不到 encrypt 的参数列表，无法校验顺序`);
  } else {
    const params = m[1];
    const iPlain = params.search(/plain|text|data|msg/i);
    const iKey = params.search(/key/i);
    if (iPlain < 0 || iKey < 0) {
      orderNote = "参数缺少明文或密钥";
      problems.push(`${lang.label}: encrypt 参数里找不到「明文」或「密钥」：(${params.trim()})`);
    } else if (iPlain > iKey) {
      orderNote = "顺序错：密钥在明文之前";
      problems.push(`${lang.label}: encrypt 参数顺序应为 (明文, 密钥, ...)，实际 (${params.trim()})`);
    }
  }

  for (const b of badName) problems.push(`${lang.label}: ${b}`);
  for (const miss of missing) problems.push(`${lang.label}: 缺少入口 ${miss}（${lang.file}）`);

  rows.push([
    lang.label,
    missing.length === 0 ? "7/7" : `${7 - missing.length}/7`,
    missing.length === 0 && badName.length === 0 ? orderNote : (missing[0] ?? badName[0]),
  ]);
}

const w = [8, 6, 46];
const line = (cells) => cells.map((c, i) => String(c).padEnd(w[i])).join(" ");
console.log("crossmool Seal facade parity gate — userdoc/1.10.0-seal-facade-contract.md §2/§3\n");
console.log(line(["语言", "入口", "备注"]));
console.log(line(["-".repeat(8), "-".repeat(6), "-".repeat(46)]));
for (const r of rows) console.log(line(r));

if (problems.length) {
  console.error(`\nfacade parity gate FAILED (${problems.length} problem(s)):`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log("\nfacade parity gate passed: 8 语言 × 7 入口同构，encrypt 参数顺序一致。");