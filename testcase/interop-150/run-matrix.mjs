#!/usr/bin/env node
// crossmool 1.5.0 cross-language interop matrix runner.
//
// For every language that has a probe, the runner:
//   1. asks the probe to emit a reference vector file (the "producer" role),
//   2. hands that file to every *other* probe's `verify` mode (the "consumer"
//      role),
//   3. asserts every checkpoint is true and `problems` is empty.
//
// 8 languages give 56 ordered producer/consumer combinations. A single failing
// combination fails the run: interop is the product, so "one language is a bit
// different" is never an acceptable result.
//
// Usage:
//   node testcase/interop-150/run-matrix.mjs                 # full matrix
//   node testcase/interop-150/run-matrix.mjs --only py,go    # subset
//   node testcase/interop-150/run-matrix.mjs --write-matrix  # refresh matrix.md
//   node testcase/interop-150/run-matrix.mjs --list          # show commands
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..");
const isWindows = process.platform === "win32";
const exe = isWindows ? ".exe" : "";

const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const value = (name) => {
  const index = argv.indexOf(name);
  return index >= 0 ? argv[index + 1] : undefined;
};
const only = value("--only")?.split(",").map((s) => s.trim()).filter(Boolean);
const buildNative = flag("--build-native");
// `--probes-dir` accepts one directory or a list separated by "," or ";" so the
// C and C++ probes can live in separate build trees (they both link a library
// named crossmool and cannot share a directory).
const probesDirs = (value("--probes-dir") ?? "")
  .split(/[,;]/)
  .map((s) => s.trim())
  .filter(Boolean)
  // Relative paths are resolved against the caller's cwd, not against the probe
  // cwd, otherwise `--probes-dir build` silently turns into ENOENT.
  .map((s) => resolve(s));

/** Locate an executable on PATH (process.env only, no shell). */
function which(names) {
  const pathExt = isWindows ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  const dirs = (process.env.PATH ?? "").split(isWindows ? ";" : ":");
  for (const name of names) {
    for (const dir of dirs) {
      for (const ext of pathExt) {
        const candidate = join(dir, name + ext);
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  return null;
}

const python = which(isWindows ? ["python"] : ["python3", "python"]);
const node = process.execPath;
const go = which(["go"]);
const java = which(["java"]);
const dotnet = which(["dotnet"]);
const cargo = which(["cargo"]);
const javac = which(["javac"]);

const JAVA_BUILD = join(here, ".build", "java");
const JAVA_CLASSES = join(root, "java", "crossmool", "target", "classes");

function bcJar() {
  const candidates = [
    process.env.BC_JAR,
    join(process.env.HOME ?? process.env.USERPROFILE ?? "", ".m2", "repository", "org", "bouncycastle",
      "bcprov-jdk18on", "1.84", "bcprov-jdk18on-1.84.jar"),
  ].filter(Boolean);
  return candidates.find((candidate) => existsSync(candidate)) ?? null;
}

function javaClasspath() {
  return [JAVA_BUILD, JAVA_CLASSES, bcJar()].filter(Boolean).join(isWindows ? ";" : ":");
}

/** Compile the Java probe into scratch classes; the library must be built first. */
function ensureJavaProbe() {
  const source = join(here, "interop_java.java");
  const target = join(JAVA_BUILD, "interop_java.class");
  if (existsSync(target) && statSync(target).mtimeMs >= statSync(source).mtimeMs) return true;
  if (!existsSync(JAVA_CLASSES)) {
    throw new Error(
      `Java library classes are missing (${JAVA_CLASSES}); run "mvn -B test" in java/crossmool first`,
    );
  }
  mkdirSync(JAVA_BUILD, { recursive: true });
  const result = spawnSync(javac, ["-encoding", "UTF-8", "-cp", javaClasspath(), "-d", JAVA_BUILD, source], {
    cwd: here,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(`javac failed: ${result.stderr || result.stdout}`);
  }
  return true;
}

function nativeBinary(name) {
  for (const dir of probesDirs) {
    const candidate = join(dir, name + exe);
    if (existsSync(candidate)) return candidate;
  }
  for (const dir of [
    join(root, "testcase", "interop-150", "bin"),
    join(root, "testcase", "interop-150", "build"),
  ]) {
    const candidate = join(dir, name + exe);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function rustManifest() {
  return join(here, "probe_rust", "Cargo.toml");
}

/** Binary produced by `cargo build` in probe_rust (debug profile), if present. */
function rustProbeBinary() {
  const candidate = join(here, "probe_rust", "target", "debug", "probe" + exe);
  return existsSync(candidate) ? candidate : null;
}

/**
 * Run the Rust probe. After `prepare()` has built it once, call the binary
 * directly: going through `cargo run` 64 times can re-enter the build lock and
 * time out, which reports as a bogus matrix failure instead of a real one.
 */
function rustRun(args) {
  const binary = rustProbeBinary();
  if (binary) return { cmd: binary, args, cwd: join(here, "probe_rust") };
  return {
    cmd: cargo,
    args: ["run", "--quiet", "--manifest-path", rustManifest(), "--", ...args],
    cwd: join(here, "probe_rust"),
    timeoutMs: 900_000,
  };
}

/**
 * Each language declares how to build it, how to emit a reference file and how
 * to verify someone else's file. `produce(outAbs)` / `verify(refAbs)` return
 * `{cmd, args, cwd}` so the runner stays language-agnostic.
 */const languages = {
  py: {
    label: "Python",
    available: () =>
      Boolean(python) && existsSync(join(here, "interop_py.py")),
    produce: (out) => ({
      cmd: python,
      args: [join(here, "interop_py.py"), out],
      cwd: here,
      env: { PYTHONPATH: join(root, "python", "crossmool", "src") },
    }),
    verify: (ref) => ({
      cmd: python,
      args: [join(here, "interop_py.py"), "verify", ref],
      cwd: here,
      env: { PYTHONPATH: join(root, "python", "crossmool", "src") },
    }),
  },
  go: {
    label: "Go",
    available: () =>
      Boolean(go) && existsSync(join(root, "golang", "crossmool", "cmd", "interop150")),
    produce: (out) => ({
      cmd: go,
      args: ["run", "./cmd/interop150", out],
      cwd: join(root, "golang", "crossmool"),
    }),
    verify: (ref) => ({
      cmd: go,
      args: ["run", "./cmd/interop150", "verify", ref],
      cwd: join(root, "golang", "crossmool"),
    }),
  },
  js: {
    label: "JavaScript",
    available: () => existsSync(join(root, "javascript", "crossmool", "dist", "index.js")),
    produce: (out) => ({ cmd: node, args: [join(here, "interop_js.mjs"), out], cwd: here }),
    verify: (ref) => ({ cmd: node, args: [join(here, "interop_js.mjs"), "verify", ref], cwd: here }),
  },
  java: {
    label: "Java",
    available: () =>
      Boolean(javac) && existsSync(join(here, "interop_java.java")),
    // The probe reads the library from target/classes and BouncyCastle from the
    // local Maven repository, so it is compiled once into a scratch directory
    // instead of being launched in single-file source mode.
    prepare: () => ensureJavaProbe(),
    produce: (out) => ({
      cmd: java,
      args: ["-Dfile.encoding=UTF-8", "-cp", javaClasspath(), "interop_java", out],
      cwd: here,
    }),
    verify: (ref) => ({
      cmd: java,
      args: ["-Dfile.encoding=UTF-8", "-cp", javaClasspath(), "interop_java", "verify", ref],
      cwd: here,
    }),
  },
  csharp: {
    label: "C#",
    available: () => Boolean(dotnet) && existsSync(join(here, "cs", "InteropProbe.csproj")),
    produce: (out) => ({
      cmd: dotnet,
      args: ["run", "--project", join(here, "cs", "InteropProbe.csproj"), "--", out],
      cwd: here,
      env: { DOTNET_ROLL_FORWARD: "Major" },
    }),
    verify: (ref) => ({
      cmd: dotnet,
      args: ["run", "--project", join(here, "cs", "InteropProbe.csproj"), "--", "verify", ref],
      cwd: here,
      env: { DOTNET_ROLL_FORWARD: "Major" },
    }),
  },
  c: {
    label: "C",
    available: () => Boolean(nativeBinary("probe_c")),
    produce: (out) => ({ cmd: nativeBinary("probe_c"), args: [out], cwd: here }),
    verify: (ref) => ({ cmd: nativeBinary("probe_c"), args: ["verify", ref], cwd: here }),
  },
  cpp: {
    label: "C++",
    available: () => Boolean(nativeBinary("probe_cpp")),
    produce: (out) => ({ cmd: nativeBinary("probe_cpp"), args: [out], cwd: here }),
    verify: (ref) => ({ cmd: nativeBinary("probe_cpp"), args: ["verify", ref], cwd: here }),
  },
  rust: {
    label: "Rust",
    available: () =>
      Boolean(cargo) &&
      existsSync(join(here, "probe_rust", "Cargo.toml")) &&
      existsSync(join(here, "probe_rust", "src", "main.rs")),
    // Cargo both builds and runs; without this warm-up each of the 64 combinations
    // may trigger a cold build, and a cold build can outlive the spawn timeout —
    // which shows up as a bogus "exit null" failure rather than a real mismatch.
    prepare: () => {
      const built = run({
        cmd: cargo,
        args: ["build", "--quiet", "--manifest-path", rustManifest()],
        cwd: join(here, "probe_rust"),
        timeoutMs: 900_000,
      });
      if (built.status !== 0) {
        throw new Error(
          `cargo build failed (exit ${built.status})${built.error ? `: ${built.error}` : ""}${
            built.stderr ? `\n${built.stderr.slice(0, 800)}` : ""
          }`,
        );
      }
    },
    produce: (out) => rustRun([out]),
    verify: (ref) => rustRun(["verify", ref]),
  },
};

function run({ cmd, args, cwd, env, timeoutMs }) {
  const result = spawnSync(cmd, args, {
    cwd,
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: timeoutMs ?? 300_000,
  });
  return {
    status: result.status,
    stdout: (result.stdout ?? "").trim(),
    stderr: (result.stderr ?? "").trim(),
    error: result.error?.message,
  };
}

/** Pull the JSON object out of a probe's stdout (probes may log a line first). */
function parseJson(text) {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    return JSON.parse(text.slice(start, end + 1));
  } catch {
    return null;
  }
}

const CHECKPOINTS = [
  "sm3_ref_ok",
  "sm3_hmac_ref_ok",
  "sm2_dec_ok",
  "sm2_ver_ok",
  "sm2_esvd_ok",
  "sm4_dec_ok",
  "sm4_b64_dec_ok",
  "hmac_empty_ok",
  "sm4_cbc_dec_ok",
  "sm4_ecb_dec_ok",
  "gcm_aad_kv_ok",
  "gcm_aad_empty_eq_ok",
  "gcm_aad_mismatch_fail_ok",
  "empty_reject_ok",
  // 1.8.0 新增三类边界检查点（口径见 NEW-CHECKPOINTS.md）
  "long_payload_det_ok",
  "long_payload_dec_ok",
  "long_payload_b64_ok",
  "raw_pub64_dec_ok",
  "raw_pub64_ver_ok",
  "scalar_bounds_ok",
];

if (flag("--list")) {
  for (const [id, lang] of Object.entries(languages)) {
    const ok = lang.available() ? "available" : "MISSING";
    console.log(`${id.padEnd(7)} ${lang.label.padEnd(12)} ${ok}`);
  }
  process.exit(0);
}

const selected = Object.entries(languages).filter(([id]) => !only || only.includes(id));
const ready = [];
const skipped = [];
for (const [id, lang] of selected) {
  if (lang.available()) ready.push([id, lang]);
  else skipped.push(id);
}

if (ready.length < 2) {
  console.error(`need at least two runnable probes, got ${ready.length}: ${ready.map(([id]) => id).join(",")}`);
  process.exit(2);
}

console.log(`crossmool interop matrix — ${ready.length} probe(s): ${ready.map(([id]) => id).join(", ")}`);
if (skipped.length > 0) {
  console.log(`skipped (probe not built): ${skipped.join(", ")}`);
}
if (buildNative) {
  console.log("--build-native is handled by the CI job's build step; continuing");
}

// ---- 0. prepare (compile-once steps) ---------------------------------------------
for (const [id, lang] of ready) {
  if (typeof lang.prepare !== "function") continue;
  try {
    lang.prepare();
  } catch (error) {
    console.error(`\n[${id}] prepare FAILED: ${error.message}`);
    process.exit(1);
  }
}

// ---- 1. produce -----------------------------------------------------------------
const refs = new Map();
for (const [id, lang] of ready) {
  const out = join(here, `ref_${id}.json`);
  const result = run(lang.produce(out));
  if (result.status !== 0 || !existsSync(out)) {
    console.error(`\n[${id}] produce FAILED (exit ${result.status})`);
    if (result.error) console.error(`  ${result.error}`);
    if (result.stdout) console.error(`  stdout: ${result.stdout.slice(0, 800)}`);
    if (result.stderr) console.error(`  stderr: ${result.stderr.slice(0, 800)}`);
    process.exit(1);
  }
  const parsed = JSON.parse(readFileSync(out, "utf8"));
  const missing = [
    "sm3",
    "sm3_hmac",
    "sm2_encrypt",
    "sm2_sign",
    "sm2_encrypt_sign",
    "sm4",
    "sm4_aad",
    // 1.8.0 边界检查点所需的数据段
    "payload_300",
    "raw_pub_64",
    "scalar_nm1",
  ].filter((key) => !parsed[key]);
  if (missing.length > 0) {
    console.error(`[${id}] reference file is missing sections: ${missing.join(", ")}`);
    process.exit(1);
  }
  refs.set(id, parsed);
  console.log(`  produced ref_${id}.json (v${parsed.meta?.version ?? "?"})`);
}

// ---- 1.5 deterministic wire-format equality --------------------------------------
// Every probe encrypts the SAME UTF-8 message with the SAME key and (for CBC) the
// SAME fixed IV. SM4-ECB is deterministic and SM4-CBC is deterministic once the IV
// is fixed, so all 8 implementations MUST emit byte-identical ciphertext. Mutual
// decryption alone would not catch a wire-format drift (e.g. an extra padding
// block that both sides tolerate); comparing the ciphertext does.
//
// The two constants below were produced independently by all 8 backends and must
// change ONLY together with the probe message/key/IV constants in the 8 probes.
const EXPECTED_CBC_CIPHER =
  "000102030405060708090a0b0c0d0e0f3d0fb05f5b058f14de0fbdb4b9e1af18" +
  "536fbadf8b9748687bd968a77a23207cd1ed57c9f34e05bfb415db5d6b624e96" +
  "4009736cbe2baf330c8d3736bacb622c";
const EXPECTED_ECB_CIPHER =
  "23c7e9182e11648d8453e7860e0c029e25a44313aff7acbd248bb56d759b48fe" +
  "1b32a6b08b75897b0f09995a57a3769807179a5e480354b3516f837bb4bb69c2";

const formatDrift = [];
for (const [id, ref] of refs) {
  const cbc = ref.sm4_cbc?.cipher_hex;
  const ecb = ref.sm4_ecb?.cipher_hex;
  if (typeof cbc !== "string" || typeof ecb !== "string") {
    formatDrift.push(`${id}: missing sm4_cbc.cipher_hex / sm4_ecb.cipher_hex`);
    continue;
  }
  if (cbc !== EXPECTED_CBC_CIPHER) {
    formatDrift.push(`${id}: SM4-CBC ciphertext differs from the 8-language reference`);
  }
  if (ecb !== EXPECTED_ECB_CIPHER) {
    formatDrift.push(`${id}: SM4-ECB ciphertext differs from the 8-language reference`);
  }
  if (ref.sm4_cbc?.iv_hex && ref.sm4_cbc.iv_hex !== "000102030405060708090a0b0c0d0e0f") {
    formatDrift.push(`${id}: SM4-CBC iv_hex is not the pinned test IV`);
  }
}
if (formatDrift.length > 0) {
  console.error("\nwire-format drift detected:");
  for (const item of formatDrift) console.error(`  - ${item}`);
}

// ---- 1.6 SM4-GCM + AAD determinism (informational; never gating) ------------------
// Every probe encrypts the same message with the same key, IV and AAD. GCM with a
// fixed IV is deterministic, so all implementations are EXPECTED to emit identical
// ciphertext; a difference is recorded as a fact, not as a matrix failure, because
// the AAD record itself is only required to round-trip (see the checkpoints).
const aadCipherGroups = new Map(); // cipher_hex -> producer ids
const aadMissing = [];
for (const [id, ref] of refs) {
  const cipher = ref.sm4_aad?.cipher_hex;
  if (typeof cipher !== "string" || cipher.length === 0) {
    aadMissing.push(id);
    continue;
  }
  if (!aadCipherGroups.has(cipher)) aadCipherGroups.set(cipher, []);
  aadCipherGroups.get(cipher).push(id);
}
const aadDeterministic = aadMissing.length === 0 && aadCipherGroups.size === 1;
const aadCipherValues = [...aadCipherGroups.keys()];
if (aadDeterministic) {
  console.log(
    `sm4_aad 确定性密文一致性：${[...aadCipherGroups.values()][0].join(", ")} 的 cipher_hex 逐字节相等`,
  );
  console.log(`  ${aadCipherValues[0]}`);
} else {
  console.log(`sm4_aad 确定性密文一致性：未全等（${aadCipherGroups.size} 组不同密文）`);
  for (const [cipher, ids] of aadCipherGroups) {
    console.log(`  ${ids.join(", ")}: ${cipher}`);
  }
  if (aadMissing.length > 0) {
    console.log(`  缺少 sm4_aad.cipher_hex：${aadMissing.join(", ")}`);
  }
}

// ---- 1.7 300 字节载荷 + 裸 64 字节公钥 + 标量边界（1.8.0 新增，门禁） --------------
// payload_300 的密文是确定性的（固定 key+IV），8 个实现的 cipher_hex 必须逐字节相等；
// 该等价性在消费者侧由 long_payload_det_ok 断言，这里额外把它打印成事实便于定位。
const payloadCipherGroups = new Map();
const payloadMissing = [];
for (const [id, ref] of refs) {
  const cipher = ref.payload_300?.cipher_hex;
  const payloadHex = ref.payload_300?.payload_hex;
  if (typeof cipher !== "string" || cipher.length === 0) {
    payloadMissing.push(id);
    continue;
  }
  if (typeof payloadHex !== "string" || payloadHex.length !== 600) {
    payloadMissing.push(`${id}(payload_hex!=600)`);
    continue;
  }
  if (!payloadCipherGroups.has(cipher)) payloadCipherGroups.set(cipher, []);
  payloadCipherGroups.get(cipher).push(id);
}
const payloadDeterministic = payloadMissing.length === 0 && payloadCipherGroups.size === 1;
if (payloadDeterministic) {
  console.log(
    `payload_300 确定性密文一致性：${[...payloadCipherGroups.values()][0].join(", ")} 的 cipher_hex 逐字节相等`,
  );
} else if (payloadMissing.length > 0) {
  console.log(`payload_300：缺少数据段 ${payloadMissing.join(", ")}`);
} else {
  console.log(`payload_300 确定性密文一致性：未全等（${payloadCipherGroups.size} 组不同密文）`);
  for (const [cipher, ids] of payloadCipherGroups) {
    console.log(`  ${ids.join(", ")}: ${cipher.slice(0, 32)}…（${cipher.length} hex）`);
  }
}

// ---- 2. self-check + cross verify ------------------------------------------------
const rows = [];
const failures = [];
for (const [producerId, ref] of refs) {
  for (const [consumerId, consumerLang] of ready) {
    const refPath = join(here, `ref_${producerId}.json`);
    const result = run(consumerLang.verify(refPath));
    const report = parseJson(result.stdout);
    const checkpoints = Object.fromEntries(
      CHECKPOINTS.map((key) => [key, report?.[key] === true]),
    );
    const problems = report?.problems ?? [];
    const passed =
      result.status === 0 &&
      Boolean(report?.ok) &&
      CHECKPOINTS.every((key) => checkpoints[key]) &&
      problems.length === 0;
    rows.push({ producerId, consumerId, passed, checkpoints, problems, status: result.status });
    if (!passed) {
      failures.push({
        producerId,
        consumerId,
        status: result.status,
        error: result.error,
        problems,
        stdout: result.stdout.slice(0, 800),
        stderr: result.stderr.slice(0, 800),
      });
    }
  }
}

// ---- 3. report ------------------------------------------------------------------
const producers = [...refs.keys()];
const header = ["producer \\ consumer", ...ready.map(([id, lang]) => lang.label)];
const lines = [
  `# crossmool ${refs.values().next().value?.meta?.version ?? ""} 互通矩阵`.replace("  ", " "),
  "",
  `生成时间：${new Date().toISOString()}`,
  `矩阵规模：${producers.length} 生产者 × ${ready.length} 消费者 = ${rows.filter((r) => r.producerId !== r.consumerId).length} 个有序组合（另含 ${producers.length} 个自检）`,
  `检查点：${CHECKPOINTS.join(", ")}`,
  `确定性密文一致性：CBC/ECB 固定 key+IV 下 8 个实现的密文逐字节相等${formatDrift.length === 0 ? "（通过）" : "（失败）"}`,
  `确定性密文一致性（SM4-GCM + AAD）：${
    aadDeterministic
      ? "固定 key/IV/AAD 下全部实现的 cipher_hex 逐字节相等（附加事实，非门禁）"
      : `未全等（附加事实，非门禁）：${aadCipherValues.length} 组不同密文，${[...aadCipherGroups.entries()]
          .map(([cipher, ids]) => `${ids.join("/")} = ${cipher.slice(0, 16)}…（${cipher.length} hex）`)
          .join("；")}`
  }`,
  "",
  `确定性密文一致性（300 字节载荷）：${
    payloadDeterministic
      ? "固定 key/IV 下全部实现的 payload_300.cipher_hex 逐字节相等（门禁：long_payload_det_ok）"
      : payloadMissing.length > 0
        ? `缺少数据段：${payloadMissing.join(", ")}`
        : `未全等（${payloadCipherGroups.size} 组不同密文）`
  }`,
  "边界检查点：裸 64 字节 SM2 公钥（raw_pub_64）导入/解密/验签；私钥标量 d=n-1 必须拒绝、d=n-2 必须接受（scalar_bounds_ok）",
  "",
  `| ${header.join(" | ")} |`,
  `|${header.map(() => "---").join("|")}|`,
];
for (const [producerId] of ready) {
  const cells = ready.map(([consumerId]) => {
    const row = rows.find((r) => r.producerId === producerId && r.consumerId === consumerId);
    if (!row) return "-";
    return row.passed ? (producerId === consumerId ? "self ✓" : "✓") : "✗";
  });
  lines.push(`| ${[languages[producerId].label, ...cells].join(" | ")} |`);
}
lines.push("");
lines.push(
  failures.length === 0 && formatDrift.length === 0
    ? `结论：全部 ${rows.length} 个组合通过（${ready.length} 个语言实现），线格式/签名域/空明文策略一致，且 CBC/ECB 密文逐字节相等。`
    : `结论：${failures.length} 个组合失败${formatDrift.length > 0 ? `，另 ${formatDrift.length} 处线格式漂移` : ""}。`,
);

const matrixPath = join(here, "matrix.md");
writeFileSync(matrixPath, lines.join("\n") + "\n", "utf8");

console.log("");
console.log(lines.slice(2, 6).join("\n"));
console.log("");
console.log(`wrote ${matrixPath}`);

if (failures.length > 0 || formatDrift.length > 0) {
  if (failures.length > 0) {
    console.error(`\ninterop matrix FAILED: ${failures.length}/${rows.length} combination(s)`);
    for (const failure of failures.slice(0, 6)) {
      console.error(
        `\n[${failure.producerId} -> ${failure.consumerId}] exit ${failure.status}` +
          (failure.error ? `\n  spawn: ${failure.error}` : "") +
          (failure.problems.length > 0 ? `\n  problems: ${JSON.stringify(failure.problems)}` : ""),
      );
      if (failure.stdout) console.error(`  stdout: ${failure.stdout}`);
      if (failure.stderr) console.error(`  stderr: ${failure.stderr}`);
    }
    if (failures.length > 6) console.error(`\n... and ${failures.length - 6} more`);
  }
  if (formatDrift.length > 0) {
    console.error(`\ninterop matrix FAILED: ${formatDrift.length} wire-format drift(s)`);
    for (const item of formatDrift) console.error(`  - ${item}`);
  }
  process.exit(1);
}

console.log(`interop matrix PASSED: ${rows.length}/${rows.length} combination(s)`);