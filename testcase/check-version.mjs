#!/usr/bin/env node
// crossmool version consistency gate.
//
// The repository has one source of truth for the release version (`VERSION`)
// and eight language manifests that must agree with it. Version drift used to
// be invisible until a consumer installed mismatched packages (C sat on 1.3.1,
// Python's __version__ on 1.3.1, the C# ReadMe on 1.3.1 while the csproj said
// 1.4.1), so this check is wired into CI and must fail the build on any drift.
//
// Usage: node testcase/check-version.mjs [--quiet]
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8").trim();
const expected = read("VERSION");

/** @type {{file: string, pattern: RegExp, label: string}[]} */
const checks = [
  { file: "c/crossmool/include/crossmool.h", label: "C header", pattern: /#define CROSSMOOL_VERSION_STRING "([^"]+)"/ },
  { file: "csharp/crossmool/src/Crossmool.Crypto/Crossmool.Crypto.csproj", label: "C# csproj", pattern: /<Version>([^<]+)<\/Version>/ },
  { file: "golang/crossmool/version.go", label: "Go constant", pattern: /const Version = "([^"]+)"/ },
  { file: "java/crossmool/pom.xml", label: "Java pom", pattern: /<artifactId>crossmool<\/artifactId>\s*<version>([^<]+)<\/version>/ },
  { file: "javascript/crossmool/package.json", label: "JS package.json", pattern: /"version": "([^"]+)"/ },
  { file: "python/crossmool/pyproject.toml", label: "Python pyproject", pattern: /^version = "([^"]+)"/m },
  { file: "python/crossmool/src/crossmool/__init__.py", label: "Python __version__", pattern: /__version__ = "([^"]+)"/ },
  { file: "rust/crossmool/Cargo.toml", label: "Rust Cargo.toml", pattern: /^version = "([^"]+)"/m },
];

/** Documentation snippets that consumers copy verbatim. */
const docChecks = [
  { file: "csharp/crossmool/ReadMe.md", label: "C# ReadMe package ref", pattern: /Crossmool\.Crypto" Version="([^"]+)"/ },
  { file: "csharp/crossmool/src/Crossmool.Crypto/ReadMe.md", label: "C# lib ReadMe package ref", pattern: /Crossmool\.Crypto" Version="([^"]+)"/ },
];

const failures = [];
const rows = [];

// The C header exposes MAJOR/MINOR/PATCH plus a string; all four must agree.
const [expMajor, expMinor, expPatch] = expected.split(".");
const cHeader = readFileSync(join(root, "c/crossmool/include/crossmool.h"), "utf8");
for (const [macro, want] of [
  ["MAJOR", expMajor],
  ["MINOR", expMinor],
  ["PATCH", expPatch],
]) {
  const found = cHeader.match(new RegExp(`#define CROSSMOOL_VERSION_${macro} (\\d+)`));
  const actual = found ? found[1] : "<missing>";
  rows.push({ label: `C header ${macro}`, file: "c/crossmool/include/crossmool.h", actual, ok: actual === want });
  if (actual !== want) {
    failures.push(`C header ${macro}: ${actual} != ${want}`);
  }
}

// C and C++ no longer carry a hand-written version in CMake at all (1.9.3):
// both CMakeLists.txt files read the repository-root VERSION file, feed it to
// project(VERSION ...) and fail the *configure* step when a header macro
// disagrees. There is therefore no literal left here to compare — instead,
// assert that the single-source wiring and the build-time gate are still in
// place, so this matrix cannot silently go back to "two hand-written copies".
for (const [file, projectName] of [
  ["c/crossmool/CMakeLists.txt", "crossmool-c"],
  ["cpp/crossmool/CMakeLists.txt", "crossmool-cpp"],
]) {
  let cmake;
  try {
    cmake = readFileSync(join(root, file), "utf8");
  } catch {
    failures.push(`${projectName} CMake: file not found (${file})`);
    continue;
  }
  const problems = [];
  if (!cmake.includes('file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION"')) {
    problems.push("does not read the root VERSION file");
  }
  if (!cmake.includes(`project(${projectName} VERSION \${CROSSMOOL_ROOT_VERSION}`)) {
    problems.push("project() version is not ${CROSSMOOL_ROOT_VERSION}");
  }
  if (!/message\(\s*FATAL_ERROR/.test(cmake)) {
    problems.push("no configure-time version FATAL_ERROR gate");
  }
  rows.push({
    label: `${projectName} CMake`,
    file,
    actual: problems.length === 0 ? `derived from VERSION` : problems.join("; "),
    ok: problems.length === 0,
  });
  for (const problem of problems) failures.push(`${projectName} CMake: ${file} ${problem}`);
}

for (const check of [...checks, ...docChecks]) {
  let text;
  try {
    text = readFileSync(join(root, check.file), "utf8");
  } catch {
    failures.push(`${check.label}: file not found (${check.file})`);
    continue;
  }
  const match = text.match(check.pattern);
  if (!match) {
    failures.push(`${check.label}: version declaration not found in ${check.file} (pattern moved?)`);
    continue;
  }
  const actual = match[1].trim();
  rows.push({ label: check.label, file: check.file, actual, ok: actual === expected });
  if (actual !== expected) {
    failures.push(`${check.label}: ${actual} != ${expected} (${check.file})`);
  }
}

// Release-literal sweep.
//
// Test suites and interop probes hardcode the release version in assertions and
// probe metadata. When VERSION moves, those literals silently rot: the Go suite
// asserted 1.6.0 while the library reported 1.7.0, and nothing caught it until
// the suite was run by hand. Every quoted "x.y.z" in a test/probe source file
// must equal VERSION. Comment-only lines are skipped so historical notes such as
// "the 1.5.0 vectors" stay allowed.
const literalDirs = [
  "c/crossmool/tests",
  "cpp/crossmool/tests",
  "csharp/crossmool/tests",
  "java/crossmool/src/test",
  "golang/crossmool",
  "javascript/crossmool/test",
  "python/crossmool/tests",
  "rust/crossmool/tests",
  "rust/crossmool/src",
  "testcase/interop-150",
];
const literalExts = new Set([".c", ".cpp", ".cs", ".java", ".go", ".ts", ".mjs", ".py", ".rs"]);
const skipDir = /(^|\\)(bin|obj|target|node_modules|build|dist)(\\|$)/;
const commentLine = /^\s*(\/\/|\*|\/\*|#(?![A-Za-z_]))/;
// Double- or single-quoted literals. Single quotes matter: the JS probe uses
// `version: '1.8.0'` inside an object literal, which a double-quote-only scan
// silently ignored (it rotted through a whole release). A `#` followed by a
// letter (`#define PROBE_VERSION "1.8.0"`) is a preprocessor directive, not a
// comment, so the comment skip above only treats `# ` / `#x` as comments.
const versionLiteral = /(["'])(\d+\.\d+\.\d+)\1/g;

/** @param {string} rel @returns {string[]} */
function collectSources(rel) {
  /** @type {string[]} */
  const out = [];
  const walk = (dirRel) => {
    let entries;
    try {
      entries = readdirSync(join(root, dirRel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const childRel = `${dirRel}/${entry.name}`;
      if (skipDir.test(childRel)) continue;
      if (entry.isDirectory()) walk(childRel);
      else if (literalExts.has(entry.name.slice(entry.name.lastIndexOf(".")))) out.push(childRel);
    }
  };
  walk(rel);
  return out;
}

let literalCount = 0;
for (const dir of literalDirs) {
  for (const file of collectSources(dir)) {
    const lines = readFileSync(join(root, file), "utf8").split("\n");
    lines.forEach((line, index) => {
      if (commentLine.test(line)) return;
      for (const match of line.matchAll(versionLiteral)) {
        literalCount += 1;
        if (match[2] !== expected) {
          failures.push(
            `stale release literal: ${file}:${index + 1} has "${match[2]}" but VERSION is ${expected}`,
          );
        }
      }
    });
  }
}

const quiet = process.argv.includes("--quiet");
if (!quiet) {
  console.log(`crossmool version gate: expected ${expected} (from VERSION)\n`);
  for (const row of rows) {
    const mark = row.ok ? "OK  " : "FAIL";
    console.log(`  ${mark} ${row.label.padEnd(28)} ${String(row.actual).padEnd(10)} ${row.file}`);
  }
  console.log("");
}

if (failures.length > 0) {
  console.error(`version gate FAILED (${failures.length} mismatch(es)):`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log(`version gate passed: ${rows.length} declarations all at ${expected}`);