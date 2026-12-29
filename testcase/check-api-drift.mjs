#!/usr/bin/env node
/**
 * 文档 ↔ 源码 API 漂移检查（1.6.0 定稿补充）
 *
 * 背景：1.6.0 定稿时真实踩到的两类事故——
 *   1) 文档里还写着已经被删除/改名的函数（C# 的 `toBase64` 重载、Rust 的 `encrypt_cbc_hex(…, to_base64)`），
 *      读者照抄直接编译不过；
 *   2) CBC/ECB 的编码开关已被删除，但文档仍在教人传 `TextFormat`。
 * 这两类都逃得过编译，也逃得过单元测试，所以单独做成一个可反复执行的检查。
 *
 * 检查内容（只做两种**确定性**判断，不做启发式猜测）：
 *   A. 名称存在性：文档里出现的 CBC/ECB 相关**调用点**（标识符后紧跟 `(`），必须能在对应语言的源码里
 *      找到同名函数/方法定义。
 *   B. 已删除开关回归：CBC/ECB 的源码行里不允许再出现 `toBase64` / `to_base64` / `TextFormat`。
 *
 * 用法：node testcase/check-api-drift.mjs [--verbose]
 * 退出码：0 通过；1 有漂移。
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERBOSE = process.argv.includes('--verbose');

/** 每种语言：源码根目录（相对仓库根）、文件后缀、语言在文档里的标识符。 */
const LANGS = [
  { id: 'c',      label: 'C',      dir: 'c/crossmool',           exts: ['.c', '.h'],        doc: '**C**' },
  { id: 'cpp',    label: 'C++',    dir: 'cpp/crossmool',         exts: ['.cpp', '.h'],      doc: '**C++**' },
  { id: 'csharp', label: 'C#',     dir: 'csharp/crossmool/src',  exts: ['.cs'],             doc: '**C#**' },
  { id: 'java',   label: 'Java',   dir: 'java/crossmool/src',    exts: ['.java'],           doc: '**Java**' },
  { id: 'python', label: 'Python', dir: 'python/crossmool/src',  exts: ['.py'],             doc: '**Python**' },
  { id: 'js',     label: 'JS',     dir: 'javascript/crossmool/src', exts: ['.ts', '.js'],   doc: '**JavaScript**' },
  { id: 'go',     label: 'Go',     dir: 'golang/crossmool',      exts: ['.go'],             doc: '**Go**' },
  { id: 'rust',   label: 'Rust',   dir: 'rust/crossmool/src',    exts: ['.rs'],             doc: '**Rust**' },
];

/** 文档：split 文档按表格行首的语言标签归属；spec 文档按 11.5.x 小节标题归属。 */
const DOCS = [
  { file: 'userdoc/public_function_split_by_functions.md', mode: 'row' },
  { file: 'userdoc/public_function_specification.md',      mode: 'section' },
];

const SPEC_SECTION_TO_LANG = {
  '11.5.1': 'c', '11.5.2': 'cpp', '11.5.3': 'csharp', '11.5.4': 'java',
  '11.5.5': 'python', '11.5.6': 'go', '11.5.7': 'rust', '11.5.8': 'js',
};

/** 只看 CBC/ECB 相关的调用点，避免把 EncodingUtils.FromHex / Console.WriteLine 之类算进来。 */
const CBC_ECB_TOKEN = /cbc|ecb/i;
const QUALIFIED_C_TOKEN = /^crossmool_[a-z0-9_]+$/i;

const BANNED_IN_SOURCE = [
  { re: /\btoBase64\b/, why: 'C# CBC/ECB 已删除 toBase64 编码开关' },
  { re: /\bto_base64\b/, why: 'Rust CBC/ECB 已删除 to_base64 编码开关' },
  { re: /\bTextFormat\b/, why: 'C# CBC/ECB 已删除 TextFormat 参数（只认 Hex）' },
];
const CBC_ECB_SOURCE_NAME = /(?:Encrypt|Decrypt)?(?:Cbc|Ecb)|(?:encrypt|decrypt)_(?:cbc|ecb)|(?:cbc|ecb)_(?:encrypt|decrypt)/;

function walk(dir, exts, acc = []) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === 'build' || e.name === 'bin' || e.name === 'obj' || e.name === 'target') continue;
      walk(p, exts, acc);
    } else if (exts.some((x) => e.name.endsWith(x))) {
      acc.push(p);
    }
  }
  return acc;
}

const problems = [];
const detail = [];

for (const lang of LANGS) {
  const abs = join(ROOT, lang.dir);
  let files = walk(abs, lang.exts);
  if (files.length === 0) {
    problems.push(`[${lang.label}] 源码目录不存在或为空：${lang.dir}`);
    continue;
  }
  // 只看源码：排除测试与示例目录，避免"测试里还在调用旧名"掩盖真实定义。
  files = files.filter((f) => !/[\\/](test|tests|__tests__|examples?|samples?)[\\/]/i.test(relative(abs, f)));

  const sources = files.map((f) => ({ rel: relative(ROOT, f).replaceAll('\\', '/'), text: readFileSync(f, 'utf8') }));
  const defined = new Set();
  for (const { text } of sources) {
    for (const m of text.matchAll(/([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) defined.add(m[1]);
  }

  // 规则 B：CBC/ECB 源码行不得再出现已删除的编码开关。
  for (const { rel, text } of sources) {
    const lines = text.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (!/cbc|ecb/i.test(line)) return;
      for (const { re, why } of BANNED_IN_SOURCE) {
        if (re.test(line) && CBC_ECB_SOURCE_NAME.test(line)) {
          problems.push(`[${lang.label}] ${why}：${rel}:${i + 1} → ${line.trim().slice(0, 120)}`);
        }
      }
    });
  }

  lang.defined = defined;
  lang.sources = sources;
}

/** 从文档中抽取"某语言段落里出现的 CBC/ECB 调用点"。 */
function extractCalls(text) {
  const calls = [];
  const re = /`([^`\n]+)`/g;
  for (const m of text.matchAll(re)) {
    const snippet = m[1];
    for (const c of snippet.matchAll(/([A-Za-z_][A-Za-z0-9_:]{1,80})\s*\(/g)) {
      let name = c[1];
      if (name.includes('::')) name = name.split('::').pop();
      else if (name.includes('.')) name = name.split('.').pop();
      if (!CBC_ECB_TOKEN.test(name) && !QUALIFIED_C_TOKEN.test(name)) continue;
      if (/\.(md|json|mjs)$/i.test(name)) continue;
      // 全大写视为宏/常量（如 CROSSMOOL_DEPRECATED），不是某语言的函数定义
      if (/^[A-Z0-9_]+$/.test(name)) continue;
      calls.push(name);
    }
  }
  return calls;
}

for (const doc of DOCS) {
  const abs = join(ROOT, doc.file);
  let text;
  try {
    text = readFileSync(abs, 'utf8');
  } catch {
    problems.push(`文档缺失：${doc.file}`);
    continue;
  }
  const lines = text.split(/\r?\n/);

  /** 收集 {langId, text} 片段。 */
  const chunks = [];
  if (doc.mode === 'row') {
    let cur = null;
    for (const line of lines) {
      const row = line.match(/^\|\s*(\*\*[^*]+\*\*)\s*\|(.*)$/);
      if (row) {
        const lang = LANGS.find((l) => l.doc === row[1]);
        cur = lang ? { langId: lang.id, label: lang.label, text: row[2] } : null;
        if (cur) chunks.push(cur);
        continue;
      }
      // 表格行结束（空行 / 非表格行）后不再把提示段落算进上一个语言
      if (!line.trim().startsWith('|')) cur = null;
    }
  } else {
    let cur = null;
    for (const line of lines) {
      const sec = line.match(/^####\s+(11\.5\.\d+)/);
      if (sec) {
        const langId = SPEC_SECTION_TO_LANG[sec[1]];
        const lang = LANGS.find((l) => l.id === langId);
        cur = lang ? { langId: lang.id, label: lang.label, text: '' } : null;
        if (cur) chunks.push(cur);
        continue;
      }
      if (/^####\s/.test(line)) { cur = null; continue; }
      if (cur) cur.text += line + '\n';
    }
  }

  const checked = new Set();
  for (const chunk of chunks) {
    const lang = LANGS.find((l) => l.id === chunk.langId);
    if (!lang?.defined) continue;
    for (const name of extractCalls(chunk.text)) {
      const key = `${lang.id}:${name}`;
      if (checked.has(key)) continue;
      checked.add(key);
      if (!lang.defined.has(name)) {
        problems.push(`[${lang.label}] ${doc.file} 提到的 \`${name}(\` 在 ${lang.dir} 源码里找不到定义（文档漂移）`);
      }
    }
    detail.push(`${doc.file} → ${lang.label}: 校验 ${new Set(extractCalls(chunk.text)).size} 个调用名`);
  }
}

if (VERBOSE) for (const d of detail) console.log('  ' + d);
if (problems.length > 0) {
  console.error('API drift check FAILED:');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
console.log(`api drift check passed: ${LANGS.length} languages, ${DOCS.length} docs`);