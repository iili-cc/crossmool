#!/usr/bin/env python3
"""
Crossmool Release Assembler for v1.3.1
Assembles pre-built per-language artifacts into build/1.3.1/ following the
build/1.2.0 layout conventions:
  - C / C++ / C# / Rust : zip (x64 suffix where binary)
  - Java                : plain jar
  - Python              : plain wheel (published artifact)
  - JavaScript          : zip with <name>/package.json + dist/
  - Go                  : source zip (no central registry; source-referenced)
"""
import os, shutil, zipfile

BASE = r'G:\workspaces\git\corssmool\crossmool'
OUT = os.path.join(BASE, 'build', '1.3.1')
VERSION = '1.3.1'
os.makedirs(OUT, exist_ok=True)

def make_zip(source_dir, dest_zip, top_dir=None):
    """Zip a directory; optionally nest under top_dir (like 1.2.0 Go/JS/Rust)."""
    with zipfile.ZipFile(dest_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(source_dir):
            dirs[:] = [d for d in dirs if d not in ('target', 'node_modules', '__pycache__')]
            for f in sorted(files):
                fp = os.path.join(root, f)
                arc = os.path.relpath(fp, source_dir)
                if top_dir:
                    arc = os.path.join(top_dir, arc)
                zf.write(fp, arc)

def zip_files(file_map, dest_zip):
    """Zip explicit {arcname: source_path} pairs."""
    with zipfile.ZipFile(dest_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
        for arc, src in sorted(file_map.items()):
            zf.write(src, arc)

report = []

# ── 1. C: bin/{crossmool.dll, crossmool.lib, gmssl.dll} + include/*.h ──
c_bin = os.path.join(BASE, 'c', 'crossmool', 'build131', 'Release')
c_inc = os.path.join(BASE, 'c', 'crossmool', 'include')
c_gmssl = os.path.join(BASE, 'c', 'crossmool', 'gmssl_install', 'bin', 'gmssl.dll')
fm = {}
fm['bin/crossmool.dll'] = os.path.join(c_bin, 'crossmool.dll')
fm['bin/crossmool.lib'] = os.path.join(c_bin, 'crossmool.lib')
fm['bin/gmssl.dll'] = c_gmssl
for h in os.listdir(c_inc):
    if h.endswith('.h'):
        fm[f'include/{h}'] = os.path.join(c_inc, h)
zip_files(fm, os.path.join(OUT, f'crossmool-c-{VERSION}-x64.zip'))
report.append(f'crossmool-c-{VERSION}-x64.zip ({len(fm)} files)')

# ── 2. C++: bin/{crossmool.dll, crossmool.lib, gmssl.dll} + include/*.h ──
cpp_dll = os.path.join(BASE, 'cpp', 'crossmool', 'build131', 'bin', 'Release', 'crossmool.dll')
cpp_lib = os.path.join(BASE, 'cpp', 'crossmool', 'build131', 'lib', 'Release', 'crossmool.lib')
cpp_inc = os.path.join(BASE, 'cpp', 'crossmool', 'include')
fm = {'bin/crossmool.dll': cpp_dll, 'bin/crossmool.lib': cpp_lib, 'bin/gmssl.dll': c_gmssl}
for h in os.listdir(cpp_inc):
    if h.endswith('.h'):
        fm[f'include/{h}'] = os.path.join(cpp_inc, h)
zip_files(fm, os.path.join(OUT, f'crossmool-cpp-{VERSION}-x64.zip'))
report.append(f'crossmool-cpp-{VERSION}-x64.zip ({len(fm)} files)')

# ── 3. C#: Release net8.0 outputs ──
cs_out = os.path.join(BASE, 'csharp', 'crossmool', 'src', 'Crossmool.Crypto', 'bin', 'Release', 'net8.0')
fm = {}
for f in os.listdir(cs_out):
    if f.endswith(('.dll', '.json', '.pdb')):
        fm[f] = os.path.join(cs_out, f)
zip_files(fm, os.path.join(OUT, f'crossmool-csharp-{VERSION}-x64.zip'))
report.append(f'crossmool-csharp-{VERSION}-x64.zip ({len(fm)} files)')

# ── 4. Java: jar ──
jar = os.path.join(BASE, 'java', 'crossmool', 'target', f'crossmool-{VERSION}.jar')
shutil.copy2(jar, os.path.join(OUT, f'crossmool-java-{VERSION}.jar'))
report.append(f'crossmool-java-{VERSION}.jar')

# ── 5. Python: published wheel ──
whl = os.path.join(BASE, 'python', 'crossmool', 'dist', f'crossmool-{VERSION}-py3-none-any.whl')
shutil.copy2(whl, os.path.join(OUT, f'crossmool-{VERSION}-py3-none-any.whl'))
report.append(f'crossmool-{VERSION}-py3-none-any.whl')

# ── 6. JavaScript: <name>/package.json + dist/ ──
js_src = os.path.join(BASE, 'javascript', 'crossmool')
tmp = os.path.join(OUT, '_staging-js', f'crossmool-javascript-{VERSION}')
os.makedirs(os.path.join(tmp, 'dist'), exist_ok=True)
shutil.copy2(os.path.join(js_src, 'package.json'), os.path.join(tmp, 'package.json'))
for f in os.listdir(os.path.join(js_src, 'dist')):
    shutil.copy2(os.path.join(js_src, 'dist', f), os.path.join(tmp, 'dist', f))
make_zip(tmp, os.path.join(OUT, f'crossmool-javascript-{VERSION}.zip'), top_dir=f'crossmool-javascript-{VERSION}')
report.append(f'crossmool-javascript-{VERSION}.zip')

# ── 7. Go: source module zip (source-referenced, no central registry) ──
go_src = os.path.join(BASE, 'golang', 'crossmool')
tmp = os.path.join(OUT, '_staging-go', 'crossmool')
shutil.copytree(go_src, tmp, dirs_exist_ok=True,
                ignore=shutil.ignore_patterns('*.exe', '*.test', '__pycache__'))
make_zip(tmp, os.path.join(OUT, f'crossmool-go-{VERSION}.zip'), top_dir='crossmool')
report.append(f'crossmool-go-{VERSION}.zip')

# ── 8. Rust: Cargo.toml + rlib + src ──
rust_dir = os.path.join(BASE, 'rust', 'crossmool')
tmp = os.path.join(OUT, '_staging-rust', f'crossmool-rust-{VERSION}')
os.makedirs(os.path.join(tmp, 'src'), exist_ok=True)
shutil.copy2(os.path.join(rust_dir, 'Cargo.toml'), os.path.join(tmp, 'Cargo.toml'))
shutil.copy2(os.path.join(rust_dir, 'target', 'release', 'libcrossmool.rlib'),
             os.path.join(tmp, 'libcrossmool.rlib'))
for f in os.listdir(os.path.join(rust_dir, 'src')):
    if f.endswith('.rs'):
        shutil.copy2(os.path.join(rust_dir, 'src', f), os.path.join(tmp, 'src', f))
make_zip(tmp, os.path.join(OUT, f'crossmool-rust-{VERSION}-x64.zip'), top_dir=f'crossmool-rust-{VERSION}')
report.append(f'crossmool-rust-{VERSION}-x64.zip')

# ── cleanup staging dirs ──
for d in ['_staging-js', '_staging-go', '_staging-rust']:
    p = os.path.join(OUT, d)
    if os.path.exists(p):
        shutil.rmtree(p)

print('=== build/1.3.1 assembled ===')
for r in report:
    print(' ', r)
for f in sorted(os.listdir(OUT)):
    sz = os.path.getsize(os.path.join(OUT, f))
    print(f'  {f:48s} {sz:>10,} bytes')
