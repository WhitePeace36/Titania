#!/usr/bin/env python3
"""Rank the imports of real programs that Titania's builtins miss or only stub (docs/IMPORT_GAPS.md).

usage: gen/import_gaps.py [-o OUTDIR] [--tree .] LABEL=DIR [LABEL=DIR ...]
  Every PE (.exe .dll .ocx .cpl .drv .ax .acm .scr) under each DIR is parsed statically (regular and
  delay-load imports, PE32 and PE32+; nothing runs). LABEL names the program the files belong to
  ("*": the first subdirectory of DIR, for a directory of unpacked programs); weights count distinct
  programs and binaries. An import is a gap when the DLL is a builtin (src/loader.cpp builtins[]) or an
  API set, the program does not ship that DLL itself, and either `titania --resolve` of the binary's
  bitness (build/titania, build32/titania) does not resolve it ("missing") or the export ignores all
  its arguments (gen/stub_scan.py: "stub"). DLLs that programs replace with native ones (the VC++
  runtime, MFC, Direct3D through DXVK/VKD3D-Proton, D3DX/XACT from the DirectX redistributable,
  .NET, MSXML) are left out.
  Output: OUTDIR/binaries.tsv (file, program, bits, imports), imports.tsv (every considered import
  with program/binary counts and status), gaps.tsv (missing and stub imports, most programs first),
  summary.txt (per DLL counts).
"""
import argparse, collections, os, re, struct, subprocess, sys

NATIVE = re.compile(r'^(msvcp\d*.*|vcruntime\d*.*|msvcr\d+.*|mfc\d+.*|concrt\d+|vcomp\d+|vccorlib\d+|ucrtbased|'
                    r'd3d(9|10|10_1|10core|11|12|12core)|dxgi|d3dx\w*|d3dcompiler\w*|xact\w*|x3daudio\w*|xapofx\w*|'
                    r'mscoree|mscorwks|clr|msxml\d*|msvbvm60)$')
PE_EXT = ('.exe', '.dll', '.ocx', '.cpl', '.drv', '.ax', '.acm', '.scr')


def rva_to_off(secs, rva):
    for va, vsz, raw, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return rva - va + raw
    return None


def cstr(d, off):
    if off is None or off >= len(d):
        return None
    e = d.find(b'\0', off)
    return d[off:e].decode('latin-1') if e > off else None


def parse(path):
    """-> (bits, set of (dll, func)) or None"""
    with open(path, 'rb') as f:
        d = f.read()
    if len(d) < 0x40 or d[:2] != b'MZ' or b'Wine builtin DLL' in d[0x40:0x80] or b'Wine placeholder DLL' in d[0x40:0x80]:
        return None
    pe = struct.unpack_from('<I', d, 0x3C)[0]
    if pe + 0x18 > len(d) or d[pe:pe + 4] != b'PE\0\0':
        return None
    nsec, = struct.unpack_from('<H', d, pe + 6)
    optsz, = struct.unpack_from('<H', d, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from('<H', d, opt)
    if magic == 0x20B:
        ddir, thunk, ordflag, bits = opt + 112, 8, 1 << 63, 64
    elif magic == 0x10B:
        ddir, thunk, ordflag, bits = opt + 96, 4, 1 << 31, 32
    else:
        return None
    secs = []
    so = opt + optsz
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from('<IIII', d, so + i * 40 + 8)
        secs.append((va, vsz, raw, rsz))
    out = set()

    def walk(dll, ilt):
        if not dll or ilt is None:
            return
        dll = dll.lower()
        for ext in ('.dll', '.drv', '.exe', '.sys', '.cpl', '.ocx'):
            if dll.endswith(ext):
                dll = dll[:-4]
        for _ in range(65536):
            if ilt + thunk > len(d):
                return
            v, = struct.unpack_from('<Q' if thunk == 8 else '<I', d, ilt)
            if not v:
                return
            if v & ordflag:
                out.add((dll, '#%d' % (v & 0xFFFF)))
            else:
                n = cstr(d, rva_to_off(secs, (v & 0x7FFFFFFF) + 2))
                if n:
                    out.add((dll, n))
            ilt += thunk

    imp_rva, = struct.unpack_from('<I', d, ddir + 8)
    off = rva_to_off(secs, imp_rva) if imp_rva else None
    while off is not None and off + 20 <= len(d):
        oft, _, _, name, ft = struct.unpack_from('<IIIII', d, off)
        if not name:
            break
        walk(cstr(d, rva_to_off(secs, name)), rva_to_off(secs, oft or ft))
        off += 20
    dl_rva, = struct.unpack_from('<I', d, ddir + 13 * 8)
    off = rva_to_off(secs, dl_rva) if dl_rva else None
    imagebase = struct.unpack_from('<Q' if thunk == 8 else '<I', d, opt + 24 if thunk == 8 else opt + 28)[0]
    while off is not None and off + 32 <= len(d):
        attr, name, _, _, intr = struct.unpack_from('<IIIII', d, off)[:5]
        if not name:
            break
        base = 0 if attr & 1 else imagebase
        walk(cstr(d, rva_to_off(secs, name - base)), rva_to_off(secs, intr - base))
        off += 32
    return bits, out


def builtins(tree):
    src = open(tree + '/src/loader.cpp').read()
    a = src.index('builtins[] = {')
    return set(n.lower() for n, _ in re.findall(r'\{ "([\w.\-]+)", "(\w+)" \}', src[a:src.index('};', a)]))


def stubs(tree):
    r = subprocess.run([sys.executable, '-I', tree + '/gen/stub_scan.py', '-v'], cwd=tree, capture_output=True, text=True).stdout
    s = {}
    for line in r.splitlines():
        m = re.match(r'(\S+):(\d+) tt_(\w+)\s+(.*)', line)
        if m:
            s[m.group(3)] = '%s:%s %s' % (m.group(1), m.group(2), m.group(4))
    return s


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('corpora', nargs='+', help='LABEL=DIR, or DIR (label: its name); LABEL "*" labels by first subdirectory')
    ap.add_argument('-o', '--out', default='import-gaps', help='output directory')
    ap.add_argument('--tree', default='.', help='Titania tree with build/titania and build32/titania')
    a = ap.parse_args()
    tree, outdir = os.path.abspath(a.tree), a.out
    CORPORA = []
    for c in a.corpora:
        label, _, d = c.rpartition('=') if '=' in c else (os.path.basename(os.path.normpath(c)), '', c)
        CORPORA.append((label, os.path.expanduser(d)))
    os.makedirs(outdir, exist_ok=True)
    bins = []        # (path, app, bits, imports)
    seen = set()
    for label, root in CORPORA:
        if not os.path.isdir(root):
            print('missing corpus', root, file=sys.stderr)
            continue
        for dp, _, files in os.walk(root):
            for fn in files:
                if not fn.lower().endswith(PE_EXT):
                    continue
                p = os.path.join(dp, fn)
                if os.path.islink(p):
                    continue
                app = label
                if label == '*':
                    app = os.path.relpath(p, root).split(os.sep)[0]
                try:
                    st = os.stat(p)
                    key = (fn.lower(), st.st_size)
                    if key in seen:
                        continue
                    seen.add(key)
                    r = parse(p)
                except (OSError, struct.error):
                    continue
                if not r or not r[1]:
                    continue
                if any(f.startswith('__wine_') or f.startswith('wine_') for _, f in r[1]):
                    continue
                if all(dll == 'mscoree' for dll, _ in r[1]):
                    continue                              # managed assembly (only _CorExeMain/_CorDllMain)
                bins.append((p, app, r[0], r[1]))
    shipped = collections.defaultdict(set)       # app -> dll basenames it ships
    for p, app, bits, _ in bins:
        shipped[app].add(os.path.splitext(os.path.basename(p))[0].lower())
    bset = builtins(tree)
    def considered(dll, app):
        if NATIVE.match(dll):
            return False
        if dll.startswith(('api-ms-', 'ext-ms-')):
            return not dll.startswith('api-ms-win-crt-') or True
        return dll in bset and dll not in shipped[app]
    # aggregate per (dll, func, bits)
    agg = {}
    for p, app, bits, imps in bins:
        for dll, fn in imps:
            if not considered(dll, app):
                continue
            k = (dll, fn, bits)
            e = agg.setdefault(k, [set(), []])
            e[0].add(app)
            e[1].append(os.path.basename(p))
    # resolve
    status = {}
    for bits, exe in ((64, tree + '/build/titania'), (32, tree + '/build32/titania')):
        q = ''.join('%s!%s\n' % (d, f) for (d, f, b) in agg if b == bits)
        out = subprocess.run([exe, '--resolve'], input=q, capture_output=True, text=True,
                             env=dict(os.environ, TITANIA_VCREDIST='0')).stdout
        unres = set(tuple(l.split('!', 1)) for l in out.splitlines() if '!' in l)
        for (d, f, b) in agg:
            if b == bits:
                status[(d, f, b)] = 'missing' if (d, f) in unres else 'ok'
    st = stubs(tree)
    for k in agg:
        if status[k] == 'ok' and k[1] in st:
            status[k] = 'stub'
    with open(outdir + '/binaries.tsv', 'w') as f:
        for p, app, bits, imps in bins:
            f.write('%s\t%s\t%d\t%d\n' % (p, app, bits, len(imps)))
    rows = []
    for (d, fn, b), (apps, files) in agg.items():
        rows.append((d, fn, b, len(apps), len(files), status[(d, fn, b)], ','.join(sorted(apps)), ','.join(sorted(set(files))[:6])))
    rows.sort(key=lambda r: (-r[3], -r[4], r[0], r[1]))
    with open(outdir + '/imports.tsv', 'w') as f:
        f.write('dll\tfunc\tbits\tapps\tbins\tstatus\tapp_list\texamples\n')
        for r in rows:
            f.write('\t'.join(map(str, r)) + '\n')
    # merge bitness for gaps
    gaps = {}
    for r in rows:
        if r[5] == 'ok':
            continue
        k = (r[0], r[1])
        g = gaps.setdefault(k, [set(), 0, set(), set(), set()])
        g[0].update(r[6].split(','))
        g[1] += r[4]
        g[2].add(r[2])
        g[3].add(r[5])
        g[4].update(r[7].split(','))
    with open(outdir + '/gaps.tsv', 'w') as f:
        f.write('dll\tfunc\tapps\tbins\tbits\tstatus\tapp_list\texamples\tstub_where\n')
        for (d, fn), g in sorted(gaps.items(), key=lambda kv: (-len(kv[1][0]), -kv[1][1], kv[0])):
            f.write('%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n' % (d, fn, len(g[0]), g[1], '/'.join(str(x) for x in sorted(g[2])),
                    '/'.join(sorted(g[3])), ','.join(sorted(g[0])), ','.join(sorted(g[4])[:5]), st.get(fn, '')))
    per = collections.Counter()
    for (d, fn), g in gaps.items():
        per[(d, '/'.join(sorted(g[3])))] += 1
    apps = collections.Counter(app for _, app, _, _ in bins)
    with open(outdir + '/summary.txt', 'w') as f:
        f.write('%d PE files with imports; per app: %s\n' % (len(bins), ', '.join('%s %d' % kv for kv in sorted(apps.items()))))
        f.write('x64 %d, x86 %d\n' % (sum(1 for b in bins if b[2] == 64), sum(1 for b in bins if b[2] == 32)))
        f.write('gaps (dll!func, either arch): %d  missing %d  stub %d\n' % (
            len(gaps), sum(1 for g in gaps.values() if 'missing' in g[3]), sum(1 for g in gaps.values() if g[3] == {'stub'})))
        f.write('\nper DLL (status: count):\n')
        for (d, s), n in sorted(per.items(), key=lambda kv: -kv[1]):
            f.write('  %4d %-40s %s\n' % (n, d, s))
    print(open(outdir + '/summary.txt').read())


main()
