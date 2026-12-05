#!/usr/bin/env python3
"""Rank the imports of real programs that Titania's builtins miss or only stub (docs/IMPORT_GAPS.md).

usage: gen/import_gaps.py [-o OUTDIR] [--tree .] [--delay-only] LABEL=DIR [LABEL=DIR ...]
  Every PE (.exe .dll .ocx .cpl .drv .ax .acm .scr) under each DIR is parsed statically (regular and
  delay-load imports, PE32 and PE32+; nothing runs). LABEL names the program the files belong to
  ("*": the first subdirectory of DIR, for a directory of unpacked programs); weights count distinct
  programs and binaries. An import is a gap when the DLL is a builtin (src/loader_builtin.cpp
  builtins[] or fallback OS builtins) or an API set, the program does not ship that DLL itself, and
  either `titania --resolve` of the binary's bitness (build/titania, build32/titania) does not
  resolve it ("missing") or the export ignores all its arguments (gen/stub_scan.py: "stub"). DLLs
  that programs replace with native ones (the VC++ runtime, MFC, Direct3D through DXVK/VKD3D-Proton,
  D3DX/XACT from the DirectX redistributable, .NET, MSXML) are left out.
  Output: OUTDIR/binaries.tsv (file, program, bits, imports, delay_imports), imports.tsv (every
  considered import with program/binary counts, status and kind), gaps.tsv (missing and stub imports,
  most programs first), delay_gaps.tsv (delay-loaded missing and stub imports, missing first then
  most programs/binaries first), summary.txt (per DLL counts, overall and delay-load).
  With --delay-only, only delay-loaded imports are aggregated and resolved.
"""
import argparse, collections, os, re, struct, subprocess, sys

NATIVE = re.compile(r'^(msvcp\d*.*|vcruntime\d*.*|msvcr\d+.*|mfc\d+.*|concrt\d+|vcomp\d+|vccorlib\d+|ucrtbased|'
                    r'd3d(9|10|10_1|10core|11|12|12core)|dxgi|d3dx\w*|d3dcompiler\w*|xact\w*|x3daudio\w*|xapofx\w*|'
                    r'mscoree|mscorwks|clr|msxml\d*|msvbvm60)$')
# OS fallback builtins served by tt_loader::builtin_group() outside builtins[]
FALLBACK_BUILTINS = {'ucrtbase', 'gdiplus', 'dinput8', 'dinput', 'ddraw', 'xaudio2_8', 'xaudio2_9', 'xaudio2_9redist', 'hrtfapo'}
PE_EXT = ('.exe', '.dll', '.ocx', '.cpl', '.drv', '.ax', '.acm', '.scr')


def rva_to_off(secs, rva):
    if rva is None or rva < 0:
        return None
    for va, vsz, raw, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            delta = rva - va
            return raw + delta if delta < rsz else None
    return None


def cstr(d, off):
    if off is None or off >= len(d):
        return None
    e = d.find(b'\0', off)
    return d[off:e].decode('latin-1') if e > off else None


def parse(path):
    """-> (bits, set of static (dll, func), set of delay-loaded (dll, func)) or None"""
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
    if optsz < 2 or opt + optsz > len(d):
        return None
    magic, = struct.unpack_from('<H', d, opt)
    if magic == 0x20B:
        ddir, ndir_off, ib_off, thunk, ordflag, bits = opt + 112, opt + 108, opt + 24, 8, 1 << 63, 64
    elif magic == 0x10B:
        ddir, ndir_off, ib_off, thunk, ordflag, bits = opt + 96, opt + 92, opt + 28, 4, 1 << 31, 32
    else:
        return None
    ndir = struct.unpack_from('<I', d, ndir_off)[0] if ndir_off + 4 <= opt + optsz else 0
    imagebase = struct.unpack_from('<Q' if thunk == 8 else '<I', d, ib_off)[0] if ib_off + thunk <= opt + optsz else 0
    secs = []
    so = opt + optsz
    if so + nsec * 40 > len(d):
        return None
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from('<IIII', d, so + i * 40 + 8)
        secs.append((va, vsz, raw, rsz))
    static_out = set()
    delay_out = set()

    def walk(dst, dll, ilt, addr_base=0):
        if not dll or ilt is None:
            return
        dll = dll.lower()
        for ext in ('.dll', '.drv', '.exe', '.sys', '.cpl', '.ocx'):
            if dll.endswith(ext):
                dll = dll[:-4]
                break
        for _ in range(65536):
            if ilt + thunk > len(d):
                return
            v, = struct.unpack_from('<Q' if thunk == 8 else '<I', d, ilt)
            if not v:
                return
            if v & ordflag:
                dst.add((dll, '#%d' % (v & 0xFFFF)))
            else:
                rva = v - addr_base
                if rva < 0:
                    ilt += thunk
                    continue
                n = cstr(d, rva_to_off(secs, rva + 2))
                if n:
                    dst.add((dll, n))
            ilt += thunk

    if ndir > 1 and ddir + 16 <= opt + optsz:
        imp_rva, = struct.unpack_from('<I', d, ddir + 8)
        off = rva_to_off(secs, imp_rva) if imp_rva else None
        while off is not None and off + 20 <= len(d):
            oft, _, _, name, ft = struct.unpack_from('<IIIII', d, off)
            if not name:
                break
            walk(static_out, cstr(d, rva_to_off(secs, name)), rva_to_off(secs, oft or ft), 0)
            off += 20
    if ndir > 13 and ddir + 14 * 8 <= opt + optsz:
        dl_rva, dl_sz = struct.unpack_from('<II', d, ddir + 13 * 8)
        off = rva_to_off(secs, dl_rva) if dl_rva else None
        end = off + dl_sz if (off is not None and dl_sz >= 32) else len(d)
        while off is not None and off + 32 <= min(len(d), end):
            attr, name, _, _, intr = struct.unpack_from('<IIIII', d, off)
            if not name:
                break
            # dlattrRva (bit 0): 1 = v2 (RVA-based), 0 = v1 (VA-based: descriptor fields and INT thunks are VAs)
            base = 0 if (attr & 1) else imagebase
            if intr:
                walk(delay_out, cstr(d, rva_to_off(secs, name - base)), rva_to_off(secs, intr - base), base)
            off += 32
    return bits, static_out, delay_out


def builtins(tree):
    p = tree + '/src/loader_builtin.cpp'
    if not os.path.exists(p):
        p = tree + '/src/loader.cpp'
    src = open(p).read()
    a = src.index('builtins[] = {')
    b = set(n.lower() for n, _ in re.findall(r'\{ "([\w.\-]+)", "(\w+)" \}', src[a:src.index('};', a)]))
    return b | FALLBACK_BUILTINS


def stubs(tree):
    r = subprocess.run([sys.executable, '-I', tree + '/gen/stub_scan.py', '-v'], cwd=tree, capture_output=True, text=True).stdout
    s = {}
    for line in r.splitlines():
        m = re.match(r'(\S+):(\d+) tt_(\w+)\s+(.*)', line)
        if m:
            s[m.group(3)] = '%s:%s %s' % (m.group(1), m.group(2), m.group(4))
    return s


def merge_gaps(rows, delay_only=False):
    gaps = {}
    for r in rows:
        # r = (dll, fn, bits, apps, bins, status, app_list, examples, kind, delay_apps, delay_bins, delay_app_list, delay_examples)
        if r[5] == 'ok':
            continue
        if delay_only and not r[10]:
            continue
        k = (r[0], r[1])
        g = gaps.setdefault(k, [set(), 0, set(), set(), set(), set()])
        app_list = r[11] if delay_only else r[6]
        bin_cnt = r[10] if delay_only else r[4]
        examples = r[12] if delay_only else r[7]
        if app_list:
            g[0].update(app_list.split(','))
        g[1] += bin_cnt
        g[2].add(r[2])
        g[3].add(r[5])
        if examples:
            g[4].update(examples.split(','))
        g[5].add(r[8])
    return gaps


def kind_label(kinds):
    if 'both' in kinds or ('static' in kinds and 'delay' in kinds):
        return 'both'
    return 'delay' if 'delay' in kinds else 'static'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('corpora', nargs='+', help='LABEL=DIR, or DIR (label: its name); LABEL "*" labels by first subdirectory')
    ap.add_argument('-o', '--out', default='import-gaps', help='output directory')
    ap.add_argument('--tree', default='.', help='Titania tree with build/titania and build32/titania')
    ap.add_argument('--delay-only', action='store_true', help='only aggregate and resolve delay-loaded imports')
    a = ap.parse_args()
    tree, outdir = os.path.abspath(a.tree), a.out
    CORPORA = []
    for c in a.corpora:
        label, _, d = c.rpartition('=') if '=' in c else (os.path.basename(os.path.normpath(c)), '', c)
        CORPORA.append((label, os.path.expanduser(d)))
    os.makedirs(outdir, exist_ok=True)
    bins = []        # (path, app, bits, static_imps, delay_imps)
    seen = set()
    for label, root in CORPORA:
        if os.path.isfile(root):
            walk_items = [(os.path.dirname(root), [os.path.basename(root)])]
        elif os.path.isdir(root):
            walk_items = ((dp, files) for dp, _, files in os.walk(root))
        else:
            print('missing corpus', root, file=sys.stderr)
            continue
        for dp, files in walk_items:
            for fn in files:
                if not fn.lower().endswith(PE_EXT):
                    continue
                p = os.path.join(dp, fn)
                if os.path.islink(p):
                    continue
                app = label
                if label == '*':
                    app = os.path.relpath(p, root).split(os.sep)[0] if os.path.isdir(root) else os.path.splitext(fn)[0]
                try:
                    st_info = os.stat(p)
                    key = (app, fn.lower(), st_info.st_size)
                    if key in seen:
                        continue
                    seen.add(key)
                    r = parse(p)
                except (OSError, struct.error):
                    continue
                if not r:
                    continue
                bits, simps, dimps = r
                all_imps = simps | dimps
                if not all_imps:
                    continue
                if any(f.startswith('__wine_') or f.startswith('wine_') for _, f in all_imps):
                    continue
                if all(dll == 'mscoree' for dll, _ in all_imps):
                    continue                              # managed assembly (only _CorExeMain/_CorDllMain)
                bins.append((p, app, bits, simps, dimps))
    shipped = collections.defaultdict(set)       # app -> dll basenames it ships
    for p, app, bits, _, _ in bins:
        shipped[app].add(os.path.splitext(os.path.basename(p))[0].lower())
    bset = builtins(tree)
    def considered(dll, app):
        if NATIVE.match(dll):
            return False
        if dll.startswith(('api-ms-', 'ext-ms-')):
            return not dll.startswith('api-ms-win-crt-') or True
        return dll in bset and dll not in shipped[app]
    # aggregate per (dll, func, bits): [apps, paths, has_static, delay_apps, delay_paths]
    agg = {}
    for p, app, bits, simps, dimps in bins:
        if not a.delay_only:
            for dll, fn in simps:
                if not considered(dll, app):
                    continue
                k = (dll, fn, bits)
                e = agg.setdefault(k, [set(), set(), False, set(), set()])
                e[0].add(app)
                e[1].add(p)
                e[2] = True
        for dll, fn in dimps:
            if not considered(dll, app):
                continue
            k = (dll, fn, bits)
            e = agg.setdefault(k, [set(), set(), False, set(), set()])
            e[0].add(app)
            e[1].add(p)
            e[3].add(app)
            e[4].add(p)
    # resolve
    status = {}
    for bits, exe in ((64, tree + '/build/titania'), (32, tree + '/build32/titania')):
        keys = [(d, f) for (d, f, b) in agg if b == bits]
        if not keys:
            continue
        q = ''.join('%s!%s\n' % (d, f) for d, f in keys)
        res = subprocess.run([exe, '--resolve'], input=q, capture_output=True, text=True,
                             env=dict(os.environ, TITANIA_VCREDIST='0'))
        if res.returncode != 0:
            raise RuntimeError('%s --resolve failed (rc=%d): %s' % (exe, res.returncode, res.stderr.strip()))
        unres = set(tuple(l.split('!', 1)) for l in res.stdout.splitlines() if '!' in l)
        for d, f in keys:
            status[(d, f, bits)] = 'missing' if (d, f) in unres else 'ok'
    st = stubs(tree)
    for k in agg:
        if status[k] == 'ok' and k[1] in st:
            status[k] = 'stub'
    with open(outdir + '/binaries.tsv', 'w') as f:
        for p, app, bits, simps, dimps in bins:
            f.write('%s\t%s\t%d\t%d\t%d\n' % (p, app, bits, len(simps | dimps), len(dimps)))
    rows = []
    for (d, fn, b), (apps_s, paths_s, has_s, d_apps, d_paths) in agg.items():
        if has_s and d_paths:
            kind = 'both'
        elif d_paths:
            kind = 'delay'
        else:
            kind = 'static'
        rows.append((d, fn, b, len(apps_s), len(paths_s), status[(d, fn, b)],
                     ','.join(sorted(apps_s)), ','.join(sorted({os.path.basename(x) for x in paths_s})[:6]),
                     kind, len(d_apps), len(d_paths),
                     ','.join(sorted(d_apps)), ','.join(sorted({os.path.basename(x) for x in d_paths})[:6])))
    rows.sort(key=lambda r: (-r[3], -r[4], r[0], r[1]))
    with open(outdir + '/imports.tsv', 'w') as f:
        f.write('dll\tfunc\tbits\tapps\tbins\tstatus\tapp_list\texamples\tkind\tdelay_apps\tdelay_bins\n')
        for r in rows:
            f.write('\t'.join(map(str, r[:11])) + '\n')
    # merge bitness for gaps
    gaps = merge_gaps(rows, delay_only=a.delay_only)
    with open(outdir + '/gaps.tsv', 'w') as f:
        f.write('dll\tfunc\tapps\tbins\tbits\tstatus\tkind\tapp_list\texamples\tstub_where\n')
        for (d, fn), g in sorted(gaps.items(), key=lambda kv: (-len(kv[1][0]), -kv[1][1], kv[0])):
            f.write('%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n' % (
                d, fn, len(g[0]), g[1], '/'.join(str(x) for x in sorted(g[2])),
                '/'.join(sorted(g[3])), kind_label(g[5]), ','.join(sorted(g[0])),
                ','.join(sorted(g[4])[:5]), st.get(fn, '')))
    delay_gaps = merge_gaps(rows, delay_only=True)
    with open(outdir + '/delay_gaps.tsv', 'w') as f:
        f.write('dll\tfunc\tapps\tbins\tbits\tstatus\tapp_list\texamples\tstub_where\n')
        for (d, fn), g in sorted(delay_gaps.items(),
                                 key=lambda kv: (0 if 'missing' in kv[1][3] else 1, -len(kv[1][0]), -kv[1][1], kv[0])):
            f.write('%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n' % (
                d, fn, len(g[0]), g[1], '/'.join(str(x) for x in sorted(g[2])),
                '/'.join(sorted(g[3])), ','.join(sorted(g[0])),
                ','.join(sorted(g[4])[:5]), st.get(fn, '')))
    per = collections.Counter()
    for (d, fn), g in gaps.items():
        per[(d, '/'.join(sorted(g[3])))] += 1
    dper = collections.Counter()
    for (d, fn), g in delay_gaps.items():
        dper[(d, '/'.join(sorted(g[3])))] += 1
    apps = collections.Counter(app for _, app, _, _, _ in bins)
    dbins = sum(1 for b in bins if b[4])
    with open(outdir + '/summary.txt', 'w') as f:
        f.write('%d PE files with imports (%d with delay imports); per app: %s\n' % (
            len(bins), dbins, ', '.join('%s %d' % kv for kv in sorted(apps.items()))))
        f.write('x64 %d, x86 %d\n' % (sum(1 for b in bins if b[2] == 64), sum(1 for b in bins if b[2] == 32)))
        f.write('gaps (dll!func, either arch): %d  missing %d  stub %d\n' % (
            len(gaps), sum(1 for g in gaps.values() if 'missing' in g[3]), sum(1 for g in gaps.values() if g[3] == {'stub'})))
        f.write('delay-load gaps (dll!func, either arch): %d  missing %d  stub %d\n' % (
            len(delay_gaps), sum(1 for g in delay_gaps.values() if 'missing' in g[3]),
            sum(1 for g in delay_gaps.values() if g[3] == {'stub'})))
        f.write('\nper DLL (status: count):\n')
        for (d, s), n in sorted(per.items(), key=lambda kv: -kv[1]):
            f.write('  %4d %-40s %s\n' % (n, d, s))
        if dper and not a.delay_only:
            f.write('\ndelay-load per DLL (status: count):\n')
            for (d, s), n in sorted(dper.items(), key=lambda kv: -kv[1]):
                f.write('  %4d %-40s %s\n' % (n, d, s))
    print(open(outdir + '/summary.txt').read())


if __name__ == '__main__':
    main()
