#!/usr/bin/env python3
"""Count how many PE files import each "dll!function" (regular and delay-load imports, PE32/PE32+).

usage: gen/import_census.py DIR [...] > census.txt     lines "count<TAB>dll!function", most used first
Combine with gen/wine_gap.py --names to rank missing functions by real-world use. Ordinal-only
imports are listed as "dll!#N". API-set names are kept as imported (the loader maps them).
Wine's own DLLs in Wine prefixes (system32/syswow64) are skipped: builtin and placeholder DLLs say
"Wine builtin DLL" / "Wine placeholder DLL" in their DOS stub, and many of them import __wine_* /
wine_* functions; counting them made Wine's internal imports look like what programs use.
"""
import os
import struct
import sys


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


def is_wine_dll(d):
    stub = d[0x40:0x80]
    return b'Wine builtin DLL' in stub or b'Wine placeholder DLL' in stub


def imports(path):
    with open(path, 'rb') as f:
        d = f.read()
    if len(d) < 0x40 or d[:2] != b'MZ' or is_wine_dll(d):
        return
    pe = struct.unpack_from('<I', d, 0x3C)[0]
    if pe + 0x18 > len(d) or d[pe:pe + 4] != b'PE\0\0':
        return
    nsec, = struct.unpack_from('<H', d, pe + 6)
    optsz, = struct.unpack_from('<H', d, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from('<H', d, opt)
    if magic == 0x20B:
        ddir, thunk, ordflag = opt + 112, 8, 1 << 63
    elif magic == 0x10B:
        ddir, thunk, ordflag = opt + 96, 4, 1 << 31
    else:
        return
    secs = []
    so = opt + optsz
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from('<IIII', d, so + i * 40 + 8)
        secs.append((va, vsz, raw, rsz))

    def walk(dll, ilt, by_rva):
        if not dll or ilt is None:
            return
        dll = dll.lower()
        if dll.endswith('.dll') or dll.endswith('.drv'):
            dll = dll[:-4]
        for _ in range(65536):
            if ilt + thunk > len(d):
                return
            v, = struct.unpack_from('<Q' if thunk == 8 else '<I', d, ilt)
            if not v:
                return
            if v & ordflag:
                yield '%s!#%d' % (dll, v & 0xFFFF)
            else:
                n = cstr(d, rva_to_off(secs, (v & 0x7FFFFFFF) + 2))
                if n:
                    yield '%s!%s' % (dll, n)
            ilt += thunk

    imp_rva, = struct.unpack_from('<I', d, ddir + 8)
    off = rva_to_off(secs, imp_rva) if imp_rva else None
    while off is not None and off + 20 <= len(d):
        oft, _, _, name, ft = struct.unpack_from('<IIIII', d, off)
        if not name:
            break
        yield from walk(cstr(d, rva_to_off(secs, name)), rva_to_off(secs, oft or ft), True)
        off += 20
    dl_rva, = struct.unpack_from('<I', d, ddir + 13 * 8)
    off = rva_to_off(secs, dl_rva) if dl_rva else None
    while off is not None and off + 32 <= len(d):
        attr, name, _, _, intr = struct.unpack_from('<IIIII', d, off)[:5]
        if not name:
            break
        base = 0 if attr & 1 else struct.unpack_from('<Q' if thunk == 8 else '<I', d, opt + 24 if thunk == 8 else opt + 28)[0]
        yield from walk(cstr(d, rva_to_off(secs, name - base)), rva_to_off(secs, intr - base), True)
        off += 32


def main():
    count = {}
    seen = set()
    counted = 0
    for root in sys.argv[1:]:
        for dp, _, files in os.walk(root):
            for fn in files:
                if not fn.lower().endswith(('.exe', '.dll')):
                    continue
                p = os.path.join(dp, fn)
                try:
                    st = os.stat(p)
                    key = (fn.lower(), st.st_size)
                    if key in seen:
                        continue
                    seen.add(key)
                    imps = set(imports(p))
                    if not imps or any('!__wine_' in i or '!wine_' in i for i in imps):
                        continue                          # not PE, no imports, or Wine's own DLLs (prefixes)
                    counted += 1
                    for imp in imps:
                        count[imp] = count.get(imp, 0) + 1
                except (OSError, struct.error):
                    continue
    print('# %d PE files with imports (%d files looked at)' % (counted, len(seen)), file=sys.stderr)
    for k, v in sorted(count.items(), key=lambda kv: (-kv[1], kv[0])):
        print('%d\t%s' % (v, k))


main()
