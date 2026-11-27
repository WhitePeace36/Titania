#!/usr/bin/env python3
"""Print the delay-load imports of x64 PE files as "dll!function" (objdump does not decode them).

usage: delay_imports.py file.dll [...]
"""
import struct
import sys


def delay_imports(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3C)[0]
    if d[pe:pe + 4] != b'PE\0\0':
        return
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    optsz = struct.unpack_from('<H', d, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from('<H', d, opt)[0] != 0x20B:   # PE32+ only
        return
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        vsz, va, rsz, raw = struct.unpack_from('<IIII', d, o + 8)
        secs.append((va, max(vsz, rsz), raw))

    def off(rva):
        for va, sz, raw in secs:
            if va <= rva < va + sz:
                return raw + rva - va
        raise ValueError(hex(rva))

    def cstr(rva):
        o = off(rva)
        return d[o:d.index(b'\0', o)].decode('latin-1')

    rva, size = struct.unpack_from('<II', d, opt + 112 + 13 * 8)   # data directory 13: delay import
    if not rva:
        return
    o = off(rva)
    while True:
        attrs, name, _hmod, _iat, int_rva = struct.unpack_from('<IIIII', d, o)
        if not name:
            break
        dll = cstr(name)
        p = off(int_rva)
        while True:
            thunk = struct.unpack_from('<Q', d, p)[0]
            if not thunk:
                break
            if thunk >> 63:
                yield dll, '#%d' % (thunk & 0xFFFF)
            else:
                yield dll, cstr((thunk & 0x7FFFFFFF) + 2)
            p += 8
        o += 32


for f in sys.argv[1:]:
    for dll, fn in delay_imports(f):
        print('%s!%s' % (dll.lower(), fn))
