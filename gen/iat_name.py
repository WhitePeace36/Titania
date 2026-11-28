#!/usr/bin/env python3
"""Name the import behind an IAT slot of an x64 PE file (objdump does not map them).

usage: iat_name.py file.exe 0x14e1ed068 [...]   (virtual addresses as in objdump -d)
"""
import struct
import sys

path, addrs = sys.argv[1], [int(a, 16) for a in sys.argv[2:]]
d = open(path, 'rb').read()
pe = struct.unpack_from('<I', d, 0x3C)[0]
nsec = struct.unpack_from('<H', d, pe + 6)[0]
optsz = struct.unpack_from('<H', d, pe + 20)[0]
opt = pe + 24
base = struct.unpack_from('<Q', d, opt + 24)[0]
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


slots = {}
rva, size = struct.unpack_from('<II', d, opt + 112 + 1 * 8)   # import directory
o = off(rva)
while True:
    oft, _ts, _fc, name, ft = struct.unpack_from('<IIIII', d, o)
    if not name:
        break
    dll = cstr(name)
    names, i = oft or ft, 0
    while True:
        thunk = struct.unpack_from('<Q', d, off(names) + 8 * i)[0]
        if not thunk:
            break
        fn = '#%d' % (thunk & 0xFFFF) if thunk >> 63 else cstr((thunk & 0x7FFFFFFF) + 2)
        slots[base + ft + 8 * i] = '%s!%s' % (dll, fn)
        i += 1
    o += 20
for a in addrs:
    print('%#x %s' % (a, slots.get(a, '(not an IAT slot)')))
