#!/usr/bin/env python3
"""Count exact colours in a PNG (8-bit RGB/RGBA, non-interlaced; what weston-screenshooter writes).

usage: png_colors.py file.png RRGGBB:min [RRGGBB:min ...]
exit 0 when every colour occurs at least `min` times; prints the counts. Standard library only.
"""
import struct
import sys
import zlib


def pixels(path):
    data = open(path, 'rb').read()
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        raise SystemExit('not a PNG')
    pos, idat, w = 8, b'', 0
    while pos < len(data):
        n, kind = struct.unpack('>I4s', data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + n]
        if kind == b'IHDR':
            w, h, depth, ctype, _, _, inter = struct.unpack('>IIBBBBB', body)
            if depth != 8 or ctype not in (2, 6) or inter:
                raise SystemExit('unsupported PNG format')
            bpp = 3 if ctype == 2 else 4
        elif kind == b'IDAT':
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = w * bpp
    prev = bytearray(stride)
    out = []
    for y in range(h):
        f = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1: line[i] = (line[i] + a) & 255
            elif f == 2: line[i] = (line[i] + b) & 255
            elif f == 3: line[i] = (line[i] + ((a + b) >> 1)) & 255
            elif f == 4:
                p = a + b - c; pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        out.append(bytes(line))
        prev = line
    return out, bpp


rows, bpp = pixels(sys.argv[1])
want = {}
for spec in sys.argv[2:]:
    col, mn = spec.split(':')
    want[bytes.fromhex(col)] = [int(mn), 0]
for r in rows:
    for i in range(0, len(r), bpp):
        e = want.get(r[i:i + 3])
        if e: e[1] += 1
ok = True
for col, (mn, n) in want.items():
    print(f'{col.hex()}: {n} (need {mn})')
    ok &= n >= mn
sys.exit(0 if ok else 1)
