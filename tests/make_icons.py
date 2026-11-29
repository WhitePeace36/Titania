"""Icon, cursor and animated-cursor files for tests/cursoricon.c (resources and LR_LOADFROMFILE).

test.ico: 16x16 and 32x32 32-bit DIB images (opaque red square on a transparent border, colour
          keyed by size: red at 32, green at 16) and a 48x48 PNG image (blue)
test.cur: a 32x32 monochrome cursor, hotspot (5, 7), with inverting pixels in the top-left corner
test.ani: RIFF ACON with two .cur frames (the first one has hotspot (3, 4))
test2.ani: the same frames in three steps, sequence 1 0 1, rates 3 6 9 jiffies"""
import struct, sys, zlib, os

out = sys.argv[1]

def dib32(n, rgb):
    hdr = struct.pack("<IiiHHIIiiII", 40, n, 2 * n, 1, 32, 0, 0, 0, 0, 0, 0)
    px = b""
    for y in range(n - 1, -1, -1):              # bottom-up
        for x in range(n):
            inner = n // 4 <= x < n - n // 4 and n // 4 <= y < n - n // 4
            px += struct.pack("<BBBB", rgb[2], rgb[1], rgb[0], 255) if inner else b"\0\0\0\0"
    stride = ((n + 31) // 32) * 4
    andm = b""
    for y in range(n - 1, -1, -1):
        row = bytearray(stride)
        for x in range(n):
            inner = n // 4 <= x < n - n // 4 and n // 4 <= y < n - n // 4
            if not inner:
                row[x // 8] |= 0x80 >> (x % 8)
        andm += bytes(row)
    return hdr + px + andm

def png(n, rgb):
    raw = b""
    for y in range(n):
        raw += b"\0" + b"".join(struct.pack("BBBB", *rgb, 255) for _ in range(n))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")

def mono_cursor(n=32):
    hdr = struct.pack("<IiiHHIIiiII", 40, n, 2 * n, 1, 1, 0, 0, 0, 0, 2, 0) + struct.pack("<II", 0, 0xffffff)
    stride = ((n + 31) // 32) * 4
    xor, andm = b"", b""
    for y in range(n - 1, -1, -1):
        xr, ar = bytearray(stride), bytearray(stride)
        for x in range(n):
            if x < 4 and y < 4:          # inverting: AND 1, XOR 1
                ar[x // 8] |= 0x80 >> (x % 8); xr[x // 8] |= 0x80 >> (x % 8)
            elif x < 16 and y < 16:      # black: AND 0, XOR 0
                pass
            else:                        # transparent: AND 1, XOR 0
                ar[x // 8] |= 0x80 >> (x % 8)
        xor += bytes(xr); andm += bytes(ar)
    return hdr + xor + andm

def icofile(kind, images):           # images: (w, h, data, planes_or_hotx, bpp_or_hoty)
    head = struct.pack("<HHH", 0, kind, len(images))
    off = 6 + 16 * len(images)
    ents, blobs = b"", b""
    for w, h, data, a, b in images:
        ents += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, a, b, len(data), off + len(blobs))
        blobs += data
    return head + ents + blobs

ico = icofile(1, [(16, 16, dib32(16, (0, 255, 0)), 1, 32), (32, 32, dib32(32, (255, 0, 0)), 1, 32), (48, 48, png(48, (0, 0, 255)), 1, 32)])
cur = icofile(2, [(32, 32, mono_cursor(), 5, 7)])
frame2 = icofile(2, [(32, 32, mono_cursor(), 9, 9)])
frame1 = icofile(2, [(32, 32, mono_cursor(), 3, 4)])
def riff_chunk(t, d):
    return t + struct.pack("<I", len(d)) + d + (b"\0" if len(d) % 2 else b"")
anih = struct.pack("<9I", 36, 2, 2, 0, 0, 0, 0, 10, 1)
fram = b"fram" + riff_chunk(b"icon", frame1) + riff_chunk(b"icon", frame2)
body = b"ACON" + riff_chunk(b"anih", anih) + riff_chunk(b"LIST", fram)
ani = b"RIFF" + struct.pack("<I", len(body)) + body
# test2.ani: three steps over the two frames (sequence 1, 0, 1) with their own rates
anih2 = struct.pack("<9I", 36, 2, 3, 0, 0, 0, 0, 10, 3)
body2 = b"ACON" + riff_chunk(b"anih", anih2) + riff_chunk(b"rate", struct.pack("<3I", 3, 6, 9)) + riff_chunk(b"seq ", struct.pack("<3I", 1, 0, 1)) + riff_chunk(b"LIST", fram)
ani2 = b"RIFF" + struct.pack("<I", len(body2)) + body2
for name, data in (("test.ico", ico), ("test.cur", cur), ("test.ani", ani), ("test2.ani", ani2)):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)
