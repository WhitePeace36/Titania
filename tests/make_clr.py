#!/usr/bin/env python3
"""Minimal .NET Framework executables for tests/redist_dotnet.sh: a PE32 image with a CLR header (IMAGE_COR20_HEADER),
a metadata root ("BSJB" with the runtime version string, no streams: the fake mscoree does not read further), the
import of mscoree.dll!_CorExeMain and the entry stub `jmp [_CorExeMain]` with its base relocation, as compilers lay
it out. Usage: make_clr.py OUT anycpu|x86|native|badmd [VERSION]
  anycpu  COMIMAGE_FLAGS_ILONLY: runs as a 64-bit process (the loader maps it as PE32+)
  x86     ILONLY | 32BITREQUIRED: runs in the 32-bit runtime
  native  no ILONLY (mixed-mode): the 32-bit runtime too
  badmd   AnyCPU with the metadata directory pointing far outside the image (the loader must not read there)"""
import struct
import sys

out, kind = sys.argv[1], sys.argv[2]
version = sys.argv[3] if len(sys.argv) > 3 else "v4.0.30319"
flags = {"anycpu": 1, "x86": 3, "native": 0, "badmd": 1}[kind]
BASE, SA, FA = 0x400000, 0x2000, 0x200
TEXT, RELOC = 0x2000, 0x4000

t = bytearray()
iat = len(t); t += struct.pack("<II", 0, 0)                 # IAT: _CorExeMain, 0 (patched below)
cor = len(t); t += b"\0" * 72                                # IMAGE_COR20_HEADER
ver = version.encode() + b"\0"
ver += b"\0" * (-len(ver) % 4)
md = len(t); t += struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(ver)) + ver + struct.pack("<HH", 0, 0)
md_size = len(t) - md
while len(t) % 4: t.append(0)
imp = len(t); t += b"\0" * 40                                 # one descriptor + terminator
ilt = len(t); t += struct.pack("<II", 0, 0)
hint = len(t); t += struct.pack("<H", 0) + b"_CorExeMain\0"
while len(t) % 2: t.append(0)
dll = len(t); t += b"mscoree.dll\0"
while len(t) % 4: t.append(0)
entry = len(t); t += b"\xFF\x25" + struct.pack("<I", BASE + TEXT + iat)
struct.pack_into("<I", t, iat, TEXT + hint)
struct.pack_into("<I", t, ilt, TEXT + hint)
struct.pack_into("<IIIII", t, imp, TEXT + ilt, 0, 0, TEXT + dll, TEXT + iat)
struct.pack_into("<IHHIIII", t, cor, 72, 2, 5, 0x7FFFFFF0 if kind == "badmd" else TEXT + md, md_size, flags, 0)
while len(t) % FA: t.append(0)
page = (TEXT + entry + 2) & ~0xFFF
r = struct.pack("<II", page, 12) + struct.pack("<HH", 0x3000 | ((TEXT + entry + 2) & 0xFFF), 0)
r = bytearray(r)
while len(r) % FA: r.append(0)

hdr = bytearray(0x200)
hdr[0:2] = b"MZ"
struct.pack_into("<I", hdr, 0x3C, 0x80)
o = 0x80
hdr[o:o + 4] = b"PE\0\0"
struct.pack_into("<HHIIIHH", hdr, o + 4, 0x14C, 2, 0, 0, 0, 0xE0, 0x0102 | 0x20)
opt = o + 24
struct.pack_into("<HBBIIIIII", hdr, opt, 0x10B, 11, 0, len(t), len(r), 0, TEXT + entry, TEXT, RELOC)
struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", hdr, opt + 28, BASE, SA, FA, 4, 0, 0, 0, 4, 0, 0, RELOC + SA, 0x200, 0, 3, 0x8540,
                 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
dd = opt + 96
struct.pack_into("<II", hdr, dd + 1 * 8, TEXT + imp, 40)
struct.pack_into("<II", hdr, dd + 5 * 8, RELOC, 12)
struct.pack_into("<II", hdr, dd + 12 * 8, TEXT + iat, 8)
struct.pack_into("<II", hdr, dd + 14 * 8, TEXT + cor, 72)
s = opt + 0xE0
struct.pack_into("<8sIIIIIIHHI", hdr, s, b".text", len(t), TEXT, len(t), 0x200, 0, 0, 0, 0, 0x60000020)
struct.pack_into("<8sIIIIIIHHI", hdr, s + 40, b".reloc", 12, RELOC, len(r), 0x200 + len(t), 0, 0, 0, 0, 0x42000040)
open(out, "wb").write(bytes(hdr) + bytes(t) + bytes(r))
