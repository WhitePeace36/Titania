# A minimal IL-only .NET image for the loader tests (tests/redist_netcore.sh): a PE32 DLL with a CLR header
# (COMIMAGE_FLAGS_ILONLY), one import (mscoree.dll!_CorDllMain) and the entry point every such image has
# (jmp [_CorDllMain]). No metadata: only the loader looks at it. Usage: mk_ilonly.py out.dll
import struct, sys
base, text = 0x10000000, 0x1000
sec = bytearray(0x200)
struct.pack_into('<IHHIIIIII', sec, 0, 72, 2, 5, 0, 0, 1, 0, 0, 0)    # cb, runtime 2.5, metadata (0, 0), flags ILONLY
struct.pack_into('<IIIII', sec, 0x50, text + 0x80, 0, 0, text + 0xA0, text + 0x88)   # import descriptor, then a zero one
struct.pack_into('<II', sec, 0x80, text + 0x90, 0)                     # lookup table
struct.pack_into('<II', sec, 0x88, text + 0x90, 0)                     # IAT
sec[0x90:0x9e] = b'\0\0_CorDllMain\0'
sec[0xA0:0xAC] = b'mscoree.dll\0'
sec[0xB0:0xB6] = b'\xff\x25' + struct.pack('<I', base + text + 0x88)  # jmp [IAT]
h = bytearray(0x200)
h[0:2] = b'MZ'; struct.pack_into('<I', h, 0x3C, 0x80)
h[0x80:0x84] = b'PE\0\0'
struct.pack_into('<HHIIIHH', h, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x2102)
o = 0x98
struct.pack_into('<HBBIIIIIII', h, o, 0x10B, 14, 0, 0x200, 0, 0, text + 0xB0, text, 0, base)
struct.pack_into('<IIHHHHHHIIIIHHIIIIII', h, o + 32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
dirs = o + 96
struct.pack_into('<II', h, dirs + 8 * 1, text + 0x50, 40)
struct.pack_into('<II', h, dirs + 8 * 12, text + 0x88, 8)
struct.pack_into('<II', h, dirs + 8 * 14, text, 72)
s = dirs + 128
h[s:s + 8] = b'.text\0\0\0'
struct.pack_into('<IIIIIIHHI', h, s + 8, 0x200, text, 0x200, 0x200, 0, 0, 0, 0, 0xE0000020)
open(sys.argv[1], 'wb').write(h + sec)
