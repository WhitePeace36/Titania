#!/usr/bin/env python3
"""Cabinet fixtures for tests/msi.c (Windows Installer and cabinet.dll FDI):
  msi_mszip.cab   two MSZIP folders: f_big (100000 bytes, spans four 32 KiB blocks whose history
                  carries over), f_empty (0 bytes), f_text, f_dup; folder 2: f_small
  msi_store.cab   one stored (uncompressed) folder: f_ext
  msi_v2.cab      MSZIP: f_text with other contents (the upgrade package)
The file names are the File table keys the test packages use.
Usage: make_cab.py OUTDIR"""
import os, struct, sys, zlib

def big_data():
    # deterministic, compressible but not trivially (exercises back-references across blocks)
    out = bytearray()
    x = 12345
    while len(out) < 100000:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out += b"line %06d of the big test file, value %d\r\n" % (len(out), x % 1000)
    return bytes(out[:100000])

def mszip_blocks(data):
    blocks, hist = [], b""
    for i in range(0, max(len(data), 1), 32768):
        chunk = data[i:i + 32768]
        c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, hist) if hist else zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = b"CK" + c.compress(chunk) + c.flush(zlib.Z_FINISH)
        blocks.append((comp, len(chunk)))
        hist = (hist + chunk)[-32768:]
    return blocks

def cabinet(folders):
    """folders: [(compression, [(name, data), ...]), ...] -> cabinet bytes"""
    files, fdata = [], []
    for fi, (comp, members) in enumerate(folders):
        blob, off = b"", 0
        for name, data in members:
            files.append((name, len(data), off, fi))
            off += len(data)
            blob += data
        blocks = mszip_blocks(blob) if comp == 1 else [(blob[i:i + 32768], len(blob[i:i + 32768])) for i in range(0, len(blob), 32768)]
        fdata.append((comp, blocks))
    hdr_size = 36
    folders_size = 8 * len(folders)
    files_off = hdr_size + folders_size
    file_tab = b""
    for name, size, off, fi in files:
        file_tab += struct.pack("<IIHHHH", size, off, fi, 0x5B7D, 0x6000, 0x20) + name.encode() + b"\0"
    data_off = files_off + len(file_tab)
    folder_tab, data = b"", b""
    for comp, blocks in fdata:
        folder_tab += struct.pack("<IHH", data_off + len(data), len(blocks), comp)
        for b, ulen in blocks:
            data += struct.pack("<IHH", 0, len(b), ulen) + b
    total = data_off + len(data)
    hdr = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_off, 0, 3, 1, len(folders), len(files), 0, 0x1234, 0)
    return hdr + folder_tab + file_tab + data

out = sys.argv[1]
big = big_data()
open(os.path.join(out, "msi_mszip.cab"), "wb").write(cabinet([
    (1, [("f_big", big), ("f_empty", b""), ("f_text", b"Titania MSI test file\r\n"), ("f_dup", b"duplicated\r\n")]),
    (1, [("f_small", b"small file in the second folder\r\n")]),
]))
open(os.path.join(out, "msi_store.cab"), "wb").write(cabinet([(0, [("f_ext", b"from an external stored cabinet\r\n")])]))
open(os.path.join(out, "msi_v2.cab"), "wb").write(cabinet([(1, [("f_text", b"Titania MSI test file, version 2\r\n")])]))
open(os.path.join(out, "msi_big.bin"), "wb").write(big)
