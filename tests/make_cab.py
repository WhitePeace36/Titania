#!/usr/bin/env python3
"""Cabinet fixtures for tests/msi.c (Windows Installer and cabinet.dll FDI):
  msi_mszip.cab   two MSZIP folders: f_big (100000 bytes, spans four 32 KiB blocks whose history
                  carries over), f_empty (0 bytes), f_text, f_dup; folder 2: f_small
  msi_store.cab   one stored (uncompressed) folder: f_ext
  msi_v2.cab      MSZIP: f_text with other contents (the upgrade package)
  msi_lzx.cab     LZX (64 KiB window, E8 translation): f_lzx_big (msi_lzx.bin: verbatim, aligned-offset and
                  uncompressed blocks over four frames), f_lzx_small; msi_lzx_bad.cab: its last block cut short
  msi_asm.cab     LZX: the files of the side-by-side assembly package (manifests, a policy, payloads)
  msi_net.cab     MSZIP: .NET assemblies (tests/make_clr.py): f_net4 (runtime 4, AnyCPU), f_net2 (runtime 2), f_net32
                  (runtime 4, 32-bit required) for the assembly cache
  msi_shared.cab  MSZIP: f_sa and f_sb share their data (one folder offset, as the .NET Framework's cabinet
                  stores one file installed in several places), 70000 bytes over three blocks; f_sc after them
The file names are the File table keys the test packages use.
Usage: make_cab.py OUTDIR"""
import os, struct, subprocess, sys, tempfile, zlib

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

# verbatim over a frame boundary, aligned offsets, an uncompressed block of odd size, verbatim for the rest
LZX_PLAN = [(1, 40000), (2, 30001), (3, 4999)]

def cabinet(folders, damage=False):
    """folders: [(compression, [(name, data), ...]), ...] -> cabinet bytes; damage: half of the last data block is missing.
    data None: the member shares the previous member's data (same offset and size)"""
    files, fdata = [], []
    for fi, (comp, members) in enumerate(folders):
        blob, off = b"", 0
        for name, data in members:
            if data is None:
                files.append((name,) + files[-1][1:])
                continue
            files.append((name, len(data), off, fi))
            off += len(data)
            blob += data
        if comp & 15 == 3: blocks = lzx_blocks(blob, comp >> 8 & 31, LZX_PLAN, True)
        else: blocks = mszip_blocks(blob) if comp == 1 else [(blob[i:i + 32768], len(blob[i:i + 32768])) for i in range(0, len(blob), 32768)]
        if damage: blocks[-1] = (blocks[-1][0][:len(blocks[-1][0]) // 2], blocks[-1][1])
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

# ---- LZX (src/lzx.cpp reads it): a small encoder for fixtures. Greedy matches, complete two-length
# prefix codes instead of Huffman's, and a block plan that covers every block type.
class Bits:
    def __init__(self): self.out = bytearray(); self.acc = 0; self.n = 0
    def put(self, v, n):
        for i in range(n - 1, -1, -1):
            self.acc = (self.acc << 1) | ((v >> i) & 1); self.n += 1
            if self.n == 16: self.out += struct.pack("<H", self.acc); self.acc = 0; self.n = 0
    def align(self):
        if self.n: self.put(0, 16 - self.n)

EXTRA = []
j = 0
for i in range(0, 52, 2):
    EXTRA += [j, j]
    if i != 0 and j < 17: j += 1
BASE = [0]
for e in EXTRA[:-1]: BASE.append(BASE[-1] + (1 << e))

def code_lengths(freq, nsyms):
    """a complete prefix code over the used symbols: the more frequent ones one bit shorter"""
    used = sorted((s for s in range(nsyms) if freq.get(s)), key=lambda s: (-freq[s], s))
    lens = [0] * nsyms
    if not used: return lens
    if len(used) == 1: used.append(0 if used[0] else 1)
    L = (len(used) - 1).bit_length()
    k = (1 << L) - len(used)
    for i, s in enumerate(used): lens[s] = L - 1 if i < k else L
    return lens

def codes(lens):
    out, code, prev = {}, 0, 0
    for l, s in sorted((l, s) for s, l in enumerate(lens) if l):
        code <<= (l - prev); prev = l
        out[s] = (code, l); code += 1
    return out

def put_lengths(bw, prev, new, first, last):
    """code lengths [first, last) as pre-tree coded differences to prev, with the three run codes"""
    syms, i = [], first
    while i < last:
        v, run = new[i], 1
        while i + run < last and new[i + run] == v: run += 1
        if v == 0 and run >= 20: n = min(run, 51); syms.append((18, n - 20, 5, None))
        elif v == 0 and run >= 4: n = min(run, 19); syms.append((17, n - 4, 4, None))
        elif run >= 4: n = min(run, 5); syms.append((19, n - 4, 1, (prev[i] - v) % 17))
        else: n = 1; syms.append(((prev[i] - v) % 17, 0, 0, None))
        i += n
    freq = {}
    for s, _, _, z in syms:
        freq[s] = freq.get(s, 0) + 1
        if z is not None: freq[z] = freq.get(z, 0) + 1
    pl = code_lengths(freq, 20)
    pc = codes(pl)
    for l in pl: bw.put(l, 4)
    for s, x, xb, z in syms:
        bw.put(*pc[s]); bw.put(x, xb)
        if z is not None: bw.put(*pc[z])
    prev[first:last] = new[first:last]

def lzx_blocks(data, window_bits, plan, intel):
    """-> [(compressed frame, uncompressed length)]; plan: [(block type, bytes)], the last block takes the rest"""
    size, wsize = len(data), 1 << window_bits
    buf = bytearray(data)
    if intel:   # CALL targets: relative -> absolute, frame by frame, not in a frame's last 10 bytes
        for fs in range(0, size, 32768):
            fe, i = min(fs + 32768, size), fs
            while i < fe - 10:
                if buf[i] != 0xE8: i += 1; continue
                rel = struct.unpack_from("<i", buf, i + 1)[0]
                if -i <= rel < size - i: struct.pack_into("<i", buf, i + 1, rel + i)
                elif size - i <= rel < size: struct.pack_into("<i", buf, i + 1, rel - size)
                i += 5
    slots = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[window_bits]
    main_n = 256 + slots * 8
    main_prev, len_prev = [0] * main_n, [0] * 249
    R = [1, 1, 1]
    frames, bw, pos, table = [], Bits(), 0, {}
    bw.put(1 if intel else 0, 1)
    if intel: bw.put(size >> 16, 16); bw.put(size & 0xFFFF, 16)
    def end_frame():
        nonlocal bw
        bw.align()
        start = len(frames) * 32768
        frames.append((bytes(bw.out), min(32768, size - start)))
        bw = Bits()
    def index(p):
        if p + 3 <= size: table.setdefault(bytes(buf[p:p + 3]), []).append(p)
    blocks, at = [], 0
    for typ, n in plan:
        n = min(n, size - at)
        if n > 0: blocks.append((typ, at, at + n)); at += n
    if at < size: blocks.append((1, at, size))
    for typ, bs, be in blocks:
        if typ == 3:
            bw.put(3, 3); bw.put((be - bs) >> 8, 16); bw.put((be - bs) & 0xFF, 8)
            if bw.n == 0: bw.put(0, 16)   # 1 to 16 bits of padding
            bw.align()
            bw.out += struct.pack("<III", *R)
            while pos < be:
                take = min(be, (pos // 32768 + 1) * 32768) - pos
                bw.out += buf[pos:pos + take]
                for q in range(pos, pos + take): index(q)
                pos += take
                if pos % 32768 == 0 or pos == size: end_frame()
            if (be - bs) & 1: bw.out += b"\0"
            continue
        # tokens of this block: literals and matches that stop at frame and block ends
        toks, p = [], bs
        while p < be:
            limit = min(be, (p // 32768 + 1) * 32768) - p
            best_len, best_off = 0, 0
            for q in reversed(table.get(bytes(buf[p:p + 3]), [])[-16:]):
                if p - q > wsize - 3: break
                l = 0
                while l < min(limit, 257) and buf[q + l] == buf[p + l]: l += 1
                if l > best_len: best_len, best_off = l, p - q
            if best_len >= 3:
                toks.append((p, best_off, best_len))
                for q in range(p, p + best_len): index(q)
                p += best_len
            else:
                toks.append((p, 0, buf[p])); index(p); p += 1
        # symbols (the repeated offsets change as the decoder's do)
        syms, mf, lf = [], {}, {}
        for tp, off, l in toks:
            if not off: syms.append((tp, l, None)); mf[l] = mf.get(l, 0) + 1; continue
            if off == R[0]: slot, foot = 0, 0
            elif off == R[1]: slot, foot = 1, 0; R[0], R[1] = R[1], R[0]
            elif off == R[2]: slot, foot = 2, 0; R[0], R[2] = R[2], R[0]
            else:
                f = off + 2
                slot = max(s for s in range(slots) if BASE[s] <= f)
                foot = f - BASE[slot]
                R[2], R[1], R[0] = R[1], R[0], off
            hdr = min(l - 2, 7)
            m = 256 + slot * 8 + hdr
            mf[m] = mf.get(m, 0) + 1
            ls = l - 9 if hdr == 7 else None
            if ls is not None: lf[ls] = lf.get(ls, 0) + 1
            syms.append((tp, m, (slot, foot, ls, l)))
        main_new, len_new = code_lengths(mf, main_n), code_lengths(lf, 249)
        bw.put(typ, 3); bw.put((be - bs) >> 8, 16); bw.put((be - bs) & 0xFF, 8)
        if typ == 2:
            for _ in range(8): bw.put(3, 3)
        put_lengths(bw, main_prev, main_new, 0, 256)
        put_lengths(bw, main_prev, main_new, 256, main_n)
        put_lengths(bw, len_prev, len_new, 0, 249)
        mc, lc = codes(main_new), codes(len_new)
        for tp, m, match in syms:
            if tp != pos: raise SystemExit("lzx fixture: token out of place")
            bw.put(*mc[m])
            if match is None: pos += 1
            else:
                slot, foot, ls, l = match
                if ls is not None: bw.put(*lc[ls])
                e = EXTRA[slot]
                if slot > 2:
                    if typ == 1 or e < 3: bw.put(foot, e)
                    else: bw.put(foot >> 3, e - 3); bw.put(foot & 7, 3)   # the aligned tree: eight 3-bit codes in order
                pos += l
            if pos % 32768 == 0 or pos == size: end_frame()
    return frames

def e8_data():
    # the big file with x86 CALLs in it: relative targets inside the file, before it and far outside
    d = bytearray(big_data())
    for at, rel in ((100, 5000), (4000, -3990), (32760, 100), (32775, -100000), (70000, 0x7FFFFFF0), (70010, 29000), (99985, 4), (99995, 1)):
        d[at] = 0xE8; struct.pack_into("<i", d, at + 1, rel)
    return bytes(d)

out = sys.argv[1]
big = big_data()
open(os.path.join(out, "msi_mszip.cab"), "wb").write(cabinet([
    (1, [("f_big", big), ("f_empty", b""), ("f_text", b"Titania MSI test file\r\n"), ("f_dup", b"duplicated\r\n")]),
    (1, [("f_small", b"small file in the second folder\r\n")]),
]))
open(os.path.join(out, "msi_store.cab"), "wb").write(cabinet([(0, [("f_ext", b"from an external stored cabinet\r\n")])]))
open(os.path.join(out, "msi_shared.cab"), "wb").write(cabinet([(1, [("f_sa", big[:70000]), ("f_sb", None), ("f_sc", b"after the shared data\r\n")])]))
def clr(kind, version):
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, "a.dll")
        subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "make_clr.py"), f, kind, version], check=True)
        return open(f, "rb").read()
open(os.path.join(out, "msi_net.cab"), "wb").write(cabinet([(1, [("f_net4", clr("anycpu", "v4.0.30319")), ("f_net2", clr("anycpu", "v2.0.50727")),
                                                                ("f_net32", clr("x86", "v4.0.30319"))])]))
open(os.path.join(out, "msi_v2.cab"), "wb").write(cabinet([(1, [("f_text", b"Titania MSI test file, version 2\r\n")])]))
open(os.path.join(out, "msi_big.bin"), "wb").write(big)
# LZX: a 64 KiB window (older data is out of reach), three frames and a bit; one damaged copy
lzx = e8_data()
cab = cabinet([(0x1003, [("f_lzx_big", lzx), ("f_lzx_small", b"small file after the big one\r\n")])])
open(os.path.join(out, "msi_lzx.cab"), "wb").write(cab)
open(os.path.join(out, "msi_lzx.bin"), "wb").write(lzx)
# the same with the last data block cut short: the decoder must report it, not invent data
open(os.path.join(out, "msi_lzx_bad.cab"), "wb").write(cabinet([(0x1003, [("f_lzx_big", lzx), ("f_lzx_small", b"small file after the big one\r\n")])], True))
# the files of tests/msi.c's side-by-side assembly package, LZX too (a package installed from an LZX cabinet)
def asm_manifest(name, version, typ, files):
    return ('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="%s" name="%s" version="%s" '
            'processorArchitecture="x86" publicKeyToken="0123456789abcdef"/>%s</assembly>\r\n' % (typ, name, version, files)).encode()
open(os.path.join(out, "msi_asm.cab"), "wb").write(cabinet([(0x1003, [
    ("a_dll", b"assembly payload " * 40), ("a_man", asm_manifest("Titania.Msi.Assembly", "1.2.3.4", "win32", '<file name="ttasm.dll"/>')),
    ("u_dll", b"uplevel payload " * 40), ("u_man", asm_manifest("Titania.Msi.Uplevel", "2.0.0.0", "win32", '<file name="ttup.dll"/>')),
    ("p_pol", asm_manifest("policy.2.0.Titania.Msi.Uplevel", "2.0.0.0", "win32-policy", "")),
    ("n_dll", b"a .NET assembly would be here"), ("pr_dll", b"private payload"), ("pr_man", asm_manifest("Titania.Msi.Private", "1.0.0.0", "win32", "")),
    ("x_dll", b"an assembly row without names"),
])]))
