#!/usr/bin/env python3
"""Windows Installer fixtures for tests/msi_patch.c, written from scratch (an encoder independent of Titania's
msi.dll): compound files with substorages, MSI tables, transforms and summary information.
  msp_base.msi      product {6A1C3B52-...0101} 1.0.0: a.txt ("version 1") from the embedded base.cab
  msp_xform.mst     transform: Property PROPA updated, NEWPROP added, DELME deleted, ProductName changed; a new
                    table TtExtra (Key, Data binary) with one row whose data is a stream of the transform
  msp_wrongxf.mst   the same, validated against another product code
  msp_patch1.msp    patch {..A001} (removable, family TtFamily 1.0.1): T1 updates a.txt ("version 2"), adds b.txt in a
                    new component C2, PROPA=patched; #T1 adds the medium (#PCW_CAB_TT) and PatchPackage
  msp_patch2.msp    patch {..A002} (not removable, TtFamily 1.0.2): a.txt "version 3"; its cabinet has the same name
  msp_other.msp     patch {..A003} for another product
Usage: make_msp.py OUTDIR"""
import os, struct, sys

PRODUCT = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0101}"
OTHER = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0199}"
UPGRADE = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0A0A}"
PKGCODE = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0B0B}"
C1 = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0C01}"
C2 = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0C02}"
PATCH1 = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA001}"
PATCH2 = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA002}"
PATCH3 = "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA003}"

CLSID_PACKAGE = bytes.fromhex("84100c0000000000c000000000000046")
CLSID_TRANSFORM = bytes.fromhex("82100c0000000000c000000000000046")
CLSID_PATCH = bytes.fromhex("86100c0000000000c000000000000046")

# ---------------------------------------------------------------- compound files

FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD

class Stg:
    """a storage: name, clsid, children (Stg or (name, bytes))"""
    def __init__(self, name, clsid=b"\0" * 16, children=None):
        self.name, self.clsid, self.children = name, clsid, children or []

def cfb_key(name):
    return (len(name), name.upper())

def cfb(root):
    entries = []          # [name, type, data, clsid, left, right, child]
    def add(node):
        if isinstance(node, Stg):
            e = [node.name, 1, None, node.clsid, FREE, FREE, FREE]
        else:
            e = [node[0], 2, node[1], b"\0" * 16, FREE, FREE, FREE]
        entries.append(e)
        idx = len(entries) - 1
        if isinstance(node, Stg):
            kids = sorted(node.children, key=lambda c: cfb_key(c.name if isinstance(c, Stg) else c[0]))
            ids = [add(c) for c in kids]
            def tree(lo, hi):
                if lo >= hi: return FREE
                mid = (lo + hi) // 2
                entries[ids[mid]][4] = tree(lo, mid)
                entries[ids[mid]][5] = tree(mid + 1, hi)
                return ids[mid]
            entries[idx][6] = tree(0, len(ids))
        return idx
    root_name = root.name
    root.name = "Root Entry"
    add(root)
    root.name = root_name
    entries[0][1] = 5
    # data: big streams in sectors, small ones in the mini stream
    sectors = []            # 512-byte sectors after the header
    fat = []
    def alloc(data, kind=None):
        n = max(1, (len(data) + 511) // 512)
        first = len(sectors)
        for i in range(n):
            sectors.append(data[i * 512:(i + 1) * 512].ljust(512, b"\0"))
            fat.append(first + i + 1 if i + 1 < n else END)
        return first
    mini, minifat = b"", []
    starts = {}
    for i, e in enumerate(entries):
        if e[1] != 2: continue
        d = e[2]
        if len(d) >= 4096:
            starts[i] = alloc(d)
        elif d:
            n = (len(d) + 63) // 64
            first = len(mini) // 64
            mini += d.ljust(n * 64, b"\0")
            for k in range(n): minifat.append(first + k + 1 if k + 1 < n else END)
            starts[i] = first
        else:
            starts[i] = END
    mini_start = alloc(mini) if mini else END
    minifat_start = alloc(b"".join(struct.pack("<I", x) for x in minifat).ljust(512, b"\xff")) if minifat else END
    nminifat = 1 if minifat else 0
    assert len(minifat) <= 128
    dirdata = b""
    for i, e in enumerate(entries):
        name = e[0].encode("utf-16-le")
        assert len(name) <= 62
        start = mini_start if e[1] == 5 else starts.get(i, 0) if e[1] == 2 else 0
        size = len(mini) if e[1] == 5 else len(e[2]) if e[1] == 2 else 0
        dirdata += (name.ljust(64, b"\0") + struct.pack("<HBB", len(name) + 2, e[1], 1) +
                    struct.pack("<III", e[4], e[5], e[6]) + e[3] + b"\0" * 20 + struct.pack("<IQ", start if e[1] != 1 else 0, size))
    dirdata = dirdata.ljust(((len(dirdata) + 511) // 512) * 512, b"\0")
    # empty directory slots: type 0, siblings FREE
    dirdata = bytearray(dirdata)
    for off in range(len(entries) * 128, len(dirdata), 128):
        struct.pack_into("<III", dirdata, off + 68, FREE, FREE, FREE)
    dir_start = alloc(bytes(dirdata))
    # FAT sectors at the end
    nfat = 1
    while (len(sectors) + nfat) > nfat * 128: nfat += 1
    assert nfat <= 109
    fat_first = len(sectors)
    fat += [FATSECT] * nfat
    fat += [FREE] * (nfat * 128 - len(fat))
    for k in range(nfat):
        sectors.append(b"".join(struct.pack("<I", x) for x in fat[k * 128:(k + 1) * 128]))
    hdr = bytearray(512)
    hdr[0:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", hdr, 0x28, 0, nfat, dir_start, 0, 4096, minifat_start, nminifat, END, 0)
    for k in range(109):
        struct.pack_into("<I", hdr, 0x4C + k * 4, fat_first + k if k < nfat else FREE)
    return bytes(hdr) + b"".join(sectors)

# ---------------------------------------------------------------- MSI encoding

def mime(c):
    if "0" <= c <= "9": return ord(c) - 48
    if "A" <= c <= "Z": return ord(c) - 65 + 10
    if "a" <= c <= "z": return ord(c) - 97 + 36
    return 62 if c == "." else 63 if c == "_" else -1

def encode_name(name, table):
    out = "䡀" if table else ""
    i = 0
    while i < len(name):
        m = mime(name[i]) if ord(name[i]) < 0x80 else -1
        if m < 0:
            out += name[i]; i += 1; continue
        m2 = mime(name[i + 1]) if i + 1 < len(name) and ord(name[i + 1]) < 0x80 else -1
        if m2 >= 0:
            out += chr(0x3800 + m + (m2 << 6)); i += 2
        else:
            out += chr(0x4800 + m); i += 1
    return out

VALID, LOC, SHORT, STRING, NULLABLE, KEY = 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000
def s(n, key=False, null=False): return VALID | STRING | SHORT | n | (KEY if key else 0) | (NULLABLE if null else 0)
def i2(key=False, null=False): return VALID | SHORT | 2 | (KEY if key else 0) | (NULLABLE if null else 0)
def i4(null=False): return VALID | 4 | (NULLABLE if null else 0)
def binary(null=True): return VALID | STRING | (NULLABLE if null else 0)
def is_binary(t): return (t & ~NULLABLE) == (VALID | STRING)
def is_string(t): return bool(t & STRING)

class Pool:
    def __init__(self):
        self.strings, self.ids, self.refs = [""], {}, [0]
    def id(self, v):
        if v is None or v == "": return 0
        if v not in self.ids:
            self.ids[v] = len(self.strings); self.strings.append(v); self.refs.append(0)
        self.refs[self.ids[v]] += 1
        return self.ids[v]
    def streams(self):
        pool = struct.pack("<I", 1252)
        data = b""
        for i in range(1, len(self.strings)):
            e = self.strings[i].encode("cp1252")
            pool += struct.pack("<HH", len(e), self.refs[i])
            data += e
        return [(encode_name("_StringPool", True), pool), (encode_name("_StringData", True), data)]

def field(t, v, pool):
    if is_binary(t): return struct.pack("<H", 0 if v is None else 0x8001)
    if is_string(t): return struct.pack("<H", pool.id(v))
    if (t & 0xFF) <= 2: return struct.pack("<H", 0 if v is None else (v + 0x8000) & 0xFFFF)
    return struct.pack("<I", 0 if v is None else (v + 0x80000000) & 0xFFFFFFFF)

def database(tables, streams):
    """tables: {name: (cols [(name, type)], rows)}; streams: [(name, bytes)] (decoded names) -> root children"""
    pool = Pool()
    out = []
    names = list(tables)
    out.append((encode_name("_Tables", True), b"".join(struct.pack("<H", pool.id(n)) for n in names)))
    crow = [(n, k + 1, c[0], c[1]) for n in names for k, c in enumerate(tables[n][0])]
    cdata = b"".join(struct.pack("<H", pool.id(r[0])) for r in crow) + b"".join(struct.pack("<H", r[1] + 0x8000) for r in crow)
    cdata += b"".join(struct.pack("<H", pool.id(r[2])) for r in crow) + b"".join(struct.pack("<H", r[3] + 0x8000) for r in crow)
    out.append((encode_name("_Columns", True), cdata))
    for n in names:
        cols, rows = tables[n]
        if not rows: continue
        data = b""
        for ci, (cn, ct) in enumerate(cols):
            for r in rows: data += field(ct, r[ci], pool)
        out.append((encode_name(n, True), data))
    out += pool.streams()
    for name, data in streams: out.append((encode_name(name, False), data))
    return out

def transform(tables, ops, streams=()):
    """ops: [(table, mask, [values of the present columns])]; tables: the column definitions of every table the
    ops name (as the target database has them after _Tables/_Columns)."""
    pool = Pool()
    data = {}
    for t, mask, vals in ops:
        cols = tables[t]
        present = []
        if mask & 1:
            present = list(range(mask >> 8))
        else:
            present = [i for i, (_, ct) in enumerate(cols) if ct & KEY or (i < 16 and mask >> i & 1)]
        assert len(present) == len(vals), (t, mask, vals)
        rec = struct.pack("<H", mask)
        for i, v in zip(present, vals): rec += field(cols[i][1], v, pool)
        data[t] = data.get(t, b"") + rec
    out = [(encode_name(t, True), d) for t, d in data.items()]
    out += pool.streams()
    for name, d in streams: out.append((encode_name(name, False), d))
    return out

def suminfo(props):
    """props: {pid: value} (str -> VT_LPSTR, int -> VT_I4; pid 1 -> VT_I2)"""
    body = b""
    offs = []
    for pid, v in sorted(props.items()):
        offs.append((pid, 8 + 8 * len(props) + len(body)))
        if pid == 1: p = struct.pack("<IH", 2, v).ljust(8, b"\0")
        elif isinstance(v, int): p = struct.pack("<Ii", 3, v)
        else:
            e = v.encode("cp1252") + b"\0"
            p = struct.pack("<II", 30, len(e)) + e
            p = p.ljust((len(p) + 3) // 4 * 4, b"\0")
        body += p
    sec = b"".join(struct.pack("<II", pid, o) for pid, o in offs) + body
    sec = struct.pack("<II", 8 + len(sec), len(props)) + sec
    hdr = struct.pack("<HHI", 0xFFFE, 0, 0x20A) + b"\0" * 16 + struct.pack("<I", 1)
    hdr += bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9") + struct.pack("<I", 48)
    return hdr + sec

def stored_cab(files):
    """a cabinet with one stored folder: [(name, bytes)]"""
    hdr_files = b""
    off = 0
    for name, d in files:
        hdr_files += struct.pack("<IIHHHH", len(d), off, 0, 0x5A21, 0x6000, 0x20) + name.encode() + b"\0"
        off += len(d)
    blob = b"".join(d for _, d in files)
    data_off = 36 + 8 + len(hdr_files)
    blocks = b""
    for i in range(0, max(1, len(blob)), 32768):
        chunk = blob[i:i + 32768]
        blocks += struct.pack("<IHH", 0, len(chunk), len(chunk)) + chunk
    nblocks = max(1, (len(blob) + 32767) // 32768)
    size = data_off + len(blocks)
    hdr = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, size, 0, 36 + 8, 0, 3, 1, 1, len(files), 0, 0x1234, 0)
    return hdr + struct.pack("<IHH", data_off, nblocks, 0) + hdr_files + blocks

# ---------------------------------------------------------------- the fixtures

SCHEMA = {
    "Property": [("Property", s(72, True)), ("Value", s(0) | LOC)],
    "Directory": [("Directory", s(72, True)), ("Directory_Parent", s(72, null=True)), ("DefaultDir", s(255) | LOC)],
    "Component": [("Component", s(72, True)), ("ComponentId", s(38, null=True)), ("Directory_", s(72)), ("Attributes", i2()),
                  ("Condition", s(255, null=True)), ("KeyPath", s(72, null=True))],
    "Feature": [("Feature", s(38, True)), ("Feature_Parent", s(38, null=True)), ("Title", s(64, null=True) | LOC),
                ("Description", s(255, null=True) | LOC), ("Display", i2(null=True)), ("Level", i2()), ("Directory_", s(72, null=True)),
                ("Attributes", i2())],
    "FeatureComponents": [("Feature_", s(38, True)), ("Component_", s(72, True))],
    "File": [("File", s(72, True)), ("Component_", s(72)), ("FileName", s(255) | LOC), ("FileSize", i4()), ("Version", s(72, null=True)),
             ("Language", s(20, null=True)), ("Attributes", i2(null=True)), ("Sequence", i2())],
    "Media": [("DiskId", i2(True)), ("LastSequence", i2()), ("DiskPrompt", s(64, null=True) | LOC), ("Cabinet", s(255, null=True)),
              ("VolumeLabel", s(32, null=True)), ("Source", s(72, null=True))],
    "InstallExecuteSequence": [("Action", s(72, True)), ("Condition", s(255, null=True)), ("Sequence", i2(null=True))],
    "Binary": [("Name", s(72, True)), ("Data", binary(False))],
}
ACTIONS = [("CostInitialize", 800), ("FileCost", 900), ("CostFinalize", 1000), ("InstallValidate", 1400), ("InstallInitialize", 1500),
           ("ProcessComponents", 1600), ("RemoveFiles", 3500), ("InstallFiles", 4000), ("RegisterProduct", 6100),
           ("PublishFeatures", 6300), ("PublishProduct", 6400), ("InstallFinalize", 6600)]

def base_msi():
    rows = {
        "Property": [("ProductCode", PRODUCT), ("ProductName", "Titania Patch Test"), ("ProductVersion", "1.0.0"), ("Manufacturer", "Titania"),
                     ("ProductLanguage", "1033"), ("UpgradeCode", UPGRADE), ("ALLUSERS", "1"), ("PROPA", "base"), ("DELME", "x")],
        "Directory": [("TARGETDIR", None, "SourceDir"), ("ProgramFilesFolder", "TARGETDIR", "."), ("INSTALLDIR", "ProgramFilesFolder", "TTPATCH|Titania Patch Test")],
        "Component": [("C1", C1, "INSTALLDIR", 0, None, "a.txt")],
        "Feature": [("Main", None, "Main", None, 1, 1, None, 0)],
        "FeatureComponents": [("Main", "C1")],
        "File": [("a.txt", "C1", "a.txt", 11, None, None, 0, 1)],
        "Media": [(1, 1, None, "#base.cab", None, None)],
        "InstallExecuteSequence": [(a, None, n) for a, n in ACTIONS],
        "Binary": [],
    }
    tables = {n: (SCHEMA[n], rows[n]) for n in SCHEMA}
    si = suminfo({1: 1252, 2: "Installation Database", 7: ";1033", 9: PKGCODE, 14: 200, 15: 2})
    return cfb(Stg("", CLSID_PACKAGE, database(tables, [("base.cab", stored_cab([("a.txt", b"version 1\r\n")]))]) +
                   [("\x05SummaryInformation", si)]))

def xform_suminfo(code, flags, conds=0):
    return suminfo({1: 1252, 7: ";1033", 8: ";1033", 9: "%s1.0.0;%s1.0.0;%s" % (code, PRODUCT, UPGRADE), 16: flags | conds << 16})

EXTRA = [("Key", s(72, True)), ("Data", binary())]
def customization(code):
    tabs = dict(SCHEMA, TtExtra=EXTRA,
                _Tables=[("Name", s(64, True))],
                _Columns=[("Table", s(64, True)), ("Number", i2(True)), ("Name", s(64)), ("Type", i2())])
    ops = [("_Tables", 0x0101, ["TtExtra"]),
           ("_Columns", 0x0401, ["TtExtra", None, "Key", s(72, True)]),
           ("_Columns", 0x0401, ["TtExtra", None, "Data", binary()]),
           ("Property", 0x0002, ["PROPA", "transformed"]),
           ("Property", 0x0002, ["ProductName", "Titania Patch Test (transformed)"]),
           ("Property", 0x0201, ["NEWPROP", "1"]),
           ("Property", 0x0000, ["DELME"]),
           ("TtExtra", 0x0201, ["k1", 1])]
    st = transform(tabs, ops, [("TtExtra.k1", b"binary data")])
    return cfb(Stg("", CLSID_TRANSFORM, st + [("\x05SummaryInformation", xform_suminfo(code, 0x0002))]))

PATCH_TABLES = {
    "MsiPatchMetadata": [("Company", s(72, True, True)), ("Property", s(72, True)), ("Value", s(0))],
    "MsiPatchSequence": [("PatchFamily", s(72, True)), ("ProductCode", s(38, True, True)), ("Sequence", s(72)), ("Attributes", i2(null=True))],
}
def patch(code, target, removable, seq, text, add_b):
    tabs = dict(SCHEMA, PatchPackage=[("PatchId", s(38, True)), ("Media_", i2())],
                _Tables=[("Name", s(64, True))],
                _Columns=[("Table", s(64, True)), ("Number", i2(True)), ("Name", s(64)), ("Type", i2())])
    # T1: the files and properties; a.txt's size and sequence (its bits: 3 and 7)
    ops = [("File", 0x0088, ["a.txt", len(text), 2]), ("Property", 0x0002, ["PROPA", "patched"])]
    cab = [("a.txt", text)]
    if add_b:
        ops += [("File", 0x0801, ["b.txt", "C2", "b.txt", 20, None, None, 0, 3]),
                ("Component", 0x0601, ["C2", C2, "INSTALLDIR", 0, None, "b.txt"]),
                ("FeatureComponents", 0x0201, ["Main", "C2"])]
        cab.append(("b.txt", b"added by the patch\r\n"))
    t1 = transform(tabs, ops)
    # #T1: the medium, PatchPackage
    ops2 = [("Media", 0x0601, [2, 3, None, "#PCW_CAB_TT", None, "PATCHMedia"]),
            ("Property", 0x0201, ["PATCHNEWPACKAGECODE", code]),
            ("_Tables", 0x0101, ["PatchPackage"]),
            ("_Columns", 0x0401, ["PatchPackage", None, "PatchId", s(38, True)]),
            ("_Columns", 0x0401, ["PatchPackage", None, "Media_", i2()]),
            ("PatchPackage", 0x0201, [code, 2])]
    t2 = transform(tabs, ops2)
    flags = 0x0002 | 0x0020 | 0x0100     # product, update version, new = base version
    meta = [(None, "AllowRemoval", "1" if removable else "0"), (None, "DisplayName", "Titania test patch " + seq)]
    db = database({"MsiPatchMetadata": (PATCH_TABLES["MsiPatchMetadata"], meta),
                   "MsiPatchSequence": (PATCH_TABLES["MsiPatchSequence"], [("TtFamily", target, seq, None)])},
                  [("PCW_CAB_TT", stored_cab(cab))])
    si = suminfo({1: 1252, 2: "Patch", 3: "Titania test patch", 5: "Installer,Patching,PCP", 7: target, 8: ":T1;:#T1", 9: code, 15: 1})
    return cfb(Stg("", CLSID_PATCH, db + [("\x05SummaryInformation", si),
               Stg("T1", CLSID_TRANSFORM, t1 + [("\x05SummaryInformation", xform_suminfo(target, flags))]),
               Stg("#T1", CLSID_TRANSFORM, t2 + [("\x05SummaryInformation", xform_suminfo(target, flags))])]))

out = sys.argv[1]
def write(name, data):
    with open(os.path.join(out, name), "wb") as f: f.write(data)
write("msp_base.msi", base_msi())
write("msp_xform.mst", customization(PRODUCT))
write("msp_wrongxf.mst", customization(OTHER))
write("msp_patch1.msp", patch(PATCH1, PRODUCT, True, "1.0.1", b"version 2\r\n", True))
write("msp_patch2.msp", patch(PATCH2, PRODUCT, False, "1.0.2", b"version 3\r\n", False))
write("msp_other.msp", patch(PATCH3, OTHER, True, "1.0.1", b"version 2\r\n", True))
