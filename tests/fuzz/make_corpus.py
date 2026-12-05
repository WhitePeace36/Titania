#!/usr/bin/env python3
"""Seed corpora for the parser harnesses (tests/fuzz/*_fuzz.cpp): writes OUTDIR/<harness>/ with small valid
inputs. tests/fuzz/corpus/ holds its output as committed (run it again to refresh it); the harnesses whose
seeds come from Titania's own writers (lnk, msi_db, cmsg) are seeded by the harness itself
(FUZZ_WRITE_SEEDS=DIR, see tests/fuzz/run_fuzz.sh). Needs Python, plus x86_64-w64-mingw32-gcc/windres
and openssl for the PE and Authenticode seeds (skipped without them).
Usage: make_corpus.py OUTDIR"""
import os, re, shutil, struct, subprocess, sys, tempfile, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
out = sys.argv[1]


def put(name, fn, data):
    d = os.path.join(out, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, fn), "wb") as f:
        f.write(data)


def run(*a, **kw):
    return subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)


tmp = tempfile.mkdtemp()
try:
    # ---- cabinets (tests/make_cab.py: stored, MSZIP, LZX) and LZX frames taken from them
    run(sys.executable, "-I", os.path.join(TESTS, "make_cab.py"), tmp)
    for c in ("msi_store.cab", "msi_v2.cab", "msi_asm.cab", "msi_net.cab", "msi_lzx.cab"):
        put("cab", c, open(os.path.join(tmp, c), "rb").read())
    for c in ("msi_asm.cab", "msi_lzx.cab"):
        d = open(os.path.join(tmp, c), "rb").read()
        nfolders, flags = struct.unpack_from("<H", d, 26)[0], struct.unpack_from("<H", d, 30)[0]
        off = 36 + (4 + struct.unpack_from("<H", d, 36)[0] if flags & 4 else 0)
        for i in range(nfolders):
            data_off, ndata, comp = struct.unpack_from("<IHH", d, off + 8 * i)
            if comp & 0xF != 3:
                continue
            seed, p = bytes([((comp >> 8) & 0x1F) - 15]), data_off
            for _ in range(ndata):
                clen, ulen = struct.unpack_from("<HH", d, p + 4)
                seed += struct.pack("<HH", clen, ulen) + d[p + 8:p + 8 + clen]
                p += 8 + clen
            put("lzx", c.replace(".cab", "_%d" % i), seed)

    # ---- Windows Installer SQL
    for i, q in enumerate([
        "SELECT * FROM `Property` WHERE `Property` = 'ProductName'",
        "SELECT `File`, `FileSize` FROM `File` WHERE `FileSize` > 100 ORDER BY `Sequence`",
        "SELECT DISTINCT `Component_` FROM `File`, `Property` WHERE `File`.`File` = `Property`.`Value`",
        "INSERT INTO `Property` (`Property`, `Value`) VALUES (?, 'v') TEMPORARY\nSELECT * FROM `Property`",
        "UPDATE `File` SET `FileSize` = 5, `Component_` = ? WHERE `File` = 'a.dll'\nDELETE FROM `File` WHERE `Sequence` < 2",
        "CREATE TABLE `T` (`A` SHORT NOT NULL, `B` CHAR(10), `C` LONG PRIMARY KEY `A`)\nALTER TABLE `T` ADD `D` INT\nDROP TABLE `T`",
        "SELECT * FROM `_Tables`\nSELECT * FROM `_Columns`\nSELECT * FROM `_Streams`",
        "SELECT * FROM `File` WHERE `File` = ? AND (`Sequence` = 1 OR `Sequence` <> 2) AND `Component_` IS NOT NULL",
    ]):
        put("msi_sql", "q%d" % i, q.encode())

    # ---- INF files
    inf = (b"[Version]\r\nSignature=\"$Chicago$\"\r\nClass=Fuzz\r\nProvider=%Prov%\r\n\r\n"
           b"[DefaultInstall]\r\nCopyFiles=Files ; a comment\r\nAddReg=Reg\r\n\r\n"
           b"[Files]\r\na.dll,,,0x10\r\n\"b c.txt\" , \"x\"\"y\" , \\\r\n  continued\r\n\r\n"
           b"[Reg]\r\nHKLM,Software\\Fuzz,Value,0x10001,1,2,3\r\nHKLM,Software\\Fuzz,Multi,0x10000,\"a\",\"b\"\r\n"
           b"HKLM,Software\\Fuzz,Bin,1,de,ad,be,ef\r\n\r\n"
           b"[Strings]\r\nProv=\"Titania %10% %%\"\r\nkey=1\r\n")
    put("inf", "win4.inf", inf)
    put("inf", "utf16.inf", b"\xff\xfe" + inf.decode().encode("utf-16-le"))
    put("inf", "utf8.inf", b"\xef\xbb\xbf" + inf.replace(b"Fuzz", "Füzz".encode()))
    put("inf", "oldnt.inf", b"[Version]\nSignature=$Windows NT$\n[Sec]\nkey = 12, -5, 0x7fffffff, \"str\"\n[Sec2]\n\"quoted key\"=;\n")

    # ---- RTF
    put("rtf", "basic.rtf", rb"{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fswiss Arial;}{\f1\fcharset128 MS Gothic;}}"
        rb"{\colortbl;\red255\green0\blue0;}\pard\qc\li720\fi-360\sb120\sa60\sl240\slmult1\tx1440\tx2880"
        rb"\b bold\b0 \i\ul it\ul0\i0 \cf1 red\cf0 \f1\'82\'a0\f0 \u8364?\uc0\u8364 \line\tab x\par"
        rb"{\field{\*\fldinst HYPERLINK \"http://x\"}{\fldrslt link}}\par{\pntext 1.\tab}{\*\pn\pnlvlbody\pndec}item\par"
        rb"\trowd\cellx1000\cellx2000 a\cell b\cell\row{\*\unknown skipped}{\pict\bin3 abc}\sub s\super t\nosupersub\fs40 big}")
    put("rtf", "nested.rtf", rb"{\rtf1{\*\generator x;}{{{{\b{\i deep}}}}}\par\pard\plain\v hidden\v0\strike s\caps c\lang1031 g}")

    # ---- registry: a snapshot, a NUL, a change log
    put("registry", "hive", b"TITANIA REGISTRY 1 7\n\n[Software\\\\Fuzz] 132000000000000000\n"
        b"\"Str\"=sz:\"a\\\"b\\\\c\\nd\\x01\"\n\"Exp\"=expand:\"%PATH%\"\n\"D\"=dword:0000002a\n\"\"=hex(3):00ff10\n"
        b"\n[Software\\\\Fuzz\\\\Sub [x]] 1\n\0"
        b"TITANIA REGLOG 1 7 boot\nC 0 5 \"Software\\\\New\"\nS 6 \"Software\\\\New\" \"v\"=sz:\"x\"\n"
        b"V 7 \"Software\\\\Fuzz\" \"D\"\nR 8 \"Software\\\\New\" \"Renamed\"\nX 9 \"Software\\\\Fuzz\\\\Sub [x]\"\n"
        b"D 10 \"Software\\\\Renamed\"\nC 1 11 \"Volatile\\\\K\"\n")

    # ---- images (wic_fuzz: byte 0 picks PNG 0, BMP 1, GIF 2, ICO 3, TIFF 4, DDS 5, DIB 6, PNG->BGRA 7)
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)

    def png(w, h, ctype, depth, rows, extra=b"", interlace=0):
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, ctype, 0, 0, interlace)) + extra +
                chunk(b"IDAT", zlib.compress(b"".join(b"\0" + r for r in rows))) + chunk(b"IEND", b""))
    rgba = png(4, 3, 6, 8, [bytes(range(y * 16, y * 16 + 16)) for y in range(3)])
    pal = png(5, 2, 3, 4, [b"\x01\x23\x40"] * 2, chunk(b"PLTE", b"\xff\0\0\0\xff\0\0\0\xff\x10\x20\x30\x40\x50\x60") + chunk(b"tRNS", b"\x00\x80"))
    gray16 = png(3, 3, 0, 16, [b"\x12\x34" * 3] * 3, chunk(b"pHYs", struct.pack(">IIB", 3780, 3780, 1)) + chunk(b"gAMA", struct.pack(">I", 45455)))
    put("wic", "png_rgba", b"\0" + rgba)
    put("wic", "png_pal", b"\0" + pal)
    put("wic", "png_gray16", b"\0" + gray16)
    put("wic", "png_bgra", b"\7" + pal)
    bih = lambda w, h, bpp, comp=0, ncol=0, size=0: struct.pack("<IiiHHIIiiII", 40, w, h, 1, bpp, comp, size, 2835, 2835, ncol, 0)
    bmp24 = bih(3, 2, 24) + (b"\x01\x02\x03" * 3 + b"\0\0\0") * 2
    bmp8 = bih(4, -2, 8, 0, 2) + b"\0\0\xff\0\xff\0\0\0" + b"\0\1\1\0" * 2
    rle8 = bih(4, 2, 8, 1, 2, 12) + b"\0\0\xff\0\xff\0\0\0" + b"\x04\x01\x00\x00\x02\x00\x02\x01\x00\x01\x00\x01"[:12]
    bf = lambda b: b"BM" + struct.pack("<IHHI", 14 + len(b), 0, 0, 14 + 40 + (8 if b[14:16] == b"\x08\0" else 0)) + b
    put("wic", "bmp24", b"\1" + bf(bmp24))
    put("wic", "bmp8_topdown", b"\1" + bf(bmp8))
    put("wic", "bmp_rle8", b"\1" + bf(rle8))
    put("wic", "dib32", b"\6" + bih(2, 2, 32) + b"\x10\x20\x30\x40" * 4)
    # GIF: 2 frames, global and local palettes, a graphic control extension, a comment, NETSCAPE loop, interlace
    def lzw_raw(px, bits):   # codes without compression: a clear code before the table fills
        clear, end, size = 1 << bits, (1 << bits) + 1, bits + 1
        codes, n = [clear], 0
        for p in px:
            codes.append(p); n += 1
            if n == (1 << size) - (1 << bits) - 3:
                codes.append(clear); n = 0
        codes.append(end)
        acc = nb = 0; o = bytearray()
        for c in codes:
            acc |= c << nb; nb += size
            while nb >= 8:
                o.append(acc & 255); acc >>= 8; nb -= 8
        if nb: o.append(acc & 255)
        return bytes([bits]) + b"".join(bytes([len(o[i:i + 255])]) + bytes(o[i:i + 255]) for i in range(0, len(o), 255)) + b"\0"
    gif = (b"GIF89a" + struct.pack("<HHBBB", 4, 4, 0xF1, 0, 0) + b"\0\0\0\xff\xff\xff\xff\0\0\0\xff\0" +
           b"\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\0" + b"\x21\xfe\x04fuzz\0" +
           b"\x21\xf9\x04\x09\x0a\x00\x01\0" + b"\x2c" + struct.pack("<HHHHB", 0, 0, 4, 4, 0) + lzw_raw([0, 1, 2, 3] * 4, 2) +
           b"\x2c" + struct.pack("<HHHHB", 1, 1, 2, 2, 0xC0) + b"\0\0\xff\xff\0\0" + lzw_raw([1, 0, 0, 1], 2) + b"\x3b")
    put("wic", "gif_anim", b"\2" + gif)
    # ICO: a 32-bit DIB entry and a PNG entry
    dib = bih(2, 4, 32) + b"\x01\x02\x03\xff" * 4 + b"\0\0\0\0" * 2
    ents = [(2, 2, dib), (4, 3, rgba)]
    ico = struct.pack("<HHH", 0, 1, len(ents)); off = 6 + 16 * len(ents); body = b""
    for w, h, d in ents:
        ico += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(d), off + len(body)); body += d
    put("wic", "ico", b"\3" + ico + body)
    # TIFF: little-endian RGB strips (PackBits), a palette image, big-endian gray LZW-free, predictor tag
    def tiff(le, w, h, entries, data):
        e = "<" if le else ">"
        ifd_off = 8; n = len(entries)
        data_off = ifd_off + 2 + 12 * n + 4
        extra = b""; out_entries = b""
        for tag, typ, vals in sorted(entries):
            size = {1: 1, 3: 2, 4: 4, 5: 8}[typ]
            payload = b"".join(struct.pack(e + {1: "B", 3: "H", 4: "I", 5: "II"}[typ], *(v if typ == 5 else (v,))) for v in vals)
            if tag == 273:   # StripOffsets: where data goes (after the extra block, patched below)
                payload = None
            if payload is not None and len(payload) <= 4:
                out_entries += struct.pack(e + "HHI", tag, typ, len(vals)) + payload.ljust(4, b"\0")
            elif payload is None:
                out_entries += struct.pack(e + "HHI", tag, typ, len(vals)) + b"SOFF"
            else:
                out_entries += struct.pack(e + "HHI", tag, typ, len(vals)) + struct.pack(e + "I", data_off + len(extra)); extra += payload
        so = data_off + len(extra)
        out_entries = out_entries.replace(b"SOFF", struct.pack(e + "I", so))
        return (b"II*\0" if le else b"MM\0*") + struct.pack(e + "I", ifd_off) + struct.pack(e + "H", n) + out_entries + b"\0\0\0\0" + extra + data
    rgb = bytes(range(2 * 2 * 3))
    put("wic", "tiff_rgb", b"\4" + tiff(True, 2, 2, [(256, 3, [2]), (257, 3, [2]), (258, 3, [8, 8, 8]), (259, 3, [1]), (262, 3, [2]),
                                                    (273, 4, [0]), (277, 3, [3]), (278, 3, [2]), (279, 4, [len(rgb)]), (282, 5, [(72, 1)]),
                                                    (283, 5, [(72, 1)]), (296, 3, [2]), (305, 1, [ord(c) for c in "fuzz\0"])], rgb))
    pb = b"\x02\x01\x02\x03\xfe\x07"   # PackBits: 3 literal bytes, then 3 x 0x07
    put("wic", "tiff_packbits_gray", b"\4" + tiff(False, 3, 2, [(256, 3, [3]), (257, 3, [2]), (258, 3, [8]), (259, 3, [32773]), (262, 3, [1]),
                                                              (273, 4, [0]), (278, 3, [2]), (279, 4, [len(pb)]), (317, 3, [2])], pb))
    put("wic", "tiff_palette", b"\4" + tiff(True, 2, 1, [(256, 3, [2]), (257, 3, [1]), (258, 3, [4]), (259, 3, [1]), (262, 3, [3]),
                                                        (273, 4, [0]), (279, 4, [1]), (320, 3, [i * 1365 for i in range(48)])], b"\x1f"))
    # DDS: DXT1 4x4 with a mip, an uncompressed 32-bit RGBA, a DX10 header array
    def dds(w, h, flags, pf, caps, data, mips=0, dx10=b""):
        return (b"DDS " + struct.pack("<IIIIIII", 124, flags, h, w, 0, 0, mips) + b"\0" * 44 + pf +
                struct.pack("<IIIII", caps, 0, 0, 0, 0) + dx10 + data)
    pf_fourcc = lambda cc: struct.pack("<II", 32, 4) + cc + b"\0" * 20
    pf_rgba = struct.pack("<IIIIIIII", 32, 0x41, 0, 32, 0xff0000, 0xff00, 0xff, 0xff000000)
    put("wic", "dds_dxt1", b"\5" + dds(4, 4, 0x2100F, pf_fourcc(b"DXT1"), 0x401008, b"\xff\xff\0\0\x55\xaa\x55\xaa" * 2, 2))
    put("wic", "dds_dxt5", b"\5" + dds(4, 4, 0x1007, pf_fourcc(b"DXT5"), 0x1000, b"\xff\x00\x01\x23\x45\x67\x89\xab\xff\xff\0\0\x55\xaa\x55\xaa"))
    put("wic", "dds_rgba", b"\5" + dds(2, 2, 0x100F, pf_rgba, 0x1000, bytes(range(16))))
    put("wic", "dds_dx10_array", b"\5" + dds(4, 4, 0x1007, pf_fourcc(b"DX10"), 0x1000, b"\x12" * 32, 0,
                                             struct.pack("<IIIII", 71, 3, 0, 2, 0)))

    # ---- metafiles
    def wrec(fn, *words):
        return struct.pack("<IH", 3 + len(words), fn) + b"".join(struct.pack("<h" if w < 0 else "<H", w) for w in words)
    recs = (wrec(0x0102, 1) + wrec(0x020C, 100, 100) + wrec(0x020B, 0, 0) + wrec(0x02FA, 0, 1, 0, 0xff, 0) + wrec(0x012D, 0) +
            wrec(0x02FC, 0, 0xff00, 0) + wrec(0x012D, 1) + wrec(0x0324, 3, 0, 0, 50, 0, 25, 40) + wrec(0x0325, 2, 0, 0, 10, 10) +
            wrec(0x041B, 60, 60, 10, 10) + wrec(0x0418, 70, 70, 20, 20) + wrec(0x0538, 2, 2, 2, 0, 0, 5, 0, 0, 5, 9, 9, 9, 0, 0, 9) +
            wrec(0x0521, 4, 0x6966, 0x7a7a, 5, 5) + wrec(0x0A32, 5, 5, 0, 3, 0x6966, 0x007a, 1, 2, 3) + wrec(0x01F0, 0) +
            wrec(0x0F43, 0xCC, 0x0020, 0, 0, 2, 2, 0, 0, 2, 2, *struct.unpack("<20H", bih(2, 2, 32)), *([0x1234] * 8)) + wrec(0x0000))
    hdr = struct.pack("<HHHIHIH", 1, 9, 0x300, 9 + len(recs) // 2, 2, 20, 0)
    put("metafile", "wmf", hdr + recs)
    place = struct.pack("<IHhhhhHI", 0x9AC6CDD7, 0, 0, 0, 100, 100, 1440, 0)
    put("metafile", "wmf_placeable", place + struct.pack("<H", 0) + hdr + recs)
    def erec(t, payload):
        return struct.pack("<II", t, 8 + len(payload)) + payload
    desc = "app\0pic\0\0".encode("utf-16-le")
    body = (erec(18, struct.pack("<I", 1)) + erec(37, struct.pack("<I", 0x80000005)) + erec(38, struct.pack("<IIiiI", 1, 0, 1, 0, 0xff)) +
            erec(37, struct.pack("<I", 1)) + erec(3, struct.pack("<iiiiI", 0, 0, 9, 9, 3) + struct.pack("<6i", 0, 0, 9, 0, 0, 9)) +
            erec(8, struct.pack("<iiiiII", 0, 0, 9, 9, 2, 6) + struct.pack("<II", 3, 3) + struct.pack("<12i", 0, 0, 5, 0, 0, 5, 1, 1, 6, 1, 1, 6)) +
            erec(35, struct.pack("<6f", 1, 0, 0, 1, 2, 3)) + erec(36, struct.pack("<6fI", 1, 0, 0, 1, 0, 0, 1)) +
            erec(84, struct.pack("<iiiiIff", 0, 0, 9, 9, 1, 1, 1) + struct.pack("<iiIIIiiii", 1, 1, 3, 76, 0, 0, 0, 0, 0) + struct.pack("<I", 88) +
                 "abc\0".encode("utf-16-le") + struct.pack("<3i", 4, 4, 4)) +
            erec(81, struct.pack("<iiiiiiiiIIIIIiiii", 0, 0, 9, 9, 0, 0, 0, 0, 80, 40, 120, 16, 0, 0, 2, 2, 0) + bih(2, 2, 32) + b"\x55" * 16) +
            erec(14, struct.pack("<III", 1, 16, 20) + b"\x10\x20\x30\0"))
    total = 108 + len(desc) + len(body)
    head = (struct.pack("<II4i4iIIIIHHIII2i2iI", 1, 108, 0, 0, 9, 9, 0, 0, 254, 254, 0x464D4520, 0x10000, total, 12, 4, 0,
                        len(desc) // 2, 108, 1, 1920, 1080, 508, 286, 0) + b"\0" * 8)
    put("metafile", "emf", head[:108] + desc + body)

    # ---- ASN.1 (asn1_fuzz: byte 0 = coder table index, byte 1 = flags); certificates from tests/crypt32_fixtures.h
    fx = open(os.path.join(TESTS, "crypt32_fixtures.h")).read()
    def fixture(name):
        m = re.search(r"%s\[\d+\] = \{([^}]*)\}" % name, fx)
        return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(1)))
    def tlv(d, o):   # (tag, header length, content length)
        t, l = d[o], d[o + 1]
        if l < 0x80:
            return t, 2, l
        n = l & 0x7f
        return t, 2 + n, int.from_bytes(d[o + 2:o + 2 + n], "big")
    def children(d, o):
        t, h, l = tlv(d, o); p, end, out_ = o + h, o + h + l, []
        while p < end:
            _, ch, cl = tlv(d, p); out_.append(d[p:p + ch + cl]); p += ch + cl
        return out_
    ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 17, 19, 20, 22, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
           42, 43, 44, 46, 47, 48, 51, 54, 55, 56, 57, 72, 73, 74, 82, 500, 501]   # src/crypt_asn1.cpp coders[] order
    sel = lambda i: bytes([ids.index(i), 0])
    leaf, crl = fixture("fx_leaf_der"), fixture("fx_inter_crl")
    tbs = children(leaf, 0)[0]
    tf = children(tbs, 0)
    issuer, spki = tf[3], tf[6]
    exts = children(tf[7], 0)[0] if len(tf) > 7 else b""
    put("asn1", "cert", sel(1) + leaf)
    put("asn1", "cert_info", sel(2) + tbs)
    put("asn1", "crl", sel(3) + children(crl, 0)[0])
    put("asn1", "name", sel(7) + issuer)
    put("asn1", "spki", sel(8) + spki)
    put("asn1", "exts", sel(5) + exts)
    put("asn1", "name_x500", b"\xf3" + "CN=Fuzz, O=\"Titania, Inc\", OU=a+OU=b, E=x@y, 1.2.3=#0403616263".encode("utf-16-le"))
    for e in children(exts, 0) if exts else []:
        parts = children(e, 0)
        oid = parts[0]
        val = parts[-1][tlv(parts[-1], 0)[1]:]
        known = {b"\x06\x03\x55\x1d\x13": 15, b"\x06\x03\x55\x1d\x0f": 14, b"\x06\x03\x55\x1d\x25": 36, b"\x06\x03\x55\x1d\x23": 31,
                 b"\x06\x03\x55\x1d\x0e": 25, b"\x06\x03\x55\x1d\x1f": 35, b"\x06\x03\x55\x1d\x20": 16, b"\x06\x03\x55\x1d\x11": 12,
                 b"\x06\x08\x2b\x06\x01\x05\x05\x07\x01\x01": 32}
        if oid in known:
            put("asn1", "ext_%d" % known[oid], sel(known[oid]) + val)

    # ---- Authenticode: signed packages and cabinets (tests/authenticode_pkg.py), a signed tiny PE
    try:
        pk = os.path.join(tmp, "pkg"); os.makedirs(pk)
        run(sys.executable, "-I", os.path.join(TESTS, "authenticode_pkg.py"), pk)
        for f in ("pkg_signed.msi", "pkg_signed.cab", "pkg_plain.msi"):
            put("authenticode", f, open(os.path.join(pk, f), "rb").read())
        put("msi_db", "pkg_unsigned.msi", open(os.path.join(pk, "pkg_unsigned.msi"), "rb").read())
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("authenticode_pkg.py failed: no signed packages", file=sys.stderr)

    # ---- ZIP (NuGet packages): stored and deflated members
    import io, zipfile
    for name, comp in (("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", comp) as z:
            z.writestr("lib/native/x.dll", b"MZ" + bytes(range(256)) * 4)
            z.writestr("pkg.nuspec", "<package/>")
        put("zip", name, b.getvalue())

    # ---- .NET (dotnet_fuzz: byte 0 bit 0 = apphost): runtimeconfig.json texts and a single-file bundle apphost
    rcs = {
        "rc_framework": '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}',
        "rc_frameworks": '{ // a comment\n "runtimeOptions": {"rollForward": "LatestMajor", "frameworks": [\n'
                         ' {"name": "Microsoft.NETCore.App", "version": "6.0.1-preview.2"},\n'
                         ' {"name": "Microsoft.WindowsDesktop.App", "version": "8.0.0", "rollForward": "Disable"}]}}',
        "rc_legacy": '{"runtimeOptions":{"rollForwardOnNoCandidateFx":2,"applyPatches":false,"framework":'
                     '{"name":"Microsoft.AspNetCore.App","version":"9.0.0"},"configProperties":{"a":[1,2.5e3,true,null,"\\u00e9"]}}}',
        "rc_selfcontained": '{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.1"}]}}',
    }
    for n, t in rcs.items():
        put("dotnet", n, b"\x00" + t.encode())
    sig = bytes([0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae])
    img = bytearray(0x2000)
    img[0:2] = b"MZ"; struct.pack_into("<I", img, 0x3c, 0x40)
    img[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, 0x44, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x58
    struct.pack_into("<H", img, opt, 0x20B)
    struct.pack_into("<I", img, opt + 56, 0x2000)
    struct.pack_into("<I", img, opt + 108, 16)
    struct.pack_into("<8sIIIIIIHHI", img, opt + 240, b".data", 0x1000, 0x1000, 0x1000, 0x1000, 0, 0, 0, 0, 0x40000040)
    rc = rcs["rc_framework"].encode()
    hdr_off = len(img)
    bid = b"bundle-id"
    hdr = struct.pack("<IIi", 6, 0, 1) + bytes([len(bid)]) + bid
    rc_off = hdr_off + len(hdr) + 40
    hdr += struct.pack("<qqqqQ", 0, 0, rc_off, len(rc), 0)
    struct.pack_into("<q", img, 0x1010, hdr_off)
    img[0x1018:0x1038] = sig
    put("dotnet", "apphost_bundle", b"\x01" + bytes(img) + hdr + rc)
    put("dotnet", "apphost_plain", b"\x01" + bytes(img[:0x1010]) + bytes(8) + sig + bytes(img[0x1038:]))

    # ---- usrmarshal & NDR wire seeds (byte 0 = selector 0..15, byte 1 = mshctx | align<<2)
    # 0: BSTR ("Hi")
    bstr_hi = struct.pack("<III", 2, 4, 2) + "Hi".encode("utf-16-le")
    put("usrmarshal", "bstr_hi", b"\x00\x00" + bstr_hi)
    put("usrmarshal", "bstr_null", b"\x00\x00" + struct.pack("<III", 0, 0xFFFFFFFF, 0))
    # 1: VARIANT (VT_I4, VT_BSTR, VT_DECIMAL, VT_I4|VT_BYREF)
    put("usrmarshal", "var_i4", b"\x01\x00" + struct.pack("<IIHHHHIi", 3, 0, 3, 0, 0, 0, 3, 12345))
    put("usrmarshal", "var_bstr", b"\x01\x00" + struct.pack("<IIHHHHII", 5, 0, 8, 0, 0, 0, 8, 1) + bstr_hi)
    put("usrmarshal", "var_dec", b"\x01\x00" + struct.pack("<IIHHHHIIBBHIQ", 5, 0, 14, 0, 0, 0, 14, 0, 2, 0x80, 0, 0, 12345))
    put("usrmarshal", "var_byref_i4", b"\x01\x00" + struct.pack("<IIHHHHIIi", 4, 0, 0x4003, 0, 0, 0, 0x4003, 4, -99))
    # 2: LPSAFEARRAY (1D array of 3 VT_I4, and 1D array of 2 BSTRs)
    sa_i4 = struct.pack("<IIHHIIIIIIiI", 1, 1, 1, 0x0080, 4, (3 << 16), 3, 3, 2, 3, 0, 3) + struct.pack("<iii", 10, 20, 30)
    put("usrmarshal", "sa_i4", b"\x02\x00" + sa_i4)
    sa_bstr = struct.pack("<IIHHIIIIIIiI", 1, 1, 1, 0x0180, 4, (8 << 16), 8, 2, 2, 2, 0, 2) + bstr_hi + bstr_hi
    put("usrmarshal", "sa_bstr", b"\x02\x00" + sa_bstr)
    # 3: HGLOBAL (remote 8 bytes)
    put("usrmarshal", "hglobal_rem", b"\x03\x02" + struct.pack("<IIIII", 0x52746457, 1, 8, 1, 8) + b"ABCDEFGH")
    # 4: HBITMAP (remote 2x2 32bpp = 16 bytes)
    put("usrmarshal", "hbitmap_rem", b"\x04\x02" + struct.pack("<IIIiiiiHH", 0x52746457, 1, 16, 0, 2, 2, 8, 1, 32) + b"\x55" * 16)
    # 5: HPALETTE (remote 2 entries)
    put("usrmarshal", "hpalette_rem", b"\x05\x02" + struct.pack("<IIIHH", 0x52746457, 1, 2, 0x300, 2) + b"\xff\x00\x00\x00\x00\xff\x00\x00")
    # 6: CLIPFORMAT (remote registered format "CF_FUZZ")
    cf_name = "CF_FUZZ\0".encode("utf-16-le")
    put("usrmarshal", "clipfmt_rem", b"\x06\x02" + struct.pack("<IIIII", 0x52746457, 0xC001, 8, 0, 8) + cf_name)
    # 7: HWND (inproc)
    put("usrmarshal", "hwnd_inproc", b"\x07\x03" + struct.pack("<Ii", 0x48746457, 0x1234))
    # 8: WdtpInterfacePointer (MEOW dummy OBJREF)
    put("usrmarshal", "iface_meow", b"\x08\x00" + struct.pack("<II", 8, 8) + b"MEOWtest")
    # 9..15: NDR engine wire payloads
    put("usrmarshal", "ndr_bogus_struct", b"\x09\x00" + struct.pack("<IIII", 42, 1, 2, 0) + bstr_hi + struct.pack("<III", 3, 0, 3) + "ab\0".encode("utf-16-le"))
    put("usrmarshal", "ndr_cstruct", b"\x0a\x00" + struct.pack("<IIIIII", 1, 3, 3, 100, 200, 300))
    put("usrmarshal", "ndr_cvarray", b"\x0b\x00" + struct.pack("<IIIIhhh", 1, 4, 0, 3, 1, 2, 3))
    put("usrmarshal", "ndr_union_str", b"\x0d\x00" + struct.pack("<IIIII", 2, 1, 4, 0, 4) + b"xyz\0")
    put("usrmarshal", "ndr_fp_list", b"\x0e\x00" + struct.pack("<IiIIiI", 1, 10, 2, 20, 1, 0))
    put("usrmarshal", "ndr_range_sa", b"\x0f\x00" + struct.pack("<I", 500) + sa_i4 + struct.pack("<II", 0, 4) + b"abc\0")

    # ---- security_sd seeds (byte 0 = mode 0..7, byte 1 = flags)
    for i, sddl in enumerate([
        "O:BAG:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(D;;GW;;;WD)(A;OICI;FRFX;;;AU)",
        "O:S-1-5-21-1-2-3-500G:BUD:P(A;;FA;;;CO)(A;;KR;;;OW)(XA;;GR;;;WD;(WIN://SYSAPPID Contains \"app\"))",
        "D:AI(OA;CI;RPWP;11223344-5566-7788-0102-030405060708;;BA)S:(ML;;NW;;;LW)(AU;SAFA;FA;;;WD)",
        "D:NO_ACCESS_CONTROL",
    ]):
        put("security_sd", "sddl_%d" % i, bytes([0, 0x1F]) + sddl.encode())
    # Self-relative binary SD: header(20) + owner(S-1-1-0, 12B) + group(S-1-5-18, 12B) + DACL(28B: 1 allow ACE for WD)
    sid_wd = struct.pack("<BBBBBBBBI", 1, 1, 0, 0, 0, 0, 0, 1, 0)
    sid_sy = struct.pack("<BBBBBBBBI", 1, 1, 0, 0, 0, 0, 0, 5, 18)
    ace_wd = struct.pack("<BBHI", 0, 0, 8 + len(sid_wd), 0x1F01FF) + sid_wd
    dacl_wd = struct.pack("<BBHHH", 2, 0, 8 + len(ace_wd), 1, 0) + ace_wd
    sd_bin = struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 20 + len(sid_wd), 0, 20 + len(sid_wd) + len(sid_sy)) + sid_wd + sid_sy + dacl_wd
    put("security_sd", "sd_bin", b"\x01\x1f" + sd_bin)
    put("security_sd", "acl_bin", b"\x02\x00" + dacl_wd)
    put("security_sd", "cond_expr", b"\x03\x00" + b"(@User.Dept == \"Eng\" && !(Member_of {SID(BA), SID(WD)}))")
    put("security_sd", "sid_str", b"\x04\x00" + b"S-1-5-21-3623811015-3361044348-30300820-1013")
    put("security_sd", "sd_abs", b"\x06\x0f" + dacl_wd + dacl_wd)

    # ---- dnsapi seeds (byte 0 = mode 0..8, byte 1 = sub/flags)
    def dns_labels(name):
        if name in ("", "."):
            return b"\x00"
        out_b = bytearray()
        for lbl in name.rstrip(".").split("."):
            lb = lbl.encode()
            out_b.append(len(lb))
            out_b.extend(lb)
        out_b.append(0)
        return bytes(out_b)

    def dns_rr(owner_b, rtype, rclass, ttl, rdata):
        return owner_b + struct.pack(">HHIH", rtype, rclass, ttl, len(rdata)) + rdata

    q_ex = dns_labels("www.example.com") + struct.pack(">HH", 1, 1)
    # Answer RRs using compression pointers back to offset 12 (www.example.com) and offset 16 (example.com)
    ptr_www = b"\xc0\x0c"
    ptr_ex = b"\xc0\x10"
    rrs_rich = (
        dns_rr(ptr_www, 5, 1, 60, dns_labels("cdn") + ptr_ex) +                                   # CNAME (compressed)
        dns_rr(ptr_www, 1, 1, 300, bytes([93, 184, 216, 34])) +                                   # A
        dns_rr(ptr_www, 28, 1, 300, bytes(range(16))) +                                           # AAAA
        dns_rr(ptr_ex, 15, 1, 600, struct.pack(">H", 10) + dns_labels("mail") + ptr_ex) +         # MX
        dns_rr(ptr_ex, 33, 1, 120, struct.pack(">HHH", 10, 20, 443) + dns_labels("srv") + ptr_ex) +  # SRV
        dns_rr(ptr_ex, 16, 1, 60, b"\x05v=spf\x00\x03all") +                                      # TXT (multi + empty)
        dns_rr(ptr_ex, 6, 1, 3600, dns_labels("ns1") + ptr_ex + dns_labels("admin") + ptr_ex + struct.pack(">IIIII", 1, 7200, 900, 1209600, 86400)) +  # SOA
        dns_rr(ptr_ex, 14, 1, 60, dns_labels("mbox") + ptr_ex + dns_labels("err") + ptr_ex) +     # MINFO
        dns_rr(ptr_ex, 2, 1, 3600, dns_labels("ns1") + ptr_ex) +                                  # NS
        dns_rr(ptr_ex, 12, 1, 60, ptr_www) +                                                      # PTR
        dns_rr(ptr_ex, 10, 1, 60, b"\xde\xad\xbe\xef") +                                          # NULL
        dns_rr(ptr_ex, 46, 1, 60, b"\x00\x01\x02\x03")                                            # RRSIG (skipped)
    )
    # Mode 0 & 1: DnsExtractRecordsFromMessage_{UTF8,W} (host-order counts in DNS_HEADER_)
    hdr_host = struct.pack("<HBBHHHH", 0x1234, 0x81, 0x80, 1, 10, 1, 1)
    put("dnsapi", "extract_utf8_rich", b"\x00\x00" + hdr_host + q_ex + rrs_rich)
    put("dnsapi", "extract_w_rich", b"\x01\x01" + hdr_host + q_ex + rrs_rich)
    # Pointer cycle & truncated RDATA seeds
    hdr_loop = struct.pack("<HBBHHHH", 0x1111, 0x81, 0x80, 0, 1, 0, 0)
    put("dnsapi", "extract_ptr_loop", b"\x00\x00" + hdr_loop + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04")
    put("dnsapi", "extract_trunc_soa", b"\x00\x02" + hdr_loop + dns_rr(dns_labels("a.b"), 6, 1, 60, b"\x01a\x00\x01b\x00\x01\x02"))
    # Mode 2: parse_answer (network-order counts)
    hdr_net = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 12, 0, 0)
    put("dnsapi", "answer_net_rich", b"\x02\x00" + hdr_net + q_ex + rrs_rich)
    put("dnsapi", "answer_net_ansi", b"\x02\x02" + hdr_net + q_ex + rrs_rich)
    # Mode 3: RFC 6762 mDNS response (QR=1, AA=1, cache-flush 0x8001, PTR+SRV+TXT+A+AAAA)
    mdns_svc = dns_labels("_http._tcp.local")
    mdns_inst = dns_labels("MyWeb._http._tcp.local")
    mdns_host = dns_labels("myhost.local")
    mdns_body = (
        mdns_svc + struct.pack(">HH", 12, 0x8001) +
        dns_rr(mdns_svc, 12, 0x0001, 120, mdns_inst) +
        dns_rr(mdns_inst, 33, 0x8001, 120, struct.pack(">HHH", 0, 0, 8080) + mdns_host) +
        dns_rr(mdns_inst, 16, 0x8001, 120, b"\x06path=/\x04v=12") +
        dns_rr(mdns_host, 1, 0x8001, 120, bytes([192, 168, 1, 10])) +
        dns_rr(mdns_host, 28, 0x8001, 120, b"\xfe\x80" + b"\x00" * 13 + b"\x01")
    )
    put("dnsapi", "mdns_resp", b"\x03\x00" + struct.pack(">HHHHHH", 0, 0x8400, 1, 3, 0, 2) + mdns_body)
    # Mode 4: DnsValidateName + DnsNameCompare
    put("dnsapi", "validate_host", b"\x04\x02" + b"host-1.example.com.\x00HOST-1.EXAMPLE.COM")
    put("dnsapi", "validate_srv", b"\x04\x05" + b"_http._tcp.example.com\x00*.example.com")
    # Mode 5: DnsWriteQuestionToBuffer round-trip
    put("dnsapi", "write_q", b"\x05\x01" + struct.pack("<HH", 33, 0xBEEF) + b"_sip._tcp.example.com")
    # Mode 6: Direct wire_record (SRV/SOA/TXT/PTR/MX/NULL)
    put("dnsapi", "wr_srv", b"\x06\x80\x19\x00\x00" + struct.pack(">HHH", 1, 2, 80) + dns_labels("t.local"))
    put("dnsapi", "wr_txt", b"\x06\x81\x0f\x00\x00" + b"\x03foo\x00\x03bar")
    put("dnsapi", "wr_soa", b"\x06\x82\x05\x00\x00" + dns_labels("ns.x") + dns_labels("adm.x") + struct.pack(">IIIII", 1, 2, 3, 4, 5))
    # Mode 7: DNS-SD normalizers
    put("dnsapi", "sd_norm", b"\x07\x01" + b"My Printer._ipp._tcp.local.")
    # Mode 8: Two-message DnsRecordSetCompare
    m_one = struct.pack("<HBBHHHH", 1, 0x81, 0x80, 0, 1, 0, 0) + dns_rr(dns_labels("a.example"), 1, 1, 60, b"\x01\x02\x03\x04")
    m_two = struct.pack("<HBBHHHH", 2, 0x81, 0x80, 0, 1, 0, 0) + dns_rr(dns_labels("A.EXAMPLE."), 1, 1, 90, b"\x01\x02\x03\x05")
    put("dnsapi", "set_compare", b"\x08\x01" + m_one + m_two)

    # ---- cursoricon seeds (byte 0 = mode 0..6, byte 1 = sub/flags)
    def ci_dib(w, h, bpp, comp=0, pal=b"", xor_rows=b"", and_rows=b"", top_down=False, extra_hdr=b"", clr_used=0):
        bh = -2 * h if top_down else 2 * h
        hdr = struct.pack("<IiiHHIIiiII", 40 + len(extra_hdr), w, bh, 1, bpp, comp, 0, 0, 0, clr_used, 0) + extra_hdr
        return hdr + pal + xor_rows + and_rows

    def ci_ico(typ, entries):
        hdr = struct.pack("<HHH", 0, typ, len(entries))
        off = 6 + 16 * len(entries)
        body = b""
        for w, h, colors, planes, bpp, payload in entries:
            hdr += struct.pack("<BBBBHHII", w & 0xFF, h & 0xFF, colors, 0, planes, bpp, len(payload), off + len(body))
            body += payload
        return hdr + body

    def ci_riff_chunk(tag, payload):
        pad = b"\x00" if (len(payload) & 1) else b""
        return tag + struct.pack("<I", len(payload)) + payload + pad

    dib_32 = ci_dib(4, 4, 32, xor_rows=b"\x10\x20\x30\x80" * 16, and_rows=b"\x00\x00\x00\x00" * 4)
    dib_24 = ci_dib(3, 2, 24, xor_rows=(b"\xaa\xbb\xcc" * 3 + b"\x00\x00\x00") * 2, and_rows=b"\x00\x00\x00\x00" * 2)
    dib_8 = ci_dib(4, 2, 8, pal=b"\x00\x00\xff\x00\x00\xff\x00\x00", xor_rows=b"\x00\x01\x01\x00" * 2, and_rows=b"\x80\x00\x00\x00" * 2, clr_used=2)
    dib_4 = ci_dib(4, 2, 4, pal=b"\x00\x00\x00\x00\xff\xff\xff\x00" * 2, xor_rows=b"\x01\x23\x00\x00" * 2, and_rows=b"\x00\x00\x00\x00" * 2, clr_used=4)
    dib_1 = ci_dib(4, 2, 1, pal=b"\x00\x00\x00\x00\xff\xff\xff\x00", xor_rows=b"\xf0\x00\x00\x00" * 2, and_rows=b"\x50\x00\x00\x00" * 2, clr_used=2)
    dib_16_565 = ci_dib(2, 2, 16, comp=3, pal=struct.pack("<III", 0xF800, 0x07E0, 0x001F), xor_rows=struct.pack("<HHHH", 0xF800, 0x07E0, 0x001F, 0xFFFF), and_rows=b"\x00\x00\x00\x00" * 2)
    dib_32_abf = ci_dib(2, 2, 32, comp=6, extra_hdr=struct.pack("<IIII", 0x000000FF, 0x0000FF00, 0x00FF0000, 0xFF000000), xor_rows=b"\xff\x80\x40\xc0" * 4, and_rows=b"\x00\x00\x00\x00" * 2)
    dib_topdown = ci_dib(4, 4, 32, xor_rows=b"\x11\x22\x33\xff" * 16, and_rows=b"\x00\x00\x00\x00" * 4, top_down=True)
    dib_core = struct.pack("<IHHHH", 12, 4, 4, 1, 24) + (b"\x10\x20\x30" * 4) * 2 + b"\x00\x00\x00\x00" * 2
    dib_core_1 = struct.pack("<IHHHH", 12, 4, 4, 1, 1) + b"\x00\x00\x00\xff\xff\xff" + b"\xa0\x00\x00\x00" * 2 + b"\x50\x00\x00\x00" * 2
    dib_rle8 = ci_dib(4, 2, 8, comp=1, pal=b"\x00\x00\xff\x00\xff\x00\x00\x00", xor_rows=b"\x04\x01\x00\x00\x04\x00\x00\x01", clr_used=2)

    # Mode 0: .ico / .cur / .ani via from_file_data
    ico_multi = ci_ico(1, [(4, 4, 0, 1, 32, dib_32), (4, 3, 0, 1, 32, rgba), (4, 2, 2, 1, 1, dib_1)])
    cur_file = ci_ico(2, [(4, 4, 0, 1, 2, dib_32), (3, 2, 0, 0, 1, dib_24)])
    anih_af1 = struct.pack("<IIIIIIIII", 36, 2, 3, 0, 0, 0, 1, 10, 3)  # AF_ICON | AF_SEQUENCE
    anih_af0 = struct.pack("<IIIIIIIII", 36, 2, 2, 0, 0, 0, 1, 6, 0)   # raw DIB frames
    ani_info_list = ci_riff_chunk(b"LIST", b"INFO" + ci_riff_chunk(b"INAM", b"FuzzAni"))  # odd-length chunk
    ani_fram_af1 = ci_riff_chunk(b"LIST", b"fram" + ci_riff_chunk(b"icon", cur_file) + ci_riff_chunk(b"icon", ico_multi))
    ani_body_af1 = b"ACON" + ani_info_list + ci_riff_chunk(b"anih", anih_af1) + ci_riff_chunk(b"rate", struct.pack("<III", 5, 10, 15)) + ci_riff_chunk(b"seq ", struct.pack("<III", 0, 1, 0)) + ani_fram_af1
    ani_af1 = b"RIFF" + struct.pack("<I", len(ani_body_af1)) + ani_body_af1
    ani_fram_af0 = ci_riff_chunk(b"LIST", b"fram" + ci_riff_chunk(b"icon", dib_32) + ci_riff_chunk(b"icon", dib_topdown))
    ani_body_af0 = b"ACON" + ci_riff_chunk(b"anih", anih_af0) + ani_fram_af0
    ani_af0 = b"RIFF" + struct.pack("<I", len(ani_body_af0)) + ani_body_af0

    put("cursoricon", "ico_multi", b"\x00\x01" + ico_multi)
    put("cursoricon", "ico_png", b"\x00\x09" + ci_ico(1, [(4, 3, 0, 1, 32, rgba)]))
    put("cursoricon", "cur_multi", b"\x00\x00" + cur_file)
    put("cursoricon", "ani_af_icon", b"\x00\x00" + ani_af1)
    put("cursoricon", "ani_raw_dib", b"\x00\x08" + ani_af0)

    # Mode 1: CreateIconFromResourceEx (DIB, PNG, cursor hotspot, RIFF ACON)
    put("cursoricon", "res_icon_dib32", b"\x01\x01" + dib_32)
    put("cursoricon", "res_icon_png", b"\x01\x01" + rgba)
    put("cursoricon", "res_cur_dib1", b"\x01\x00" + struct.pack("<HH", 1, 1) + dib_1)
    put("cursoricon", "res_cur_ani", b"\x01\x00" + ani_af1)

    # Mode 2: Direct decode_image / decode_dib (1/4/8/16/24/32 bpp, CORE, top-down, BITFIELDS, RLE8, PNG)
    put("cursoricon", "dib_1bpp", b"\x02\x22" + dib_1)
    put("cursoricon", "dib_4bpp", b"\x02\x44" + dib_4)
    put("cursoricon", "dib_8bpp", b"\x02\x33" + dib_8)
    put("cursoricon", "dib_16_565", b"\x02\x44" + dib_16_565)
    put("cursoricon", "dib_24bpp", b"\x02\x22" + dib_24)
    put("cursoricon", "dib_32_abf", b"\x02\x44" + dib_32_abf)
    put("cursoricon", "dib_topdown", b"\x02\x44" + dib_topdown)
    put("cursoricon", "dib_core_24", b"\x02\x22" + dib_core)
    put("cursoricon", "dib_core_1", b"\x02\x22" + dib_core_1)
    put("cursoricon", "dib_rle8", b"\x02\x00" + dib_rle8)
    put("cursoricon", "png_direct", b"\x02\x44" + rgba)

    # Mode 3: Direct ani_parse / from_ani_data
    put("cursoricon", "ani_direct_af1", b"\x03\x00" + ani_af1)
    put("cursoricon", "ani_direct_af0", b"\x03\x01" + ani_af0)
    ani_nested_fram = ci_riff_chunk(b"LIST", b"fram" + ci_riff_chunk(b"icon", ani_af1))
    ani_nested_body = b"ACON" + ci_riff_chunk(b"anih", anih_af1) + ani_nested_fram
    ani_nested = b"RIFF" + struct.pack("<I", len(ani_nested_body)) + ani_nested_body
    put("cursoricon", "ani_nested", b"\x00\x00" + ani_nested)

    # Mode 4: LookupIconIdFromDirectoryEx (RT_GROUP_ICON & RT_GROUP_CURSOR)
    grp_ico = struct.pack("<HHH", 0, 1, 2) + struct.pack("<BBBBHHIH", 16, 16, 0, 0, 1, 32, 100, 1) + struct.pack("<BBBBHHIH", 32, 32, 0, 0, 1, 32, 200, 2)
    grp_cur = struct.pack("<HHH", 0, 2, 2) + struct.pack("<HHHHIH", 16, 32, 1, 1, 100, 10) + struct.pack("<HHHHIH", 32, 64, 1, 32, 200, 20)
    put("cursoricon", "dir_icon", b"\x04\x01" + grp_ico)
    put("cursoricon", "dir_cursor", b"\x04\x00" + grp_cur)

    # Mode 5: CreateIconIndirect (color+alpha & monochrome)
    put("cursoricon", "indirect_color", b"\x05\x07" + bytes([4, 4, 4, 4]) + struct.pack("<II", 2, 2) + b"\x00" * 16 + b"\x10\x20\x30\xff" * 16)
    put("cursoricon", "indirect_mono", b"\x05\x00" + bytes([4, 8, 0, 0]) + struct.pack("<II", 1, 1) + b"\x01\x00" * 16)

    # Mode 6: CreateIcon / CreateCursor
    put("cursoricon", "create_cursor", b"\x06\x00" + bytes([8, 8, 2, 3]) + b"\xff\x00" * 8 + b"\xaa\x00" * 8)
    put("cursoricon", "create_icon32", b"\x06\x06" + bytes([4, 4, 2, 2]) + b"\x00\x00" * 4 + b"\x10\x20\x30\xff" * 16)

    # ---- PE: a small DLL with exports (one forwarded), imports, relocations and resources
    try:
        src, rc = os.path.join(tmp, "d.c"), os.path.join(tmp, "d.rc")
        open(src, "w").write("__declspec(dllexport) int fa(void) { return 1; }\n__declspec(dllexport) int fb(void) { static int *p = (int *)&fa; return *p; }\n"
                             "__declspec(dllimport) unsigned long __stdcall GetTickCount(void);\nint __stdcall DllMainCRTStartup(void *h, unsigned r, void *x) { return GetTickCount() != 1; }\n")
        open(os.path.join(tmp, "d.def"), "w").write("EXPORTS\nfa\nfb\nfwd = kernel32.GetTickCount\nbyord = fa @7 NONAME\n")
        open(rc, "w").write('1 24 { "<assembly/>" }\nSTRINGTABLE { 1 "one" 2 "two" }\nPNG RCDATA { "data" }\n'
                            '1 VERSIONINFO FILEVERSION 1,2,3,4 { BLOCK "StringFileInfo" { BLOCK "040904b0" { VALUE "FileVersion", "1.2.3.4" } } }\n')
        run("x86_64-w64-mingw32-windres", rc, "-O", "coff", "-o", os.path.join(tmp, "r.o"))
        dll = os.path.join(tmp, "d.dll")
        run("x86_64-w64-mingw32-gcc", "-O1", "-nostdlib", "-shared", "-s", "-Wl,--dynamicbase", "-o", dll, src, os.path.join(tmp, "d.def"),
            os.path.join(tmp, "r.o"), "-lkernel32", "-Wl,-e,DllMainCRTStartup")
        put("pe", "dll", open(dll, "rb").read())
        try:
            signed = os.path.join(tmp, "s.dll")
            run(sys.executable, "-I", os.path.join(TESTS, "authenticode_sign.py"), dll, signed)
            put("authenticode", "pe_signed", open(signed, "rb").read())
        except subprocess.CalledProcessError:
            print("authenticode_sign.py failed: no signed PE", file=sys.stderr)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("mingw-w64 missing: no PE seed", file=sys.stderr)
finally:
    shutil.rmtree(tmp)
