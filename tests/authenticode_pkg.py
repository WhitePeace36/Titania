#!/usr/bin/env python3
"""Signed Windows Installer packages and cabinets for tests/authenticode.c (WinVerifyTrust on files that are not PE
images). Usage: authenticode_pkg.py OUTDIR. Writes into OUTDIR:
  pkg_signed.msi      a compound file (streams in sectors and in the mini stream, a sub-storage) signed with the
                      extended signature: \\5DigitalSignature (PKCS#7) and \\5MsiDigitalSignatureEx (metadata hash)
  pkg_plain.msi       the same signed without the extended signature
  pkg_tampered.msi    pkg_signed.msi with a byte of a stream changed
  pkg_renamed.msi     pkg_signed.msi with a stream renamed (metadata: only the extended signature covers it)
  pkg_renamed_plain.msi  pkg_plain.msi with the same rename (still valid: its signature covers contents only)
  pkg_unsigned.msi    no signature streams
  pkg_low.msi         extended signature, a root stream sorting before \5MsiDigitalSignatureEx (Windows' order)
  pkg_low_exfirst.msi the same signed with the metadata hash first (osslsigncode's rule): a wrong digest
  pkg_signed.cab      a cabinet with the 20 reserved header bytes that point at the appended PKCS#7
  pkg_tampered.cab    the same with a data byte changed
  pkg_reserve.cab     pkg_signed.cab with the unsigned reserve sizes cbCFFolder/cbCFData changed
  pkg_unsigned.cab    no reserve, no signature
  pkg_dag.msi         storages that share children (2^40 paths), signed over a wrong digest
  pkg_partial.msi, pkg_partial.cab  signed by a leaf whose issuer (a throwaway test root) is not in the signature
  pkg_partial_root.cer  that issuer (DER), for the Root store
authenticode_pkg.py --sign-msi IN.msi OUT.msi [--ca DIR] [--subject /O=../CN=..] signs an existing package (one built by
msitools' wixl, for tests/vcredist.sh) with the plain signature: its tree is read (read_cfb) and written again.
The compound file writer is minimal (512-byte sectors, each storage's entries chained as right siblings in
directory order): what Titania's reader needs. Certificates: a throwaway self-signed signer (authenticode_sign.py)."""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from authenticode_sign import pkcs7  # noqa: E402

FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
SIG, SIGEX = "\x05DigitalSignature", "\x05MsiDigitalSignatureEx"


class Node:
    def __init__(self, name, data=None, children=None, clsid=b"\0" * 16, state=0, times=b"\0" * 16):
        self.name, self.data, self.children, self.clsid, self.state, self.times = name, data, children, clsid, state, times

    def raw(self):
        return self.name.encode("utf-16le")


def order(children):
    # the signature's order: by the names' UTF-16LE bytes
    return sorted(children, key=lambda c: c.raw() + b"\0\0")


def dir_order(children):
    # the directory's order: shorter names first, then by uppercase code units
    return sorted(children, key=lambda c: (len(c.name), c.name.upper()))


def content_hash(node, h, root=True, skip=(SIG,)):
    # Windows: every stream but \5DigitalSignature, \5MsiDigitalSignatureEx at its sorted place
    for c in order(node.children):
        if root and c.name in skip:
            continue
        if c.children is None:
            h.update(c.data)
        else:
            content_hash(c, h, False)
    h.update(node.clsid)


def meta(node, h, root):
    if not root:
        h.update(node.raw())
    h.update(node.clsid if node.children is not None else struct.pack("<I", len(node.data)))
    h.update(struct.pack("<I", node.state))
    if not root:
        h.update(node.times)


def meta_hash(node, h, root=True):
    meta(node, h, root)
    for c in order(node.children):
        if root and c.name in (SIG, SIGEX):
            continue
        if c.children is None:
            meta(c, h, False)
        else:
            meta_hash(c, h, False)


def digest(root, extended, ex_first=False):
    # ex_first: osslsigncode's rule (the metadata hash first, the Ex stream skipped), wrong when a root name sorts
    # before \5MsiDigitalSignatureEx
    h = hashlib.sha256()
    pre = None
    if extended:
        ph = hashlib.sha256()
        meta_hash(root, ph)
        pre = ph.digest()
    if extended and ex_first:
        h.update(pre)
        content_hash(root, h, skip=(SIG, SIGEX))
    else:
        withex = Node(root.name, children=root.children + ([Node(SIGEX, data=pre)] if extended else []), clsid=root.clsid,
                      state=root.state, times=root.times)
        content_hash(withex, h)
    return h.digest(), pre


def write_cfb(root):
    entries = []          # (node, type, left, right, child)

    def add(node, typ):
        i = len(entries)
        entries.append([node, typ, FREE, FREE, FREE])
        if node.children is not None:
            prev = None
            for c in dir_order(node.children):
                ci = add(c, 2 if c.children is None else 1)
                if prev is None:
                    entries[i][4] = ci
                else:
                    entries[prev][3] = ci
                prev = ci
        return i

    add(root, 5)
    mini, minifat, big = b"", [], []
    starts = {}
    for i, (node, typ, *_r) in enumerate(entries):
        if typ != 2:
            continue
        if len(node.data) < 4096:
            n = (len(node.data) + 63) // 64
            starts[i] = len(minifat) if n else END
            minifat += [len(minifat) + k + 1 for k in range(n)]
            if n:
                minifat[-1] = END
            mini += node.data + b"\0" * (-len(node.data) % 64)
        else:
            big.append(i)
    nsec = lambda n: (n + 511) // 512  # noqa: E731
    dir_secs, mf_secs, mini_secs = nsec(len(entries) * 128), nsec(len(minifat) * 4), nsec(len(mini))
    big_secs = [nsec(len(entries[i][0].data)) for i in big]
    total = dir_secs + mf_secs + mini_secs + sum(big_secs)
    fat_secs = 1
    while fat_secs * 128 < total + fat_secs:
        fat_secs += 1
    fat = [FATSECT] * fat_secs
    pos = fat_secs

    def chain(n):
        nonlocal pos
        first = pos if n else END
        for k in range(n):
            fat.append(pos + 1 if k + 1 < n else END)
            pos += 1
        return first

    dir_start, mf_start, mini_start = chain(dir_secs), chain(mf_secs), chain(mini_secs)
    for i, n in zip(big, big_secs):
        starts[i] = chain(n)
    fat += [FREE] * (fat_secs * 128 - len(fat))
    hdr = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    hdr += struct.pack("<IIIIIIIII", 0, fat_secs, dir_start, 0, 4096, mf_start if mf_secs else END, mf_secs, END, 0)
    hdr += b"".join(struct.pack("<I", i) for i in range(fat_secs)) + struct.pack("<I", FREE) * (109 - fat_secs)
    out = bytearray(hdr)
    out += b"".join(struct.pack("<I", x) for x in fat)
    d = b""
    for i, (node, typ, left, right, child) in enumerate(entries):
        name = node.raw()
        if typ == 5:
            name = "Root Entry".encode("utf-16le")
            start, size = (mini_start if mini_secs else END), len(mini)
        elif typ == 2:
            start, size = starts[i], len(node.data)
        else:
            start, size = 0, 0
        d += name + b"\0" * (64 - len(name)) + struct.pack("<HBBIII", len(name) + 2, typ, 1, left, right, child)
        d += node.clsid + struct.pack("<I", node.state) + node.times + struct.pack("<IQ", start, size)
    d += (b"\0" * 64 + struct.pack("<HBBIII", 0, 0, 0, FREE, FREE, FREE) + b"\0" * 48) * (-len(entries) % 4)
    out += d
    out += b"".join(struct.pack("<I", x) for x in minifat) + struct.pack("<I", FREE) * (-len(minifat) % 128)
    out += mini + b"\0" * (-len(mini) % 512)
    for i in big:
        data = entries[i][0].data
        out += data + b"\0" * (-len(data) % 512)
    return bytes(out)


def read_cfb(d):
    """the tree of a compound file (streams' data and storages' children; names, CLSIDs, states and times kept)"""
    ss, mss = 1 << struct.unpack_from("<H", d, 30)[0], 1 << struct.unpack_from("<H", d, 32)[0]
    nfat, dirst, _, cutoff, minifat0, _, dif, ndif = struct.unpack_from("<8I", d, 44)
    difat = list(struct.unpack_from("<109I", d, 76))
    for _ in range(ndif):
        v = struct.unpack_from("<%dI" % (ss // 4), d, (dif + 1) * ss)
        difat += v[:-1]
        dif = v[-1]
    fat = []
    for s in difat[:nfat]:
        fat += struct.unpack_from("<%dI" % (ss // 4), d, (s + 1) * ss)

    def chain(s, table, limit):
        out = []
        while s < 0xFFFFFFFA and len(out) < limit:
            out.append(s)
            s = table[s]
        return out

    def big(s):
        return b"".join(d[(x + 1) * ss:(x + 2) * ss] for x in chain(s, fat, len(fat)))
    dr = big(dirst)
    ents = [dr[i:i + 128] for i in range(0, len(dr) - 127, 128)]
    mini = big(struct.unpack_from("<I", ents[0], 116)[0])
    mf = big(minifat0) if minifat0 < 0xFFFFFFFA else b""
    minifat = list(struct.unpack("<%dI" % (len(mf) // 4), mf))

    def node(i):
        e = ents[i]
        nl = struct.unpack_from("<H", e, 64)[0]
        name = e[:max(nl - 2, 0)].decode("utf-16le", "surrogatepass")
        typ, start, size = e[66], struct.unpack_from("<I", e, 116)[0], struct.unpack_from("<Q", e, 120)[0]
        if typ == 2:
            data = b"".join(mini[x * mss:(x + 1) * mss] for x in chain(start, minifat, len(minifat))) if size < cutoff else big(start)
            return Node(name, data=data[:size], state=struct.unpack_from("<I", e, 96)[0], times=e[100:116])
        kids = []

        def walk(j):
            if j >= len(ents) or j == 0xFFFFFFFF:
                return
            walk(struct.unpack_from("<I", ents[j], 68)[0])
            kids.append(node(j))
            walk(struct.unpack_from("<I", ents[j], 72)[0])
        walk(struct.unpack_from("<I", e, 76)[0])
        return Node(name, children=kids, clsid=e[80:96], state=struct.unpack_from("<I", e, 96)[0], times=e[100:116])
    return node(0)


def sign_msi(src, dst, ca=None, subject="/CN=Titania Test Signer/O=Titania"):
    root = read_cfb(open(src, "rb").read())
    root.children = [c for c in root.children if c.name not in (SIG, SIGEX)]
    d, _ = digest(root, False)
    root.children.append(Node(SIG, data=pkcs7(d, ca, subject=subject)))
    open(dst, "wb").write(write_cfb(root))


def package(extended, signed=True, rename=False, tamper=False, ca=None, low=False, ex_first=False):
    def tree():
        # low: a root stream whose name sorts before \5MsiDigitalSignatureEx (GameInputRedist.msi has one: U+4102...)
        return Node("", children=([Node("\u4102\u4129low", data=b"a stream ahead of the extended signature " * 4)] if low else []) + [
            Node("Table.Big", data=bytes((i * 7 + 3) & 0xFF for i in range(9000)), times=b"\1" * 16),
            Node("Small", data=b"a small stream in the mini stream " * 3, state=5),
            Node("Sub", children=[Node("Inner", data=b"inside a storage " * 20), Node("Empty", data=b"")], clsid=bytes(range(16)), times=b"\2" * 16),
            Node("abc", data=b"lower-case names sort after upper-case ones in the signature's order"),
        ], clsid=bytes.fromhex("84100c0000000000c000000000000046"))

    root = tree()
    if signed:
        d, pre = digest(root, extended, ex_first)
        root.children.append(Node(SIG, data=pkcs7(d, ca, subject="/CN=Titania Test Signer/O=Titania")))
        if extended:
            root.children.append(Node(SIGEX, data=pre))
    if rename:
        root.children[1].name = "Smalm"
    if tamper:
        root.children[0].data = root.children[0].data[:4500] + b"\xFF" + root.children[0].data[4501:]
    return write_cfb(root)


def cabinet(signed, tamper=False, ca=None):
    payload = b"a file in a stored cabinet folder\r\n" * 20
    name = b"file.txt\0"
    res = 24 if signed else 0
    files_off = 36 + res + 8
    data_off = files_off + 16 + len(name)
    total = data_off + 8 + len(payload)
    hdr = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_off, 0, 3, 1, 1, 1, 4 if signed else 0, 0x4321, 0)
    if signed:
        hdr += struct.pack("<HBB", 20, 0, 0) + struct.pack("<III", 0x00100000, total, 0) + b"\0" * 8
    cab = bytearray(hdr + struct.pack("<IHH", data_off, 1, 0) + struct.pack("<IIHHHH", len(payload), 0, 0, 0x5B7D, 0x6000, 0x20) + name +
                    struct.pack("<IHH", 0, len(payload), len(payload)) + payload)
    if not signed:
        return bytes(cab)
    sig = pkcs7(hashlib.sha256(bytes(cab[0:4]) + bytes(cab[8:34]) + bytes(cab[56:])).digest(), ca, subject="/CN=Titania Test Signer/O=Titania")
    struct.pack_into("<I", cab, 48, len(sig))
    if tamper:
        cab[-5] ^= 1
    return bytes(cab) + sig


def dag_package(levels=40):
    """review 73a F11: storages that share their children (no cycle): level i holds two storages whose child is
    level i+1, so a walk without a visit budget hashes 2^levels entries. Signed (a PKCS#7 over a wrong digest) so
    that WinVerifyTrust gets as far as hashing; mini stream cutoff 0, so every stream lies in normal sectors."""
    sig = pkcs7(b"\x11" * 32, subject="/CN=Titania Test Signer/O=Titania")
    n = 2 + 2 * levels
    ndir = (n + 3) // 4
    nsig = (len(sig) + 511) // 512
    ents = bytearray(512 * ndir)

    def ent(i, name, typ, left=FREE, right=FREE, child=FREE, start=0, size=0):
        e = name.encode("utf-16le") + b"\0\0"
        o = i * 128
        ents[o:o + len(e)] = e
        struct.pack_into("<HBBIII", ents, o + 64, len(e), typ, 1, left, right, child)
        struct.pack_into("<II", ents, o + 116, start, size)
    ent(0, "Root Entry", 5, child=1, start=END)
    ent(1, SIG, 2, right=2, start=1 + ndir, size=len(sig))
    for i in range(levels):
        nxt = 2 + 2 * (i + 1) if i + 1 < levels else FREE
        ent(2 + 2 * i, "Sa%d" % i, 1, right=3 + 2 * i, child=nxt)
        ent(3 + 2 * i, "Sb%d" % i, 1, child=nxt)
    fat = [FATSECT] + [s + 1 for s in range(1, ndir)] + [END]
    fat += [s + 1 for s in range(ndir + 1, ndir + nsig)] + [END]
    fat += [FREE] * (128 - len(fat))
    h = bytearray(512)
    h[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<HHHHH", h, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIII", h, 0x2C, 1, 1, 0, 0, END, 0, END, 0)
    for i in range(109):
        struct.pack_into("<I", h, 0x4C + i * 4, 0 if i == 0 else FREE)
    return bytes(h) + struct.pack("<128I", *fat) + bytes(ents) + sig + b"\0" * (-len(sig) % 512)


def main():
    if sys.argv[1] == "--sign-msi":
        a = sys.argv[2:]
        opt = {a[i]: a[i + 1] for i in range(2, len(a) - 1, 2)}
        sign_msi(a[0], a[1], opt.get("--ca"), opt.get("--subject", "/CN=Titania Test Signer/O=Titania"))
        return
    out = sys.argv[1]
    for name, data in (
            ("pkg_signed.msi", package(True)), ("pkg_plain.msi", package(False)), ("pkg_tampered.msi", package(True, tamper=True)),
            ("pkg_renamed.msi", package(True, rename=True)), ("pkg_renamed_plain.msi", package(False, rename=True)),
            ("pkg_unsigned.msi", package(False, signed=False)),
            ("pkg_low.msi", package(True, low=True)), ("pkg_low_exfirst.msi", package(True, low=True, ex_first=True)),
            ("pkg_signed.cab", cabinet(True)), ("pkg_tampered.cab", cabinet(True, tamper=True)), ("pkg_unsigned.cab", cabinet(False))):
        open(os.path.join(out, name), "wb").write(data)
    open(os.path.join(out, "pkg_dag.msi"), "wb").write(dag_package())
    # review 73a F2: the reserve sizes (cbCFFolder, cbCFData) lie outside the digest; changed, the cabinet must not verify
    cab = bytearray(open(os.path.join(out, "pkg_signed.cab"), "rb").read())
    cab[38], cab[39] = 7, 4
    open(os.path.join(out, "pkg_reserve.cab"), "wb").write(bytes(cab))
    # DECISION 18: the signature holds the leaf only (openssl cms adds no issuer): a partial chain unless the Root
    # store has the issuer
    ca = tempfile.mkdtemp()
    try:
        open(os.path.join(out, "pkg_partial.msi"), "wb").write(package(True, ca=ca))
        open(os.path.join(out, "pkg_partial.cab"), "wb").write(cabinet(True, ca=ca))
        subprocess.run(["openssl", "x509", "-in", os.path.join(ca, "root.pem"), "-outform", "DER", "-out",
                        os.path.join(out, "pkg_partial_root.cer")], check=True, capture_output=True)
    finally:
        shutil.rmtree(ca)


if __name__ == "__main__":
    main()
