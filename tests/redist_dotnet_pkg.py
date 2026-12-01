#!/usr/bin/env python3
"""The stand-in .NET Framework package of tests/redist_dotnet.sh, signed under the test's root: reads a Windows Installer
package (here msitools' wixl output), signs it again (\\5DigitalSignature, PKCS#7 under --ca) and writes a signed cabinet.
Usage: redist_dotnet_pkg.py IN.msi OUT.msi OUT.cab --ca DIR [--tamper]
--tamper changes a byte of the first stream after signing (the signature must then be refused)."""
import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authenticode_pkg as P  # noqa: E402
from authenticode_sign import pkcs7  # noqa: E402

SUBJECT = "/C=US/O=Microsoft Corporation/CN=Microsoft Corporation"


def read_cfb(data):
    """compound file -> authenticode_pkg.Node tree (streams' contents, storages' children, CLSIDs)"""
    ss = 1 << struct.unpack_from("<H", data, 0x1E)[0]
    mss = 1 << struct.unpack_from("<H", data, 0x20)[0]
    nfat, dir0, cutoff, mfat0, nmfat, difat0, ndifat = struct.unpack_from("<I I 4x I I I I I", data, 0x2C)
    difat = list(struct.unpack_from("<109I", data, 0x4C))
    d = difat0
    for _ in range(ndifat):
        o = (d + 1) * ss
        difat += list(struct.unpack_from("<%dI" % (ss // 4 - 1), data, o))
        d = struct.unpack_from("<I", data, o + ss - 4)[0]
    fat = []
    for s in difat[:nfat]:
        fat += list(struct.unpack_from("<%dI" % (ss // 4), data, (s + 1) * ss))

    def chain(s, table):
        out = []
        while s < 0xFFFFFFFA and len(out) < len(table) + 1:
            out.append(s)
            s = table[s]
        return out

    def big(s, size):
        b = b"".join(data[(x + 1) * ss:(x + 2) * ss] for x in chain(s, fat))
        return b[:size] if size is not None else b
    dirs = big(dir0, None)
    ents = [dirs[i:i + 128] for i in range(0, len(dirs), 128)]
    minifat = []
    if nmfat:
        mf = big(mfat0, None)
        minifat = list(struct.unpack_from("<%dI" % (len(mf) // 4), mf))
    root_start, root_size = struct.unpack_from("<II", ents[0], 116)
    ministream = big(root_start, root_size) if root_size else b""

    def stream(e):
        start, size = struct.unpack_from("<II", e, 116)
        if size < cutoff:
            return b"".join(ministream[x * mss:(x + 1) * mss] for x in chain(start, minifat))[:size]
        return big(start, size)

    def node(i):
        e = ents[i]
        nl, typ, _c, left, right, child = struct.unpack_from("<HBBIII", e, 64)
        name = e[:max(nl - 2, 0)].decode("utf-16le")
        n = P.Node(name, clsid=e[80:96], state=struct.unpack_from("<I", e, 96)[0], times=e[100:116])
        if typ == 2:
            n.data = stream(e)
        else:
            n.children = []
            stack = [child]
            while stack:
                c = stack.pop()
                if c == P.FREE:
                    continue
                _nl, _t, _cc, cl, cr, _ch = struct.unpack_from("<HBBIII", ents[c], 64)
                n.children.append(node(c))
                stack += [cl, cr]
        return n
    return node(0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp")
    ap.add_argument("out_msi")
    ap.add_argument("out_cab")
    ap.add_argument("--ca", required=True)
    ap.add_argument("--tamper", action="store_true")
    a = ap.parse_args()
    root = read_cfb(open(a.inp, "rb").read())
    root.name = ""
    root.children = [c for c in root.children if c.name not in (P.SIG, P.SIGEX)]
    d, _pre = P.digest(root, False)
    root.children.append(P.Node(P.SIG, data=pkcs7(d, ca=a.ca, subject=SUBJECT)))
    if a.tamper:
        s = next(c for c in P.order(root.children) if c.children is None and c.name != P.SIG and c.data)
        s.data = bytes([s.data[0] ^ 1]) + s.data[1:]
    open(a.out_msi, "wb").write(P.write_cfb(root))
    cab = bytearray(P.cabinet(True))
    # the same cabinet, signed under the test root instead of the throwaway signer
    cb = struct.unpack_from("<I", cab, 48)[0]
    body = cab[:len(cab) - cb]
    sig = pkcs7(hashlib.sha256(bytes(body[0:4]) + bytes(body[8:34]) + bytes(body[56:])).digest(), ca=a.ca, subject=SUBJECT)
    struct.pack_into("<I", body, 48, len(sig))
    open(a.out_cab, "wb").write(bytes(body) + sig)


if __name__ == "__main__":
    main()
