#!/usr/bin/env python3
"""Authenticode-sign a PE for the tests with throwaway certificates (openssl CLI).
usage: authenticode_sign.py IN.exe OUT.exe [--ca DIR] [--subject /CN=../O=..] [--eku codeSigning]
Without --ca: a self-signed "Titania Test Signer" (tests/authenticode.c).
With --ca DIR: a test root in DIR/root.pem (made on first use, reused after) issues a leaf with the
given subject (default /C=US/O=Microsoft Corporation/CN=Microsoft Corporation, for the VC++
redistributable tests in tests/vcredist.sh) and extended key usage (default codeSigning) that signs.
The image hash covers the file without its checksum, its security directory entry and the
certificate table; SpcIndirectDataContent carries it; `openssl cms` signs that content."""
import argparse
import hashlib
import os
import struct
import subprocess
import tempfile


def der(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def ossl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def signer(d, ca, subject, eku):
    """(certificate, key) paths in the temporary directory d"""
    key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    if not ca:
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Test Signer/O=Titania",
             "-days", "2", "-keyout", key, "-out", cert)
        return cert, key
    os.makedirs(ca, exist_ok=True)
    rkey, root = os.path.join(ca, "root.key"), os.path.join(ca, "root.pem")
    if not os.path.exists(root):
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Test Root/O=Titania", "-days", "2",
             "-keyout", rkey, "-out", root, "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    csr, ext = os.path.join(d, "r.csr"), os.path.join(d, "ext.cnf")
    with open(ext, "w") as f:
        f.write("[v3]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n" % eku)
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", subject, "-keyout", key, "-out", csr)
    ossl("x509", "-req", "-in", csr, "-CA", root, "-CAkey", rkey, "-set_serial", str(int.from_bytes(os.urandom(8), "big")),
         "-days", "2", "-extfile", ext, "-extensions", "v3", "-out", cert)
    return cert, key


def pkcs7(digest, ca=None, subject="/C=US/O=Microsoft Corporation/CN=Microsoft Corporation", eku="codeSigning"):
    """the Authenticode PKCS#7 (DER) over a file's SHA-256 digest"""
    oid_pe_image = bytes.fromhex("060a2b06010401823702010f")      # 1.3.6.1.4.1.311.2.1.15
    oid_sha256 = bytes.fromhex("0609608648016503040201")          # 2.16.840.1.101.3.4.2.1
    pe_image_data = der(0x30, der(0x03, b"\0"))
    indirect = der(0x30, der(0x30, oid_pe_image + pe_image_data) + der(0x30, der(0x30, oid_sha256 + b"\x05\x00") + der(0x04, digest)))
    d = tempfile.mkdtemp()
    try:
        ind, sig = os.path.join(d, "ind.der"), os.path.join(d, "sig.der")
        open(ind, "wb").write(indirect)
        cert, key = signer(d, ca, subject, eku)
        ossl("cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.3.6.1.4.1.311.2.1.4", "-md", "sha256",
             "-in", ind, "-signer", cert, "-inkey", key, "-outform", "DER", "-out", sig)
        return open(sig, "rb").read()
    finally:
        for f in os.listdir(d):
            os.unlink(os.path.join(d, f))
        os.rmdir(d)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp")
    ap.add_argument("out")
    ap.add_argument("--ca")
    ap.add_argument("--subject", default="/C=US/O=Microsoft Corporation/CN=Microsoft Corporation")
    ap.add_argument("--eku", default="codeSigning")
    a = ap.parse_args()
    data = bytearray(open(a.inp, "rb").read())
    data += b"\0" * (-len(data) % 8)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    dd = pe + 24 + (112 if magic == 0x20B else 96)
    secdir = dd + 4 * 8
    cks = pe + 24 + 64
    off = len(data)
    h = hashlib.sha256(bytes(data[:cks]) + bytes(data[cks + 4:secdir]) + bytes(data[secdir + 8:])).digest()
    s = pkcs7(h, a.ca, a.subject, a.eku)
    s += b"\0" * (-len(s) % 8)
    wincert = struct.pack("<IHH", 8 + len(s), 0x0200, 2) + s
    struct.pack_into("<II", data, secdir, off, len(wincert))
    open(a.out, "wb").write(bytes(data) + wincert)


if __name__ == "__main__":
    main()
