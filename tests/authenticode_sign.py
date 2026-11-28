#!/usr/bin/env python3
"""Authenticode-sign a PE for tests/authenticode.c with a throwaway certificate (openssl CLI).
usage: authenticode_sign.py IN.exe OUT.exe
The image hash covers the file without its checksum, its security directory entry and the
certificate table; SpcIndirectDataContent carries it; `openssl cms` signs that content."""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile


def der(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def main():
    data = bytearray(open(sys.argv[1], "rb").read())
    data += b"\0" * (-len(data) % 8)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    dd = pe + 24 + (112 if magic == 0x20B else 96)
    secdir = dd + 4 * 8
    cks = pe + 24 + 64
    off = len(data)
    h = hashlib.sha256(bytes(data[:cks]) + bytes(data[cks + 4:secdir]) + bytes(data[secdir + 8:])).digest()
    oid_pe_image = bytes.fromhex("060a2b06010401823702010f")      # 1.3.6.1.4.1.311.2.1.15
    oid_sha256 = bytes.fromhex("0609608648016503040201")          # 2.16.840.1.101.3.4.2.1
    pe_image_data = der(0x30, der(0x03, b"\0"))
    indirect = der(0x30, der(0x30, oid_pe_image + pe_image_data) + der(0x30, der(0x30, oid_sha256 + b"\x05\x00") + der(0x04, h)))
    d = tempfile.mkdtemp()
    try:
        key, cert, ind, sig = (os.path.join(d, n) for n in ("k.pem", "c.pem", "ind.der", "sig.der"))
        open(ind, "wb").write(indirect)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Test Signer/O=Titania",
                        "-days", "2", "-keyout", key, "-out", cert], check=True, capture_output=True)
        subprocess.run(["openssl", "cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.3.6.1.4.1.311.2.1.4", "-md", "sha256",
                        "-in", ind, "-signer", cert, "-inkey", key, "-outform", "DER", "-out", sig], check=True, capture_output=True)
        s = open(sig, "rb").read()
    finally:
        for f in os.listdir(d):
            os.unlink(os.path.join(d, f))
        os.rmdir(d)
    s += b"\0" * (-len(s) % 8)
    wincert = struct.pack("<IHH", 8 + len(s), 0x0200, 2) + s
    struct.pack_into("<II", data, secdir, off, len(wincert))
    open(sys.argv[2], "wb").write(bytes(data) + wincert)


if __name__ == "__main__":
    main()
