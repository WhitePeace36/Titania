#!/usr/bin/env python3
"""Authenticode-sign a PE for the tests with throwaway certificates (openssl CLI).
usage: authenticode_sign.py IN.exe OUT.exe [--ca DIR] [--subject /CN=../O=..] [--eku codeSigning]
                           [--timestamp rfc3161|legacy|legacy-future|legacy-bad|legacy-noeku] [--issuer-der ROOT.der]
Without --ca: a self-signed "Titania Test Signer" (tests/authenticode.c).
With --ca DIR: a test root in DIR/root.pem (made on first use, reused after) issues a leaf with the
given subject (default /C=US/O=Microsoft Corporation/CN=Microsoft Corporation, for the VC++
redistributable tests in tests/vcredist.sh) and extended key usage (default codeSigning) that signs.
The image hash covers the file without its checksum, its security directory entry and the
certificate table; SpcIndirectDataContent carries it; `openssl cms` signs that content.
--timestamp (without --ca): the self-signed signer is a CA too and issues a timestamping certificate that
timestamps the signature: an RFC 3161 token (`openssl ts`, unsigned attribute 1.3.6.1.4.1.311.3.3.1) or an
Authenticode countersignature (1.2.840.113549.1.9.6) made here, at the current time, two days later
(legacy-future), with a broken signature (legacy-bad), or by a timestamper without the time stamping
usage (legacy-noeku).
--issuer-der: the signer's certificate names ROOT's subject as its issuer and ROOT's key identifier as its
authority key identifier, but is signed by its own key (a chain to ROOT that does not verify)."""
import argparse
import datetime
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


def tlv(b, i):
    t = b[i]; i += 1; n = b[i]; i += 1
    if n & 0x80:
        k = n & 0x7F; n = int.from_bytes(b[i:i + k], "big"); i += k
    return t, i, n


def elements(seq):
    """the encodings of the elements inside a constructed value"""
    t, v, n = tlv(seq, 0); out = []; i = v
    while i < v + n:
        t2, ev, en = tlv(seq, i); out.append(seq[i:ev + en]); i = ev + en
    return out


def content(x):
    t, v, n = tlv(x, 0)
    return x[v:v + n]


def ca_init(d):
    cnf = os.path.join(d, "ca.cnf")
    open(os.path.join(d, "index.txt"), "w").close()
    open(os.path.join(d, "serial"), "w").write("01\n")
    with open(cnf, "w") as f:
        f.write(
            "[ca]\ndefault_ca=c\n[c]\ndir=%s\ndatabase=%s/index.txt\nnew_certs_dir=%s\nserial=%s/serial\n"
            "default_md=sha256\npolicy=pol\ncopy_extensions=copy\n[pol]\ncommonName=supplied\norganizationName=optional\n"
            "[req]\ndistinguished_name=dn\n[dn]\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n"
            "[v3_tsa]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n"
            % (d, d, d, d)
        )
    return cnf


def signer(d, ca, subject, eku, timestamp=None, issuer_der=None):
    """(certificate, key) paths in the temporary directory d"""
    key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    if not ca:
        if timestamp in ("legacy-raw-expired", "legacy-raw-expired-bad"):
            cnf = ca_init(d)
            rkey, rcsr, rcert = os.path.join(d, "rk.pem"), os.path.join(d, "r.csr"), os.path.join(d, "rc.pem")
            lcsr = os.path.join(d, "l.csr")
            ossl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Expired Test Root/O=Titania",
                 "-keyout", rkey, "-out", rcsr, "-config", cnf)
            ossl("ca", "-batch", "-notext", "-selfsign", "-config", cnf, "-keyfile", rkey, "-in", rcsr, "-out", rcert,
                 "-startdate", "20190101000000Z", "-enddate", "20350101000000Z", "-extensions", "v3_ca")
            ossl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Expired Signer/O=Titania",
                 "-keyout", key, "-out", lcsr, "-config", cnf)
            ossl("ca", "-batch", "-notext", "-config", cnf, "-cert", rcert, "-keyfile", rkey, "-in", lcsr, "-out", cert,
                 "-startdate", "20200101000000Z", "-enddate", "20210101000000Z", "-extensions", "v3_leaf")
            return cert, key
        extra = ["-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,digitalSignature,keyCertSign"] if timestamp else []
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Test Signer/O=Titania",
             "-days", "2", "-keyout", key, "-out", cert, *extra)
        if issuer_der:
            reissue(d, cert, key, open(issuer_der, "rb").read())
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


def reissue(d, cert, key, root):
    """the certificate with ROOT's subject as issuer and ROOT's key identifier as authority key identifier, signed by its own key"""
    subprocess.run(["openssl", "x509", "-in", cert, "-outform", "DER", "-out", os.path.join(d, "l.der")], check=True)
    leaf = open(os.path.join(d, "l.der"), "rb").read()
    rt = elements(elements(root)[0])
    kid = None
    for ext in elements(elements(rt[7])[0]):
        e = elements(ext)
        if e[0] == der(0x06, bytes.fromhex("551d0e")):
            kid = content(content(e[-1]))
    lt = elements(elements(leaf)[0])
    lt[3] = rt[5]
    exts = [x for x in elements(elements(lt[7])[0]) if elements(x)[0] != der(0x06, bytes.fromhex("551d23"))]
    exts.append(der(0x30, der(0x06, bytes.fromhex("551d23")) + der(0x04, der(0x30, der(0x80, kid)))))
    lt[7] = der(0xA3, der(0x30, b"".join(exts)))
    tbs = der(0x30, b"".join(lt))
    open(os.path.join(d, "tbs.der"), "wb").write(tbs)
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, "-out", os.path.join(d, "tbs.sig"), os.path.join(d, "tbs.der")], check=True)
    sig = open(os.path.join(d, "tbs.sig"), "rb").read()
    algid = der(0x30, der(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
    open(os.path.join(d, "l.der"), "wb").write(der(0x30, tbs + algid + der(0x03, b"\0" + sig)))
    subprocess.run(["openssl", "x509", "-inform", "DER", "-in", os.path.join(d, "l.der"), "-out", cert], check=True)


def timestamped(sig_der, d, cert, key, kind):
    """the CMS signature with a timestamp over its signer's signature value"""
    tkey, tcsr, tcert, ext = (os.path.join(d, n) for n in ("t.key", "t.csr", "t.pem", "t.cnf"))
    expired = kind in ("legacy-raw-expired", "legacy-raw-expired-bad")
    raw_pkcs1 = kind in ("legacy-raw", "legacy-raw-bad", "legacy-raw-expired", "legacy-raw-expired-bad")
    if expired:
        cnf = os.path.join(d, "ca.cnf")
        ossl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Expired Timestamper/O=Titania",
             "-keyout", tkey, "-out", tcsr, "-config", cnf)
        ossl("ca", "-batch", "-notext", "-config", cnf, "-cert", os.path.join(d, "rc.pem"),
             "-keyfile", os.path.join(d, "rk.pem"), "-in", tcsr, "-out", tcert,
             "-startdate", "20200101000000Z", "-enddate", "20210101000000Z", "-extensions", "v3_tsa")
    else:
        with open(ext, "w") as f:
            f.write("[v3]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
                    ("extendedKeyUsage=codeSigning\n" if kind == "legacy-noeku" else "extendedKeyUsage=critical,timeStamping\n"))
        ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Titania Test Timestamper/O=Titania", "-keyout", tkey, "-out", tcsr)
        ossl("x509", "-req", "-in", tcsr, "-CA", cert, "-CAkey", key, "-set_serial", str(int.from_bytes(os.urandom(8), "big")),
             "-days", "2", "-extfile", ext, "-extensions", "v3", "-out", tcert)
    subprocess.run(["openssl", "x509", "-in", tcert, "-outform", "DER", "-out", tcert + ".der"], check=True)
    tder = open(tcert + ".der", "rb").read()
    ci = elements(sig_der)
    sd = elements(elements(ci[1])[0])   # ContentInfo [0] { SignedData }
    si_set = sd[-1]; si = elements(si_set)[0]; sie = elements(si)
    sigval = content(sie[5])
    if kind == "rfc3161":
        open(os.path.join(d, "sv.bin"), "wb").write(sigval)
        with open(os.path.join(d, "ts.cnf"), "w") as f:
            f.write("[tsa]\ndefault_tsa=t\n[t]\nserial=%s\nsigner_cert=%s\nsigner_key=%s\nsigner_digest=sha256\n"
                    "default_policy=1.2.3.4.1\ndigests=sha256\ness_cert_id_alg=sha256\ncerts=%s\n" % (os.path.join(d, "serial"), tcert, tkey, tcert))
        open(os.path.join(d, "serial"), "w").write("01\n")
        ossl("ts", "-query", "-data", os.path.join(d, "sv.bin"), "-sha256", "-no_nonce", "-cert", "-out", os.path.join(d, "q.tsq"))
        ossl("ts", "-reply", "-config", os.path.join(d, "ts.cnf"), "-queryfile", os.path.join(d, "q.tsq"), "-token_out", "-out", os.path.join(d, "tok.der"))
        attr = der(0x30, der(0x06, bytes.fromhex("2b0601040182370303 01".replace(" ", ""))) + der(0x31, open(os.path.join(d, "tok.der"), "rb").read()))
    else:
        when = datetime.datetime(2020, 6, 1, 0, 0, 0, tzinfo=datetime.timezone.utc) if expired else (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2 if kind == "legacy-future" else 0))
        md_digest = hashlib.sha1(sigval).digest() if raw_pkcs1 else hashlib.sha256(sigval).digest()
        md_oid = bytes.fromhex("2b0e03021a") if raw_pkcs1 else bytes.fromhex("608648016503040201")
        attrs = [der(0x30, der(0x06, bytes.fromhex("2a864886f70d010903")) + der(0x31, der(0x06, bytes.fromhex("2a864886f70d010701")))),
                 der(0x30, der(0x06, bytes.fromhex("2a864886f70d010905")) + der(0x31, der(0x17, when.strftime("%y%m%d%H%M%SZ").encode()))),
                 der(0x30, der(0x06, bytes.fromhex("2a864886f70d010904")) + der(0x31, der(0x04, md_digest)))]
        attrs.sort()
        aset = der(0x31, b"".join(attrs))
        if raw_pkcs1:
            # Legacy VeriSign/Symantec TSA: PKCS#1 v1.5 over the raw digest (no DigestInfo wrapper).
            open(os.path.join(d, "a.hash"), "wb").write(hashlib.sha1(aset).digest())
            ossl("pkeyutl", "-sign", "-inkey", tkey, "-in", os.path.join(d, "a.hash"),
                 "-out", os.path.join(d, "a.sig"), "-pkeyopt", "rsa_padding_mode:pkcs1")
        else:
            open(os.path.join(d, "a.der"), "wb").write(aset)
            subprocess.run(["openssl", "dgst", "-sha256", "-sign", tkey, "-out", os.path.join(d, "a.sig"), os.path.join(d, "a.der")], check=True)
        csig = bytearray(open(os.path.join(d, "a.sig"), "rb").read())
        if kind in ("legacy-bad", "legacy-raw-bad", "legacy-raw-expired-bad"):
            csig[len(csig) // 2] ^= 1
        tt = elements(elements(tder)[0])
        if tt[0][0] != 0xA0:
            tt.insert(0, b"")
        cs = der(0x30, der(0x02, b"\x01") + der(0x30, tt[3] + tt[1]) + der(0x30, der(0x06, md_oid) + b"\x05\x00") +
                 der(0xA0, b"".join(attrs)) + der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00") + der(0x04, bytes(csig)))
        attr = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010906")) + der(0x31, cs))
        sd = [der(0xA0, content(x) + tder) if x[0] == 0xA0 else x for x in sd]   # the timestamper's certificate in the signature
    si = der(0x30, b"".join(sie) + der(0xA1, attr))
    sd[-1] = der(0x31, si)
    return der(0x30, ci[0] + der(0xA0, der(0x30, b"".join(sd))))


def pkcs7(digest, ca=None, subject="/C=US/O=Microsoft Corporation/CN=Microsoft Corporation", eku="codeSigning", timestamp=None, issuer_der=None):
    """the Authenticode PKCS#7 (DER) over a file's SHA-256 digest"""
    oid_pe_image = bytes.fromhex("060a2b06010401823702010f")      # 1.3.6.1.4.1.311.2.1.15
    oid_sha256 = bytes.fromhex("0609608648016503040201")          # 2.16.840.1.101.3.4.2.1
    pe_image_data = der(0x30, der(0x03, b"\0"))
    indirect = der(0x30, der(0x30, oid_pe_image + pe_image_data) + der(0x30, der(0x30, oid_sha256 + b"\x05\x00") + der(0x04, digest)))
    d = tempfile.mkdtemp()
    try:
        ind, sig = os.path.join(d, "ind.der"), os.path.join(d, "sig.der")
        open(ind, "wb").write(indirect)
        cert, key = signer(d, ca, subject, eku, timestamp, issuer_der)
        extra_certs = ["-certfile", os.path.join(d, "rc.pem")] if timestamp in ("legacy-raw-expired", "legacy-raw-expired-bad") else []
        ossl("cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.3.6.1.4.1.311.2.1.4", "-md", "sha256",
             "-in", ind, "-signer", cert, "-inkey", key, *extra_certs, "-outform", "DER", "-out", sig)
        out = open(sig, "rb").read()
        return timestamped(out, d, cert, key, timestamp) if timestamp else out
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
    ap.add_argument("--timestamp", choices=("rfc3161", "legacy", "legacy-future", "legacy-bad", "legacy-noeku",
                                            "legacy-raw", "legacy-raw-bad", "legacy-raw-expired", "legacy-raw-expired-bad"))
    ap.add_argument("--issuer-der")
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
    s = pkcs7(h, a.ca, a.subject, a.eku, a.timestamp, a.issuer_der)
    s += b"\0" * (-len(s) % 8)
    wincert = struct.pack("<IHH", 8 + len(s), 0x0200, 2) + s
    struct.pack_into("<II", data, secdir, off, len(wincert))
    open(a.out, "wb").write(bytes(data) + wincert)


if __name__ == "__main__":
    main()
