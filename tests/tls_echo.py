#!/usr/bin/env python3
"""TLS echo server for tests/schannel.c: a fresh self-signed certificate for CN=localhost, TLS 1.2,
every received chunk is sent back upper-cased ("RESUMED?" is answered YES or NO: whether the
connection resumed a session).
With CHAINPORTFILE a second listener serves CN=localhost issued by an intermediate CA (the chain
leaf + intermediate, the root never sent), its port written there.
usage: tls_echo.py PORTFILE [SECONDS [CHAINPORTFILE]]"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading


def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            if data == b"RESUMED?":
                conn.sendall(b"YES" if conn.session_reused else b"NO")
                continue
            conn.sendall(data.upper())
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_chain(d):
    """root -> intermediate -> leaf (CN=localhost); returns (chain file: leaf + intermediate, leaf key)"""
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    p = lambda n: os.path.join(d, n)
    with open(p("ca.ext"), "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    with open(p("leaf.ext"), "w") as f:
        f.write("basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\n")
    openssl("req", "-x509", *ec, "-subj", "/CN=Titania Test Root", "-days", "2", "-keyout", p("root.key"), "-out", p("root.pem"),
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", "-new", *ec, "-subj", "/CN=Titania Test Intermediate", "-keyout", p("int.key"), "-out", p("int.csr"))
    openssl("x509", "-req", "-in", p("int.csr"), "-CA", p("root.pem"), "-CAkey", p("root.key"), "-set_serial", "2", "-days", "2",
            "-extfile", p("ca.ext"), "-out", p("int.pem"))
    openssl("req", "-new", *ec, "-subj", "/CN=localhost", "-keyout", p("leaf.key"), "-out", p("leaf.csr"))
    openssl("x509", "-req", "-in", p("leaf.csr"), "-CA", p("int.pem"), "-CAkey", p("int.key"), "-set_serial", "3", "-days", "2",
            "-extfile", p("leaf.ext"), "-out", p("leaf.pem"))
    with open(p("chain.pem"), "w") as f:
        f.write(open(p("leaf.pem")).read() + open(p("int.pem")).read())
    return p("chain.pem"), p("leaf.key")


def listen(ctx, portfile, life):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    with open(portfile, "w") as f:
        f.write(str(srv.getsockname()[1]))
    srv.settimeout(life)
    try:
        while True:
            c, _ = srv.accept()
            try:
                t = ctx.wrap_socket(c, server_side=True)
            except (ssl.SSLError, OSError):
                c.close()   # the client rejected our certificate: expected in one test
                continue
            threading.Thread(target=serve, args=(t,), daemon=True).start()
    except socket.timeout:
        pass


def main():
    d = tempfile.mkdtemp()
    key, cert = os.path.join(d, "key.pem"), os.path.join(d, "cert.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "2",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    life = float(sys.argv[2]) if len(sys.argv) > 2 else 60.0
    if len(sys.argv) > 3:
        chain, leaf_key = make_chain(d)
        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cctx.maximum_version = ssl.TLSVersion.TLSv1_2
        cctx.load_cert_chain(chain, leaf_key)
        threading.Thread(target=listen, args=(cctx, sys.argv[3], life), daemon=True).start()
    listen(ctx, sys.argv[1], life)
    shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
