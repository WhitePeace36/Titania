#!/usr/bin/env python3
"""TLS echo server for tests/schannel.c: a fresh self-signed certificate for CN=localhost, TLS 1.2,
every received chunk is sent back upper-cased.
usage: tls_echo.py PORTFILE [SECONDS]"""
import os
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
            conn.sendall(data.upper())
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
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
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    with open(sys.argv[1], "w") as f:
        f.write(str(srv.getsockname()[1]))
    srv.settimeout(float(sys.argv[2]) if len(sys.argv) > 2 else 60.0)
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
    for f in (key, cert):
        os.unlink(f)
    os.rmdir(d)


if __name__ == "__main__":
    main()
