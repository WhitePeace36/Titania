#!/usr/bin/env python3
"""HTTPS servers whose certificates one fresh test CA issued, for the revocation tests (needs the openssl command 3.0+).
usage: revocation_server.py PORTFILE CAFILE SECONDS   -- CAFILE: the CA (DER); PORTFILE: "PLAIN GOOD REVOKED NONE OFFLINE CHAIN", ports of 127.0.0.1:
PLAIN: http; /ca.crl is the CA's list, from /revoke on one that has GOOD too, /count the requests that the https servers received so far, in this order
GOOD, REVOKED: their certificates name /ca.crl; NONE: names no list; OFFLINE: names a list where nothing listens;
CHAIN: names no list, but the intermediate CA that issued it is as OFFLINE
every https server: /to/PORT/PATH redirects to https://127.0.0.1:PORT/PATH, anything else is a small answer"""
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

NAMES = ("good", "revoked", "none", "offline", "chain")
hits = dict.fromkeys(NAMES, 0)
crl = later = b""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self):
        global crl
        if self.command == "POST":
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
        status, extra, body = 200, [], b"<Rep/>"
        if self.server.name:
            hits[self.server.name] += 1
            if self.path.startswith("/to/"):
                status, extra = 302, [("Location", "https://127.0.0.1:" + self.path[4:])]
        elif self.path == "/ca.crl":
            body = crl
        elif self.path == "/revoke":
            crl = later
        elif self.path == "/count":
            body = " ".join(str(hits[n]) for n in NAMES).encode()
        self.send_response(status)
        for k, v in extra + [("Content-Type", "application/soap+xml; charset=utf-8"), ("Content-Length", str(len(body)))]:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = answer


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, name, ctx):
        self.name, self.ctx = name, ctx
        super().__init__(("127.0.0.1", 0), Handler)

    def finish_request(self, request, client):   # on the connection's own thread: the handshake holds up nobody
        if self.ctx:
            request = self.ctx.wrap_socket(request, server_side=True)
        super().finish_request(request, client)

    def handle_error(self, request, client):   # a client that turns the certificate away
        pass


def main():
    global crl, later
    portfile, cafile, life = sys.argv[1], sys.argv[2], float(sys.argv[3])
    d = tempfile.mkdtemp()

    def openssl(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
    openssl("req", "-x509", *ec, "-subj", "/CN=Titania Revocation CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", os.path.abspath(cafile))
    plain = Server("", None)
    dead = socket.socket()   # bound, never listens
    dead.bind(("127.0.0.1", 0))
    servers = [plain]
    openssl("req", "-x509", *ec, "-subj", "/CN=intermediate", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
            "-addext", "crlDistributionPoints=URI:http://127.0.0.1:%d/ca.crl" % dead.getsockname()[1], "-set_serial", "4096",
            "-CA", "ca.pem", "-CAkey", "ca.key", "-keyout", "intermediate.key", "-out", "intermediate.pem")
    for serial, name in enumerate(NAMES, 0x1001):
        port = {"none": 0, "chain": 0, "offline": dead.getsockname()[1]}.get(name, plain.server_port)
        issuer = "intermediate" if name == "chain" else "ca"
        openssl("req", "-x509", *ec, "-subj", "/CN=" + name, "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE",
                *(["-addext", "crlDistributionPoints=URI:http://127.0.0.1:%d/ca.crl" % port] if port else []),
                "-set_serial", str(serial), "-CA", issuer + ".pem", "-CAkey", issuer + ".key", "-keyout", "key.pem", "-out", "cert.pem")
        with open(os.path.join(d, "cert.pem"), "a") as out:   # the chain the server sends
            for ca in (["intermediate.pem"] if name == "chain" else []) + ["ca.pem"]:
                with open(os.path.join(d, ca)) as f:
                    out.write(f.read())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(d, "cert.pem"), os.path.join(d, "key.pem"))
        servers.append(Server(name, ctx))
    stamp = [time.strftime("%y%m%d%H%M%SZ", time.gmtime(time.time() + s)) for s in (86400, -3600)]
    with open(os.path.join(d, "ca.cnf"), "w") as f:
        f.write("[ca]\ndefault_ca=x\n[x]\ndatabase=index.txt\ndefault_md=sha256\ndefault_crl_days=1\n")
    lists = []
    for serial, name in ((0x1002, "revoked"), (0x1001, "good")):
        with open(os.path.join(d, "index.txt"), "a") as f:
            f.write("R\t%s\t%s\t%x\tunknown\t/CN=%s\n" % (*stamp, serial, name))
        openssl("ca", "-config", "ca.cnf", "-gencrl", "-cert", "ca.pem", "-keyfile", "ca.key", "-out", "crl.pem")
        openssl("crl", "-in", "crl.pem", "-outform", "DER", "-out", "crl.der")
        with open(os.path.join(d, "crl.der"), "rb") as f:
            lists.append(f.read())
    crl, later = lists
    shutil.rmtree(d, ignore_errors=True)
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    with open(portfile + ".new", "w") as f:
        f.write(" ".join(str(s.server_port) for s in servers))
    os.rename(portfile + ".new", portfile)
    time.sleep(life)


if __name__ == "__main__":
    main()
