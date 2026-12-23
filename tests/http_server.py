#!/usr/bin/env python3
"""Local HTTP/1.1 server for tests/wininet.c, tests/winhttp.c and tests/crypt32.c.
usage: http_server.py [--tls] PORTFILE [SECONDS [DIR]]  -- binds 127.0.0.1 on a free port, writes it to PORTFILE;
/files/NAME serves DIR/NAME (a plain name only). --tls: HTTPS with a fresh certificate for CN=titania-test
issued by a fresh "Titania Test CA" (both sent; needs the openssl command 3.0+). The TLS handshake runs in accept()
on the serving thread: one stalled TLS client delays the others (fine for these tests).
/count?p=PATH: how many requests for PATH (GET or POST) the server has received."""
import gzip
import http.server
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time


hits = {}   # path -> requests received
hits_lock = threading.Lock()


def count(path):
    with hits_lock:
        hits[path] = hits.get(path, 0) + 1


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        count(path)
        if path == "/count":
            with hits_lock:
                n = hits.get(query[2:] if query.startswith("p=") else "", 0)
            self.reply(200, str(n).encode(), [("Content-Type", "text/plain")])
        elif path.startswith("/pinned-made/"):   # /pinned-made/STATUS/TYPE/BODY[/nosniff], '-' for no type and for the '/' in it
            f = path.split("/")[2:]
            body = {"picture": bytes.fromhex("47494638396103000200800000ff00000000ff2c00000000030002000002050441100451003b"),   # 3x2
                    "broken": b"GIF89a\x03\x00\x02\x00\x80garbage garbage", "text": b"<html><body>log in</body></html>", "empty": b"",
                    "drawing1": b"<!--> by hand -->\n<!-- twice --><svg xmlns='http://www.w3.org/2000/svg'/>",
                    "drawing2": b"<!DOCTYPE svg>\n<svg xmlns='http://www.w3.org/2000/svg'/>",
                    "drawing3": b"<?xml version='1.0'?>\n<!DOCTYPE svg PUBLIC 'a' 'b' [ <!ENTITY c 'd'> ]>\n<svg xmlns='http://www.w3.org/2000/svg'/>",
                    "page": b"<!-- log in --><html><body><svg/></body></html>"}[f[2]]
            self.reply(int(f[0]), body, ([("Content-Type", f[1].replace("-", "/", 1))] if f[1] != "-" else []) + ([("X-Content-Type-Options", "nosniff")] if len(f) > 3 else []))
        elif path.startswith("/pinned-img"):   # a 1x1 picture
            self.reply(200, bytes.fromhex("47494638396101000100800000000000ffffff2c00000000010001000002024401003b"), [("Content-Type", "image/gif")])
        elif path.startswith("/pinned-css"):
            self.reply(200, b"p { color: red }", [("Content-Type", "text/css")])
        elif path.startswith("/pinned") or path == "/sync-pinned":   # counted requests (pinning tests)
            self.reply(200, b"pinned", [("Content-Type", "text/plain")])
        elif path == "/hello":
            self.reply(200, b"hello world", [("Content-Type", "text/plain"), ("X-Test", "abc"),
                                             ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")])
        elif path == "/slow":   # the reply after SECONDS (query), for asynchronous clients
            time.sleep(float(query or "1"))
            self.reply(200, b"slow", [("Content-Type", "text/plain")])
        elif path == "/big":
            n = int(query.split("=")[1]) if query.startswith("n=") else 1 << 20
            self.reply(200, bytes((i * 7 + 3) & 255 for i in range(n)), [("Content-Type", "application/octet-stream")])
        elif path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"part1", b"part2"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        elif path.startswith("/drip/"):   # 200 with a large body sent one byte every 0.2 s (a stalling server)
            self.send_response(200)
            self.send_header("Content-Length", "60000")
            self.end_headers()
            try:
                for _ in range(300):
                    self.wfile.write(b"x"); self.wfile.flush(); time.sleep(0.2)
            except OSError:
                pass
        elif path.startswith("/loop/"):   # a redirect to itself, forever
            self.reply(302, b"", [("Location", path)])
        elif path.startswith("/files/") and len(sys.argv) > 3 and "/" not in path[7:] and path[7:] not in ("", ".", ".."):
            try:
                data = open(os.path.join(sys.argv[3], path[7:]), "rb").read()
            except OSError:
                self.reply(404, b"nope")
            else:
                self.reply(200, data, [("Content-Type", "application/pkix-cert")])
        elif path == "/auth":   # credentials required (InternetErrorDlg)
            self.reply(401, b"denied", [("WWW-Authenticate", 'Basic realm="titania"')])
        elif path.startswith("/to-http/"):   # /to-http/PORT/PATH: a redirect to a plain server
            self.reply(302, b"", [("Location", "http://127.0.0.1:" + path[9:])])
        elif path == "/redirect":
            self.reply(302, b"", [("Location", "/hello")])
        elif path == "/setcookie":
            self.reply(200, b"ok", [("Set-Cookie", "tc=42; Path=/")])
        elif path == "/getcookie":
            self.reply(200, (self.headers.get("Cookie") or "").encode())
        elif path == "/headers":
            self.reply(200, "\n".join("%s: %s" % (k, v) for k, v in self.headers.items()).encode())
        elif path == "/gzip":
            body = b"compressed hello"
            if "gzip" in (self.headers.get("Accept-Encoding") or ""):
                self.reply(200, gzip.compress(body), [("Content-Encoding", "gzip")])
            else:
                self.reply(200, body)
        else:
            self.reply(404, b"nope")

    do_HEAD = do_GET

    def do_POST(self):
        count(self.path.partition("?")[0])
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self.reply(200, body, [("X-Method", self.command), ("X-Len", str(n))])

    do_PUT = do_POST

    def do_OPTIONS(self):   # /dav is a WebDAV class 1 and 2 server, everything else plain HTTP
        if self.path in ("/dav401", "/dav407"):   # a server that wants credentials first
            return self.reply(int(self.path[4:]), b"denied")
        dav = [("DAV", "1, 2")] if self.path == "/dav" else []
        if self.path == "/davlong":   # a header longer than the caller's first 1024-byte buffer
            dav = [("DAV", "1, " + "x" * 1500 + ", 3")]
        self.reply(200, b"", [("Allow", "OPTIONS, GET, HEAD, POST, PUT")] + dav)


def tls_context():
    d = tempfile.mkdtemp()
    f = {n: os.path.join(d, n) for n in ("ca.key", "ca.pem", "key.pem", "cert.pem")}
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
    subprocess.run(["openssl", "req", "-x509", *ec, "-subj", "/CN=Titania Test CA", "-keyout", f["ca.key"], "-out", f["ca.pem"]],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", *ec, "-subj", "/CN=titania-test", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-CA", f["ca.pem"], "-CAkey", f["ca.key"], "-keyout", f["key.pem"], "-out", f["cert.pem"]],
                   check=True, capture_output=True)
    with open(f["cert.pem"], "a") as out, open(f["ca.pem"]) as ca:   # the chain the server sends
        out.write(ca.read())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f["cert.pem"], f["key.pem"])
    for p in f.values():
        os.unlink(p)
    os.rmdir(d)
    return ctx


def main():
    tls = sys.argv[1] == "--tls"
    if tls:
        del sys.argv[1]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    if tls:
        srv.socket = tls_context().wrap_socket(srv.socket, server_side=True)
        srv.handle_error = lambda *a: None   # clients that cancel mid-request (tests do) break the TLS pipe
    with open(sys.argv[1], "w") as f:
        f.write(str(srv.server_address[1]))
    threading.Timer(float(sys.argv[2]) if len(sys.argv) > 2 else 60.0, srv.shutdown).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
