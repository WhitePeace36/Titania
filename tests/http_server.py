#!/usr/bin/env python3
"""Local HTTP/1.1 server for tests/wininet.c, tests/winhttp.c and tests/crypt32.c.
usage: http_server.py PORTFILE [SECONDS [DIR]]  -- binds 127.0.0.1 on a free port, writes it to PORTFILE;
/files/NAME serves DIR/NAME (a plain name only)."""
import gzip
import http.server
import os
import sys
import threading
import time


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
        if path == "/hello":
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
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        self.reply(200, body, [("X-Method", self.command), ("X-Len", str(n))])

    do_PUT = do_POST


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    with open(sys.argv[1], "w") as f:
        f.write(str(srv.server_address[1]))
    threading.Timer(float(sys.argv[2]) if len(sys.argv) > 2 else 60.0, srv.shutdown).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
