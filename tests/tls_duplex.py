#!/usr/bin/env python3
"""HTTPS server on 127.0.0.1 for tests/test_ws_tls_duplex_1440.c that reads and writes one connection at the same time.
It drives libssl directly: Python's ssl module cannot send a TLS 1.3 KeyUpdate or start a TLS 1.2 renegotiation.
The path of a connection's first request says what the server does with it:
  /duplex/M/N  sends N responses (every 4th behind a KeyUpdate that asks for one, TLS 1.3) while it reads M requests, then
               one with the number of good requests
  /reneg/M/N   the same, with renegotiations instead (use the TLS 1.2 port)
  /noread/N    sends N responses and reads nothing more
  /nosend/M    reads M requests, then sends the one response with their number
  /late/M/N    sends N responses, each behind a KeyUpdate that asks for one, and only then reads the M requests and sends
               the one with their number: the client answers the KeyUpdates while its own requests fill the socket
  /keys/1      sends nothing but KeyUpdates that ask for one, as fast as it can, and throws away what comes; /keys/0 reads nothing
  /silent      reads and sends nothing more
A connection that speaks LDAP instead (tests/test_ldap_shared_1440.c) gets its answers two by two, the second request's first;
if it begins with a search, it gets 24 entries of 1 MB, each behind a KeyUpdate, before anything else is read.
A connection that begins with a bind gets a yes to it and to every later one, and its other answers one by one.
A search below "keys" or "never" is answered like /keys/1 or /keys/0, after one below "stop" nothing is read or sent any more.
A connection that begins with plain LDAP goes on like that, one by one, until a StartTLS, which gets a yes and TLS.
What happens when the client ends the TLS (close_notify) says the name in its bind: "bye0" the server closes without an answer, "bye1" it
answers, and plain LDAP goes on, "bye2" it answers and closes, "bye3" nothing. Without such a name: behind a StartTLS it sends one more
answer that nobody waits for and then does like bye1, on a connection that was TLS from its start like bye0.
usage: tls_duplex.py PORTFILE CERTFILE SECONDS   (PORTFILE: "<TLS 1.3 port> <TLS 1.2 port>")"""
import ctypes
import ctypes.util
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

S = ctypes.CDLL(ctypes.util.find_library("ssl"))
C = ctypes.CDLL(ctypes.util.find_library("crypto"))
P, I, L = ctypes.c_void_p, ctypes.c_int, ctypes.c_long
for lib, name, res, args in ((S, "TLS_server_method", P, []), (S, "SSL_CTX_new", P, [P]), (S, "SSL_new", P, [P]), (S, "SSL_free", None, [P]),
                             (S, "SSL_CTX_ctrl", L, [P, I, L, P]), (S, "SSL_CTX_use_certificate_chain_file", I, [P, ctypes.c_char_p]),
                             (S, "SSL_CTX_use_PrivateKey_file", I, [P, ctypes.c_char_p, I]), (S, "SSL_set_fd", I, [P, I]),
                             (S, "SSL_accept", I, [P]), (S, "SSL_do_handshake", I, [P]), (S, "SSL_read", I, [P, P, I]),
                             (S, "SSL_write", I, [P, ctypes.c_char_p, I]), (S, "SSL_get_error", I, [P, I]), (S, "SSL_key_update", I, [P, I]),
                             (S, "SSL_renegotiate", I, [P]), (S, "SSL_renegotiate_pending", I, [P]),
                             (S, "SSL_shutdown", I, [P]), (C, "ERR_clear_error", None, [])):
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args
WANT_READ, WANT_WRITE, ZERO_RETURN = 2, 3, 6

BODY = ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">'
        '<s:Header><a:Action s:mustUnderstand="1">urn:titania:Rep</a:Action></s:Header><s:Body>'
        '<Rep xmlns="urn:titania:tls">%d</Rep></s:Body></s:Envelope>%s')


def response(value, pad):
    body = (BODY % (value, " " * pad)).encode()
    return b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n" % len(body) + body


class Conn:
    def __init__(self, sock, ctx):
        self.sock, self.ctx, self.ssl = sock, ctx, S.SSL_new(ctx)
        sock.setblocking(False)
        S.SSL_set_fd(self.ssl, sock.fileno())
        self.buf, self.inp, self.good, self.requests, self.path = ctypes.create_string_buffer(65536), bytearray(), 0, 0, None
        self.was_plain = self.plain = False
        self.bye = None

    def call(self, f, *a):
        """(result, SSL_get_error)"""
        C.ERR_clear_error()
        n = f(self.ssl, *a)
        return n, 0 if n > 0 else S.SSL_get_error(self.ssl, n)

    def wait(self, want, secs=0.05):
        fd = [self.sock.fileno()]
        select.select(fd, fd if want == WANT_WRITE else [], [], secs)

    def read(self):
        """False: nothing there; raises EOFError at the end"""
        if self.plain:
            try:
                b = self.sock.recv(65536)
            except BlockingIOError:
                return False
            if not b:
                raise EOFError
            self.inp += b
            self.parse()
            return True
        n, e = self.call(S.SSL_read, self.buf, 65536)
        if n > 0:
            self.inp += self.buf.raw[:n]
            self.parse()
            return True
        if e == ZERO_RETURN and self.bye == 3:
            self.sock.setblocking(True)
            self.sock.recv(1)
        if e == ZERO_RETURN and (self.was_plain if self.bye is None else self.bye in (1, 2)):
            if self.bye is None:
                self.write(b"\x30\x0c\x02\x01\x7e\x6f\x07\x0a\x01\x05\x04\x00\x04\x00")
            self.call(S.SSL_shutdown)
            if self.bye == 2:
                raise EOFError
            self.plain = True
            return False
        if e not in (WANT_READ, WANT_WRITE):
            raise EOFError
        return False

    def parse(self):
        if self.inp[:1] == b"\x30":
            self.path = "/ldap"
            return
        while True:
            end = self.inp.find(b"\r\n\r\n")
            if end < 0:
                return
            head = bytes(self.inp[:end])
            m = re.match(rb"POST (\S+) HTTP/1\.1\r\n", head)
            n = re.search(rb"\r\nContent-Length: (\d+)", head)
            if not m or not n:
                raise EOFError
            if len(self.inp) < end + 4 + int(n.group(1)):
                return
            body = bytes(self.inp[end + 4:end + 4 + int(n.group(1))])
            del self.inp[:end + 4 + len(body)]
            v = re.search(rb">([a-z]+)</Req>", body)
            text = v.group(1) if v else b""
            self.path = self.path or m.group(1).decode()
            if text and text == bytes([text[0]]) * len(text):
                self.good += 1
            self.requests += 1

    def write(self, out):
        while True:
            r, e = self.call(S.SSL_write, out, len(out))
            if r > 0:
                return
            if e not in (WANT_READ, WANT_WRITE):
                raise EOFError
            self.wait(e)

    def keys(self, reads):
        end, n = time.time() + 12, 0
        while time.time() < end:
            S.SSL_key_update(self.ssl, 1)
            while True:
                r, e = self.call(S.SSL_do_handshake)
                if r != 1 and e not in (WANT_READ, WANT_WRITE):
                    raise EOFError
                try:
                    n += 1
                    if reads and (r != 1 or n % 64 == 0) and not self.sock.recv(65536):
                        raise EOFError
                except BlockingIOError:
                    pass
                if r == 1:
                    break
                select.select([self.sock] if reads else [], [self.sock], [], 0.05)
                if time.time() > end:
                    return

    def accept(self):
        while True:
            n, e = self.call(S.SSL_accept)
            if n == 1:
                return
            if e not in (WANT_READ, WANT_WRITE):
                raise EOFError
            self.wait(e)

    def starttls(self, ident):
        """behind the request"""
        self.sock.sendall(b"\x30\x0c" + ident + b"\x78\x07\x0a\x01\x00\x04\x00\x04\x00")
        S.SSL_free(self.ssl)
        self.ssl = S.SSL_new(self.ctx)
        S.SSL_set_fd(self.ssl, self.sock.fileno())
        self.plain, self.was_plain, self.path = False, True, None
        self.accept()

    def ldap_answer(self, ident, op, code):
        out = bytes([0x30, 12, 2, 1, ident, op, 7, 10, 1, code, 4, 0, 4, 0])
        self.sock.sendall(out) if self.plain else self.write(out)

    def ldap_late(self):
        def tlv(tag, body):
            return bytes([tag, 0x84]) + len(body).to_bytes(4, "big") + body
        ident = bytes(self.inp[2:5])
        del self.inp[:2 + self.inp[1]]
        time.sleep(0.5)   # (a large compare fills the socket meanwhile)
        value = tlv(0x30, tlv(0x30, b"\x04\x02cn" + tlv(0x31, tlv(4, b"b" * (1 << 20)))))
        for _ in range(24):
            S.SSL_key_update(self.ssl, 1)
            self.write(tlv(0x30, ident + tlv(0x64, b"\x04\x04cn=a" + value)))
        self.write(b"\x30\x0c" + ident + b"\x65\x07\x0a\x01\x00\x04\x00\x04\x00")
        while len(self.inp) < 6 or len(self.inp) < 2 + (self.inp[1] & 127) + int.from_bytes(self.inp[2:2 + (self.inp[1] & 127)], "big"):
            if not self.read():
                self.wait(WANT_READ)
        head = 2 + (self.inp[1] & 127)
        ident = bytes(self.inp[head:head + 3])
        del self.inp[:head + int.from_bytes(self.inp[2:head], "big")]
        self.write(b"\x30\x0c" + ident + b"\x6f\x07\x0a\x01\x06\x04\x00\x04\x00")

    def serve(self):
        self.sock.setblocking(True)
        self.plain = self.sock.recv(1, socket.MSG_PEEK) == b"\x30"
        self.sock.setblocking(False)
        if not self.plain:
            self.accept()
        while not self.path:
            if not self.read():
                self.wait(WANT_READ)
            if self.plain and self.path and self.inp[5] == 0x77:   # (a StartTLS as the first request: what follows it counts as the first)
                ident = bytes(self.inp[2:5])
                self.inp.clear()
                self.starttls(ident)
        what, *a = self.path.strip("/").split("/")
        a = [int(x) for x in a]
        if what == "ldap" and not self.plain and len(self.inp) > 5 and self.inp[5] == 0x63:
            if b"stop" in self.inp:
                time.sleep(6)
                return
            if b"keys" in self.inp or b"never" in self.inp:
                return self.keys(b"keys" in self.inp)
            self.ldap_late()
        if what == "ldap":
            ids, bound = [], len(self.inp) > 5 and self.inp[5] == 0x60
            while True:
                while len(self.inp) >= 2 and len(self.inp) >= 2 + self.inp[1]:   # (short messages, ids below 128)
                    op, ident = self.inp[5], self.inp[4]
                    message = bytes(self.inp[:2 + self.inp[1]])
                    del self.inp[:len(message)]
                    if op == 0x60:
                        bye = re.search(rb"bye(\d)", message)
                        self.bye = int(bye.group(1)) if bye else self.bye
                        self.ldap_answer(ident, 0x61, 0)
                    elif op == 0x77 and self.plain:
                        self.starttls(message[2:5])
                    elif op == 0x63 and (bound or self.plain):
                        self.ldap_answer(ident, 0x65, 0)
                    elif op not in (0x50, 0x42):   # (an abandon and an unbind have no answer)
                        ids.append(ident)
                while self.plain and ids:
                    self.ldap_answer(ids.pop(0), 0x6f, 6)
                while len(ids) >= (1 if bound else 2):
                    for i in ids[1::-1]:   # compareTrue
                        out = bytes([0x30, 12, 2, 1, i, 0x6f, 7, 10, 1, 6, 4, 0, 4, 0])
                        self.call(S.SSL_write, out, len(out))
                    del ids[:2]
                if not self.read():
                    self.wait(WANT_READ)
        if what == "keys":
            return self.keys(a[0])
        if what == "silent":
            time.sleep(6)
            return
        reads = what not in ("noread", "late")
        if what == "late":
            time.sleep(0.5)   # (its requests fill the socket meanwhile)
        m = {"duplex": a[0], "late": a[0], "reneg": a[0], "nosend": a[0], "noread": 0}[what] if a else 0
        n = {"duplex": a[-1], "late": a[-1], "reneg": a[-1], "nosend": 0, "noread": a[0]}[what] if a else 0
        sent, last, out, handshake = 0, False, None, False
        while True:
            busy = False
            reads = reads or (what == "late" and sent >= n and out is None)
            if handshake:   # a TLS 1.2 renegotiation: no application data of ours until it is over
                r, e = self.call(S.SSL_do_handshake)
                if r != 1 and e not in (WANT_READ, WANT_WRITE):
                    raise EOFError
                handshake = r != 1 or S.SSL_renegotiate_pending(self.ssl) != 0
            if reads or handshake:
                busy = self.read()
            if out is None and not handshake:
                if sent < n:
                    if what == "late" or (what == "duplex" and sent % 4 == 3):
                        S.SSL_key_update(self.ssl, 1)
                    if what == "reneg" and sent % 50 == 49:
                        S.SSL_renegotiate(self.ssl)
                        handshake = True
                    out = response(sent, 100 + sent * 997 % 9000)
                    sent += 1
                    if handshake:
                        continue
                elif not last and reads and self.requests >= m:
                    out, last = response(self.good, 0), True
            if out is not None and not handshake:
                r, e = self.call(S.SSL_write, out, len(out))
                if r > 0:
                    out, busy = None, True
                elif e not in (WANT_READ, WANT_WRITE):
                    raise EOFError
            if not busy:
                if not reads and out is None and sent >= n:
                    time.sleep(6)
                    return
                self.wait(WANT_WRITE if out is not None and not handshake else WANT_READ)

    def run(self):
        try:
            self.serve()
        except (EOFError, OSError):
            pass
        S.SSL_free(self.ssl)
        self.sock.close()


def listener(ctx, life):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # (before the connections: a receive window that shrinks can stop both directions of a full connection for good)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(life)

    def loop():
        try:
            while True:
                threading.Thread(target=Conn(srv.accept()[0], ctx).run, daemon=True).start()
        except socket.timeout:
            pass
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv.getsockname()[1], t


def main():
    portfile, certfile, life = sys.argv[1], sys.argv[2], float(sys.argv[3])
    d = tempfile.mkdtemp()
    key = os.path.join(d, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-days", "2", "-keyout", key, "-out", certfile], check=True, capture_output=True)
    ports = []
    for version in (0x0304, 0x0303):
        ctx = S.SSL_CTX_new(S.TLS_server_method())
        S.SSL_CTX_ctrl(ctx, 123, version, None)   # SSL_CTX_set_min_proto_version
        S.SSL_CTX_ctrl(ctx, 124, version, None)   # SSL_CTX_set_max_proto_version
        if S.SSL_CTX_use_certificate_chain_file(ctx, certfile.encode()) != 1 or S.SSL_CTX_use_PrivateKey_file(ctx, key.encode(), 1) != 1:
            sys.exit("certificate")
        ports.append(listener(ctx, life))
    shutil.rmtree(d, ignore_errors=True)
    with open(portfile + ".new", "w") as f:
        f.write("%d %d" % (ports[0][0], ports[1][0]))
    os.rename(portfile + ".new", portfile)
    ports[0][1].join()


if __name__ == "__main__":
    main()
