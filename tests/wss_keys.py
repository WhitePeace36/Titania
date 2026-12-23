#!/usr/bin/env python3
"""WebSocket server over TLS on 127.0.0.1 for tests/test_winhttpws_keys_1440.c. It drives libssl directly: Python's ssl
module cannot send a KeyUpdate. The path says what follows the upgrade:
  /flood/S   nothing but KeyUpdates that ask for one, as fast as it can, for S seconds or until the client goes; what comes is thrown away
  /late/N    N text messages "0", "1", ... 20 ms apart, each behind a KeyUpdate that asks for one, and nothing is read meanwhile;
             then one client message is read and answered with "<bytes> ok", if byte i is i % 251
  /gone/0    one text message "bye", then the connection ends without a TLS alert
  /reneg/N   (TLS 1.2 port) N times: asks for a renegotiation, reads one client message and answers it as above
usage: wss_keys.py PORTFILE SECONDS   (PORTFILE: "<TLS 1.3 port> <TLS 1.2 port>")"""
import base64
import ctypes
import ctypes.util
import hashlib
import os
import re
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
for lib, name, res, args in ((S, "TLS_server_method", P, []), (S, "SSL_CTX_new", P, [P]), (S, "SSL_new", P, [P]),
                             (S, "SSL_CTX_ctrl", L, [P, I, L, P]), (S, "SSL_CTX_use_certificate_chain_file", I, [P, ctypes.c_char_p]),
                             (S, "SSL_CTX_use_PrivateKey_file", I, [P, ctypes.c_char_p, I]), (S, "SSL_set_fd", I, [P, I]),
                             (S, "SSL_accept", I, [P]), (S, "SSL_do_handshake", I, [P]), (S, "SSL_read", I, [P, P, I]),
                             (S, "SSL_renegotiate", I, [P]), (S, "SSL_renegotiate_pending", I, [P]), (S, "SSL_get_error", I, [P, I]), (S, "SSL_write", I, [P, ctypes.c_char_p, I]), (S, "SSL_key_update", I, [P, I]), (S, "SSL_set0_wbio", None, [P, P]),
                             (C, "BIO_new", P, [P]), (C, "BIO_s_mem", P, []), (C, "BIO_read", I, [P, P, I])):
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args


class Conn:
    def __init__(self, sock, ctx):
        self.sock, self.ssl = sock, S.SSL_new(ctx)
        S.SSL_set_fd(self.ssl, sock.fileno())
        self.buf, self.inp = ctypes.create_string_buffer(65536), bytearray()

    def more(self):
        n = S.SSL_read(self.ssl, self.buf, 65536)
        if n <= 0 and S.SSL_get_error(self.ssl, n) != 2:   # SSL_ERROR_WANT_READ: a record without data
            raise EOFError
        n = max(n, 0)
        self.inp += self.buf.raw[:n]

    def take(self, n):
        while len(self.inp) < n:
            self.more()
        r = bytes(self.inp[:n])
        del self.inp[:n]
        return r

    def write(self, data):
        if S.SSL_write(self.ssl, data, len(data)) != len(data):
            raise EOFError

    def key_update(self):
        if S.SSL_key_update(self.ssl, 1) != 1 or S.SSL_do_handshake(self.ssl) != 1:
            raise EOFError

    def flood(self, secs):
        bio, gone = C.BIO_new(C.BIO_s_mem()), threading.Event()
        S.SSL_set0_wbio(self.ssl, bio)

        def drain():
            try:
                while self.sock.recv(1 << 20):
                    pass
            except OSError:
                pass
            gone.set()
        threading.Thread(target=drain, daemon=True).start()
        end = time.monotonic() + secs
        while time.monotonic() < end and not gone.is_set():
            for _ in range(64):
                self.key_update()
            n = C.BIO_read(bio, self.buf, 65536)
            self.sock.sendall(self.buf.raw[:n])

    def message(self):
        out = bytearray()
        while True:
            b0, n = self.take(2)
            mask, n = n & 128, n & 127
            n = int.from_bytes(self.take(2 if n == 126 else 8), "big") if n > 125 else n
            key = self.take(4) if mask else b"\0\0\0\0"
            data = self.take(n)
            pad = (key * (n // 4 + 1))[:n]
            data = (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")
            if b0 & 15 < 8:
                out += data
                if b0 & 128:
                    return bytes(out)

    def answer(self):
        m = self.message()
        while S.SSL_renegotiate_pending(self.ssl):   # a client need not take data during a handshake
            self.more()
        self.text("%d %s" % (len(m), "ok" if m == (bytes(range(251)) * (len(m) // 251 + 1))[:len(m)] else "garbled"))

    def text(self, s):
        self.write(bytes([0x81, len(s)]) + s.encode())

    def run(self):
        try:
            if S.SSL_accept(self.ssl) != 1:
                return
            while b"\r\n\r\n" not in self.inp:
                self.more()
            head = bytes(self.inp)
            self.inp.clear()
            what, n = re.match(rb"GET /(\w+)/(\d+) ", head).groups()
            key = re.search(rb"(?i)\r\nSec-WebSocket-Key: (\S+)", head).group(1)
            accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            self.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            if what == b"flood":
                self.flood(int(n))
            elif what == b"gone":
                self.text("bye")
            elif what == b"reneg":
                for i in range(int(n)):
                    if S.SSL_renegotiate(self.ssl) != 1 or S.SSL_do_handshake(self.ssl) != 1:
                        raise EOFError
                    self.answer()
                self.more()
            else:
                for i in range(int(n)):
                    time.sleep(0.02)
                    self.key_update()
                    self.text(str(i))
                self.answer()
                self.more()
        except (EOFError, OSError):
            pass
        finally:
            self.sock.close()


def main():
    portfile, life = sys.argv[1], float(sys.argv[2])
    d = tempfile.mkdtemp()
    key, cert = os.path.join(d, "key.pem"), os.path.join(d, "cert.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=127.0.0.1",
                    "-days", "2", "-keyout", key, "-out", cert], check=True, capture_output=True)
    ports = []
    for version in (0x0304, 0x0303):
        ctx = S.SSL_CTX_new(S.TLS_server_method())
        S.SSL_CTX_ctrl(ctx, 123, version, None)   # SSL_CTX_set_min_proto_version
        S.SSL_CTX_ctrl(ctx, 124, version, None)   # SSL_CTX_set_max_proto_version
        S.SSL_CTX_ctrl(ctx, 78, 4, None)          # SSL_CTX_clear_mode SSL_MODE_AUTO_RETRY
        if S.SSL_CTX_use_certificate_chain_file(ctx, cert.encode()) != 1 or S.SSL_CTX_use_PrivateKey_file(ctx, key.encode(), 1) != 1:
            sys.exit("certificate")
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        ports.append(srv.getsockname()[1])
        threading.Thread(target=serve, args=(srv, ctx), daemon=True).start()
    shutil.rmtree(d, ignore_errors=True)
    with open(portfile + ".new", "w") as f:
        f.write("%d %d" % tuple(ports))
    os.rename(portfile + ".new", portfile)
    time.sleep(life)


def serve(srv, ctx):
    while True:
        s = srv.accept()[0]
        threading.Thread(target=Conn(s, ctx).run, daemon=True).start()


if __name__ == "__main__":
    main()
