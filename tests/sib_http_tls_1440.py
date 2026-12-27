#!/usr/bin/env python3
"""
Local 18-origin TLS 1.2 server helper for test_sib_http_urlmon_1440.
Generates 1 Root CA -> 1 Intermediate CA -> 18 distinct leaf certs (SAN IP:127.0.0.1),
starts 18 TLS 1.2 servers (Connection: close + session resumption enabled),
and runs the given command with <ports_csv> <root_ca_der> appended.
"""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

N_ORIGINS = 18


def gen_certs(d):
    def run(*a):
        subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{d}/ca.key")
    run(
        "openssl", "req", "-x509", "-new", "-key", f"{d}/ca.key", "-days", "2",
        "-subj", "/CN=TitaniaTestRoot1440",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", f"{d}/ca.pem",
    )
    run("openssl", "x509", "-in", f"{d}/ca.pem", "-outform", "DER", "-out", f"{d}/ca.der")

    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{d}/int.key")
    run("openssl", "req", "-new", "-key", f"{d}/int.key", "-subj", "/CN=TitaniaTestInter1440", "-out", f"{d}/int.csr")
    with open(f"{d}/ext_ca.cnf", "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    run(
        "openssl", "x509", "-req", "-in", f"{d}/int.csr",
        "-CA", f"{d}/ca.pem", "-CAkey", f"{d}/ca.key", "-set_serial", "10",
        "-days", "2", "-extfile", f"{d}/ext_ca.cnf", "-out", f"{d}/int.pem",
    )
    with open(f"{d}/int.pem", "rb") as f:
        int_pem = f.read()

    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{d}/leaf.key")
    run("openssl", "req", "-new", "-key", f"{d}/leaf.key", "-subj", "/CN=127.0.0.1", "-out", f"{d}/leaf.csr")
    with open(f"{d}/ext_leaf.cnf", "w") as f:
        f.write(
            "subjectAltName=IP:127.0.0.1\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
        )

    chains = []
    for i in range(N_ORIGINS):
        leaf_pem = f"{d}/leaf_{i}.pem"
        run(
            "openssl", "x509", "-req", "-in", f"{d}/leaf.csr",
            "-CA", f"{d}/int.pem", "-CAkey", f"{d}/int.key", "-set_serial", str(100 + i),
            "-days", "2", "-extfile", f"{d}/ext_leaf.cnf", "-out", leaf_pem,
        )
        chain_pem = f"{d}/chain_{i}.pem"
        with open(leaf_pem, "rb") as f:
            lp = f.read()
        with open(chain_pem, "wb") as f:
            f.write(lp)
            f.write(int_pem)
        chains.append(chain_pem)
    return f"{d}/ca.der", f"{d}/leaf.key", chains


def serve_one(lsock, ctx, stop_ev):
    lsock.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            conn, _ = lsock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            conn.settimeout(5.0)
            with ctx.wrap_socket(conn, server_side=True) as tls:
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: sib_http_tls_1440.py <cmd...>\n")
        return 2
    cmd = sys.argv[1:]
    stop_ev = threading.Event()
    socks = []
    threads = []
    with tempfile.TemporaryDirectory(prefix="tt-sib-tls-") as d:
        ca_der, leaf_key, chains = gen_certs(d)
        ports = []
        for i, chain_pem in enumerate(chains):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=chain_pem, keyfile=leaf_key)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", 0))
            s.listen(16)
            ports.append(str(s.getsockname()[1]))
            socks.append(s)
            t = threading.Thread(target=serve_one, args=(s, ctx, stop_ev), daemon=True)
            t.start()
            threads.append(t)

        env = os.environ.copy()
        for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            env.pop(k, None)
        env.setdefault("WAYLAND_DISPLAY", f"titania-none-{os.getpid()}")
        env.setdefault("PIPEWIRE_REMOTE", "titania-no-such-server")
        env["TITANIA_STRICT"] = "1"
        try:
            proc = subprocess.run(cmd + [",".join(ports), ca_der], env=env)
            return proc.returncode
        finally:
            stop_ev.set()
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass
            for t in threads:
                t.join(timeout=1.0)


if __name__ == "__main__":
    sys.exit(main())
