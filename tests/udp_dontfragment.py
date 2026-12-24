#!/usr/bin/env python3
"""udp_dontfragment.py COMMAND...: runs it with a port behind it and looks at the "don't fragment" bit of the UDP datagrams it
sends there over loopback: the first byte of each says what the bit has to be (test_sockets2_1440 df). Needs a network
namespace of its own in which it may open a packet socket (unshare -Urn), lo up."""
import socket
import subprocess
import sys

NAMES = {b"0 fresh", b"1 DF1", b"0 DF0", b"1 MD1", b"0 MD2", b"0 mapped"}
sniff = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
sniff.bind(("lo", 0))
sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sink.bind(("127.0.0.1", 0))
port = sink.getsockname()[1]
rc = subprocess.run(sys.argv[1:] + [str(port)], timeout=20).returncode
sniff.settimeout(0.2)
bad, seen = 0, set()
try:
    while True:
        p = sniff.recv(65536)[14:]
        u = p[(p[0] & 15) * 4:]
        if p[9] != 17 or int.from_bytes(u[2:4], "big") != port:
            continue
        bit, name = p[6] >> 6 & 1, u[8:]
        if bit != name[0] - ord("0") and name not in seen:
            bad += 1
            print("FAIL", name.decode(), "sent with the bit", bit)
        seen.add(name)
except socket.timeout:
    pass
if seen != NAMES:
    bad += 1
    print("FAIL: seen", sorted(seen))
if not bad and not rc:
    print("UDP DONTFRAGMENT OK")
sys.exit(1 if bad or rc else 0)
