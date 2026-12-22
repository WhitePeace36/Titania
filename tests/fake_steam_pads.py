"""Synthetic evdev pads for tests/test_p4_peripherals_1440.c --evdev-check (Steam Input coexistence).

Creates three AF_UNIX SOCK_STREAM synthetic evdev nodes inside <dir>:
  event0  Unmanaged Thrustmaster HOTAS flight stick (044f:b10a) - lowest eventN!
  event1  Physical DualSense gamepad (054c:0ce6)
  event2  Steam Virtual Gamepad (28de:11ff, name "Steam Virtual Gamepad") - highest eventN!
"""
import os, select, socket, sys, time

d = sys.argv[1]
timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0

PADS = {
    "event0": (
        "TITANIA-PAD 1\nname Thrustmaster T.Flight HOTAS\nid 044f b10a\nbus 3\n"
        "key 0x120 0x121 0x122 0x123\n"
        "abs 0 -32768 32767\nabs 1 -32768 32767\nabs 5 0 255\nabs 6 0 255\n"
        "abs 16 -1 1\nabs 17 -1 1\nend\n"
    ),
    "event1": (
        "TITANIA-PAD 1\nname DualSense Wireless Controller\nid 054c 0ce6\nbus 3\n"
        "key 0x130 0x131 0x133 0x134 0x136 0x137 0x13a 0x13b 0x13c 0x13d 0x13e\n"
        "abs 0 -32768 32767\nabs 1 -32768 32767\nabs 2 0 255\nabs 3 -32768 32767\n"
        "abs 4 -32768 32767\nabs 5 0 255\nabs 16 -1 1\nabs 17 -1 1\nend\n"
    ),
    "event2": (
        "TITANIA-PAD 1\nname Steam Virtual Gamepad\nid 28de 11ff\nbus 6\n"
        "key 0x130 0x131 0x133 0x134 0x136 0x137 0x13a 0x13b 0x13c 0x13d 0x13e\n"
        "abs 0 -32768 32767\nabs 1 -32768 32767\nabs 2 0 255\nabs 3 -32768 32767\n"
        "abs 4 -32768 32767\nabs 5 0 255\nabs 16 -1 1\nabs 17 -1 1\nend\n"
    ),
}

os.makedirs(d, exist_ok=True)
listeners = {}
conns = []
for name, hdr in PADS.items():
    p = os.path.join(d, name)
    if os.path.exists(p):
        os.unlink(p)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(p)
    s.listen(8)
    s.setblocking(False)
    listeners[s] = hdr.encode()

print("FAKE STEAM PADS READY", flush=True)
end = time.time() + timeout
try:
    while time.time() < end:
        r, _, _ = select.select(list(listeners) + conns, [], [], 0.2)
        for s in r:
            if s in listeners:
                c, _ = s.accept()
                try:
                    c.sendall(listeners[s])
                    conns.append(c)
                except OSError:
                    c.close()
            else:
                try:
                    data = s.recv(64)
                except OSError:
                    data = b""
                if not data:
                    conns.remove(s)
                    s.close()
finally:
    for c in conns:
        c.close()
    for s in listeners:
        s.close()
    for name in PADS:
        try:
            os.unlink(os.path.join(d, name))
        except OSError:
            pass
