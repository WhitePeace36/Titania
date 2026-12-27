"""Synthetic gamepads for tests/test_deadlock_axis_hkl_1440.c.

Tests initial EVIOCGABS (via <path>.state) on unsigned [0, 255] and [0, 65535]
stick axes, real EV_ABS full-deflection events, SYN_DROPPED resync, and genuine
held-at-startup axes/buttons.
"""
import os, struct, sys, time

EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
root = sys.argv[1]
d = os.path.join(root, "input")
SYN, KEY, ABS = 0, 1, 3
SYN_DROPPED = 3
X, Y, Z, RX, RY, RZ, GAS, BRAKE, HAT0X, HAT0Y = 0, 1, 2, 3, 4, 5, 9, 10, 16, 17
A = 0x130
XBOX = [A, 0x131, 0x133, 0x134, 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e]
HAT = [(HAT0X, -1, 1), (HAT0Y, -1, 1)]
dev = {}

def write_state(node, entries):
    with open(os.path.join(d, node + ".state"), "w") as f:
        for t, c, v in entries:
            f.write(f"{t} {c} {v}\n")

def send(node, *events):
    os.write(dev[node], b"".join(struct.pack(EV_FMT, 0, 0, *e) for e in (*events, (SYN, 0, 0))))

def plug(node, name, vid, pid, axes, state_entries):
    write_state(node, state_entries)
    path = os.path.join(d, node)
    os.mkfifo(path)
    end = time.time() + 10
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > end:
                sys.exit("nobody opened " + node)
            time.sleep(0.005)
    os.set_blocking(fd, True)
    dev[node] = fd
    hdr = (f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\n"
           f"key {' '.join(map(hex, XBOX))}\n"
           + "".join(f"abs {c} {lo} {hi}\n" for c, lo, hi in axes)
           + "end\n")
    os.write(fd, hdr.encode())

def step1():
    # Pad 0: DualSense-like [0, 255] sticks + [0, 255] triggers, all-zero initial state
    ds_axes = [(X, 0, 255), (Y, 0, 255), (RX, 0, 255), (RY, 0, 255), (Z, 0, 255), (RZ, 0, 255)] + HAT
    ds_zero = [(ABS, a, 0) for a in (X, Y, RX, RY, Z, RZ, HAT0X, HAT0Y)]
    plug("event1", "DualSense Uninit", 0x054C, 0x0CE6, ds_axes, ds_zero)

    # Pad 1: Android/BT [0, 65535] sticks on X/Y/Z/RZ + GAS/BRAKE triggers, all-zero initial state
    bt_axes = [(X, 0, 65535), (Y, 0, 65535), (Z, 0, 65535), (RZ, 0, 65535), (GAS, 0, 1023), (BRAKE, 0, 1023)] + HAT
    bt_zero = [(ABS, a, 0) for a in (X, Y, Z, RZ, GAS, BRAKE, HAT0X, HAT0Y)]
    plug("event2", "BT Pad Uninit", 0x1209, 0x0041, bt_axes, bt_zero)

    # Pad 2: DualSense-like genuinely held full-left (ABS_X=0, ABS_Y=128) at startup
    held_axis = [(ABS, X, 0), (ABS, Y, 128), (ABS, RX, 128), (ABS, RY, 128), (ABS, Z, 0), (ABS, RZ, 0)]
    plug("event3", "DualSense HeldLeft", 0x054C, 0x0CE6, ds_axes, held_axis)

    # Pad 3: DualSense-like with BTN_SOUTH held + axes 0 at startup (not uninitialized)
    held_btn = [(KEY, A, 1)] + [(ABS, a, 0) for a in (X, Y, RX, RY, Z, RZ)]
    plug("event4", "DualSense HeldBtn", 0x054C, 0x0CE6, ds_axes, held_btn)

def step2():
    # Real EV_ABS full-deflection + triggers on Pad 0 and Pad 1
    send("event1", (ABS, X, 0), (ABS, Y, 255), (ABS, RX, 255), (ABS, RY, 0), (ABS, Z, 255), (ABS, RZ, 128))
    send("event2", (ABS, X, 65535), (ABS, Y, 0), (ABS, Z, 65535), (ABS, RZ, 0), (ABS, BRAKE, 1023), (ABS, GAS, 1023))

def step3():
    # Recenter Pad 0 via real events
    send("event1", (ABS, X, 128), (ABS, Y, 128), (ABS, RX, 128), (ABS, RY, 128), (ABS, Z, 0), (ABS, RZ, 0))

def step4():
    # SYN_DROPPED on Pad 0 with all-zero .state MUST preserve real 0 (-32768/+32767)
    write_state("event1", [(ABS, a, 0) for a in (X, Y, RX, RY, Z, RZ)])
    send("event1", (SYN, SYN_DROPPED, 0))

steps = [step1, step2, step3, step4]
end = time.time() + 15
n = 1
while time.time() < end and not os.path.exists(os.path.join(root, "go0")):
    if n <= len(steps) and os.path.exists(os.path.join(root, f"go{n}")):
        steps[n - 1]()
        n += 1
    time.sleep(0.005)
for fd in dev.values():
    try: os.close(fd)
    except OSError: pass
