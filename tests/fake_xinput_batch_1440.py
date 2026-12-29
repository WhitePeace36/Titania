"""Synthetic evdev pads for tests/test_xinput_batch_1440.c (B20-CONTROLLERS-XINPUT).

Usage: fake_xinput_batch_1440.py DIR   (DIR/input: TITANIA_INPUT_DIR, DIR: TITANIA_SYSFS)
"""
import os, struct, sys, time

EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
WORD = 64 if ("64" in os.uname().machine or os.uname().machine == "s390x") else 32
root = sys.argv[1]
d = os.path.join(root, "input")
SYN, KEY, ABS = 0, 1, 3
X, Y, Z, RX, RY, RZ, HAT0X, HAT0Y = 0, 1, 2, 3, 4, 5, 16, 17
A, B, C, NORTH, WEST, BTN_Z, TL, TR, TL2, TR2, SELECT, START, MODE, THUMBL, THUMBR = range(0x130, 0x13f)
DPAD_UP, DPAD_DOWN, DPAD_LEFT, DPAD_RIGHT = 0x220, 0x221, 0x222, 0x223
XBOX = [A, B, NORTH, WEST, TL, TR, SELECT, START, MODE, THUMBL, THUMBR]
HAT = [(HAT0X, -1, 1), (HAT0Y, -1, 1)]
AX6 = [(a, 0, 255) for a in (X, Y, Z, RX, RY, RZ)] + HAT
AX4 = [(a, 0, 255) for a in (X, Y, Z, RZ)] + HAT
dev = {}

DS4_DESC = bytes([
    0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01,
    0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35,
    0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
    0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x0E, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x0E, 0x81, 0x02,
    0x75, 0x06, 0x95, 0x01, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x33, 0x09, 0x34, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02,
    0xC0,
])

def bitmap(bits):
    n = sum(1 << b for b in set(bits))
    words = []
    while n:
        words.insert(0, f"{n & ((1 << WORD) - 1):x}")
        n >>= WORD
    return " ".join(words or ["0"]) + "\n"

def capabilities(node, keys, axes):
    c = os.path.join(root, "sys/class/input", node, "device/capabilities")
    os.makedirs(c, exist_ok=True)
    for name, bits in (("key", keys), ("abs", axes)):
        with open(os.path.join(c, name), "w") as f: f.write(bitmap(bits))

def send(node, *events):
    fd = dev.get(node)
    if fd is None: return
    try:
        os.write(fd, b"".join(struct.pack(EV_FMT, 0, 0, *e) for e in (*events, (SYN, 0, 0))))
    except OSError:
        pass

def plug(node, name, vid, pid, keys, axes, rest=(), ff=False, syspath=None, wait=2.0):
    path = os.path.join(d, node)
    if os.path.exists(path): os.unlink(path)
    os.mkfifo(path)
    end = time.time() + wait
    fd = None
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > end: return False
            time.sleep(0.005)
    os.set_blocking(fd, True)
    dev[node] = fd
    hdr = f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\n"
    if syspath: hdr += f"sys {syspath}\n"
    hdr += f"key {' '.join(map(hex, keys))}\n"
    hdr += "".join(f"abs {c} {lo} {hi}\n" for c, lo, hi in axes)
    if ff: hdr += "ff\n"
    hdr += "end\n"
    try:
        os.write(fd, hdr.encode())
    except OSError:
        return False
    if rest: send(node, *((ABS, c, v) for c, v in rest))
    return True

def unplug(*nodes):
    for n in nodes:
        p = os.path.join(d, n)
        if os.path.exists(p): os.unlink(p)
        fd = dev.pop(n, None)
        if fd is not None: os.close(fd)

def setup_hid_sysfs(name, drv):
    drv_dir = os.path.join(root, "drivers", drv)
    os.makedirs(drv_dir, exist_ok=True)
    h = os.path.join(root, name)
    os.makedirs(h, exist_ok=True)
    with open(os.path.join(h, "report_descriptor"), "wb") as f: f.write(DS4_DESC)
    lnk = os.path.join(h, "driver")
    if not os.path.lexists(lnk): os.symlink(drv_dir, lnk)
    return h

# Step 1: CTRL-1440-7 — DualSense arrives while hidden by vg.vdf
def step1():
    plug("event1", "DualSense Wireless Controller", 0x054c, 0x0ce6, XBOX, AX6,
         [(a, 128) for a in (X, Y, RX, RY)], ff=True)

# Step 2: CTRL-1440-7 — press A on unhidden event1
def step2():
    send("event1", (KEY, A, 1))

# Step 3: CTRL-1440-7 — Steam Virtual Gamepad arrives while vg.vdf hides DualSense again
def step3():
    send("event1", (KEY, A, 0))
    plug("event2", "Steam Virtual Gamepad", 0x28de, 0x11ff, XBOX, AX6,
         [(a, 128) for a in (X, Y, RX, RY)], ff=True)

# Step 4: CTRL-1440-7 — Steam Virtual Gamepad unplugs
def step4():
    unplug("event2")

# Step 5: CTRL-1440-7 review #107 #4 — IN_ATTRIB hotplug after trailing-slash VDF dir aliases xi.dir
def step5():
    path = os.path.join(d, "event3")
    if os.path.exists(path): os.unlink(path)
    os.mkfifo(path, 0o000)
    os.chmod(path, 0o000)
    time.sleep(0.04)
    os.chmod(path, 0o600)
    end = time.time() + 2.0
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > end: return
            time.sleep(0.005)
    os.set_blocking(fd, True)
    dev["event3"] = fd
    hdr = f"TITANIA-PAD 1\nname Attrib Pad\nid 1209 0099\nkey {' '.join(map(hex, XBOX))}\n"
    hdr += "".join(f"abs {c} {lo} {hi}\n" for c, lo, hi in AX6) + "end\n"
    os.write(fd, hdr.encode())
    send("event3", *((ABS, a, 128) for a in (X, Y, RX, RY)))

# Step 6: CTRL-1440-7 cleanup + PADS-2 — 4 pads fill slots 0..3
def step6():
    unplug("event1", "event3")
    for k in range(1, 5):
        plug(f"event{k}", f"Pad {k}", 0x1209, 0x0010 + k, XBOX, AX6,
             [(a, 128) for a in (X, Y, RX, RY)], ff=True)

# Step 7: PADS-2 — Steam Virtual Gamepad displaces vibrating event1 out of slot 0 (all 4 taken)
def step7():
    plug("event5", "Steam Virtual Gamepad", 0x28de, 0x11ff, XBOX, AX6,
         [(a, 128) for a in (X, Y, RX, RY)], ff=True)

# Step 8: PADS-1 — DS4 on hid-generic vs DS4 on hid-playstation
def step8():
    unplug("event1", "event2", "event3", "event4", "event5")
    h_gen = setup_hid_sysfs("hid_ds4_gen", "hid-generic")
    h_ps = setup_hid_sysfs("hid_ds4_sony", "playstation")
    plug("event1", "Generic DS4 Pad", 0x1209, 0x0401, list(range(A, THUMBL + 1)), AX6,
         [(X, 128), (Y, 128), (Z, 128), (RZ, 128), (RX, 0), (RY, 0)], syspath=h_gen)
    plug("event2", "Sony DS4 Pad", 0x054c, 0x09cc, XBOX, AX6,
         [(X, 128), (Y, 128), (RX, 128), (RY, 128), (Z, 0), (RZ, 0)], syspath=h_ps)

# Step 9: PADS-1 — move right stick + triggers on both
def step9():
    send("event1", (ABS, Z, 255), (ABS, RZ, 0), (ABS, RX, 255), (ABS, RY, 128))
    send("event2", (ABS, RX, 255), (ABS, RY, 0), (ABS, RZ, 255))

# Step 10: PADR-2 — 12-button contiguous HID pad and 8-button contiguous HID pad
def step10():
    unplug("event1", "event2")
    plug("event1", "PS3/Switch 12-btn HID", 0x1209, 0x0402, list(range(A, START + 1)), AX4,
         [(a, 128) for a in (X, Y, Z, RZ)])
    plug("event2", "8-btn Dual-Stick HID", 0x1209, 0x0403, list(range(A, TR + 1)), AX4,
         [(a, 128) for a in (X, Y, Z, RZ)])

# Step 11: PADR-2 — press face(C), shoulders(WEST/Z), triggers(TL/TR), back/start(TL2/TR2), thumbs(SELECT/START)
def step11():
    send("event1", (KEY, C, 1), (KEY, WEST, 1), (KEY, BTN_Z, 1), (KEY, TL, 1), (KEY, TR, 1))
    send("event2", (KEY, TL, 1), (KEY, TR, 1), (ABS, Z, 255), (ABS, RZ, 0))

# Step 12: PADR-2 — release triggers, press TL2/TR2 (Back/Start must NOT pull triggers!) + L3/R3
def step12():
    send("event1", (KEY, C, 0), (KEY, WEST, 0), (KEY, BTN_Z, 0), (KEY, TL, 0), (KEY, TR, 0),
         (KEY, TL2, 1), (KEY, TR2, 1), (KEY, SELECT, 1), (KEY, START, 1))

# Step 13: PADR-5 — BTN_SOUTH without ABS_X (dance mat, SNES pad, right Joy-Con) + 2 rejected non-controllers
def step13():
    unplug("event1", "event2")
    capabilities("event11", [A, DPAD_UP, DPAD_DOWN, DPAD_LEFT, DPAD_RIGHT], [])
    capabilities("event12", [A, B], [HAT0X, HAT0Y])
    capabilities("event13", [A, B], [RX, RY])
    capabilities("event14", [0x110], [X, Y])             # touchpad: no BTN_SOUTH
    capabilities("event15", [A, B], [Y, Z])              # BTN_SOUTH with no stick/dpad
    plug("event11", "Dance Mat", 0x1209, 0x0501, [A, DPAD_UP, DPAD_DOWN, DPAD_LEFT, DPAD_RIGHT], [], wait=0.3)
    plug("event12", "SNES Pad", 0x1209, 0x0502, [A, B], HAT, wait=0.3)
    plug("event13", "Right Joy-Con", 0x1209, 0x0503, [A, B], [(RX, 0, 255), (RY, 0, 255)], [(RX, 128), (RY, 128)], wait=0.3)
    plug("event14", "Touchpad", 0x1209, 0x0504, XBOX, [(X, 0, 255), (Y, 0, 255)], wait=0.1)
    plug("event15", "No Stick Pad", 0x1209, 0x0505, XBOX, [(X, 0, 255), (Y, 0, 255)], wait=0.1)
    send("event11", (KEY, DPAD_UP, 1), (KEY, A, 1))
    send("event12", (ABS, HAT0X, -1), (KEY, B, 1))
    send("event13", (ABS, RX, 255), (KEY, A, 1))

# Step 14: CTL-104 + HPM-5 — clean Xbox pad for keystrokes
def step14():
    unplug("event11", "event12", "event13", "event14", "event15")
    plug("event1", "Xbox Keystroke Pad", 0x045e, 0x028e, XBOX, AX6, [(a, 128) for a in (X, Y, RX, RY)])

# Step 15: CTL-104 — stick directions: L UP -> L UPRIGHT -> neutral, R DOWNLEFT -> neutral
def step15():
    send("event1", (ABS, Y, 0))
    send("event1", (ABS, X, 255))
    send("event1", (ABS, X, 128), (ABS, Y, 128))
    send("event1", (ABS, RX, 0), (ABS, RY, 255))
    send("event1", (ABS, RX, 128), (ABS, RY, 128))

# Step 16: CTL-104 — hold DPAD_DOWN for repeat test
def step16():
    send("event1", (ABS, HAT0Y, 1))

# Step 17: CTL-104 — release DPAD_DOWN
def step17():
    send("event1", (ABS, HAT0Y, 0))

# Step 18: HPM-5 — press/release A and B while XInputEnable(FALSE)
def step18():
    send("event1", (KEY, A, 1))
    send("event1", (KEY, A, 0))
    send("event1", (KEY, B, 1))
    send("event1", (KEY, B, 0))

# Step 19: HPM-5 — press/release X after XInputEnable(TRUE)
def step19():
    send("event1", (KEY, NORTH, 1))
    send("event1", (KEY, NORTH, 0))

steps = [step1, step2, step3, step4, step5, step6, step7, step8, step9,
         step10, step11, step12, step13, step14, step15, step16, step17, step18, step19]
end = time.time() + 30
print("FAKE XINPUT BATCH READY", flush=True)
n = 1
while time.time() < end and not os.path.exists(os.path.join(root, "go0")):
    if n <= len(steps) and os.path.exists(os.path.join(root, f"go{n}")):
        steps[n - 1]()
        n += 1
    time.sleep(0.005)
unplug(*list(dev.keys()))
