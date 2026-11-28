"""Synthetic gamepads for tests/xinput.c (see src/xinput.cpp, TITANIA_INPUT_DIR).

Pad 0 is an Xbox 360 pad (xpad layout), pad 1 a DualSense (kernel gamepad-spec layout).
Each pad is a FIFO named eventN: a text capability header, then struct input_event records.
Closing the FIFO unplugs the pad. Rumble requests come back as lines in eventN.ff.
"""
import os, struct, sys, time
# struct input_event as the runtime under test reads it: 64-bit longs, or the 32-bit (compat) layout
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"

d = sys.argv[1]
EV_SYN, EV_KEY, EV_ABS = 0, 1, 3
BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST = 0x130, 0x131, 0x133, 0x134
BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR = 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e
ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_HAT0X, ABS_HAT0Y = 0, 1, 2, 3, 4, 5, 0x10, 0x11

def header(name, vid, pid, abs_ranges, ff):
    keys = [BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR]
    h = f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\nkey {' '.join(hex(k) for k in keys)}\n"
    for code, lo, hi in abs_ranges:
        h += f"abs {code} {lo} {hi}\n"
    if ff:
        h += "ff\n"
    return (h + "end\n").encode()

def plug(name, *hdr):
    path = os.path.join(d, name)
    os.mkfifo(path)
    f = open(path, "wb", buffering=0)   # blocks until Titania opens the node
    f.write(header(*hdr))
    return f

def send(f, *events):
    data = b"".join(struct.pack(EV_FMT, 0, 0, t, c, v) for t, c, v in events)
    f.write(data + struct.pack(EV_FMT, 0, 0, EV_SYN, 0, 0))
    time.sleep(0.15)

xbox_abs = [(ABS_X, -32768, 32767), (ABS_Y, -32768, 32767), (ABS_RX, -32768, 32767), (ABS_RY, -32768, 32767),
            (ABS_Z, 0, 255), (ABS_RZ, 0, 255), (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)]
ds_abs = [(ABS_X, 0, 255), (ABS_Y, 0, 255), (ABS_RX, 0, 255), (ABS_RY, 0, 255), (ABS_Z, 0, 255), (ABS_RZ, 0, 255),
          (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)]

time.sleep(0.5)   # let xinput.exe check the empty state first (hotplug path)
p0 = plug("event7", "Microsoft X-Box 360 pad", 0x045E, 0x028E, xbox_abs, True)
time.sleep(0.3)
send(p0, (EV_KEY, BTN_SOUTH, 1))
send(p0, (EV_KEY, BTN_SOUTH, 0), (EV_KEY, BTN_NORTH, 1), (EV_ABS, ABS_X, 32767), (EV_ABS, ABS_Y, -32768), (EV_ABS, ABS_Z, 255))
send(p0, (EV_KEY, BTN_NORTH, 0), (EV_ABS, ABS_X, 0), (EV_ABS, ABS_Y, 0), (EV_ABS, ABS_Z, 0),
     (EV_ABS, ABS_HAT0X, -1), (EV_ABS, ABS_HAT0Y, 1), (EV_KEY, BTN_MODE, 1))
send(p0, (EV_ABS, ABS_HAT0X, 0), (EV_ABS, ABS_HAT0Y, 0), (EV_KEY, BTN_MODE, 0))

p1 = plug("event8", "Sony Interactive Entertainment DualSense Wireless Controller", 0x054C, 0x0CE6, ds_abs, False)
time.sleep(0.3)
send(p1, (EV_ABS, ABS_X, 128), (EV_ABS, ABS_Y, 128), (EV_ABS, ABS_RX, 128), (EV_ABS, ABS_RY, 128))
send(p1, (EV_KEY, BTN_NORTH, 1))   # triangle: top button -> Y

# wait for xinput.exe's XInputSetState(0, 40000, 20000) to arrive, then confirm with START on pad 1
deadline = time.time() + 10
rumble = False
while time.time() < deadline and not rumble:
    try:
        rumble = "rumble 40000 20000" in open(os.path.join(d, "event7.ff")).read()
    except FileNotFoundError:
        pass
    time.sleep(0.05)
print("fake_pad: rumble", "received" if rumble else "MISSING", flush=True)
if rumble:
    send(p1, (EV_KEY, BTN_NORTH, 0), (EV_KEY, BTN_START, 1))
time.sleep(0.3)
p0.close()          # unplug pad 0
time.sleep(1.0)
p1.close()
