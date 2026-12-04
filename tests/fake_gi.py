"""Synthetic controllers for tests/gameinput.c (Windows.Gaming.Input and winmm joysticks; see
src/xinput.cpp's synthetic devices). An Xbox 360 pad, then a flight stick and a racing wheel.
Phases wait for files the test touches in the working directory (gi-*), so nothing is timing-bound;
rumble requests come back as lines in eventN.ff."""
import os, struct, sys, time
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
d = sys.argv[1]
EV_SYN, EV_KEY, EV_ABS = 0, 1, 3
ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_THROTTLE = 0, 1, 2, 3, 4, 5, 6
ABS_WHEEL, ABS_GAS, ABS_BRAKE, ABS_HAT0X, ABS_HAT0Y = 8, 9, 10, 0x10, 0x11
BTN_TRIGGER, BTN_THUMB, BTN_THUMB2 = 0x120, 0x121, 0x122
BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST = 0x130, 0x131, 0x133, 0x134
BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR = 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e
BTN_0, BTN_1, BTN_GEAR_DOWN, BTN_GEAR_UP = 0x100, 0x101, 0x150, 0x151

def wait_file(name, secs=30):
    end = time.time() + secs
    while time.time() < end and not os.path.exists(name):
        time.sleep(0.05)

def plug(node, name, vid, pid, keys, absr, ff, bus=None):
    h = f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\n" + (f"bus {bus}\n" if bus else "") + f"key {' '.join(hex(k) for k in keys)}\n"
    # ff: True, or "nogain" (force feedback without FF_GAIN)
    h += "".join(f"abs {c} {lo} {hi}\n" for c, lo, hi in absr) + ("ff\n" if ff is True else f"ff {ff}\n" if ff else "") + "end\n"
    path = os.path.join(d, node)
    os.mkfifo(path)
    end = time.time() + 30   # until Titania opens the node (not forever: the test may have failed)
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > end:
                sys.exit("fake_gi: nobody opened " + node)
            time.sleep(0.05)
    os.set_blocking(fd, True)
    f = os.fdopen(fd, "wb", buffering=0)
    f.write(h.encode())
    return f

def send(f, *events):
    f.write(b"".join(struct.pack(EV_FMT, 0, 0, t, c, v) for t, c, v in events) + struct.pack(EV_FMT, 0, 0, EV_SYN, 0, 0))

wait_file("gi-ready")   # the test checked the empty lists and registered its handlers
# the pad's battery, as hid drivers expose it: a power supply whose device is the pad's HID device
# (src/wgi.cpp reads TITANIA_SYSFS=<dir> instead of /)
sysfs = os.path.join(d, "sys")
os.makedirs(os.path.join(sysfs, "devices/hid0/input/input10"), exist_ok=True)
os.makedirs(os.path.join(sysfs, "class/input/event10"), exist_ok=True)
os.symlink("../../../devices/hid0/input/input10", os.path.join(sysfs, "class/input/event10/device"))
bat = os.path.join(sysfs, "class/power_supply/pad-battery")
os.makedirs(bat, exist_ok=True)
os.symlink("../../../devices/hid0", os.path.join(bat, "device"))
for k, v in (("type", "Battery"), ("scope", "Device"), ("capacity", "73"), ("status", "Discharging")):
    open(os.path.join(bat, k), "w").write(v + "\n")
# and the system's battery, which is no controller's
lap = os.path.join(sysfs, "class/power_supply/BAT0")
os.makedirs(lap, exist_ok=True)
os.makedirs(os.path.join(sysfs, "devices/acpi0"), exist_ok=True)
os.symlink("../../../devices/acpi0", os.path.join(lap, "device"))
for k, v in (("type", "Battery"), ("scope", "System"), ("capacity", "10"), ("status", "Charging")):
    open(os.path.join(lap, k), "w").write(v + "\n")
pad = plug("event10", "Microsoft X-Box 360 pad", 0x045E, 0x028E,
           [BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR],
           [(ABS_X, -32768, 32767), (ABS_Y, -32768, 32767), (ABS_RX, -32768, 32767), (ABS_RY, -32768, 32767),
            (ABS_Z, 0, 255), (ABS_RZ, 0, 255), (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)], True, bus=3)   # BUS_USB
time.sleep(0.3)
send(pad, (EV_KEY, BTN_SOUTH, 1), (EV_KEY, BTN_START, 1), (EV_ABS, ABS_X, 32767), (EV_ABS, ABS_Y, -32768),
     (EV_ABS, ABS_Z, 255), (EV_ABS, ABS_HAT0X, -1))
# the test sets Vibration (0.5 / 0.25) once it has read that
end = time.time() + 30
while time.time() < end:
    try:
        if "rumble 32768 16384" in open(os.path.join(d, "event10.ff")).read():
            break
    except FileNotFoundError:
        pass
    time.sleep(0.05)
stick = plug("event11", "Titania Test Stick", 0x046D, 0xC215, [BTN_TRIGGER, BTN_THUMB, BTN_THUMB2],
             [(ABS_X, -32768, 32767), (ABS_Y, -32768, 32767), (ABS_RZ, 0, 255), (ABS_THROTTLE, 0, 255),
              (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)], "nogain")
send(stick, (EV_ABS, ABS_RZ, 255), (EV_ABS, ABS_THROTTLE, 255), (EV_ABS, ABS_X, 32767),
     (EV_ABS, ABS_HAT0X, 1), (EV_ABS, ABS_HAT0Y, -1), (EV_KEY, BTN_TRIGGER, 1))
# like hid-logitech's wheels: the wheel on X, accelerator on Z, brake on Rz
wheel = plug("event12", "Titania Test Racing Wheel", 0x046D, 0xC24F, [BTN_TRIGGER, BTN_THUMB, BTN_GEAR_DOWN, BTN_GEAR_UP],
             [(ABS_X, 0, 1023), (ABS_Z, 0, 255), (ABS_RZ, 0, 255), (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)], True)
send(wheel, (EV_ABS, ABS_X, 0), (EV_ABS, ABS_Z, 255), (EV_ABS, ABS_RZ, 0), (EV_KEY, BTN_GEAR_UP, 1), (EV_KEY, BTN_THUMB, 1), (EV_ABS, ABS_HAT0Y, 1))
# joySetCapture on the stick (joystick 2): move it and press a button once the test captures
wait_file("gi-capture")
send(stick, (EV_ABS, ABS_X, -32768), (EV_KEY, BTN_THUMB, 1))
wait_file("gi-unplug")
pad.close()
wait_file("gi-done")
stick.close()
wheel.close()
time.sleep(0.5)
for n in ("event10", "event10.ff", "event11", "event11.ff", "event12", "event12.ff"):
    try:
        os.unlink(os.path.join(d, n))
    except FileNotFoundError:
        pass
for n in ("gi-ready", "gi-capture", "gi-unplug", "gi-done"):
    try:
        os.unlink(n)
    except FileNotFoundError:
        pass
