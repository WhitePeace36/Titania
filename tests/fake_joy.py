"""A synthetic flight stick with force feedback for tests/dinput.c (see src/xinput.cpp's synthetic
devices and src/joystick.h). Phases are timed; the test polls for each state. Force-feedback
requests come back as lines in event9.ff; the stick unplugs after the test erased its effect."""
import os, struct, sys, time
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
d = sys.argv[1]
EV_SYN, EV_KEY, EV_ABS = 0, 1, 3
ABS_X, ABS_Y, ABS_RZ, ABS_THROTTLE, ABS_HAT0X, ABS_HAT0Y = 0, 1, 5, 6, 0x10, 0x11
BTN_TRIGGER, BTN_THUMB, BTN_THUMB2, BTN_TOP, BTN_TRIGGER_HAPPY1 = 0x120, 0x121, 0x122, 0x123, 0x2C0

hdr = ("TITANIA-PAD 1\nname Titania Test Stick\nid 046d c215\n"
       f"key {BTN_TRIGGER:#x} {BTN_THUMB:#x} {BTN_THUMB2:#x} {BTN_TOP:#x} {BTN_TRIGGER_HAPPY1:#x}\n"
       f"abs {ABS_X} -32768 32767\nabs {ABS_Y} -32768 32767\nabs {ABS_RZ} 0 255\nabs {ABS_THROTTLE} 0 255\n"
       f"abs {ABS_HAT0X} -1 1\nabs {ABS_HAT0Y} -1 1\nff\nend\n")

def send(f, *events):
    f.write(b"".join(struct.pack(EV_FMT, 0, 0, t, c, v) for t, c, v in events) + struct.pack(EV_FMT, 0, 0, EV_SYN, 0, 0))

path = os.path.join(d, "event9")
time.sleep(0.3)
os.mkfifo(path)
f = open(path, "wb", buffering=0)          # blocks until Titania opens the node
f.write(hdr.encode())
send(f, (EV_ABS, ABS_RZ, 128), (EV_ABS, ABS_THROTTLE, 128))
time.sleep(1.5)                            # the test acquires the stick
send(f, (EV_ABS, ABS_X, 32767), (EV_ABS, ABS_Y, -32768), (EV_ABS, ABS_RZ, 255), (EV_ABS, ABS_THROTTLE, 0),
     (EV_ABS, ABS_HAT0X, 1), (EV_ABS, ABS_HAT0Y, -1), (EV_KEY, BTN_TRIGGER, 1), (EV_KEY, BTN_TRIGGER_HAPPY1, 1))
time.sleep(1.0)
send(f, (EV_ABS, ABS_X, 0), (EV_ABS, ABS_Y, 0), (EV_ABS, ABS_RZ, 128), (EV_ABS, ABS_THROTTLE, 128),
     (EV_ABS, ABS_HAT0X, 0), (EV_ABS, ABS_HAT0Y, 0), (EV_KEY, BTN_TRIGGER, 0), (EV_KEY, BTN_TRIGGER_HAPPY1, 0))
deadline = time.time() + 20
while time.time() < deadline:              # unplug once the test's effect is gone
    try:
        if "erase" in open(path + ".ff").read():
            break
    except FileNotFoundError:
        pass
    time.sleep(0.1)
time.sleep(0.3)
f.close()
time.sleep(2)
for p in (path, path + ".ff"):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
