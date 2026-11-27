"""A real kernel gamepad for tests/xinput.c ("xinput.exe uinput"), created through /dev/uinput.

Unlike tests/fake_pad.py (FIFOs), this goes through the actual evdev driver path: udev hotplug
and permissions, EVIOCGBIT/EVIOCGABS/EVIOCGID ioctls, and force-feedback uploads (FF_RUMBLE),
which this script services as the device's driver and reports as "UINPUT RUMBLE ..." lines.

Needs write access to /dev/uinput, e.g. `sudo setfacl -m u:$USER:rw /dev/uinput`.
Usage: python3 -I tests/uinput_pad.py [timeout-seconds]
"""
import fcntl, os, select, struct, sys, time

EV_SYN, EV_KEY, EV_ABS, EV_FF, EV_UINPUT = 0x00, 0x01, 0x03, 0x15, 0x0101
UI_FF_UPLOAD, UI_FF_ERASE = 1, 2
FF_RUMBLE = 0x50
BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST = 0x130, 0x131, 0x133, 0x134
BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR = 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e
ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_HAT0X, ABS_HAT0Y = 0, 1, 2, 3, 4, 5, 0x10, 0x11

def IOC(d, nr, size): return (d << 30) | (size << 16) | (ord('U') << 8) | nr
UI_DEV_CREATE, UI_DEV_DESTROY = IOC(0, 1, 0), IOC(0, 2, 0)
UI_DEV_SETUP = IOC(1, 3, 92)          # struct uinput_setup { input_id; char name[80]; u32 ff_effects_max; }
UI_ABS_SETUP = IOC(1, 4, 28)          # struct uinput_abs_setup { u16 code; input_absinfo absinfo; }
UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_ABSBIT, UI_SET_FFBIT = IOC(1, 100, 4), IOC(1, 101, 4), IOC(1, 103, 4), IOC(1, 107, 4)
FF_UPLOAD_SIZE = 104                  # struct uinput_ff_upload { u32 request_id; s32 retval; ff_effect effect, old; }
UI_BEGIN_FF_UPLOAD, UI_END_FF_UPLOAD = IOC(3, 200, FF_UPLOAD_SIZE), IOC(1, 201, FF_UPLOAD_SIZE)
UI_BEGIN_FF_ERASE, UI_END_FF_ERASE = IOC(3, 202, 12), IOC(1, 203, 12)
EVENT = "llHHi"

timeout = float(sys.argv[1]) if len(sys.argv) > 1 else 20
fd = os.open("/dev/uinput", os.O_RDWR | os.O_NONBLOCK)
fcntl.ioctl(fd, UI_SET_EVBIT, EV_KEY); fcntl.ioctl(fd, UI_SET_EVBIT, EV_ABS); fcntl.ioctl(fd, UI_SET_EVBIT, EV_FF)
for k in (BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR):
    fcntl.ioctl(fd, UI_SET_KEYBIT, k)
fcntl.ioctl(fd, UI_SET_FFBIT, FF_RUMBLE)
for code, lo, hi, flat in ((ABS_X, -32768, 32767, 128), (ABS_Y, -32768, 32767, 128), (ABS_RX, -32768, 32767, 128),
                           (ABS_RY, -32768, 32767, 128), (ABS_Z, 0, 255, 0), (ABS_RZ, 0, 255, 0), (ABS_HAT0X, -1, 1, 0), (ABS_HAT0Y, -1, 1, 0)):
    fcntl.ioctl(fd, UI_SET_ABSBIT, code)
    fcntl.ioctl(fd, UI_ABS_SETUP, struct.pack("HxxiiiiII", code, 0, lo, hi, 16 if flat else 0, flat, 0))
# Microsoft X-Box 360 pad (xpad layout), bus USB
fcntl.ioctl(fd, UI_DEV_SETUP, struct.pack("HHHH80sI", 0x03, 0x045e, 0x028e, 0x0114, b"Titania uinput X-Box 360 pad", 16))
fcntl.ioctl(fd, UI_DEV_CREATE)
print("UINPUT pad created", flush=True)

def emit(*events):
    os.write(fd, b"".join(struct.pack(EVENT, 0, 0, t, c, v) for t, c, v in events) + struct.pack(EVENT, 0, 0, EV_SYN, 0, 0))

effects = {}
played = [False]
def service(seconds, until_stopped=False):
    """act as the driver for `seconds`: answer FF uploads/erases, report rumble playback"""
    end = time.time() + seconds
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r: break
        try: data = os.read(fd, 24 * 64)
        except BlockingIOError: continue
        for off in range(0, len(data) - 23, 24):
            _, _, t, c, v = struct.unpack_from(EVENT, data, off)
            if t == EV_UINPUT and c == UI_FF_UPLOAD:
                buf = bytearray(struct.pack("I", v) + bytes(FF_UPLOAD_SIZE - 4))
                fcntl.ioctl(fd, UI_BEGIN_FF_UPLOAD, buf)
                etype, eid = struct.unpack_from("Hh", buf, 8)
                strong, weak = struct.unpack_from("HH", buf, 8 + 16)
                effects[eid] = (etype, strong, weak)
                struct.pack_into("i", buf, 4, 0)
                fcntl.ioctl(fd, UI_END_FF_UPLOAD, buf)
            elif t == EV_UINPUT and c == UI_FF_ERASE:
                buf = bytearray(struct.pack("III", v, 0, 0))
                fcntl.ioctl(fd, UI_BEGIN_FF_ERASE, buf)
                fcntl.ioctl(fd, UI_END_FF_ERASE, buf)
            elif t == EV_FF and c in effects and effects[c][0] == FF_RUMBLE:
                _, strong, weak = effects[c]
                print(f"UINPUT RUMBLE {'play' if v else 'stop'} strong={strong} weak={weak}", flush=True)
                if v: played[0] = True
                elif played[0] and until_stopped: end = min(end, time.time() + 0.5)

try:
    service(1.5)                                   # udev sets permissions, Titania's inotify picks it up
    emit((EV_KEY, BTN_SOUTH, 1)); service(0.4)
    emit((EV_ABS, ABS_X, 32767)); service(0.4)
    emit((EV_KEY, BTN_SOUTH, 0), (EV_ABS, ABS_X, 0)); service(0.2)
    service(timeout, until_stopped=True)           # until xinput.exe has rumbled and stopped
finally:
    fcntl.ioctl(fd, UI_DEV_DESTROY)
    os.close(fd)
    print("UINPUT pad destroyed", flush=True)
