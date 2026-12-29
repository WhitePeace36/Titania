"""Synthetic controllers for tests/test_pads_1440.c (see src/xinput.cpp's synthetic devices): one FIFO eventN per device.

Usage: fake_controllers.py DIR    DIR/input: TITANIA_INPUT_DIR, DIR: TITANIA_SYSFS
test_pads_1440.exe creates DIR/goN, N = 1, 2, ..., for each step below; DIR/go0 ends the script.
"""
import fcntl, os, select, struct, sys, time

EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
WORD = 64 if ("64" in os.uname().machine or os.uname().machine == "s390x") else 32   # sysfs prints capabilities in words of the kernel's BITS_PER_LONG
root = sys.argv[1]
d = os.path.join(root, "input")
SYN, KEY, ABS = 0, 1, 3
X, Y, Z, RX, RY, RZ, THROTTLE, RUDDER, WHEEL, GAS, BRAKE, HAT0X, HAT0Y = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 17
TRIGGER, A, B, C, TL2, START = 0x120, 0x130, 0x131, 0x132, 0x138, 0x13b
XBOX = [A, B, 0x133, 0x134, 0x136, 0x137, 0x13a, START, 0x13c, 0x13d, 0x13e]        # no lower trigger buttons
ALL = list(range(A, 0x13f))                                                          # a HID pad with 15 buttons
HAT = [(HAT0X, -1, 1), (HAT0Y, -1, 1)]
dev = {}

def bitmap(bits):
    n = sum(1 << b for b in set(bits))
    words = []
    while n:
        words.insert(0, f"{n & ((1 << WORD) - 1):x}")
        n >>= WORD
    return " ".join(words or ["0"]) + "\n"

def send(node, *events):
    os.write(dev[node], b"".join(struct.pack(EV_FMT, 0, 0, *e) for e in (*events, (SYN, 0, 0))))

def capabilities(node, keys, axes, under="class/input"):   # what the kernel shows in sysfs without opening the device
    c = os.path.join(root, "sys", under, node, "device/capabilities")
    os.makedirs(c)
    for name, bits in (("key", keys), ("abs", axes)):
        with open(os.path.join(c, name), "w") as f: f.write(bitmap(bits))

def plug(node, name, vid, pid, keys, axes, rest=(), must_open=True):
    path = os.path.join(d, node)
    os.mkfifo(path)
    end = time.time() + (10 if must_open else 0.1)
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if time.time() > end:
                if must_open: sys.exit("nobody opened " + node)
                return
            time.sleep(0.005)
    os.set_blocking(fd, True)
    dev[node] = fd
    os.write(fd, (f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\nkey {' '.join(map(hex, keys))}\n"
                  + "".join(f"abs {c} {lo} {hi}\n" for c, lo, hi in axes) + "end\n").encode())
    send(node, *((ABS, c, v) for c, v in rest))

def unplug(*nodes):
    for n in nodes:
        os.unlink(os.path.join(d, n))
        os.close(dev.pop(n))

def step1():   # five pads for four users
    # Android's layout, as HID gives it: right stick Z/Rz, accelerator and brake as triggers
    plug("event1", "Pad in Android's layout", 0x1209, 0x0001, XBOX, [(a, 0, 65535) for a in (X, Y, Z, RZ)] + [(GAS, 0, 1023), (BRAKE, 0, 1023)] + HAT,
         [(a, 32768) for a in (X, Y, Z, RZ)])
    # a DirectInput pad: right stick Z/Rz, all triggers are buttons
    plug("event2", "Pad with trigger buttons", 0x1209, 0x0002, ALL, [(a, 0, 255) for a in (X, Y, Z, RZ)] + HAT, [(a, 128) for a in (X, Y, Z, RZ)])
    # right stick where the kernel's gamepad specification has it, accelerator and brake (the kernel's Dreamcast driver)
    plug("event3", "Pad with Rx and accelerator", 0x1209, 0x0003, XBOX, [(a, 0, 255) for a in (X, Y, RX, RY, GAS, BRAKE)] + HAT,
         [(a, 128) for a in (X, Y, RX, RY)])
    # Sony's and xpad's axes, trigger buttons as well
    plug("event4", "Pad with Rx and Z", 0x1209, 0x0004, ALL, [(a, 0, 255) for a in (X, Y, RX, RY, Z, RZ)] + HAT, [(a, 128) for a in (X, Y, RX, RY)])
    # one stick, two triggers
    plug("event5", "Pad with one stick", 0x1209, 0x0005, XBOX, [(a, 0, 255) for a in (X, Y, Z, RZ)] + HAT, [(X, 128), (Y, 128)])
    send("event5", (KEY, B, 1))

def step2():   # right stick right and up, right trigger
    send("event1", (ABS, Z, 65535), (ABS, RZ, 0), (ABS, GAS, 1023))
    send("event2", (ABS, Z, 255), (ABS, RZ, 0), (KEY, TL2 + 1, 1))
    send("event3", (ABS, RX, 255), (ABS, RY, 0), (ABS, GAS, 255))
    send("event4", (KEY, TL2 + 1, 1), (ABS, RX, 255), (ABS, RY, 0), (ABS, RZ, 255))

def step3():   # left and down, left trigger
    send("event1", (ABS, Z, 0), (ABS, RZ, 65535), (ABS, GAS, 0), (ABS, BRAKE, 1023))
    send("event2", (ABS, Z, 0), (ABS, RZ, 255), (KEY, TL2 + 1, 0), (KEY, TL2, 1))
    send("event3", (ABS, RX, 0), (ABS, RY, 255), (ABS, GAS, 0), (ABS, BRAKE, 255))
    send("event4", (KEY, TL2 + 1, 0), (ABS, RX, 0), (ABS, RY, 255), (ABS, RZ, 0), (ABS, Z, 255))

def step4(): unplug("event2")
def step5(): send("event5", (ABS, Z, 255), (KEY, A, 1))
def step6(): unplug("event1", "event3", "event4", "event5")

def step7():   # no gamepads: buttons of a joystick only
    plug("event1", "Flight stick", 0x1209, 0x0011, [TRIGGER, TRIGGER + 1], [(X, 0, 1023), (Y, 0, 1023), (RZ, 0, 255), (THROTTLE, 0, 255)] + HAT, [(RZ, 128)])
    plug("event2", "Steering wheel", 0x1209, 0x0012, [TRIGGER, TRIGGER + 1], [(X, 0, 65535), (Y, 0, 255), (Z, 0, 255), (RZ, 0, 255)] + HAT, [(Z, 255), (RZ, 255)])
    plug("event3", "Pedals", 0x1209, 0x0013, [TRIGGER], [(X, 0, 1023), (Y, 0, 1023), (Z, 0, 1023)], [(Z, 512)])
    plug("event4", "Joystick with 12 buttons", 0x1209, 0x0014, list(range(TRIGGER, TRIGGER + 12)), [(a, 0, 255) for a in (X, Y, Z, RZ)] + HAT,
         [(a, 128) for a in (X, Y, Z, RZ)])

def link(node, named, is_pad):   # a character device under a name of its own (a link; a container's /dev/input), as a terminal
    m = os.open("/dev/ptmx", os.O_RDWR | os.O_NOCTTY)
    fcntl.ioctl(m, 0x40045431, struct.pack("i", 0))                                      # TIOCSPTLCK
    slave = "/dev/pts/%d" % struct.unpack("I", fcntl.ioctl(m, 0x80045430, bytes(4)))     # TIOCGPTN
    dev_no = os.stat(slave).st_rdev
    capabilities(node, *((XBOX, [X, Y]) if named else ([1, 2], [])))
    capabilities(f"{os.major(dev_no)}:{os.minor(dev_no)}", *((XBOX, [X, Y]) if is_pad else ([1, 2], [])), under="dev/char")
    os.symlink(slave, os.path.join(d, node))
    return m
def was_opened(m):   # the terminal's other side was opened and closed again
    p = select.poll()
    p.register(m, 0)
    return any(ev & select.POLLHUP for _, ev in p.poll(0))

def step8():
    pad, keyboard = link("event10", False, True), link("event11", True, False)
    capabilities("event6", [1, 2, 0x1c, 0x110, 0x2ff], [])                        # a keyboard
    capabilities("event7", [A - WORD, A + WORD, 0x110], [X, Y])                      # a touchpad: no button of a controller
    capabilities("event8", ALL, [Y, Z])                                             # no stick/d-pad axis (PADR-5 accepts RX/HAT0X)
    capabilities("event9", XBOX, [a for a in (X, Y, RX, RY, Z, RZ)])                # a pad
    for n in (6, 7, 8):   # opened, each would be a pad
        plug(f"event{n}", "Not a controller", 0x1209, 0x0020 + n, XBOX, [(X, 0, 255), (Y, 0, 255)], must_open=False)
    plug("event9", "Last pad", 0x1209, 0x0009, XBOX, [(a, 0, 255) for a in (X, Y, RX, RY, Z, RZ)], [(a, 128) for a in (X, Y, RX, RY)])
    with open(os.path.join(root, "opened.tmp"), "w") as f: f.write(f"{was_opened(pad):d}{was_opened(keyboard):d}")   # event9 came after them
    os.rename(os.path.join(root, "opened.tmp"), os.path.join(root, "opened"))

def step9():   # the kernel dropped events: B is held, X is 255 and A was released, but of that only the old part is in the queue
    with open(os.path.join(d, "event9.state"), "w") as f: f.write(f"{KEY} {A} 0\n{KEY} {B} 1\n{ABS} {X} 255\n")
    send("event9", (SYN, 3, 0), (KEY, A, 1), (SYN, 0, 0), *((ABS, Y, k) for k in range(80)), (ABS, X, 0))

def step10(): send("event9", (KEY, START, 1))

steps = [step1, step2, step3, step4, step5, step6, step7, step8, step9, step10]
end = time.time() + 30
print("FAKE CONTROLLERS READY", flush=True)
n = 1
while time.time() < end and not os.path.exists(os.path.join(root, "go0")):
    if n <= len(steps) and os.path.exists(os.path.join(root, f"go{n}")):
        steps[n - 1]()
        n += 1
    time.sleep(0.005)
