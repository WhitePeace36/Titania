"""Synthetic controllers for tests/test_dinput_replug_1440.c, which says what happens and when.

<dir>/input (TITANIA_INPUT_DIR): socket pads as tests/fake_xusb.py makes them, <dir>/hid (TITANIA_HID_ROOT): one USB HID pad,
<dir>/sys: what sysfs says about the pads. The test writes one command into <dir>/cmd; the file is removed once it is done:
  plug NODE KIND [SYSDIR [UNIQ]]   a pad of that kind; SYSDIR below <dir>/sys, UNIQ the content of its "uniq"
  set NODE X                       its X axis
  event NODE TYPE CODE VALUE       any event of it
  unplug NODE
  read MS                          after MS ms take all reports of the HID pad; their numbers go to <dir>/got
  drop                             the HID pad's connections break
  quit
Usage: python3 -I tests/fake_dinput.py <dir> [timeout-seconds]
"""
import os, select, socket, struct, sys, time

d = sys.argv[1]
end = time.time() + (float(sys.argv[2]) if len(sys.argv) > 2 else 30)
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
KINDS = {   # name, id, bus, keys, axes, force feedback
    "stick":    ("Test Stick", "046d c215", 3, range(0x120, 0x124), "0 1 5 6", True),
    "wheel":    ("Test Wheel", "046d c24f", 3, range(0x120, 0x124), "0 9 10", False),
    "gaspad":   ("Test BT Pad", "045e 0b13", 5, range(0x130, 0x13f), "0 1 2 5 9 10", False),
    "receiver": ("Test Receiver Pad", "045e 0719", 3, range(0x130, 0x13f), "0 1 2 3 4 5", False),
    "bluetooth": ("Test Wireless Pad", "054c 09cc", 5, range(0x130, 0x13f), "0 1 2 3 4 5", False),
    # the kernel's gamepad specification: a D-pad of buttons, HAT1 for the upper triggers
    "dpad":     ("Test D-Pad", "1209 0d9a", 3, [*range(0x130, 0x13f), *range(0x220, 0x224)], "0 1", False),
    "dpadhat":  ("Test D-Pad HAT1", "1209 0d9b", 3, [*range(0x130, 0x13f), *range(0x220, 0x224)], "0 1 18 19", False),
}

def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f: f.write(data)

def event(t, c, v): return struct.pack(EV_FMT, 0, 0, t, c, v) + struct.pack(EV_FMT, 0, 0, 0, 0, 0)

class Pad:
    def __init__(self, node, kind, sysdir=None, uniq=None):
        name, ids, bus, keys, axes, ff = KINDS[kind]
        h = f"TITANIA-PAD 1\nname {name}\nid {ids}\nbus {bus}\nkey {' '.join(map(hex, keys))}\n"
        h += "".join(f"abs {a} 0 65535\n" for a in axes.split())
        if sysdir:
            os.makedirs(f"{d}/sys/{sysdir}", exist_ok=True)
            if uniq: write(f"{d}/sys/{sysdir}/uniq", uniq + "\n")
            h += f"sys {d}/sys/{sysdir}\n"
        self.hdr = (h + ("ff\n" if ff else "") + "end\n").encode()
        self.path, self.conns = f"{d}/input/{node}", []
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(f"{d}/new-{node}"); self.s.listen(8); self.s.setblocking(False)
        os.rename(f"{d}/new-{node}", self.path)      # under its name only once it listens
    def accept(self):
        c, _ = self.s.accept(); c.setblocking(True); c.sendall(self.hdr); self.conns.append(c)
    def send(self, t, c, v):
        for s in self.conns: s.sendall(event(t, c, v))
    def set(self, x): self.send(3, 0, x)
    def unplug(self):
        for c in self.conns: c.close()
        self.s.close(); os.unlink(self.path)

# the HID pad: a USB device (interface 0) with 8 bytes in and 4096 out (few fill
# the socket), no report IDs
usb = f"{d}/hid/sys/devices/pci0000:00/0000:00:14.0/usb1/1-3"
for n, v in (("idVendor", "1209"), ("idProduct", "0003"), ("bNumInterfaces", " 1"), ("bcdDevice", "0100"), ("manufacturer", "Test"), ("product", "Pad")):
    write(f"{usb}/{n}", v + "\n")
for n, v in (("bInterfaceNumber", "00"), ("bInterfaceClass", "03"), ("bInterfaceSubClass", "00"), ("bInterfaceProtocol", "00")):
    write(f"{usb}/1-3:1.0/{n}", v + "\n")
dev = f"{usb}/1-3:1.0/0003:1209:0003.0001"
write(f"{dev}/uevent", "DRIVER=hid-generic\nHID_ID=0003:00001209:00000003\nHID_NAME=Test Pad\nHID_PHYS=usb-0000:00:14.0-3/input0\nHID_UNIQ=\n")
write(f"{dev}/report_descriptor", bytes.fromhex("0600ff0901a101" "150026ff007508" "950809018102" "96001009029102" "c0"))
os.makedirs(f"{d}/hid/sys/class/hidraw/hidraw0"); os.symlink(dev, f"{d}/hid/sys/class/hidraw/hidraw0/device")
os.makedirs(f"{d}/hid/dev"); os.makedirs(f"{d}/input")
hidraw = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); hidraw.bind(f"{d}/hid/dev/hidraw0"); hidraw.listen(8); hidraw.setblocking(False)
write(f"{d}/sys/usb/1-7/idVendor", "045e\n")
hid_conns, pads, got = [], {}, []

def read_reports():
    for c in hid_conns:
        while select.select([c], [], [], 0.05)[0]:
            r = c.recv(8192)
            if not r: break
            got.append(struct.unpack("<I", r[1:5])[0])
    write(f"{d}/got", " ".join(map(str, got)) + "\n")

cmd = f"{d}/cmd"
print("FAKE DINPUT READY", flush=True)
while time.time() < end:
    for s in select.select([hidraw] + [p.s for p in pads.values()], [], [], 0.003)[0]:
        if s is hidraw: hid_conns.append(s.accept()[0])
        else: next(p for p in pads.values() if p.s is s).accept()
    if not os.path.exists(cmd): continue
    a = open(cmd).read().split()
    if not a or a[-1] != ".": continue               # not written completely yet
    a = a[:-1]
    if a[0] == "plug": pads[a[1]] = Pad(*a[1:])
    elif a[0] == "set": pads[a[1]].set(int(a[2]))
    elif a[0] == "event": pads[a[1]].send(*map(int, a[2:5]))
    elif a[0] == "unplug": pads.pop(a[1]).unplug()
    elif a[0] == "read" and int(a[1]):               # the test goes on meanwhile
        os.unlink(cmd); time.sleep(int(a[1]) / 1000); read_reports(); continue
    elif a[0] == "read": read_reports()
    elif a[0] == "drop":
        for c in hid_conns: c.shutdown(socket.SHUT_RDWR)    # closed with reports in it, it would say ECONNRESET, which hidraw never does
        dropped, hid_conns = hid_conns, []
    os.unlink(cmd)
    if a[0] == "quit": break
