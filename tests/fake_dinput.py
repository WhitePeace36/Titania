"""Synthetic controllers for tests/test_dinput_replug_1440.c, which says what happens and when.

<dir>/input (TITANIA_INPUT_DIR): socket pads as tests/fake_xusb.py makes them, <dir>/hid (TITANIA_HID_ROOT): one USB HID pad,
<dir>/sys: what sysfs says about the pads. The test writes one command into <dir>/cmd; the file is removed once it is done:
  plug NODE KIND [SYSDIR [UNIQ]]   a pad of that kind; SYSDIR below <dir>/sys, UNIQ the content of its "uniq"
  set NODE X                       its X axis
  event NODE TYPE CODE VALUE       any event of it
  unplug NODE
  read MS                          after MS ms take all reports of the HID pad; their numbers go to <dir>/got
  drop                             the HID pad's connections break
  hidpad N KIND [MODE]             a USB game controller with hidraw node N; SYSDIR @N of plug is an input device below it
  report N HEX [COUNT]             it sends that report so many times
  conns N                          how many have its node open; to <dir>/got
  unhid N
  mode N MODE                      permissions of its node
  replug NODE KIND PID             unplug and plug while the process PID stands still: it finds both at once
  rehid N KIND PID                 the same for a hidpad
  nodes N                          N event nodes that are no controllers, one every 40 ms, each with three changes of its mode as udev makes them
  uevent SUBSYSTEM                 a kernel event of that subsystem (needs a user and network namespace of its own)
  instances N                      how many inotify instances the user of this namespace may have
  quit
Usage: python3 -I tests/fake_dinput.py <dir> [timeout-seconds]
"""
import os, select, signal, socket, struct, sys, time

d = sys.argv[1]
end = time.time() + (float(sys.argv[2]) if len(sys.argv) > 2 else 30)
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
KINDS = {   # name, id, bus, keys, axes, force feedback
    "stick":    ("Test Stick", "046d c215", 3, range(0x120, 0x124), "0 1 5 6", True),
    "wheel":    ("Test Wheel", "046d c24f", 3, range(0x120, 0x124), "0 9 10", False),
    "gaspad":   ("Test BT Pad", "045e 0b13", 5, range(0x130, 0x13f), "0 1 2 5 9 10", False),
    "xbox":     ("Microsoft X-Box 360 pad", "045e 028e", 3, range(0x130, 0x13f), "0 1 2 3 4 5 16 17", False),
    "xbox0":    ("Xbox Wireless Controller", "0000 0000", 5, range(0x130, 0x13f), "0 1 2 3 4 5 16 17", False),
    "sony":     ("Test Sony Pad", "054c 0ce6", 3, range(0x130, 0x13f), "0 1 2 3 4 5 16 17", False),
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
            sysdir = f"{hidpads[sysdir[1:]].dev}/input/input1" if sysdir[0] == "@" else f"{d}/sys/{sysdir}"
            os.makedirs(sysdir, exist_ok=True)
            if uniq: write(f"{sysdir}/uniq", uniq + "\n")
            h += f"sys {sysdir}\n"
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

# game controllers with a hidraw node: vendor and product, report descriptor
GAME = {
    # as Sony's: numbered reports, sticks on X Y Z Rz, triggers on Rx Ry, hat, 14 buttons, vendor bits; then a second top-level
    # collection (consumer control, report 2)
    "sony": ("054c 0ce6", "05010905a1018501" "09300931093209350933093415 0026ff0075089506 8102".replace(" ", "") +
             "150025073500463b0165147504950109398142" "6500" "05091901290e150025017501950e8102" "0600ff0920750695018102"
             "c0" "050c0901a1018502" "09e909ea15002501750195028102" "750695018101" "c0"),
    # a joystick without report IDs: X Y, 8 buttons
    "stick": ("0079 0006", "05010904a101" "0930093115 0026ff00750895028102".replace(" ", "") + "05091901290815002501750195088102" "c0"),
    # single-collection Xbox-like gamepad (numbered report ID 1, 10 bytes)
    "xbox": ("045e 0b13", "05010905a1018501" "09300931093209350933093415 0026ff0075089506 8102".replace(" ", "") +
             "150025073500463b0165147504950109398142" "6500" "05091901290e150025017501950e8102" "0600ff0920750695018102" "c0"),
    # vendor-only hidraw (no Generic Desktop game collection)
    "vendor": ("1209 0004", "0600ff0901a101" "150026ff007508950809018102" "c0"),
}
class HidPad:
    def __init__(self, n, kind, mode="600"):
        self.n, (ids, desc) = n, GAME[kind]
        vid, pid = ids.split()
        u = f"{d}/hid/sys/devices/pci0000:00/0000:00:14.0/usb1/1-{n}"
        for f, v in (("idVendor", vid), ("idProduct", pid), ("bNumInterfaces", " 1"), ("bcdDevice", "0102"), ("manufacturer", "Test"), ("product", "Pad"),
                     ("1-0:1.0/bInterfaceNumber", "00"), ("1-0:1.0/bInterfaceClass", "03"), ("1-0:1.0/bInterfaceSubClass", "00"), ("1-0:1.0/bInterfaceProtocol", "00")):
            write(f"{u}/{f}", v + "\n")
        self.dev, self.cls, self.node = f"{u}/1-0:1.0/0003:{vid}:{pid}.000{n}", f"{d}/hid/sys/class/hidraw/hidraw{n}", f"{d}/hid/dev/hidraw{n}"
        write(f"{self.dev}/uevent", f"DRIVER=hid-generic\nHID_ID=0003:0000{vid}:0000{pid}\nHID_NAME=Test {kind}\nHID_PHYS=usb-{n}/input0\nHID_UNIQ=\n")
        write(f"{self.dev}/report_descriptor", bytes.fromhex(desc))
        os.makedirs(self.cls)
        if not os.path.islink(f"{self.cls}/device"): os.symlink(self.dev, f"{self.cls}/device")
        self.conns, self.s = [], socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.bind(self.node); os.chmod(self.node, int(mode, 8)); self.s.listen(8); self.s.setblocking(False)
    def live(self):
        for c in list(self.conns):
            if select.select([c], [], [], 0)[0] and not c.recv(64): self.conns.remove(c); c.close()
        return self.conns
    def unplug(self):
        for c in self.conns: c.close()
        self.s.close(); os.unlink(self.node); os.unlink(f"{self.cls}/device"); os.rmdir(self.cls)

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
hid_conns, pads, got, hidpads = [], {}, [], {}

def read_reports():
    for c in hid_conns:
        while select.select([c], [], [], 0.05)[0]:
            r = c.recv(8192)
            if not r: break
            got.append(struct.unpack("<I", r[1:5])[0])
    write(f"{d}/got", " ".join(map(str, got)) + "\n")

def frozen(pid, change):
    os.kill(pid, signal.SIGSTOP)
    while any(open(f"/proc/{pid}/task/{t}/stat").read().rsplit(")", 1)[1].split()[0] != "T" for t in os.listdir(f"/proc/{pid}/task")): time.sleep(0.001)
    change()
    os.kill(pid, signal.SIGCONT)
def replug(node, kind): pads.pop(node).unplug(); pads[node] = Pad(node, kind)
def rehid(n, kind): hidpads.pop(n).unplug(); hidpads[n] = HidPad(n, kind)
def nodes(n):
    for i in range(n):
        write(f"{d}/input/event{20 + i}", "")
        for mode in (0o600, 0o640, 0o660): time.sleep(0.01); os.chmod(f"{d}/input/event{20 + i}", mode)
        time.sleep(0.01)
def uevent(subsystem):
    msg = f"add@/test\0ACTION=add\0DEVPATH=/test\0SUBSYSTEM={subsystem}\0".encode()
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 15) as s: s.sendto(struct.pack("IHHII", 16 + len(msg), 16, 1, 0, 0) + msg, (0, 0))

cmd = f"{d}/cmd"
print("FAKE DINPUT READY", flush=True)
while time.time() < end:
    for s in select.select([hidraw] + [p.s for p in [*pads.values(), *hidpads.values()]], [], [], 0.003)[0]:
        h = next((h for h in hidpads.values() if h.s is s), None)
        if s is hidraw: hid_conns.append(s.accept()[0])
        elif h: h.conns.append(s.accept()[0])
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
    elif a[0] == "hidpad": hidpads[a[1]] = HidPad(*a[1:])
    elif a[0] == "report":
        for c in hidpads[a[1]].live():
            for i in range(int(a[3]) if len(a) > 3 else 1): c.send(bytes.fromhex(a[2]))
    elif a[0] == "conns": write(f"{d}/got", f"{len(hidpads[a[1]].live())}\n")
    elif a[0] == "mode": os.chmod(hidpads[a[1]].node, int(a[2], 8))
    elif a[0] == "unhid": hidpads.pop(a[1]).unplug()
    elif a[0] == "replug": frozen(int(a[3]), lambda: replug(a[1], a[2]))
    elif a[0] == "rehid": frozen(int(a[3]), lambda: rehid(a[1], a[2]))
    elif a[0] == "uevent": uevent(a[1])
    elif a[0] == "nodes": nodes(int(a[1]))
    elif a[0] == "instances": write("/proc/sys/user/max_inotify_instances", a[1])
    os.unlink(cmd)
    if a[0] == "quit": break
