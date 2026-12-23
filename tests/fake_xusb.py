"""Synthetic pads for tests/xusb.c (src/xusb.cpp, src/devenum.cpp).

<dir>/input (TITANIA_INPUT_DIR): stream sockets standing in for evdev nodes, each connection gets the
capability header and then every event (so several processes can read a pad):
  event7  Xbox 360 pad (045e:028e, rumble), no hidraw node: its own XUSB device
  event8  generic USB gamepad (0079:0006, DragonRise) whose input device sits below the hidraw device hidraw0 of
          <dir>/hid (TITANIA_HID_ROOT), so its XUSB device shares that HID device's container
  event9  Xbox Wireless Controller over Bluetooth (045e:02e0), below the Bluetooth HID device hidraw1: its XUSB
          node is named after the Bluetooth HID prefix (HID\{00001124-...}_VID&0002045E_PID&02E0&IG_00)
<dir>/hid: the hidraw devices (sysfs + SOCK_SEQPACKET nodes, as tests/fake_hid.py).

Steps, each after xusb.exe creates the file <dir>/<name>:
  ready  plug both pads
  go1    event7: A down, left stick right
  go2    event7: guide down
  go3    unplug event7
  replug unplug event8 and event9, plug them back as event11 (Bluetooth, first) and event10
Mode "loop" (manual GameInput checks): plug at once, then toggle A on both pads every 0.5 s.
Usage: python3 -I tests/fake_xusb.py <dir> [timeout-seconds] [loop]
"""
import os, select, socket, struct, sys, time

d = sys.argv[1]
timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 30
loop = len(sys.argv) > 3 and sys.argv[3] == "loop"
EV_FMT = "iiHHi" if os.environ.get("FAKE_PAD_32") else "llHHi"
EV_SYN, EV_KEY, EV_ABS = 0, 1, 3
BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST = 0x130, 0x131, 0x133, 0x134
BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR = 0x136, 0x137, 0x13a, 0x13b, 0x13c, 0x13d, 0x13e
ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_HAT0X, ABS_HAT0Y = 0, 1, 2, 3, 4, 5, 0x10, 0x11

def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f: f.write(data)

# the hidraw device: a USB gamepad with 12 buttons, 4 axes and a hat
root = f"{d}/hid"
PAD = bytes.fromhex("05010905a101" "05091901290c150025017501950c8102" "750495018101"
                    "05010930093109320935150026ff00750895048102" "0939150025073500463b016514750495018142" "750495018101" "c0")
usb = f"{root}/sys/devices/pci0000:00/0000:00:14.0/usb1/1-4"
write(f"{usb}/idVendor", "0079\n"); write(f"{usb}/idProduct", "0006\n"); write(f"{usb}/bNumInterfaces", " 1\n")
write(f"{usb}/bcdDevice", "0100\n"); write(f"{usb}/manufacturer", "DragonRise Inc.\n"); write(f"{usb}/product", "Generic USB Joystick\n")
iface = f"{usb}/1-4:1.0"
write(f"{iface}/bInterfaceNumber", "00\n"); write(f"{iface}/bInterfaceClass", "03\n")
write(f"{iface}/bInterfaceSubClass", "00\n"); write(f"{iface}/bInterfaceProtocol", "00\n")
hiddev = f"{iface}/0003:0079:0006.0001"
write(f"{hiddev}/uevent", "DRIVER=hid-generic\nHID_ID=0003:00000079:00000006\nHID_NAME=DragonRise Inc. Generic USB Joystick\n"
                          "HID_PHYS=usb-0000:00:14.0-4/input0\nHID_UNIQ=\nMODALIAS=hid:b0003g0001v00000079p00000006\n")
write(f"{hiddev}/report_descriptor", PAD)
os.makedirs(f"{hiddev}/input/input8", exist_ok=True)
os.makedirs(f"{root}/sys/class/hidraw/hidraw0", exist_ok=True)
os.makedirs(f"{root}/dev", exist_ok=True)
if not os.path.islink(f"{root}/sys/class/hidraw/hidraw0/device"): os.symlink(hiddev, f"{root}/sys/class/hidraw/hidraw0/device")
hidraw = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); hidraw.bind(f"{root}/dev/hidraw0"); hidraw.listen(8); hidraw.setblocking(False)
# the Bluetooth pad's HID device (bus 0005), no USB device above it
bthid = f"{root}/sys/devices/virtual/bluetooth/hci0/hci0:256/0005:045E:02E0.0002"
write(f"{bthid}/uevent", "DRIVER=microsoft\nHID_ID=0005:0000045E:000002E0\nHID_NAME=Xbox Wireless Controller\n"
                         "HID_PHYS=00:1a:7d:da:71:10\nHID_UNIQ=c8:3f:26:01:02:03\nMODALIAS=hid:b0005g0001v0000045Ep000002E0\n")
write(f"{bthid}/report_descriptor", PAD)
os.makedirs(f"{bthid}/input/input9", exist_ok=True)
os.makedirs(f"{root}/sys/class/hidraw/hidraw1", exist_ok=True)
if not os.path.islink(f"{root}/sys/class/hidraw/hidraw1/device"): os.symlink(bthid, f"{root}/sys/class/hidraw/hidraw1/device")
hidraw1 = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); hidraw1.bind(f"{root}/dev/hidraw1"); hidraw1.listen(8); hidraw1.setblocking(False)
hid_conns = []
os.makedirs(f"{d}/input", exist_ok=True)
print("FAKE XUSB READY", flush=True)

def header(name, vid, pid, ff, sys_path=None):
    keys = [BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR, BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR]
    h = f"TITANIA-PAD 1\nname {name}\nid {vid:04x} {pid:04x}\nkey {' '.join(hex(k) for k in keys)}\n"
    for code, lo, hi in [(ABS_X, -32768, 32767), (ABS_Y, -32768, 32767), (ABS_RX, -32768, 32767), (ABS_RY, -32768, 32767),
                         (ABS_Z, 0, 255), (ABS_RZ, 0, 255), (ABS_HAT0X, -1, 1), (ABS_HAT0Y, -1, 1)]:
        h += f"abs {code} {lo} {hi}\n"
    if sys_path: h += f"sys {sys_path}\n"
    if ff: h += "ff\n"
    return (h + "end\n").encode()

class Pad:
    def __init__(self, node, hdr):
        os.makedirs(f"{d}/input", exist_ok=True)
        self.path = f"{d}/input/{node}"; self.hdr = hdr; self.conns = []
        # under its name only once it listens: a program that saw the node before that was refused, and nothing told it to
        # try again (the pads stayed missing)
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); self.s.bind(f"{d}/new-{node}"); self.s.listen(8); self.s.setblocking(False)
        os.rename(f"{d}/new-{node}", self.path)
    def poll(self):
        try:
            while True:
                c, _ = self.s.accept(); c.setblocking(True); c.sendall(self.hdr); self.conns.append(c)
        except BlockingIOError: pass
    def send(self, *events):
        self.poll()
        data = b"".join(struct.pack(EV_FMT, 0, 0, t, c, v) for t, c, v in events) + struct.pack(EV_FMT, 0, 0, EV_SYN, 0, 0)
        for c in list(self.conns):
            try: c.sendall(data)
            except OSError: self.conns.remove(c)
    def unplug(self):
        for c in self.conns: c.close()
        self.s.close(); os.unlink(self.path)

def serve(seconds, pads):
    end = time.time() + seconds
    while True:
        for p in pads: p.poll()
        r, _, _ = select.select([hidraw, hidraw1] + hid_conns, [], [], 0.02)
        for c in r:
            if c is hidraw or c is hidraw1: hid_conns.append(c.accept()[0]); continue
            try: data = c.recv(4096)
            except OSError: data = b""
            if not data: hid_conns.remove(c); c.close()
        if time.time() >= end: return

def wait_file(name, pads):
    end = time.time() + timeout
    while not os.path.exists(f"{d}/{name}"):
        if time.time() > end: sys.exit(f"fake_xusb: no {name}")
        serve(0.02, pads)
    print("fake_xusb:", name, flush=True)

if loop:
    xbox = Pad("event7", header("Microsoft X-Box 360 pad", 0x045E, 0x028E, True))
    gen = Pad("event8", header("DragonRise Inc. Generic USB Joystick", 0x0079, 0x0006, False, f"{hiddev}/input/input8"))
    end = time.time() + timeout; i = 0
    while time.time() < end:
        i += 1
        for p in (xbox, gen): p.send((EV_KEY, BTN_SOUTH, i % 2), (EV_ABS, ABS_X, 16000 if i % 2 else 0))
        for c in list(hid_conns):
            try: c.send(bytes([0x01 if i % 2 else 0, 0, 0x80, 0x80, 0x80, 0x80, 0x0f]))
            except OSError: hid_conns.remove(c)
        serve(0.5, [xbox, gen])
    sys.exit(0)

wait_file("ready", [])
xbox = Pad("event7", header("Microsoft X-Box 360 pad", 0x045E, 0x028E, True))
gen = Pad("event8", header("DragonRise Inc. Generic USB Joystick", 0x0079, 0x0006, False, f"{hiddev}/input/input8"))
bt = Pad("event9", header("Xbox Wireless Controller", 0x045E, 0x02E0, False, f"{bthid}/input/input9"))
pads = [xbox, gen, bt]
wait_file("go1", pads)
xbox.send((EV_KEY, BTN_SOUTH, 1), (EV_ABS, ABS_X, 32767))
wait_file("go2", pads)
xbox.send((EV_KEY, BTN_MODE, 1))
wait_file("go3", pads)
xbox.unplug(); pads = [gen, bt]
wait_file("replug", pads)
# both pads come back on new event nodes, the Bluetooth one first (other ids, user indices and discovery order)
gen.unplug(); bt.unplug(); serve(0.5, [])
bt = Pad("event11", bt.hdr); serve(0.5, [bt])
gen = Pad("event10", gen.hdr); pads = [gen, bt]
wait_file("done", pads)
