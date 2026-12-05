"""Fake hidraw devices for tests/hid.c (TITANIA_HID_ROOT=<dir>).

Builds <dir>/sys (sysfs: class/hidraw/hidrawN/device -> the HID device directory with uevent and
report_descriptor, inside USB interface/device directories where they exist) and serves each device
node <dir>/dev/hidrawN as a SOCK_SEQPACKET socket, which carries one report per packet like hidraw:

  hidraw0  USB gamepad (054c:0ce6, interface 3 of a 4-interface composite device), no report IDs.
           An output report [0, x] answers with the input report [x, 0x81, 0x7f, 0x03];
           x = 0xAA plugs hidraw2, 0xBB unplugs it, 0xEE ends the script.
  hidraw1  Bluetooth keyboard + consumer control (045e:0b13), two top-level collections, report
           IDs 1-3. Each connection gets [2, 0x05] then [1, 0x02, 0x04, 0x05, 0x00].
  hidraw2  (hotplugged) a vendor-defined device on the virtual bus.

Usage: python3 -I tests/fake_hid.py <dir> [timeout-seconds]
"""
import os, select, socket, sys, time

root = sys.argv[1]
timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 40

PAD = bytes.fromhex(
    "05010905a101"                      # Generic Desktop / Game Pad / Application
    "05091901290815002501750195088102"  # 8 buttons
    "0501093009311581257f750895028102"  # X, Y: -127..127
    "0939150025073500463b016514750495018142"  # hat 0..7, 0..315 degrees, null state
    "45006500750495018101"              # 4 bits padding
    "0508190129041500250175019504 9102".replace(" ", "") +  # 4 LEDs (output)
    "750495019101"                      # output padding
    "0600ffc52a09011500 26ff00750895 04b102".replace(" ", "") +  # vendor feature: 4 bytes (reserved global item 0xC = 0x2A)
    "c0")
KBD = bytes.fromhex(
    "05010906a1018501"
    "050719e029e715002501750195088102"  # modifiers
    "95037508150025651900296581 00".replace(" ", "") +  # 3-key array
    "c0"
    "050c0901a1018502"
    "09e909ea09e2150025017501950381 02".replace(" ", "") +  # volume up/down, mute
    "750595018101"
    "85030600ff0902150026ff0075089502b102"  # vendor feature report 3: 2 bytes
    "c0")
VENDOR = bytes.fromhex(
    "0600ff0901a101"                      # Vendor / Usage 1 / Application
    "05010930093109320933"               # 4 individual usages (X, Y, Z, Rx) ...
    "150026ff00750895028102"             # ... with REPORT_COUNT = 2 (excess usages must not underflow)
    "c0")

def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f: f.write(data)

def make_device(n, devdir, bus, vid, pid, name, uniq, phys, desc):
    write(f"{devdir}/uevent", f"DRIVER=hid-generic\nHID_ID={bus:04X}:{vid:08X}:{pid:08X}\nHID_NAME={name}\n"
                              f"HID_PHYS={phys}\nHID_UNIQ={uniq}\nMODALIAS=hid:b{bus:04X}g0001v{vid:08X}p{pid:08X}\n")
    write(f"{devdir}/report_descriptor", desc)
    os.makedirs(f"{root}/sys/class/hidraw/hidraw{n}", exist_ok=True)
    os.symlink(devdir, f"{root}/sys/class/hidraw/hidraw{n}/device")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    path = f"{root}/dev/hidraw{n}"
    if os.path.exists(path): os.unlink(path)
    s.bind(path); s.listen(8); s.setblocking(False)
    return s

def remove_device(n, s):
    s.close()
    os.unlink(f"{root}/dev/hidraw{n}")
    os.unlink(f"{root}/sys/class/hidraw/hidraw{n}/device")
    os.rmdir(f"{root}/sys/class/hidraw/hidraw{n}")

os.makedirs(f"{root}/dev", exist_ok=True)
usb = f"{root}/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2"
write(f"{usb}/idVendor", "054c\n"); write(f"{usb}/idProduct", "0ce6\n"); write(f"{usb}/bNumInterfaces", " 4\n")
write(f"{usb}/bcdDevice", "0100\n"); write(f"{usb}/manufacturer", "Titania Test\n"); write(f"{usb}/product", "Test Pad\n")
write(f"{usb}/serial", "TT0001\n")
iface = f"{usb}/1-2:1.3"
write(f"{iface}/bInterfaceNumber", "03\n"); write(f"{iface}/bInterfaceClass", "03\n")
write(f"{iface}/bInterfaceSubClass", "00\n"); write(f"{iface}/bInterfaceProtocol", "00\n")
listen = {0: make_device(0, f"{iface}/0003:054C:0CE6.0001", 3, 0x054c, 0x0ce6, "Titania Test Test Pad", "", "usb-0000:00:14.0-2/input3", PAD)}
bt = f"{root}/sys/devices/virtual/misc/uhid/0005:045E:0B13.0002"
write(f"{bt}/input/input7/id/version", "0105\n")
listen[1] = make_device(1, bt, 5, 0x045e, 0x0b13, "Test BT Keyboard", "a0:b1:c2:d3:e4:f5", "00:11:22:33:44:55", KBD)
print("FAKE HID READY", flush=True)

conns = {}   # socket -> device number
end = time.time() + timeout
while time.time() < end:
    socks = [s for s in listen.values()] + list(conns)
    r, _, _ = select.select(socks, [], [], 0.2)
    for s in r:
        dev = next((n for n, l in listen.items() if l is s), None)
        if dev is not None:
            c, _ = s.accept()
            conns[c] = dev
            if dev == 1:
                c.send(bytes([2, 0x05]))
                c.send(bytes([1, 0x02, 0x04, 0x05, 0x00]))
            continue
        try: data = s.recv(4096)
        except OSError: data = b""
        if not data:
            del conns[s]; s.close(); continue
        print("OUT", conns[s], data.hex(), flush=True)
        if conns[s] != 0 or len(data) < 2: continue
        x = data[1]
        if x == 0xAA and 2 not in listen:
            listen[2] = make_device(2, f"{root}/sys/devices/virtual/misc/uhid/0006:1209:0001.0003", 6, 0x1209, 0x0001, "Hotplug", "", "", VENDOR)
        elif x == 0xBB and 2 in listen:
            for c, n in list(conns.items()):
                if n == 2: c.close(); del conns[c]
            remove_device(2, listen.pop(2))
        elif x == 0xEE:
            end = 0
        else:
            s.send(bytes([x, 0x81, 0x7f, 0x03]))
print("FAKE HID DONE", flush=True)
