"""A real kernel HID device for tests/hid.c ("hid.exe uhid"), created through /dev/uhid.

Unlike tests/fake_hid.py, this goes through the kernel's hidraw driver: HIDIOCGFEATURE/HIDIOCSFEATURE,
HIDIOCGINPUT/HIDIOCSOUTPUT and output reports written to the node all arrive here as uhid requests.

  1209:0002 "Titania uhid test", vendor page, report IDs:
    input 1 (2 bytes), output 3 (2 bytes, echoed as input 1), feature 2 (4 bytes, starts as a b c d,
    SET_REPORT stores it), GET_REPORT of input 1 answers 55 66.

Needs read/write access to /dev/uhid and to the hidraw node the kernel creates, e.g.
  sudo setfacl -m u:$USER:rw /dev/uhid
  echo 'SUBSYSTEM=="hidraw", KERNELS=="0003:1209:0002.*", MODE="0666"' | sudo tee /etc/udev/rules.d/70-titania-test.rules
  sudo udevadm control --reload
Usage: python3 -I tests/uhid_dev.py [timeout-seconds]
"""
import os, select, struct, sys, time

UHID_DESTROY, UHID_START, UHID_STOP, UHID_OPEN, UHID_CLOSE, UHID_OUTPUT = 1, 2, 3, 4, 5, 6
UHID_GET_REPORT, UHID_GET_REPORT_REPLY, UHID_CREATE2, UHID_INPUT2, UHID_SET_REPORT, UHID_SET_REPORT_REPLY = 9, 10, 11, 12, 13, 14
FEATURE, OUTPUT, INPUT = 0, 1, 2
EVENT_SIZE = 4 + 128 + 64 + 64 + 2 + 2 + 4 * 4 + 4096   # struct uhid_event (packed), its largest member is create2

DESC = bytes.fromhex(
    "0600ff0901a101"
    "8501090115002600ff7508950281 02".replace(" ", "") +   # input 1: 2 bytes
    "8503090215002600ff7508950291 02".replace(" ", "") +   # output 3: 2 bytes
    "8502090315002600ff75089504b1 02".replace(" ", "") +   # feature 2: 4 bytes
    "c0")

timeout = float(sys.argv[1]) if len(sys.argv) > 1 else 20
fd = os.open("/dev/uhid", os.O_RDWR)

def send(evtype, payload):
    os.write(fd, (struct.pack("<I", evtype) + payload).ljust(EVENT_SIZE, b"\0"))

def name(s, n): return s.encode().ljust(n, b"\0")
send(UHID_CREATE2, name("Titania uhid test", 128) + name("titania-test", 64) + name("", 64) +
     struct.pack("<HHIIII", len(DESC), 3, 0x1209, 0x0002, 0x0100, 0) + DESC.ljust(4096, b"\0"))
print("UHID CREATED", flush=True)

feature = bytes([2, 0xa, 0xb, 0xc, 0xd])
def input_report(data):
    send(UHID_INPUT2, struct.pack("<H", len(data)) + data.ljust(4096, b"\0"))

end = time.time() + timeout
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.2)
    if not r: continue
    ev = os.read(fd, EVENT_SIZE + 64)
    evtype = struct.unpack_from("<I", ev)[0]
    if evtype == UHID_OUTPUT:
        data = ev[4:4 + 4096]; size, rtype = struct.unpack_from("<HB", ev, 4 + 4096)
        print("OUTPUT", data[:size].hex(), flush=True)
        if size >= 3 and data[0] == 3: input_report(bytes([1, data[1], data[2]]))
    elif evtype == UHID_GET_REPORT:
        rid, rnum, rtype = struct.unpack_from("<IBB", ev, 4)
        if rtype == FEATURE and rnum == 2: data, err = feature, 0
        elif rtype == INPUT and rnum == 1: data, err = bytes([1, 0x55, 0x66]), 0
        else: data, err = b"", 5   # EIO
        print("GET_REPORT", rtype, rnum, flush=True)
        send(UHID_GET_REPORT_REPLY, struct.pack("<IHH", rid, err, len(data)) + data.ljust(4096, b"\0"))
    elif evtype == UHID_SET_REPORT:
        rid, rnum, rtype, size = struct.unpack_from("<IBBH", ev, 4)
        data = ev[4 + 8:4 + 8 + size]
        print("SET_REPORT", rtype, rnum, data.hex(), flush=True)
        err = 0
        if rtype == FEATURE and rnum == 2: feature = bytes(data[:5]).ljust(5, b"\0")
        elif rtype == OUTPUT and rnum == 3: input_report(bytes([1, data[1], data[2]]))
        else: err = 5
        send(UHID_SET_REPORT_REPLY, struct.pack("<IH", rid, err))
send(UHID_DESTROY, b"")
print("UHID DONE", flush=True)
