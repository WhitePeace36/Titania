"""A fake /sys/class/drm for tests/display.c (TITANIA_DRM_ROOT=<dir>).

card0 is PCI 1234:1111 (subsystem 1af4:1100, revision 02, VGA class) with the connector
card0-HEADLESS-1 (the name of Titania's monitor without a compositor), whose EDID describes
"TTA" product 0x1234, 600 x 340 mm, preferred mode 1920x1080 at 148.5 MHz (2200 x 1125 total),
display name "Titania Mon".

Usage: python3 -I tests/fake_drm.py <dir>
"""
import os, sys

root = sys.argv[1]

def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as f: f.write(data)

def edid():
    e = bytearray(128)
    e[0:8] = bytes([0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0])
    mfg = (ord("T") - 64) << 10 | (ord("T") - 64) << 5 | (ord("A") - 64)
    e[8], e[9] = mfg >> 8, mfg & 0xff                   # big-endian PNP ID
    e[10], e[11] = 0x34, 0x12                           # product code (little-endian)
    e[12:16] = bytes([4, 3, 2, 1])                      # serial
    e[16], e[17], e[18], e[19] = 1, 36, 1, 4            # week 1 of 2026, EDID 1.4
    e[20], e[21], e[22], e[23], e[24] = 0xa5, 60, 34, 0x78, 0x0a
    e[38:54] = bytes([1, 1] * 8)                        # no standard timings
    e[54:72] = bytes([0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40, 0x58, 0x2c, 0x45, 0x00,
                      0x58, 0x54, 0x21, 0x00, 0x00, 0x1e])   # 1920x1080, 148.5 MHz, 600x340 mm
    e[72:90] = bytes([0, 0, 0, 0xfc, 0]) + b"Titania Mon\n "
    e[90:108] = bytes([0, 0, 0, 0xff, 0]) + b"TT-0001\n     "
    e[108:126] = bytes([0, 0, 0, 0x10, 0]) + bytes(13)
    e[127] = (-sum(e[:127])) & 0xff
    return bytes(e)

pci = f"{root}/devices/pci0000:00/0000:00:02.0"
for name, value in (("vendor", "0x1234"), ("device", "0x1111"), ("subsystem_vendor", "0x1af4"),
                    ("subsystem_device", "0x1100"), ("revision", "0x02"), ("class", "0x030000")):
    write(f"{pci}/{name}", value + "\n")
os.makedirs(f"{root}/card0", exist_ok=True)
if not os.path.lexists(f"{root}/card0/device"): os.symlink(pci, f"{root}/card0/device")
write(f"{root}/card0-HEADLESS-1/edid", edid())
write(f"{root}/card0-HEADLESS-1/status", "connected\n")
write(f"{root}/card0-DP-1/edid", b"")
write(f"{root}/card0-DP-1/status", "disconnected\n")
print("FAKE DRM READY")
