#!/usr/bin/env python3
"""For each return address (module offsets), name the imports called in the code just before it.

usage: frame_imports.py file.dll frames.txt [window]
frames.txt: one hex offset (relative to the image base) per line. Uses objdump and iat_name.py.
"""
import os
import re
import subprocess
import sys

dll, frames = sys.argv[1], sys.argv[2]
window = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x400
out = subprocess.run(['x86_64-w64-mingw32-objdump', '-p', dll], capture_output=True, text=True).stdout
base = int(re.search(r'ImageBase\s+([0-9a-fA-F]+)', out).group(1), 16)
here = os.path.dirname(os.path.abspath(__file__))
for line in open(frames):
    off = int(line.strip(), 16)
    ra = base + off
    dis = subprocess.run(['x86_64-w64-mingw32-objdump', '-d', '--start-address=%#x' % (ra - window), '--stop-address=%#x' % ra, dll],
                         capture_output=True, text=True).stdout
    slots = sorted(set(re.findall(r'call\s+\*0x[0-9a-f]+\(%rip\)\s+# (0x[0-9a-f]+)', dis)))
    names = []
    if slots:
        r = subprocess.run([sys.executable, os.path.join(here, 'iat_name.py'), dll] + slots, capture_output=True, text=True).stdout
        names = [l.split(' ', 1)[1] for l in r.splitlines() if 'not an IAT' not in l]
    print('%#x: %s' % (off, ', '.join(names)))
