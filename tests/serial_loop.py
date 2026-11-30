#!/usr/bin/env python3
"""Run a command with a loopback serial port: a pseudo terminal whose slave is linked as LINK
(e.g. $TITANIA_PREFIX/dosdevices/com7) and whose master echoes everything written to the port.

usage: serial_loop.py LINK command [args...]     exits with the command's status
"""
import os
import select
import subprocess
import sys
import tty

link = sys.argv[1]
master, slave = os.openpty()
tty.setraw(slave)
os.makedirs(os.path.dirname(link), exist_ok=True)
try:
    os.unlink(link)
except FileNotFoundError:
    pass
os.symlink(os.ttyname(slave), link)
child = subprocess.Popen(sys.argv[2:])
try:
    while child.poll() is None:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                data = os.read(master, 4096)
            except OSError:
                continue
            os.write(master, data)
finally:
    os.unlink(link)
sys.exit(child.wait())
