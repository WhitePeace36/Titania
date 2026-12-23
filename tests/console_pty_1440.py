#!/usr/bin/env python3
"""Runs "<program...>" on a pseudo terminal and types what it asks for ("@name", and the prompt of pause): test_console_input_1440.c tty.
Exit code: the program's; 90 and up: what this script found."""
import os, pty, re, select, signal, sys, termios, time

KEYS = "".join(chr(97 + i % 26) for i in range(300)).encode()
INPUT = {
    b"key": [b"k"],
    b"keys": [KEYS[i:i + 7] for i in range(0, 300, 7)],
    b"mix": [b"\xc3", b"\xa9\xf0\x9f", b"\x98\x80\xe4\xb8\xad", b"a\r"],   # cut inside the characters
    b"ctrl_z": [b"\x1aabc\r"],
    b"line": [b"abcd\r"],
    b"raw": [b"r", b"aw"],
    b"getch": [b"a", b"\x1b[A", b"\xc3\xa9"],
    b"secret": [b"secret\r"],
    b"any key": [b"p"],
}
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
before = termios.tcgetattr(fd)
out, asked, code = b"", 0, None
end = time.monotonic() + 100
while time.monotonic() < end:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if not data:
            break
        out += data
    for m in list(re.finditer(rb"@(\w+)\r?\n|(any key) to continue", out))[asked:]:
        asked += 1
        for piece in INPUT[m.group(1) or m.group(2)]:
            os.write(fd, piece)
            time.sleep(0.004)
    if code is None:
        p, st = os.waitpid(pid, os.WNOHANG)
        if p:
            code = os.waitstatus_to_exitcode(st)
            after = termios.tcgetattr(fd)
            break
if code is None:
    if time.monotonic() >= end:
        print("FAIL: the program still ran after 100 s")
        os.kill(pid, signal.SIGKILL)
    try:
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        after = termios.tcgetattr(fd)
    except (OSError, termios.error):
        after = before
sys.stdout.write(re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", out).decode("utf-8", "replace"))
if b"secret" in out.replace(b"@secret", b""):
    print("FAIL: a word typed without ENABLE_ECHO_INPUT is on the terminal")
    code = code or 90
if after[:4] != before[:4]:
    print("FAIL: the terminal's mode is", after[:4], "after the program, before it was", before[:4])
    code = code or 91
sys.exit(code)
