"""A slow session bus for tests/trayicon.c (inside dbus-run-session): a unix socket at argv[1] that forwards every
connection to $DBUS_SESSION_BUS_ADDRESS, but only after argv[2] seconds (a bus that is slow to answer).
Prints "SLOW BUS READY" once it listens; quits after argv[3] seconds (default 60).
"""
import os, socket, sys, threading, time

path, delay = sys.argv[1], float(sys.argv[2])
life = float(sys.argv[3]) if len(sys.argv) > 3 else 60

def upstream():
    for part in os.environ["DBUS_SESSION_BUS_ADDRESS"].split(";"):
        kv = dict(x.split("=", 1) for x in part.split(":", 1)[1].split(",") if "=" in x)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if "path" in kv: s.connect(kv["path"]); return s
        if "abstract" in kv: s.connect("\0" + kv["abstract"]); return s
    raise SystemExit("no unix bus address")

def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass

def serve(c):
    time.sleep(delay)
    u = upstream()
    threading.Thread(target=pump, args=(c, u), daemon=True).start()
    pump(u, c)

try: os.unlink(path)
except FileNotFoundError: pass
l = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
l.bind(path)
l.listen(16)
threading.Timer(life, lambda: os._exit(0)).start()
print("SLOW BUS READY", flush=True)
while True:
    c, _ = l.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
