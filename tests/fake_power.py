"""logind and the desktop portal for tests/test_power_1440.c, on the private bus of tests/power.sh. Never on a real bus.

  fake_power.py LOG [portal] [no-login] [system=PATH]   obeys the "DO ..." lines of the program (its output comes in on stdin) and prints the rest
  fake_power.py LOG serve                 only the portal, started by the bus (a .service file)

DO portal / noportal          the portal's name comes / goes, with its connection
DO sleep / wake               logind's PrepareForSleep
DO supply ONLINE PERCENT STATUS ENERGY POWER   the files of the mains and the battery below $TITANIA_FP_ROOT, then the kernel's event for
                              them (netlink; tests/power.sh makes the network namespace whose owner may send one)
DO charge [VOLTAGE]           the battery counts in uAh from now on and has only a voltage_now, or no voltage; then CHARGE in LOG
DO pipe / feed MS             the file of the mains is a pipe; MS later whoever reads it (READER) gets its value and the file is one again (FED)
DO nobus / bus                the system bus ends / is there again (with system=ADDRESS: a bus of its own, BUS in LOG)
DO event                      only the event, nothing changed
LOG gets: READY, INHIBIT flags, CLOSE flags (given back), GONE flags (its owner left the bus), LOCK (a delay lock for sleep was
taken), UNLOCK ms (given back, ms after the last PrepareForSleep). At the end no request may be left.
"""
import errno, os, socket, subprocess, sys, time
import dbus, dbus.bus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
address = os.environ["DBUS_SESSION_BUS_ADDRESS"]
loop = GLib.MainLoop()
out = open(sys.argv[1], "a")
serve = "serve" in sys.argv[2:]
PORTAL = "org.freedesktop.portal.Desktop"
holds = {}
portal = None
last_signal = 0.0
ended = False   # the program

def log(*words):
    print(*words, file=out, flush=True)

class Request(dbus.service.Object):
    def __init__(self, conn, path, flags, owner):
        super().__init__(conn, path)
        self.path, self.flags = path, flags
        holds[path] = self
        self.watch = conn.watch_name_owner(owner, lambda now: now or self.end("GONE"))
    def end(self, how):
        if holds.pop(self.path, None):
            log(how, self.flags)
            self.watch.cancel()
            self.remove_from_connection()
            if ended and not holds: loop.quit()
    @dbus.service.method("org.freedesktop.portal.Request", in_signature="", out_signature="")
    def Close(self):
        self.end("CLOSE")

class Inhibit(dbus.service.Object):
    count = 0
    @dbus.service.method("org.freedesktop.portal.Inhibit", in_signature="sua{sv}", out_signature="o", sender_keyword="sender")
    def Inhibit(self, window, flags, options, sender=None):
        Inhibit.count += 1
        path = "/org/freedesktop/portal/desktop/request/t/%d" % Inhibit.count
        Request(self.connection, path, int(flags), sender)
        log("INHIBIT", int(flags))
        return dbus.ObjectPath(path)

def portal_on():
    global portal
    portal = dbus.bus.BusConnection(address)
    portal.set_exit_on_disconnect(False)
    Inhibit(portal, "/org/freedesktop/portal/desktop")
    portal.request_name(PORTAL)
def portal_off():
    holds.clear()
    portal.close()

if serve:
    portal_on()
    GLib.timeout_add_seconds(20, loop.quit)
    loop.run()
    sys.exit(0)

class Manager(dbus.service.Object):
    @dbus.service.method("org.freedesktop.login1.Manager", in_signature="ssss", out_signature="h")
    def Inhibit(self, what, who, why, mode):
        ours, theirs = os.pipe()
        def gone(fd, condition):
            os.close(ours)
            log("UNLOCK", int((time.monotonic() - last_signal) * 1000))
            return False
        GLib.io_add_watch(ours, GLib.IO_HUP, gone)
        fd = dbus.types.UnixFd(theirs)
        os.close(theirs)
        log("LOCK" if (what, mode) == ("sleep", "delay") else "BAD LOCK %s %s" % (what, mode))
        return fd
    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        return dbus.Boolean(False)
    @dbus.service.signal("org.freedesktop.login1.Manager", signature="b")
    def PrepareForSleep(self, start):
        pass

def login_on(where):
    global manager, login
    bus = dbus.bus.BusConnection(where)
    bus.set_exit_on_disconnect(False)
    manager = Manager(bus, "/org/freedesktop/login1")
    login = dbus.service.BusName("org.freedesktop.login1", bus)
system = next((a[7:] for a in sys.argv[2:] if a.startswith("system=")), None)
daemon = None
def bus_on():
    global daemon
    daemon = subprocess.Popen(["dbus-daemon", "--config-file=" + os.path.dirname(system) + "/bus.conf", "--address=unix:path=" + system, "--nofork", "--nopidfile"])
    while not os.path.exists(system): time.sleep(0.002)
    login_on("unix:path=" + system)
    log("BUS")
def bus_off():
    global manager, login
    manager = login = None   # (gives the name back)
    daemon.terminate()
    daemon.wait()
    if os.path.exists(system): os.unlink(system)
if system: bus_on()
elif "no-login" not in sys.argv[2:]: login_on(address)
if "portal" in sys.argv[2:]:
    portal_on()

def event():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 15)   # NETLINK_KOBJECT_UEVENT
    body = b"change@/devices/BAT0\0ACTION=change\0DEVPATH=/devices/BAT0\0SUBSYSTEM=power_supply\0"
    s.sendto((16 + len(body)).to_bytes(4, "little") + bytes([16, 0, 1, 0]) + bytes(8) + body, (0, 0))
    s.close()
def put(name, value):
    path = os.environ["TITANIA_FP_ROOT"] + "/sys/class/power_supply/" + name
    if value is None:
        if os.path.exists(path): os.unlink(path)
        return
    with open(path + ".new", "w") as f: f.write(value + "\n")
    os.replace(path + ".new", path)
def supply(online, percent, status, energy, power):
    for name, value in (("AC/online", online), ("BAT0/capacity", percent), ("BAT0/status", status), ("BAT0/energy_now", energy), ("BAT0/power_now", power)): put(name, value)
    event()
def charge(voltage=None):
    for name in ("energy_full", "energy_now", "power_now"): put("BAT0/" + name, None)
    for name, value in (("charge_full", "5000000"), ("charge_now", "2000000"), ("current_now", "0"), ("voltage_now", voltage)): put("BAT0/" + name, value)
    log("CHARGE")
writer = None
def pipe():
    path = os.environ["TITANIA_FP_ROOT"] + "/sys/class/power_supply/AC/online"
    os.unlink(path)
    os.mkfifo(path)
    def look():
        global writer
        try: writer = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as e:
            if e.errno != errno.ENXIO: raise
            return True
        log("READER")
        return False
    GLib.timeout_add(2, look)
    log("PIPE")
def feed():
    put("AC/online", "1")
    os.write(writer, b"1\n")
    os.close(writer)
    log("FED")
    return False

ok_line, code, rest = None, None, b""
def obey(words):
    global last_signal
    if words[0] == "portal": portal_on()
    elif words[0] == "noportal": portal_off()
    elif words[0] in ("sleep", "wake"):
        last_signal = time.monotonic()
        manager.PrepareForSleep(words[0] == "sleep")
    elif words[0] == "supply": supply(*words[1:])
    elif words[0] == "charge": charge(*words[1:])
    elif words[0] == "pipe": pipe()
    elif words[0] == "feed": GLib.timeout_add(int(words[1]), feed)
    elif words[0] == "nobus": bus_off()
    elif words[0] == "bus": bus_on()
    elif words[0] == "event": event()
def line(text):
    global ok_line, code
    if text.startswith("DO "): obey(text.split()[1:])
    elif text.startswith("EXIT "): code = text.split()[1]
    elif text.startswith("POWER ") and text.endswith(" OK"): ok_line = text   # printed at the end, when the rest is right too
    else: print(text, flush=True)
def read(fd, condition):
    global rest, ended
    data = os.read(fd, 65536)
    if not data:
        ended = True
        if holds: GLib.timeout_add(300, loop.quit)   # the bus tells who left
        else: loop.quit()
        return False
    *lines, rest = (rest + data).split(b"\n")
    for l in lines: line(l.decode(errors="replace").rstrip("\r"))
    return True
GLib.io_add_watch(0, GLib.IO_IN | GLib.IO_HUP, read)
log("READY")
loop.run()
if system: bus_off()
if holds: print("FAIL: requests left behind:", [h.flags for h in holds.values()])
elif code != "0": print("FAIL: the program ended with", code)
elif ok_line: print(ok_line); sys.exit(0)
sys.exit(1)
