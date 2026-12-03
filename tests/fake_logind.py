"""A fake org.freedesktop.login1 for tests/wtsapi.c, on a private bus that the test uses as its system bus.

GetSessionByPID answers /org/freedesktop/login1/session/_31 and prints "SESSION <pid>". 0.5 s later the session
goes through round 1: LockedHint true (PropertiesChanged), the Lock signal (the same change: no second
notification), the Unlock signal, Active false, Active true. At 3 s round 2: LockedHint true, then false.
Properties.Get answers LockedHint false and Active true; argument "locked": the session starts locked
(LockedHint true) and round 1 is only LockedHint false (no round 2).
Prints "FAKE LOGIND READY" once the name is taken.
"""
import sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()
PATH = "/org/freedesktop/login1/session/_31"
locked = "locked" in sys.argv[1:]
state = {"LockedHint": locked, "Active": True}

class Session(dbus.service.Object):
    @dbus.service.signal("org.freedesktop.DBus.Properties", signature="sa{sv}as")
    def PropertiesChanged(self, iface, changed, invalidated):
        pass
    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        print("GET", name, flush=True)
        return dbus.Boolean(state[str(name)])
    @dbus.service.signal("org.freedesktop.login1.Session", signature="")
    def Lock(self):
        pass
    @dbus.service.signal("org.freedesktop.login1.Session", signature="")
    def Unlock(self):
        pass
session = Session(bus, PATH)

def prop(name, value):
    state[name] = value
    session.PropertiesChanged("org.freedesktop.login1.Session", dbus.Dictionary({name: dbus.Boolean(value)}, signature="sv"), dbus.Array([], signature="s"))

def round1():
    if locked:
        prop("LockedHint", False)
        print("ROUND 1", flush=True)
        return False
    prop("LockedHint", True); session.Lock(); session.Unlock(); prop("Active", False); prop("Active", True)
    print("ROUND 1", flush=True)
    return False
def round2():
    prop("LockedHint", True); prop("LockedHint", False)
    print("ROUND 2", flush=True)
    return False

class Manager(dbus.service.Object):
    started = False
    @dbus.service.method("org.freedesktop.login1.Manager", in_signature="u", out_signature="o")
    def GetSessionByPID(self, pid):
        print("SESSION", pid, flush=True)
        if not Manager.started:
            Manager.started = True
            GLib.timeout_add(500, round1)
            if not locked:
                GLib.timeout_add(3000, round2)
        return dbus.ObjectPath(PATH)
Manager(bus, "/org/freedesktop/login1")
name = dbus.service.BusName("org.freedesktop.login1", bus)
print("FAKE LOGIND READY", flush=True)
GLib.timeout_add_seconds(int(next((a for a in sys.argv[1:] if a.isdigit()), "60")), loop.quit)
loop.run()
