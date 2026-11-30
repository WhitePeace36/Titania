"""A fake rtkit (org.freedesktop.RealtimeKit1) or xdg-desktop-portal Realtime service for tests/avrt.c.

It checks requests the way rtkit does (the thread belongs to the calling process, the process's
RLIMIT_RTTIME hard limit is at most RTTimeUSecMax, the priority is within the limits) and appends
each granted request to LOG, but changes nothing: it has no privileges. The test reads LOG.

  rtkit  [maxrt]   serve org.freedesktop.RealtimeKit1 (run with DBUS_SYSTEM_BUS_ADDRESS pointing here)
  portal [maxrt]   serve org.freedesktop.portal.Desktop with org.freedesktop.portal.Realtime
  refuse           rtkit that refuses every realtime request (high priority still works)

LOG lines: "rt <pid> <tid> <prio> <rttime soft> <rttime hard>", "nice <pid> <tid> <nice>",
"refused <reason>".

Usage: dbus-run-session -- sh -c 'python3 -I tests/fake_rtkit.py rtkit LOG & ...'
"""
import os
import sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

mode = sys.argv[1]
log_path = sys.argv[2]
MAXRT = int(sys.argv[3]) if len(sys.argv) > 3 else 20
MINNICE = -15
RTTIME = 200000

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()


def log(line):
    with open(log_path, "a") as f:
        f.write(line + "\n")


def rttime_limits(pid):
    with open("/proc/%d/limits" % pid) as f:
        for l in f:
            if l.startswith("Max realtime timeout"):
                v = l.split()[3:5]
                return [int(x) if x != "unlimited" else -1 for x in v]
    return [-1, -1]


class Failed(dbus.DBusException):
    _dbus_error_name = "org.freedesktop.DBus.Error.AccessDenied"


def caller_pid(sender):
    d = bus.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus")
    return int(dbus.Interface(d, "org.freedesktop.DBus").GetConnectionUnixProcessID(sender))


def check(pid, tid, given_pid=None):
    if given_pid is not None and given_pid != pid:
        log("refused pid %d is not the caller %d" % (given_pid, pid))
        raise Failed("not the caller")
    if not os.path.exists("/proc/%d/task/%d" % (pid, tid)):
        log("refused thread %d not in %d" % (tid, pid))
        raise Failed("thread not in process")


def make_rt(sender, tid, prio, given_pid=None):
    pid = caller_pid(sender)
    check(pid, tid, given_pid)
    if mode == "refuse":
        log("refused realtime (refuse mode)")
        raise Failed("refused")
    soft, hard = rttime_limits(pid)
    if hard < 0 or hard > RTTIME:
        log("refused rttime hard limit %d" % hard)
        raise Failed("RLIMIT_RTTIME")
    if prio < 1 or prio > MAXRT:
        log("refused priority %d" % prio)
        raise Failed("priority")
    log("rt %d %d %d %d %d" % (pid, tid, prio, soft, hard))


def make_hp(sender, tid, nice, given_pid=None):
    pid = caller_pid(sender)
    check(pid, tid, given_pid)
    if nice < MINNICE:
        log("refused nice %d" % nice)
        raise Failed("nice")
    log("nice %d %d %d" % (pid, tid, nice))


def props(iface, name):
    v = {"MaxRealtimePriority": dbus.Int32(MAXRT), "MinNiceLevel": dbus.Int32(MINNICE), "RTTimeUSecMax": dbus.Int64(RTTIME)}
    if name not in v:
        raise dbus.DBusException("no such property", name="org.freedesktop.DBus.Error.InvalidArgs")
    return v[name]


class RtKit(dbus.service.Object):
    @dbus.service.method("org.freedesktop.RealtimeKit1", in_signature="tu", out_signature="", sender_keyword="sender")
    def MakeThreadRealtime(self, tid, prio, sender=None):
        make_rt(sender, int(tid), int(prio))

    @dbus.service.method("org.freedesktop.RealtimeKit1", in_signature="ti", out_signature="", sender_keyword="sender")
    def MakeThreadHighPriority(self, tid, nice, sender=None):
        make_hp(sender, int(tid), int(nice))

    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        if iface != "org.freedesktop.RealtimeKit1":
            raise dbus.DBusException("no such interface", name="org.freedesktop.DBus.Error.InvalidArgs")
        return props(iface, name)


class Portal(dbus.service.Object):
    @dbus.service.method("org.freedesktop.portal.Realtime", in_signature="ttu", out_signature="", sender_keyword="sender")
    def MakeThreadRealtimeWithPID(self, pid, tid, prio, sender=None):
        make_rt(sender, int(tid), int(prio), int(pid))

    @dbus.service.method("org.freedesktop.portal.Realtime", in_signature="tti", out_signature="", sender_keyword="sender")
    def MakeThreadHighPriorityWithPID(self, pid, tid, nice, sender=None):
        make_hp(sender, int(tid), int(nice), int(pid))

    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        if iface != "org.freedesktop.portal.Realtime":
            raise dbus.DBusException("no such interface", name="org.freedesktop.DBus.Error.InvalidArgs")
        return props(iface, name)


if mode == "portal":
    name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus)
    obj = Portal(bus, "/org/freedesktop/portal/desktop")
else:
    name = dbus.service.BusName("org.freedesktop.RealtimeKit1", bus)
    obj = RtKit(bus, "/org/freedesktop/RealtimeKit1")
open(log_path, "w").close()
print("READY", flush=True)
GLib.timeout_add_seconds(120, loop.quit)
loop.run()
