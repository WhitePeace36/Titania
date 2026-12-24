"""A fake org.freedesktop.portal.FileChooser for tests/filedlg.c (run inside dbus-run-session).

It answers at once and reports what it was asked through the names it returns, so the test can
check the request from the Windows side:

  OpenFile  title "cancel": response 1 (cancelled); title "fail": response 2.
            directory=true: the current folder itself.
            multiple=true: <folder>/one.txt and <folder>/two.txt.
            otherwise: <folder>/open-f<number of filters>-c<current filter name>.txt
  SaveFile  <folder>/<current_name>, or <folder>/unnamed; "cancel" as for OpenFile.
  A title "then cancel" answers every second request with 1 (cancelled).
  A title "lastfilter" answers with the last filter as the chosen one, otherwise the current filter.
  <folder> is current_folder, or /tmp. Every request is also printed ("REQUEST ...").

Usage: dbus-run-session -- sh -c 'python3 -I tests/fake_portal.py & ...'
"""
import os
import sys
import dbus, dbus.service, dbus.mainloop.glib, dbus.types
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()

class Request(dbus.service.Object):
    def __init__(self, conn, path):
        super().__init__(conn, path)
        self._path = path
        self._timer = None

    def set_timer(self, tid):
        self._timer = tid

    @dbus.service.signal("org.freedesktop.portal.Request", signature="ua{sv}")
    def Response(self, code, results):
        pass

    @dbus.service.method("org.freedesktop.portal.Request", in_signature="", out_signature="")
    def Close(self):
        if self._timer is not None:
            GLib.source_remove(self._timer)
            self._timer = None
        print("REQUEST CLOSED " + self._path, flush=True)

class Session(dbus.service.Object):
    def __init__(self, conn, path):
        super().__init__(conn, path)
        self._path = path

    @dbus.service.method("org.freedesktop.portal.Session", in_signature="", out_signature="")
    def Close(self):
        print("SCREENCAST SESSION CLOSED " + self._path, flush=True)

requests = []
sessions = []
asked_again = False

def answer(sender, options, title, uris_for):
    token = str(options.get("handle_token", "t"))
    path = "/org/freedesktop/portal/desktop/request/%s/%s" % (sender[1:].replace(".", "_"), token)
    req = Request(bus, path)
    requests.append(req)
    folder = bytes(options["current_folder"]).rstrip(b"\0").decode() if "current_folder" in options else "/tmp"
    filters = list(options.get("filters", []))
    current = options.get("current_filter")
    print("REQUEST title=%s folder=%s filters=%d current=%s multiple=%s directory=%s name=%s label=%s" % (
        title, folder, len(filters), current[0] if current else "-", bool(options.get("multiple", False)),
        bool(options.get("directory", False)), options.get("current_name", "-"), options.get("accept_label", "-")), flush=True)
    global asked_again
    asked_again = title == "then cancel" and not asked_again
    if title == "crash_portal":
        req.set_timer(GLib.timeout_add(80, lambda: (os._exit(0), False)[1]))
        return dbus.ObjectPath(path)
    if title == "slow_cancel":
        req.set_timer(GLib.timeout_add(2000, lambda: (req.Response(dbus.UInt32(1), dbus.Dictionary({}, signature="sv")), False)[1]))
        return dbus.ObjectPath(path)
    if title == "cancel" or title == "then cancel" and not asked_again: code, results = 1, {}
    elif title == "fail": code, results = 2, {}
    else:
        uris = ["file://" + p.replace(" ", "%20") for p in uris_for(folder, filters, current)]
        results = {"uris": dbus.Array(uris, signature="s")}
        chosen = filters[-1] if title == "lastfilter" and filters else current
        if chosen is not None: results["current_filter"] = dbus.Struct((chosen[0], chosen[1]), signature="sa(us)")
        code = 0
    req.set_timer(GLib.timeout_add(30, lambda: (req.Response(dbus.UInt32(code), dbus.Dictionary(results, signature="sv")), False)[1]))
    return dbus.ObjectPath(path)

class FileChooser(dbus.service.Object):
    @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}", out_signature="o", sender_keyword="sender")
    def OpenFile(self, parent, title, options, sender=None):
        def uris(folder, filters, current):
            if options.get("directory", False): return [folder]
            if options.get("multiple", False): return [folder + "/one.txt", folder + "/two.txt"]
            return ["%s/open-f%d-c%s.txt" % (folder, len(filters), current[0] if current else "none")]
        return answer(sender, options, str(title), uris)

    @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}", out_signature="o", sender_keyword="sender")
    def SaveFile(self, parent, title, options, sender=None):
        return answer(sender, options, str(title), lambda folder, f, c: [folder + "/" + str(options.get("current_name", "unnamed"))])

    @dbus.service.method("org.freedesktop.portal.ScreenCast", in_signature="a{sv}", out_signature="o", sender_keyword="sender")
    def CreateSession(self, options, sender=None):
        token = str(options.get("handle_token", "t"))
        stoken = str(options.get("session_handle_token", "s"))
        s = sender[1:].replace(".", "_")
        rpath = "/org/freedesktop/portal/desktop/request/%s/%s" % (s, token)
        spath = "/org/freedesktop/portal/desktop/session/%s/%s" % (s, stoken)
        req = Request(bus, rpath)
        sess = Session(bus, spath)
        requests.append(req)
        sessions.append(sess)
        res = dbus.Dictionary({"session_handle": dbus.String(spath)}, signature="sv")
        req.set_timer(GLib.timeout_add(10, lambda: (req.Response(dbus.UInt32(0), res), False)[1]))
        return dbus.ObjectPath(rpath)

    @dbus.service.method("org.freedesktop.portal.ScreenCast", in_signature="oa{sv}", out_signature="o", sender_keyword="sender")
    def SelectSources(self, session_handle, options, sender=None):
        token = str(options.get("handle_token", "t"))
        rpath = "/org/freedesktop/portal/desktop/request/%s/%s" % (sender[1:].replace(".", "_"), token)
        req = Request(bus, rpath)
        requests.append(req)
        req.set_timer(GLib.timeout_add(10, lambda: (req.Response(dbus.UInt32(0), dbus.Dictionary({}, signature="sv")), False)[1]))
        return dbus.ObjectPath(rpath)

    @dbus.service.method("org.freedesktop.portal.ScreenCast", in_signature="osa{sv}", out_signature="o", sender_keyword="sender")
    def Start(self, session_handle, parent_window, options, sender=None):
        token = str(options.get("handle_token", "t"))
        rpath = "/org/freedesktop/portal/desktop/request/%s/%s" % (sender[1:].replace(".", "_"), token)
        req = Request(bus, rpath)
        requests.append(req)
        mode = os.environ.get("FAKE_PORTAL_SC_MODE", "delay:400")
        print("SCREENCAST START mode=%s" % mode, flush=True)
        if mode == "hang":
            return dbus.ObjectPath(rpath)
        if mode == "crash":
            req.set_timer(GLib.timeout_add(80, lambda: (os._exit(0), False)[1]))
            return dbus.ObjectPath(rpath)
        delay_ms = int(mode.split(":", 1)[1]) if mode.startswith("delay:") else 400
        props = dbus.Dictionary({"size": dbus.Struct((dbus.Int32(320), dbus.Int32(240)), signature="ii")}, signature="sv")
        streams = dbus.Array([dbus.Struct((dbus.UInt32(42), props), signature="ua{sv}")], signature="(ua{sv})")
        res = dbus.Dictionary({"streams": streams}, signature="sv")
        req.set_timer(GLib.timeout_add(delay_ms, lambda: (req.Response(dbus.UInt32(0), res), False)[1]))
        return dbus.ObjectPath(rpath)

    @dbus.service.method("org.freedesktop.portal.ScreenCast", in_signature="oa{sv}", out_signature="h")
    def OpenPipeWireRemote(self, session_handle, options):
        r, w = os.pipe()
        ufd = dbus.types.UnixFd(r)
        os.close(r)
        os.close(w)
        print("SCREENCAST OPENED PW", flush=True)
        return ufd

name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus)
FileChooser(bus, "/org/freedesktop/portal/desktop")
print("FAKE PORTAL READY", flush=True)
GLib.timeout_add_seconds(int(sys.argv[1]) if len(sys.argv) > 1 else 60, loop.quit)
loop.run()
